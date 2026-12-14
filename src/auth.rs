//! Client authorization (SPEC A1–A9).
//!
//! sailfish is its own registry token server towards clients:
//!
//! 1. the client requests `/v2/…` without credentials;
//! 2. sailfish answers `401` with `Www-Authenticate: Bearer realm="<origin>/auth/token"`;
//! 3. the client GETs (Basic) or POSTs (password form) that realm;
//! 4. sailfish verifies the password and mints its own short-lived HMAC token;
//! 5. the client retries with `Authorization: Bearer <token>`.
//!
//! containerd performs this dance when `configs.<host>.auth` is set in k3s
//! `registries.yaml`; it never sends credentials before being challenged.
//! The client's credentials never leave this module: the upstream request
//! builder sets its own headers (A9, upstream/mod.rs).

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use http::{HeaderMap, Response};
use http_body::Body as HttpBody;
use http_body_util::{BodyExt, Limited};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::Config;
use crate::util::{Body, BoxError, form_pairs, full, header_str, reg_error, response};

pub const TOKEN_PATH: &str = "/auth/token";
pub const SERVICE: &str = "sailfish";
const MAX_FORM_BYTES: usize = 8192;
const DECOY: &str = "decoy-value-for-constant-time-comparison";

type HmacSha256 = Hmac<Sha256>;

/// SHA-256 both sides, then compare in constant time: unequal lengths neither
/// short-circuit nor leak the password length (A6).
fn constant_time_eq(a: &str, b: &str) -> bool {
    let ha = Sha256::digest(a.as_bytes());
    let hb = Sha256::digest(b.as_bytes());
    ha.as_slice().ct_eq(hb.as_slice()).into()
}

fn sign(secret: &str, payload: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(payload.as_bytes());
    URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
}

/// `v1.<payload>.<mac>` with payload `{"sub":…,"exp":…}` (A4).
pub fn issue_token(secret: &str, subject: &str, ttl_secs: u64, now_secs: u64) -> String {
    let body = serde_json::json!({ "sub": subject, "exp": now_secs + ttl_secs }).to_string();
    let payload = URL_SAFE_NO_PAD.encode(body);
    let mac = sign(secret, &payload);
    format!("v1.{payload}.{mac}")
}

/// The subject of a valid, unexpired token. The MAC is checked before the
/// payload is parsed at all (A4).
pub fn verify_token(secret: &str, token: &str, now_secs: u64) -> Option<String> {
    let mut parts = token.split('.');
    let (v, payload, mac) = (parts.next()?, parts.next()?, parts.next()?);
    if v != "v1" || parts.next().is_some() {
        return None;
    }
    if !constant_time_eq(mac, &sign(secret, payload)) {
        return None;
    }
    let data: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    let sub = data.get("sub")?.as_str()?;
    let exp = data.get("exp")?.as_f64()?;
    (exp >= now_secs as f64).then(|| sub.to_string())
}

/// Check a username/password pair; an unknown user costs the same as a wrong
/// password (A6).
pub fn check_password(cfg: &Config, user: &str, pass: &str) -> Option<String> {
    match cfg.password(user) {
        Some(expected) => constant_time_eq(pass, expected).then(|| user.to_string()),
        None => {
            let _ = constant_time_eq(pass, DECOY);
            None
        }
    }
}

/// `Authorization: Basic base64(user:pass)` (A1).
pub fn verify_basic(cfg: &Config, header: Option<&str>) -> Option<String> {
    let encoded = header?.strip_prefix("Basic ")?.trim();
    let decoded = String::from_utf8(STANDARD.decode(encoded).ok()?).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    if user.is_empty() {
        return None;
    }
    check_password(cfg, user, pass)
}

/// `Authorization: Bearer <sailfish token>`.
pub fn verify_bearer(secret: &str, header: Option<&str>) -> Option<String> {
    let token = header?.strip_prefix("Bearer ")?.trim();
    verify_token(secret, token, now_secs())
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The POST form containerd tries first (A2): only `grant_type=password`.
async fn verify_form<B>(cfg: &Config, headers: &HeaderMap, body: B) -> Option<String>
where
    B: HttpBody<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    if !header_str(headers, "content-type")?.contains("application/x-www-form-urlencoded") {
        return None;
    }
    if header_str(headers, "content-length")
        .and_then(|l| l.parse::<usize>().ok())
        .unwrap_or(0)
        > MAX_FORM_BYTES
    {
        return None;
    }
    // Bounded read: anyone who can connect can reach this endpoint.
    let bytes = Limited::new(body, MAX_FORM_BYTES)
        .collect()
        .await
        .ok()?
        .to_bytes();
    let form = form_pairs(std::str::from_utf8(&bytes).ok()?);
    let get = |k: &str| form.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
    if get("grant_type") != Some("password") {
        return None;
    }
    let (user, pass) = (get("username")?, get("password")?);
    if user.is_empty() || pass.is_empty() {
        return None;
    }
    check_password(cfg, user, pass)
}

/// Outcome of a token request: the response and the subject, if issued.
pub struct TokenResult {
    pub res: Response<Body>,
    pub user: Option<String>,
}

/// The token endpoint (A1–A3).
pub async fn handle_token<B>(
    cfg: &Config,
    secret: &str,
    post: bool,
    headers: &HeaderMap,
    body: B,
) -> TokenResult
where
    B: HttpBody<Data = Bytes>,
    B::Error: Into<BoxError>,
{
    let mut subject = verify_basic(cfg, header_str(headers, "authorization"));
    if subject.is_none() && post {
        subject = verify_form(cfg, headers, body).await;
    }
    let Some(sub) = subject else {
        let res = response(
            401,
            &[
                ("content-type", "application/json"),
                ("www-authenticate", "Basic realm=\"sailfish\""),
            ],
            full(r#"{"errors":[{"code":"UNAUTHORIZED"}]}"#),
        );
        return TokenResult { res, user: None };
    };
    let now = now_secs();
    let token = issue_token(secret, &sub, cfg.token_ttl_secs, now);
    let issued_at = httpdate_rfc3339(now);
    let body = serde_json::json!({
        "token": token,
        "access_token": token,
        "expires_in": cfg.token_ttl_secs,
        "issued_at": issued_at,
    })
    .to_string();
    TokenResult {
        res: response(200, &[("content-type", "application/json")], full(body)),
        user: Some(sub),
    }
}

/// RFC 3339 UTC timestamp for unix seconds (civil-from-days, no time crate).
pub fn httpdate_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// The origin clients reached sailfish on (A8): `public_origin`, else
/// `X-Forwarded-Proto`/`X-Forwarded-Host`/`Host`. Trusting the headers is
/// safe: the realm only goes back to the client that sent them.
pub fn public_origin(cfg: &Config, headers: &HeaderMap) -> String {
    if let Some(o) = &cfg.public_origin {
        return o.clone();
    }
    let first = |name: &str| {
        header_str(headers, name)
            .and_then(|v| v.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let proto = first("x-forwarded-proto").unwrap_or("http");
    let host = first("x-forwarded-host")
        .or_else(|| header_str(headers, "host"))
        .unwrap_or("localhost");
    format!("{proto}://{host}")
}

/// `401` with the challenge that sends a client to the token endpoint (A5).
pub fn challenge(cfg: &Config, headers: &HeaderMap, scope: Option<&str>) -> Response<Body> {
    let mut v = format!(
        "Bearer realm=\"{}{TOKEN_PATH}\",service=\"{SERVICE}\"",
        public_origin(cfg, headers)
    );
    if let Some(s) = scope {
        v.push_str(&format!(",scope=\"{s}\""));
    }
    reg_error(
        401,
        "UNAUTHORIZED",
        "authentication required",
        &[("www-authenticate", &v)],
    )
}

/// Gate for `/v2` (A5): `Ok(subject)` to continue, `Err(response)` to stop.
pub fn gate(
    cfg: &Config,
    secret: &str,
    headers: &HeaderMap,
    scope: Option<&str>,
) -> Result<Option<String>, Response<Body>> {
    if !cfg.auth_enabled() {
        return Ok(None);
    }
    match verify_bearer(secret, header_str(headers, "authorization")) {
        Some(sub) => Ok(Some(sub)),
        None => Err(challenge(cfg, headers, scope)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a4_token_roundtrip_and_tamper() {
        let t = issue_token("s".repeat(32).as_str(), "node", 900, 1000);
        assert_eq!(
            verify_token(&"s".repeat(32), &t, 1500).as_deref(),
            Some("node")
        );
        assert_eq!(verify_token(&"s".repeat(32), &t, 1901), None);
        assert_eq!(verify_token(&"x".repeat(32), &t, 1500), None);
        let mut parts: Vec<&str> = t.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(r#"{"sub":"admin","exp":99999999999}"#);
        parts[1] = &forged;
        assert_eq!(verify_token(&"s".repeat(32), &parts.join("."), 1500), None);
    }

    #[test]
    fn a3_issued_at_is_rfc3339() {
        assert_eq!(httpdate_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(httpdate_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(httpdate_rfc3339(1_797_230_699), "2026-12-14T06:44:59Z");
    }
}
