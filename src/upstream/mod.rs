//! Upstream requests (SPEC U1–U7) and redirects (D1–D3).
//!
//! The only place that builds request headers for upstream registries and
//! CDNs: from the client only `Accept`, `Range` and `User-Agent` go upstream;
//! `Authorization` is always sailfish's own (U3), never the client's (A9).

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, HeaderMap, HeaderValue, RANGE, USER_AGENT,
};
use http::{Method, Response};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use reqwest::Url;

use crate::config::Registry;
use crate::log::Logger;
use crate::util::{
    API_VERSION, Body, BoxError, Cidr, any_contains, canonical_ip, empty, header_str, reg_error,
    response,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_HOPS: usize = 5;
const TOKEN_MARGIN_SECS: u64 = 30;
const DEFAULT_TOKEN_TTL_SECS: u64 = 60;

/// Removed from upstream responses before they reach the client (U6).
const STRIPPED: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "www-authenticate",
    "set-cookie",
];

/// Address ranges an upstream may never send sailfish to (redirects, realms).
static FORBIDDEN: LazyLock<Vec<Cidr>> = LazyLock::new(|| {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    ]
    .iter()
    .map(|s| Cidr::parse(s).expect("valid CIDR"))
    .collect()
});

/// The upstream could not be reached or did not answer in time (U7 → 502).
#[derive(Debug, Clone)]
pub struct UpstreamError(pub String);

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UpstreamError {}

/// What a client sent that may go upstream (U2).
#[derive(Clone, Debug, Default)]
pub struct ClientHeaders {
    pub accept: Option<HeaderValue>,
    pub range: Option<HeaderValue>,
    pub user_agent: Option<HeaderValue>,
}

impl ClientHeaders {
    pub fn from_request(h: &HeaderMap) -> ClientHeaders {
        ClientHeaders {
            accept: h.get(ACCEPT).cloned(),
            range: h.get(RANGE).cloned(),
            user_agent: h.get(USER_AGENT).filter(|v| !v.is_empty()).cloned(),
        }
    }
}

pub struct Upstream {
    client: reqwest::Client,
    /// (registry, name, credential identity) → (Authorization value, expiry) (U4).
    tokens: Mutex<HashMap<String, (String, Instant)>>,
    log: Arc<Logger>,
    user_agent: HeaderValue,
}

/// An error message without URLs (presigned query strings must never be logged, O4).
fn describe(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut s = e.to_string();
    let mut src = std::error::Error::source(&e);
    while let Some(c) = src {
        s.push_str(": ");
        s.push_str(&c.to_string());
        src = c.source();
    }
    s
}

fn is_redirect(res: &reqwest::Response) -> bool {
    res.status().is_redirection() && res.headers().contains_key(http::header::LOCATION)
}

/// Validate a URL that came from an upstream (redirect target, token realm):
/// https to a hostname or public IP; plain http and private addresses only
/// when the registry itself has an http endpoint (tests, private networks).
pub fn safe_target(location: &str, base: &Url, reg: &Registry) -> Option<Url> {
    let url = base.join(location).ok()?;
    let plain = reg.allows_plain_http();
    match url.scheme() {
        "https" => {}
        "http" if plain => {}
        _ => return None,
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    if plain {
        return Some(url);
    }
    let host = url
        .host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>()
        && any_contains(&FORBIDDEN, canonical_ip(ip))
    {
        return None;
    }
    Some(url)
}

/// `Bearer realm="…",service="…"` → ("bearer", {realm, service}).
pub fn parse_challenge(h: &str) -> (String, HashMap<String, String>) {
    let h = h.trim();
    let (scheme, rest) = h.split_once(char::is_whitespace).unwrap_or((h, ""));
    let mut params = HashMap::new();
    let mut s = rest;
    while let Some(eq) = s.find("=\"") {
        let key = s[..eq]
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let after = &s[eq + 2..];
        let Some(end) = after.find('"') else { break };
        params.insert(key, after[..end].to_string());
        s = &after[end + 1..];
    }
    (scheme.to_ascii_lowercase(), params)
}

fn basic(reg: &Registry) -> Option<String> {
    use base64::Engine;
    let a = reg.auth.as_ref()?;
    Some(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", a.username, a.password))
    ))
}

/// Relay an upstream response minus hop-by-hop, auth and cookie headers (U6).
pub fn to_response(res: reqwest::Response, head: bool) -> Response<Body> {
    let status = res.status();
    let mut headers = HeaderMap::new();
    for (k, v) in res.headers() {
        if !STRIPPED.contains(&k.as_str()) {
            headers.append(k.clone(), v.clone());
        }
    }
    let body = if head {
        empty()
    } else {
        let stream = res.bytes_stream().map(|r| {
            r.map(Frame::data)
                .map_err(|e| Box::new(e.without_url()) as BoxError)
        });
        StreamBody::new(stream).boxed_unsync()
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

impl Upstream {
    pub fn new(log: Arc<Logger>) -> Upstream {
        crate::init_crypto();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .pool_idle_timeout(Duration::from_secs(90))
            .build()
            .expect("HTTP client");
        let user_agent =
            HeaderValue::from_str(&format!("sailfish/{}", crate::VERSION)).expect("ASCII");
        Upstream {
            client,
            tokens: Mutex::new(HashMap::new()),
            log,
            user_agent,
        }
    }

    fn request_headers(&self, ch: &ClientHeaders, auth: Option<&str>) -> HeaderMap {
        let mut h = HeaderMap::new();
        if let Some(v) = &ch.accept {
            h.insert(ACCEPT, v.clone());
        }
        if let Some(v) = &ch.range {
            h.insert(RANGE, v.clone());
        }
        h.insert(
            USER_AGENT,
            ch.user_agent
                .clone()
                .unwrap_or_else(|| self.user_agent.clone()),
        );
        // Blob bytes must arrive exactly as stored, so their digest can be checked.
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        if let Some(mut v) = auth.and_then(|a| HeaderValue::from_str(a).ok()) {
            v.set_sensitive(true);
            h.insert(AUTHORIZATION, v);
        }
        h
    }

    /// One HTTP request; 30 s until response headers (U7), no body timeout.
    async fn send(
        &self,
        url: &Url,
        method: Method,
        headers: HeaderMap,
    ) -> Result<reqwest::Response, UpstreamError> {
        let host = url.host_str().unwrap_or("?").to_string();
        let fut = self
            .client
            .request(method, url.clone())
            .headers(headers)
            .send();
        match tokio::time::timeout(HEADER_TIMEOUT, fut).await {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => Err(UpstreamError(format!("{host}: {}", describe(e)))),
            Err(_) => Err(UpstreamError(format!(
                "{host}: no response within {}s",
                HEADER_TIMEOUT.as_secs()
            ))),
        }
    }

    fn token_key(reg: &Registry, name: &str) -> String {
        format!(
            "{}\0{}\0{}",
            reg.key,
            name,
            reg.auth.as_ref().map_or("", |a| a.username.as_str())
        )
    }

    fn cached_token(&self, reg: &Registry, name: &str) -> Option<String> {
        let key = Self::token_key(reg, name);
        let mut tokens = self.tokens.lock().unwrap();
        match tokens.get(&key) {
            Some((v, exp)) if *exp > Instant::now() => Some(v.clone()),
            Some(_) => {
                tokens.remove(&key);
                None
            }
            None => None,
        }
    }

    /// Perform a pull request against the registry (U1–U5) and turn the
    /// final answer into the client response (U6, D1–D3). `path` is built by
    /// the router from validated parts; `name` is the repository after G4.
    pub async fn fetch(
        &self,
        ch: &ClientHeaders,
        head: bool,
        reg: &Registry,
        name: &str,
        path: &str,
        query: &str,
    ) -> Result<Response<Body>, UpstreamError> {
        let url = Url::parse(&format!("{}{path}{query}", reg.origin))
            .map_err(|e| UpstreamError(format!("bad upstream URL: {e}")))?;
        // Re-checked at the fetch site so a routing change can never turn
        // sailfish into an open relay.
        if url.origin().ascii_serialization() != reg.origin {
            return Err(UpstreamError(format!(
                "refusing a request outside {}",
                reg.origin
            )));
        }
        let method = if head { Method::HEAD } else { Method::GET };
        let mut auth = self.cached_token(reg, name);
        let mut res = self
            .send(
                &url,
                method.clone(),
                self.request_headers(ch, auth.as_deref()),
            )
            .await?;
        if res.status() == 401 {
            let challenge = header_str(res.headers(), "www-authenticate").map(str::to_string);
            if let Some(next) = self.authorize(reg, name, challenge.as_deref()).await
                && Some(&next) != auth.as_ref()
            {
                auth = Some(next);
                res = self
                    .send(
                        &url,
                        method.clone(),
                        self.request_headers(ch, auth.as_deref()),
                    )
                    .await?;
            }
        }
        self.log.debug(&format!(
            "[Upstream] {method} {}{path} -> {}",
            reg.key,
            res.status().as_u16()
        ));
        self.follow(ch, head, reg, url, res, auth).await
    }

    /// Hand `direct` redirects to the client, follow the others (D1, D2).
    async fn follow(
        &self,
        ch: &ClientHeaders,
        head: bool,
        reg: &Registry,
        url: Url,
        first: reqwest::Response,
        auth: Option<String>,
    ) -> Result<Response<Body>, UpstreamError> {
        let method = if head { Method::HEAD } else { Method::GET };
        let mut current = url;
        let mut res = first;
        let mut hop = 0;
        while is_redirect(&res) {
            let location = header_str(res.headers(), "location")
                .unwrap_or("")
                .to_string();
            let Some(target) = safe_target(&location, &current, reg) else {
                self.log.warn(&format!(
                    "[Redirect] {}: redirect target not allowed",
                    reg.key
                ));
                return Ok(reg_error(
                    502,
                    "UNKNOWN",
                    "upstream redirect target not allowed",
                    &[],
                ));
            };
            if reg.is_direct_host(target.host_str().unwrap_or("")) {
                self.log.debug(&format!(
                    "[Redirect] {}: direct to client: {}",
                    reg.key,
                    target.host_str().unwrap_or("")
                ));
                return Ok(response(
                    res.status().as_u16(),
                    &[("location", target.as_str()), API_VERSION],
                    empty(),
                ));
            }
            if hop >= MAX_HOPS {
                self.log.warn(&format!(
                    "[Redirect] {}: more than {MAX_HOPS} redirects",
                    reg.key
                ));
                return Ok(reg_error(
                    502,
                    "UNKNOWN",
                    "too many upstream redirects",
                    &[],
                ));
            }
            hop += 1;
            // Credentials stay with their origin; CDN URLs are presigned.
            let same_origin = target.origin() == current.origin();
            self.log.debug(&format!(
                "[Redirect] {}: following {}",
                reg.key,
                target.host_str().unwrap_or("")
            ));
            current = target;
            let auth = if same_origin { auth.as_deref() } else { None };
            res = self
                .send(&current, method.clone(), self.request_headers(ch, auth))
                .await?;
        }
        Ok(to_response(res, head))
    }

    /// Answer an upstream 401 (U3). Returns the Authorization value to retry
    /// with, or None to let the original response through (U5).
    async fn authorize(&self, reg: &Registry, name: &str, header: Option<&str>) -> Option<String> {
        let (scheme, params) = parse_challenge(header?);
        if scheme == "basic" {
            return basic(reg);
        }
        if scheme != "bearer" {
            return None;
        }
        let base = Url::parse(&reg.origin).ok()?;
        let Some(mut realm) = safe_target(params.get("realm")?, &base, reg) else {
            self.log
                .warn(&format!("[Token] {}: refusing token realm", reg.key));
            return None;
        };
        let keep: Vec<(String, String)> = realm
            .query_pairs()
            .filter(|(k, _)| k != "service" && k != "scope")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        {
            let mut q = realm.query_pairs_mut();
            q.clear();
            for (k, v) in &keep {
                q.append_pair(k, v);
            }
            if let Some(s) = params.get("service") {
                q.append_pair("service", s);
            }
            q.append_pair("scope", &format!("repository:{name}:pull"));
        }

        let mut h = HeaderMap::new();
        h.insert(USER_AGENT, self.user_agent.clone());
        h.insert(ACCEPT, HeaderValue::from_static("application/json"));
        let cred = basic(reg);
        if let Some(mut v) = cred.as_deref().and_then(|c| HeaderValue::from_str(c).ok()) {
            v.set_sensitive(true);
            h.insert(AUTHORIZATION, v);
        }
        let who = reg
            .auth
            .as_ref()
            .map_or(String::new(), |a| format!(" for {}", a.username));
        let res = match self.send(&realm, Method::GET, h).await {
            Ok(r) => r,
            Err(e) => {
                self.log
                    .warn(&format!("[Token] {}: token request failed: {e}", reg.key));
                return None;
            }
        };
        if !res.status().is_success() {
            self.log.warn(&format!(
                "[Token] {}: token endpoint {} answered {}{who}",
                reg.key,
                realm.host_str().unwrap_or("?"),
                res.status().as_u16()
            ));
            return None;
        }
        let body = match tokio::time::timeout(HEADER_TIMEOUT, res.bytes()).await {
            Ok(Ok(b)) => b,
            _ => {
                self.log
                    .warn(&format!("[Token] {}: token response unreadable", reg.key));
                return None;
            }
        };
        let data: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let pick = |k: &str| {
            data.get(k)
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        };
        let token = pick("token").or_else(|| pick("access_token"))?;
        let ttl = data
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .filter(|t| *t > 0)
            .unwrap_or(DEFAULT_TOKEN_TTL_SECS);
        let value = format!("Bearer {token}");
        if ttl > TOKEN_MARGIN_SECS {
            let exp = Instant::now() + Duration::from_secs(ttl - TOKEN_MARGIN_SECS);
            self.tokens
                .lock()
                .unwrap()
                .insert(Self::token_key(reg, name), (value.clone(), exp));
        }
        let as_whom = reg
            .auth
            .as_ref()
            .map_or("anonymous".to_string(), |a| format!("as {}", a.username));
        self.log.debug(&format!(
            "[Token] {}/{name}: token obtained ({as_whom}, ttl {ttl}s)",
            reg.key
        ));
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u3_challenge_parsing() {
        let (s, p) = parse_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io""#,
        );
        assert_eq!(s, "bearer");
        assert_eq!(p["realm"], "https://auth.docker.io/token");
        assert_eq!(p["service"], "registry.docker.io");
        assert_eq!(parse_challenge("Basic realm=\"x\"").0, "basic");
    }
}
