//! Configuration (SPEC K1–K13).
//!
//! One YAML (or JSON) file, or several merged by top-level key (K1). Every
//! problem refuses to start with a message naming the offending key (K2).
//!
//! Two unrelated kinds of credential live here and must never be confused:
//! `users` are what clients present to sailfish (auth.rs); `registries.<h>.auth`
//! is what sailfish presents to upstream registries. Neither is ever forwarded
//! to the other side (upstream/mod.rs).

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use serde_json::{Map, Value};

use crate::defaults::*;
use crate::log::Level;
use crate::util::Cidr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

type R<T> = Result<T, ConfigError>;
type Obj = Map<String, Value>;

fn fail<T>(path: &str, msg: impl fmt::Display) -> R<T> {
    Err(ConfigError(format!("config: {path}: {msg}")))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    /// Canonical key: the config key, Docker Hub aliases folded into `docker.io`.
    pub key: String,
    /// Upstream origin, e.g. `https://registry-1.docker.io` (G3).
    pub origin: String,
    pub custom_endpoint: bool,
    pub auth: Option<Credential>,
    /// Redirect hosts handed to the client (D1, D3).
    pub direct: Vec<String>,
    pub cache: bool,
}

impl Registry {
    /// Whether a redirect target host matches `direct` (D3).
    pub fn is_direct_host(&self, host: &str) -> bool {
        let h = host.to_ascii_lowercase();
        self.direct.iter().any(|p| match p.strip_prefix("*.") {
            Some(suffix) => h.len() > suffix.len() + 1 && h.ends_with(&format!(".{suffix}")),
            None => h == *p,
        })
    }

    /// Plain http (and private addresses) only for an http endpoint (U3.4).
    pub fn allows_plain_http(&self) -> bool {
        self.origin.starts_with("http:")
    }
}

/// Where cached objects live (C7).
#[derive(Clone, PartialEq, Eq)]
pub enum StorageSettings {
    Local { dir: PathBuf },
    S3(S3Settings),
}

#[derive(Clone, PartialEq, Eq)]
pub struct S3Settings {
    /// None = AWS, from the region.
    pub endpoint: Option<String>,
    pub region: String,
    pub bucket: String,
    /// Key prefix without leading or trailing `/` (may be empty).
    pub prefix: String,
    pub force_path_style: bool,
    /// None = credentials from the environment (AWS_* variables, instance roles).
    pub credentials: Option<(String, String)>,
    pub staging_dir: PathBuf,
}

/// Where the metadata lives (C8).
#[derive(Clone, PartialEq, Eq)]
pub enum DatabaseSettings {
    Sqlite { path: PathBuf },
    Postgres { url: String },
}

impl StorageSettings {
    /// For the startup line and `cache stats`: no secrets.
    pub fn describe(&self) -> String {
        match self {
            StorageSettings::Local { dir } => format!("local {}", dir.display()),
            StorageSettings::S3(s) => {
                let at = s.endpoint.as_deref().unwrap_or("aws");
                let prefix = if s.prefix.is_empty() {
                    String::new()
                } else {
                    format!("/{}", s.prefix)
                };
                format!(
                    "s3 {at} {}{prefix} (staging {})",
                    s.bucket,
                    s.staging_dir.display()
                )
            }
        }
    }
}

impl DatabaseSettings {
    /// For the startup line and `cache stats`: never the password (O5).
    pub fn describe(&self) -> String {
        match self {
            DatabaseSettings::Sqlite { path } => format!("sqlite {}", path.display()),
            DatabaseSettings::Postgres { url } => match reqwest::Url::parse(url) {
                Ok(u) => format!(
                    "postgres {}{}{}",
                    u.host_str().unwrap_or("?"),
                    u.port().map(|p| format!(":{p}")).unwrap_or_default(),
                    u.path()
                ),
                Err(_) => "postgres".into(),
            },
        }
    }
}

// Hand-written so credentials never end up in a Debug print.
impl fmt::Debug for StorageSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

impl fmt::Debug for DatabaseSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheSettings {
    pub storage: StorageSettings,
    pub database: DatabaseSettings,
    pub max_size: u64,
    /// 0 = no age-based expiry.
    pub max_age_ms: i64,
    pub max_size_text: String,
    pub max_age_text: String,
    pub zero_copy: bool,
}

impl CacheSettings {
    /// `local <dir> (sqlite <path>)`, or the S3/PostgreSQL equivalent.
    pub fn describe(&self) -> String {
        format!("{} ({})", self.storage.describe(), self.database.describe())
    }

    /// The local directory, when storage is local (zero-copy, tests).
    pub fn local_dir(&self) -> Option<&Path> {
        match &self.storage {
            StorageSettings::Local { dir } => Some(dir),
            StorageSettings::S3(_) => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetricsSettings {
    pub enabled: bool,
    pub allow: Vec<Cidr>,
    pub allow_text: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listen {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for Listen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub sources: Vec<String>,
    pub listen: Listen,
    pub public_origin: Option<String>,
    pub trusted_proxies: Vec<Cidr>,
    pub trusted_proxies_text: Vec<String>,
    pub log_level: Level,
    /// Configured secret; `None` means the process's random one (A7).
    pub token_secret: Option<String>,
    pub token_ttl_secs: u64,
    pub token_ttl_text: String,
    pub metrics: MetricsSettings,
    /// (username, password) in configuration order.
    pub users: Vec<(String, String)>,
    pub registries: Vec<Arc<Registry>>,
    pub registries_from_defaults: bool,
    pub cache: Option<CacheSettings>,
}

impl Config {
    pub fn auth_enabled(&self) -> bool {
        !self.users.is_empty()
    }

    pub fn password(&self, user: &str) -> Option<&str> {
        self.users
            .iter()
            .find(|(u, _)| u == user)
            .map(|(_, p)| p.as_str())
    }

    pub fn registry(&self, key: &str) -> Option<&Arc<Registry>> {
        self.registries.iter().find(|r| r.key == key)
    }

    /// Registry selected by `ns` (absent = Docker Hub), or None when not allowed (G1).
    pub fn resolve_registry(&self, ns: Option<&str>) -> Option<&Arc<Registry>> {
        let ns = ns
            .filter(|s| !s.is_empty())
            .unwrap_or("docker.io")
            .to_ascii_lowercase();
        self.registry(canonical_registry(&ns))
    }
}

// ---------------------------------------------------------------------------
// Helpers

static EMPTY: LazyLock<Obj> = LazyLock::new(Map::new);

fn obj<'a>(v: Option<&'a Value>, path: &str) -> R<&'a Obj> {
    match v {
        None | Some(Value::Null) => Ok(&EMPTY),
        Some(Value::Object(m)) => Ok(m),
        Some(_) => fail(path, "must be a mapping"),
    }
}

fn join(path: &str, key: &str) -> String {
    if path.is_empty() {
        key.to_string()
    } else {
        format!("{path}.{key}")
    }
}

fn only_keys(o: &Obj, allowed: &[&str], path: &str) -> R<()> {
    for k in o.keys() {
        if !allowed.contains(&k.as_str()) {
            return fail(
                &join(path, k),
                format!("unknown key (allowed: {})", allowed.join(", ")),
            );
        }
    }
    Ok(())
}

fn string(v: &Value, path: &str) -> R<String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        _ => fail(path, "must be a string"),
    }
}

fn boolean(v: Option<&Value>, path: &str) -> R<Option<bool>> {
    match v {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => fail(path, "must be true or false"),
    }
}

fn strip_newline(mut s: String) -> String {
    if s.ends_with('\n') {
        s.pop();
        if s.ends_with('\r') {
            s.pop();
        }
    }
    s
}

/// `X` or `X_file` (file contents, one trailing newline removed); never both (K3).
fn secret(o: &Obj, key: &str, path: &str) -> R<Option<String>> {
    let at = join(path, key);
    let file_key = format!("{key}_file");
    match (o.get(key), o.get(&file_key)) {
        (Some(_), Some(_)) => fail(&at, format!("set either {key} or {file_key}, not both")),
        (Some(v), None) => Ok(Some(string(v, &at)?)),
        (None, Some(f)) => {
            let at_file = join(path, &file_key);
            let p = string(f, &at_file)?;
            match std::fs::read_to_string(&p) {
                Ok(s) => Ok(Some(strip_newline(s))),
                Err(e) => fail(&at_file, format!("cannot read {p}: {e}")),
            }
        }
        (None, None) => Ok(None),
    }
}

fn is_label(l: &str) -> bool {
    !l.is_empty()
        && l.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !l.starts_with('-')
        && !l.ends_with('-')
}

fn is_hostname(h: &str) -> bool {
    !h.is_empty() && h.split('.').all(is_label)
}

fn is_registry_key(k: &str) -> bool {
    let (host, port) = match k.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (k, None),
    };
    is_hostname(host)
        && port.is_none_or(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

fn split_number(s: &str) -> (&str, &str) {
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    (&s[..end], &s[end..])
}

fn parse_size(v: &Value, path: &str) -> R<u64> {
    let bad = || fail(path, format!("must look like 10GiB or 500MB, got {v}"));
    let Value::String(s) = v else { return bad() };
    let (digits, unit) = split_number(s.trim());
    let mult: u64 = match unit.trim() {
        "B" => 1,
        "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        "TB" => 1_000_000_000_000,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        _ => return bad(),
    };
    let Ok(n) = digits.parse::<u64>() else {
        return bad();
    };
    match n.checked_mul(mult) {
        Some(0) => fail(path, "must be greater than zero"),
        Some(b) => Ok(b),
        None => fail(path, "too large"),
    }
}

/// `<n>m`, `<n>h` or `<n>d` in seconds.
pub fn parse_duration(s: &str) -> Option<u64> {
    let (digits, unit) = split_number(s.trim());
    let n: u64 = digits.parse().ok()?;
    let mult = match unit {
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(mult)
}

fn parse_age(v: &Value, path: &str) -> R<i64> {
    match v {
        Value::Number(n) if n.as_u64() == Some(0) => Ok(0),
        Value::String(s) if s.trim() == "0" => Ok(0),
        Value::String(s) => match parse_duration(s) {
            Some(secs) => Ok((secs as i64).saturating_mul(1000)),
            None => fail(
                path,
                format!("must be 0 or look like 30m, 12h, 7d, got {v}"),
            ),
        },
        _ => fail(
            path,
            format!("must be 0 or look like 30m, 12h, 7d, got {v}"),
        ),
    }
}

fn parse_listen(s: &str) -> R<Listen> {
    let bad = || {
        fail(
            "listen",
            format!("must be host:port or [ipv6]:port, got \"{s}\""),
        )
    };
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return bad();
        };
        (h, p)
    } else {
        let Some((h, p)) = s.rsplit_once(':') else {
            return bad();
        };
        if h.contains(':') || h.is_empty() {
            return bad();
        }
        (h, p)
    };
    if host.is_empty() || p_invalid(port) {
        return bad();
    }
    match port.parse::<u16>() {
        Ok(p) if p >= 1 => Ok(Listen {
            host: host.to_string(),
            port: p,
        }),
        _ => fail("listen", format!("port out of range in \"{s}\"")),
    }
}

fn p_invalid(p: &str) -> bool {
    p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())
}

fn parse_cidrs(v: &Value, key: &str) -> R<(Vec<Cidr>, Vec<String>)> {
    let Value::Array(items) = v else {
        return fail(key, "must be a list of IPs or CIDRs");
    };
    let mut list = Vec::new();
    let mut text = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("{key}[{i}]");
        let s = string(item, &at)?.trim().to_string();
        match Cidr::parse(&s) {
            Some(c) => list.push(c),
            None => return fail(&at, format!("not an IP or CIDR: \"{s}\"")),
        }
        text.push(s);
    }
    Ok((list, text))
}

fn default_cidrs(v: &[&str]) -> Value {
    Value::Array(v.iter().map(|s| Value::String(s.to_string())).collect())
}

// ---------------------------------------------------------------------------
// Sections

const TOP_KEYS: &[&str] = &[
    "listen",
    "public_origin",
    "trusted_proxies",
    "log_level",
    "token_secret",
    "token_secret_file",
    "token_ttl",
    "metrics",
    "users",
    "registries",
    "cache",
];

fn build_users(v: Option<&Value>) -> R<Vec<(String, String)>> {
    let mut users: Vec<(String, String)> = Vec::new();
    let items = match v {
        None | Some(Value::Null) => return Ok(users),
        Some(Value::Array(a)) => a,
        Some(_) => return fail("users", "must be a list of {username, password}"),
    };
    for (i, entry) in items.iter().enumerate() {
        let path = format!("users[{i}]");
        let u = obj(Some(entry), &path)?;
        only_keys(u, &["username", "password", "password_file"], &path)?;
        let at = format!("{path}.username");
        let name = string(u.get("username").unwrap_or(&Value::Null), &at)?;
        if name.is_empty() || name.contains(':') {
            return fail(&at, "must be non-empty and contain no ':'");
        }
        if users.iter().any(|(n, _)| *n == name) {
            return fail(&at, format!("duplicate user \"{name}\""));
        }
        let pass = secret(u, "password", &path)?;
        match pass {
            Some(p) if p.chars().count() >= MIN_PASSWORD_LENGTH => users.push((name, p)),
            _ => {
                return fail(
                    &format!("{path}.password"),
                    format!("must be at least {MIN_PASSWORD_LENGTH} characters"),
                );
            }
        }
    }
    Ok(users)
}

fn build_endpoint(v: &Value, path: &str) -> R<String> {
    let raw = string(v, path)?;
    let bad = || {
        fail(
            path,
            format!("must be http(s)://host[:port] without a path, got \"{raw}\""),
        )
    };
    let Ok(u) = reqwest::Url::parse(&raw) else {
        return fail(path, format!("not a URL: \"{raw}\""));
    };
    if !matches!(u.scheme(), "http" | "https")
        || u.host_str().is_none()
        || (u.path() != "/" && !u.path().is_empty())
        || u.query().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
    {
        return bad();
    }
    Ok(u.origin().ascii_serialization())
}

fn build_upstream_auth(v: &Value, path: &str) -> R<Credential> {
    let a = obj(Some(v), path)?;
    only_keys(a, &["username", "password", "password_file"], path)?;
    let at = format!("{path}.username");
    let username = string(a.get("username").unwrap_or(&Value::Null), &at)?;
    if username.is_empty() {
        return fail(&at, "must not be empty");
    }
    match secret(a, "password", path)? {
        Some(p) if !p.is_empty() => Ok(Credential {
            username,
            password: p,
        }),
        _ => fail(&format!("{path}.password"), "must not be empty"),
    }
}

fn build_direct(v: Option<&Value>, path: &str) -> R<Vec<String>> {
    let items = match v {
        None => return Ok(Vec::new()),
        Some(Value::Array(a)) => a,
        Some(_) => return fail(path, "must be a list of hostnames"),
    };
    let mut out = Vec::new();
    for (i, d) in items.iter().enumerate() {
        let at = format!("{path}[{i}]");
        let p = string(d, &at)?.trim().to_ascii_lowercase();
        let host = p.strip_prefix("*.").unwrap_or(&p);
        if !is_hostname(host) {
            return fail(&at, format!("must be a hostname or *.suffix, got \"{p}\""));
        }
        out.push(p);
    }
    Ok(out)
}

fn build_registry(key: &str, v: &Value) -> R<Registry> {
    let path = format!("registries.\"{key}\"");
    let r = obj(Some(v), &path)?;
    only_keys(r, &["endpoint", "auth", "direct", "cache"], &path)?;
    let canonical = canonical_registry(key).to_string();
    let origin = match r.get("endpoint") {
        Some(e) => build_endpoint(e, &format!("{path}.endpoint"))?,
        None if canonical == "docker.io" => "https://registry-1.docker.io".to_string(),
        None => format!("https://{key}"),
    };
    let auth = match r.get("auth") {
        Some(a) => Some(build_upstream_auth(a, &format!("{path}.auth"))?),
        None => None,
    };
    Ok(Registry {
        key: canonical,
        origin,
        custom_endpoint: r.contains_key("endpoint"),
        auth,
        direct: build_direct(r.get("direct"), &format!("{path}.direct"))?,
        cache: boolean(r.get("cache"), &format!("{path}.cache"))?.unwrap_or(true),
    })
}

fn build_registries(v: Option<&Value>) -> R<(Vec<Arc<Registry>>, bool)> {
    let mut out: Vec<Arc<Registry>> = Vec::new();
    let Some(v) = v.filter(|v| !v.is_null()) else {
        for key in DEFAULT_REGISTRIES {
            out.push(Arc::new(build_registry(key, &Value::Null)?));
        }
        return Ok((out, true));
    };
    for (key, value) in obj(Some(v), "registries")? {
        if !is_registry_key(key) {
            return fail(
                &format!("registries.\"{key}\""),
                "key must be a lower-case host[:port]",
            );
        }
        let reg = build_registry(key, value)?;
        if out.iter().any(|r| r.key == reg.key) {
            return fail(
                &format!("registries.\"{key}\""),
                format!(
                    "same registry as another key ({} are one)",
                    DOCKER_HUB_ALIASES.join(", ")
                ),
            );
        }
        out.push(Arc::new(reg));
    }
    Ok((out, false))
}

fn opt_string(o: &Obj, key: &str, path: &str) -> R<Option<String>> {
    o.get(key).map(|v| string(v, &join(path, key))).transpose()
}

fn build_s3(v: &Value) -> R<S3Settings> {
    let p = "cache.storage.s3";
    let s = obj(Some(v), p)?;
    only_keys(
        s,
        &[
            "endpoint",
            "region",
            "bucket",
            "prefix",
            "force_path_style",
            "access_key",
            "access_key_file",
            "secret_key",
            "secret_key_file",
            "staging_dir",
        ],
        p,
    )?;
    let endpoint = match s.get("endpoint") {
        Some(e) => Some(build_endpoint(e, &format!("{p}.endpoint"))?),
        None => None,
    };
    let region = match opt_string(s, "region", p)? {
        Some(r) if !r.is_empty() => r,
        _ => return fail(&format!("{p}.region"), "is required"),
    };
    let bucket = match opt_string(s, "bucket", p)? {
        Some(b) if !b.is_empty() && !b.contains('/') => b,
        _ => {
            return fail(
                &format!("{p}.bucket"),
                "is required (a bucket name without '/')",
            );
        }
    };
    let prefix = opt_string(s, "prefix", p)?
        .unwrap_or_default()
        .trim_matches('/')
        .to_string();
    let credentials = match (secret(s, "access_key", p)?, secret(s, "secret_key", p)?) {
        (Some(a), Some(k)) if !a.is_empty() && !k.is_empty() => Some((a, k)),
        (None, None) => None,
        _ => {
            return fail(
                p,
                "set both access_key and secret_key (or neither, for credentials from the environment)",
            );
        }
    };
    Ok(S3Settings {
        endpoint,
        region,
        bucket,
        prefix,
        force_path_style: boolean(s.get("force_path_style"), &format!("{p}.force_path_style"))?
            .unwrap_or(false),
        credentials,
        staging_dir: PathBuf::from(
            opt_string(s, "staging_dir", p)?.unwrap_or_else(|| DEFAULT_STAGING_DIR.into()),
        ),
    })
}

fn build_storage(v: Option<&Value>) -> R<StorageSettings> {
    let s = obj(v, "cache.storage")?;
    only_keys(s, &["local", "s3"], "cache.storage")?;
    if s.contains_key("local") && s.contains_key("s3") {
        return fail("cache.storage", "set exactly one of local or s3");
    }
    if let Some(v) = s.get("s3") {
        return Ok(StorageSettings::S3(build_s3(v)?));
    }
    let l = obj(s.get("local"), "cache.storage.local")?;
    only_keys(l, &["dir"], "cache.storage.local")?;
    let dir = match l.get("dir") {
        Some(d) => PathBuf::from(string(d, "cache.storage.local.dir")?),
        None => PathBuf::from(DEFAULT_CACHE_DIR),
    };
    Ok(StorageSettings::Local { dir })
}

fn build_database(v: Option<&Value>) -> R<DatabaseSettings> {
    let d = obj(v, "cache.database")?;
    only_keys(d, &["sqlite", "postgres"], "cache.database")?;
    if d.contains_key("sqlite") && d.contains_key("postgres") {
        return fail("cache.database", "set exactly one of sqlite or postgres");
    }
    if let Some(v) = d.get("postgres") {
        let p = "cache.database.postgres";
        let pg = obj(Some(v), p)?;
        only_keys(pg, &["url", "url_file"], p)?;
        let url = match secret(pg, "url", p)? {
            Some(u) if u.starts_with("postgres://") || u.starts_with("postgresql://") => u,
            Some(_) => {
                return fail(
                    &format!("{p}.url"),
                    "must start with postgres:// or postgresql://",
                );
            }
            None => return fail(&format!("{p}.url"), "is required (or url_file)"),
        };
        return Ok(DatabaseSettings::Postgres { url });
    }
    let q = obj(d.get("sqlite"), "cache.database.sqlite")?;
    only_keys(q, &["path"], "cache.database.sqlite")?;
    let path = match q.get("path") {
        Some(p) => PathBuf::from(string(p, "cache.database.sqlite.path")?),
        None => PathBuf::from(DEFAULT_SQLITE_PATH),
    };
    Ok(DatabaseSettings::Sqlite { path })
}

fn build_cache(v: Option<&Value>) -> R<Option<CacheSettings>> {
    let c = match v {
        Some(Value::Bool(false)) => return Ok(None),
        None | Some(Value::Null) | Some(Value::Bool(true)) => &*EMPTY,
        Some(other) => obj(Some(other), "cache")?,
    };
    only_keys(
        c,
        &["storage", "database", "max_size", "max_age", "zero_copy"],
        "cache",
    )?;
    let size_v = c
        .get("max_size")
        .cloned()
        .unwrap_or_else(|| Value::String(DEFAULT_MAX_SIZE.into()));
    let age_v = c
        .get("max_age")
        .cloned()
        .unwrap_or_else(|| Value::String(DEFAULT_MAX_AGE.into()));
    let text = |v: &Value| match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    Ok(Some(CacheSettings {
        storage: build_storage(c.get("storage"))?,
        database: build_database(c.get("database"))?,
        max_size: parse_size(&size_v, "cache.max_size")?,
        max_age_ms: parse_age(&age_v, "cache.max_age")?,
        max_size_text: text(&size_v),
        max_age_text: text(&age_v),
        zero_copy: boolean(c.get("zero_copy"), "cache.zero_copy")?.unwrap_or(true),
    }))
}

fn build_public_origin(v: Option<&Value>) -> R<Option<String>> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let text = string(v, "public_origin")?;
    let trimmed = text.trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"));
    match rest {
        Some(host) if !host.is_empty() && !host.contains('/') => Ok(Some(trimmed.to_string())),
        _ => fail(
            "public_origin",
            format!("must be an absolute http(s) URL without a path, got \"{text}\""),
        ),
    }
}

fn build_metrics(v: Option<&Value>) -> R<MetricsSettings> {
    let m = match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => &*EMPTY,
        Some(Value::Bool(true)) => {
            let (allow, allow_text) =
                parse_cidrs(&default_cidrs(DEFAULT_METRICS_ALLOW), "metrics.allow")?;
            return Ok(MetricsSettings {
                enabled: true,
                allow,
                allow_text,
            });
        }
        Some(other) => obj(Some(other), "metrics")?,
    };
    only_keys(m, &["enabled", "allow"], "metrics")?;
    let enabled = boolean(m.get("enabled"), "metrics.enabled")?.unwrap_or(false);
    let allow_v = m
        .get("allow")
        .cloned()
        .unwrap_or_else(|| default_cidrs(DEFAULT_METRICS_ALLOW));
    let (allow, allow_text) = parse_cidrs(&allow_v, "metrics.allow")?;
    Ok(MetricsSettings {
        enabled,
        allow,
        allow_text,
    })
}

/// Validate a parsed configuration (also used by tests).
pub fn from_value(raw: &Value, sources: Vec<String>) -> R<Config> {
    let raw = match raw {
        Value::Null => &*EMPTY,
        Value::Object(m) => m,
        _ => return Err(ConfigError("config: top level must be a mapping".into())),
    };
    only_keys(raw, TOP_KEYS, "")?;

    let log_level = match raw.get("log_level") {
        None => Level::Info,
        Some(v) => match Level::parse(&string(v, "log_level")?) {
            Some(l) => l,
            None => {
                return fail(
                    "log_level",
                    format!("must be one of {}", Level::NAMES.join(", ")),
                );
            }
        },
    };

    let trusted_v = raw
        .get("trusted_proxies")
        .cloned()
        .unwrap_or_else(|| default_cidrs(DEFAULT_TRUSTED_PROXIES));
    let (trusted_proxies, trusted_proxies_text) = parse_cidrs(&trusted_v, "trusted_proxies")?;

    let token_secret = secret(raw, "token_secret", "")?;
    if let Some(s) = &token_secret
        && s.chars().count() < MIN_TOKEN_SECRET_LENGTH
    {
        return fail(
            "token_secret",
            format!("must be at least {MIN_TOKEN_SECRET_LENGTH} characters"),
        );
    }

    let token_ttl_text = match raw.get("token_ttl") {
        None => DEFAULT_TOKEN_TTL.to_string(),
        Some(v) => string(v, "token_ttl")?,
    };
    let token_ttl_secs = match parse_duration(&token_ttl_text) {
        Some(s) if (60..=86_400).contains(&s) => s,
        Some(_) => return fail("token_ttl", "must be between 1m and 24h"),
        None => {
            return fail(
                "token_ttl",
                format!("must look like 15m, 2h or 1d, got \"{token_ttl_text}\""),
            );
        }
    };

    let users = build_users(raw.get("users"))?;
    let (registries, registries_from_defaults) = build_registries(raw.get("registries"))?;
    for reg in &registries {
        // With upstream credentials every pull runs as the owner's account,
        // private repositories included: never offer that to anonymous clients (K6).
        if reg.auth.is_some() && users.is_empty() {
            return fail(
                &format!("registries.\"{}\".auth", reg.key),
                "upstream credentials require users (otherwise anyone can pull with them)",
            );
        }
    }

    let listen = match raw.get("listen") {
        None => parse_listen(DEFAULT_LISTEN)?,
        Some(v) => parse_listen(&string(v, "listen")?)?,
    };

    Ok(Config {
        sources,
        listen,
        public_origin: build_public_origin(raw.get("public_origin"))?,
        trusted_proxies,
        trusted_proxies_text,
        log_level,
        token_secret,
        token_ttl_secs,
        token_ttl_text,
        metrics: build_metrics(raw.get("metrics"))?,
        users,
        registries,
        registries_from_defaults,
        cache: build_cache(raw.get("cache"))?,
    })
}

// ---------------------------------------------------------------------------
// Sources

/// Parse YAML text into a generic value.
pub fn parse_yaml(text: &str) -> Result<Value, String> {
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_saphyr::from_str::<Value>(text).map_err(|e| e.to_string())
}

fn read_file(path: &str) -> R<Obj> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ConfigError(format!("config: cannot read {path}: {e}")))?;
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let doc = match ext.as_str() {
        "json" => serde_json::from_str::<Value>(&text).map_err(|e| e.to_string()),
        "yaml" | "yml" => parse_yaml(&text),
        _ => Err(format!(
            "unsupported extension \"{ext}\" (use .yaml, .yml or .json)"
        )),
    }
    .map_err(|e| ConfigError(format!("config: {path}: {e}")))?;
    match doc {
        Value::Null => Ok(Map::new()),
        Value::Object(m) => Ok(m),
        _ => Err(ConfigError(format!(
            "config: {path}: top level must be a mapping"
        ))),
    }
}

/// Config file paths: `--config` values, else `SAILFISH_CONFIG` (`:`-separated).
pub fn config_paths(cli: &[String], env: Option<&str>) -> Vec<String> {
    if !cli.is_empty() {
        return cli.to_vec();
    }
    env.unwrap_or("")
        .split(':')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Load and merge the files (later files replace top-level keys), then validate.
pub fn load(paths: &[String]) -> R<Config> {
    let mut merged = Map::new();
    for p in paths {
        for (k, v) in read_file(p)? {
            merged.insert(k, v);
        }
    }
    let sources = if paths.is_empty() {
        vec!["built-in defaults".to_string()]
    } else {
        paths.to_vec()
    };
    from_value(&Value::Object(merged), sources)
}

/// Inputs of the legacy service (K10). The authorization-related ones refuse
/// to start: silently ignoring them could turn a protected accelerator into an
/// open one. `HOST`/`PORT` only produce a warning.
pub fn check_legacy_env(get: impl Fn(&str) -> Option<String>) -> R<Vec<String>> {
    for k in [
        "AUTH_MODE",
        "AUTH_CREDENTIALS_FILE",
        "AUTH_SECRET_FILE",
        "PUBLIC_ORIGIN",
        "CONFIG_FILE",
    ] {
        if get(k).is_some() {
            return Err(ConfigError(format!(
                "{k} is no longer read: put the setting in the config file and unset {k}"
            )));
        }
    }
    Ok(["HOST", "PORT"]
        .into_iter()
        .filter(|k| get(k).is_some())
        .map(|k| format!("{k} is no longer read; use `listen` in the config file"))
        .collect())
}
