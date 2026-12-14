//! Test harness: a fake upstream registry (and CDN) on loopback that records
//! every request, and helpers to run sailfish against it. No test touches the
//! internet.
//!
//! Fake schemes:
//! - `Bearer`: `/v2` needs a token from `<url>/token` (anonymous → `anon`,
//!   valid Basic → `user:<name>`); repositories under `private/` need a user token.
//! - `Basic`: every `/v2` request needs valid Basic credentials.
//! - `None`: no authorization at all.
#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use bytes::Bytes;
use http::{HeaderMap, Request, Response};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use sailfish::app::{App, AppOptions};
use sailfish::config::{self, Config};
use sailfish::log::{Level, Logger};

type FBody = UnsyncBoxBody<Bytes, Infallible>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Plain,
    /// Body in four chunks, `slow_ms` apart.
    Slow,
    /// 307 to a relative `/cdn/<digest>`.
    Redirect,
    /// 307 to `http://localhost:<port>/cdn/<digest>` (another host).
    RedirectAbs,
    /// 307 to `https://cdn.direct.test/<digest>`.
    Direct,
    /// 307 to itself, forever.
    Loop,
    /// Serves the bytes with the last one changed.
    Corrupt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Bearer,
    Basic,
    None,
}

#[derive(Clone, Debug)]
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HeaderMap,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

pub struct FakeState {
    scheme: Scheme,
    users: HashMap<String, String>,
    requests: Mutex<Vec<Recorded>>,
    blobs: Mutex<HashMap<String, (Bytes, Mode)>>,
    manifests: Mutex<HashMap<String, (Bytes, String)>>,
    token_ttl: Mutex<u64>,
    slow_ms: Mutex<u64>,
    port: Mutex<u16>,
}

pub struct Fake {
    pub url: String,
    pub port: u16,
    st: Arc<FakeState>,
}

pub fn bytes(n: usize, seed: u32) -> Vec<u8> {
    (0..n as u32)
        .map(|i| ((i.wrapping_mul(seed) + 3) % 251) as u8)
        .collect()
}

pub fn sha256(b: &[u8]) -> String {
    sailfish::cache::sha256_digest(b)
}

fn full(b: impl Into<Bytes>) -> FBody {
    Full::new(b.into()).boxed_unsync()
}

fn resp(status: u16, headers: &[(&str, &str)], body: FBody) -> Response<FBody> {
    let mut r = Response::builder().status(status);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.body(body).unwrap()
}

pub struct Image {
    pub index: String,
    /// linux/amd64, linux/arm64
    pub manifests: Vec<String>,
    pub config: String,
    /// amd64 layers, then the arm64 layer
    pub layers: Vec<String>,
}

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";

impl Fake {
    pub async fn start(scheme: Scheme, users: &[(&str, &str)]) -> Fake {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let st = Arc::new(FakeState {
            scheme,
            users: users
                .iter()
                .map(|(u, p)| (u.to_string(), p.to_string()))
                .collect(),
            requests: Mutex::new(Vec::new()),
            blobs: Mutex::new(HashMap::new()),
            manifests: Mutex::new(HashMap::new()),
            token_ttl: Mutex::new(300),
            slow_ms: Mutex::new(150),
            port: Mutex::new(port),
        });
        let s = st.clone();
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = l.accept().await else {
                    continue;
                };
                let s = s.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| {
                        let s = s.clone();
                        async move { Ok::<_, Infallible>(handle(&s, req)) }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Fake {
            url: format!("http://127.0.0.1:{port}"),
            port,
            st,
        }
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.st.requests.lock().unwrap().clone()
    }

    pub fn clear(&self) {
        self.st.requests.lock().unwrap().clear();
    }

    /// Requests whose path contains `part` (and with that method, when given).
    pub fn count(&self, method: Option<&str>, part: &str) -> usize {
        self.requests()
            .iter()
            .filter(|r| r.path.contains(part) && method.is_none_or(|m| r.method == m))
            .count()
    }

    pub fn set_token_ttl(&self, t: u64) {
        *self.st.token_ttl.lock().unwrap() = t;
    }

    pub fn set_slow_ms(&self, t: u64) {
        *self.st.slow_ms.lock().unwrap() = t;
    }

    pub fn add_blob(&self, data: &[u8], mode: Mode) -> String {
        let d = sha256(data);
        self.st
            .blobs
            .lock()
            .unwrap()
            .insert(d.clone(), (Bytes::copy_from_slice(data), mode));
        d
    }

    pub fn set_mode(&self, digest: &str, mode: Mode) {
        if let Some(b) = self.st.blobs.lock().unwrap().get_mut(digest) {
            b.1 = mode;
        }
    }

    /// Store a manifest under its digest and, when given, `name:tag`.
    pub fn add_manifest(
        &self,
        name: &str,
        tag: Option<&str>,
        doc: &Value,
        media_type: &str,
    ) -> String {
        let b = Bytes::from(serde_json::to_vec(doc).unwrap());
        let d = sha256(&b);
        let mut m = self.st.manifests.lock().unwrap();
        m.insert(d.clone(), (b.clone(), media_type.to_string()));
        if let Some(t) = tag {
            m.insert(format!("{name}:{t}"), (b, media_type.to_string()));
        }
        d
    }

    /// A two-platform image (index with linux/amd64, linux/arm64 and an attestation).
    pub fn add_image(&self, name: &str, tag: &str) -> Image {
        let cfg = bytes(300, 3);
        let l1 = bytes(100_000, 5);
        let l2 = bytes(5_000, 11);
        let l3 = bytes(7_000, 13);
        let (c, d1, d2, d3) = (
            self.add_blob(&cfg, Mode::Plain),
            self.add_blob(&l1, Mode::Plain),
            self.add_blob(&l2, Mode::Plain),
            self.add_blob(&l3, Mode::Plain),
        );
        let desc = |d: &str, n: usize| json!({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": d, "size": n});
        let manifest = |layers: Vec<Value>| {
            json!({"schemaVersion": 2, "mediaType": OCI_MANIFEST,
                   "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": c, "size": cfg.len()},
                   "layers": layers})
        };
        let m1 = self.add_manifest(
            name,
            None,
            &manifest(vec![desc(&d1, l1.len()), desc(&d2, l2.len())]),
            OCI_MANIFEST,
        );
        let m2 = self.add_manifest(
            name,
            None,
            &manifest(vec![desc(&d3, l3.len())]),
            OCI_MANIFEST,
        );
        let att = self.add_manifest(
            name,
            None,
            &json!({"schemaVersion": 2, "layers": []}),
            OCI_MANIFEST,
        );
        let index = json!({"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": [
            {"mediaType": OCI_MANIFEST, "digest": m1, "size": 1, "platform": {"os": "linux", "architecture": "amd64"}},
            {"mediaType": OCI_MANIFEST, "digest": m2, "size": 1, "platform": {"os": "linux", "architecture": "arm64"}},
            {"mediaType": OCI_MANIFEST, "digest": att, "size": 1, "platform": {"os": "unknown", "architecture": "unknown"},
             "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}
        ]});
        let idx = self.add_manifest(name, Some(tag), &index, OCI_INDEX);
        Image {
            index: idx,
            manifests: vec![m1, m2],
            config: c,
            layers: vec![d1, d2, d3],
        }
    }
}

fn basic_user(st: &FakeState, h: &str) -> Option<String> {
    let enc = h.strip_prefix("Basic ")?;
    let dec =
        String::from_utf8(base64::engine::general_purpose::STANDARD.decode(enc).ok()?).ok()?;
    let (u, p) = dec.split_once(':')?;
    (st.users.get(u).map(String::as_str) == Some(p)).then(|| u.to_string())
}

fn granted(st: &FakeState, h: &HeaderMap, name: &str) -> bool {
    let a = h
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    match st.scheme {
        Scheme::None => true,
        Scheme::Basic => basic_user(st, a).is_some(),
        Scheme::Bearer if name.starts_with("private/") => a.starts_with("Bearer user:"),
        Scheme::Bearer => a == "Bearer anon" || a.starts_with("Bearer user:"),
    }
}

fn unauthorized(st: &FakeState) -> Response<FBody> {
    let port = *st.port.lock().unwrap();
    let ch = match st.scheme {
        Scheme::Bearer => {
            format!("Bearer realm=\"http://127.0.0.1:{port}/token\",service=\"fake\"")
        }
        _ => "Basic realm=\"fake\"".to_string(),
    };
    resp(
        401,
        &[
            ("www-authenticate", &ch),
            ("content-type", "application/json"),
        ],
        full(r#"{"errors":[{"code":"UNAUTHORIZED"}]}"#),
    )
}

fn serve_bytes(h: &HeaderMap, data: &Bytes, head: bool) -> Response<FBody> {
    let base = [
        ("content-type", "application/octet-stream"),
        ("set-cookie", "tracking=1"),
        ("x-upstream", "yes"),
    ];
    if let Some(r) = h
        .get("range")
        .and_then(|v| v.to_str().ok())
        .and_then(|r| r.strip_prefix("bytes="))
    {
        let (a, b) = r.split_once('-').unwrap();
        let start: usize = a.parse().unwrap();
        let end: usize = if b.is_empty() {
            data.len() - 1
        } else {
            b.parse().unwrap()
        };
        let cr = format!("bytes {start}-{end}/{}", data.len());
        let mut hs = base.to_vec();
        hs.push(("content-range", &cr));
        return resp(206, &hs, full(data.slice(start..=end)));
    }
    let len = data.len().to_string();
    let mut hs = base.to_vec();
    hs.push(("content-length", &len));
    resp(
        200,
        &hs,
        if head {
            full(Bytes::new())
        } else {
            full(data.clone())
        },
    )
}

fn slow(data: Bytes, ms: u64) -> Response<FBody> {
    let step = data.len().div_ceil(4).max(1);
    let len = data.len().to_string();
    let s = futures::stream::unfold(0usize, move |pos| {
        let data = data.clone();
        async move {
            if pos >= data.len() {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(ms)).await;
            let end = (pos + step).min(data.len());
            Some((Ok::<_, Infallible>(Frame::data(data.slice(pos..end))), end))
        }
    });
    resp(
        200,
        &[
            ("content-type", "application/octet-stream"),
            ("content-length", &len),
        ],
        StreamBody::new(s).boxed_unsync(),
    )
}

fn handle(st: &FakeState, req: Request<Incoming>) -> Response<FBody> {
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let method = req.method().as_str().to_string();
    let h = req.headers().clone();
    st.requests.lock().unwrap().push(Recorded {
        method: method.clone(),
        path: path.clone(),
        query: query.clone(),
        headers: h.clone(),
    });
    let head = method == "HEAD";
    let port = *st.port.lock().unwrap();

    if path == "/token" {
        let a = h.get("authorization").and_then(|v| v.to_str().ok());
        let token = match a {
            Some(a) => match basic_user(st, a) {
                Some(u) => format!("user:{u}"),
                None => return resp(401, &[], full("bad credentials")),
            },
            None => "anon".to_string(),
        };
        let ttl = *st.token_ttl.lock().unwrap();
        return resp(
            200,
            &[("content-type", "application/json")],
            full(json!({"token": token, "expires_in": ttl}).to_string()),
        );
    }
    if let Some(d) = path.strip_prefix("/cdn/") {
        let blobs = st.blobs.lock().unwrap();
        return match blobs.get(d) {
            Some((b, _)) => serve_bytes(&h, b, head),
            None => resp(404, &[], full("")),
        };
    }
    let Some(rest) = path.strip_prefix("/v2/") else {
        return resp(404, &[], full("not found"));
    };
    if let Some(name) = rest.strip_suffix("/tags/list") {
        if !granted(st, &h, name) {
            return unauthorized(st);
        }
        return resp(
            200,
            &[("content-type", "application/json")],
            full(json!({"name": name, "tags": ["latest", "1"]}).to_string()),
        );
    }
    let Some((head_part, last)) = rest.rsplit_once('/') else {
        return resp(404, &[], full(""));
    };
    let Some((name, kind)) = head_part.rsplit_once('/') else {
        return resp(404, &[], full(""));
    };
    if !granted(st, &h, name) {
        return unauthorized(st);
    }
    match kind {
        "manifests" => {
            let m = st.manifests.lock().unwrap();
            let key = if last.contains(':') {
                last.to_string()
            } else {
                format!("{name}:{last}")
            };
            match m.get(&key) {
                Some((b, t)) => {
                    let d = sha256(b);
                    let len = b.len().to_string();
                    resp(
                        200,
                        &[
                            ("content-type", t),
                            ("docker-content-digest", &d),
                            ("content-length", &len),
                        ],
                        if head {
                            full(Bytes::new())
                        } else {
                            full(b.clone())
                        },
                    )
                }
                None => resp(
                    404,
                    &[("content-type", "application/json")],
                    full(r#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#),
                ),
            }
        }
        "blobs" => {
            let Some((b, mode)) = st.blobs.lock().unwrap().get(last).cloned() else {
                return resp(404, &[], full(r#"{"errors":[{"code":"BLOB_UNKNOWN"}]}"#));
            };
            match mode {
                Mode::Plain => serve_bytes(&h, &b, head),
                Mode::Slow if !head && !h.contains_key("range") => {
                    slow(b, *st.slow_ms.lock().unwrap())
                }
                Mode::Slow => serve_bytes(&h, &b, head),
                Mode::Corrupt => {
                    let mut v = b.to_vec();
                    let n = v.len();
                    v[n - 1] ^= 0xff;
                    serve_bytes(&h, &Bytes::from(v), head)
                }
                Mode::Redirect => resp(307, &[("location", &format!("/cdn/{last}"))], full("")),
                Mode::RedirectAbs => resp(
                    307,
                    &[("location", &format!("http://localhost:{port}/cdn/{last}"))],
                    full(""),
                ),
                Mode::Direct => resp(
                    307,
                    &[("location", &format!("https://cdn.direct.test/{last}"))],
                    full(""),
                ),
                Mode::Loop => resp(307, &[("location", &path)], full("")),
            }
        }
        _ => resp(404, &[], full("")),
    }
}

// ---------------------------------------------------------------------------
// sailfish under test

pub struct Sf {
    pub url: String,
    pub port: u16,
    pub app: Arc<App>,
    pub log: Arc<Logger>,
    pub dir: tempfile::TempDir,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

/// S3 under test: `SAILFISH_TEST_S3=http://<access>:<secret>@host:port/<bucket>`.
/// Each call gets its own key prefix inside the bucket.
pub fn test_s3(staging: &str) -> Option<Value> {
    let raw = std::env::var("SAILFISH_TEST_S3")
        .ok()
        .filter(|s| !s.is_empty())?;
    let u = reqwest::Url::parse(&raw)
        .expect("SAILFISH_TEST_S3 must be http://key:secret@host:port/bucket");
    let bucket = u.path().trim_matches('/').to_string();
    let n: u64 = rand::random();
    Some(json!({"s3": {
        "endpoint": format!("{}://{}:{}", u.scheme(), u.host_str().unwrap(), u.port_or_known_default().unwrap()),
        "region": "us-east-1",
        "bucket": bucket,
        "prefix": format!("test-{n:016x}"),
        "force_path_style": true,
        "access_key": u.username(),
        "secret_key": u.password().unwrap_or(""),
        "staging_dir": staging,
    }}))
}

/// PostgreSQL under test: `SAILFISH_TEST_POSTGRES_URL`. Each call gets a fresh
/// schema, selected through the connection's search_path.
pub fn test_postgres() -> Option<Value> {
    let url = std::env::var("SAILFISH_TEST_POSTGRES_URL")
        .ok()
        .filter(|s| !s.is_empty())?;
    let n: u64 = rand::random();
    let schema = format!("t_{n:016x}");
    let (u, sch) = (url.clone(), schema.clone());
    // Callers may be inside a runtime already; a thread of its own can block.
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            use sqlx::Connection;
            let mut c = sqlx::PgConnection::connect(&u)
                .await
                .expect("SAILFISH_TEST_POSTGRES_URL reachable");
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {sch}")))
                .execute(&mut c)
                .await
                .unwrap();
        });
    })
    .join()
    .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    Some(json!({"postgres": {"url": format!("{url}{sep}options=-c%20search_path%3D{schema}")}}))
}

/// Which backends the tests run against, for skip messages.
pub fn backends() -> String {
    let s = if std::env::var("SAILFISH_TEST_S3").is_ok_and(|v| !v.is_empty()) {
        "s3"
    } else {
        "local"
    };
    let d = if std::env::var("SAILFISH_TEST_POSTGRES_URL").is_ok_and(|v| !v.is_empty()) {
        "postgres"
    } else {
        "sqlite"
    };
    format!("{s}+{d}")
}

/// Parse `yaml`, replace `{dir}` with `dir`, and point the cache at the
/// backends under test (local + SQLite in `dir` unless SAILFISH_TEST_S3 /
/// SAILFISH_TEST_POSTGRES_URL are set), unless the YAML names its own.
pub fn config_in(yaml: &str, dir: &Path) -> Config {
    let d = dir.display().to_string();
    let text = yaml.replace("{dir}", &d);
    let mut v = config::parse_yaml(&text).unwrap();
    if v.is_null() {
        v = json!({});
    }
    let m = v.as_object_mut().expect("mapping");
    let cache = m.entry("cache").or_insert_with(|| json!({}));
    if let Some(c) = cache.as_object_mut() {
        if !c.contains_key("storage") {
            let s = test_s3(&format!("{d}/staging"))
                .unwrap_or_else(|| json!({"local": {"dir": format!("{d}/blobs")}}));
            c.insert("storage".into(), s);
        }
        if !c.contains_key("database") {
            let db = test_postgres()
                .unwrap_or_else(|| json!({"sqlite": {"path": format!("{d}/cache.db")}}));
            c.insert("database".into(), db);
        }
    }
    config::from_value(&v, vec!["test".into()]).unwrap()
}

pub async fn start(yaml: &str) -> Sf {
    start_with(yaml, tempfile::tempdir().unwrap(), false).await
}

pub async fn start_with(yaml: &str, dir: tempfile::TempDir, zero_copy_everywhere: bool) -> Sf {
    let cfg = config_in(yaml, dir.path());
    start_cfg(
        cfg,
        dir,
        zero_copy_everywhere,
        sailfish::server::HEADER_READ_TIMEOUT,
    )
    .await
}

pub async fn start_cfg(
    cfg: Config,
    dir: tempfile::TempDir,
    zc: bool,
    header_timeout: Duration,
) -> Sf {
    let log = Arc::new(Logger::capturing(Level::Info));
    let app = App::new(
        cfg,
        AppOptions {
            log: log.clone(),
            maintenance: true,
            zero_copy_everywhere: zc,
        },
    )
    .await
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = oneshot::channel::<()>();
    let a = app.clone();
    let task = tokio::spawn(async move {
        sailfish::server::serve_with(
            l,
            a,
            async move {
                let _ = rx.await;
            },
            header_timeout,
        )
        .await;
    });
    Sf {
        url: format!("http://127.0.0.1:{port}"),
        port,
        app,
        log,
        dir,
        stop: Some(tx),
        task: Some(task),
    }
}

impl Sf {
    /// Stop accepting and drain in-flight requests (T3).
    pub fn signal_stop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }

    pub async fn stop(mut self) {
        self.signal_stop();
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }

    pub fn lines(&self) -> Vec<String> {
        self.log.lines()
    }

    pub fn access(&self) -> Vec<String> {
        self.lines()
            .into_iter()
            .filter(|l| l.starts_with("access "))
            .collect()
    }

    /// The last access line whose path contains `part`.
    pub fn access_for(&self, part: &str) -> String {
        self.access()
            .into_iter()
            .rev()
            .find(|l| l.contains(part))
            .unwrap_or_else(|| panic!("no access line for {part}"))
    }

    pub fn u(&self, path: &str) -> String {
        format!("{}{path}", self.url)
    }
}

pub fn client() -> reqwest::Client {
    sailfish::init_crypto();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

/// A client token for `user`/`pass` from sailfish's token endpoint.
pub async fn token(sf: &Sf, user: &str, pass: &str) -> String {
    let r = client()
        .get(sf.u("/auth/token"))
        .basic_auth(user, Some(pass))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: Value = serde_json::from_slice(&r.bytes().await.unwrap()).unwrap();
    v["token"].as_str().unwrap().to_string()
}

/// GET with an optional bearer token; returns status, headers and body.
pub async fn get(url: &str, bearer: Option<&str>) -> (u16, HeaderMap, Bytes) {
    let mut r = client().get(url);
    if let Some(t) = bearer {
        r = r.bearer_auth(t);
    }
    let res = r.send().await.unwrap();
    let status = res.status().as_u16();
    let headers = res.headers().clone();
    (status, headers, res.bytes().await.unwrap())
}

pub fn hv<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

/// A sailfish config for one registry (`docker.io` unless `key` says otherwise) at the fake.
pub fn registry_yaml(key: &str, fake: &Fake, extra: &str) -> String {
    format!(
        "registries:\n  {key}:\n    endpoint: \"{}\"\n{extra}",
        fake.url
    )
}

pub const USERS: &str = "users:\n  - {username: node, password: \"node-password\"}\n";

/// `registries:` with each key pointing at the fake.
pub fn regs(fake: &Fake, keys: &[&str]) -> String {
    let mut s = "registries:\n".to_string();
    for k in keys {
        s.push_str(&format!("  {k}: {{endpoint: \"{}\"}}\n", fake.url));
    }
    s
}

pub fn cache(sf: &Sf) -> &Arc<sailfish::cache::Cache> {
    sf.app.cache.as_ref().expect("cache on")
}

/// Wait until every download of `sf` has been committed or dropped.
pub async fn drain(sf: &Sf) {
    cache(sf).drain().await;
}

pub fn blob_url(sf: &Sf, name: &str, digest: &str, ns: &str) -> String {
    sf.u(&format!("/v2/{name}/blobs/{digest}?ns={ns}"))
}

pub fn json(b: &[u8]) -> Value {
    serde_json::from_slice(b).unwrap()
}

/// A CLI terminal for tests.
#[derive(Default)]
pub struct TestIo {
    pub out: Vec<String>,
    pub err: Vec<String>,
    pub interactive: bool,
    pub answer: String,
}

impl sailfish::cache::cli::CliIo for TestIo {
    fn out(&mut self, line: &str) {
        self.out.push(line.to_string());
    }
    fn err(&mut self, line: &str) {
        self.err.push(line.to_string());
    }
    fn interactive(&self) -> bool {
        self.interactive
    }
    fn ask(&mut self, question: &str) -> String {
        self.out.push(question.to_string());
        self.answer.clone()
    }
}

impl TestIo {
    pub fn text(&self) -> String {
        self.out.join("\n")
    }
}

pub fn local(sf: &Sf) -> bool {
    cache(sf).store.is_local()
}

pub async fn obj_exists(sf: &Sf, digest: &str) -> bool {
    cache(sf).store.exists(digest).await.unwrap()
}

/// Delete an object behind sailfish's back (the row stays).
pub async fn obj_delete(sf: &Sf, digest: &str) {
    cache(sf).store.remove(digest).await.unwrap()
}

pub async fn obj_bytes(sf: &Sf, digest: &str) -> Vec<u8> {
    cache(sf)
        .store
        .read_all(digest)
        .await
        .unwrap()
        .expect("object present")
        .to_vec()
}
