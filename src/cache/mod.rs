//! Blob cache on local storage + SQLite (SPEC C1–C10, E1–E6).
//!
//! - Blobs, and manifests requested by digest (C10), content-addressed and
//!   shared by every registry and repository; only sha256 digests.
//! - A hit is served from disk without contacting the upstream (C2, D4); on
//!   Linux large hits go out with sendfile (Z, zerocopy.rs).
//! - A miss (GET without Range) is downloaded once per digest (C6): the
//!   download goes to a staging file while SHA-256 is computed, and every
//!   client asking for that digest — the first one included — streams from
//!   the staging file as it grows. The download is a task of its own, so it
//!   continues when the clients leave.
//! - The object is committed (renamed into place, then recorded) only if the
//!   upstream answered 200, the digest matches and the length matches
//!   `Content-Length` (C4). Nothing unverified is ever served from disk.

pub mod cli;
pub mod db;
pub mod pull;
pub mod store;
pub mod zerocopy;

use std::collections::HashMap;
use std::fs::File;
use std::future::Future;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::Response;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_util::task::TaskTracker;

use crate::config::{CacheSettings, DatabaseSettings, Registry, StorageSettings};
use crate::log::Logger;
use crate::metrics::{Gauge, Metrics, labels};
use crate::upstream::UpstreamError;
use crate::util::{API_VERSION, Body, BoxError, empty, full, header_str, now_ms, response};
use db::{Db, StatRow};
use store::{Opened, Store};
use zerocopy::Regions;

const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// Manifests are small; anything bigger is relayed but not cached (C10).
pub const MAX_MANIFEST_BYTES: usize = 4 << 20;
const ORPHAN_GRACE_MS: i64 = 3_600_000;
const READ_CHUNK: u64 = 256 * 1024;
const LRU_TARGET: f64 = 0.9;
/// Smallest body sent with sendfile (Z1).
pub const ZERO_COPY_MIN: u64 = 64 * 1024;

pub type Outcome = &'static str;

/// What the cache answered with, for the access log and the counters.
pub struct Served {
    pub res: Response<Body>,
    pub outcome: Option<Outcome>,
    /// `sendfile` / `copy` for a blob body sent from the cache (Z4).
    pub send: Option<&'static str>,
}

impl Served {
    fn plain(res: Response<Body>, outcome: Option<Outcome>) -> Served {
        Served {
            res,
            outcome,
            send: None,
        }
    }
}

#[derive(Clone, Debug)]
enum Start {
    Stream {
        content_type: String,
        size: Option<u64>,
    },
    Other,
}

#[derive(Clone, Debug, Default)]
struct Progress {
    start: Option<Start>,
    written: u64,
    done: bool,
    error: Option<String>,
}

struct Flight {
    tx: watch::Sender<Progress>,
    /// Read handle on the staging file, opened before anyone streams from it,
    /// so it stays valid after the commit renames the file.
    file: OnceLock<Arc<File>>,
}

pub struct Cache {
    settings: RwLock<CacheSettings>,
    pub db: Db,
    pub store: Store,
    flights: Mutex<HashMap<String, Arc<Flight>>>,
    recently_served: Mutex<HashMap<String, Instant>>,
    last_touch: Mutex<HashMap<String, Instant>>,
    pending_stats: Mutex<HashMap<(String, String), (i64, i64)>>,
    evicting: AtomicBool,
    orphan_grace: Mutex<i64>,
    serve_grace: Mutex<Duration>,
    tasks: TaskTracker,
    log: Arc<Logger>,
    metrics: Arc<Metrics>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

/// A single `bytes=` range as (start, end inclusive). Several ranges or an
/// unparsable header mean "send everything" (None), as RFC 9110 allows (C2).
#[derive(Debug, PartialEq, Eq)]
pub enum RangeSpec {
    Full,
    Part(u64, u64),
    Unsatisfiable,
}

pub fn parse_range(header: Option<&str>, size: u64) -> RangeSpec {
    let Some(spec) = header.and_then(|h| h.trim().strip_prefix("bytes=")) else {
        return RangeSpec::Full;
    };
    let Some((a, b)) = spec.split_once('-') else {
        return RangeSpec::Full;
    };
    let num = |s: &str| {
        (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
            .then(|| s.parse::<u64>().ok())
            .flatten()
    };
    match (a.is_empty(), b.is_empty()) {
        (true, true) => RangeSpec::Full,
        (true, false) => match num(b) {
            None => RangeSpec::Full,
            Some(0) => RangeSpec::Unsatisfiable,
            Some(_) if size == 0 => RangeSpec::Unsatisfiable,
            Some(n) => RangeSpec::Part(size.saturating_sub(n), size - 1),
        },
        (false, _) => {
            let Some(start) = num(a) else {
                return RangeSpec::Full;
            };
            let end = if b.is_empty() {
                size.saturating_sub(1)
            } else {
                match num(b) {
                    Some(e) if e >= start => e.min(size.saturating_sub(1)),
                    _ => return RangeSpec::Full,
                }
            };
            if start >= size {
                RangeSpec::Unsatisfiable
            } else {
                RangeSpec::Part(start, end)
            }
        }
    }
}

fn err_box(msg: impl Into<String>) -> BoxError {
    Box::new(io::Error::other(msg.into()))
}

/// `len` bytes of `file` from `start`, read in chunks off the async threads.
pub fn file_body(file: Arc<File>, start: u64, len: u64) -> Body {
    let s = futures::stream::unfold((start, start + len, file), |(pos, end, file)| async move {
        if pos >= end {
            return None;
        }
        let want = (end - pos).min(READ_CHUNK) as usize;
        let f = file.clone();
        let r = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; want];
            let n = f.read_at(&mut buf, pos)?;
            buf.truncate(n);
            Ok::<_, io::Error>(buf)
        })
        .await;
        match r {
            Ok(Ok(buf)) if !buf.is_empty() => {
                let n = buf.len() as u64;
                Some((Ok(Frame::data(Bytes::from(buf))), (pos + n, end, file)))
            }
            Ok(Ok(_)) => Some((Err(err_box("cached file ended early")), (end, end, file))),
            Ok(Err(e)) => Some((Err(Box::new(e) as BoxError), (end, end, file))),
            Err(e) => Some((Err(err_box(e.to_string())), (end, end, file))),
        }
    });
    StreamBody::new(s).boxed_unsync()
}

/// A body that follows the staging file as the download writes it. Ends when
/// the download completes and fails with it (the client sees a broken
/// connection and retries); it never blocks the download.
fn staging_body(file: Arc<File>, rx: watch::Receiver<Progress>) -> Body {
    let s = futures::stream::unfold(
        (0u64, rx, file, false),
        |(pos, mut rx, file, ended)| async move {
            if ended {
                return None;
            }
            loop {
                let (written, done, error) = {
                    let p = rx.borrow_and_update();
                    (p.written, p.done, p.error.clone())
                };
                if pos < written {
                    let want = (written - pos).min(READ_CHUNK) as usize;
                    let f = file.clone();
                    let r = tokio::task::spawn_blocking(move || {
                        let mut buf = vec![0u8; want];
                        let n = f.read_at(&mut buf, pos)?;
                        buf.truncate(n);
                        Ok::<_, io::Error>(buf)
                    })
                    .await;
                    return match r {
                        Ok(Ok(buf)) if !buf.is_empty() => {
                            let n = buf.len() as u64;
                            Some((
                                Ok(Frame::data(Bytes::from(buf))),
                                (pos + n, rx, file, false),
                            ))
                        }
                        Ok(Ok(_)) => Some((
                            Err(err_box("staging file shorter than recorded")),
                            (pos, rx, file, true),
                        )),
                        Ok(Err(e)) => Some((Err(Box::new(e) as BoxError), (pos, rx, file, true))),
                        Err(e) => Some((Err(err_box(e.to_string())), (pos, rx, file, true))),
                    };
                }
                if done {
                    return error.map(|e| (Err(err_box(e)), (pos, rx, file, true)));
                }
                if rx.changed().await.is_err() {
                    let (done, written) = {
                        let p = rx.borrow();
                        (p.done, p.written)
                    };
                    if !done && pos >= written {
                        return Some((Err(err_box("download aborted")), (pos, rx, file, true)));
                    }
                }
            }
        },
    );
    StreamBody::new(s).boxed_unsync()
}

impl Cache {
    /// Open the cache. `maintenance` (the server) clears staging leftovers
    /// (C7); the CLI opens without touching what a running server may use.
    /// The error names the keys to fix (K11).
    pub async fn open(
        settings: CacheSettings,
        maintenance: bool,
        log: Arc<Logger>,
        metrics: Arc<Metrics>,
    ) -> Result<Arc<Cache>, String> {
        let what = settings.describe();
        let hint = match (&settings.storage, &settings.database) {
            (StorageSettings::Local { .. }, DatabaseSettings::Sqlite { .. }) => {
                "Point cache.storage.local.dir and cache.database.sqlite.path at a writable directory, or set cache: false"
            }
            _ => "Check cache.storage and cache.database, or set cache: false",
        };
        let fail = |e: String| format!("config: cache ({what}): {e}. {hint}");
        let store = Store::new(&settings.storage).map_err(&fail)?;
        let r = if maintenance {
            store.init().await
        } else {
            store.prepare().await
        };
        r.map_err(&fail)?;
        if let DatabaseSettings::Sqlite { path } = &settings.database
            && let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| fail(e.to_string()))?;
        }
        let db = Db::open(&settings.database)
            .await
            .map_err(|e| fail(e.to_string()))?;
        Ok(Arc::new(Cache {
            settings: RwLock::new(settings),
            db,
            store,
            flights: Mutex::new(HashMap::new()),
            recently_served: Mutex::new(HashMap::new()),
            last_touch: Mutex::new(HashMap::new()),
            pending_stats: Mutex::new(HashMap::new()),
            evicting: AtomicBool::new(false),
            orphan_grace: Mutex::new(ORPHAN_GRACE_MS),
            serve_grace: Mutex::new(Duration::from_secs(600)),
            tasks: TaskTracker::new(),
            log,
            metrics,
        }))
    }

    pub fn settings(&self) -> CacheSettings {
        self.settings.read().unwrap().clone()
    }

    /// Apply reloaded settings (K13). Returns why they were not applied.
    pub fn update_settings(self: &Arc<Self>, next: &CacheSettings) -> Option<String> {
        {
            let cur = self.settings.read().unwrap();
            if next.storage != cur.storage || next.database != cur.database {
                return Some("a different cache directory or database needs a restart".into());
            }
        }
        *self.settings.write().unwrap() = next.clone();
        let me = self.clone();
        tokio::spawn(async move { me.sweep().await });
        None
    }

    /// Test hook: shorten the E6 grace period.
    pub fn set_serve_grace(&self, d: Duration) {
        *self.serve_grace.lock().unwrap() = d;
    }

    /// Wait until every download of this process has been committed or dropped.
    pub async fn drain(&self) {
        self.tasks.close();
        self.tasks.wait().await;
        self.tasks.reopen();
    }

    pub async fn close(&self) {
        self.flush_stats().await;
        self.db.close().await;
    }

    pub async fn ready(&self) -> bool {
        self.db.ping().await.is_ok()
    }

    pub fn downloads_in_progress(&self) -> usize {
        self.flights.lock().unwrap().len()
    }

    // -----------------------------------------------------------------------
    // Counters

    /// Count a request answered through the cache (`cache stats`, /metrics).
    pub fn record(&self, kind: &str, outcome: &str, bytes: u64) {
        let l = [("kind", kind), ("outcome", outcome)];
        self.metrics.inc(
            "cache_requests_total",
            "Requests answered through the cache, by kind and outcome.",
            &l,
            1.0,
        );
        self.metrics.inc(
            "cache_response_bytes_total",
            "Bytes sent for requests answered through the cache.",
            &l,
            bytes as f64,
        );
        let mut p = self.pending_stats.lock().unwrap();
        let e = p
            .entry((kind.to_string(), outcome.to_string()))
            .or_insert((0, 0));
        e.0 += 1;
        e.1 += bytes as i64;
    }

    pub async fn flush_stats(&self) {
        let rows: Vec<StatRow> = {
            let mut p = self.pending_stats.lock().unwrap();
            p.drain()
                .map(|((kind, outcome), (requests, bytes))| StatRow {
                    kind,
                    outcome,
                    requests,
                    bytes,
                })
                .collect()
        };
        if rows.is_empty() {
            return;
        }
        if let Err(e) = self.db.add_stats(&rows).await {
            self.log
                .warn(&format!("[Cache] could not save request statistics: {e}"));
            let mut p = self.pending_stats.lock().unwrap();
            for r in rows {
                let e = p.entry((r.kind, r.outcome)).or_insert((0, 0));
                e.0 += r.requests;
                e.1 += r.bytes;
            }
        }
    }

    pub async fn gauges(&self) -> Vec<Gauge> {
        let Ok(s) = self.db.summary().await else {
            return Vec::new();
        };
        vec![
            (
                "cache_objects",
                "Objects in the cache, by kind.",
                vec![
                    (
                        labels(&[("kind", "blob")]),
                        (s.objects - s.manifests) as f64,
                    ),
                    (labels(&[("kind", "manifest")]), s.manifests as f64),
                ],
            ),
            (
                "cache_size_bytes",
                "Bytes stored in the cache.",
                vec![(String::new(), s.bytes as f64)],
            ),
            (
                "cache_max_size_bytes",
                "Configured cache.max_size.",
                vec![(String::new(), self.settings().max_size as f64)],
            ),
            (
                "cache_downloads_in_progress",
                "Blob downloads currently running.",
                vec![(String::new(), self.downloads_in_progress() as f64)],
            ),
        ]
    }

    // -----------------------------------------------------------------------
    // Blobs

    /// Serve a blob through the cache (C1). `fetch` performs the normal
    /// upstream request (token, redirects) and is called only when needed.
    #[allow(clippy::too_many_arguments)]
    pub async fn serve_blob<F, Fut>(
        self: &Arc<Self>,
        head: bool,
        range: Option<&str>,
        reg: &Registry,
        repo: &str,
        digest: &str,
        zero_copy: Option<&Regions>,
        fetch: F,
    ) -> Result<Served, UpstreamError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Response<Body>, UpstreamError>>,
    {
        if !reg.cache {
            return Ok(Served::plain(fetch().await?, Some("bypass")));
        }
        if let Some(hit) = self
            .serve_hit(head, range, reg, repo, digest, zero_copy)
            .await
        {
            return Ok(hit);
        }
        if head || range.is_some() {
            return Ok(Served::plain(fetch().await?, Some("bypass")));
        }
        let res = self.join_flight(reg, repo, digest, &fetch).await?;
        Ok(Served::plain(res, Some("miss")))
    }

    async fn serve_hit(
        &self,
        head: bool,
        range: Option<&str>,
        reg: &Registry,
        repo: &str,
        digest: &str,
        zero_copy: Option<&Regions>,
    ) -> Option<Served> {
        let row = match self.db.get(digest).await {
            Ok(Some(r)) => r,
            Ok(None) => return None,
            Err(e) => {
                self.log.warn(&format!("[Cache] lookup failed: {e}"));
                return None;
            }
        };
        let size = row.size.max(0) as u64;
        let etag = format!("\"{digest}\"");
        let mut headers: Vec<(&str, String)> = vec![
            ("content-type", "application/octet-stream".into()),
            ("docker-content-digest", digest.into()),
            (API_VERSION.0, API_VERSION.1.into()),
            ("accept-ranges", "bytes".into()),
            ("etag", etag),
        ];
        let range = parse_range(range, size);
        let (status, start, len) = match range {
            RangeSpec::Unsatisfiable => (416, 0, 0),
            RangeSpec::Part(a, b) => {
                headers.push(("content-range", format!("bytes {a}-{b}/{size}")));
                (206, a, b - a + 1)
            }
            RangeSpec::Full => (200, 0, size),
        };
        // The object is opened before the response head exists, so a
        // concurrent eviction cannot cut the body short (Z3). A HEAD only
        // needs to know that it is there.
        let opened = if head || status == 416 {
            self.store.exists(digest).await.map(|e| e.then_some(None))
        } else {
            self.store
                .open(digest, start, len)
                .await
                .map(|o| o.map(Some))
        };
        let opened = match opened {
            Ok(Some(o)) => o,
            Ok(None) => {
                // Deleted behind our back (by hand, or a failed eviction): forget it (C3).
                self.log.warn(&format!(
                    "[Cache] {digest} recorded but missing in storage; fetching again"
                ));
                let _ = self.db.delete(digest).await;
                return None;
            }
            Err(e) => {
                self.log.warn(&format!(
                    "[Cache] {digest}: storage error, fetching from upstream: {e}"
                ));
                return None;
            }
        };
        self.touch(digest, &reg.key, repo).await;
        self.recently_served
            .lock()
            .unwrap()
            .insert(digest.to_string(), Instant::now());

        if status == 416 {
            headers.push(("content-range", format!("bytes */{size}")));
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            return Some(Served {
                res: response(416, &h, empty()),
                outcome: Some("hit"),
                send: None,
            });
        }
        headers.push(("content-length", len.to_string()));
        let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let (body, send) = match opened {
            None => (empty(), None),
            Some(Opened::File(file)) => match zero_copy {
                Some(regions) if len >= ZERO_COPY_MIN => (
                    zerocopy::body(regions.clone(), file, start, len),
                    Some("sendfile"),
                ),
                _ => (file_body(file, start, len), Some("copy")),
            },
            Some(Opened::Body(b)) => (b, Some("copy")),
        };
        Some(Served {
            res: response(status, &h, body),
            outcome: Some("hit"),
            send,
        })
    }

    /// Record use, at most once a minute per (object, repository) (C2).
    async fn touch(&self, digest: &str, registry: &str, repo: &str) {
        let key = format!("{digest} {registry} {repo}");
        {
            let mut t = self.last_touch.lock().unwrap();
            if t.get(&key).is_some_and(|at| at.elapsed() < TOUCH_INTERVAL) {
                return;
            }
            t.insert(key, Instant::now());
        }
        if let Err(e) = self.db.touch(digest, registry, repo, now_ms()).await {
            self.log
                .warn(&format!("[Cache] could not record use of {digest}: {e}"));
        }
    }

    async fn join_flight<F, Fut>(
        self: &Arc<Self>,
        reg: &Registry,
        repo: &str,
        digest: &str,
        fetch: &F,
    ) -> Result<Response<Body>, UpstreamError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Response<Body>, UpstreamError>>,
    {
        let (flight, leader) = {
            let mut flights = self.flights.lock().unwrap();
            match flights.get(digest) {
                Some(f) => (f.clone(), false),
                None => {
                    let f = Arc::new(Flight {
                        tx: watch::Sender::new(Progress::default()),
                        file: OnceLock::new(),
                    });
                    flights.insert(digest.to_string(), f.clone());
                    (f, true)
                }
            }
        };
        let mut rx = flight.tx.subscribe();
        if leader
            && let Some(own) = self
                .start_download(&flight, reg, repo, digest, fetch)
                .await?
        {
            return Ok(own);
        }
        let start = loop {
            if let Some(s) = rx.borrow_and_update().start.clone() {
                break s;
            }
            if rx.changed().await.is_err() {
                break Start::Other;
            }
        };
        match (start, flight.file.get()) {
            (Start::Stream { content_type, size }, Some(file)) => {
                let mut h = vec![
                    ("content-type", content_type),
                    ("docker-content-digest", digest.to_string()),
                    (API_VERSION.0, API_VERSION.1.to_string()),
                ];
                if let Some(n) = size {
                    h.push(("content-length", n.to_string()));
                }
                let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
                Ok(response(200, &h, staging_body(file.clone(), rx)))
            }
            // The first requester got something that is not cacheable (an
            // error, a `direct` redirect, too large): everyone asks for themselves.
            _ => fetch().await,
        }
    }

    fn not_cacheable(&self, flight: &Flight, digest: &str) {
        self.flights.lock().unwrap().remove(digest);
        flight.tx.send_modify(|p| {
            p.start = Some(Start::Other);
            p.done = true;
        });
    }

    /// Request the blob upstream. Returns the upstream response when it is not
    /// cacheable (the caller relays it), or None once the download started.
    async fn start_download<F, Fut>(
        self: &Arc<Self>,
        flight: &Arc<Flight>,
        reg: &Registry,
        repo: &str,
        digest: &str,
        fetch: &F,
    ) -> Result<Option<Response<Body>>, UpstreamError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Response<Body>, UpstreamError>>,
    {
        let res = match fetch().await {
            Ok(r) => r,
            Err(e) => {
                self.not_cacheable(flight, digest);
                return Err(e);
            }
        };
        let size = header_str(res.headers(), "content-length").and_then(|l| l.parse::<u64>().ok());
        if res.status() != 200
            || res.headers().contains_key("content-encoding")
            || size.is_some_and(|s| s > self.settings().max_size)
        {
            self.not_cacheable(flight, digest);
            return Ok(Some(res));
        }
        let staging = self.store.staging_path();
        let files = File::create(&staging).and_then(|w| Ok((w, File::open(&staging)?)));
        let (write, read) = match files {
            Ok(f) => f,
            Err(e) => {
                self.log.error(&format!(
                    "[Cache] cannot create staging file {}: {e}",
                    staging.display()
                ));
                let _ = std::fs::remove_file(&staging);
                self.not_cacheable(flight, digest);
                return Ok(Some(res));
            }
        };
        let _ = flight.file.set(Arc::new(read));
        let content_type = header_str(res.headers(), "content-type")
            .unwrap_or("application/octet-stream")
            .to_string();
        flight
            .tx
            .send_modify(|p| p.start = Some(Start::Stream { content_type, size }));

        let job = Download {
            cache: self.clone(),
            flight: flight.clone(),
            write: Arc::new(write),
            staging,
            registry: reg.key.clone(),
            repo: repo.to_string(),
            digest: digest.to_string(),
            size,
        };
        self.tasks.spawn(job.run(res.into_body()));
        Ok(None)
    }

    // -----------------------------------------------------------------------
    // Manifests by digest (C10)

    /// Store manifest bytes under `digest`. False (nothing stored) when they
    /// do not hash to the digest or are too large.
    pub async fn cache_manifest_bytes(
        self: &Arc<Self>,
        reg: &Registry,
        repo: &str,
        digest: &str,
        bytes: &[u8],
        media_type: &str,
    ) -> bool {
        if !reg.cache || bytes.len() > MAX_MANIFEST_BYTES {
            return false;
        }
        let actual = sha256_digest(bytes);
        if actual != digest {
            self.log.warn(&format!(
                "[Cache] manifest not stored {digest} from {}/{repo}: digest mismatch (got {actual})",
                reg.key
            ));
            return false;
        }
        if let Err(e) = self.store.write_object(digest, bytes).await {
            self.log
                .warn(&format!("[Cache] manifest not stored {digest}: {e}"));
            return false;
        }
        if let Err(e) = self
            .db
            .insert(
                digest,
                bytes.len() as i64,
                now_ms(),
                (&reg.key, repo),
                Some(media_type),
            )
            .await
        {
            self.log
                .warn(&format!("[Cache] manifest not stored {digest}: {e}"));
            return false;
        }
        self.recently_served
            .lock()
            .unwrap()
            .insert(digest.to_string(), Instant::now());
        let me = self.clone();
        tokio::spawn(async move { me.enforce_size().await });
        true
    }

    /// A manifest requested by sha256 digest (C10).
    pub async fn serve_manifest<F, Fut>(
        self: &Arc<Self>,
        head: bool,
        reg: &Registry,
        repo: &str,
        digest: &str,
        fetch: F,
    ) -> Result<Served, UpstreamError>
    where
        F: Fn() -> Fut,
        Fut: Future<Output = Result<Response<Body>, UpstreamError>>,
    {
        if !reg.cache {
            return Ok(Served::plain(fetch().await?, Some("bypass")));
        }
        if let Ok(Some(row)) = self.db.get(digest).await
            && let Some(media_type) = row.media_type
        {
            // A row without a media type is a layer or config: unknown as a manifest.
            match self.store.read_all(digest).await {
                Ok(Some(bytes)) => {
                    self.touch(digest, &reg.key, repo).await;
                    self.recently_served
                        .lock()
                        .unwrap()
                        .insert(digest.to_string(), Instant::now());
                    let len = bytes.len().to_string();
                    let etag = format!("\"{digest}\"");
                    let h = [
                        ("content-type", media_type.as_str()),
                        ("content-length", len.as_str()),
                        ("docker-content-digest", digest),
                        API_VERSION,
                        ("etag", etag.as_str()),
                    ];
                    let body = if head { empty() } else { full(bytes) };
                    let send = if head { None } else { Some("copy") };
                    return Ok(Served {
                        res: response(200, &h, body),
                        outcome: Some("hit"),
                        send,
                    });
                }
                Ok(None) => {
                    self.log.warn(&format!(
                        "[Cache] {digest} recorded but missing in storage; fetching again"
                    ));
                    let _ = self.db.delete(digest).await;
                }
                Err(e) => {
                    self.log.warn(&format!(
                        "[Cache] {digest}: storage error, fetching from upstream: {e}"
                    ));
                }
            }
        }
        if head {
            return Ok(Served::plain(fetch().await?, Some("bypass")));
        }
        let res = fetch().await?;
        if !manifest_sized(&res) {
            return Ok(Served::plain(res, Some("miss")));
        }
        let (parts, bytes, media_type) = manifest_candidate(res).await?;
        if let Some(t) = &media_type {
            self.cache_manifest_bytes(reg, repo, digest, &bytes, t)
                .await;
        }
        // The client gets the bytes either way and verifies the digest itself.
        Ok(Served::plain(
            Response::from_parts(parts, full(bytes)),
            Some("miss"),
        ))
    }

    /// A manifest fetched by tag: relayed, and also stored under the digest of
    /// its bytes so the by-digest request that usually follows is a hit (C10).
    pub async fn capture_tag_manifest(
        self: &Arc<Self>,
        head: bool,
        reg: &Registry,
        repo: &str,
        res: Response<Body>,
    ) -> Result<Response<Body>, UpstreamError> {
        if head || !reg.cache || !manifest_sized(&res) {
            return Ok(res);
        }
        let (parts, bytes, media_type) = manifest_candidate(res).await?;
        if let Some(t) = &media_type {
            let digest = sha256_digest(&bytes);
            let announced = header_str(&parts.headers, "docker-content-digest");
            // A registry announcing a different digest serves something odd: relay, do not store.
            if announced.is_none_or(|a| a == digest) {
                self.cache_manifest_bytes(reg, repo, &digest, &bytes, t)
                    .await;
            }
        }
        Ok(Response::from_parts(parts, full(bytes)))
    }

    // -----------------------------------------------------------------------
    // Cleanup (E1–E6)

    /// Delete one object: row first, so new requests miss; then the file (E4).
    pub async fn remove_blob(&self, digest: &str) -> Result<(), String> {
        self.db.delete(digest).await.map_err(|e| e.to_string())?;
        self.store.remove(digest).await.map_err(|e| e.to_string())
    }

    /// Downloading here, or served within the grace period (E6).
    fn busy(&self, digest: &str) -> bool {
        if self.flights.lock().unwrap().contains_key(digest) {
            return true;
        }
        let grace = *self.serve_grace.lock().unwrap();
        self.recently_served
            .lock()
            .unwrap()
            .get(digest)
            .is_some_and(|t| t.elapsed() < grace)
    }

    /// LRU eviction down to 90 % of max_size, when over max_size (E1).
    pub async fn enforce_size(&self) {
        let Some(lock) = self.begin_eviction().await else {
            return;
        };
        let r = self.enforce_size_inner().await;
        self.end_eviction(lock).await;
        if let Err(e) = r {
            self.log.error(&format!("[Cache] eviction failed: {e}"));
        }
    }

    /// One eviction at a time in this process, and with PostgreSQL in all
    /// replicas (E3). None = someone else is evicting; skip this round.
    async fn begin_eviction(&self) -> Option<db::SweepLock> {
        if self.evicting.swap(true, Ordering::AcqRel) {
            return None;
        }
        match self.db.try_sweep_lock().await {
            Ok(Some(lock)) => Some(lock),
            Ok(None) => {
                self.log
                    .debug("[Cache] another replica is evicting; skipped");
                self.evicting.store(false, Ordering::Release);
                None
            }
            Err(e) => {
                self.log
                    .warn(&format!("[Cache] eviction lock unavailable: {e}"));
                self.evicting.store(false, Ordering::Release);
                None
            }
        }
    }

    async fn end_eviction(&self, lock: db::SweepLock) {
        lock.release().await;
        self.evicting.store(false, Ordering::Release);
    }

    /// Test hook: how old (ms) an object without a row must be to count as an
    /// orphan (E5). Negative values tolerate storage clocks running ahead.
    pub fn set_orphan_grace_ms(&self, ms: i64) {
        *self.orphan_grace.lock().unwrap() = ms;
    }

    async fn enforce_size_inner(&self) -> Result<(), String> {
        let max = self.settings().max_size;
        let mut total = self
            .db
            .total_size()
            .await
            .map_err(|e| e.to_string())?
            .max(0) as u64;
        if total <= max {
            return Ok(());
        }
        let target = (max as f64 * LRU_TARGET) as u64;
        let mut removed = 0u64;
        for row in self.db.all_by_lru().await.map_err(|e| e.to_string())? {
            if total <= target {
                break;
            }
            if self.busy(&row.digest) {
                continue;
            }
            self.remove_blob(&row.digest).await?;
            total = total.saturating_sub(row.size.max(0) as u64);
            removed += 1;
        }
        self.metrics.inc(
            "cache_evictions_total",
            "Objects removed from the cache, by reason.",
            &[("reason", "max_size")],
            removed as f64,
        );
        self.log.info(&format!(
            "[Cache] evicted {removed} least recently used objects, {total} bytes remain"
        ));
        Ok(())
    }

    async fn expire_old(&self) -> Result<(), String> {
        let s = self.settings();
        if s.max_age_ms <= 0 {
            return Ok(());
        }
        let old = self
            .db
            .unused_since(now_ms() - s.max_age_ms)
            .await
            .map_err(|e| e.to_string())?;
        let mut n = 0u64;
        for d in old.iter().filter(|d| !self.busy(d)) {
            self.remove_blob(d).await?;
            n += 1;
        }
        self.metrics.inc(
            "cache_evictions_total",
            "Objects removed from the cache, by reason.",
            &[("reason", "max_age")],
            n as f64,
        );
        if n > 0 {
            self.log.info(&format!(
                "[Cache] removed {n} objects unused for {}",
                s.max_age_text
            ));
        }
        Ok(())
    }

    async fn remove_orphans(&self) -> Result<(), String> {
        let now = now_ms();
        let mut n = 0;
        let orphan_grace = *self.orphan_grace.lock().unwrap();
        for (digest, mtime) in self.store.list().await.map_err(|e| e.to_string())? {
            if now - mtime < orphan_grace || self.flights.lock().unwrap().contains_key(&digest) {
                continue;
            }
            if self
                .db
                .get(&digest)
                .await
                .map_err(|e| e.to_string())?
                .is_some()
            {
                continue;
            }
            self.store
                .remove(&digest)
                .await
                .map_err(|e| e.to_string())?;
            n += 1;
        }
        if n > 0 {
            self.log.info(&format!("[Cache] removed {n} orphan files"));
        }
        Ok(())
    }

    /// Hourly and at startup: max_age, size limit, orphans (E3). Each step
    /// fails on its own and is logged; a failed sweep never stops the server.
    pub async fn sweep(&self) {
        self.last_touch.lock().unwrap().clear();
        let grace = *self.serve_grace.lock().unwrap();
        self.recently_served
            .lock()
            .unwrap()
            .retain(|_, t| t.elapsed() < grace);
        let Some(lock) = self.begin_eviction().await else {
            return;
        };
        if let Err(e) = self.expire_old().await {
            self.log
                .error(&format!("[Cache] sweep step max_age failed: {e}"));
        }
        if let Err(e) = self.enforce_size_inner().await {
            self.log
                .error(&format!("[Cache] sweep step max_size failed: {e}"));
        }
        if let Err(e) = self.remove_orphans().await {
            self.log
                .error(&format!("[Cache] sweep step orphans failed: {e}"));
        }
        self.end_eviction(lock).await;
    }
}

/// A 200 manifest response small enough to read whole (C10).
fn manifest_sized(res: &Response<Body>) -> bool {
    res.status() == 200
        && !res.headers().contains_key("content-encoding")
        && header_str(res.headers(), "content-length")
            .and_then(|l| l.parse::<usize>().ok())
            .is_none_or(|n| n <= MAX_MANIFEST_BYTES)
}

/// Read a manifest response whole. Returns its head, bytes and media type
/// (None when it must not be cached: no type or too large).
async fn manifest_candidate(
    res: Response<Body>,
) -> Result<(http::response::Parts, Bytes, Option<String>), UpstreamError> {
    let (parts, body) = res.into_parts();
    let bytes = body
        .collect()
        .await
        .map_err(|e| UpstreamError(format!("reading manifest: {e}")))?
        .to_bytes();
    let media_type = header_str(&parts.headers, "content-type")
        .filter(|_| bytes.len() <= MAX_MANIFEST_BYTES)
        .map(str::to_string);
    Ok((parts, bytes, media_type))
}

struct Download {
    cache: Arc<Cache>,
    flight: Arc<Flight>,
    write: Arc<File>,
    staging: PathBuf,
    registry: String,
    repo: String,
    digest: String,
    size: Option<u64>,
}

enum Failure {
    /// Complete, but not the requested content: the clients got every byte
    /// exactly as the upstream sent them and verify the digest themselves.
    Mismatch(String),
    Broken(String),
}

impl Download {
    async fn run(self, mut body: Body) {
        let mut hasher = Sha256::new();
        let mut written = 0u64;
        let result: Result<(), Failure> = async {
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| Failure::Broken(e.to_string()))?;
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                if data.is_empty() {
                    continue;
                }
                hasher.update(&data);
                let f = self.write.clone();
                let at = written;
                let n = data.len() as u64;
                tokio::task::spawn_blocking(move || f.write_all_at(&data, at))
                    .await
                    .map_err(|e| Failure::Broken(e.to_string()))?
                    .map_err(|e| Failure::Broken(e.to_string()))?;
                written += n;
                self.flight.tx.send_modify(|p| p.written = written);
            }
            let actual = format!("sha256:{}", hex(&hasher.finalize()));
            if actual != self.digest {
                return Err(Failure::Mismatch(format!(
                    "digest mismatch (upstream sent {actual})"
                )));
            }
            if let Some(s) = self.size
                && s != written
            {
                return Err(Failure::Broken(format!(
                    "length mismatch ({written} of {s} bytes)"
                )));
            }
            self.cache
                .store
                .commit(&self.staging, &self.digest)
                .await
                .map_err(|e| Failure::Broken(e.to_string()))?;
            self.cache
                .db
                .insert(
                    &self.digest,
                    written as i64,
                    now_ms(),
                    (&self.registry, &self.repo),
                    None,
                )
                .await
                .map_err(|e| Failure::Broken(e.to_string()))?;
            Ok(())
        }
        .await;

        let c = &self.cache;
        let error = match &result {
            Ok(()) => {
                c.recently_served
                    .lock()
                    .unwrap()
                    .insert(self.digest.clone(), Instant::now());
                c.log.debug(&format!(
                    "[Cache] stored {} ({written} bytes) from {}/{}",
                    self.digest, self.registry, self.repo
                ));
                None
            }
            Err(Failure::Mismatch(m)) | Err(Failure::Broken(m)) => {
                c.log.warn(&format!(
                    "[Cache] not stored {} from {}/{}: {m}",
                    self.digest, self.registry, self.repo
                ));
                let _ = std::fs::remove_file(&self.staging);
                match &result {
                    Err(Failure::Broken(m)) => Some(m.clone()),
                    _ => None,
                }
            }
        };
        c.flights.lock().unwrap().remove(&self.digest);
        self.flight.tx.send_modify(|p| {
            p.done = true;
            p.error = error;
        });
        if result.is_ok() {
            c.enforce_size().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c2_range_parsing() {
        assert_eq!(parse_range(None, 10), RangeSpec::Full);
        assert_eq!(parse_range(Some("bytes=2-4"), 10), RangeSpec::Part(2, 4));
        assert_eq!(parse_range(Some("bytes=2-"), 10), RangeSpec::Part(2, 9));
        assert_eq!(parse_range(Some("bytes=-3"), 10), RangeSpec::Part(7, 9));
        assert_eq!(parse_range(Some("bytes=5-100"), 10), RangeSpec::Part(5, 9));
        assert_eq!(parse_range(Some("bytes=10-"), 10), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=-0"), 10), RangeSpec::Unsatisfiable);
        assert_eq!(parse_range(Some("bytes=0-1,3-4"), 10), RangeSpec::Full);
        assert_eq!(parse_range(Some("bytes=4-2"), 10), RangeSpec::Full);
    }
}
