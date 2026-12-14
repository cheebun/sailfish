//! Application state: the running configuration, the upstream client, the
//! cache, and the per-request wrapper that writes the access log (O1).

use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::Bytes;
use http::{Request, Response};
use http_body::Body as HttpBody;

use crate::accesslog::{self, Entry};
use crate::cache::Cache;
use crate::cache::zerocopy::Regions;
use crate::config::{CacheSettings, Config};
use crate::log::Logger;
use crate::metrics::Metrics;
use crate::routes::{Ctx, RequestInfo};
use crate::upstream::Upstream;
use crate::util::{Body, BoxError, header_str, reg_error};

/// A consistent snapshot of what a request needs: the configuration and the
/// token secret in force when it arrived.
pub struct Live {
    pub cfg: Arc<Config>,
    pub secret: Arc<str>,
}

pub struct App {
    live: RwLock<Arc<Live>>,
    /// The process's random secret, used when `token_secret` is not configured.
    /// Kept across reloads so clients stay logged in (A7, K13).
    random_secret: Arc<str>,
    pub log: Arc<Logger>,
    pub metrics: Arc<Metrics>,
    pub upstream: Upstream,
    pub cache: Option<Arc<Cache>>,
    /// Use the zero-copy body on every platform (tests only, Z5). On Linux it
    /// is always used when `cache.zero_copy` is on.
    zero_copy_everywhere: bool,
}

pub struct AppOptions {
    pub log: Arc<Logger>,
    /// Server start: clear staging leftovers, sweep (C7, E3). The CLI opens
    /// the cache without touching what a running server may use.
    pub maintenance: bool,
    pub zero_copy_everywhere: bool,
}

fn random_secret() -> String {
    let mut b = [0u8; 32];
    rand::fill(&mut b);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

impl App {
    pub async fn new(cfg: Config, opts: AppOptions) -> Result<Arc<App>, String> {
        let metrics = Arc::new(Metrics::default());
        opts.log.set_level(cfg.log_level);
        let cache = match &cfg.cache {
            Some(s) => Some(
                Cache::open(
                    s.clone(),
                    opts.maintenance,
                    opts.log.clone(),
                    metrics.clone(),
                )
                .await?,
            ),
            None => None,
        };
        let random: Arc<str> = random_secret().into();
        let secret = cfg
            .token_secret
            .as_deref()
            .map(Arc::from)
            .unwrap_or_else(|| random.clone());
        Ok(Arc::new(App {
            live: RwLock::new(Arc::new(Live {
                cfg: Arc::new(cfg),
                secret,
            })),
            random_secret: random,
            upstream: Upstream::new(opts.log.clone()),
            log: opts.log,
            metrics,
            cache,
            zero_copy_everywhere: opts.zero_copy_everywhere,
        }))
    }

    pub fn live(&self) -> Arc<Live> {
        self.live.read().unwrap().clone()
    }

    pub fn config(&self) -> Arc<Config> {
        self.live().cfg.clone()
    }

    /// Whether cache hits on this connection may use the zero-copy body (Z1).
    pub fn zero_copy_connections(&self) -> bool {
        (cfg!(target_os = "linux") || self.zero_copy_everywhere) && self.cache.is_some()
    }

    /// Apply a new, already validated configuration (SIGHUP, K13). Returns
    /// the notes for settings that need a restart.
    pub fn apply(&self, next: Config) -> Vec<String> {
        let mut notes = Vec::new();
        let cur = self.config();
        if next.listen != cur.listen {
            notes.push("listen changed: restart to apply".to_string());
        }
        match (&self.cache, &next.cache) {
            (Some(c), Some(s)) => {
                if let Some(n) = update_cache(c, s) {
                    notes.push(format!("cache: {n}"));
                }
            }
            (None, None) => {}
            _ => notes.push("cache: turning the cache on or off needs a restart".to_string()),
        }
        self.log.set_level(next.log_level);
        let secret = next
            .token_secret
            .as_deref()
            .map(Arc::from)
            .unwrap_or_else(|| self.random_secret.clone());
        *self.live.write().unwrap() = Arc::new(Live {
            cfg: Arc::new(next),
            secret,
        });
        notes
    }

    /// Handle one request and write its access line (O1).
    pub async fn handle<B>(
        self: &Arc<Self>,
        req: Request<B>,
        peer: std::net::IpAddr,
        regions: Option<&Regions>,
    ) -> Response<Body>
    where
        B: HttpBody<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        let started = Instant::now();
        let live = self.live();
        let (parts, body) = req.into_parts();
        let addr = accesslog::resolve_client(
            peer,
            header_str(&parts.headers, "x-forwarded-for"),
            &live.cfg.trusted_proxies,
        );
        let path = parts.uri.path().to_string();
        let info = RequestInfo {
            method: &parts.method,
            path: &path,
            query: parts.uri.query(),
            headers: &parts.headers,
            client: addr.ip,
            regions,
        };
        let mut ctx = Ctx::default();
        let me = self.clone();
        // A panic in a handler becomes a 500 for this request only.
        let res = match futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(
            me.route(&live, &info, body, &mut ctx),
        ))
        .await
        {
            Ok(r) => r,
            Err(_) => {
                self.log.error(&format!(
                    "[Server] {} {}: handler panicked",
                    parts.method,
                    accesslog::sanitize(&path, 256)
                ));
                reg_error(500, "UNKNOWN", "internal error", &[])
            }
        };
        let status = res.status().as_u16();
        let cat = accesslog::classify(&path);
        let code = format!("{}xx", status / 100);
        self.metrics.inc(
            "http_requests_total",
            "HTTP requests, by category and status class.",
            &[("cat", cat), ("code", &code)],
            1.0,
        );
        if self.log.enabled(crate::log::Level::Info) {
            let ns = crate::util::query_param(info.query, "ns");
            self.log.info(&accesslog::format(&Entry {
                addr,
                user: ctx.user.as_deref(),
                method: parts.method.as_str(),
                path: &path,
                ns: ns.as_deref(),
                status,
                dur_ms: started.elapsed().as_millis(),
                cache: ctx.cache,
                send: ctx.send,
                user_agent: header_str(&parts.headers, "user-agent").unwrap_or(""),
            }));
        }
        res
    }

    /// Background work of a server: the startup sweep, then hourly sweeps
    /// (E3) and request counters flushed every minute (C8).
    pub fn start_background(self: &Arc<Self>) {
        let Some(cache) = self.cache.clone() else {
            return;
        };
        let c = cache.clone();
        tokio::spawn(async move {
            loop {
                c.sweep().await;
                tokio::time::sleep(Duration::from_secs(3600)).await;
            }
        });
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                cache.flush_stats().await;
            }
        });
    }

    /// Finish downloads and save counters (shutdown).
    pub async fn shutdown(&self) {
        if let Some(c) = &self.cache {
            c.drain().await;
            c.close().await;
        }
    }
}

fn update_cache(c: &Arc<Cache>, s: &CacheSettings) -> Option<String> {
    c.update_settings(s)
}
