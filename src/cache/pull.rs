//! `sailfish cache pull <image>`: fill the cache ahead of time (SPEC L7).
//!
//! Resolves the image the way containerd does — the tag first, then the
//! platform manifests and their blobs by digest — through the same code the
//! server uses, so everything lands in the cache exactly as a real pull would
//! put it there. Safe while the server runs: both processes write through
//! staging files and an idempotent metadata insert.

use std::sync::Arc;

use futures::future::join_all;
use http::HeaderValue;
use http_body_util::BodyExt;
use serde_json::Value;

use crate::app::{App, AppOptions};
use crate::cache::cli::CliIo;
use crate::cache::{Outcome, sha256_digest};
use crate::config::{Config, Registry};
use crate::log::{Level, Logger};
use crate::reference::{is_cacheable_digest, parse_pull_ref};
use crate::upstream::ClientHeaders;
use crate::util::{format_size, header_str};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullCommand {
    pub image: String,
    /// `os/arch[/variant]`; empty = linux on the host architecture.
    pub platforms: Vec<String>,
    pub all_platforms: bool,
}

const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
    application/vnd.docker.distribution.manifest.list.v2+json, \
    application/vnd.oci.image.manifest.v1+json, \
    application/vnd.docker.distribution.manifest.v2+json";

const PARALLEL_BLOBS: usize = 3;

pub fn default_platform() -> String {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "arm" => "arm",
        "powerpc64" => "ppc64le",
        "s390x" => "s390x",
        "riscv64" => "riscv64",
        other => other,
    };
    format!("linux/{arch}")
}

fn platform_of(d: &Value) -> String {
    let p = d.get("platform");
    let f = |k: &str| p.and_then(|p| p.get(k)).and_then(Value::as_str);
    let mut s = format!(
        "{}/{}",
        f("os").unwrap_or("unknown"),
        f("architecture").unwrap_or("unknown")
    );
    if let Some(v) = f("variant") {
        s.push('/');
        s.push_str(v);
    }
    s
}

fn matches(have: &str, wanted: &[String]) -> bool {
    wanted
        .iter()
        .any(|w| have == w || (w.matches('/').count() == 1 && have.starts_with(&format!("{w}/"))))
}

#[derive(Default)]
struct Totals {
    objects: u64,
    downloaded: u64,
    downloaded_bytes: u64,
    cached: u64,
}

impl Totals {
    fn note(&mut self, outcome: Option<Outcome>, bytes: u64) -> &'static str {
        self.objects += 1;
        if outcome == Some("hit") {
            self.cached += 1;
            return "already cached";
        }
        self.downloaded += 1;
        self.downloaded_bytes += bytes;
        if outcome == Some("miss") {
            "downloaded"
        } else {
            "downloaded (not cached)"
        }
    }
}

struct Puller {
    app: Arc<App>,
    reg: Arc<Registry>,
    repo: String,
    ch: ClientHeaders,
}

struct Manifest {
    doc: Value,
    digest: String,
    outcome: Option<Outcome>,
    bytes: u64,
}

impl Puller {
    async fn manifest(&self, reference: &str) -> Result<Manifest, String> {
        let cache = self.app.cache.as_ref().expect("cache on");
        let path = format!("/v2/{}/manifests/{reference}", self.repo);
        let fetch = || {
            self.app
                .upstream
                .fetch(&self.ch, false, &self.reg, &self.repo, &path, "")
        };
        let (res, outcome) = if is_cacheable_digest(reference) {
            let s = cache
                .serve_manifest(false, &self.reg, &self.repo, reference, fetch)
                .await
                .map_err(|e| e.0)?;
            (s.res, s.outcome)
        } else {
            let r = fetch().await.map_err(|e| e.0)?;
            (
                cache
                    .capture_tag_manifest(false, &self.reg, &self.repo, r)
                    .await
                    .map_err(|e| e.0)?,
                Some("miss"),
            )
        };
        if res.status() != 200 {
            return Err(format!(
                "manifest {reference}: upstream answered {}",
                res.status().as_u16()
            ));
        }
        let announced = header_str(res.headers(), "docker-content-digest").map(str::to_string);
        let bytes = res
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("manifest {reference}: {e}"))?
            .to_bytes();
        let digest = announced.unwrap_or_else(|| sha256_digest(&bytes));
        let doc: Value =
            serde_json::from_slice(&bytes).map_err(|e| format!("manifest {reference}: {e}"))?;
        Ok(Manifest {
            doc,
            digest,
            outcome,
            bytes: bytes.len() as u64,
        })
    }

    async fn blob(&self, digest: &str) -> Result<(Option<Outcome>, u64), String> {
        let cache = self.app.cache.as_ref().expect("cache on");
        let path = format!("/v2/{}/blobs/{digest}", self.repo);
        let fetch = || {
            self.app
                .upstream
                .fetch(&self.ch, false, &self.reg, &self.repo, &path, "")
        };
        let s = cache
            .serve_blob(false, None, &self.reg, &self.repo, digest, None, fetch)
            .await
            .map_err(|e| e.0)?;
        if s.res.status() != 200 {
            return Err(format!(
                "blob {digest}: upstream answered {}",
                s.res.status().as_u16()
            ));
        }
        let mut body = s.res.into_body();
        let mut n = 0u64;
        while let Some(f) = body.frame().await {
            let f = f.map_err(|e| format!("blob {digest}: {e}"))?;
            if let Some(d) = f.data_ref() {
                n += d.len() as u64;
            }
        }
        Ok((s.outcome, n))
    }

    async fn pull(
        &self,
        reference: &str,
        wanted: Option<&[String]>,
        io: &mut dyn CliIo,
    ) -> Result<Totals, String> {
        let mut t = Totals::default();
        let top = self.manifest(reference).await?;
        let mut images: Vec<(String, String)> = Vec::new();
        if let Some(list) = top.doc.get("manifests").and_then(Value::as_array) {
            io.out(&format!(
                "  index     {}…  {}",
                &top.digest[..19.min(top.digest.len())],
                t.note(top.outcome, top.bytes)
            ));
            for d in list {
                let p = platform_of(d);
                // Attestations and other non-image entries carry an unknown platform.
                let attestation = d
                    .pointer("/annotations/vnd.docker.reference.type")
                    .is_some();
                if attestation
                    || p.starts_with("unknown")
                    || wanted.is_some_and(|w| !matches(&p, w))
                {
                    continue;
                }
                if let Some(dg) = d.get("digest").and_then(Value::as_str) {
                    images.push((dg.to_string(), p));
                }
            }
            if images.is_empty() {
                let have: Vec<String> = list
                    .iter()
                    .map(platform_of)
                    .filter(|p| !p.starts_with("unknown"))
                    .collect();
                return Err(format!(
                    "no manifest for {} (available: {})",
                    wanted.unwrap_or_default().join(", "),
                    have.join(", ")
                ));
            }
        } else {
            images.push((top.digest.clone(), "single-platform image".into()));
        }

        let single = top.doc.get("manifests").is_none();
        let mut top = Some(top);
        for (digest, platform) in images {
            let m = if single {
                top.take().expect("single manifest")
            } else {
                let m = self.manifest(&digest).await?;
                let note = t.note(m.outcome, m.bytes);
                io.out(&format!(
                    "  manifest  {}…  {platform}  {note}",
                    &digest[..19.min(digest.len())]
                ));
                m
            };
            let mut blobs: Vec<String> = Vec::new();
            if let Some(c) = m.doc.pointer("/config/digest").and_then(Value::as_str) {
                blobs.push(c.to_string());
            }
            for l in m
                .doc
                .get("layers")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(d) = l.get("digest").and_then(Value::as_str) {
                    blobs.push(d.to_string());
                }
            }
            for batch in blobs.chunks(PARALLEL_BLOBS) {
                let results = join_all(batch.iter().map(|d| self.blob(d))).await;
                for (d, r) in batch.iter().zip(results) {
                    let (outcome, n) = r?;
                    let note = t.note(outcome, n);
                    io.out(&format!(
                        "  blob      {}…  {}  {note}",
                        &d[..19.min(d.len())],
                        format_size(n)
                    ));
                }
            }
        }
        Ok(t)
    }
}

pub async fn run(cmd: &PullCommand, cfg: &Config, io: &mut dyn CliIo) -> i32 {
    if cfg.cache.is_none() {
        io.err("the cache is off (cache: false); nothing to do");
        return 1;
    }
    let r = match parse_pull_ref(&cmd.image) {
        Ok(r) => r,
        Err(e) => {
            io.err(&e);
            return 1;
        }
    };
    let Some(reg) = cfg.registry(&r.registry).cloned() else {
        io.err(&format!(
            "registry not allowed: {} (add it under registries)",
            r.registry
        ));
        return 1;
    };
    if !reg.cache {
        io.err(&format!(
            "registry {} has cache: false; nothing to do",
            r.registry
        ));
        return 1;
    }
    let default = [default_platform()];
    let wanted: Option<&[String]> = if cmd.all_platforms {
        None
    } else if cmd.platforms.is_empty() {
        Some(&default)
    } else {
        Some(&cmd.platforms)
    };
    let sep = if r.reference.starts_with("sha256:") {
        "@"
    } else {
        ":"
    };
    let what = wanted.map_or("all platforms".to_string(), |w| w.join(", "));
    io.out(&format!(
        "Pulling {}/{}{sep}{} ({what}) into the cache",
        r.registry, r.repository, r.reference
    ));

    let log = Arc::new(Logger::new(Level::Warn));
    let mut cfg = cfg.clone();
    cfg.log_level = Level::Warn;
    let opts = AppOptions {
        log,
        maintenance: false,
        zero_copy_everywhere: false,
    };
    let app = match App::new(cfg, opts).await {
        Ok(a) => a,
        Err(e) => {
            io.err(&e);
            return 1;
        }
    };
    let ch = ClientHeaders {
        accept: Some(HeaderValue::from_static(ACCEPT)),
        range: None,
        user_agent: None,
    };
    let p = Puller {
        app: app.clone(),
        reg,
        repo: r.repository.clone(),
        ch,
    };
    let result = p.pull(&r.reference, wanted, io).await;
    app.shutdown().await;
    match result {
        Ok(t) => {
            io.out(&format!(
                "Done: {} objects, {} downloaded ({}), {} already cached.",
                t.objects,
                t.downloaded,
                format_size(t.downloaded_bytes),
                t.cached
            ));
            0
        }
        Err(e) => {
            io.err(&format!("pull failed: {e}"));
            1
        }
    }
}
