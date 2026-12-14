//! Blob storage on the local filesystem (SPEC C7).
//!
//! Layout under `cache.storage.local.dir`:
//!   `sha256/<first two hex chars>/<64 hex chars>`  committed objects
//!   `.partial/<unique name>`                       downloads in progress
//!
//! Staging lives in the same tree, so a commit is an atomic rename: an object
//! path either does not exist or holds the complete, verified content.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub struct LocalStore {
    pub dir: PathBuf,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

impl LocalStore {
    pub fn new(dir: PathBuf) -> LocalStore {
        LocalStore { dir }
    }

    pub fn partial_dir(&self) -> PathBuf {
        self.dir.join(".partial")
    }

    /// Path of a committed object; `digest` is `sha256:<hex>`.
    pub fn path(&self, digest: &str) -> PathBuf {
        let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
        self.dir
            .join("sha256")
            .join(&hex[..2.min(hex.len())])
            .join(hex)
    }

    /// Create the directories, drop leftovers of interrupted downloads and
    /// prove the directory is writable (server start, C7).
    pub fn init(&self) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        match fs::remove_dir_all(self.partial_dir()) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::create_dir_all(self.partial_dir())?;
        let probe = self.partial_dir().join("write-probe");
        fs::write(&probe, b"ok")?;
        fs::remove_file(probe)
    }

    /// Create the directories without touching their contents (CLI next to a running server).
    pub fn prepare(&self) -> io::Result<()> {
        fs::create_dir_all(self.partial_dir())
    }

    pub fn staging_path(&self) -> PathBuf {
        let n: u64 = rand::random();
        self.partial_dir()
            .join(format!("{}-{n:016x}", crate::util::now_ms()))
    }

    pub fn commit(&self, staging: &Path, digest: &str) -> io::Result<()> {
        let target = self.path(digest);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::rename(staging, target)
    }

    /// Write a small verified object (a manifest) through staging.
    pub fn write_object(&self, digest: &str, bytes: &[u8]) -> io::Result<()> {
        let staging = self.staging_path();
        let r = fs::write(&staging, bytes).and_then(|()| self.commit(&staging, digest));
        if r.is_err() {
            let _ = fs::remove_file(&staging);
        }
        r
    }

    pub fn remove(&self, digest: &str) -> io::Result<()> {
        match fs::remove_file(self.path(digest)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    /// Every committed object on disk with its modification time (ms), for the orphan sweep.
    pub fn list(&self) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        let Ok(prefixes) = fs::read_dir(self.dir.join("sha256")) else {
            return out;
        };
        for p in prefixes.flatten() {
            let Ok(names) = fs::read_dir(p.path()) else {
                continue;
            };
            for n in names.flatten() {
                let name = n.file_name().to_string_lossy().to_string();
                if !is_hex64(&name) {
                    continue;
                }
                let Ok(meta) = n.metadata() else { continue };
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_millis() as i64);
                out.push((format!("sha256:{name}"), mtime));
            }
        }
        out
    }
}
