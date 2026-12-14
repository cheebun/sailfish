//! Object storage for the cache (SPEC C7): a local directory or an S3 bucket.
//!
//! Local layout under `cache.storage.local.dir`:
//!   `sha256/<first two hex chars>/<64 hex chars>`  committed objects
//!   `.partial/<unique name>`                       downloads in progress
//! Staging lives in the same tree, so a commit is an atomic rename: an object
//! path either does not exist or holds the complete, verified content.
//!
//! S3 keys are `<prefix>/sha256/<xx>/<hex>`. Downloads are staged and
//! verified in `staging_dir`, then uploaded (multipart for large objects): an
//! object key only ever holds verified content, because S3 has no rename.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use bytes::Bytes;
use futures::StreamExt;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::path::Path as ObjPath;
use object_store::{GetOptions, GetRange, ObjectStore, ObjectStoreExt, PutPayload, WriteMultipart};

use crate::config::{S3Settings, StorageSettings};
use crate::util::{Body, BoxError};

/// Objects up to this size are uploaded with one PUT.
const SINGLE_PUT_MAX: u64 = 32 << 20;
const PART_SIZE: usize = 16 << 20;
const UPLOAD_CONCURRENCY: usize = 4;

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn hex_of(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}

fn remove_tree(dir: &Path) -> io::Result<()> {
    match fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Create a staging directory, optionally emptying it first, and prove it is writable.
fn prepare_staging(dir: &Path, clear: bool) -> io::Result<()> {
    if clear {
        remove_tree(dir)?;
    }
    fs::create_dir_all(dir)?;
    if clear {
        let probe = dir.join("write-probe");
        fs::write(&probe, b"ok")?;
        fs::remove_file(probe)?;
    }
    Ok(())
}

fn staging_name(dir: &Path) -> PathBuf {
    let n: u64 = rand::random();
    dir.join(format!("{}-{n:016x}", crate::util::now_ms()))
}

/// What a hit is read from.
pub enum Opened {
    /// A local file: sent with sendfile or read in chunks.
    File(Arc<File>),
    /// A remote object, already streaming the requested range.
    Body(Body),
}

pub struct LocalStore {
    pub dir: PathBuf,
}

impl LocalStore {
    /// Path of a committed object; `digest` is `sha256:<hex>`.
    pub fn path(&self, digest: &str) -> PathBuf {
        let hex = hex_of(digest);
        self.dir
            .join("sha256")
            .join(&hex[..2.min(hex.len())])
            .join(hex)
    }

    fn partial_dir(&self) -> PathBuf {
        self.dir.join(".partial")
    }

    fn list(&self) -> Vec<(String, i64)> {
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
                let Ok(meta) = n.metadata() else {
                    continue;
                };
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

pub struct S3Store {
    client: AmazonS3,
    prefix: String,
    staging_dir: PathBuf,
}

impl S3Store {
    fn new(s: &S3Settings) -> Result<S3Store, String> {
        crate::init_crypto();
        let mut b = if s.credentials.is_some() {
            AmazonS3Builder::new()
        } else {
            AmazonS3Builder::from_env()
        };
        b = b
            .with_region(&s.region)
            .with_bucket_name(&s.bucket)
            .with_virtual_hosted_style_request(!s.force_path_style);
        if let Some(e) = &s.endpoint {
            b = b.with_endpoint(e).with_allow_http(e.starts_with("http:"));
        }
        if let Some((a, k)) = &s.credentials {
            b = b.with_access_key_id(a).with_secret_access_key(k);
        }
        let client = b.build().map_err(|e| e.to_string())?;
        Ok(S3Store {
            client,
            prefix: s.prefix.clone(),
            // A subdirectory: it is emptied at startup, and `staging_dir`
            // may hold other things too.
            staging_dir: s.staging_dir.join(".partial"),
        })
    }

    fn key(&self, digest: &str) -> ObjPath {
        let hex = hex_of(digest);
        let rel = format!("sha256/{}/{hex}", &hex[..2.min(hex.len())]);
        if self.prefix.is_empty() {
            ObjPath::from(rel)
        } else {
            ObjPath::from(format!("{}/{rel}", self.prefix))
        }
    }

    async fn upload(&self, staging: &Path, digest: &str) -> io::Result<()> {
        let key = self.key(digest);
        let size = fs::metadata(staging)?.len();
        if size <= SINGLE_PUT_MAX {
            let bytes = tokio::fs::read(staging).await?;
            self.client.put(&key, PutPayload::from(bytes)).await?;
            return Ok(());
        }
        let file = Arc::new(File::open(staging)?);
        let mut w =
            WriteMultipart::new_with_chunk_size(self.client.put_multipart(&key).await?, PART_SIZE);
        let mut pos = 0u64;
        while pos < size {
            let want = (size - pos).min(PART_SIZE as u64) as usize;
            let f = file.clone();
            let chunk = tokio::task::spawn_blocking(move || {
                use std::os::unix::fs::FileExt;
                let mut buf = vec![0u8; want];
                f.read_exact_at(&mut buf, pos)?;
                Ok::<_, io::Error>(buf)
            })
            .await
            .map_err(io::Error::other)?;
            let chunk = match chunk {
                Ok(c) => c,
                Err(e) => {
                    let _ = w.abort().await;
                    return Err(e);
                }
            };
            if let Err(e) = w.wait_for_capacity(UPLOAD_CONCURRENCY).await {
                let _ = w.abort().await;
                return Err(e.into());
            }
            w.put(Bytes::from(chunk));
            pos += want as u64;
        }
        w.finish().await?;
        Ok(())
    }
}

fn not_found(e: &object_store::Error) -> bool {
    matches!(e, object_store::Error::NotFound { .. })
}

pub enum Store {
    Local(LocalStore),
    S3(S3Store),
}

impl Store {
    pub fn new(s: &StorageSettings) -> Result<Store, String> {
        Ok(match s {
            StorageSettings::Local { dir } => Store::Local(LocalStore { dir: dir.clone() }),
            StorageSettings::S3(s3) => Store::S3(S3Store::new(s3)?),
        })
    }

    pub fn is_local(&self) -> bool {
        matches!(self, Store::Local(_))
    }

    /// The file of a committed object, for local storage (tests, debugging).
    pub fn local_path(&self, digest: &str) -> Option<PathBuf> {
        match self {
            Store::Local(l) => Some(l.path(digest)),
            Store::S3(_) => None,
        }
    }

    /// Where downloads are staged.
    pub fn staging_dir(&self) -> PathBuf {
        match self {
            Store::Local(l) => l.partial_dir(),
            Store::S3(s) => s.staging_dir.clone(),
        }
    }

    /// Server start: create the directories, drop leftovers of interrupted
    /// downloads, prove the staging directory is writable and the bucket
    /// reachable (C7, K11).
    pub async fn init(&self) -> Result<(), String> {
        match self {
            Store::Local(l) => {
                fs::create_dir_all(&l.dir).map_err(|e| e.to_string())?;
                prepare_staging(&l.partial_dir(), true).map_err(|e| e.to_string())
            }
            Store::S3(s) => {
                prepare_staging(&s.staging_dir, true).map_err(|e| format!("staging_dir: {e}"))?;
                self.probe().await
            }
        }
    }

    /// CLI next to a running server: create directories, touch nothing else.
    pub async fn prepare(&self) -> Result<(), String> {
        match self {
            Store::Local(l) => prepare_staging(&l.partial_dir(), false).map_err(|e| e.to_string()),
            Store::S3(s) => {
                prepare_staging(&s.staging_dir, false).map_err(|e| format!("staging_dir: {e}"))?;
                self.probe().await
            }
        }
    }

    /// Listing fails when the bucket is missing or the credentials are
    /// wrong; a HEAD would answer 404 for both and look fine.
    async fn probe(&self) -> Result<(), String> {
        let Store::S3(s) = self else { return Ok(()) };
        let base = (!s.prefix.is_empty()).then(|| ObjPath::from(s.prefix.as_str()));
        s.client
            .list_with_delimiter(base.as_ref())
            .await
            .map(|_| ())
            .map_err(|e| format!("bucket not usable: {e}"))
    }

    pub fn staging_path(&self) -> PathBuf {
        staging_name(&self.staging_dir())
    }

    /// Make a verified staging file the object for `digest`.
    pub async fn commit(&self, staging: &Path, digest: &str) -> io::Result<()> {
        match self {
            Store::Local(l) => {
                let target = l.path(digest);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::rename(staging, target)
            }
            Store::S3(s) => {
                let r = s.upload(staging, digest).await;
                let _ = fs::remove_file(staging);
                r
            }
        }
    }

    /// Write a small verified object (a manifest).
    pub async fn write_object(&self, digest: &str, bytes: &[u8]) -> io::Result<()> {
        match self {
            Store::Local(_) => {
                let staging = self.staging_path();
                let r = match fs::write(&staging, bytes) {
                    Ok(()) => self.commit(&staging, digest).await,
                    Err(e) => Err(e),
                };
                if r.is_err() {
                    let _ = fs::remove_file(&staging);
                }
                r
            }
            Store::S3(s) => {
                s.client
                    .put(&s.key(digest), PutPayload::from(bytes.to_vec()))
                    .await?;
                Ok(())
            }
        }
    }

    pub async fn remove(&self, digest: &str) -> io::Result<()> {
        match self {
            Store::Local(l) => match fs::remove_file(l.path(digest)) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            },
            Store::S3(s) => match s.client.delete(&s.key(digest)).await {
                Err(e) if !not_found(&e) => Err(e.into()),
                _ => Ok(()),
            },
        }
    }

    pub async fn exists(&self, digest: &str) -> io::Result<bool> {
        match self {
            Store::Local(l) => Ok(l.path(digest).is_file()),
            Store::S3(s) => match s.client.head(&s.key(digest)).await {
                Ok(_) => Ok(true),
                Err(e) if not_found(&e) => Ok(false),
                Err(e) => Err(e.into()),
            },
        }
    }

    /// Open an object for `len` bytes from `start`. None when it is missing (C3).
    pub async fn open(&self, digest: &str, start: u64, len: u64) -> io::Result<Option<Opened>> {
        match self {
            Store::Local(l) => match File::open(l.path(digest)) {
                Ok(f) => Ok(Some(Opened::File(Arc::new(f)))),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Store::S3(s) => {
                let key = s.key(digest);
                if len == 0 {
                    return Ok(self
                        .exists(digest)
                        .await?
                        .then(|| Opened::Body(crate::util::empty())));
                }
                let opts = GetOptions {
                    range: Some(GetRange::Bounded(start..start + len)),
                    ..Default::default()
                };
                match s.client.get_opts(&key, opts).await {
                    Ok(r) => {
                        let stream = r
                            .into_stream()
                            .map(|c| c.map(Frame::data).map_err(|e| Box::new(e) as BoxError));
                        Ok(Some(Opened::Body(StreamBody::new(stream).boxed_unsync())))
                    }
                    Err(e) if not_found(&e) => Ok(None),
                    Err(e) => Err(e.into()),
                }
            }
        }
    }

    /// A whole small object (a manifest). None when it is missing.
    pub async fn read_all(&self, digest: &str) -> io::Result<Option<Bytes>> {
        match self {
            Store::Local(l) => match fs::read(l.path(digest)) {
                Ok(b) => Ok(Some(Bytes::from(b))),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            },
            Store::S3(s) => match s.client.get(&s.key(digest)).await {
                Ok(r) => Ok(Some(r.bytes().await?)),
                Err(e) if not_found(&e) => Ok(None),
                Err(e) => Err(e.into()),
            },
        }
    }

    /// Every committed object with its modification time (ms), for the orphan sweep (E5).
    pub async fn list(&self) -> io::Result<Vec<(String, i64)>> {
        match self {
            Store::Local(l) => Ok(l.list()),
            Store::S3(s) => {
                let base = if s.prefix.is_empty() {
                    ObjPath::from("sha256")
                } else {
                    ObjPath::from(format!("{}/sha256", s.prefix))
                };
                let mut out = Vec::new();
                let mut stream = s.client.list(Some(&base));
                while let Some(m) = stream.next().await {
                    let m = m?;
                    if let Some(name) = m.location.filename()
                        && is_hex64(name)
                    {
                        out.push((format!("sha256:{name}"), m.last_modified.timestamp_millis()));
                    }
                }
                Ok(out)
            }
        }
    }
}
