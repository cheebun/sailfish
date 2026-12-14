//! Zero-copy cache hits (SPEC Z1–Z5).
//!
//! hyper only accepts body data as buffers, so a zero-copy body does not
//! carry the file's bytes. On its first poll it registers `(file, offset,
//! length)` in a per-connection FIFO, then yields placeholder `Bytes` of
//! exactly `length` bytes: slices of one static all-zero array, recognised by
//! address. HTTP/1 runs with `writev(true)`, so hyper queues those buffers
//! unchanged and hands them to `poll_write_vectored`. The connection I/O
//! wrapper (`ZcStream`) writes ordinary buffers with `writev` and replaces
//! placeholder bytes, in order, by `sendfile(2)` from the front region.
//!
//! Invariant (Z3): placeholder bytes never reach the socket. A placeholder
//! without a region, or a file that ends early, fails the write and hyper
//! closes the connection.
//!
//! On Linux the region is sent with a real `sendfile`. Elsewhere the same
//! protocol can run with a read-and-write emulation (tests only, so the
//! mechanism is exercised on every platform); production uses the copy path.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::util::{Body, BoxError};

static ZEROS: [u8; 65536] = [0; 65536];

/// Whether `b` is (part of) a placeholder buffer.
pub fn is_placeholder(b: &[u8]) -> bool {
    let start = ZEROS.as_ptr() as usize;
    let p = b.as_ptr() as usize;
    !b.is_empty() && p >= start && p + b.len() <= start + ZEROS.len()
}

struct Region {
    file: Arc<File>,
    offset: u64,
    remaining: u64,
}

/// The file regions of one connection, in the order their placeholders appear.
#[derive(Clone, Default)]
pub struct Regions(Arc<Mutex<VecDeque<Region>>>);

pub struct ZeroCopyBody {
    regions: Regions,
    pending: Option<Region>,
    remaining: u64,
}

impl HttpBody for ZeroCopyBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        if let Some(r) = this.pending.take() {
            this.regions.0.lock().unwrap().push_back(r);
        }
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let n = this.remaining.min(ZEROS.len() as u64) as usize;
        this.remaining -= n as u64;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&ZEROS[..n])))))
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0 && self.pending.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.remaining)
    }
}

/// A body that sends `len` bytes of `file` from `offset` with sendfile.
pub fn body(regions: Regions, file: Arc<File>, offset: u64, len: u64) -> Body {
    ZeroCopyBody {
        regions,
        pending: Some(Region {
            file,
            offset,
            remaining: len,
        }),
        remaining: len,
    }
    .boxed_unsync()
}

/// Connection I/O that turns placeholder buffers into sendfile calls.
pub struct ZcStream {
    inner: TcpStream,
    regions: Regions,
}

impl ZcStream {
    pub fn new(inner: TcpStream) -> ZcStream {
        ZcStream {
            inner,
            regions: Regions::default(),
        }
    }

    pub fn regions(&self) -> Regions {
        self.regions.clone()
    }

    fn poll_region(&mut self, cx: &mut Context<'_>, want: usize) -> Poll<io::Result<usize>> {
        let (file, offset, count) = {
            let q = self.regions.0.lock().unwrap();
            let Some(r) = q.front() else {
                return Poll::Ready(Err(io::Error::other(
                    "zero-copy placeholder without a file region",
                )));
            };
            (
                r.file.clone(),
                r.offset,
                r.remaining.min(want as u64) as usize,
            )
        };
        let n = ready!(send_file(&self.inner, cx, &file, offset, count))?;
        if n == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "cached file ended early",
            )));
        }
        let mut q = self.regions.0.lock().unwrap();
        if let Some(r) = q.front_mut() {
            r.offset += n as u64;
            r.remaining -= n as u64;
            if r.remaining == 0 {
                q.pop_front();
            }
        }
        Poll::Ready(Ok(n))
    }
}

#[cfg(target_os = "linux")]
fn send_file(
    sock: &TcpStream,
    cx: &mut Context<'_>,
    file: &File,
    offset: u64,
    count: usize,
) -> Poll<io::Result<usize>> {
    loop {
        ready!(sock.poll_write_ready(cx))?;
        let mut off = offset;
        let r = sock.try_io(tokio::io::Interest::WRITABLE, || {
            rustix::fs::sendfile(sock, file, Some(&mut off), count).map_err(io::Error::from)
        });
        match r {
            Ok(n) => return Poll::Ready(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Poll::Ready(Err(e)),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn send_file(
    sock: &TcpStream,
    cx: &mut Context<'_>,
    file: &File,
    offset: u64,
    count: usize,
) -> Poll<io::Result<usize>> {
    use std::os::unix::fs::FileExt;
    let mut buf = vec![0u8; count.min(ZEROS.len())];
    let m = file.read_at(&mut buf, offset)?;
    if m == 0 {
        return Poll::Ready(Ok(0));
    }
    loop {
        ready!(sock.poll_write_ready(cx))?;
        match sock.try_write(&buf[..m]) {
            Ok(n) => return Poll::Ready(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Poll::Ready(Err(e)),
        }
    }
}

impl AsyncRead for ZcStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ZcStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if is_placeholder(buf) {
            this.poll_region(cx, buf.len())
        } else {
            Pin::new(&mut this.inner).poll_write(cx, buf)
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let Some(first) = bufs.iter().position(|b| !b.is_empty()) else {
            return Pin::new(&mut this.inner).poll_write_vectored(cx, bufs);
        };
        let bufs = &bufs[first..];
        if is_placeholder(&bufs[0]) {
            return this.poll_region(cx, bufs[0].len());
        }
        let n = bufs
            .iter()
            .position(|b| is_placeholder(b))
            .unwrap_or(bufs.len());
        Pin::new(&mut this.inner).poll_write_vectored(cx, &bufs[..n])
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn pair() -> (ZcStream, TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let c = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (s, _) = l.accept().await.unwrap();
        (ZcStream::new(s), c)
    }

    #[tokio::test]
    async fn z3_placeholder_without_region_fails_the_write() {
        let (mut zc, _peer) = pair().await;
        let err = zc.write_all(&ZEROS[..10]).await.unwrap_err();
        assert!(err.to_string().contains("without a file region"));
    }

    #[tokio::test]
    async fn z3_truncated_file_fails_the_write() {
        let (mut zc, _peer) = pair().await;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        std::fs::write(&p, b"abc").unwrap();
        let mut b = body(zc.regions(), Arc::new(File::open(&p).unwrap()), 0, 10);
        let frame = b.frame().await.unwrap().unwrap().into_data().unwrap();
        zc.write_all(&frame[..3]).await.unwrap();
        assert!(zc.write_all(&frame[3..]).await.is_err());
    }

    #[tokio::test]
    async fn z2_placeholders_become_file_bytes_in_order() {
        let (mut zc, mut peer) = pair().await;
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("f");
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let file = Arc::new(File::open(&p).unwrap());
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            peer.read_to_end(&mut got).await.unwrap();
            got
        });
        zc.write_all(b"head:").await.unwrap();
        let mut b = body(zc.regions(), file, 1000, 150_000);
        while let Some(f) = b.frame().await {
            let d = f.unwrap().into_data().unwrap();
            let slices = [IoSlice::new(b""), IoSlice::new(&d)];
            let mut done = 0;
            while done < d.len() {
                let n = zc.write_vectored(&slices[..]).await.unwrap();
                assert!(n > 0);
                done += n;
                if done < d.len() {
                    zc.write_all(&d[done..]).await.unwrap();
                    done = d.len();
                }
            }
        }
        zc.write_all(b":tail").await.unwrap();
        zc.shutdown().await.unwrap();
        drop(zc);
        let got = reader.await.unwrap();
        assert_eq!(&got[..5], b"head:");
        assert_eq!(&got[5..got.len() - 5], &data[1000..151_000]);
        assert_eq!(&got[got.len() - 5..], b":tail");
    }
}
