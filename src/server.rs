//! Accept loop, connection I/O and graceful shutdown (SPEC T1–T3, Z2).
//!
//! sailfish runs its own `hyper-util` accept loop instead of a framework
//! server so every plain TCP connection can be wrapped in `ZcStream`, the I/O
//! type that turns zero-copy placeholders into `sendfile` (zerocopy.rs).
//! HTTP/1 is built with `writev(true)`, so hyper queues body buffers and
//! hands them to `poll_write_vectored` unchanged.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use tokio::net::TcpListener;

use crate::app::App;
use crate::cache::zerocopy::ZcStream;

/// Request header read limit (T2).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How long in-flight requests may run after a shutdown signal (T3).
pub const SHUTDOWN_DRAIN: Duration = Duration::from_secs(25);

/// Serve until `shutdown` resolves, then stop accepting and drain in-flight
/// requests for at most `SHUTDOWN_DRAIN`.
pub async fn serve(listener: TcpListener, app: Arc<App>, shutdown: impl Future<Output = ()>) {
    serve_with(listener, app, shutdown, HEADER_READ_TIMEOUT).await
}

/// `serve` with a different header read timeout (tests of T2).
pub async fn serve_with(
    listener: TcpListener,
    app: Arc<App>,
    shutdown: impl Future<Output = ()>,
    header_timeout: Duration,
) {
    let graceful = GracefulShutdown::new();
    let mut builder = http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(header_timeout)
        .writev(true)
        .keep_alive(true);
    let builder = Arc::new(builder);
    tokio::pin!(shutdown);

    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    // EMFILE and friends: back off instead of spinning.
                    app.log.warn(&format!("[Server] accept failed: {e}"));
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let _ = stream.set_nodelay(true);
        let zc = ZcStream::new(stream);
        let regions = app.zero_copy_connections().then(|| zc.regions());
        let app = app.clone();
        let svc = service_fn(move |req| {
            let app = app.clone();
            let regions = regions.clone();
            async move { Ok::<_, Infallible>(app.handle(req, peer_ip(peer), regions.as_ref()).await) }
        });
        let conn = builder.serve_connection(TokioIo::new(zc), svc);
        let watched = graceful.watch(conn);
        tokio::spawn(async move {
            // Client resets and timeouts are routine for a public endpoint.
            let _ = watched.await;
        });
    }

    drop(listener);
    if tokio::time::timeout(SHUTDOWN_DRAIN, graceful.shutdown())
        .await
        .is_err()
    {
        app.log.warn(&format!(
            "[Server] drain timed out after {}s",
            SHUTDOWN_DRAIN.as_secs()
        ));
    }
}

fn peer_ip(a: SocketAddr) -> std::net::IpAddr {
    a.ip()
}

/// Bind `listen` as one dual-stack socket when it is `[::]` (K9).
pub async fn bind(host: &str, port: u16) -> std::io::Result<TcpListener> {
    let ip: std::net::IpAddr = match host.parse() {
        Ok(ip) => ip,
        Err(_) => {
            let mut addrs = tokio::net::lookup_host((host, port)).await?;
            return match addrs.next() {
                Some(a) => TcpListener::bind(a).await,
                None => Err(std::io::Error::other(format!("{host}: no address"))),
            };
        }
    };
    let addr = SocketAddr::new(ip, port);
    let socket = if ip.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.set_reuseaddr(true)?;
    if ip.is_ipv6() && ip.is_unspecified() {
        // Accept IPv4 too (IPv4-mapped peers are logged as IPv4, O2).
        let s2 = socket2_v6only_off(&socket);
        s2?;
    }
    socket.bind(addr)?;
    socket.listen(1024)
}

#[cfg(unix)]
fn socket2_v6only_off(socket: &tokio::net::TcpSocket) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let off: libc_int = 0;
    // SAFETY: setsockopt on a valid socket fd with a pointer to a live int.
    let r = unsafe {
        setsockopt(
            socket.as_raw_fd(),
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&off as *const libc_int).cast(),
            std::mem::size_of::<libc_int>() as u32,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[allow(non_camel_case_types)]
type libc_int = i32;
const IPPROTO_IPV6: i32 = 41;
#[cfg(target_os = "linux")]
const IPV6_V6ONLY: i32 = 26;
#[cfg(not(target_os = "linux"))]
const IPV6_V6ONLY: i32 = 27;

unsafe extern "C" {
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const std::ffi::c_void, len: u32) -> i32;
}
