//! Serving HTTP: TLS, the listener, each connection's service, idle timeouts and draining.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::time::{Sleep, sleep};
use tokio_rustls::TlsAcceptor;
use tower_service::Service;

use crate::config;
use crate::http::WarnCallback;
use crate::log::Event;

use super::{BootError, HttpServerConfig, SHUTDOWN_TIMEOUT};

pub(super) fn load_tls_acceptor(tls: &config::Tls) -> Result<TlsAcceptor, BootError> {
    let cert_iter = CertificateDer::pem_file_iter(&tls.cert)
        .map_err(|err| BootError::Tls(format!("read cert {}: {err}", tls.cert)))?;
    let mut certs = Vec::new();
    for entry in cert_iter {
        let cert =
            entry.map_err(|err| BootError::Tls(format!("parse cert {}: {err}", tls.cert)))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(BootError::Tls(format!(
            "no certificates found in {}",
            tls.cert
        )));
    }

    let key = PrivateKeyDer::from_pem_file(&tls.key)
        .map_err(|err| BootError::Tls(format!("read key {}: {err}", tls.key)))?;

    let server_config = rustls::ServerConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| BootError::Tls(format!("configure tls versions: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| BootError::Tls(format!("build tls server config: {err}")))?;

    Ok(TlsAcceptor::from(Arc::new(server_config)))
}

pub(super) async fn bind_listener(addr: &str) -> Result<TcpListener, BootError> {
    // WHY: bare `:port` binds dual-stack IPv6+IPv4 (private networks are often IPv6),
    // falling back to IPv4-only when the host kernel has IPv6 disabled.
    if addr.starts_with(':') {
        let dual_stack = format!("[::]{addr}");
        if let Ok(listener) = TcpListener::bind(&dual_stack).await {
            return Ok(listener);
        }
        let ipv4 = format!("0.0.0.0{addr}");
        return TcpListener::bind(&ipv4)
            .await
            .map_err(|source| BootError::Bind {
                addr: addr.to_owned(),
                source,
            });
    }

    TcpListener::bind(addr)
        .await
        .map_err(|source| BootError::Bind {
            addr: addr.to_owned(),
            source,
        })
}

pub(super) async fn serve_listener(
    listener: TcpListener,
    router: Router,
    http_cfg: HttpServerConfig,
    tls_acceptor: Option<TlsAcceptor>,
    mut shutdown_rx: watch::Receiver<bool>,
    err_tx: mpsc::Sender<String>,
    warn: WarnCallback,
) {
    let graceful = GracefulShutdown::new();

    loop {
        let accepted = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            result = listener.accept() => result,
        };

        let (stream, peer_addr) = match accepted {
            Ok(pair) => pair,
            Err(err) => {
                if is_transient_accept_error(&err) {
                    warn(
                        &Event::new("accept failed")
                            .field("addr", &http_cfg.addr)
                            .field("error", err),
                    );
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
                let _ = err_tx
                    .send(format!("listener {} failed: {err}", http_cfg.addr))
                    .await;
                break;
            }
        };

        let _ = stream.set_nodelay(true);
        let router = router.clone();
        let watcher = graceful.watcher();
        let tls = tls_acceptor.clone();
        let cfg = http_cfg.clone();

        tokio::spawn(async move {
            let active = Arc::new(AtomicUsize::new(0));
            let svc = connection_service(router, peer_addr, Arc::clone(&active));
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(cfg.read_header_timeout);

            if let Some(acceptor) = tls {
                let Ok(Ok(tls_stream)) =
                    tokio::time::timeout(cfg.read_header_timeout, acceptor.accept(stream)).await
                else {
                    return;
                };
                let io = TokioIo::new(IdleTimeoutIo::new(tls_stream, active, cfg.idle_timeout));
                let conn = builder.serve_connection(io, svc);
                let _ = watcher.watch(conn).await;
            } else {
                let io = TokioIo::new(IdleTimeoutIo::new(stream, active, cfg.idle_timeout));
                let conn = builder.serve_connection(io, svc);
                let _ = watcher.watch(conn).await;
            }
        });
    }

    let _ = tokio::time::timeout(SHUTDOWN_TIMEOUT, graceful.shutdown()).await;
}

pub(super) type BoxedResponseFuture = Pin<
    Box<dyn Future<Output = Result<hyper::Response<TrackedBody>, std::convert::Infallible>> + Send>,
>;

fn connection_service(
    router: Router,
    peer_addr: SocketAddr,
    active: Arc<AtomicUsize>,
) -> impl hyper::service::Service<
    hyper::Request<Incoming>,
    Response = hyper::Response<TrackedBody>,
    Error = std::convert::Infallible,
    Future = BoxedResponseFuture,
> {
    service_fn(
        move |req: hyper::Request<Incoming>| -> BoxedResponseFuture {
            let mut router = router.clone();
            let guard = ActiveGuard::enter(Arc::clone(&active));
            Box::pin(async move {
                let mut req = req.map(Body::new);
                req.extensions_mut().insert(ConnectInfo(peer_addr));
                let res = router.call(req).await;
                res.map(|response| {
                    response.map(|body| TrackedBody {
                        inner: body,
                        _guard: guard,
                    })
                })
            })
        },
    )
}

pub(super) struct ActiveGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveGuard {
    fn enter(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) struct TrackedBody {
    inner: Body,
    _guard: ActiveGuard,
}

impl HttpBody for TrackedBody {
    type Data = hyper::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Closes an idle keep-alive connection if no bytes arrive within `idle_timeout`
/// while zero requests are active on the connection.
pub(super) struct IdleTimeoutIo<S> {
    inner: S,
    active: Arc<AtomicUsize>,
    pub(super) idle_timeout: Duration,
    idle_sleep: Option<Pin<Box<Sleep>>>,
}

impl<S> IdleTimeoutIo<S> {
    pub(super) fn new(inner: S, active: Arc<AtomicUsize>, idle_timeout: Duration) -> Self {
        Self {
            inner,
            active,
            idle_timeout,
            idle_sleep: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTimeoutIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.active.load(Ordering::Acquire) > 0 {
            this.idle_sleep = None;
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(result) => {
                this.idle_sleep = None;
                Poll::Ready(result)
            }
            Poll::Pending => {
                let timer = this
                    .idle_sleep
                    .get_or_insert_with(|| Box::pin(sleep(this.idle_timeout)));
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection idle timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}
