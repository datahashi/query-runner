//! Opening every socket through the egress guard, and the stream a refused connect leaves.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use deadpool_postgres::Connect;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};

use crate::egress::Guard;

use super::sniff::SimpleOidRegistry;
use super::tls::{PgTls, TlsPolicy};

pub(super) struct GuardedConnect {
    pub(super) guard: Guard,
    pub(super) targets: Vec<(String, u16)>,
    pub(super) connect_timeout: Duration,
    pub(super) tls: PgTls,
    pub(super) tls_policy: TlsPolicy,
    pub(super) simple_oids: Option<Arc<SimpleOidRegistry>>,
}

impl Connect for GuardedConnect {
    fn connect(
        &self,
        pg_config: &Config,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<(Client, JoinHandle<()>), tokio_postgres::Error>>
                + Send
                + '_,
        >,
    > {
        let pg_config = pg_config.clone();
        let guard = self.guard;
        let targets = self.targets.clone();
        let connect_timeout = self.connect_timeout;
        let tls = self.tls.clone();
        let tls_policy = self.tls_policy;
        let simple_oids = self.simple_oids.clone();
        Box::pin(async move {
            let mut last_err: Option<tokio_postgres::Error> = None;
            let mut last_io_err: Option<io::Error> = None;
            for (host, port) in &targets {
                let stream = match guard.connect(host, *port, connect_timeout).await {
                    Ok(s) => s,
                    Err(egress_err) => {
                        last_io_err = Some(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            egress_err.to_string(),
                        ));
                        continue;
                    }
                };
                let res = match &simple_oids {
                    Some(registry) => {
                        tls.connect_raw_sniffed(
                            &pg_config,
                            host,
                            stream,
                            tls_policy,
                            Arc::clone(registry),
                        )
                        .await
                    }
                    None => tls.connect_raw(&pg_config, host, stream).await,
                };
                match res {
                    Ok(pair) => return Ok(pair),
                    Err(err) => last_err = Some(err),
                }
            }
            if let Some(err) = last_err {
                return Err(err);
            }
            let io_err = last_io_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::ConnectionRefused, "egress refused")
            });
            // WHY: Drive connect_raw over an immediately-failing in-memory stream so
            // deadpool_postgres::Connect receives a tokio_postgres::Error without
            // opening any network socket.
            match pg_config
                .connect_raw(RejectedStream::new(io_err), NoTls)
                .await
            {
                Ok(_) => unreachable!("RejectedStream always errors on first I/O"),
                Err(err) => Err(err),
            }
        })
    }
}

/// In-memory transport that fails immediately on the first read or write without
/// touching the network.
pub(super) struct RejectedStream {
    pub(super) err: Option<io::Error>,
}

impl RejectedStream {
    pub(super) fn new(err: io::Error) -> Self {
        Self { err: Some(err) }
    }

    fn take_err(&mut self) -> io::Error {
        self.err.take().unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::PermissionDenied, "connection refused")
        })
    }
}

impl AsyncRead for RejectedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(self.take_err()))
    }
}

impl AsyncWrite for RejectedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(self.take_err()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(self.take_err()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
