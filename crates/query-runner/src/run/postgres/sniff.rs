//! Reading column type OIDs off the wire: a RowDescription sniffer wrapped around the plain
//! and TLS streams.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};

use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_postgres::tls::TlsConnect;

use super::CONN_TAG_PREFIX;

pub(super) type OidQueue = Arc<Mutex<VecDeque<Vec<u32>>>>;

#[derive(Default)]
pub(super) struct SimpleOidRegistry {
    next_id: AtomicU64,
    pending_by_tag: Mutex<HashMap<u64, OidQueue>>,
    by_cache_ptr: Mutex<HashMap<usize, OidQueue>>,
}

impl SimpleOidRegistry {
    pub(super) fn next_tag_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn register_tag(&self, tag_id: u64, queue: OidQueue) {
        self.pending_by_tag.lock().insert(tag_id, queue);
    }

    pub(super) fn bind_client(&self, cache_ptr: usize, tag_id: u64) {
        let queue = self.pending_by_tag.lock().remove(&tag_id);
        if let Some(q) = queue {
            self.by_cache_ptr.lock().insert(cache_ptr, q);
        }
    }

    pub(super) fn forget(&self, cache_ptr: usize) {
        self.by_cache_ptr.lock().remove(&cache_ptr);
    }

    pub(super) fn queue_for(&self, cache_ptr: usize) -> Option<OidQueue> {
        self.by_cache_ptr.lock().get(&cache_ptr).cloned()
    }
}

/// Captures `RowDescription` (`'T'`) column OIDs from the Postgres v3 backend wire stream
/// for simple-query connections, since `tokio_postgres::SimpleColumn` exposes names only.
pub(super) struct RowDescSniffer {
    pub(super) mode: SniffMode,
    header: [u8; 5],
    header_filled: usize,
    msg_tag: u8,
    body_remaining: usize,
    row_desc_buf: Vec<u8>,
    pub(super) queue: OidQueue,
    pub(super) registry: Arc<SimpleOidRegistry>,
}

impl RowDescSniffer {
    pub(super) fn new(mode: SniffMode, queue: OidQueue, registry: Arc<SimpleOidRegistry>) -> Self {
        Self {
            mode,
            header: [0; 5],
            header_filled: 0,
            msg_tag: 0,
            body_remaining: 0,
            row_desc_buf: Vec::new(),
            queue,
            registry,
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        if self.mode == SniffMode::Passthrough || bytes.is_empty() {
            return;
        }
        if self.mode == SniffMode::AwaitSslReply {
            let reply = bytes[0];
            bytes = &bytes[1..];
            if reply == b'N' {
                self.mode = SniffMode::Framing;
            } else {
                // WHY: On 'S' (or anything else), TLS handshake follows on this socket and
                // the SniffingTls wrapper above reads the decrypted v3 frames instead.
                self.mode = SniffMode::Passthrough;
                return;
            }
        }

        while !bytes.is_empty() {
            if self.body_remaining > 0 {
                let take = self.body_remaining.min(bytes.len());
                if self.msg_tag == b'T' {
                    self.row_desc_buf.extend_from_slice(&bytes[..take]);
                }
                bytes = &bytes[take..];
                self.body_remaining -= take;
                if self.body_remaining == 0 && self.msg_tag == b'T' {
                    self.handle_row_description();
                    self.row_desc_buf.clear();
                }
                continue;
            }

            let need = 5 - self.header_filled;
            let take = need.min(bytes.len());
            self.header[self.header_filled..self.header_filled + take]
                .copy_from_slice(&bytes[..take]);
            self.header_filled += take;
            bytes = &bytes[take..];

            if self.header_filled == 5 {
                self.header_filled = 0;
                self.msg_tag = self.header[0];
                let len = i32::from_be_bytes([
                    self.header[1],
                    self.header[2],
                    self.header[3],
                    self.header[4],
                ]);
                if len >= 4 {
                    self.body_remaining = (len - 4) as usize;
                    if self.msg_tag == b'T' {
                        self.row_desc_buf.clear();
                        if self.body_remaining == 0 {
                            self.handle_row_description();
                        }
                    }
                } else {
                    self.mode = SniffMode::Passthrough;
                    return;
                }
            }
        }
    }

    fn handle_row_description(&self) {
        let buf = &self.row_desc_buf;
        if buf.len() < 2 {
            return;
        }
        let field_count = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        let mut pos = 2usize;
        let mut first_name: Option<&str> = None;
        let mut oids = Vec::with_capacity(field_count);

        for idx in 0..field_count {
            let Some(nul_rel) = buf[pos..].iter().position(|&b| b == 0) else {
                return;
            };
            if idx == 0 {
                first_name = std::str::from_utf8(&buf[pos..pos + nul_rel]).ok();
            }
            pos += nul_rel + 1;
            // Fixed 18-byte field descriptor: table_oid(4) + attr_num(2) + type_oid(4) +
            // type_size(2) + type_mod(4) + format_code(2).
            if pos + 18 > buf.len() {
                return;
            }
            let type_oid =
                u32::from_be_bytes([buf[pos + 6], buf[pos + 7], buf[pos + 8], buf[pos + 9]]);
            oids.push(type_oid);
            pos += 18;
        }

        if field_count == 1
            && let Some(name) = first_name
            && let Some(rest) = name.strip_prefix(CONN_TAG_PREFIX)
            && let Ok(tag_id) = rest.parse::<u64>()
        {
            self.registry.register_tag(tag_id, Arc::clone(&self.queue));
            return;
        }

        self.queue.lock().push_back(oids);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SniffMode {
    /// Waiting for the 1-byte `'S'`/`'N'` SSL negotiation reply under `sslmode=prefer`.
    AwaitSslReply,
    /// Actively framing Postgres v3 backend messages.
    Framing,
    /// Inactive passthrough (TLS layer above handles framing).
    Passthrough,
}

pub(super) struct SniffingStream<S> {
    pub(super) inner: S,
    pub(super) sniffer: RowDescSniffer,
}

impl<S: Unpin> Unpin for SniffingStream<S> {}

impl<S: AsyncRead + Unpin> AsyncRead for SniffingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let after = buf.filled().len();
            if after > before {
                self.sniffer.feed(&buf.filled()[before..after]);
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SniffingStream<S> {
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

pub(super) struct SniffingTlsStream<S> {
    pub(super) inner: SniffingStream<S>,
}

impl<S: Unpin> Unpin for SniffingTlsStream<S> {}

impl<S: AsyncRead + Unpin> AsyncRead for SniffingTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SniffingTlsStream<S> {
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

pub(super) struct SniffingTlsConnect<T> {
    pub(super) inner: T,
    pub(super) queue: OidQueue,
    pub(super) registry: Arc<SimpleOidRegistry>,
}

impl<S, T> TlsConnect<S> for SniffingTlsConnect<T>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T: TlsConnect<S> + Send + 'static,
    T::Stream: tokio_postgres::tls::TlsStream + Unpin + Send + 'static,
    T::Future: Send + 'static,
{
    type Stream = SniffingTlsStream<T::Stream>;
    type Error = T::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Stream, Self::Error>> + Send>>;

    fn connect(self, stream: S) -> Self::Future {
        let fut = self.inner.connect(stream);
        let queue = self.queue;
        let registry = self.registry;
        Box::pin(async move {
            let tls_stream = fut.await?;
            Ok(SniffingTlsStream {
                inner: SniffingStream {
                    inner: tls_stream,
                    sniffer: RowDescSniffer::new(SniffMode::Framing, queue, registry),
                },
            })
        })
    }
}

impl<S: tokio_postgres::tls::TlsStream + Unpin> tokio_postgres::tls::TlsStream
    for SniffingTlsStream<S>
{
    fn channel_binding(&self) -> tokio_postgres::tls::ChannelBinding {
        self.inner.inner.channel_binding()
    }
}
