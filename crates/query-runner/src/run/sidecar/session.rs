//! A live sidecar process: its pending queries and the reader that routes its replies.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use parking_lot::Mutex as SyncMutex;
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::process::Child;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;

use crate::run::{Column, RunError};

use super::QUERY_EVENT_BUFFER;
use super::wire::{ClientMessage, WireDone, WireError};

pub(super) enum SessionEvent {
    Columns(Vec<Column>),
    Row(Vec<Value>),
    Done(WireDone),
    Error(WireError),
}

pub(super) type PendingMap = Arc<SyncMutex<HashMap<u64, mpsc::Sender<SessionEvent>>>>;

pub(super) struct LiveSession {
    pub(super) next_id: AtomicU64,
    pub(super) writer: Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    pub(super) pending: PendingMap,
    pub(super) dead: Arc<AtomicBool>,
    pub(super) reader_task: tokio::task::JoinHandle<()>,
    pub(super) child: SyncMutex<Option<Child>>,
    pub(super) live_pid: Arc<SyncMutex<Option<u32>>>,
}

impl LiveSession {
    pub(super) fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    pub(super) fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(super) fn register(&self, id: u64) -> mpsc::Receiver<SessionEvent> {
        let (tx, rx) = mpsc::channel(QUERY_EVENT_BUFFER);
        let mut map = self.pending.lock();
        if !self.is_dead() {
            map.insert(id, tx);
        }
        rx
    }

    pub(super) fn unregister(&self, id: u64) {
        self.pending.lock().remove(&id);
    }

    pub(super) async fn send(&self, msg: &ClientMessage<'_>) -> Result<(), RunError> {
        let mut encoded = serde_json::to_string(msg).map_err(|err| RunError::Unreachable {
            detail: Some(format!("sidecar encode error: {err}")),
        })?;
        encoded.push('\n');
        let mut writer = self.writer.lock().await;
        if let Err(err) = writer.write_all(encoded.as_bytes()).await {
            self.mark_dead();
            return Err(RunError::Unreachable {
                detail: Some(format!("sidecar write failed: {err}")),
            });
        }
        if let Err(err) = writer.flush().await {
            self.mark_dead();
            return Err(RunError::Unreachable {
                detail: Some(format!("sidecar flush failed: {err}")),
            });
        }
        Ok(())
    }

    fn mark_dead(&self) {
        self.dead.store(true, Ordering::SeqCst);
        *self.live_pid.lock() = None;
        self.pending.lock().clear();
    }

    pub(super) async fn shutdown(&self) {
        let _ = self.send(&ClientMessage::Close).await;
        self.mark_dead();
        self.reader_task.abort();
        *self.child.lock() = None;
    }
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        self.mark_dead();
        self.reader_task.abort();
        *self.child.lock() = None;
    }
}

pub(super) struct PendingGuard {
    pub(super) session: Arc<LiveSession>,
    pub(super) id: u64,
    active: bool,
}

impl PendingGuard {
    pub(super) fn new(session: Arc<LiveSession>, id: u64) -> Self {
        Self {
            session,
            id,
            active: true,
        }
    }

    pub(super) fn finish(mut self) {
        self.active = false;
        self.session.unregister(self.id);
    }
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.active {
            self.session.unregister(self.id);
            let session = Arc::clone(&self.session);
            let id = self.id;
            tokio::spawn(async move {
                let _ = session.send(&ClientMessage::Cancel { id }).await;
            });
        }
    }
}

pub(super) async fn write_and_flush(
    writer: &mut (impl AsyncWrite + Unpin),
    bytes: &[u8],
) -> std::io::Result<()> {
    writer.write_all(bytes).await?;
    writer.flush().await
}

pub(super) async fn await_with_deadline<F, T>(
    deadline: Option<Instant>,
    fut: F,
) -> Result<T, RunError>
where
    F: std::future::Future<Output = T>,
{
    match deadline {
        Some(at) => tokio::time::timeout_at(at, fut)
            .await
            .map_err(|_| RunError::Timeout),
        None => Ok(fut.await),
    }
}
