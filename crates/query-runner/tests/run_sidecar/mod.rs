//! The out-of-process warehouse sidecar: its executor against a fake over pipes, its answers
//! against the native drivers' answers, and the real binary's egress guard.

#![cfg(feature = "sidecar")]

use query_runner::BoxFuture;
mod fake;
mod guards;
mod native;
mod real;

use query_runner::egress::Mode;
use query_runner::run::Column;
use query_runner::run::RowControl;
use query_runner::run::RowSink;
use query_runner::run::RunError;
use query_runner::run::SidecarConfig;
use query_runner::run::SidecarSpawner;
use query_runner::run::SinkError;
use query_runner::run::SpawnedSidecar;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncWriteExt;

type FakeHandler = Arc<
    dyn Fn(
            usize,
            tokio::io::DuplexStream,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>
        + Send
        + Sync,
>;

struct DuplexSpawner {
    spawns: Arc<AtomicUsize>,
    handler: FakeHandler,
}

impl DuplexSpawner {
    fn new<F, Fut>(handler: F) -> (Self, Arc<AtomicUsize>)
    where
        F: Fn(usize, tokio::io::DuplexStream) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let spawns = Arc::new(AtomicUsize::new(0));
        let spawner = Self {
            spawns: Arc::clone(&spawns),
            handler: Arc::new(move |attempt, stream| Box::pin(handler(attempt, stream))),
        };
        (spawner, spawns)
    }
}

impl SidecarSpawner for DuplexSpawner {
    fn spawn<'a>(&'a self) -> BoxFuture<'a, Result<SpawnedSidecar, RunError>> {
        Box::pin(async move {
            let attempt = self.spawns.fetch_add(1, Ordering::SeqCst) + 1;
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let (reader, writer) = tokio::io::split(client_io);
            let handler = Arc::clone(&self.handler);
            tokio::spawn(async move {
                handler(attempt, server_io).await;
            });
            Ok(SpawnedSidecar::from_pipes(
                Box::new(reader),
                Box::new(writer),
            ))
        })
    }
}

async fn read_json_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> Option<Value> {
    let mut line = String::new();
    match reader.read_line(&mut line).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(serde_json::from_str(line.trim()).expect("valid json line")),
    }
}

async fn write_json_line<W: AsyncWriteExt + Unpin>(writer: &mut W, value: &Value) {
    let mut line = serde_json::to_string(value).expect("serialize json line");
    line.push('\n');
    let _ = writer.write_all(line.as_bytes()).await;
    let _ = writer.flush().await;
}

fn test_config(dsn: &str, max_conns: usize) -> SidecarConfig {
    SidecarConfig {
        engine: "snowflake".to_owned(),
        dsn: dsn.to_owned(),
        max_conns,
        egress: Mode::PublicOnly,
        allow_private: false,
        binary: PathBuf::from("/nonexistent/query-runner-sidecar"),
    }
}

struct StopAfterSink {
    stop_after: usize,
    columns: Vec<Column>,
    rows: Vec<Vec<Value>>,
    columns_called: usize,
}

impl StopAfterSink {
    fn new(stop_after: usize) -> Self {
        Self {
            stop_after,
            columns: Vec::new(),
            rows: Vec::new(),
            columns_called: 0,
        }
    }
}

impl RowSink for StopAfterSink {
    fn columns<'a>(&'a mut self, columns: Vec<Column>) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.columns_called += 1;
            self.columns = columns;
            Ok(())
        })
    }

    fn row<'a>(&'a mut self, row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
        Box::pin(async move {
            if self.rows.len() >= self.stop_after {
                return Ok(RowControl::Stop);
            }
            self.rows.push(row);
            Ok(RowControl::Continue)
        })
    }
}
