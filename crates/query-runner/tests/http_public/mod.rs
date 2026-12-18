//! Unit and integration tests for the public HTTP API, pool cache, and server limits.

use query_runner::BoxFuture;
mod access;
mod pools;
mod queries;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use parking_lot::Mutex;
use query_runner::config::{SharedConfig, Snapshot, Warehouse};
use query_runner::http::{ExecutorFactory, Server, ServerOptions};
use query_runner::run::{Column, Executor, QueryResult, RowSink, RunError, StreamResult};
use query_runner::{audit, config};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tower::ServiceExt;

const TEST_KEY: &str = "test-runner-key";

#[derive(Default)]
struct StubExecutor {
    state: Mutex<StubState>,
    block: Option<Arc<Notify>>,
    entered: Option<Arc<Notify>>,
}

impl StubExecutor {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn with_result(result: QueryResult) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(StubState {
                result: Some(result),
                ..StubState::default()
            }),
            block: None,
            entered: None,
        })
    }

    fn with_ping_error(detail: &str) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(StubState {
                ping_err: Some(detail.to_owned()),
                ..StubState::default()
            }),
            block: None,
            entered: None,
        })
    }

    fn blocking() -> (Arc<Self>, Arc<Notify>, Arc<Notify>) {
        let block = Arc::new(Notify::new());
        let entered = Arc::new(Notify::new());
        let exec = Arc::new(Self {
            state: Mutex::new(StubState::default()),
            block: Some(Arc::clone(&block)),
            entered: Some(Arc::clone(&entered)),
        });
        (exec, block, entered)
    }

    fn last_sql(&self) -> String {
        self.state.lock().last_sql.clone()
    }

    fn last_args(&self) -> Vec<Value> {
        self.state.lock().last_args.clone()
    }

    fn last_max_rows(&self) -> usize {
        self.state.lock().last_max_rows
    }

    fn last_timeout(&self) -> Option<Duration> {
        self.state.lock().last_timeout
    }

    fn is_closed(&self) -> bool {
        self.state.lock().closed
    }
}

impl Executor for StubExecutor {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
        Box::pin(async move {
            if let Some(entered) = &self.entered {
                entered.notify_one();
            }
            if let Some(block) = &self.block {
                block.notified().await;
            }
            let result = {
                let mut guard = self.state.lock();
                guard.last_sql = sql.to_owned();
                guard.last_args = args.to_vec();
                guard.last_max_rows = max_rows;
                guard.last_timeout = timeout;
                guard.result.clone()
            };
            Ok(result.unwrap_or_else(|| QueryResult {
                columns: vec![Column {
                    name: "id".to_owned(),
                    type_name: "int4".to_owned(),
                }],
                rows: vec![vec![json!("SECRET_CELL_VALUE")]],
                row_count: 1,
                truncated: false,
                bytes_scanned: 0,
            }))
        })
    }

    fn stream<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        _max_rows: usize,
        _timeout: Option<Duration>,
        _sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move { Err(RunError::opaque_unreachable()) })
    }

    fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move {
            let err = self.state.lock().ping_err.clone();
            match err {
                Some(detail) => Err(RunError::Unreachable {
                    detail: Some(detail),
                }),
                None => Ok(()),
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.state.lock().closed = true;
        })
    }

    fn reload<'a>(&'a self) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move {
            self.state.lock().reloaded += 1;
            Ok(())
        })
    }
}

/// The problem document the runner answers for an error.
fn problem(status: StatusCode, code: &str, detail: &str, request_id: &str) -> Value {
    json!({
        "type": "about:blank",
        "title": status.canonical_reason().unwrap(),
        "status": status.as_u16(),
        "detail": detail,
        "code": code,
        "request_id": request_id,
    })
}

#[derive(Default)]
struct StubState {
    last_sql: String,
    last_args: Vec<Value>,
    last_max_rows: usize,
    last_timeout: Option<Duration>,
    result: Option<QueryResult>,
    ping_err: Option<String>,
    closed: bool,
    reloaded: usize,
}

struct FixedFactory {
    exec: Arc<dyn Executor>,
}

impl ExecutorFactory for FixedFactory {
    fn open<'a>(
        &'a self,
        _warehouse: &'a Warehouse,
        _concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>> {
        Box::pin(async move { Ok(Arc::clone(&self.exec)) })
    }
}

struct FnFactory<F> {
    func: F,
}

impl<F, Fut> ExecutorFactory for FnFactory<F>
where
    F: Fn(Warehouse, usize) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = Result<Arc<dyn Executor>, RunError>> + Send,
{
    fn open<'a>(
        &'a self,
        warehouse: &'a Warehouse,
        concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>> {
        Box::pin(async move { (self.func)(warehouse.clone(), concurrency).await })
    }
}

fn sha256_of(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

fn test_snapshot() -> Snapshot {
    let dir = tempfile_dir("snap");
    let config_path = dir.join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
listen: ":8443"
admin_listen: "127.0.0.1:9090"
policy:
  enabled: true
  statement_timeout: 1s
  concurrency: 2
  max_rows: 10
  max_request_bytes: 4096
policies:
  analytics:
    default: deny
    tables:
      public.orders:
        effect: allow
        fields:
          allow: [id, amount, region, status]
        values:
          allow:
            - field: region
              op: in
              value: [US, EU]
      public.customers:
        effect: allow
        fields:
          allow: [id, name]
          deny: [ssn]
      public.employees:
        effect: deny
keys:
  - id: prod
    sha256: "{}"
    policy: analytics
warehouses:
  warehouse_main:
    engine: postgresql
    dsn: "postgres://secret:pass@db.internal.example/app"
    schemas: [public]
log:
  include_sql: true
"#,
            hex::encode(sha256_of(TEST_KEY))
        ),
    )
    .unwrap();
    let snap = config::load(&config_path, |_| None).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    snap
}

fn build_server(
    snap: Snapshot,
    factory: Arc<dyn ExecutorFactory>,
) -> (Server, Arc<audit::Logger>, Arc<Mutex<Vec<String>>>) {
    let logger = Arc::new(audit::Logger::with_writer(
        Box::new(std::io::sink()),
        100,
        None,
    ));
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let warnings_sink = Arc::clone(&warnings);
    let fixed = UNIX_EPOCH + Duration::from_secs(1_786_795_200);
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_audit(Arc::clone(&logger))
            .with_executor_factory(factory)
            .with_clock(Arc::new(move || fixed))
            .with_warn(Arc::new(move |msg| {
                warnings_sink.lock().push(msg.to_string());
            })),
    );
    (server, logger, warnings)
}

async fn send_request(
    app: &Router,
    method: Method,
    path: &str,
    key: Option<&str>,
    header_request_id: Option<&str>,
    body: Option<Value>,
    remote: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(token) = key {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    if let Some(req_id) = header_request_id {
        builder = builder.header("X-Request-Id", req_id);
    }
    let req_body = match body {
        Some(value) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let mut request = builder.body(req_body).unwrap();
    if let Some(addr) = remote {
        let sock: SocketAddr = addr.parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(sock));
    }
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let ct = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, ct, String::from_utf8(bytes.to_vec()).unwrap())
}

fn tempfile_dir(label: &str) -> std::path::PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "query-runner-http-{label}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
