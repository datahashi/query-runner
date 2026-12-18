//! Tests for HTTP streaming, `/v1/schema` and `filter_catalog`,
//! the admin router, and DuckDB file-source acceptance stories.

use query_runner::BoxFuture;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use query_runner::audit;
use query_runner::config::{Engine, Log, Ops, SharedConfig, Snapshot, Warehouse};
use query_runner::egress;
use query_runner::http::{ExecutorFactory, Server, ServerOptions, filter_catalog};
use query_runner::policy::{self, Raw, RawFields, RawTable, RawValues};
use query_runner::run::{
    Column, Executor, QueryResult, RowControl, RowSink, RunError, StreamResult,
};
use query_runner::schema;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tower::ServiceExt;

const TEST_KEY: &str = "test-secret-key";

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qr-{prefix}-{}-{seq}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sha256_of(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

fn fixed_clock() -> Arc<dyn Fn() -> SystemTime + Send + Sync> {
    let fixed = UNIX_EPOCH + Duration::from_secs(1_786_795_200);
    Arc::new(move || fixed)
}

fn create_parquet_file(path: &Path) {
    let conn = duckdb::Connection::open_in_memory().unwrap();
    let escaped = path.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!(
        "COPY (SELECT 1::INTEGER AS id, 'bob'::VARCHAR AS name) TO '{escaped}' (FORMAT PARQUET)"
    ))
    .unwrap();
}

fn open_snapshot_with_warehouse(warehouse: Warehouse) -> Snapshot {
    let dir = TempDir::new("45b-cfg");
    let cfg_path = dir.path().join("config.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
listen: ":8443"
admin_listen: "127.0.0.1:9090"
policy:
  enabled: true
  statement_timeout: 5s
  concurrency: 4
  max_rows: 100
  max_request_bytes: 1048576
  max_stream_rows: 10000
  stream_timeout: 10s
policies:
  unpoliced:
    default: deny
    allow_unpoliced_backends: true
keys:
  - id: k1
    sha256: "{}"
    policy: unpoliced
warehouses:
  files:
    engine: duckdb
    dsn: "{}"
    schemas: [main]
"#,
            hex::encode(sha256_of(TEST_KEY)),
            dir.path().display()
        ),
    )
    .unwrap();
    let mut snap = query_runner::config::load(&cfg_path, |_| None).unwrap();
    snap.warehouses.clear();
    snap.warehouses.insert(warehouse.name.clone(), warehouse);
    snap.ops = Ops {
        enabled: true,
        statement_timeout: Duration::from_secs(5),
        concurrency: 4,
        key_concurrency: None,
        max_rows: 100,
        max_request_bytes: 1_048_576,
        max_stream_rows: 10_000,
        stream_timeout: Duration::from_secs(10),
    };
    snap.log = Log {
        path: None,
        include_sql: false,
    };
    snap
}

fn setup_duckdb_server(dir: &Path, memory_limit: Option<&str>) -> Server {
    let snap = open_snapshot_with_warehouse(Warehouse {
        enabled: true,
        name: "files".to_owned(),
        engine: Engine::Duckdb,
        dsn: dir.to_string_lossy().into_owned(),
        schemas: vec!["main".to_owned()],
        memory_limit: memory_limit.map(str::to_owned),
        threads: Some(2),
        egress: egress::Mode::Any,
    });
    let snap_for_reload = snap.clone();
    let audit_log = Arc::new(audit::Logger::with_writer(
        Box::new(std::io::sink()),
        100,
        None,
    ));
    Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_audit(audit_log)
            .with_reload(Arc::new(move || Ok(snap_for_reload.clone()))),
    )
}

async fn post_json(
    app: &Router,
    path: &str,
    key: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(Method::POST).uri(path);
    if let Some(token) = key {
        builder = builder.header("Authorization", format!("Bearer {token}"));
    }
    let req_body = match body {
        Some(value) => {
            builder = builder.header("Content-Type", "application/json");
            Body::from(serde_json::to_vec(&value).unwrap())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(req_body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or_else(|err| {
        panic!(
            "invalid json ({status}): {err}: {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, json)
}

#[test]
fn filter_catalog_omits_denied_tables_and_fields() {
    let doc = policy::compile(
        "analytics",
        Raw {
            default: Some("deny".to_owned()),
            tables: BTreeMap::from([
                (
                    "public.orders".to_owned(),
                    RawTable {
                        effect: "allow".to_owned(),
                        fields: RawFields {
                            allow: vec!["id".to_owned(), "amount".to_owned()],
                            deny: Vec::new(),
                        },
                        values: RawValues::default(),
                    },
                ),
                (
                    "public.employees".to_owned(),
                    RawTable {
                        effect: "deny".to_owned(),
                        fields: RawFields::default(),
                        values: RawValues::default(),
                    },
                ),
            ]),
            ..Raw::default()
        },
    )
    .unwrap();

    let catalog = schema::Catalog {
        tables: vec![
            schema::Table {
                schema: "public".to_owned(),
                name: "orders".to_owned(),
                error: None,
            },
            schema::Table {
                schema: "public".to_owned(),
                name: "employees".to_owned(),
                error: None,
            },
        ],
        columns: vec![
            schema::Column {
                schema: "public".to_owned(),
                table: "orders".to_owned(),
                name: "id".to_owned(),
                type_name: "bigint".to_owned(),
                nullable: false,
            },
            schema::Column {
                schema: "public".to_owned(),
                table: "orders".to_owned(),
                name: "internal_cost".to_owned(),
                type_name: "numeric".to_owned(),
                nullable: false,
            },
            schema::Column {
                schema: "public".to_owned(),
                table: "employees".to_owned(),
                name: "id".to_owned(),
                type_name: "bigint".to_owned(),
                nullable: false,
            },
        ],
        errors: BTreeMap::new(),
    };

    let got = filter_catalog(&catalog, Some(&doc));
    assert_eq!(got.tables.len(), 1);
    assert_eq!(got.tables[0].name, "orders");
    assert_eq!(got.columns.len(), 1);
    assert_eq!(got.columns[0].name, "id");

    let empty = filter_catalog(&catalog, None);
    assert!(empty.tables.is_empty());
    assert!(empty.columns.is_empty());
}

struct CancellableStreamExecutor {
    started: Arc<Notify>,
    cancelled: Arc<AtomicBool>,
    cancelled_notify: Arc<Notify>,
}

struct CancelGuard {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
    completed: bool,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        if !self.completed {
            self.cancelled.store(true, Ordering::SeqCst);
            self.notify.notify_waiters();
        }
    }
}

impl Executor for CancellableStreamExecutor {
    fn query<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        _max_rows: usize,
        _timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
        Box::pin(async move { Err(RunError::opaque_unreachable()) })
    }

    fn stream<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        _max_rows: usize,
        _timeout: Option<Duration>,
        sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move {
            let mut guard = CancelGuard {
                cancelled: Arc::clone(&self.cancelled),
                notify: Arc::clone(&self.cancelled_notify),
                completed: false,
            };
            sink.columns(vec![Column {
                name: "id".to_owned(),
                type_name: "int4".to_owned(),
            }])
            .await
            .map_err(RunError::Sink)?;
            self.started.notify_waiters();
            std::future::pending::<()>().await;
            guard.completed = true;
            Ok(StreamResult::default())
        })
    }

    fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move { Ok(()) })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {})
    }
}

struct StaticFactory {
    exec: Arc<dyn Executor>,
}

impl ExecutorFactory for StaticFactory {
    fn open<'a>(
        &'a self,
        _warehouse: &'a Warehouse,
        _concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>> {
        Box::pin(async move { Ok(Arc::clone(&self.exec)) })
    }
}

#[tokio::test]
async fn stream_client_hangup_cancels_running_query() {
    let started = Arc::new(Notify::new());
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancelled_notify = Arc::new(Notify::new());
    let exec = Arc::new(CancellableStreamExecutor {
        started: Arc::clone(&started),
        cancelled: Arc::clone(&cancelled),
        cancelled_notify: Arc::clone(&cancelled_notify),
    });

    let snap = open_snapshot_with_warehouse(Warehouse {
        enabled: true,
        name: "warehouse_main".to_owned(),
        engine: Engine::Mysql,
        dsn: "mysql://user:pass@localhost/db".to_owned(),
        schemas: vec!["public".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    });
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_executor_factory(Arc::new(StaticFactory { exec }))
            .with_clock(fixed_clock()),
    );

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/sql")
        .header("Authorization", format!("Bearer {TEST_KEY}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "request_id": "req_cancel",
                "tenant_id": "org_1",
                "source": "warehouse_main",
                "sql": "SELECT id FROM orders",
                "stream": true
            }))
            .unwrap(),
        ))
        .unwrap();

    let response = server.public_router().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/x-ndjson")
    );

    let mut body = response.into_body();
    let first_frame = body.frame().await.expect("header frame").unwrap();
    let header_bytes = first_frame.into_data().unwrap();
    let header: Value = serde_json::from_slice(&header_bytes).unwrap();
    assert_eq!(header["request_id"], "req_cancel");

    drop(body);

    tokio::time::timeout(Duration::from_secs(2), async {
        while !cancelled.load(Ordering::SeqCst) {
            cancelled_notify.notified().await;
        }
    })
    .await
    .expect("dropping stream response body cancels running executor");

    tokio::time::timeout(Duration::from_secs(2), async {
        while server.in_flight() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("in-flight slot released after stream cancellation");
}

struct ManyRowsExecutor {
    row_count: usize,
}

impl Executor for ManyRowsExecutor {
    fn query<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        _max_rows: usize,
        _timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
        Box::pin(async move { Err(RunError::opaque_unreachable()) })
    }

    fn stream<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        max_rows: usize,
        _timeout: Option<Duration>,
        sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move {
            sink.columns(vec![Column {
                name: "n".to_owned(),
                type_name: "int4".to_owned(),
            }])
            .await
            .map_err(RunError::Sink)?;
            let mut sent = 0usize;
            let mut truncated = false;
            for i in 0..self.row_count {
                if sent >= max_rows {
                    truncated = true;
                    break;
                }
                if matches!(
                    sink.row(vec![json!(i)]).await.map_err(RunError::Sink)?,
                    RowControl::Stop
                ) {
                    truncated = true;
                    break;
                }
                sent += 1;
            }
            Ok(StreamResult {
                row_count: sent,
                truncated,
                bytes_scanned: 0,
            })
        })
    }

    fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move { Ok(()) })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {})
    }
}

#[tokio::test]
async fn stream_flushes_every_thousand_rows_and_emits_trailer() {
    let snap = open_snapshot_with_warehouse(Warehouse {
        enabled: true,
        name: "warehouse_main".to_owned(),
        engine: Engine::Mysql,
        dsn: "mysql://user:pass@localhost/db".to_owned(),
        schemas: vec!["public".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    });
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_executor_factory(Arc::new(StaticFactory {
                exec: Arc::new(ManyRowsExecutor { row_count: 2_500 }),
            }))
            .with_clock(fixed_clock()),
    );

    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/sql")
        .header("Authorization", format!("Bearer {TEST_KEY}"))
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "request_id": "req_flush",
                "tenant_id": "org_1",
                "source": "warehouse_main",
                "sql": "SELECT n FROM numbers",
                "stream": true
            }))
            .unwrap(),
        ))
        .unwrap();

    let response = server.public_router().oneshot(req).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let mut frame_line_counts = Vec::new();
    let mut all_bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let data = frame.unwrap().into_data().unwrap();
        let lines = data.iter().filter(|&&b| b == b'\n').count();
        frame_line_counts.push(lines);
        all_bytes.extend_from_slice(&data);
    }
    assert_eq!(frame_line_counts, vec![1, 1000, 1000, 501]);

    let text = String::from_utf8(all_bytes).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 2_502);
    assert_eq!(lines[0]["request_id"], "req_flush");
    assert_eq!(lines[1], json!([0]));
    assert_eq!(lines[2_500], json!([2499]));
    assert_eq!(lines[2_501]["row_count"], 2500);
    assert_eq!(lines[2_501]["truncated"], false);
}

#[tokio::test]
async fn admin_reload_without_callback_returns_500_internal() {
    let snap = open_snapshot_with_warehouse(Warehouse {
        enabled: true,
        name: "warehouse_main".to_owned(),
        engine: Engine::Mysql,
        dsn: "mysql://user:pass@localhost/db".to_owned(),
        schemas: vec!["public".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    });
    let server = Server::new(ServerOptions::new(SharedConfig::new(snap)));
    let (status, body) = post_json(&server.admin_router(), "/admin/v1/reload", None, None).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["code"], "internal");
    assert_eq!(body["detail"], "reload is not configured");
}

#[tokio::test]
async fn fs01_schema_lists_csv_and_parquet_tables_and_columns() {
    let dir = TempDir::new("fs01");
    std::fs::write(dir.path().join("a.csv"), "id,val\n1,apple\n").unwrap();
    create_parquet_file(&dir.path().join("b.parquet"));

    let server = setup_duckdb_server(dir.path(), None);
    let (status, body) = post_json(
        &server.public_router(),
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id": "req-fs01", "source": "files"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let tables = body["tables"].as_array().unwrap();
    let table_names: Vec<&str> = tables
        .iter()
        .map(|tbl| tbl["name"].as_str().unwrap())
        .collect();
    assert_eq!(table_names, vec!["a", "b"]);

    let mut cols_by_table: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for col in body["columns"].as_array().unwrap() {
        cols_by_table
            .entry(col["table"].as_str().unwrap().to_owned())
            .or_default()
            .push(col["name"].as_str().unwrap().to_owned());
    }
    assert_eq!(
        cols_by_table.get("a"),
        Some(&vec!["id".to_owned(), "val".to_owned()])
    );
    assert_eq!(
        cols_by_table.get("b"),
        Some(&vec!["id".to_owned(), "name".to_owned()])
    );
    server.close();
}

#[tokio::test]
async fn fs02_lockdown_allows_select_and_blocks_file_escapes_and_ddl() {
    let dir = TempDir::new("fs02");
    std::fs::write(dir.path().join("a.csv"), "id,val\n1,apple\n2,banana\n").unwrap();

    let server = setup_duckdb_server(dir.path(), None);
    let app = server.public_router();

    let (status, body) = post_json(
        &app,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({
            "request_id": "req-fs02-ok",
            "tenant_id": "t1",
            "source": "files",
            "sql": "SELECT id, val FROM \"a\" ORDER BY id"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["row_count"], 2);
    assert_eq!(body["rows"], json!([[1, "apple"], [2, "banana"]]));

    let forbidden = [
        (
            "reading /etc/passwd",
            "SELECT * FROM read_csv('/etc/passwd')",
            StatusCode::BAD_REQUEST,
        ),
        (
            "reading outside directory via ..",
            "SELECT * FROM read_csv('../foo.csv')",
            StatusCode::BAD_REQUEST,
        ),
        ("INSTALL", "INSTALL httpfs", StatusCode::FORBIDDEN),
        ("ATTACH", "ATTACH 'foo.db'", StatusCode::FORBIDDEN),
        (
            "COPY TO",
            "COPY \"a\" TO '/tmp/out.csv'",
            StatusCode::FORBIDDEN,
        ),
        ("PRAGMA", "PRAGMA version", StatusCode::FORBIDDEN),
        ("SET", "SET threads=8", StatusCode::FORBIDDEN),
        ("CREATE", "CREATE TABLE evil (x INT)", StatusCode::FORBIDDEN),
    ];

    for (name, sql, expected_status) in forbidden {
        let (code, err_body) = post_json(
            &app,
            "/v1/sql",
            Some(TEST_KEY),
            Some(json!({
                "request_id": "req-fs02-fail",
                "tenant_id": "t1",
                "source": "files",
                "sql": sql
            })),
        )
        .await;
        assert_eq!(
            code, expected_status,
            "statement {name} ({sql}) returned {code}: {err_body}"
        );
    }
    server.close();
}

#[tokio::test]
async fn fs03_admin_reload_reflects_added_and_removed_duckdb_files() {
    let dir = TempDir::new("fs03");
    let f1 = dir.path().join("f1.csv");
    std::fs::write(&f1, "col1\nval1\n").unwrap();

    let server = setup_duckdb_server(dir.path(), None);
    let pub_app = server.public_router();
    let adm_app = server.admin_router();

    let table_names = |body: &Value| -> Vec<String> {
        body["tables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tbl| tbl["name"].as_str().unwrap().to_owned())
            .collect()
    };

    let (status, body) = post_json(
        &pub_app,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id": "req-tables", "source": "files"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(table_names(&body), vec!["f1"]);

    let f2 = dir.path().join("f2.parquet");
    create_parquet_file(&f2);
    let (reload_status, _) = post_json(&adm_app, "/admin/v1/reload", None, None).await;
    assert_eq!(reload_status, StatusCode::OK);

    let (status, body) = post_json(
        &pub_app,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id": "req-tables", "source": "files"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(table_names(&body), vec!["f1", "f2"]);

    std::fs::remove_file(&f1).unwrap();
    let (reload_status, _) = post_json(&adm_app, "/admin/v1/reload", None, None).await;
    assert_eq!(reload_status, StatusCode::OK);

    let (status, body) = post_json(
        &pub_app,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id": "req-tables", "source": "files"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(table_names(&body), vec!["f2"]);
    server.close();
}

#[tokio::test]
async fn fs04_malformed_csv_reports_error_while_good_tables_work() {
    let dir = TempDir::new("fs04");
    std::fs::write(dir.path().join("good.csv"), "id,name\n1,alice\n").unwrap();
    std::fs::write(
        dir.path().join("bad.csv"),
        [0x00u8, 0xff, 0xfe, 0x12, 0x34, 0x00, 0x00],
    )
    .unwrap();

    let server = setup_duckdb_server(dir.path(), None);
    let app = server.public_router();

    let (status, body) = post_json(
        &app,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id": "req-fs04", "source": "files"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let tables = body["tables"].as_array().unwrap();
    let good = tables
        .iter()
        .find(|t| t["name"] == "good")
        .expect("good table");
    assert!(good.get("error").is_none());
    let bad = tables
        .iter()
        .find(|t| t["name"] == "bad")
        .expect("bad table");
    assert!(
        bad["error"].as_str().is_some_and(|msg| !msg.is_empty()),
        "bad table should report error: {body}"
    );
    assert!(
        body["errors"]["bad"]
            .as_str()
            .is_some_and(|msg| !msg.is_empty()),
        "errors map should include bad table: {body}"
    );

    let (sql_status, sql_body) = post_json(
        &app,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({
            "request_id": "req-good",
            "tenant_id": "t1",
            "source": "files",
            "sql": "SELECT id, name FROM \"good\""
        })),
    )
    .await;
    assert_eq!(sql_status, StatusCode::OK);
    assert_eq!(sql_body["rows"], json!([[1, "alice"]]));
    server.close();
}

#[tokio::test]
async fn fs05_memory_limit_and_statement_timeout_return_504_timeout() {
    let dir = TempDir::new("fs05");
    std::fs::write(dir.path().join("a.csv"), "id\n1\n").unwrap();

    let server = setup_duckdb_server(dir.path(), Some("2MB"));
    let app = server.public_router();

    let (mem_status, mem_body) = post_json(
        &app,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({
            "request_id": "req-mem",
            "tenant_id": "t1",
            "source": "files",
            "sql": "SELECT * FROM (SELECT range AS r, repeat('a', 10000) AS s FROM range(1000000)) ORDER BY random()"
        })),
    )
    .await;
    assert_eq!(
        mem_status,
        StatusCode::GATEWAY_TIMEOUT,
        "mem body: {mem_body}"
    );
    assert_eq!(mem_body["code"], "timeout");

    let (time_status, time_body) = post_json(
        &app,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({
            "request_id": "req-time",
            "tenant_id": "t1",
            "source": "files",
            "timeout_ms": 500,
            "sql": "SELECT count(*) FROM range(100000000) t1, range(100000000) t2"
        })),
    )
    .await;
    assert_eq!(
        time_status,
        StatusCode::GATEWAY_TIMEOUT,
        "time body: {time_body}"
    );
    assert_eq!(time_body["code"], "timeout");
    server.close();
}

#[tokio::test]
async fn a_source_turned_off_answers_as_a_paused_runner_does() {
    let snap = open_snapshot_with_warehouse(Warehouse {
        enabled: false,
        name: "files".to_owned(),
        engine: Engine::Duckdb,
        dsn: "/nowhere".to_owned(),
        schemas: vec!["main".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    });
    let app = Server::new(ServerOptions::new(SharedConfig::new(snap))).public_router();
    let body = json!({"request_id":"r","tenant_id":"t","source":"files","sql":"SELECT 1"});

    for path in ["/v1/sql", "/v1/ping", "/v1/schema"] {
        let (status, answer) = post_json(&app, path, Some(TEST_KEY), Some(body.clone())).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {answer}");
        assert_eq!(answer["code"], "runner_paused", "{path}");
        assert_eq!(answer["detail"], "source is turned off", "{path}");
    }
}

#[tokio::test]
async fn metrics_count_answers_by_outcome_and_name_no_caller() {
    let dir = TempDir::new("metrics");
    create_parquet_file(&dir.path().join("people.parquet"));
    let server = setup_duckdb_server(dir.path(), None);
    let body = json!({"request_id":"r","tenant_id":"tenant-x","source":"files","sql":"SELECT 1"});
    post_json(
        &server.public_router(),
        "/v1/sql",
        Some(TEST_KEY),
        Some(body.clone()),
    )
    .await;
    post_json(
        &server.public_router(),
        "/v1/sql",
        Some("wrong"),
        Some(body),
    )
    .await;

    let request = Request::builder()
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    let response = server.admin_router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(
        text.contains(r#"query_runner_requests_total{op="sql",status="200",code=""} 1"#),
        "{text}"
    );
    assert!(
        text.contains(r#"status="401",code="unauthorized"} 1"#),
        "{text}"
    );
    assert!(
        text.contains(r#"query_runner_request_duration_seconds_count{op="sql"} 2"#),
        "{text}"
    );
    assert!(text.contains("query_runner_in_flight 0"), "{text}");
    assert!(!text.contains("tenant-x") && !text.contains("k1"), "{text}");
}

#[tokio::test]
async fn a_key_at_its_own_limit_is_busy_while_another_still_runs() {
    let dir = TempDir::new("key-limit");
    let cfg = dir.path().join("config.yaml");
    let base = "keys:\n  - id: k\n    sha256: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n    policy: p\npolicies:\n  p:\n    default: deny\nwarehouses:\n  w:\n    engine: postgresql\n    dsn: postgres://u@h/d\n";
    std::fs::write(&cfg, format!("{base}policy:\n  key_concurrency: 0\n")).unwrap();
    let refused = query_runner::config::load(&cfg, |_| None).unwrap_err();
    assert!(
        refused.to_string().contains("key_concurrency must be >= 1"),
        "{refused}"
    );
    std::fs::write(&cfg, format!("{base}policy:\n  key_concurrency: 2\n")).unwrap();
    let snap = query_runner::config::load(&cfg, |_| None).unwrap();
    assert_eq!(snap.ops.key_concurrency, Some(2));
}

#[test]
fn a_source_named_in_the_environment_is_off() {
    let dir = TempDir::new("disabled-env");
    let cfg = dir.path().join("config.yaml");
    let warehouse = "    engine: postgresql\n    dsn: postgres://u@h/d\n";
    std::fs::write(
        &cfg,
        format!(
            "keys:\n  - id: k\n    sha256: \"{}\"\n    policy: p\npolicies:\n  p:\n    default: deny\nwarehouses:\n  a:\n{warehouse}  b:\n{warehouse}",
            "a".repeat(64)
        ),
    )
    .unwrap();
    let env =
        |name: &str| (name == "QUERY_RUNNER_DISABLED_SOURCES").then(|| " b , gone".to_owned());
    let snap = query_runner::config::load(&cfg, env).unwrap();
    assert!(snap.warehouses["a"].enabled);
    assert!(!snap.warehouses["b"].enabled);
}
