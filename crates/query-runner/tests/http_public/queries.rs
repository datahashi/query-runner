//! Running a query: policy rewriting, limits, audit records and the answer's values.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use query_runner::config::{Engine, Key, Ops, Warehouse};
use query_runner::policy::Raw;
use query_runner::run::{Column, DuckdbOptions, Executor, QueryResult, open_duckdb};
use query_runner::{egress, policy};
use serde_json::{Value, json};

use super::{
    FixedFactory, StubExecutor, TEST_KEY, build_server, problem, send_request, sha256_of,
    tempfile_dir, test_snapshot,
};

#[tokio::test]
async fn pause_body_cap_busy_limit_and_unknown_source_each_write_an_audit_record_without_cells() {
    let mut snap = test_snapshot();
    snap.ops.concurrency = 1;
    snap.ops.max_request_bytes = 256;
    let (exec, block, entered) = StubExecutor::blocking();
    let (server, audit_log, _) = build_server(
        snap,
        Arc::new(FixedFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
    );
    let app = server.public_router();

    // 1. Paused -> 503 runner_paused + audit record
    server.pause();
    let (status, _, _) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_pause", "tenant_id": "org_1", "source": "warehouse_main", "sql": "SELECT id FROM public.orders"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    server.resume();

    // 2. Oversized body -> 413 payload_too_large + audit record
    let (status, _, _) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some("req_big"),
        Some(json!({"request_id": "req_big", "tenant_id": "org_1", "source": "warehouse_main", "sql": "SELECT ".to_owned() + &"a".repeat(300)})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    // 3. Unknown source -> 404 unknown_source + audit record
    let (status, _, _) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_missing", "tenant_id": "org_1", "source": "ghost", "sql": "SELECT 1"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 4. Busy limit -> 429 busy + audit record, followed by in-flight query completing with 200
    let app_hold = app.clone();
    let hold_task = tokio::spawn(async move {
        send_request(
            &app_hold,
            Method::POST,
            "/v1/sql",
            Some(TEST_KEY),
            None,
            Some(json!({"request_id": "req_hold", "tenant_id": "org_1", "source": "warehouse_main", "sql": "SELECT id FROM public.orders"})),
            None,
        )
        .await
    });
    entered.notified().await;
    assert_eq!(server.in_flight(), 1);

    let (busy_status, _, _) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_busy", "tenant_id": "org_1", "source": "warehouse_main", "sql": "SELECT id FROM public.orders"})),
        None,
    )
    .await;
    assert_eq!(busy_status, StatusCode::TOO_MANY_REQUESTS);

    block.notify_one();
    let (hold_status, _, hold_body) = hold_task.await.unwrap();
    assert_eq!(hold_status, StatusCode::OK);
    assert!(hold_body.contains("SECRET_CELL_VALUE"));
    assert_eq!(server.in_flight(), 0);

    let recs = audit_log.tail(10);
    let summary: Vec<(&str, u16, Option<&str>)> = recs
        .iter()
        .map(|r| (r.request_id.as_str(), r.status, r.error_code.as_deref()))
        .collect();
    assert_eq!(
        summary,
        vec![
            ("req_pause", 503, Some("runner_paused")),
            ("req_big", 413, Some("payload_too_large")),
            ("req_missing", 404, Some("unknown_source")),
            ("req_busy", 429, Some("busy")),
            ("req_hold", 200, None),
        ]
    );

    // No audit record may ever contain a result cell value.
    for rec in &recs {
        let serialized = serde_json::to_string(rec).unwrap();
        assert!(!serialized.contains("SECRET_CELL_VALUE"));
    }
}

#[tokio::test]
async fn allowed_postgres_query_passes_rewritten_sql_and_appended_policy_args_only() {
    let exec = StubExecutor::new();
    let (server, _, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
    );
    let original_sql = "SELECT id, amount FROM public.orders WHERE status = $1";
    let (status, _, _) = send_request(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({
            "request_id": "req_rewrite",
            "tenant_id": "org_1",
            "source": "warehouse_main",
            "sql": original_sql,
            "args": ["paid"],
            "max_rows": 3,
            "timeout_ms": 250
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let ran_sql = exec.last_sql();
    assert_ne!(ran_sql, original_sql);
    assert!(ran_sql.contains("$1"));
    assert!(ran_sql.contains("$2"));
    assert_eq!(exec.last_args(), vec![json!("paid"), json!(["US", "EU"])]);
    assert_eq!(exec.last_max_rows(), 3);
    assert_eq!(exec.last_timeout(), Some(Duration::from_millis(250)));
}

#[tokio::test]
async fn request_limits_cannot_loosen_configured_caps_and_bytes_scanned_is_additive() {
    let exec = StubExecutor::with_result(QueryResult {
        columns: vec![Column {
            name: "id".to_owned(),
            type_name: "int4".to_owned(),
        }],
        rows: vec![vec![json!(1)]],
        row_count: 1,
        truncated: false,
        bytes_scanned: 4096,
    });
    let (server, _, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
    );
    let (status, _, body) = send_request(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({
            "request_id": "req_caps",
            "tenant_id": "org_1",
            "source": "warehouse_main",
            "sql": "SELECT id FROM public.orders",
            "max_rows": 999999,
            "timeout_ms": 999999,
            "unknown_future_field": true
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(exec.last_max_rows(), 10);
    assert_eq!(exec.last_timeout(), Some(Duration::from_secs(1)));
    let parsed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(parsed["bytes_scanned"], json!(4096));
}

#[tokio::test]
async fn non_finite_floats_answer_as_strings() {
    let data_dir = tempfile_dir("duckdb-nan");
    std::fs::write(data_dir.join("items.csv"), "id\n1\n").unwrap();
    let duckdb_exec = open_duckdb(data_dir.to_str().unwrap(), DuckdbOptions::default())
        .await
        .unwrap();
    let mut snap = test_snapshot();
    snap.ops = Ops {
        enabled: true,
        statement_timeout: Duration::from_secs(5),
        concurrency: 2,
        key_concurrency: None,
        max_rows: 10,
        max_request_bytes: 4096,
        max_stream_rows: 10_000_000,
        stream_timeout: Duration::from_secs(600),
    };
    snap.warehouses.insert(
        "files".to_owned(),
        Warehouse {
            enabled: true,
            name: "files".to_owned(),
            engine: Engine::Duckdb,
            dsn: data_dir.to_str().unwrap().to_owned(),
            schemas: vec!["main".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    snap.policies.insert(
        "open".to_owned(),
        policy::compile(
            "open",
            Raw {
                default: Some("deny".to_owned()),
                allow_unpoliced_backends: true,
                ..Raw::default()
            },
        )
        .unwrap(),
    );
    snap.keys.push(Key::with_sha256(
        "open",
        sha256_of("open-key"),
        "open",
        Vec::new(),
    ));
    let (duck_server, duck_audit, _) = build_server(
        snap,
        Arc::new(FixedFactory {
            exec: Arc::new(duckdb_exec),
        }),
    );

    for (req_id, sql, want) in [
        ("req_duck_nan", "SELECT 'NaN'::DOUBLE AS x", "NaN"),
        ("req_duck_inf", "SELECT 'Infinity'::DOUBLE AS x", "Infinity"),
    ] {
        let (status, _, body) = send_request(
            &duck_server.public_router(),
            Method::POST,
            "/v1/sql",
            Some("open-key"),
            None,
            Some(json!({
                "request_id": req_id,
                "tenant_id": "org_1",
                "source": "files",
                "sql": sql
            })),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "sql: {sql}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["rows"], json!([[want]]), "sql: {sql}");
    }

    let recs = duck_audit.tail(5);
    assert_eq!(recs.len(), 2);
    assert!(recs.iter().all(|r| r.status == 200));

    duck_server.close();
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[tokio::test]
async fn forbidden_function_names_the_function_in_object_without_a_grain() {
    let (server, audit_log, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: StubExecutor::new(),
        }),
    );
    let (status, _, body) = send_request(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({
            "request_id": "req_forbidden_fn",
            "tenant_id": "org_1",
            "source": "warehouse_main",
            "sql": "SELECT pg_read_file('/etc/passwd')"
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), {
        let mut want = problem(
            StatusCode::FORBIDDEN,
            "forbidden_statement",
            "function pg_read_file is not allowed",
            "req_forbidden_fn",
        );
        want["object"] = json!("pg_read_file");
        want
    });
    let rec = audit_log.tail(1).pop().unwrap();
    assert_eq!(rec.object.as_deref(), Some("pg_read_file"));
}

#[tokio::test]
async fn a_placeholder_without_an_argument_is_a_bad_request_and_never_runs() {
    let exec = StubExecutor::new();
    let (server, _, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
    );
    let (status, _, body) = send_request(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({
            "request_id": "req_param",
            "tenant_id": "org_1",
            "source": "warehouse_main",
            "sql": "SELECT id, $1 AS stolen FROM public.orders"
        })),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("bad_request"), "{body}");
    assert_eq!(exec.last_sql(), "");
}
