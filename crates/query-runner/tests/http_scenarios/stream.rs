//! Streamed SQL answers and the bytes-scanned trailer.

use std::sync::Arc;
use std::time::Duration;

use axum::http::Method;
use query_runner::run::{Column, QueryResult};
use serde_json::{Value, json};

use super::fakes::{FakeExecutor, FakeQueryErr, StaticFactory};
use super::harness::{Seen, TEST_KEY, baseline_snapshot, build_server, send};

fn five_rows_result() -> QueryResult {
    QueryResult {
        columns: vec![Column {
            name: "id".to_owned(),
            type_name: "int4".to_owned(),
        }],
        rows: (0..5).map(|i| vec![json!(i)]).collect(),
        row_count: 5,
        truncated: false,
        bytes_scanned: 0,
    }
}

fn stream_request_body() -> Value {
    json!({
        "request_id": "req_s",
        "tenant_id": "org_1",
        "source": "warehouse_main",
        "sql": "SELECT id FROM public.orders",
        "stream": true
    })
}

#[tokio::test]
async fn sql_stream() {
    let mut seen = Seen::new("sql_stream");
    let mut snap = baseline_snapshot();
    snap.ops.max_stream_rows = 3;
    snap.ops.stream_timeout = Duration::from_secs(1);
    let (server, audit_log) = build_server(
        snap.clone(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::with_result(five_rows_result()),
        }),
        None,
    );
    let app = server.public_router();
    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r0);
    let tail = audit_log.tail(1);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].rows, 3);
    assert_eq!(tail[0].status, 200);

    snap.ops.max_stream_rows = 100;
    server.swap(snap).await;
    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r1);
    seen.check();
}

#[tokio::test]
async fn sql_stream_ignores_max_rows() {
    let mut seen = Seen::new("sql_stream_ignores_max_rows");
    let mut snap = baseline_snapshot();
    snap.ops.max_rows = 2;
    snap.ops.max_stream_rows = 100;
    snap.ops.stream_timeout = Duration::from_secs(1);
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::with_result(five_rows_result()),
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_stream_error_after_header() {
    let mut seen = Seen::new("sql_stream_error_after_header");
    let mut snap = baseline_snapshot();
    snap.ops.max_stream_rows = 100;
    snap.ops.stream_timeout = Duration::from_secs(1);
    let (server, audit_log) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::with_result_and_stream_err(
                five_rows_result(),
                FakeQueryErr::Timeout,
            ),
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r0);
    let tail = audit_log.tail(1);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].error_code.as_deref(), Some("timeout"));
    seen.check();
}

#[tokio::test]
async fn sql_stream_error_before_header() {
    let mut seen = Seen::new("sql_stream_error_before_header");
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::with_query_err(FakeQueryErr::Unreachable("boom".to_owned())),
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_bytes_scanned_answer_and_trailer() {
    let mut seen = Seen::new("sql_bytes_scanned_answer_and_trailer");
    let mut snap = baseline_snapshot();
    snap.ops.max_stream_rows = 100;
    snap.ops.stream_timeout = Duration::from_secs(1);
    let exec = FakeExecutor::with_result(QueryResult {
        columns: vec![Column {
            name: "id".to_owned(),
            type_name: "int4".to_owned(),
        }],
        rows: vec![vec![json!(1)]],
        row_count: 1,
        truncated: false,
        bytes_scanned: 4096,
    });
    let (server, _) = build_server(snap, Arc::new(StaticFactory { exec }), None);
    let app = server.public_router();

    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({
            "request_id": "req_s",
            "tenant_id": "org_1",
            "source": "warehouse_main",
            "sql": "SELECT id FROM public.orders"
        })),
        None,
    )
    .await;
    seen.push(&r0);

    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r1);
    seen.check();
}

#[tokio::test]
async fn sql_bytes_scanned_absent_when_not_reported() {
    let mut seen = Seen::new("sql_bytes_scanned_absent_when_not_reported");
    let mut snap = baseline_snapshot();
    snap.ops.max_stream_rows = 100;
    snap.ops.stream_timeout = Duration::from_secs(1);
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let app = server.public_router();

    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({
            "request_id": "req_s",
            "tenant_id": "org_1",
            "source": "warehouse_main",
            "sql": "SELECT id FROM public.orders"
        })),
        None,
    )
    .await;
    seen.push(&r0);

    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(stream_request_body()),
        None,
    )
    .await;
    seen.push(&r1);
    seen.check();
}
