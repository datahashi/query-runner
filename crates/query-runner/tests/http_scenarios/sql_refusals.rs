//! `POST /v1/sql` refusals that come before any policy: the caller's address, its key, and
//! the path. Clients act on each of these answers.

use std::str::FromStr;
use std::sync::Arc;

use axum::http::Method;
use query_runner::config::Cidr;
use serde_json::json;

use super::fakes::{FakeExecutor, StaticFactory};
use super::harness::{Seen, TEST_KEY, baseline_snapshot, build_server, send};

fn sql_body() -> serde_json::Value {
    json!({"request_id":"req_r","tenant_id":"org","source":"warehouse_main","sql":"SELECT 1"})
}

#[tokio::test]
async fn sql_unknown_key_is_unauthorized() {
    let mut seen = Seen::new("sql_unknown_key_is_unauthorized");
    let exec = FakeExecutor::new();
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory { exec: exec.clone() }),
        None,
    );
    let app = server.public_router();
    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some("not-a-key"),
        Some(sql_body()),
        None,
    )
    .await;
    seen.push(&r0);
    let r1 = send(&app, Method::POST, "/v1/sql", None, Some(sql_body()), None).await;
    seen.push(&r1);
    assert_eq!(
        exec.last_sql(),
        "",
        "a refused request reached the warehouse"
    );
    seen.check();
}

#[tokio::test]
async fn sql_from_an_address_outside_the_allow_list_is_forbidden() {
    let mut seen = Seen::new("sql_from_an_address_outside_the_allow_list_is_forbidden");
    let mut snap = baseline_snapshot();
    snap.allow_cidrs = vec![Cidr::from_str("10.0.0.0/8").unwrap()];
    let exec = FakeExecutor::new();
    let (server, _) = build_server(snap, Arc::new(StaticFactory { exec: exec.clone() }), None);
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(sql_body()),
        Some("192.0.2.1:9"),
    )
    .await;
    seen.push(&r0);
    assert_eq!(
        exec.last_sql(),
        "",
        "a refused request reached the warehouse"
    );
    seen.check();
}

#[tokio::test]
async fn sql_wrong_path_is_not_found() {
    // WHY: a runner URL configured with a stray path prefix lands here.
    let mut seen = Seen::new("sql_wrong_path_is_not_found");
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/runner/v1/sql",
        Some(TEST_KEY),
        Some(sql_body()),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}
