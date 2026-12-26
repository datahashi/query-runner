//! `POST /v1/schema`: filters, unpoliced sources and backends without introspection.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{Method, StatusCode};
use query_runner::config::{Engine, Key, SharedConfig, Warehouse};
use query_runner::egress;
use query_runner::http::{Server, ServerOptions};
use query_runner::run::Executor;
use serde_json::json;

use super::fakes::{FakeExecutor, StaticFactory, UnsupportedIntrospector};
use super::harness::{
    Seen, TEST_KEY, baseline_snapshot, build_server, build_server_full, fixed_clock, open_policy,
    send, sha256_of,
};

#[tokio::test]
async fn schema_busy() {
    let mut seen = Seen::new("schema_busy");
    let mut snap = baseline_snapshot();
    snap.ops.concurrency = 1;
    let (exec, block, entered) = FakeExecutor::blocking();
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
        None,
    );
    let app = server.public_router();
    let app_first = app.clone();
    let first_task = tokio::spawn(async move {
        send(
            &app_first,
            Method::POST,
            "/v1/sql",
            Some(TEST_KEY),
            Some(json!({"request_id":"req_hold","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
            None,
        )
        .await
    });
    entered.notified().await;
    let busy_resp = send(
        &app,
        Method::POST,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_busy_schema","tenant_id":"org_1","source":"warehouse_main"})),
        None,
    )
    .await;
    block.notify_one();
    let first_resp = first_task.await.unwrap();
    seen.push(&busy_resp);
    seen.push(&first_resp);
    seen.check();
}

#[tokio::test]
async fn schema_filters_denied() {
    let mut seen = Seen::new("schema_filters_denied");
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
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_s","tenant_id":"org_1","source":"warehouse_main"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn schema_unpoliced_skips_filter() {
    let mut seen = Seen::new("schema_unpoliced_skips_filter");
    let mut snap = baseline_snapshot();
    snap.warehouses.insert(
        "mysql_main".to_owned(),
        Warehouse {
            enabled: true,
            name: "mysql_main".to_owned(),
            engine: Engine::Mysql,
            dsn: "user:pass@tcp(localhost:3306)/app".to_owned(),
            schemas: vec!["app".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    snap.policies.insert("open".to_owned(), open_policy());
    snap.keys.push(Key::with_sha256(
        "open",
        sha256_of("open-key"),
        "open",
        Vec::new(),
    ));
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/schema",
        Some("open-key"),
        Some(json!({"request_id":"req_sch","tenant_id":"org","source":"mysql_main"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn schema_unpoliced_without_opt_in_denied() {
    let mut seen = Seen::new("schema_unpoliced_without_opt_in_denied");
    let mut snap = baseline_snapshot();
    snap.warehouses.insert(
        "mysql_main".to_owned(),
        Warehouse {
            enabled: true,
            name: "mysql_main".to_owned(),
            engine: Engine::Mysql,
            dsn: "user:pass@tcp(localhost:3306)/app".to_owned(),
            schemas: vec!["app".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_sch2","tenant_id":"org","source":"mysql_main"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn schema_unsupported_backend() {
    let mut seen = Seen::new("schema_unsupported_backend");
    let mut snap = baseline_snapshot();
    snap.warehouses.insert(
        "snow".to_owned(),
        Warehouse {
            enabled: true,
            name: "snow".to_owned(),
            engine: Engine::Snowflake,
            dsn: "snowflake://x".to_owned(),
            schemas: vec!["PUBLIC".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    snap.policies.insert("open".to_owned(), open_policy());
    snap.keys.push(Key::with_sha256(
        "open",
        sha256_of("open-key"),
        "open",
        Vec::new(),
    ));
    let (server, _) = build_server_full(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        Arc::new(UnsupportedIntrospector),
        None,
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/schema",
        Some("open-key"),
        Some(json!({"request_id":"req_501","tenant_id":"org","source":"snow"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

/// The catalog query never returns, so only the runner's own statement timeout ends the call.
#[tokio::test]
async fn schema_stops_at_the_statement_timeout() {
    let (exec, _block, _entered) = FakeExecutor::blocking();
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(baseline_snapshot()))
            .with_executor_factory(Arc::new(StaticFactory {
                exec: exec as Arc<dyn Executor>,
            }))
            .with_clock(fixed_clock()),
    );
    let app = server.public_router();
    let call = send(
        &app,
        Method::POST,
        "/v1/schema",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_slow","tenant_id":"org","source":"warehouse_main"})),
        None,
    );
    let response = tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .expect("the runner gives up after the 1s statement_timeout");
    assert_eq!(response.status, StatusCode::GATEWAY_TIMEOUT);
}
