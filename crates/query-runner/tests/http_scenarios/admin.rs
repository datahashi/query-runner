//! The admin routes: tokens, pause and resume, reload and logs.

use std::sync::Arc;

use axum::http::Method;
use query_runner::audit;
use query_runner::config::SharedConfig;
use query_runner::http::{Server, ServerOptions};
use serde_json::json;

use super::fakes::{BaselineIntrospector, FakeExecutor, StaticFactory};
use super::harness::{
    Seen, TEST_KEY, TempDir, baseline_snapshot, baseline_snapshot_with_admin_token, build_server,
    build_server_full, fixed_clock, send,
};

#[tokio::test]
async fn admin_logs_fall_back_to_file() {
    let mut seen = Seen::new("admin_logs_fall_back_to_file");
    let dir = TempDir::new("adm-logs");
    let log_path = dir.path().join("queries.jsonl");
    {
        let writer = audit::Logger::open(log_path.to_str().unwrap(), None).unwrap();
        writer.append(audit::Record {
            request_id: "req_file".to_owned(),
            op: "sql".to_owned(),
            status: 200,
            ..audit::Record::default()
        });
    }
    let mut snap = baseline_snapshot();
    snap.log.path = Some(log_path.to_string_lossy().into_owned());
    let empty_audit = Arc::new(audit::Logger::with_writer(
        Box::new(std::io::sink()),
        100,
        None,
    ));
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_audit(empty_audit)
            .with_clock(fixed_clock()),
    );
    let r0 = send(
        &server.admin_router(),
        Method::GET,
        "/admin/v1/logs?n=10",
        None,
        None,
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn admin_pause_resume_status_logs() {
    let mut seen = Seen::new("admin_pause_resume_status_logs");
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let adm = server.admin_router();
    let pub_app = server.public_router();

    let r0 = send(&adm, Method::POST, "/admin/v1/pause", None, None, None).await;
    seen.push(&r0);

    let r1 = send(
        &pub_app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_p","tenant_id":"org","source":"warehouse_main","sql":"SELECT 1"})),
        None,
    )
    .await;
    seen.push(&r1);

    let r2 = send(&adm, Method::POST, "/admin/v1/resume", None, None, None).await;
    seen.push(&r2);

    let r3 = send(&adm, Method::GET, "/admin/v1/status", None, None, None).await;
    seen.push(&r3);

    let r4 = send(
        &pub_app,
        Method::GET,
        "/v1/readyz",
        Some(TEST_KEY),
        None,
        None,
    )
    .await;
    seen.push(&r4);

    let r5 = send(&adm, Method::GET, "/admin/v1/logs?n=10", None, None, None).await;
    seen.push(&r5);

    seen.check();
}

#[tokio::test]
async fn admin_reload_swaps_and_refused_keeps() {
    let mut seen = Seen::new("admin_reload_swaps_and_refused_keeps");
    let (server, _) = build_server_full(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        Arc::new(BaselineIntrospector),
        Some(Arc::new(|| {
            let mut next = baseline_snapshot();
            next.ops.enabled = false;
            Ok(next)
        })),
        None,
    );
    let r0 = send(
        &server.admin_router(),
        Method::POST,
        "/admin/v1/reload",
        None,
        None,
        None,
    )
    .await;
    seen.push(&r0);

    let r1 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_r","tenant_id":"org","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r1);

    let (server2, _) = build_server_full(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        Arc::new(BaselineIntrospector),
        Some(Arc::new(|| Err("nope".into()))),
        None,
    );
    let r2 = send(
        &server2.admin_router(),
        Method::POST,
        "/admin/v1/reload",
        None,
        None,
        None,
    )
    .await;
    seen.push(&r2);

    let r3 = send(
        &server2.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_keep","tenant_id":"org","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r3);

    seen.check();
}

#[tokio::test]
async fn admin_requires_token_when_configured() {
    let mut seen = Seen::new("admin_requires_token_when_configured");
    let (server, _) = build_server(
        baseline_snapshot_with_admin_token(Some("admin-secret")),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let adm = server.admin_router();
    let r0 = send(&adm, Method::POST, "/admin/v1/pause", None, None, None).await;
    seen.push(&r0);
    let r1 = send(
        &adm,
        Method::POST,
        "/admin/v1/pause",
        Some("wrong"),
        None,
        None,
    )
    .await;
    seen.push(&r1);
    let r2 = send(
        &adm,
        Method::POST,
        "/admin/v1/pause",
        Some("admin-secret"),
        None,
        None,
    )
    .await;
    seen.push(&r2);
    seen.check();
}

#[tokio::test]
async fn admin_token_survives_reload_that_drops_it() {
    let mut seen = Seen::new("admin_token_survives_reload_that_drops_it");
    let (server, _) = build_server(
        baseline_snapshot_with_admin_token(Some("admin-secret")),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    server.swap(baseline_snapshot()).await;
    let r0 = send(
        &server.admin_router(),
        Method::POST,
        "/admin/v1/pause",
        None,
        None,
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}
