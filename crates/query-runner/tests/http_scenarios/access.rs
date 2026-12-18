//! Who may reach the public routes: addresses, keys, pause, engines and config swaps.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::http::Method;
use query_runner::config::{Cidr, Engine, Key, Warehouse};
use query_runner::egress;
use query_runner::run::Executor;
use serde_json::json;

use super::fakes::{EngineFactory, FakeExecutor, StaticFactory};
use super::harness::{
    Seen, TEST_KEY, baseline_snapshot, build_server, open_policy, send, sha256_of,
};

#[tokio::test]
async fn cidr_healthz_open_sql_forbidden() {
    let mut seen = Seen::new("cidr_healthz_open_sql_forbidden");
    let mut snap = baseline_snapshot();
    snap.allow_cidrs = vec![Cidr::from_str("10.0.0.0/8").unwrap()];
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
        Method::GET,
        "/healthz",
        None,
        None,
        Some("192.0.2.1:9"),
    )
    .await;
    seen.push(&r0);
    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_cidr","tenant_id":"org","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        Some("192.0.2.1:9"),
    )
    .await;
    seen.push(&r1);
    let r2 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_cidr_ok","tenant_id":"org","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        Some("10.1.2.3:9"),
    )
    .await;
    seen.push(&r2);
    seen.check();
}

#[tokio::test]
async fn healthz_no_key_and_paused_still_ok() {
    let mut seen = Seen::new("healthz_no_key_and_paused_still_ok");
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let app = server.public_router();
    let r0 = send(&app, Method::GET, "/healthz", None, None, None).await;
    seen.push(&r0);
    server.pause();
    let r1 = send(&app, Method::GET, "/healthz", None, None, None).await;
    seen.push(&r1);
    seen.check();
}

#[tokio::test]
async fn readyz_auth_and_pause() {
    let mut seen = Seen::new("readyz_auth_and_pause");
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let app = server.public_router();
    let r0 = send(&app, Method::GET, "/v1/readyz", None, None, None).await;
    seen.push(&r0);
    let r1 = send(&app, Method::GET, "/v1/readyz", Some("nope"), None, None).await;
    seen.push(&r1);
    let r2 = send(&app, Method::GET, "/v1/readyz", Some(TEST_KEY), None, None).await;
    seen.push(&r2);
    server.pause();
    let r3 = send(&app, Method::GET, "/v1/readyz", Some(TEST_KEY), None, None).await;
    seen.push(&r3);
    seen.check();
}

#[tokio::test]
async fn public_does_not_mount_admin() {
    let mut seen = Seen::new("public_does_not_mount_admin");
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
        "/admin/v1/pause",
        Some(TEST_KEY),
        None,
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn scoped_key_cannot_address_other_source() {
    let mut seen = Seen::new("scoped_key_cannot_address_other_source");
    let mut snap = baseline_snapshot();
    snap.warehouses.insert(
        "warehouse_other".to_owned(),
        Warehouse {
            enabled: true,
            name: "warehouse_other".to_owned(),
            engine: Engine::Postgresql,
            dsn: "postgres://x:y@localhost/o".to_owned(),
            schemas: vec!["public".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    snap.keys[0].sources = vec!["warehouse_main".to_owned()];
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    let app = server.public_router();
    for path in ["/v1/sql", "/v1/schema", "/v1/ping"] {
        for src in ["warehouse_main", "warehouse_other", "nope"] {
            let resp = send(
                &app,
                Method::POST,
                path,
                Some(TEST_KEY),
                Some(json!({"request_id":"req_scope","tenant_id":"org_1","source":src,"sql":"SELECT id FROM public.orders"})),
                None,
            )
            .await;
            seen.push(&resp);
        }
    }
    seen.check();
}

#[tokio::test]
async fn new_engines_statement_gate_and_allow_unpoliced() {
    let mut seen = Seen::new("new_engines_statement_gate_and_allow_unpoliced");
    let engines = [
        ("clickhouse", Engine::Clickhouse),
        ("redshift", Engine::Redshift),
        ("sqlserver", Engine::Sqlserver),
        ("databricks", Engine::Databricks),
    ];
    for (name, engine) in engines {
        let src = format!("{name}_src");
        let mut snap = baseline_snapshot();
        snap.warehouses.insert(
            src.clone(),
            Warehouse {
                enabled: true,
                name: src.clone(),
                engine,
                dsn: format!("test://{name}"),
                schemas: vec!["public".to_owned()],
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
        let exec = FakeExecutor::new();
        let (server, _) = build_server(
            snap,
            Arc::new(StaticFactory {
                exec: Arc::clone(&exec) as Arc<dyn Executor>,
            }),
            None,
        );
        let app = server.public_router();

        let r0 = send(
            &app,
            Method::POST,
            "/v1/sql",
            Some(TEST_KEY),
            Some(json!({"request_id":"req_sql_denied","tenant_id":"org_1","source":src,"sql":"SELECT id FROM orders"})),
            None,
        )
        .await;
        seen.push(&r0);

        let r1 = send(
            &app,
            Method::POST,
            "/v1/schema",
            Some(TEST_KEY),
            Some(json!({"request_id":"req_sch_denied","tenant_id":"org_1","source":src})),
            None,
        )
        .await;
        seen.push(&r1);

        let r2 = send(
            &app,
            Method::POST,
            "/v1/sql",
            Some("open-key"),
            Some(json!({"request_id":"req_sql_ok","tenant_id":"org_1","source":src,"sql":"SELECT id, internal_cost FROM orders WHERE x = 1"})),
            None,
        )
        .await;
        seen.push(&r2);
        assert_eq!(
            exec.last_sql(),
            "SELECT id, internal_cost FROM orders WHERE x = 1"
        );

        let r3 = send(
            &app,
            Method::POST,
            "/v1/schema",
            Some("open-key"),
            Some(json!({"request_id":"req_sch_ok","tenant_id":"org_1","source":src})),
            None,
        )
        .await;
        seen.push(&r3);

        let r4 = send(
            &app,
            Method::POST,
            "/v1/sql",
            Some("open-key"),
            Some(json!({"request_id":"req_dml_denied","tenant_id":"org_1","source":src,"sql":"DELETE FROM orders"})),
            None,
        )
        .await;
        seen.push(&r4);
    }
    seen.check();
}

#[tokio::test]
async fn swap_closes_stale_pool_and_keys_engine() {
    let mut seen = Seen::new("swap_closes_stale_pool_and_keys_engine");
    let pg = FakeExecutor::new();
    let my = FakeExecutor::new();
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(EngineFactory {
            postgres: Arc::clone(&pg) as Arc<dyn Executor>,
            mysql: Arc::clone(&my) as Arc<dyn Executor>,
        }),
        None,
    );
    let app = server.public_router();
    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_pg","tenant_id":"org","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);

    let mut next = baseline_snapshot();
    next.warehouses.get_mut("warehouse_main").unwrap().engine = Engine::Mysql;
    next.policies.insert("analytics".to_owned(), open_policy());
    server.swap(next).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(
        pg.is_closed(),
        "stale postgres pool should be closed after swap"
    );

    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_my","tenant_id":"org","source":"warehouse_main","sql":"SELECT id FROM orders"})),
        None,
    )
    .await;
    seen.push(&r1);
    assert_eq!(my.last_sql(), "SELECT id FROM orders");
    seen.check();
}
