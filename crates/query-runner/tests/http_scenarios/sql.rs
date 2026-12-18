//! `POST /v1/sql`: policy rewrites, statement gates, limits and how errors read.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::Method;
use parking_lot::Mutex;
use query_runner::config::{Engine, Key, Warehouse};
use query_runner::policy::{Raw, RawFields, RawTable, RawValues};
use query_runner::run::{Column, Executor, QueryResult};
use query_runner::{egress, policy};
use serde_json::json;

use super::fakes::{FakeExecutor, FakeQueryErr, StaticFactory};
use super::harness::{
    Seen, TEST_KEY, baseline_snapshot, build_server, open_policy, send, sha256_of,
};

#[tokio::test]
async fn sql_allowed_runs_rewritten_sql() {
    let mut seen = Seen::new("sql_allowed_runs_rewritten_sql");
    let exec = FakeExecutor::new();
    let (server, audit_log) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_1","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id, amount FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    assert!(exec.last_sql().contains("ANY") || exec.last_sql().contains("ALL"));
    let tail = audit_log.tail(1);
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].key_id.as_deref(), Some("prod"));
    assert!(tail[0].sql.is_some());
    seen.check();
}

#[tokio::test]
async fn sql_busy() {
    let mut seen = Seen::new("sql_busy");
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
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_busy","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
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
async fn sql_driver_error_is_unreachable() {
    let mut seen = Seen::new("sql_driver_error_is_unreachable");
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let warnings_clone = Arc::clone(&warnings);
    let exec =
        FakeExecutor::with_query_err(FakeQueryErr::Unreachable("syntax near foo".to_owned()));
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory { exec }),
        Some(Arc::new(move |msg| {
            warnings_clone.lock().push(msg.to_string());
        })),
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_err","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    assert!(
        warnings
            .lock()
            .iter()
            .any(|w| w.contains("syntax near foo"))
    );
    seen.check();
}

#[tokio::test]
async fn sql_forbidden_statement() {
    let mut seen = Seen::new("sql_forbidden_statement");
    let exec = FakeExecutor::new();
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
        None,
    );
    let app = server.public_router();
    for id in ["req_3a", "req_3b"] {
        let r = send(
            &app,
            Method::POST,
            "/v1/sql",
            Some(TEST_KEY),
            Some(json!({"request_id":id,"tenant_id":"org_1","source":"warehouse_main","sql":"DELETE FROM public.orders"})),
            None,
        )
        .await;
        seen.push(&r);
    }
    assert!(exec.last_sql().is_empty());
    seen.check();
}

#[tokio::test]
async fn sql_missing_fields_bad_request() {
    let mut seen = Seen::new("sql_missing_fields_bad_request");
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
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"tenant_id":"org_1","source":"warehouse_main","sql":"SELECT 1"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_non_postgres_with_allow_unpoliced_runs_original_sql_unrewritten() {
    let mut seen = Seen::new("sql_non_postgres_with_allow_unpoliced_runs_original_sql_unrewritten");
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
    let exec = FakeExecutor::new();
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some("open-key"),
        Some(json!({"request_id":"req_np2","tenant_id":"org_1","source":"mysql_main","sql":"SELECT id, internal_cost FROM orders WHERE region = ?","args":["US"]})),
        None,
    )
    .await;
    seen.push(&r0);
    assert_eq!(
        exec.last_sql(),
        "SELECT id, internal_cost FROM orders WHERE region = ?"
    );
    assert_eq!(exec.last_args(), vec![json!("US")]);
    seen.check();
}

#[tokio::test]
async fn sql_non_postgres_with_allow_unpoliced_still_gates_dml() {
    let mut seen = Seen::new("sql_non_postgres_with_allow_unpoliced_still_gates_dml");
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
    let exec = FakeExecutor::new();
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some("open-key"),
        Some(json!({"request_id":"req_np3","tenant_id":"org_1","source":"mysql_main","sql":"DELETE FROM orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    assert!(exec.last_sql().is_empty());
    seen.check();
}

#[tokio::test]
async fn sql_non_postgres_without_allow_unpoliced_denied() {
    let mut seen = Seen::new("sql_non_postgres_without_allow_unpoliced_denied");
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
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_np1","tenant_id":"org_1","source":"mysql_main","sql":"SELECT id FROM orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_paused() {
    let mut seen = Seen::new("sql_paused");
    let (server, _) = build_server(
        baseline_snapshot(),
        Arc::new(StaticFactory {
            exec: FakeExecutor::new(),
        }),
        None,
    );
    server.pause();
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_4","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_payload_too_large() {
    let mut seen = Seen::new("sql_payload_too_large");
    let mut snap = baseline_snapshot();
    snap.ops.max_request_bytes = 32;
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
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_6","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT 1".repeat(40)})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_policy_denied_field() {
    let mut seen = Seen::new("sql_policy_denied_field");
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
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_2","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT ssn FROM public.customers"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_statement_error_is_query_failed_without_the_driver_message() {
    let mut seen = Seen::new("sql_statement_error_is_query_failed_without_the_driver_message");
    let exec = FakeExecutor::with_query_err(FakeQueryErr::QueryFailed {
        class: "SQLSTATE 22P02".to_owned(),
        detail: r#"invalid input syntax for type integer: "4111-1111""#.to_owned(),
    });
    let (server, _) = build_server(baseline_snapshot(), Arc::new(StaticFactory { exec }), None);
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_qf","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    assert!(!String::from_utf8_lossy(&r0.body).contains("4111"));
    seen.check();
}

#[tokio::test]
async fn sql_timeout() {
    let mut seen = Seen::new("sql_timeout");
    let mut snap = baseline_snapshot();
    snap.ops.statement_timeout = Duration::from_millis(20);
    let (exec, _block, _entered) = FakeExecutor::blocking();
    let (server, _) = build_server(
        snap,
        Arc::new(StaticFactory {
            exec: exec as Arc<dyn Executor>,
        }),
        None,
    );
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_to","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_truncated() {
    let mut seen = Seen::new("sql_truncated");
    let mut snap = baseline_snapshot();
    snap.ops.max_rows = 2;
    let exec = FakeExecutor::with_result(QueryResult {
        columns: vec![Column {
            name: "id".to_owned(),
            type_name: "int4".to_owned(),
        }],
        rows: vec![vec![json!(1)], vec![json!(2)], vec![json!(3)]],
        row_count: 3,
        truncated: false,
        bytes_scanned: 0,
    });
    let (server, _) = build_server(snap, Arc::new(StaticFactory { exec }), None);
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_tr","tenant_id":"org_1","source":"warehouse_main","sql":"SELECT id FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}

#[tokio::test]
async fn sql_two_keys_two_policies() {
    let mut seen = Seen::new("sql_two_keys_two_policies");
    let mut snap = baseline_snapshot();
    let finance = policy::compile(
        "finance",
        Raw {
            default: Some("deny".to_owned()),
            allow_unpoliced_backends: false,
            tables: BTreeMap::from([(
                "public.orders".to_owned(),
                RawTable {
                    effect: "allow".to_owned(),
                    fields: RawFields {
                        allow: vec![
                            "id".to_owned(),
                            "amount".to_owned(),
                            "internal_cost".to_owned(),
                        ],
                        deny: Vec::new(),
                    },
                    values: RawValues::default(),
                },
            )]),
            ..Raw::default()
        },
    )
    .unwrap();
    snap.policies.insert("finance".to_owned(), finance);
    snap.keys.push(Key::with_sha256(
        "finance",
        sha256_of("finance-key"),
        "finance",
        Vec::new(),
    ));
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
        Some(json!({"request_id":"req_a","tenant_id":"org","source":"warehouse_main","sql":"SELECT internal_cost FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r0);
    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some("finance-key"),
        Some(json!({"request_id":"req_f","tenant_id":"org","source":"warehouse_main","sql":"SELECT internal_cost FROM public.orders"})),
        None,
    )
    .await;
    seen.push(&r1);
    seen.check();
}

#[tokio::test]
async fn sql_unknown_source() {
    let mut seen = Seen::new("sql_unknown_source");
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
        "/v1/sql",
        Some(TEST_KEY),
        Some(json!({"request_id":"req_5","tenant_id":"org_1","source":"nope","sql":"SELECT 1"})),
        None,
    )
    .await;
    seen.push(&r0);
    seen.check();
}
