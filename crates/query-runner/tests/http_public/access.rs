//! Who gets an answer: health and readiness, keys, pause, unknown paths and bad bodies.

use std::str::FromStr;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use query_runner::config::{Cidr, Engine, Warehouse};
use query_runner::egress;
use query_runner::run::Executor;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::{
    FixedFactory, StubExecutor, TEST_KEY, build_server, problem, send_request, sha256_of,
    test_snapshot,
};

#[tokio::test]
async fn healthz_answers_without_a_key_and_while_paused() {
    let (server, _, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: StubExecutor::new(),
        }),
    );
    let app = server.public_router();

    let (status, ct, body) =
        send_request(&app, Method::GET, "/healthz", None, None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("application/json; charset=utf-8"));
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json, json!({"status": "ok", "enabled": true}));

    server.pause();
    let (status, _, body) =
        send_request(&app, Method::GET, "/healthz", None, None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    let json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json, json!({"status": "ok", "enabled": false}));
    assert!(!body.contains("secret"));
    assert!(!body.contains("db.internal.example"));
}

#[test]
fn key_hash_is_never_stored_as_plaintext() {
    let snap = test_snapshot();
    assert_ne!(snap.keys[0].sha256(), &sha256_of(""));
    assert_ne!(snap.keys[0].sha256_hex(), TEST_KEY);
    let debug_text = format!("{snap:?}");
    assert!(!debug_text.contains(TEST_KEY));
    assert!(!debug_text.contains("secret"));
    assert!(!debug_text.contains("db.internal.example"));
}

#[tokio::test]
async fn readyz_and_ping_enforce_contract_auth_pause_source_and_unreachable() {
    let mut snap = test_snapshot();
    snap.warehouses.insert(
        "warehouse_two".to_owned(),
        Warehouse {
            enabled: true,
            name: "warehouse_two".to_owned(),
            engine: Engine::Postgresql,
            dsn: "postgres://u:pw@second.internal/db".to_owned(),
            schemas: vec!["public".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    let exec = StubExecutor::new();
    let (server, audit_log, _) = build_server(
        snap.clone(),
        Arc::new(FixedFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
    );
    let app = server.public_router();

    // Multi-warehouse readyz without ?source= returns 404 unknown_source.
    let (status, _, body) = send_request(
        &app,
        Method::GET,
        "/v1/readyz",
        Some(TEST_KEY),
        Some("req_hdr_1"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        problem(
            StatusCode::NOT_FOUND,
            "unknown_source",
            "source is not configured",
            "req_hdr_1"
        )
    );

    // Multi-warehouse readyz with ?source=warehouse_two echoes X-Request-Id and returns 200.
    let (status, ct, body) = send_request(
        &app,
        Method::GET,
        "/v1/readyz?source=warehouse_two",
        Some(TEST_KEY),
        Some("req_hdr_2"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some("application/json; charset=utf-8"));
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"status": "ok", "request_id": "req_hdr_2"})
    );

    // POST /v1/ping echoes body request_id and audits op="ping".
    let (status, _, body) = send_request(
        &app,
        Method::POST,
        "/v1/ping",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_ping_1", "tenant_id": "org_1", "source": "warehouse_main"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({"status": "ok", "request_id": "req_ping_1"})
    );
    let last = audit_log.tail(1).pop().unwrap();
    assert_eq!(last.op, "ping");
    assert_eq!(last.status, 200);
    assert_eq!(last.request_id, "req_ping_1");

    // Failing ping maps to 503 warehouse_unreachable without leaking DSN or host.
    let (down_server, down_audit, warnings) = build_server(
        snap,
        Arc::new(FixedFactory {
            exec: StubExecutor::with_ping_error("connection refused"),
        }),
    );
    let (status, _, body) = send_request(
        &down_server.public_router(),
        Method::POST,
        "/v1/ping",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_ping_down", "tenant_id": "org_1", "source": "warehouse_main"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        problem(
            StatusCode::SERVICE_UNAVAILABLE,
            "warehouse_unreachable",
            "warehouse is unreachable",
            "req_ping_down"
        )
    );
    assert!(!body.contains("secret"));
    assert!(!body.contains("db.internal.example"));
    assert!(!warnings.lock().is_empty());
    let rec = down_audit.tail(1).pop().unwrap();
    assert_eq!(rec.status, 503);
    assert_eq!(rec.error_code.as_deref(), Some("warehouse_unreachable"));
}

#[tokio::test]
async fn non_loopback_unauthenticated_and_wrong_key_requests_never_leak_secrets() {
    let mut snap = test_snapshot();
    snap.allow_cidrs = vec![Cidr::from_str("203.0.113.0/24").unwrap()];
    let (server, audit_log, warnings) = build_server(
        snap,
        Arc::new(FixedFactory {
            exec: StubExecutor::new(),
        }),
    );
    let app = server.public_router();

    // Non-loopback address outside CIDR is refused with 403 forbidden before key auth.
    let (status, _, body) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some("wrong-secret-key"),
        Some("req_remote_1"),
        Some(json!({"request_id": "req_remote_1", "tenant_id": "org_1", "source": "warehouse_main", "sql": "SELECT id FROM public.orders"})),
        Some("198.51.100.42:5555"),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        problem(
            StatusCode::FORBIDDEN,
            "forbidden",
            "address not allowed",
            "req_remote_1"
        )
    );

    // Non-loopback address inside CIDR without key or with wrong key is refused with 401 unauthorized.
    for (token, req_id) in [
        (None, "req_nokey"),
        (Some("wrong-secret-key"), "req_badkey"),
    ] {
        let (status, _, body) = send_request(
            &app,
            Method::POST,
            "/v1/sql",
            token,
            Some(req_id),
            Some(json!({"request_id": req_id, "tenant_id": "org_1", "source": "warehouse_main", "sql": "SELECT id FROM public.orders"})),
            Some("203.0.113.9:4444"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!body.contains("wrong-secret-key"));
        assert!(!body.contains(TEST_KEY));
        assert!(!body.contains("secret"));
        assert!(!body.contains("db.internal.example"));
    }

    let recs = audit_log.tail(10);
    assert_eq!(recs.len(), 2);
    for rec in &recs {
        assert_eq!(rec.status, 401);
        assert_eq!(rec.error_code.as_deref(), Some("unauthorized"));
        let line = serde_json::to_string(rec).unwrap();
        assert!(!line.contains("wrong-secret-key"));
        assert!(!line.contains(TEST_KEY));
        assert!(!line.contains("db.internal.example"));
    }
    for warn in warnings.lock().iter() {
        assert!(!warn.contains(TEST_KEY));
        assert!(!warn.contains("wrong-secret-key"));
        assert!(!warn.contains("db.internal.example"));
    }
}

#[tokio::test]
async fn invalid_json_body_returns_400_bad_request_and_audits_outcome() {
    let (server, audit_log, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: StubExecutor::new(),
        }),
    );
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/sql")
        .header("Authorization", format!("Bearer {TEST_KEY}"))
        .header("Content-Type", "application/json")
        .header("X-Request-Id", "req_bad_json")
        .body(Body::from("{not json"))
        .unwrap();
    let response = server.public_router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        problem(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "invalid json",
            "req_bad_json"
        )
    );
    let rec = audit_log.tail(1).pop().unwrap();
    assert_eq!(rec.status, 400);
    assert_eq!(rec.error_code.as_deref(), Some("bad_request"));
}

#[tokio::test]
async fn unknown_path_and_wrong_method_answer_problems() {
    let (server, _, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: StubExecutor::new(),
        }),
    );
    for (router, method, path, want_status, want_code) in [
        (
            server.public_router(),
            Method::GET,
            "/admin/v1/status",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
        (
            server.public_router(),
            Method::GET,
            "/v1/sql",
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        ),
        (
            server.admin_router(),
            Method::GET,
            "/v1/sql",
            StatusCode::NOT_FOUND,
            "not_found",
        ),
    ] {
        let (status, ct, body) = send_request(&router, method, path, None, None, None, None).await;
        assert_eq!(status, want_status, "{path}");
        assert_eq!(ct.as_deref(), Some("application/problem+json"), "{path}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["code"], want_code, "{path}");
        assert_eq!(body["status"], want_status.as_u16(), "{path}");
        assert_eq!(body["type"], "about:blank", "{path}");
    }

    let response = server
        .public_router()
        .oneshot(
            axum::http::Request::builder()
                .method(Method::GET)
                .uri("/v1/sql")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        response.headers().get(axum::http::header::ALLOW).unwrap(),
        "POST"
    );
}

#[tokio::test(start_paused = true)]
async fn a_body_that_never_finishes_answers_408() {
    let (server, audit_log, _) = build_server(
        test_snapshot(),
        Arc::new(FixedFactory {
            exec: StubExecutor::new(),
        }),
    );
    let never = futures_util::stream::pending::<Result<axum::body::Bytes, std::io::Error>>();
    let request = Request::builder()
        .method(Method::POST)
        .uri("/v1/sql")
        .header("Authorization", format!("Bearer {TEST_KEY}"))
        .header("X-Request-Id", "req_slow_body")
        .body(Body::from_stream(never))
        .unwrap();
    let response = server.public_router().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body,
        problem(
            StatusCode::REQUEST_TIMEOUT,
            "request_timeout",
            "the request body did not arrive in time",
            "req_slow_body"
        )
    );
    assert_eq!(audit_log.tail(1).pop().unwrap().status, 408);
}

#[tokio::test]
async fn an_escaped_source_name_is_decoded_before_it_is_looked_up() {
    let mut snap = test_snapshot();
    snap.warehouses.insert(
        "warehouse_two".to_owned(),
        Warehouse {
            enabled: true,
            name: "warehouse_two".to_owned(),
            engine: Engine::Postgresql,
            dsn: "postgres://u:pw@second.internal/db".to_owned(),
            schemas: vec!["public".to_owned()],
            memory_limit: None,
            threads: None,
            egress: egress::Mode::Any,
        },
    );
    let exec = StubExecutor::new();
    let (server, _, _) = build_server(
        snap,
        Arc::new(FixedFactory {
            exec: Arc::clone(&exec) as Arc<dyn Executor>,
        }),
    );
    let app = server.public_router();
    // WHY: each escape uses another kind of hex digit: a decimal digit with an upper-case
    // letter, decimal digits alone, and a lower-case letter.
    for target in [
        "/v1/readyz?source=warehouse%5Ftwo",
        "/v1/readyz?source=w%61rehouse_two",
        "/v1/readyz?source=warehouse%5ftwo",
    ] {
        let (status, _, body) =
            send_request(&app, Method::GET, target, Some(TEST_KEY), None, None, None).await;
        assert_eq!(status, StatusCode::OK, "{target}: {body}");
    }
}
