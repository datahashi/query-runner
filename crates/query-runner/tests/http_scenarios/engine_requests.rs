//! Requests as a client of `POST /v1/sql` puts them on the wire, replayed against this runner.
//! They are recorded in `testdata/snapshots/contracts/engine_requests.json`; a change that makes
//! the runner refuse one of them breaks its clients.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use query_runner::config::{Engine, Key, Warehouse};
use query_runner::egress;
use query_runner::run::Executor;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tower::ServiceExt;

use super::fakes::{FakeExecutor, StaticFactory};
use super::harness::{baseline_snapshot, build_server, open_policy, sha256_of};

/// One request as it was put on the wire.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct EngineRequest {
    case: String,
    authorization: String,
    content_type: String,
    body: String,
}

fn recorded_path() -> std::path::PathBuf {
    snapshots::path(env!("CARGO_MANIFEST_DIR"), "contracts/engine_requests.json")
}

#[tokio::test]
async fn the_runner_accepts_every_request_the_engine_sends() {
    let requests: Vec<EngineRequest> = snapshots::read(&recorded_path());
    assert!(
        requests.len() >= 40,
        "only {} recorded requests",
        requests.len()
    );
    let mut unauthorized = 0;
    for request in &requests {
        let body: Value = serde_json::from_str(&request.body)
            .unwrap_or_else(|error| panic!("{}: body is not JSON: {error}", request.case));
        let source = body["source"].as_str().unwrap_or("warehouse_main");

        // WHY: the policy is not what this test checks, so the request's key runs unpoliced SQL
        // on a non-Postgres warehouse; the runner then hands the SQL and arguments over as sent.
        let mut snap = baseline_snapshot();
        snap.ops.max_request_bytes = 1 << 20;
        snap.warehouses.insert(
            source.to_owned(),
            Warehouse {
                enabled: true,
                name: source.to_owned(),
                engine: Engine::Duckdb,
                dsn: String::new(),
                schemas: vec!["public".to_owned()],
                memory_limit: None,
                threads: None,
                egress: egress::Mode::Any,
            },
        );
        snap.policies.insert("open".to_owned(), open_policy());
        let key = request
            .authorization
            .strip_prefix("Bearer")
            .unwrap_or_else(|| panic!("{}: not a bearer header", request.case))
            .trim();
        snap.keys = vec![Key::with_sha256(
            "engine",
            sha256_of(key),
            "open",
            Vec::new(),
        )];
        let exec = FakeExecutor::new();
        let (server, _) = build_server(
            snap,
            Arc::new(StaticFactory {
                exec: Arc::clone(&exec) as Arc<dyn Executor>,
            }),
            None,
        );

        let wire = Request::post("/v1/sql")
            .header("Authorization", &request.authorization)
            .header("Content-Type", &request.content_type)
            .body(Body::from(request.body.clone()))
            .unwrap();
        let response = server.public_router().oneshot(wire).await.unwrap();
        let status = response.status();
        let content_type = response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let answer = response.into_body().collect().await.unwrap().to_bytes();
        if key.is_empty() {
            // WHY: a client with no runner key still sends the header; the runner
            // has no key to match it and must refuse it rather than run the SQL.
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{}", request.case);
            unauthorized += 1;
            continue;
        }
        assert_eq!(
            status,
            StatusCode::OK,
            "{}: the runner refused the engine's request: {}",
            request.case,
            String::from_utf8_lossy(&answer)
        );

        let stream = body["stream"].as_bool().unwrap_or(false);
        let want_type = if stream {
            "application/x-ndjson"
        } else {
            "application/json"
        };
        assert!(
            content_type.starts_with(want_type),
            "{}: answered {content_type}, the engine asked for {want_type}",
            request.case
        );
        assert_eq!(
            exec.last_sql(),
            body["sql"].as_str().unwrap(),
            "{}: the SQL reached the warehouse changed",
            request.case
        );
        let args = body["args"].as_array().cloned().unwrap_or_default();
        assert_eq!(
            exec.last_args(),
            args,
            "{}: the arguments reached the warehouse changed",
            request.case
        );
    }
    assert_eq!(unauthorized, 1, "requests sent with an empty runner key");
}
