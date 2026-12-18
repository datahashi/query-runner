//! A configured server, requests against it, and the masked responses a scenario records.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use query_runner::config::{Log, Ops, SharedConfig, Snapshot};
use query_runner::http::{
    CatalogIntrospector, ExecutorFactory, ReloadCallback, Server, ServerOptions, WarnCallback,
};
use query_runner::policy::{Raw, RawFields, RawPredicate, RawTable, RawValues};
use query_runner::{audit, policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

use super::fakes::BaselineIntrospector;

pub(super) const TEST_KEY: &str = "test-runner-key";

pub(super) fn sha256_of(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

pub(super) fn fixed_clock() -> Arc<dyn Fn() -> SystemTime + Send + Sync> {
    let fixed = UNIX_EPOCH + Duration::from_secs(1_786_795_200);
    Arc::new(move || fixed)
}

static SCENARIO_TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

pub(super) struct TempDir {
    pub(super) path: PathBuf,
}

impl TempDir {
    pub(super) fn new(prefix: &str) -> Self {
        let seq = SCENARIO_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "qr-scenario-{prefix}-{}-{seq}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(super) fn baseline_snapshot() -> Snapshot {
    baseline_snapshot_with_admin_token(None)
}

pub(super) fn baseline_snapshot_with_admin_token(admin_token: Option<&str>) -> Snapshot {
    let analytics = policy::compile(
        "analytics",
        Raw {
            default: Some("deny".to_owned()),
            allow_unpoliced_backends: false,
            tables: BTreeMap::from([
                (
                    "public.orders".to_owned(),
                    RawTable {
                        effect: "allow".to_owned(),
                        fields: RawFields {
                            allow: vec![
                                "id".to_owned(),
                                "amount".to_owned(),
                                "region".to_owned(),
                                "status".to_owned(),
                            ],
                            deny: Vec::new(),
                        },
                        values: RawValues {
                            allow: vec![RawPredicate {
                                field: "region".to_owned(),
                                op: "in".to_owned(),
                                value: json!(["US", "EU"]),
                            }],
                            ..RawValues::default()
                        },
                    },
                ),
                (
                    "public.customers".to_owned(),
                    RawTable {
                        effect: "allow".to_owned(),
                        fields: RawFields {
                            allow: vec!["id".to_owned(), "name".to_owned()],
                            deny: vec!["ssn".to_owned()],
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
    .expect("baseline policy compiles");

    let base_dir = TempDir::new("cfg");
    let cfg_path = base_dir.path().join("config.yaml");
    let admin_line = match admin_token {
        Some(token) => format!(
            "admin_token_sha256: \"{}\"\n",
            hex::encode(sha256_of(token))
        ),
        None => String::new(),
    };
    std::fs::write(
        &cfg_path,
        format!(
            r#"
listen: ":8443"
admin_listen: "127.0.0.1:9090"
{admin_line}policy:
  enabled: true
  statement_timeout: 1s
  concurrency: 2
  max_rows: 10
  max_request_bytes: 4096
policies:
  analytics:
    default: deny
keys:
  - id: prod
    sha256: "{}"
    policy: analytics
warehouses:
  warehouse_main:
    engine: postgresql
    dsn: "postgres://secret:pass@localhost/db"
    schemas: [public]
log:
  include_sql: true
"#,
            hex::encode(sha256_of(TEST_KEY))
        ),
    )
    .unwrap();
    let mut snap = query_runner::config::load(&cfg_path, |_| None).unwrap();
    snap.policies.insert("analytics".to_owned(), analytics);
    snap.ops = Ops {
        enabled: true,
        statement_timeout: Duration::from_secs(1),
        concurrency: 2,
        key_concurrency: None,
        max_rows: 10,
        max_request_bytes: 4096,
        max_stream_rows: 10_000_000,
        stream_timeout: Duration::from_secs(600),
    };
    snap.log = Log {
        path: None,
        include_sql: true,
    };
    snap
}

pub(super) fn open_policy() -> policy::Document {
    policy::compile(
        "open",
        Raw {
            default: Some("deny".to_owned()),
            allow_unpoliced_backends: true,
            ..Raw::default()
        },
    )
    .unwrap()
}

pub(super) fn build_server(
    snap: Snapshot,
    factory: Arc<dyn ExecutorFactory>,
    warn: Option<WarnCallback>,
) -> (Server, Arc<audit::Logger>) {
    build_server_full(snap, factory, Arc::new(BaselineIntrospector), None, warn)
}

pub(super) fn build_server_full(
    snap: Snapshot,
    factory: Arc<dyn ExecutorFactory>,
    introspector: Arc<dyn CatalogIntrospector>,
    reload: Option<ReloadCallback>,
    warn: Option<WarnCallback>,
) -> (Server, Arc<audit::Logger>) {
    let sink = Arc::new(audit::Logger::with_writer(
        Box::new(std::io::sink()),
        100,
        None,
    ));
    let mut opts = ServerOptions::new(SharedConfig::new(snap))
        .with_audit(Arc::clone(&sink))
        .with_executor_factory(factory)
        .with_introspector(introspector)
        .with_clock(fixed_clock());
    if let Some(reload) = reload {
        opts = opts.with_reload(reload);
    }
    if let Some(warn) = warn {
        opts = opts.with_warn(warn);
    }
    (Server::new(opts), sink)
}

pub(super) struct ActualResponse {
    pub(super) status: StatusCode,
    content_type: Option<String>,
    pub(super) body: Vec<u8>,
}

pub(super) async fn send(
    app: &Router,
    method: Method,
    path: &str,
    key: Option<&str>,
    body: Option<Value>,
    remote: Option<&str>,
) -> ActualResponse {
    let mut builder = Request::builder().method(method).uri(path);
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
    let mut request = builder.body(req_body).unwrap();
    if let Some(addr) = remote {
        let sock: SocketAddr = addr.parse().unwrap();
        request.extensions_mut().insert(ConnectInfo(sock));
    }
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let body = response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    ActualResponse {
        status,
        content_type,
        body,
    }
}

pub(super) fn mask_json(value: &mut Value) {
    match value {
        Value::Object(obj) => {
            if obj.contains_key("duration_ms") {
                obj.insert(
                    "duration_ms".to_owned(),
                    Value::String("<duration_ms>".to_owned()),
                );
            }
            if let Some(Value::String(id)) = obj.get("request_id")
                && !id.is_empty()
            {
                obj.insert(
                    "request_id".to_owned(),
                    Value::String("<request-id>".to_owned()),
                );
            }
            if obj.contains_key("fingerprint") {
                obj.insert(
                    "fingerprint".to_owned(),
                    Value::String("<fingerprint>".to_owned()),
                );
            }
            if obj.contains_key("time") {
                obj.insert("time".to_owned(), Value::String("<time>".to_owned()));
            }
            for v in obj.values_mut() {
                mask_json(v);
            }
        }
        Value::Array(items) => {
            for item in items {
                mask_json(item);
            }
        }
        _ => {}
    }
}

pub(super) fn mask_tmp_paths(value: &mut Value, tmp_prefix: &str) {
    match value {
        Value::String(s) => {
            if s.contains(tmp_prefix) {
                *s = s.replace(tmp_prefix, "<tmp>");
            }
        }
        Value::Object(obj) => {
            for v in obj.values_mut() {
                mask_tmp_paths(v, tmp_prefix);
            }
        }
        Value::Array(items) => {
            for item in items {
                mask_tmp_paths(item, tmp_prefix);
            }
        }
        _ => {}
    }
}

/// The responses one scenario gets, checked against `testdata/snapshots/http/<scenario>.json`.
pub(super) struct Seen {
    scenario: &'static str,
    responses: Vec<Value>,
}

impl Seen {
    pub(super) fn new(scenario: &'static str) -> Self {
        Self {
            scenario,
            responses: Vec::new(),
        }
    }

    /// Keeps a response: its status, content type and body, with request ids, durations
    /// and times masked. A JSON body is kept as JSON, an NDJSON body as its lines.
    pub(super) fn push(&mut self, actual: &ActualResponse) {
        let text = String::from_utf8_lossy(&actual.body).into_owned();
        let ndjson = actual
            .content_type
            .as_deref()
            .is_some_and(|ct| ct.starts_with("application/x-ndjson"));
        let body = if ndjson {
            let lines: Vec<Value> = text
                .lines()
                .map(|line| {
                    let mut value: Value = serde_json::from_str(line).unwrap_or_else(|err| {
                        panic!("{}: ndjson line {line}: {err}", self.scenario)
                    });
                    mask_json(&mut value);
                    value
                })
                .collect();
            json!({ "ndjson": lines })
        } else if let Ok(mut value) = serde_json::from_str::<Value>(&text) {
            mask_json(&mut value);
            json!({ "json": value })
        } else {
            json!({ "text": text })
        };
        self.push_body(actual, body);
    }

    pub(super) fn push_body(&mut self, actual: &ActualResponse, body: Value) {
        self.responses.push(json!({
            "status": actual.status.as_u16(),
            "content_type": actual.content_type,
            "body": body,
        }));
    }

    pub(super) fn check(&self) {
        snapshots::check_json(
            &snapshots::path(
                env!("CARGO_MANIFEST_DIR"),
                &format!("http/{}.json", self.scenario),
            ),
            &self.responses,
        );
    }
}
