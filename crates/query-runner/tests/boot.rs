//! Boot lifecycle, HTTP server timeout config, env duration parsing, and live DuckDB boot tests.

use parking_lot::Mutex;
use query_runner::BoxFuture;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use query_runner::boot::{
    self, BootOptions, HttpServerConfig, IDLE_TIMEOUT, READ_HEADER_TIMEOUT, SHUTDOWN_TIMEOUT,
};
use query_runner::log::Event;
use sha2::{Digest, Sha256};

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("qr-boot-{label}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sha256_hex(secret: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hex::encode(hasher.finalize())
}

#[test]
fn http_server_config_sets_read_header_and_idle_timeouts() {
    let cfg = HttpServerConfig::new(":0");
    assert_eq!(cfg.read_header_timeout, Duration::from_secs(10));
    assert_eq!(cfg.read_header_timeout, READ_HEADER_TIMEOUT);
    assert_eq!(cfg.idle_timeout, Duration::from_secs(120));
    assert_eq!(cfg.idle_timeout, IDLE_TIMEOUT);
    assert_eq!(SHUTDOWN_TIMEOUT, Duration::from_secs(10));
}

#[test]
fn env_duration_rejects_non_positive_and_invalid_values() {
    let warnings = Arc::new(Mutex::new(Vec::<String>::new()));
    let warn = {
        let warnings = Arc::clone(&warnings);
        move |event: &Event| warnings.lock().push(event.to_string())
    };
    let default = Duration::from_secs(30);

    let env = BTreeMap::from([
        ("NEG".to_owned(), "-1s".to_owned()),
        ("ZERO".to_owned(), "0s".to_owned()),
        ("BAD".to_owned(), "notaduration".to_owned()),
        ("GOOD".to_owned(), "45s".to_owned()),
    ]);
    let lookup = |key: &str| env.get(key).cloned();

    assert_eq!(boot::env_duration("NEG", default, lookup, &warn), default);
    assert_eq!(boot::env_duration("ZERO", default, lookup, &warn), default);
    assert_eq!(boot::env_duration("BAD", default, lookup, &warn), default);
    assert_eq!(boot::env_duration("UNSET", default, lookup, &warn), default);
    assert_eq!(
        boot::env_duration("GOOD", default, lookup, &warn),
        Duration::from_secs(45)
    );
    assert_eq!(warnings.lock().len(), 3);
}

#[test]
fn parse_args_reads_config_flag_env_and_default() {
    let empty_env = |_: &str| None;
    let from_flag = boot::parse_args(
        &["-config".to_owned(), "/etc/qr/config.yaml".to_owned()],
        empty_env,
    )
    .expect("flag parses");
    assert_eq!(from_flag.config_path, PathBuf::from("/etc/qr/config.yaml"));

    let from_double_eq = boot::parse_args(&["--config=/tmp/c.yaml".to_owned()], empty_env)
        .expect("--config= parses");
    assert_eq!(from_double_eq.config_path, PathBuf::from("/tmp/c.yaml"));

    let from_env = boot::parse_args(&[], |key| {
        (key == "QUERY_RUNNER_CONFIG").then(|| "/var/qr/config.yaml".to_owned())
    })
    .expect("env parses");
    assert_eq!(from_env.config_path, PathBuf::from("/var/qr/config.yaml"));

    let fallback = boot::parse_args(&[], empty_env).expect("default parses");
    assert_eq!(fallback.config_path, PathBuf::from("config.yaml"));

    assert!(boot::parse_args(&["-unknown".to_owned()], empty_env).is_err());
    assert!(boot::parse_args(&["-config".to_owned()], empty_env).is_err());
}

#[tokio::test]
async fn boot_serves_healthz_duckdb_sql_and_admin_on_ephemeral_ports() {
    let dir = temp_dir("live");
    let data_dir = dir.join("files");
    fs::create_dir_all(&data_dir).expect("create files dir");
    fs::write(data_dir.join("orders.csv"), "id,amount\n1,100\n2,250\n").expect("write csv");

    let key_secret = "boot-test-key";
    let admin_secret = "boot-admin-token";
    let config_path = dir.join("config.yaml");
    let audit_path = dir.join("audit.jsonl");

    let yaml = format!(
        r#"listen: "127.0.0.1:0"
admin_listen: "127.0.0.1:0"
admin_token_sha256: "{admin_hash}"
warehouses:
  files:
    engine: duckdb
    dsn: "{files_dir}"
policies:
  analytics:
    default: deny
    allow_unpoliced_backends: true
keys:
  - id: boot-key
    sha256: "{key_hash}"
    policy: analytics
log:
  path: "{audit}"
"#,
        admin_hash = sha256_hex(admin_secret),
        files_dir = data_dir.display(),
        key_hash = sha256_hex(key_secret),
        audit = audit_path.display(),
    );
    fs::write(&config_path, yaml).expect("write config");

    let runner = boot::start(BootOptions::new(config_path.clone()).with_env(|_| None))
        .await
        .expect("runner boots");
    let public_addr = runner.public_addr();
    let admin_addr = runner.admin_addr();

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    // GET /healthz without auth
    let res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{public_addr}/healthz"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("healthz request");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let health: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(health["status"], "ok");
    assert_eq!(health["enabled"], true);

    // POST /v1/sql against DuckDB warehouse
    let sql_body = r#"{"request_id":"req-1","tenant_id":"t1","source":"files","sql":"SELECT id, amount FROM orders ORDER BY id"}"#;
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{public_addr}/v1/sql"))
                .header("Authorization", format!("Bearer {key_secret}"))
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(sql_body.as_bytes())))
                .unwrap(),
        )
        .await
        .expect("sql request");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["rows"], serde_json::json!([[1, 100], [2, 250]]));

    // GET /admin/v1/status on admin listener
    let res = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{admin_addr}/admin/v1/status"))
                .header("Authorization", format!("Bearer {admin_secret}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("admin status request");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let status: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status["enabled"], true);
    assert_eq!(status["sources"], serde_json::json!(["files"]));

    // Add a new CSV file and reload via /admin/v1/reload
    fs::write(data_dir.join("items.csv"), "sku\nA1\n").expect("write second csv");
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{admin_addr}/admin/v1/reload"))
                .header("Authorization", format!("Bearer {admin_secret}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("admin reload request");
    assert_eq!(res.status(), StatusCode::OK);

    let sql_body2 =
        r#"{"request_id":"req-2","tenant_id":"t1","source":"files","sql":"SELECT sku FROM items"}"#;
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{public_addr}/v1/sql"))
                .header("Authorization", format!("Bearer {key_secret}"))
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(sql_body2.as_bytes())))
                .unwrap(),
        )
        .await
        .expect("sql request after reload");
    assert_eq!(res.status(), StatusCode::OK);
    let body = res.into_body().collect().await.unwrap().to_bytes();
    let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(payload["rows"], serde_json::json!([["A1"]]));

    // Corrupt config and verify reload fails while keeping old snapshot
    let original = fs::read_to_string(&config_path).unwrap();
    fs::write(&config_path, "not: [valid: yaml").expect("corrupt config");
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{admin_addr}/admin/v1/reload"))
                .header("Authorization", format!("Bearer {admin_secret}"))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .expect("admin reload bad config");
    assert_eq!(res.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Old snapshot still serves queries
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{public_addr}/v1/sql"))
                .header("Authorization", format!("Bearer {key_secret}"))
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(sql_body.as_bytes())))
                .unwrap(),
        )
        .await
        .expect("sql request after failed reload");
    assert_eq!(res.status(), StatusCode::OK);
    fs::write(&config_path, original).unwrap();

    runner.shutdown().await.expect("graceful shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn boot_fails_fast_when_config_cannot_be_loaded() {
    let dir = temp_dir("missing-cfg");
    let missing = dir.join("does-not-exist.yaml");
    let err = boot::start(BootOptions::new(missing).with_env(|_| None))
        .await
        .expect_err("missing config must fail fast");
    assert!(
        err.to_string().contains("load config:"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn boot_fails_fast_when_tls_certificate_files_are_missing() {
    let dir = temp_dir("bad-tls");
    let data_dir = dir.join("files");
    fs::create_dir_all(&data_dir).expect("create files dir");
    let config_path = dir.join("config.yaml");
    let yaml = format!(
        r#"listen: "127.0.0.1:0"
admin_listen: "127.0.0.1:0"
tls:
  cert: "{cert}"
  key: "{key}"
warehouses:
  files:
    engine: duckdb
    dsn: "{files_dir}"
policies:
  analytics:
    default: deny
    allow_unpoliced_backends: true
keys:
  - id: tls-key
    sha256: "{key_hash}"
    policy: analytics
log:
  path: "-"
"#,
        cert = dir.join("missing.crt").display(),
        key = dir.join("missing.key").display(),
        files_dir = data_dir.display(),
        key_hash = sha256_hex("tls-test-key"),
    );
    fs::write(&config_path, yaml).expect("write config");

    let err = boot::start(BootOptions::new(config_path).with_env(|_| None))
        .await
        .expect_err("missing tls cert must fail fast");
    assert!(
        err.to_string().contains("load tls:"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn boot_sighup_reopens_rotated_audit_log_and_swaps_config() {
    let dir = temp_dir("sighup");
    let data_dir = dir.join("files");
    fs::create_dir_all(&data_dir).expect("create files dir");
    fs::write(data_dir.join("t.csv"), "v\n1\n").expect("write csv");

    let audit_path = dir.join("audit.jsonl");
    let config_path = dir.join("config.yaml");
    let key1 = "sighup-key-one";
    let key2 = "sighup-key-two";

    let write_cfg = |key_id: &str, key_secret: &str| {
        let yaml = format!(
            r#"listen: "127.0.0.1:0"
admin_listen: "127.0.0.1:0"
warehouses:
  files:
    engine: duckdb
    dsn: "{files_dir}"
policies:
  analytics:
    default: deny
    allow_unpoliced_backends: true
keys:
  - id: {key_id}
    sha256: "{key_hash}"
    policy: analytics
log:
  path: "{audit}"
"#,
            files_dir = data_dir.display(),
            key_hash = sha256_hex(key_secret),
            audit = audit_path.display(),
        );
        fs::write(&config_path, yaml).expect("write config");
    };
    write_cfg("first", key1);

    let runner = boot::start(BootOptions::new(config_path.clone()).with_env(|_| None))
        .await
        .expect("runner boots");
    let public_addr = runner.public_addr();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    // Run a query to write to original audit file.
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{public_addr}/v1/sql"))
                .header("Authorization", format!("Bearer {key1}"))
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"request_id":"req-hup","tenant_id":"t1","source":"files","sql":"SELECT v FROM t"}"#,
                )))
                .unwrap(),
        )
        .await
        .expect("first sql");
    assert_eq!(res.status(), StatusCode::OK);

    // Rotate the audit file and update config to key2.
    let rotated = dir.join("audit.jsonl.1");
    fs::rename(&audit_path, &rotated).expect("rotate audit log");
    write_cfg("second", key2);

    runner.handle_sighup().await;

    // Key2 now works and writes into the reopened audit path.
    let res = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{public_addr}/v1/sql"))
                .header("Authorization", format!("Bearer {key2}"))
                .header("Content-Type", "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"request_id":"req-hup","tenant_id":"t1","source":"files","sql":"SELECT v FROM t"}"#,
                )))
                .unwrap(),
        )
        .await
        .expect("second sql");
    assert_eq!(res.status(), StatusCode::OK);

    let reopened_contents = fs::read_to_string(&audit_path).expect("reopened audit exists");
    assert!(
        reopened_contents.contains("\"key_id\":\"second\""),
        "expected audit record in reopened file: {reopened_contents}"
    );

    runner.shutdown().await.expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(feature = "hosted-sync")]
#[tokio::test]
async fn boot_runs_hosted_secret_sync_before_first_config_load() {
    use query_runner::hostedsync::{SecretFetcher, SyncError, Syncer};

    struct StaticFetcher(String);

    impl SecretFetcher for StaticFetcher {
        fn fetch_secret<'a>(
            &'a self,
            _secret_id: &'a str,
        ) -> BoxFuture<'a, Result<String, SyncError>> {
            Box::pin(async move { Ok(self.0.clone()) })
        }
    }

    let dir = temp_dir("hosted-sync");
    let data_dir = dir.join("files");
    fs::create_dir_all(&data_dir).expect("create files dir");
    let config_path = dir.join("config.yaml");

    // Base config has policies only; warehouse and key must be materialized by hosted sync before load.
    let base_yaml = r#"listen: "127.0.0.1:0"
admin_listen: "127.0.0.1:0"
policies:
  hosted_open:
    default: deny
    allow_unpoliced_backends: true
log:
  path: "-"
"#;
    fs::write(&config_path, base_yaml).expect("write base config");

    let secret_key = "hosted-synced-key";
    let secret_payload = serde_json::json!({
        "warehouses": {
            "tenant_files": {
                "engine": "duckdb",
                "dsn": data_dir.display().to_string(),
            }
        },
        "keys": {
            "tenant_key": {
                "sha256": sha256_hex(secret_key),
                "policy": "hosted_open",
                "sources": ["tenant_files"]
            }
        }
    })
    .to_string();

    let syncer = Arc::new(Syncer::new(
        Arc::new(StaticFetcher(secret_payload)),
        "test-secret",
        boot::config_dir(&config_path),
    ));

    let runner = boot::start(
        BootOptions::new(config_path)
            .with_env(|_| None)
            .with_secret_syncer(syncer),
    )
    .await
    .expect("runner boots after hosted secret sync");

    assert_eq!(
        runner.server().snapshot().source_names(),
        vec!["tenant_files"]
    );
    assert_eq!(runner.server().snapshot().key_ids(), vec!["tenant_key"]);

    runner.shutdown().await.expect("shutdown");
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_pause_outlives_a_reload_and_a_restart() {
    let dir = temp_dir("pause");
    let config_path = dir.join("config.yaml");
    let state = dir.join("state").display().to_string();
    let yaml = format!(
        r#"listen: "127.0.0.1:0"
admin_listen: "127.0.0.1:0"
warehouses:
  files: {{ engine: duckdb, dsn: "{files}" }}
policies:
  analytics: {{ default: deny, allow_unpoliced_backends: true }}
keys:
  - {{ id: k, sha256: "{hash}", policy: analytics }}
"#,
        files = dir.display(),
        hash = sha256_hex("k"),
    );
    fs::write(&config_path, yaml).expect("write config");
    let start = || {
        let state = state.clone();
        let env = move |name: &str| (name == "QUERY_RUNNER_STATE_DIR").then(|| state.clone());
        boot::start(BootOptions::new(config_path.clone()).with_env(env))
    };

    let runner = start().await.expect("runner boots");
    assert!(runner.server().pause(), "the pause is written down");
    runner.reload("test").await.expect("reload");
    assert!(!runner.server().enabled(), "a reload does not lift a pause");
    runner.shutdown().await.expect("shutdown");

    let runner = start().await.expect("runner boots again");
    assert!(
        !runner.server().enabled(),
        "a restart does not lift a pause"
    );
    assert!(runner.server().resume());
    runner.shutdown().await.expect("shutdown");

    let runner = start().await.expect("runner boots a third time");
    assert!(runner.server().enabled(), "a resume is kept too");
    runner.shutdown().await.expect("shutdown");
}
