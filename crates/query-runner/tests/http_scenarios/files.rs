//! DuckDB over local files: listing, lockdown, reloads, bad files and limits.

use std::path::Path;
use std::sync::Arc;

use axum::http::Method;
use query_runner::audit;
use query_runner::config::SharedConfig;
use query_runner::http::{Server, ServerOptions};
use serde_json::{Value, json};

use super::harness::{Seen, TempDir, fixed_clock, mask_json, mask_tmp_paths, send, sha256_of};

fn create_parquet_file(path: &Path) {
    let conn = duckdb::Connection::open_in_memory().unwrap();
    let escaped = path.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!(
        "COPY (SELECT 1::INTEGER AS id, 'bob'::VARCHAR AS name) TO '{escaped}' (FORMAT PARQUET)"
    ))
    .unwrap();
}

fn duckdb_files_server(dir: &Path, memory_limit: Option<&str>) -> (Server, &'static str) {
    const FS_KEY: &str = "test-secret-key";
    let cfg_dir = TempDir::new("fs-cfg");
    let cfg_path = cfg_dir.path().join("config.yaml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
listen: ":8443"
admin_listen: "127.0.0.1:9090"
policy:
  enabled: true
  statement_timeout: 5s
  concurrency: 4
  max_rows: 100
  max_request_bytes: 1048576
policies:
  unpoliced:
    default: deny
    allow_unpoliced_backends: true
keys:
  - id: k1
    sha256: "{}"
    policy: unpoliced
warehouses:
  files:
    engine: duckdb
    dsn: "{}"
    schemas: [main]
"#,
            hex::encode(sha256_of(FS_KEY)),
            dir.display()
        ),
    )
    .unwrap();
    let mut snap = query_runner::config::load(&cfg_path, |_| None).unwrap();
    if let Some(wh) = snap.warehouses.get_mut("files") {
        wh.memory_limit = memory_limit.map(str::to_owned);
        wh.threads = Some(2);
    }
    let snap_for_reload = snap.clone();
    let audit_log = Arc::new(audit::Logger::with_writer(
        Box::new(std::io::sink()),
        100,
        None,
    ));
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_audit(audit_log)
            .with_reload(Arc::new(move || Ok(snap_for_reload.clone())))
            .with_clock(fixed_clock()),
    );
    (server, FS_KEY)
}

#[tokio::test]
async fn fs01_schema_lists_tables_and_columns() {
    let mut seen = Seen::new("fs01_schema_lists_tables_and_columns");
    let dir = TempDir::new("fs01");
    std::fs::write(dir.path().join("a.csv"), "id,val\n1,apple\n").unwrap();
    create_parquet_file(&dir.path().join("b.parquet"));
    let (server, key) = duckdb_files_server(dir.path(), None);
    let r0 = send(
        &server.public_router(),
        Method::POST,
        "/v1/schema",
        Some(key),
        Some(json!({"request_id":"req-fs01","source":"files"})),
        None,
    )
    .await;
    seen.push(&r0);
    server.close();
    seen.check();
}

#[tokio::test]
async fn fs02_lockdown_and_file_restrictions() {
    let mut seen = Seen::new("fs02_lockdown_and_file_restrictions");
    let dir = TempDir::new("fs02");
    std::fs::write(dir.path().join("a.csv"), "id,val\n1,apple\n2,banana\n").unwrap();
    let (server, key) = duckdb_files_server(dir.path(), None);
    let app = server.public_router();

    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(key),
        Some(json!({"request_id":"req-fs02-ok","tenant_id":"t1","source":"files","sql":"SELECT id, val FROM \"a\" ORDER BY id"})),
        None,
    )
    .await;
    seen.push(&r0);

    let forbidden = [
        "SELECT * FROM read_csv('/etc/passwd')",
        "SELECT * FROM read_csv('../foo.csv')",
        "INSTALL httpfs",
        "ATTACH 'foo.db'",
        "COPY \"a\" TO '/tmp/out.csv'",
        "PRAGMA version",
        "SET threads=8",
        "CREATE TABLE evil (x INT)",
    ];
    for sql in forbidden.iter() {
        let resp = send(
            &app,
            Method::POST,
            "/v1/sql",
            Some(key),
            Some(json!({"request_id":"req-fs02-fail","tenant_id":"t1","source":"files","sql":sql})),
            None,
        )
        .await;
        seen.push(&resp);
    }
    server.close();
    seen.check();
}

#[tokio::test]
async fn fs03_reload_reflects_file_changes() {
    let mut seen = Seen::new("fs03_reload_reflects_file_changes");
    let dir = TempDir::new("fs03");
    let f1 = dir.path().join("f1.csv");
    std::fs::write(&f1, "col1\nval1\n").unwrap();
    let (server, key) = duckdb_files_server(dir.path(), None);
    let pub_app = server.public_router();
    let adm_app = server.admin_router();

    let r0 = send(
        &pub_app,
        Method::POST,
        "/v1/schema",
        Some(key),
        Some(json!({"request_id":"req-tables","source":"files"})),
        None,
    )
    .await;
    seen.push(&r0);

    create_parquet_file(&dir.path().join("f2.parquet"));
    let r1 = send(&adm_app, Method::POST, "/admin/v1/reload", None, None, None).await;
    seen.push(&r1);

    let r2 = send(
        &pub_app,
        Method::POST,
        "/v1/schema",
        Some(key),
        Some(json!({"request_id":"req-tables","source":"files"})),
        None,
    )
    .await;
    seen.push(&r2);

    std::fs::remove_file(&f1).unwrap();
    let r3 = send(&adm_app, Method::POST, "/admin/v1/reload", None, None, None).await;
    seen.push(&r3);

    let r4 = send(
        &pub_app,
        Method::POST,
        "/v1/schema",
        Some(key),
        Some(json!({"request_id":"req-tables","source":"files"})),
        None,
    )
    .await;
    seen.push(&r4);

    server.close();
    seen.check();
}

#[tokio::test]
async fn fs04_malformed_csv_reports_error() {
    let mut seen = Seen::new("fs04_malformed_csv_reports_error");
    let dir = TempDir::new("fs04");
    std::fs::write(dir.path().join("good.csv"), "id,name\n1,alice\n").unwrap();
    std::fs::write(
        dir.path().join("bad.csv"),
        [0x00u8, 0xff, 0xfe, 0x12, 0x34, 0x00, 0x00],
    )
    .unwrap();
    let (server, key) = duckdb_files_server(dir.path(), None);
    let app = server.public_router();

    let r0 = send(
        &app,
        Method::POST,
        "/v1/schema",
        Some(key),
        Some(json!({"request_id":"req-fs04","source":"files"})),
        None,
    )
    .await;
    let mut actual_json: Value = serde_json::from_slice(&r0.body).unwrap();
    mask_json(&mut actual_json);
    let tmp_prefix = dir.path().to_string_lossy();
    mask_tmp_paths(&mut actual_json, &tmp_prefix);
    // WHY: DuckDB truncates the SQL echo in `LINE 1: CREATE VIEW ...` based on
    // the absolute path length of the temporary directory, so normalize the
    // trailing `LINE 1:` echo before comparing the full diagnostic body.
    fn strip_sql_echo(val: &Value) -> Value {
        let mut cloned = val.clone();
        if let Some(obj) = cloned.as_object_mut() {
            if let Some(errs) = obj.get_mut("errors").and_then(Value::as_object_mut) {
                for msg in errs.values_mut() {
                    if let Some(s) = msg.as_str()
                        && let Some((head, _)) = s.split_once("\nLINE 1: ")
                    {
                        *msg = Value::String(head.to_owned());
                    }
                }
            }
            if let Some(tables) = obj.get_mut("tables").and_then(Value::as_array_mut) {
                for tbl in tables {
                    if let Some(err) = tbl.get_mut("error")
                        && let Some(s) = err.as_str()
                        && let Some((head, _)) = s.split_once("\nLINE 1: ")
                    {
                        *err = Value::String(head.to_owned());
                    }
                }
            }
        }
        cloned
    }
    seen.push_body(&r0, json!({ "json": strip_sql_echo(&actual_json) }));

    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(key),
        Some(json!({"request_id":"req-good","tenant_id":"t1","source":"files","sql":"SELECT id, name FROM \"good\""})),
        None,
    )
    .await;
    seen.push(&r1);
    server.close();
    seen.check();
}

#[tokio::test]
async fn fs05_query_memory_or_time_limit_timeout() {
    let mut seen = Seen::new("fs05_query_memory_or_time_limit_timeout");
    let dir = TempDir::new("fs05");
    std::fs::write(dir.path().join("a.csv"), "id\n1\n").unwrap();
    let (server, key) = duckdb_files_server(dir.path(), Some("2MB"));
    let app = server.public_router();

    let r0 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(key),
        Some(json!({"request_id":"req-mem","tenant_id":"t1","source":"files","sql":"SELECT * FROM (SELECT range AS r, repeat('a', 10000) AS s FROM range(1000000)) ORDER BY random()"})),
        None,
    )
    .await;
    seen.push(&r0);

    let r1 = send(
        &app,
        Method::POST,
        "/v1/sql",
        Some(key),
        Some(json!({"request_id":"req-time","tenant_id":"t1","source":"files","timeout_ms":20,"sql":"SELECT count(*) FROM range(100000000) t1, range(100000000) t2"})),
        None,
    )
    .await;
    seen.push(&r1);

    server.close();
    seen.check();
}
