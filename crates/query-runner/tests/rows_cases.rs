//! Values through each warehouse driver: each case in `testdata/snapshots/run/<engine>_rows.json`
//! runs its statement and writes the columns, rows and flags the executor returns, or the
//! kind of error. DuckDB runs embedded; Postgres needs `TEST_DATABASE_URL`; MySQL and
//! ClickHouse run only when their DSN is set, and their feature is on.

use std::time::Duration;

use query_runner::run::{Executor, RunError};
use serde_json::{Value, json};

fn error_kind(err: &RunError) -> &'static str {
    match err {
        RunError::Timeout => "timeout",
        RunError::QueryFailed { .. } => "query_failed",
        RunError::Unreachable { .. } => "unreachable",
        RunError::Sink(_) => "sink",
    }
}

async fn answer(exec: &dyn Executor, case: &Value) -> Value {
    let args = case["args"].as_array().cloned().unwrap_or_default();
    let result = exec
        .query(
            case["sql"].as_str().unwrap(),
            &args,
            1000,
            Some(Duration::from_secs(10)),
        )
        .await;
    match result {
        Ok(got) => json!({
            "columns": got.columns,
            "rows": got.rows,
            "row_count": got.row_count,
            "truncated": got.truncated,
        }),
        Err(err) => json!({ "error": error_kind(&err) }),
    }
}

/// Runs every case of `run/<name>_rows.json` on the executor its `engine` picks.
async fn check<'e>(name: &str, executor: impl Fn(&str) -> &'e dyn Executor) {
    let path = snapshots::path(env!("CARGO_MANIFEST_DIR"), &format!("run/{name}_rows.json"));
    let mut snapshot: Value = snapshots::read(&path);
    for case in snapshot["cases"].as_array_mut().unwrap() {
        let engine = case["engine"].as_str().unwrap_or(name).to_owned();
        case["got"] = answer(executor(&engine), case).await;
    }
    snapshots::check_json(&path, &snapshot);
}

#[tokio::test]
async fn duckdb_values_match_the_snapshot() {
    use query_runner::run::{DuckdbOptions, open_duckdb};
    let dir = std::env::temp_dir().join(format!("qr-duckdb-rows-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let exec = open_duckdb(
        dir.to_str().expect("utf8 path"),
        DuckdbOptions {
            memory_limit: Some("256MB".into()),
            threads: Some(2),
        },
    )
    .await
    .expect("open duckdb executor");
    check("duckdb", |_| &exec).await;
    exec.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn postgres_and_redshift_values_match_the_snapshot() {
    use query_runner::egress::Mode;
    use query_runner::run::open_backend;
    let dsn = std::env::var("TEST_DATABASE_URL")
        .expect("TEST_DATABASE_URL must be set (run with DEV_SERVICES=1)");
    let pg = open_backend("postgresql", &dsn, 4, Mode::Any)
        .await
        .expect("open postgresql executor");
    let rs = open_backend("redshift", &dsn, 4, Mode::Any)
        .await
        .expect("open redshift executor");
    check("postgres", |engine| match engine {
        "postgresql" => pg.as_ref(),
        "redshift" => rs.as_ref(),
        other => panic!("unexpected engine {other:?}"),
    })
    .await;
    pg.close().await;
    rs.close().await;
}

#[cfg(feature = "mysql")]
async fn setup_mysql_fixture(dsn: &str) {
    use mysql_async::prelude::Queryable;

    // Parse root:runner@tcp(host:port)/db into a mysql_async URL for fixture DDL setup.
    let (auth_and_net, db) = dsn.rsplit_once('/').expect("mysql dsn has /db");
    let (auth, net) = auth_and_net.rsplit_once('@').expect("mysql dsn has @");
    let host_port = net
        .strip_prefix("tcp(")
        .and_then(|s| s.strip_suffix(')'))
        .expect("mysql dsn has tcp(host:port)");
    let url = format!("mysql://{auth}@{host_port}/{db}");

    let pool = mysql_async::Pool::new(url.as_str());
    let mut conn = pool.get_conn().await.expect("connect mysql for fixture");

    let stmts = [
        "DROP TABLE IF EXISTS qr_mysql_types",
        "CREATE TABLE qr_mysql_types (
            id INT PRIMARY KEY,
            c_tinyint TINYINT NULL,
            c_smallint SMALLINT NULL,
            c_mediumint MEDIUMINT NULL,
            c_int INT NULL,
            c_bigint BIGINT NULL,
            c_utinyint TINYINT UNSIGNED NULL,
            c_usmallint SMALLINT UNSIGNED NULL,
            c_umediumint MEDIUMINT UNSIGNED NULL,
            c_uint INT UNSIGNED NULL,
            c_ubigint BIGINT UNSIGNED NULL,
            c_decimal DECIMAL(20, 6) NULL,
            c_decimal_big DECIMAL(38, 10) NULL,
            c_float FLOAT NULL,
            c_double DOUBLE NULL,
            c_bit1 BIT(1) NULL,
            c_bit8 BIT(8) NULL,
            c_date DATE NULL,
            c_datetime DATETIME NULL,
            c_datetime6 DATETIME(6) NULL,
            c_timestamp TIMESTAMP NULL,
            c_timestamp6 TIMESTAMP(6) NULL,
            c_time TIME NULL,
            c_time6 TIME(6) NULL,
            c_year YEAR NULL,
            c_char CHAR(4) NULL,
            c_varchar VARCHAR(64) NULL,
            c_text TEXT NULL,
            c_binary BINARY(4) NULL,
            c_varbinary VARBINARY(16) NULL,
            c_blob BLOB NULL,
            c_json JSON NULL,
            c_enum ENUM('small', 'medium', 'large') NULL,
            c_set SET('red', 'green', 'blue') NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4",
        "INSERT INTO qr_mysql_types VALUES (
            1,
            -128, -32768, -8388608, -2147483648, -9223372036854775808,
            0, 0, 0, 0, 0,
            -9876.543210, 1234567890123456789012345678.1234567890,
            1.5, 3.141592653589793,
            b'1', b'10101010',
            '2026-08-15',
            '2026-08-15 12:00:00',
            '2026-08-15 12:34:56.789012',
            '2026-08-15 12:00:00',
            '2026-08-15 12:34:56.789012',
            '13:45:30',
            '23:59:59.123456',
            2026,
            'ab', 'café 🚀', 'hello world',
            0x000102FF, 0x68656C6C6F, 0xDEADBEEF,
            '{\"a\":1,\"b\":[true,null,\"x\"]}',
            'medium',
            'red,blue'
        )",
        "INSERT INTO qr_mysql_types VALUES (
            2,
            127, 32767, 8388607, 2147483647, 9223372036854775807,
            255, 65535, 16777215, 4294967295, 18446744073709551615,
            0.000000, 0.0000000000,
            -3.25, -1.25e10,
            b'0', b'00000000',
            '1970-01-01',
            '1970-01-01 00:00:00',
            '1970-01-01 00:00:00.000000',
            '1970-01-02 00:00:00',
            '1970-01-02 00:00:00.500000',
            '-05:15:00',
            '00:00:00.000000',
            1999,
            '', '', '',
            0x00000000, X'', X'',
            '[1,2,3]',
            'small',
            ''
        )",
        "INSERT INTO qr_mysql_types (id) VALUES (3)",
    ];
    for sql in stmts {
        conn.query_drop(sql)
            .await
            .unwrap_or_else(|err| panic!("fixture statement failed: {err}"));
    }
    drop(conn);
    let _ = pool.disconnect().await;
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn mysql_values_match_the_snapshot() {
    use query_runner::egress::Mode;
    use query_runner::run::open_backend;
    let Some(dsn) = crate::live_env::live_dsn("TEST_MYSQL_DSN") else {
        return;
    };
    setup_mysql_fixture(&dsn).await;
    let exec = open_backend("mysql", &dsn, 4, Mode::Any)
        .await
        .expect("open mysql executor");
    check("mysql", |_| exec.as_ref()).await;
    exec.close().await;
}

#[cfg(feature = "clickhouse")]
#[tokio::test]
async fn clickhouse_values_match_the_snapshot() {
    use query_runner::egress::Mode;
    use query_runner::run::open_backend;
    let Some(dsn) = crate::live_env::live_dsn("RUNNER_TEST_CLICKHOUSE_DSN") else {
        return;
    };
    let exec = open_backend("clickhouse", &dsn, 4, Mode::Any)
        .await
        .expect("open clickhouse executor");
    check("clickhouse", |_| exec.as_ref()).await;
    exec.close().await;
}
