//! Opt-in live warehouse tests for MySQL, ClickHouse, and SQL Server (slice 4-7).
//!
//! Each test is skipped, with a `SKIPPED:` line, when its environment variable (`TEST_MYSQL_DSN`,
//! `RUNNER_TEST_CLICKHOUSE_DSN`, `RUNNER_TEST_SQLSERVER_DSN`) is unset, unless
//! `RUNNER_REQUIRE_LIVE` names it (see `live_env`).

use std::time::Duration;

use query_runner::egress::Mode;
use query_runner::run::{RunError, open_backend};
use serde_json::json;

#[cfg(feature = "mysql")]
#[tokio::test]
async fn live_mysql_executes_query_handles_statement_error_and_timeout() {
    let Some(dsn) = crate::live_env::live_dsn("TEST_MYSQL_DSN") else {
        return;
    };

    let exec = open_backend("mysql", &dsn, 0, Mode::Any)
        .await
        .expect("open live mysql");
    exec.ping(Some(Duration::from_secs(5)))
        .await
        .expect("mysql ping");

    let res = exec
        .query("SELECT 1 AS one", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect("SELECT 1");
    assert_eq!(res.row_count, 1);
    assert_eq!(res.columns.len(), 1);
    assert_eq!(res.columns[0].name, "one");
    assert_eq!(res.rows[0][0], json!(1));

    // Statement error classifies as QueryFailed and never leaks host/password.
    let err = exec
        .query(
            "SELECT * FROM nonexistent_table_qr_4_7",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect_err("missing table fails");
    assert!(
        matches!(err, RunError::QueryFailed { .. }),
        "expected QueryFailed, got {err}"
    );
    assert!(!err.to_string().contains("qr-test-mysql"));
    assert!(!err.to_string().contains("runner"));

    // Timeout classifies as Timeout.
    let err = exec
        .query("SELECT SLEEP(2)", &[], 10, Some(Duration::from_millis(100)))
        .await
        .expect_err("SLEEP(2) must time out");
    assert!(
        matches!(err, RunError::Timeout),
        "expected Timeout, got {err}"
    );

    exec.close().await;
}

#[cfg(feature = "clickhouse")]
#[tokio::test]
async fn live_clickhouse_executes_query_reports_bytes_scanned_handles_error_and_timeout() {
    let Some(dsn) = crate::live_env::live_dsn("RUNNER_TEST_CLICKHOUSE_DSN") else {
        return;
    };

    let exec = open_backend("clickhouse", &dsn, 0, Mode::Any)
        .await
        .expect("open live clickhouse");
    exec.ping(Some(Duration::from_secs(5)))
        .await
        .expect("clickhouse ping");

    let res = exec
        .query("SELECT 1 AS one", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect("SELECT 1");
    assert_eq!(res.row_count, 1);
    assert_eq!(res.rows.len(), 1);

    let scan = exec
        .query(
            "SELECT sum(number) FROM numbers(1000000)",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("scan query");
    assert!(
        scan.bytes_scanned > 0,
        "bytes_scanned = {}, want > 0 after reading a million numbers",
        scan.bytes_scanned
    );

    // Statement error classifies as QueryFailed and never leaks host/password.
    let err = exec
        .query(
            "SELECT * FROM nonexistent_table_qr_4_7",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect_err("missing table fails");
    assert!(
        matches!(err, RunError::QueryFailed { .. }),
        "expected QueryFailed, got {err}"
    );
    assert!(!err.to_string().contains("qr-test-clickhouse"));
    assert!(!err.to_string().contains("runner"));

    // Timeout classifies as Timeout.
    let err = exec
        .query("SELECT sleep(2)", &[], 10, Some(Duration::from_millis(100)))
        .await
        .expect_err("sleep(2) must time out");
    assert!(
        matches!(err, RunError::Timeout),
        "expected Timeout, got {err}"
    );

    exec.close().await;
}

#[cfg(feature = "sqlserver")]
#[tokio::test]
async fn live_sqlserver_executes_query_when_dsn_is_configured() {
    let Some(dsn) = crate::live_env::live_dsn("RUNNER_TEST_SQLSERVER_DSN") else {
        return;
    };

    let exec = open_backend("sqlserver", &dsn, 0, Mode::Any)
        .await
        .expect("open live sqlserver");
    exec.ping(Some(Duration::from_secs(10)))
        .await
        .expect("sqlserver ping");

    let res = exec
        .query("SELECT 1 AS one", &[], 10, Some(Duration::from_secs(10)))
        .await
        .expect("SELECT 1");
    assert_eq!(res.row_count, 1);
    assert_eq!(res.rows.len(), 1);

    exec.close().await;
}
