use query_runner::BoxFuture;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use query_runner::egress::{ALLOW_PRIVATE_ENV, Mode};
use query_runner::run::{
    Column, Executor, MAX_MATERIALIZED_BYTES, QueryResult, RowControl, RowSink, RunError,
    SinkError, StreamResult, classify_driver_error, classify_sqlstate, collect_query,
    decode_pg_text, encode_bytes_cell, format_utc_timestamp, inline_simple_query_args,
    open_backend, open_postgres, row_bytes,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct FixedExecutor {
    columns: Vec<Column>,
    rows: Vec<Vec<Value>>,
    bytes_scanned: i64,
}

impl Executor for FixedExecutor {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
        Box::pin(async move { collect_query(self, sql, args, max_rows, timeout).await })
    }

    fn stream<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        max_rows: usize,
        _timeout: Option<Duration>,
        sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move {
            let cap = max_rows.max(1);
            sink.columns(self.columns.clone())
                .await
                .map_err(RunError::Sink)?;
            let mut out = StreamResult {
                row_count: 0,
                truncated: false,
                bytes_scanned: self.bytes_scanned,
            };
            for row in &self.rows {
                if out.row_count >= cap {
                    out.truncated = true;
                    return Ok(out);
                }
                match sink.row(row.clone()).await.map_err(RunError::Sink)? {
                    RowControl::Continue => out.row_count += 1,
                    RowControl::Stop => {
                        out.truncated = true;
                        return Ok(out);
                    }
                }
            }
            Ok(out)
        })
    }

    fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move { Ok(()) })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {})
    }
}

struct StopAfterSink {
    limit: usize,
    columns: Vec<Column>,
    rows: Vec<Vec<Value>>,
}

impl RowSink for StopAfterSink {
    fn columns<'a>(&'a mut self, columns: Vec<Column>) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.columns = columns;
            Ok(())
        })
    }

    fn row<'a>(&'a mut self, row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
        Box::pin(async move {
            if self.rows.len() >= self.limit {
                return Ok(RowControl::Stop);
            }
            self.rows.push(row);
            Ok(RowControl::Continue)
        })
    }
}

#[tokio::test]
async fn collect_stops_at_materialized_byte_cap_and_handles_empty_results() {
    let big = "x".repeat(MAX_MATERIALIZED_BYTES / 2);
    let exec: Arc<dyn Executor> = Arc::new(FixedExecutor {
        columns: vec![Column {
            name: "s".into(),
            type_name: "text".into(),
        }],
        rows: vec![vec![json!(big)], vec![json!(big)], vec![json!(big)]],
        bytes_scanned: 0,
    });

    let res = exec
        .query("SELECT 1", &[], 100, None)
        .await
        .expect("query succeeds");
    assert_eq!(res.row_count, 2);
    assert_eq!(res.rows.len(), 2);
    assert!(res.truncated);

    let empty_exec = FixedExecutor {
        columns: vec![Column {
            name: "s".into(),
            type_name: "text".into(),
        }],
        rows: Vec::new(),
        bytes_scanned: 0,
    };
    let empty = empty_exec
        .query("SELECT 1 WHERE false", &[], 10, None)
        .await
        .expect("empty query succeeds");
    assert_eq!(empty.row_count, 0);
    assert!(empty.rows.is_empty());
    assert!(!empty.truncated);
}

#[tokio::test]
async fn collect_carries_bytes_scanned_from_stream() {
    let exec = FixedExecutor {
        columns: Vec::new(),
        rows: Vec::new(),
        bytes_scanned: 77,
    };
    let res = exec
        .query("SELECT 1", &[], 10, None)
        .await
        .expect("query succeeds");
    assert_eq!(res.bytes_scanned, 77);
}

#[test]
fn row_bytes_counts_string_and_byte_payloads_with_scalar_floor() {
    let row = vec![
        Value::Null,
        json!("abcd"),
        encode_bytes_cell(b"xyz"),
        json!(1),
    ];
    // encode_bytes_cell(b"xyz") is base64("xyz") == "eHl6" (4 bytes)
    assert_eq!(row_bytes(&row), 4 + 4 + 16);
}

#[test]
fn normalize_encodes_bytes_as_base64_and_timestamps_as_rfc3339_utc() {
    assert_eq!(encode_bytes_cell(b"ab"), json!("YWI="));
    assert_eq!(
        format_utc_timestamp(2026, 8, 15, 12, 0, 0, 0).expect("valid"),
        "2026-08-15T12:00:00Z"
    );
    assert_eq!(
        format_utc_timestamp(2026, 8, 15, 12, 30, 0, 250_000_000).expect("valid"),
        "2026-08-15T12:30:00.25Z"
    );
}

#[test]
fn classify_sqlstate_separates_query_faults_from_transient_and_timeout() {
    assert!(matches!(
        classify_sqlstate("57014", "canceling statement due to statement timeout"),
        RunError::Timeout
    ));
    for fault in ["22012", "42703", "22P02", "42501"] {
        let err = classify_sqlstate(fault, "value 'secret' is bad");
        assert_eq!(
            err.query_error_class(),
            Some(format!("SQLSTATE {fault}").as_str())
        );
        assert!(matches!(err, RunError::QueryFailed { .. }));
    }
    for transient in ["08006", "40001", "53300", "57P01", "28P01", "XX000"] {
        let err = classify_sqlstate(transient, "transient");
        assert!(err.query_error_class().is_none());
        assert!(matches!(err, RunError::Unreachable { .. }));
    }
}

#[test]
fn classify_driver_error_wraps_detail_as_unreachable() {
    let err = classify_driver_error("syntax error at or near SELECT");
    assert!(matches!(err, RunError::Unreachable { .. }));
    let text = err.to_string();
    assert!(text.contains("warehouse_unreachable"), "{text}");
    assert!(text.contains("syntax error at or near SELECT"), "{text}");
}

#[tokio::test]
async fn open_with_bad_dsn_is_opaque_and_never_leaks_credentials() {
    for dsn in [
        "not-a-dsn",
        "postgres://alice:supersecret@db.internal:5432/prod?sslmode=bogus",
    ] {
        let err = open_postgres(dsn, 1)
            .await
            .expect_err("bad dsn should fail");
        assert!(matches!(err, RunError::Unreachable { detail: None }));
        let text = err.to_string();
        assert_eq!(text, "warehouse_unreachable");
        assert!(!text.contains("supersecret"), "password leaked: {text}");
        assert!(!text.contains("db.internal"), "host leaked: {text}");
        assert!(!text.contains("postgres://"), "dsn leaked: {text}");
    }
}

#[test]
fn redshift_simple_query_inlines_dollar_arguments_and_preserves_literals_and_comments() {
    let inlined = inline_simple_query_args(
        "SELECT $1, $2, $3, $4, $5, '$1', \"$2\", $$keep $3$$, $tag$keep $4$tag$, $1 -- $2\n /* $3 /* $4 */ */",
        &[
            json!("O'Reilly"),
            json!(42),
            json!(true),
            Value::Null,
            json!(3.5),
        ],
    )
    .expect("inline succeeds");
    assert_eq!(
        inlined,
        "SELECT 'O''Reilly', 42, true, null, 3.5, '$1', \"$2\", $$keep $3$$, $tag$keep $4$tag$, 'O''Reilly' -- $2\n /* $3 /* $4 */ */"
    );

    let ten_args: Vec<Value> = (1..=10).map(|n| json!(n * 10)).collect();
    let multi = inline_simple_query_args("SELECT $1, $10", &ten_args).expect("10 args");
    assert_eq!(multi, "SELECT 10, 100");

    for (sql, args, class) in [
        ("SELECT $1", json!("a\0b"), "invalid argument"),
        ("SELECT $2", json!(1), "argument count"),
    ] {
        let err = inline_simple_query_args(sql, &[args]).expect_err(sql);
        assert_eq!(err.query_error_class(), Some(class), "{sql}: {err:?}");
    }
}

#[test]
fn redshift_inlining_keeps_a_non_ascii_char_after_a_backslash_in_an_escape_string() {
    let inlined =
        inline_simple_query_args("SELECT E'\\é漢', $1", &[json!("ü")]).expect("inline succeeds");
    assert_eq!(inlined, "SELECT E'\\é漢', 'ü'");
}

#[test]
fn a_text_array_keeps_multi_byte_chars_whether_escaped_or_not() {
    let decoded = decode_pg_text(1009, r#"{"\é漢","a\"b","ü"}"#).expect("decodes");
    assert_eq!(decoded, json!(["é漢", "a\"b", "ü"]));
}

#[test]
fn a_large_quoted_text_array_decodes_in_linear_time() {
    let element = format!("\"{}\"", "é".repeat(64));
    let text = format!("{{{}}}", vec![element; 20_000].join(","));
    let started = std::time::Instant::now();
    let decoded = decode_pg_text(1009, &text).expect("decodes");
    assert_eq!(decoded.as_array().map(Vec::len), Some(20_000));
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "took {:?}",
        started.elapsed()
    );
}

async fn spawn_loopback_counter() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, accepted)
}

#[tokio::test]
async fn public_only_egress_never_connects_to_loopback_for_postgres_and_redshift() {
    for engine in ["postgresql", "redshift"] {
        // Positive control: unrestricted mode actually dials the listener.
        let (open_port, open_seen) = spawn_loopback_counter().await;
        let open_dsn = format!("postgres://u:p@127.0.0.1:{open_port}/db?sslmode=disable");
        let _ = open_backend(engine, &open_dsn, 1, Mode::Any).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            open_seen.load(Ordering::SeqCst) > 0,
            "{engine}: unrestricted open should reach loopback listener"
        );

        // Restricted mode: refuses before TCP handshake; listener sees zero connections.
        let (port, seen) = spawn_loopback_counter().await;
        let dsn = format!("postgres://u:secretpass@127.0.0.1:{port}/db?sslmode=disable");
        let err = open_backend(engine, &dsn, 1, Mode::PublicOnly)
            .await
            .err()
            .expect("public_only open to loopback must fail");
        assert!(matches!(err, RunError::Unreachable { .. }));
        let text = err.to_string();
        assert!(!text.contains("secretpass"), "password leaked: {text}");
        assert!(!text.contains("127.0.0.1"), "host leaked: {text}");

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            seen.load(Ordering::SeqCst),
            0,
            "{engine}: listener must see 0 connections under public_only"
        );
    }
}

#[tokio::test]
async fn public_only_env_hatch_restores_postgres_loopback_dial() {
    if std::env::var(ALLOW_PRIVATE_ENV).ok().as_deref() == Some("true") {
        let (port, seen) = spawn_loopback_counter().await;
        let dsn = format!("postgres://u:p@127.0.0.1:{port}/db?sslmode=disable");
        let _ = open_backend("postgresql", &dsn, 1, Mode::PublicOnly).await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            seen.load(Ordering::SeqCst) > 0,
            "env hatch should restore loopback dial under public_only"
        );
        return;
    }

    let output = Command::new(std::env::current_exe().unwrap())
        .arg("--exact")
        .arg("run::public_only_env_hatch_restores_postgres_loopback_dial")
        .env(ALLOW_PRIVATE_ENV, "true")
        .output()
        .expect("spawn child test process");
    assert!(
        output.status.success(),
        "child test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn live_postgres_enforces_max_rows_stream_stop_timeout_and_error_classification() {
    let Ok(dsn) = std::env::var("TEST_DATABASE_URL") else {
        panic!("TEST_DATABASE_URL must be set (run with DEV_SERVICES=1)");
    };

    let exec = open_backend("postgresql", &dsn, 2, Mode::Any)
        .await
        .expect("open live postgres");
    exec.ping(Some(Duration::from_secs(5)))
        .await
        .expect("ping succeeds");

    // max_rows caps result and sets truncated.
    let res = exec
        .query(
            "WITH nums(n) AS (VALUES (1), (2), (3), (4), (5)) SELECT n FROM nums ORDER BY n",
            &[],
            2,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("capped query succeeds");
    assert_eq!(res.row_count, 2);
    assert_eq!(res.rows, vec![vec![json!(1)], vec![json!(2)]]);
    assert!(res.truncated);
    assert_eq!(res.bytes_scanned, 0);

    // stream with RowSink returning RowControl::Stop ends truncated.
    let mut sink = StopAfterSink {
        limit: 2,
        columns: Vec::new(),
        rows: Vec::new(),
    };
    let stream_res = exec
        .stream(
            "WITH nums(n) AS (VALUES (10), (20), (30), (40)) SELECT n FROM nums ORDER BY n",
            &[],
            10,
            Some(Duration::from_secs(5)),
            &mut sink,
        )
        .await
        .expect("stream stops cleanly");
    assert_eq!(stream_res.row_count, 2);
    assert!(stream_res.truncated);
    assert_eq!(sink.columns.len(), 1);
    assert_eq!(sink.rows, vec![vec![json!(10)], vec![json!(20)]]);

    // statement timeout classifies as RunError::Timeout and leaves pool usable.
    let timeout_err = exec
        .query(
            "SELECT pg_sleep(5)",
            &[],
            10,
            Some(Duration::from_millis(120)),
        )
        .await
        .expect_err("pg_sleep should time out");
    assert!(
        matches!(timeout_err, RunError::Timeout),
        "expected Timeout, got {timeout_err:?}"
    );
    let after_timeout = exec
        .query("SELECT 1 AS ok", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect("pool remains usable after statement timeout");
    assert_eq!(after_timeout.rows, vec![vec![json!(1)]]);

    // statement errors classify as QueryFailed with SQLSTATE class.
    let div_err = exec
        .query("SELECT 1 / 0", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect_err("division by zero should fail");
    assert_eq!(div_err.query_error_class(), Some("SQLSTATE 22012"));

    let col_err = exec
        .query(
            "SELECT no_such_column_xyz",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect_err("unknown column should fail");
    assert_eq!(col_err.query_error_class(), Some("SQLSTATE 42703"));

    let cast_err = exec
        .query("SELECT 'abc'::int4", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect_err("invalid cast should fail");
    assert_eq!(cast_err.query_error_class(), Some("SQLSTATE 22P02"));

    // RowSink errors propagate as RunError::Sink.
    struct FailingSink;
    impl RowSink for FailingSink {
        fn columns<'a>(
            &'a mut self,
            _columns: Vec<Column>,
        ) -> BoxFuture<'a, Result<(), SinkError>> {
            Box::pin(async move { Ok(()) })
        }
        fn row<'a>(&'a mut self, _row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
            Box::pin(async move { Err("disk full".into()) })
        }
    }
    let sink_err = exec
        .stream(
            "SELECT 1 AS a",
            &[],
            10,
            Some(Duration::from_secs(5)),
            &mut FailingSink,
        )
        .await
        .expect_err("sink error should abort stream");
    assert!(matches!(sink_err, RunError::Sink(_)), "got {sink_err:?}");

    exec.close().await;
}

#[tokio::test]
async fn unreachable_host_classifies_as_unreachable_without_leaking_dsn_host_or_password() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let closed_port = listener.local_addr().expect("addr").port();
    drop(listener);

    let dsn =
        format!("postgres://bob:topsecret42@127.0.0.1:{closed_port}/secretdb?sslmode=disable");
    let err = open_backend("postgresql", &dsn, 1, Mode::Any)
        .await
        .err()
        .expect("closed port should fail");
    assert!(matches!(err, RunError::Unreachable { .. }));
    let text = err.to_string();
    assert!(!text.contains("topsecret42"), "password leaked: {text}");
    assert!(!text.contains("127.0.0.1"), "host leaked: {text}");
    assert!(!text.contains("secretdb"), "dsn leaked: {text}");
    assert!(!text.contains("postgres://"), "dsn scheme leaked: {text}");
}

/// A CancelRequest travels on its own connection and may arrive late, so the connection it
/// names must not run anything else.
#[tokio::test]
async fn live_postgres_drops_a_connection_it_sent_a_cancel_for() {
    let Ok(dsn) = std::env::var("TEST_DATABASE_URL") else {
        panic!("TEST_DATABASE_URL must be set (run with DEV_SERVICES=1)");
    };
    let limit = Some(Duration::from_secs(5));

    for engine in ["postgresql", "redshift"] {
        let exec = open_backend(engine, &dsn, 1, Mode::Any)
            .await
            .expect("open live postgres");
        let backend = || async {
            exec.query("SELECT pg_backend_pid()", &[], 10, limit)
                .await
                .expect("read the backend id")
                .rows
        };

        let first = backend().await;
        exec.query("SELECT 1 / 0", &[], 10, limit)
            .await
            .expect_err("division by zero");
        assert_eq!(backend().await, first, "{engine}: an SQL error keeps it");

        let capped = exec
            .query("VALUES (1), (2), (3)", &[], 1, limit)
            .await
            .expect("capped query succeeds");
        assert!(capped.truncated);
        let second = backend().await;
        assert_ne!(second, first, "{engine}: reused after a row cap");

        exec.query(
            "SELECT pg_sleep(5)",
            &[],
            10,
            Some(Duration::from_millis(120)),
        )
        .await
        .expect_err("pg_sleep should time out");
        assert_ne!(backend().await, second, "{engine}: reused after a timeout");
    }
}

#[tokio::test]
async fn live_redshift_simple_protocol_executes_rich_types_zero_rows_and_truncates() {
    let Ok(dsn) = std::env::var("TEST_DATABASE_URL") else {
        panic!("TEST_DATABASE_URL must be set (run with DEV_SERVICES=1)");
    };
    let exec = open_backend("redshift", &dsn, 2, Mode::Any)
        .await
        .expect("open redshift executor");
    exec.ping(Some(Duration::from_secs(5)))
        .await
        .expect("ping succeeds");

    let res = exec
        .query(
            "WITH nums(n) AS (VALUES (1), (2), (3)) SELECT n, $1::text AS tag FROM nums ORDER BY n",
            &[json!("O'Brien")],
            2,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("redshift query succeeds");
    assert_eq!(res.row_count, 2);
    assert!(res.truncated);
    assert_eq!(res.bytes_scanned, 0);
    assert_eq!(
        res.rows,
        vec![
            vec![json!(1), json!("O'Brien")],
            vec![json!(2), json!("O'Brien")],
        ]
    );

    let zero = exec
        .query(
            "SELECT 1::int4 AS a, 'x'::text AS b WHERE false",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("redshift zero-row query succeeds");
    assert_eq!(zero.row_count, 0);
    assert!(zero.rows.is_empty());
    assert!(!zero.truncated);
    assert_eq!(
        zero.columns,
        vec![
            Column {
                name: "a".into(),
                type_name: "int4".into()
            },
            Column {
                name: "b".into(),
                type_name: "text".into()
            },
        ]
    );

    let rich = exec
        .query(
            "SELECT TIME '13:45:30' AS t, TIMETZ '13:45:30+00' AS tz, TIMESTAMP '2026-08-15 12:00:00' AS ts, INTERVAL '1 year 2 mons 3 days 04:05:06.789' AS iv, '192.0.2.1'::inet AS ip, ARRAY[1, NULL, 3]::int4[] AS iarr, ARRAY['a', 'b,c', NULL]::text[] AS tarr, '{\"k\":1}'::jsonb AS jb, 'NaN'::numeric AS nan_num",
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("redshift rich types query succeeds");
    assert_eq!(rich.row_count, 1);
    assert_eq!(
        rich.rows[0],
        vec![
            json!("13:45:30"),
            json!("13:45:30+00:00"),
            json!("2026-08-15T12:00:00Z"),
            json!("P1Y2M3DT4H5M6.789S"),
            json!("192.0.2.1"),
            json!([1, null, 3]),
            json!(["a", "b,c", null]),
            json!({"k": 1}),
            json!("NaN"),
        ]
    );
    exec.close().await;
}

#[tokio::test]
async fn postgres_and_redshift_report_zero_bytes_scanned() {
    let Ok(dsn) = std::env::var("TEST_DATABASE_URL") else {
        panic!("TEST_DATABASE_URL must be set (run with DEV_SERVICES=1)");
    };
    for engine in ["", "postgresql", "redshift"] {
        let exec = open_backend(engine, &dsn, 1, Mode::Any)
            .await
            .expect("open backend");
        let res = exec
            .query("SELECT 1 AS one", &[], 10, Some(Duration::from_secs(5)))
            .await
            .expect("query succeeds");
        assert_eq!(res.bytes_scanned, 0, "engine {engine:?}");
        exec.close().await;
    }
}

#[test]
fn array_header_claiming_billions_of_elements_is_refused_without_allocating_them() {
    // int4[] (oid 1007): one dimension that claims i32::MAX elements, then no element data.
    let mut raw = Vec::new();
    raw.extend_from_slice(&1i32.to_be_bytes()); // ndim
    raw.extend_from_slice(&0i32.to_be_bytes()); // has_null
    raw.extend_from_slice(&23u32.to_be_bytes()); // element oid int4
    raw.extend_from_slice(&i32::MAX.to_be_bytes()); // dimension length
    raw.extend_from_slice(&1i32.to_be_bytes()); // lower bound
    let err = query_runner::run::decode_pg_binary(1007, &raw).expect_err("truncated array");
    assert!(err.to_string().contains("truncated"), "{err}");
}

#[test]
fn array_header_nested_past_postgres_six_dimensions_is_refused() {
    // WHY: each dimension is one level of recursion, so a warehouse that sends 200,000 of them
    // would overflow the stack before any element is read.
    let ndim: i32 = 200_000;
    let mut raw = Vec::new();
    raw.extend_from_slice(&ndim.to_be_bytes());
    raw.extend_from_slice(&0i32.to_be_bytes()); // has_null
    raw.extend_from_slice(&23u32.to_be_bytes()); // element oid int4
    for _ in 0..ndim {
        raw.extend_from_slice(&1i32.to_be_bytes()); // dimension length
        raw.extend_from_slice(&1i32.to_be_bytes()); // lower bound
    }
    let err = query_runner::run::decode_pg_binary(1007, &raw).expect_err("too many dimensions");
    assert!(err.to_string().contains("dimensions"), "{err}");
}

#[test]
fn text_array_nested_past_postgres_six_dimensions_is_refused() {
    let text = format!("{}1{}", "{".repeat(200_000), "}".repeat(200_000));
    let err = query_runner::run::decode_pg_text(1007, &text).expect_err("too many dimensions");
    assert!(err.to_string().contains("dimensions"), "{err}");
    let six = format!("{}1{}", "{".repeat(6), "}".repeat(6));
    query_runner::run::decode_pg_text(1007, &six).expect("six dimensions decode");
}

#[test]
fn parsed_warehouse_dsns_never_print_their_password() {
    let sqlserver = query_runner::run::parse_sqlserver_dsn(
        "sqlserver://sa:hunter2-secret@db.example:1433?database=sales",
    )
    .expect("sqlserver dsn");
    let clickhouse = query_runner::run::translate_clickhouse_dsn(
        "clickhouse://default:hunter2-secret@ch.example:9000/sales",
    )
    .expect("clickhouse dsn");
    for printed in [format!("{sqlserver:?}"), format!("{clickhouse:?}")] {
        assert!(!printed.contains("hunter2-secret"), "{printed}");
        assert!(printed.contains("[REDACTED]"), "{printed}");
    }
}

/// Hosted warehouses such as Neon put `channel_binding=require` in their DSN.
/// The TLS stream must hand the server certificate's hash to SCRAM, or the
/// login fails before any query runs. Needs a Postgres with TLS on
/// (`TEST_PG_TLS_DSN`, base URL without query string); skipped when unset.
#[tokio::test]
async fn live_postgres_logs_in_over_tls_when_channel_binding_is_required() {
    let Some(base) = crate::live_env::live_dsn("TEST_PG_TLS_DSN") else {
        return;
    };
    let dsn = format!("{base}?sslmode=require&channel_binding=require");

    // WHY: redshift takes the simple-query path, whose TLS stream is wrapped
    // to read column types; the wrapper must pass channel binding through too.
    for engine in ["postgresql", "redshift"] {
        let exec = open_backend(engine, &dsn, 1, Mode::Any)
            .await
            .unwrap_or_else(|err| panic!("{engine}: open over TLS: {err:?}"));
        exec.ping(Some(Duration::from_secs(5)))
            .await
            .unwrap_or_else(|err| panic!("{engine}: ping over TLS: {err:?}"));
        exec.close().await;
    }
}

#[tokio::test]
async fn live_postgres_blames_the_caller_for_a_wrong_argument_count() {
    let Ok(dsn) = std::env::var("TEST_DATABASE_URL") else {
        panic!("TEST_DATABASE_URL must be set (run with DEV_SERVICES=1)");
    };
    let exec = open_backend("postgresql", &dsn, 1, Mode::Any)
        .await
        .expect("open live postgres");
    let err = exec
        .query(
            "SELECT $1::text",
            &[json!("a"), json!("b")],
            1,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect_err("one placeholder, two arguments");
    assert_eq!(err.query_error_class(), Some("argument count"), "{err:?}");
    exec.close().await;
}
