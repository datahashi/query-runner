//! Unit, fake-seam, egress, error-classification, and opt-in live tests for
//! MySQL, ClickHouse, and SQL Server warehouse executors (slice 4-7).

use query_runner::BoxFuture;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use chrono::{NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use http::Request;
use http_body_util::Empty;
use hyper::body::Bytes;
use query_runner::egress::http_connector::guarded_http_client;
use query_runner::egress::{Guard, Mode};
#[cfg(feature = "mysql")]
use query_runner::run::classify_mysql_server_error;
#[cfg(feature = "clickhouse")]
use query_runner::run::{
    ClickhouseDsnError, ClickhouseProgressSum, classify_clickhouse_server_message,
    engine_reports_bytes_scanned, parse_progress_read_bytes, translate_clickhouse_dsn,
};
use query_runner::run::{
    Column, Executor, RowControl, RowSink, RunError, SinkError, classify_driver_error,
    is_binary_type, normalize_sql_bytes, open_backend,
};
#[cfg(feature = "sqlserver")]
use query_runner::run::{
    SqlServerCell, SqlServerColumnDesc, SqlServerEncryption, SqlServerExecutor, SqlServerParam,
    SqlServerRowSet, SqlServerSession, SqlServerSessionError, classify_sqlserver_error_code,
    parse_sqlserver_dsn,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn spawn_loopback_listener() -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let port = listener.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    (port, accepted, task)
}

#[tokio::test]
async fn open_backend_bad_dsn_never_leaks_secrets_across_native_engines() {
    const SECRET: &str = "super-secret-password-xyz123";
    let bad_dsn = format!("protocol://runner:{SECRET}@127.0.0.1:1/db");
    for engine in ["postgresql", "redshift", "mysql", "clickhouse", "sqlserver"] {
        let err = match open_backend(engine, &bad_dsn, 1, Mode::Any).await {
            Ok(exec) => {
                exec.close().await;
                panic!("{engine}: expected error for invalid dsn");
            }
            Err(err) => err,
        };
        let msg = err.to_string();
        assert!(
            !msg.contains(SECRET),
            "{engine}: dsn secret leaked in error: {msg}"
        );
        assert!(
            !msg.contains("unsupported engine"),
            "{engine}: expected native driver dispatch, got unsupported engine: {msg}"
        );
    }
}

#[tokio::test]
async fn open_backend_dispatches_known_engines_and_rejects_unsupported_engine() {
    let err = match open_backend("oracle", "whatever", 0, Mode::Any).await {
        Ok(exec) => {
            exec.close().await;
            panic!("oracle must be rejected");
        }
        Err(err) => err,
    };
    assert!(
        err.to_string().contains("unsupported engine \"oracle\""),
        "got: {err}"
    );

    // Postgres, Redshift, MySQL, ClickHouse, SQL Server all dispatch (not "unsupported engine").
    for engine in [
        "",
        "postgresql",
        "redshift",
        "mysql",
        "clickhouse",
        "sqlserver",
    ] {
        let err = match open_backend(engine, "not-a-dsn", 0, Mode::Any).await {
            Ok(exec) => {
                exec.close().await;
                panic!("{engine}: expected bad DSN error");
            }
            Err(err) => err,
        };
        assert!(
            matches!(err, RunError::Unreachable { detail: None }),
            "{engine}: expected opaque unreachable for bad DSN, got {err}"
        );
    }
}

#[cfg(feature = "mysql")]
#[tokio::test]
async fn open_mysql_bad_dsn_is_opaque_unreachable() {
    let err = match open_backend("mysql", "not-a-dsn", 0, Mode::Any).await {
        Ok(exec) => {
            exec.close().await;
            panic!("bad mysql DSN must fail");
        }
        Err(err) => err,
    };
    assert!(
        matches!(err, RunError::Unreachable { detail: None }),
        "expected opaque unreachable, got {err}"
    );
    assert_eq!(err.to_string(), "warehouse_unreachable");
}

#[test]
fn is_binary_type_recognizes_binary_and_text_column_names() {
    for binary in [
        "BLOB",
        "VARBINARY",
        "BYTEA",
        "BYTES",
        "RAW",
        "longblob",
        "binary",
    ] {
        assert!(is_binary_type(binary), "{binary} must be binary");
    }
    for text in [
        "VARCHAR", "TEXT", "CHAR", "JSON", "DECIMAL", "BIT", "ENUM", "SET",
    ] {
        assert!(!is_binary_type(text), "{text} must not be binary");
    }
}

#[test]
fn normalize_sql_bytes_distinguishes_text_and_binary_columns() {
    assert_eq!(normalize_sql_bytes(b"hello", false), json!("aGVsbG8="));
    assert_eq!(normalize_sql_bytes(b"hello", true), json!("hello"));
    assert_eq!(normalize_sql_bytes(b"hi", false), json!("aGk="));
}

#[test]
fn classify_driver_error_and_engine_error_classification_separate_faults_timeouts_and_unreachable()
{
    let wrapped = classify_driver_error("table not found: users");
    assert!(matches!(wrapped, RunError::Unreachable { .. }));
    assert!(wrapped.to_string().contains("table not found: users"));

    #[cfg(feature = "mysql")]
    {
        let syntax = classify_mysql_server_error(1064, "42000", "syntax error");
        assert!(
            matches!(syntax, RunError::QueryFailed { ref class, .. } if class == "SQLSTATE 42000")
        );
        let div0 = classify_mysql_server_error(1365, "22012", "division by zero");
        assert!(
            matches!(div0, RunError::QueryFailed { ref class, .. } if class == "SQLSTATE 22012")
        );
        let timeout = classify_mysql_server_error(3024, "HY000", "max execution time exceeded");
        assert!(matches!(timeout, RunError::Timeout));
        let killed = classify_mysql_server_error(1317, "70100", "query execution was interrupted");
        assert!(matches!(killed, RunError::Timeout));
        let auth = classify_mysql_server_error(1045, "28000", "access denied");
        assert!(matches!(auth, RunError::Unreachable { .. }));
        let deadlock = classify_mysql_server_error(1213, "40001", "deadlock found");
        assert!(matches!(deadlock, RunError::Unreachable { .. }));
    }

    #[cfg(feature = "clickhouse")]
    {
        let syntax = classify_clickhouse_server_message(
            "Code: 62. DB::Exception: Syntax error (SYNTAX_ERROR)",
        );
        assert!(
            matches!(syntax, RunError::QueryFailed { ref class, .. } if class == "clickhouse code 62")
        );
        let timeout = classify_clickhouse_server_message(
            "Code: 159. DB::Exception: Timeout exceeded (TIMEOUT_EXCEEDED)",
        );
        assert!(matches!(timeout, RunError::Timeout));
        let auth = classify_clickhouse_server_message(
            "Code: 516. DB::Exception: Authentication failed (AUTHENTICATION_FAILED)",
        );
        assert!(matches!(auth, RunError::Unreachable { .. }));
        let unknown_db = classify_clickhouse_server_message(
            "Code: 81. DB::Exception: Database foo does not exist (UNKNOWN_DATABASE)",
        );
        assert!(matches!(unknown_db, RunError::Unreachable { .. }));
    }

    #[cfg(feature = "sqlserver")]
    {
        let syntax = classify_sqlserver_error_code(102, 15, "Incorrect syntax near 'FROM'");
        assert!(matches!(syntax, RunError::QueryFailed { ref class, .. } if class == "mssql 102"));
        let div0 = classify_sqlserver_error_code(8134, 16, "Divide by zero error encountered");
        assert!(matches!(div0, RunError::QueryFailed { ref class, .. } if class == "mssql 8134"));
        let lock_timeout = classify_sqlserver_error_code(1222, 16, "Lock request time out");
        assert!(matches!(lock_timeout, RunError::Timeout));
        let deadlock = classify_sqlserver_error_code(1205, 13, "Transaction deadlocked");
        assert!(matches!(deadlock, RunError::Unreachable { .. }));
        let login = classify_sqlserver_error_code(18456, 14, "Login failed");
        assert!(matches!(login, RunError::Unreachable { .. }));
        let severe = classify_sqlserver_error_code(701, 17, "Insufficient system memory");
        assert!(matches!(severe, RunError::Unreachable { .. }));
    }
}

#[cfg(feature = "clickhouse")]
#[tokio::test]
async fn clickhouse_dsn_translation_covers_native_tls_http_https_and_rejects_unsupported_options() {
    let ep = translate_clickhouse_dsn("clickhouse://runner:secret@ch.internal:9000/app")
        .expect("native 9000 translates");
    assert_eq!(ep.url, "http://ch.internal:8123");
    assert_eq!(ep.port, 8123);
    assert!(!ep.tls);
    assert_eq!(ep.username.as_deref(), Some("runner"));
    assert_eq!(ep.password.as_deref(), Some("secret"));
    assert_eq!(ep.database.as_deref(), Some("app"));

    let ep_tls = translate_clickhouse_dsn("clickhouse://runner:secret@ch.internal:9440/app")
        .expect("native 9440 translates to https 8443");
    assert_eq!(ep_tls.url, "https://ch.internal:8443");
    assert_eq!(ep_tls.port, 8443);
    assert!(ep_tls.tls);

    let ep_default = translate_clickhouse_dsn("clickhouse://runner:secret@ch.internal/app")
        .expect("omitted port translates to 8123");
    assert_eq!(ep_default.url, "http://ch.internal:8123");
    assert!(!ep_default.tls);

    let ep_secure = translate_clickhouse_dsn(
        "clickhouse://runner:secret@ch.internal:9000/app?secure=true&skip_verify=true&compress=lz4",
    )
    .expect("secure=true upgrades 9000 to https 8443");
    assert_eq!(ep_secure.url, "https://ch.internal:8443");
    assert!(ep_secure.tls);
    assert!(ep_secure.skip_verify);
    assert!(ep_secure.compress);

    let ep_custom = translate_clickhouse_dsn("clickhouse://u:p@127.0.0.1:19123/db")
        .expect("custom port is preserved");
    assert_eq!(ep_custom.url, "http://127.0.0.1:19123");
    assert!(!ep_custom.tls);

    let ep_http = translate_clickhouse_dsn("http://runner:secret@ch.internal:8123/app")
        .expect("http passes through");
    assert_eq!(ep_http.url, "http://ch.internal:8123");
    assert!(!ep_http.tls);

    let ep_https = translate_clickhouse_dsn("https://runner:secret@ch.internal:8443/app")
        .expect("https passes through");
    assert_eq!(ep_https.url, "https://ch.internal:8443");
    assert!(ep_https.tls);

    const PASSWORD: &str = "very-secret-ch-password-999";
    let bad_opt_dsn =
        format!("clickhouse://runner:{PASSWORD}@ch.internal:9000/app?alt_hosts=evil:9000");
    let err = translate_clickhouse_dsn(&bad_opt_dsn).expect_err("unsupported option refused");
    assert_eq!(
        err,
        ClickhouseDsnError::UnsupportedOption("alt_hosts".into())
    );
    assert!(!err.to_string().contains(PASSWORD));

    let open_err = match open_backend("clickhouse", &bad_opt_dsn, 1, Mode::Any).await {
        Ok(exec) => {
            exec.close().await;
            panic!("unsupported clickhouse option must fail open");
        }
        Err(err) => err,
    };
    let msg = open_err.to_string();
    assert!(msg.contains("alt_hosts"), "error should name option: {msg}");
    assert!(!msg.contains(PASSWORD), "error leaked password: {msg}");
    assert!(!msg.contains("ch.internal"), "error leaked host: {msg}");
}

#[cfg(feature = "clickhouse")]
#[test]
fn clickhouse_bytes_meter_reports_scanned_bytes_and_other_engines_do_not() {
    assert!(engine_reports_bytes_scanned("clickhouse"));
    for engine in ["", "postgresql", "redshift", "mysql", "sqlserver", "duckdb"] {
        assert!(
            !engine_reports_bytes_scanned(engine),
            "{engine} must not report clickhouse bytes scanned"
        );
    }
    let meter = ClickhouseProgressSum::new();
    assert_eq!(meter.bytes(), 0);
}

#[cfg(feature = "clickhouse")]
#[test]
fn clickhouse_progress_sum_adds_incremental_header_bytes() {
    let meter = ClickhouseProgressSum::new();
    meter.add_bytes(100);
    meter.add_bytes(24);
    assert_eq!(meter.bytes(), 124);

    let header_meter = ClickhouseProgressSum::new();
    assert_eq!(
        header_meter.add_header(r#"{"read_rows":"10","read_bytes":"4096"}"#),
        Some(4096)
    );
    assert_eq!(
        header_meter.add_header(r#"{"read_rows":"5","read_bytes":1024}"#),
        Some(1024)
    );
    assert_eq!(header_meter.bytes(), 5120);
    assert_eq!(parse_progress_read_bytes("not-json"), None);
}

#[tokio::test]
async fn public_only_egress_never_connects_to_loopback_for_mysql_clickhouse_and_sqlserver() {
    type DsnBuilder = fn(u16) -> String;
    let engines: &[(&str, DsnBuilder)] = &[
        #[cfg(feature = "mysql")]
        ("mysql", |p| format!("u:p@tcp(127.0.0.1:{p})/db?timeout=1s")),
        #[cfg(feature = "clickhouse")]
        ("clickhouse", |p| {
            format!("clickhouse://u:p@127.0.0.1:{p}/db?dial_timeout=1s")
        }),
        #[cfg(feature = "sqlserver")]
        ("sqlserver", |p| {
            format!(
                "sqlserver://u:p@127.0.0.1:{p}?database=db&encrypt=disable&connection+timeout=1s"
            )
        }),
    ];

    for (engine, make_dsn) in engines {
        // Positive control: Mode::Any reaches the loopback listener.
        let (open_port, open_seen, open_task) = spawn_loopback_listener().await;
        if let Ok(exec) = open_backend(engine, &make_dsn(open_port), 1, Mode::Any).await {
            exec.close().await;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        open_task.abort();
        assert!(
            open_seen.load(Ordering::SeqCst) > 0,
            "{engine}: unrestricted open should reach loopback listener"
        );

        // Restricted mode: Mode::PublicOnly must refuse BEFORE opening any TCP socket.
        let (port, seen, task) = spawn_loopback_listener().await;
        let res = open_backend(engine, &make_dsn(port), 1, Mode::PublicOnly).await;
        assert!(
            res.is_err(),
            "{engine}: public_only open to loopback must fail"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        task.abort();
        assert_eq!(
            seen.load(Ordering::SeqCst),
            0,
            "{engine}: listener saw TCP connection(s) under public_only"
        );
    }

    // Direct check of egress::http_connector against loopback.
    let (port, seen, task) = spawn_loopback_listener().await;
    let client = guarded_http_client::<Empty<Bytes>>(
        Guard::from_env(Mode::PublicOnly, None),
        Duration::from_secs(1),
        false,
    )
    .expect("build guarded http client");
    let req = Request::get(format!("http://127.0.0.1:{port}/"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    assert!(client.request(req).await.is_err());
    tokio::time::sleep(Duration::from_millis(50)).await;
    task.abort();
    assert_eq!(seen.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "sqlserver")]
#[test]
fn sqlserver_dsn_parser_handles_url_and_ado_forms() {
    let url = parse_sqlserver_dsn(
        "sqlserver://sa:P%40ssword@db.example.com:1433?database=app&encrypt=disable&connection+timeout=5s",
    )
    .expect("url form parses");
    assert_eq!(url.host, "db.example.com");
    assert_eq!(url.port, 1433);
    assert_eq!(url.username.as_deref(), Some("sa"));
    assert_eq!(url.password.as_deref(), Some("P@ssword"));
    assert_eq!(url.database.as_deref(), Some("app"));
    assert_eq!(url.encryption, SqlServerEncryption::Disable);
    assert_eq!(url.connect_timeout, Duration::from_secs(5));

    let url_inst = parse_sqlserver_dsn(
        "sqlserver://u:p@127.0.0.1:1435/SQLEXPRESS?database=sales&TrustServerCertificate=true&encrypt=strict",
    )
    .expect("url form with instance parses");
    assert_eq!(url_inst.host, "127.0.0.1");
    assert_eq!(url_inst.port, 1435);
    assert_eq!(url_inst.instance.as_deref(), Some("SQLEXPRESS"));
    assert!(url_inst.trust_server_certificate);
    assert_eq!(url_inst.encryption, SqlServerEncryption::Strict);

    let ado = parse_sqlserver_dsn(
        "server=db.example.com,1434;user id=sa;password=my-secret;database=app;encrypt=false;TrustServerCertificate=true",
    )
    .expect("ado form parses");
    assert_eq!(ado.host, "db.example.com");
    assert_eq!(ado.port, 1434);
    assert_eq!(ado.username.as_deref(), Some("sa"));
    assert_eq!(ado.password.as_deref(), Some("my-secret"));
    assert_eq!(ado.database.as_deref(), Some("app"));
    assert_eq!(ado.encryption, SqlServerEncryption::Off);
    assert!(ado.trust_server_certificate);

    let ado_inst = parse_sqlserver_dsn(
        r"Data Source=tcp:myhost\INST1;Initial Catalog=analytics;UID=reader;PWD=pw;Encrypt=true",
    )
    .expect("ado data source with instance parses");
    assert_eq!(ado_inst.host, "myhost");
    assert_eq!(ado_inst.port, 1433);
    assert_eq!(ado_inst.instance.as_deref(), Some("INST1"));
    assert_eq!(ado_inst.database.as_deref(), Some("analytics"));
    assert_eq!(ado_inst.encryption, SqlServerEncryption::Required);

    assert!(parse_sqlserver_dsn("not-a-sqlserver-dsn").is_err());
    assert!(parse_sqlserver_dsn("postgres://u:p@host/db").is_err());
}

#[cfg(feature = "sqlserver")]
struct FakeSqlServerSession {
    calls: Mutex<Vec<(String, Vec<SqlServerParam>, usize)>>,
    next_result: Mutex<Option<Result<(SqlServerRowSet, bool), SqlServerSessionError>>>,
    delay: Mutex<Option<Duration>>,
    closed: AtomicBool,
}

#[cfg(feature = "sqlserver")]
impl FakeSqlServerSession {
    fn new(result: Result<(SqlServerRowSet, bool), SqlServerSessionError>) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            next_result: Mutex::new(Some(result)),
            delay: Mutex::new(None),
            closed: AtomicBool::new(false),
        }
    }

    async fn set_next(&self, result: Result<(SqlServerRowSet, bool), SqlServerSessionError>) {
        *self.next_result.lock().await = Some(result);
    }

    async fn set_delay(&self, delay: Option<Duration>) {
        *self.delay.lock().await = delay;
    }
}

#[cfg(feature = "sqlserver")]
impl SqlServerSession for FakeSqlServerSession {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlServerParam],
        max_rows: usize,
    ) -> BoxFuture<'a, Result<(SqlServerRowSet, bool), SqlServerSessionError>> {
        Box::pin(async move {
            self.calls
                .lock()
                .await
                .push((sql.to_owned(), params.to_vec(), max_rows));
            if let Some(d) = *self.delay.lock().await {
                tokio::time::sleep(d).await;
            }
            self.next_result.lock().await.take().unwrap_or_else(|| {
                Err(SqlServerSessionError::Transport(
                    "no scripted result".into(),
                ))
            })
        })
    }

    fn ping<'a>(&'a self) -> BoxFuture<'a, Result<(), SqlServerSessionError>> {
        Box::pin(async move { Ok(()) })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.closed.store(true, Ordering::SeqCst);
        })
    }
}

#[cfg(feature = "sqlserver")]
struct StopAfterOneSink {
    cols: Vec<Column>,
    rows: Vec<Vec<Value>>,
}

#[cfg(feature = "sqlserver")]
impl RowSink for StopAfterOneSink {
    fn columns<'a>(&'a mut self, columns: Vec<Column>) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.cols = columns;
            Ok(())
        })
    }

    fn row<'a>(&'a mut self, row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
        Box::pin(async move {
            self.rows.push(row);
            Ok(RowControl::Stop)
        })
    }
}

#[cfg(feature = "sqlserver")]
#[tokio::test]
async fn sqlserver_fake_session_executes_queries_binds_p1_args_maps_types_and_classifies_errors() {
    let uuid_bytes = [
        0x55, 0x0e, 0x84, 0x00, 0xe2, 0x9b, 0x41, 0xd4, 0xa7, 0x16, 0x44, 0x66, 0x55, 0x44, 0x00,
        0x00,
    ];
    let row_set = SqlServerRowSet {
        columns: vec![
            SqlServerColumnDesc {
                name: "c_null".into(),
                type_name: "INT".into(),
            },
            SqlServerColumnDesc {
                name: "c_bit".into(),
                type_name: "BIT".into(),
            },
            SqlServerColumnDesc {
                name: "c_u8".into(),
                type_name: "TINYINT".into(),
            },
            SqlServerColumnDesc {
                name: "c_i16".into(),
                type_name: "SMALLINT".into(),
            },
            SqlServerColumnDesc {
                name: "c_i32".into(),
                type_name: "INT".into(),
            },
            SqlServerColumnDesc {
                name: "c_i64".into(),
                type_name: "BIGINT".into(),
            },
            SqlServerColumnDesc {
                name: "c_f32".into(),
                type_name: "REAL".into(),
            },
            SqlServerColumnDesc {
                name: "c_f64".into(),
                type_name: "FLOAT".into(),
            },
            SqlServerColumnDesc {
                name: "c_dec".into(),
                type_name: "DECIMAL".into(),
            },
            SqlServerColumnDesc {
                name: "c_dec_small".into(),
                type_name: "DECIMAL".into(),
            },
            SqlServerColumnDesc {
                name: "c_str".into(),
                type_name: "NVARCHAR".into(),
            },
            SqlServerColumnDesc {
                name: "c_bin".into(),
                type_name: "VARBINARY".into(),
            },
            SqlServerColumnDesc {
                name: "c_uuid".into(),
                type_name: "UNIQUEIDENTIFIER".into(),
            },
            SqlServerColumnDesc {
                name: "c_date".into(),
                type_name: "DATE".into(),
            },
            SqlServerColumnDesc {
                name: "c_time".into(),
                type_name: "TIME".into(),
            },
            SqlServerColumnDesc {
                name: "c_dt".into(),
                type_name: "DATETIME2".into(),
            },
            SqlServerColumnDesc {
                name: "c_dto".into(),
                type_name: "DATETIMEOFFSET".into(),
            },
        ],
        rows: vec![vec![
            SqlServerCell::Null,
            SqlServerCell::Bool(true),
            SqlServerCell::U8(255),
            SqlServerCell::I16(-32768),
            SqlServerCell::I32(42),
            SqlServerCell::I64(9_007_199_254_740_993),
            SqlServerCell::F32(1.5),
            SqlServerCell::F64(-1.25e10),
            SqlServerCell::Decimal {
                value: -987_654_321,
                scale: 5,
            },
            SqlServerCell::Decimal {
                value: 42,
                scale: 4,
            },
            SqlServerCell::String("café 🚀".into()),
            SqlServerCell::Bytes(vec![0xde, 0xad, 0xbe, 0xef]),
            SqlServerCell::Uuid(uuid_bytes),
            SqlServerCell::Date(NaiveDate::from_ymd_opt(2026, 8, 15).unwrap()),
            SqlServerCell::Time(NaiveTime::from_hms_micro_opt(13, 45, 30, 123_456).unwrap()),
            SqlServerCell::DateTime(NaiveDateTime::new(
                NaiveDate::from_ymd_opt(2026, 8, 15).unwrap(),
                NaiveTime::from_hms_micro_opt(12, 34, 56, 789_000).unwrap(),
            )),
            SqlServerCell::DateTimeOffset(Utc.with_ymd_and_hms(2026, 8, 15, 12, 0, 0).unwrap()),
        ]],
    };

    let fake = Arc::new(FakeSqlServerSession::new(Ok((row_set, false))));
    let exec = SqlServerExecutor::from_session(
        fake.clone(),
        vec!["secret-sql-pw".into(), "db.internal".into()],
    );

    exec.ping(Some(Duration::from_secs(1)))
        .await
        .expect("fake ping succeeds");

    let args = vec![
        json!("alice"),
        json!(7),
        json!(2.5),
        json!(true),
        Value::Null,
    ];
    let res = exec
        .query(
            "SELECT * FROM t WHERE a = @p1 AND b = @p2 AND c = @p3 AND d = @p4 AND e = @p5",
            &args,
            100,
            Some(Duration::from_secs(5)),
        )
        .await
        .expect("fake query succeeds");

    assert_eq!(res.row_count, 1);
    assert!(!res.truncated);
    assert_eq!(
        serde_json::to_value(&res.rows[0]).unwrap(),
        json!([
            null,
            true,
            255,
            -32768,
            42,
            9007199254740993_i64,
            1.5,
            -12500000000_i64,
            -9876.54321,
            0.0042,
            "café 🚀",
            "3q2+7w==",
            "550e8400-e29b-41d4-a716-446655440000",
            "2026-08-15T00:00:00Z",
            "13:45:30.123456",
            "2026-08-15T12:34:56.789Z",
            "2026-08-15T12:00:00Z"
        ])
    );

    let recorded = fake.calls.lock().await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        recorded[0].1,
        vec![
            SqlServerParam::String("alice".into()),
            SqlServerParam::I64(7),
            SqlServerParam::F64(2.5),
            SqlServerParam::Bool(true),
            SqlServerParam::Null,
        ]
    );
    drop(recorded);

    // A non-finite float answers as a string.
    fake.set_next(Ok((
        SqlServerRowSet {
            columns: vec![SqlServerColumnDesc {
                name: "f".into(),
                type_name: "FLOAT".into(),
            }],
            rows: vec![vec![SqlServerCell::F64(f64::NAN)]],
        },
        false,
    )))
    .await;
    let got = exec
        .query("SELECT 1", &[], 10, None)
        .await
        .expect("NaN answers");
    assert_eq!(got.rows, vec![vec![json!("NaN")]]);

    // Early stream stop marks truncated.
    fake.set_next(Ok((
        SqlServerRowSet {
            columns: vec![SqlServerColumnDesc {
                name: "n".into(),
                type_name: "INT".into(),
            }],
            rows: vec![vec![SqlServerCell::I32(1)], vec![SqlServerCell::I32(2)]],
        },
        false,
    )))
    .await;
    let mut sink = StopAfterOneSink {
        cols: Vec::new(),
        rows: Vec::new(),
    };
    let stream_res = exec
        .stream("SELECT n FROM t", &[], 10, None, &mut sink)
        .await
        .expect("stream succeeds");
    assert!(stream_res.truncated);
    assert_eq!(sink.rows.len(), 1);

    // Server statement error classifies as QueryFailed and redacts secrets.
    fake.set_next(Err(SqlServerSessionError::Server {
        code: 207,
        class: 16,
        message: "Invalid column name 'secret-sql-pw' on db.internal".into(),
    }))
    .await;
    let err = exec
        .query("SELECT bogus", &[], 10, None)
        .await
        .expect_err("server error");
    assert!(matches!(err, RunError::QueryFailed { ref class, .. } if class == "mssql 207"));
    assert!(!err.to_string().contains("secret-sql-pw"));
    assert!(!err.to_string().contains("db.internal"));

    // Transport error classifies as Unreachable and redacts secrets.
    fake.set_next(Err(SqlServerSessionError::Transport(
        "dial db.internal with secret-sql-pw failed".into(),
    )))
    .await;
    let err = exec
        .query("SELECT 1", &[], 10, None)
        .await
        .expect_err("transport error");
    assert!(matches!(err, RunError::Unreachable { .. }));
    assert!(!err.to_string().contains("secret-sql-pw"));
    assert!(!err.to_string().contains("db.internal"));

    // Timeout enforcement.
    fake.set_delay(Some(Duration::from_millis(200))).await;
    fake.set_next(Ok((
        SqlServerRowSet {
            columns: vec![],
            rows: vec![],
        },
        false,
    )))
    .await;
    let err = exec
        .query("SELECT 1", &[], 10, Some(Duration::from_millis(25)))
        .await
        .expect_err("query must time out");
    assert!(matches!(err, RunError::Timeout));
    fake.set_delay(None).await;

    exec.close().await;
    assert!(fake.closed.load(Ordering::SeqCst));
}
