use query_runner::BoxFuture;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use query_runner::egress::Mode;
use query_runner::run::{
    Column, DuckdbOptions, Executor, RowControl, RowSink, RunError, SinkError,
    check_forbidden_statement, open_backend, open_duckdb, table_name_for,
};
use serde_json::{Value, json};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("qr-duckdb-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_test_parquet(path: &Path) {
    let conn = duckdb::Connection::open_in_memory().expect("open temp duckdb for parquet");
    let escaped = path.to_str().expect("utf8 path").replace('\'', "''");
    conn.execute_batch(&format!(
        "COPY (SELECT 1 AS id, 'bob' AS name) TO '{escaped}' (FORMAT PARQUET)"
    ))
    .expect("write parquet fixture");
}

#[test]
fn table_name_for_normalizes_filenames_and_prefixes_leading_digits() {
    let cases = [
        ("a.csv", "a"),
        ("b.parquet", "b"),
        ("My-Data.csv", "my_data"),
        ("Sales 2024 (Q1).parquet", "sales_2024_q1_"),
        ("123_abc.csv", "t_123_abc"),
        ("1.parquet", "t_1"),
        ("hello...world.csv", "hello_world"),
        ("foo-bar-baz.CSV", "foo_bar_baz"),
        ("/some/path/Orders-2025.PARQUET", "orders_2025"),
    ];
    for (filename, expected) in cases {
        assert_eq!(table_name_for(filename), expected, "filename: {filename}");
    }
}

#[tokio::test]
async fn duckdb_creates_views_for_csv_and_parquet_files() {
    let dir = temp_dir("fs01");
    fs::write(dir.join("a.csv"), "id,val\n1,apple\n2,avocado\n").expect("write a.csv");
    write_test_parquet(&dir.join("b.parquet"));
    // Non-warehouse entries (dotfiles, subdirectories, other extensions) are ignored.
    fs::write(dir.join(".hidden.csv"), "x\n1\n").expect("write hidden");
    fs::write(dir.join("readme.txt"), "ignore me").expect("write txt");
    fs::create_dir(dir.join("nested")).expect("create nested dir");

    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");

    exec.ping(Some(Duration::from_secs(5)))
        .await
        .expect("ping succeeds");

    let res_a = exec
        .query(r#"SELECT id, val FROM "a" ORDER BY id"#, &[], 100, None)
        .await
        .expect("query a");
    assert_eq!(res_a.row_count, 2);
    assert_eq!(res_a.bytes_scanned, 0);
    assert_eq!(res_a.columns.len(), 2);
    assert_eq!(res_a.columns[0].name, "id");
    assert_eq!(res_a.columns[1].name, "val");
    assert_eq!(
        res_a.rows,
        vec![
            vec![json!(1), json!("apple")],
            vec![json!(2), json!("avocado")]
        ]
    );

    let res_b = exec
        .query(r#"SELECT id, name FROM "b""#, &[], 100, None)
        .await
        .expect("query b");
    assert_eq!(res_b.row_count, 1);
    assert_eq!(res_b.columns.len(), 2);
    assert_eq!(res_b.columns[0].name, "id");
    assert_eq!(res_b.columns[1].name, "name");
    assert_eq!(res_b.rows, vec![vec![json!(1), json!("bob")]]);

    assert!(exec.table_errors().is_empty());

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn duckdb_lockdown_blocks_forbidden_keywords_and_paths_outside_directory() {
    let dir = temp_dir("fs02");
    let other_dir = temp_dir("fs02-other");
    fs::write(dir.join("a.csv"), "id,val\n1,apple\n").expect("write a.csv");
    let other_file = other_dir.join("other.csv");
    fs::write(&other_file, "x\n1\n").expect("write other.csv");

    let exec = open_duckdb(
        dir.to_str().expect("utf8"),
        DuckdbOptions {
            memory_limit: Some("256MB".into()),
            threads: Some(2),
        },
    )
    .await
    .expect("open duckdb");

    let ok = exec
        .query(r#"SELECT id, val FROM "a""#, &[], 10, None)
        .await
        .expect("select inside directory succeeds");
    assert_eq!(ok.row_count, 1);

    // Identifiers containing forbidden words as substrings remain allowed.
    let safe_ident = exec
        .query(
            "SELECT 1 AS created_at, 2 AS payload, 3 AS dataset, 4 AS copyright, 5 AS attachment",
            &[],
            10,
            None,
        )
        .await
        .expect("identifiers with forbidden substrings pass word gate");
    assert_eq!(safe_ident.row_count, 1);

    // Reading paths outside the allowed directory must fail due to DuckDB lockdown.
    let outside_parent = dir.join("../passwd");
    let path_queries = [
        "SELECT * FROM read_csv('/etc/passwd')".to_owned(),
        format!(
            "SELECT * FROM read_csv('{}')",
            outside_parent.to_str().expect("utf8")
        ),
        format!(
            "SELECT * FROM read_csv('{}')",
            other_file.to_str().expect("utf8")
        ),
    ];
    for sql in &path_queries {
        assert!(
            exec.query(sql, &[], 10, None).await.is_err(),
            "expected lockdown failure for: {sql}"
        );
    }

    // Forbidden keywords are refused before execution.
    let forbidden_queries = [
        ("INSTALL", "INSTALL httpfs"),
        ("LOAD", "LOAD httpfs"),
        ("ATTACH", "ATTACH 'foo.db'"),
        ("COPY", "COPY a TO '/tmp/out.csv'"),
        ("PRAGMA", "PRAGMA version"),
        ("SET", "SET threads=8"),
        ("CREATE", "CREATE TABLE bad (x INT)"),
    ];
    for (keyword, sql) in forbidden_queries {
        let gate_err =
            check_forbidden_statement(sql).expect_err(&format!("word gate should reject {sql}"));
        assert!(
            gate_err.to_string().contains(&format!(
                "forbidden statement: {keyword} is not permitted on duckdb backend"
            )),
            "unexpected word gate message for {sql}: {gate_err}"
        );
        let query_err = exec
            .query(sql, &[], 10, None)
            .await
            .expect_err(&format!("query should reject {sql}"));
        assert_eq!(
            query_err.query_error_class(),
            Some("forbidden statement"),
            "{sql}: the caller's mistake, got {query_err:?}"
        );
    }

    // A word inside a string literal is data.
    let literal = exec
        .query("SELECT 'please set threads=8' AS msg", &[], 10, None)
        .await
        .expect("a literal runs");
    assert_eq!(literal.rows, vec![vec![json!("please set threads=8")]]);

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&other_dir);
}

#[tokio::test]
async fn duckdb_reload_reflects_added_modified_and_removed_files() {
    let dir = temp_dir("fs03");
    let f1 = dir.join("f1.csv");
    fs::write(&f1, "x\n1\n").expect("write f1");

    let exec = open_backend("duckdb", dir.to_str().expect("utf8"), 0, Mode::Any)
        .await
        .expect("open duckdb via open_backend");

    let initial = exec
        .query(r#"SELECT x FROM "f1""#, &[], 10, None)
        .await
        .expect("initial f1 query");
    assert_eq!(initial.rows, vec![vec![json!(1)]]);

    // Add a new file and reload.
    let f2 = dir.join("f2.csv");
    fs::write(&f2, "y\n100\n").expect("write f2");
    exec.reload().await.expect("reload after add");
    let added = exec
        .query(r#"SELECT y FROM "f2""#, &[], 10, None)
        .await
        .expect("query f2 after add");
    assert_eq!(added.rows, vec![vec![json!(100)]]);

    // Replace an existing file and reload.
    fs::write(&f1, "x\n999\n").expect("update f1");
    exec.reload().await.expect("reload after update");
    let updated = exec
        .query(r#"SELECT x FROM "f1""#, &[], 10, None)
        .await
        .expect("query f1 after replace");
    assert_eq!(updated.rows, vec![vec![json!(999)]]);

    // Remove a file and reload.
    fs::remove_file(&f2).expect("remove f2");
    exec.reload().await.expect("reload after remove");
    assert!(
        exec.query(r#"SELECT y FROM "f2""#, &[], 10, None)
            .await
            .is_err(),
        "expected query on removed f2 to fail"
    );

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn duckdb_lazy_view_creation_reports_malformed_file_errors_without_blocking_other_tables() {
    let dir = temp_dir("fs04");
    fs::write(dir.join("good.csv"), "id,name\n1,alice\n").expect("write good.csv");
    fs::write(
        dir.join("bad.csv"),
        [0x00_u8, 0xff, 0xfe, 0x12, 0x34, 0x00, 0x00],
    )
    .expect("write bad.csv");

    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open should succeed even when one file is malformed");

    let res = exec
        .query(r#"SELECT id, name FROM "good""#, &[], 10, None)
        .await
        .expect("query good table");
    assert_eq!(res.rows, vec![vec![json!(1), json!("alice")]]);

    assert!(
        exec.query(r#"SELECT * FROM "bad""#, &[], 10, None)
            .await
            .is_err(),
        "querying malformed table should fail"
    );

    let errs = exec.table_errors();
    assert!(
        errs.contains_key("bad"),
        "expected table_errors to contain 'bad', got {errs:?}"
    );
    assert!(
        !errs.contains_key("good"),
        "did not expect 'good' in table_errors: {errs:?}"
    );

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn duckdb_enforces_statement_timeout_and_memory_limit_as_timeout_without_crashing() {
    let dir = temp_dir("fs05");
    fs::write(dir.join("a.csv"), "id\n1\n").expect("write a.csv");

    let exec = open_duckdb(
        dir.to_str().expect("utf8"),
        DuckdbOptions {
            memory_limit: Some("2MB".into()),
            threads: Some(2),
        },
    )
    .await
    .expect("open duckdb");

    // Statement timeout classifies as RunError::Timeout.
    let time_err = exec
        .query(
            "SELECT count(*) FROM range(100000000) t1, range(100000000) t2",
            &[],
            100,
            Some(Duration::from_millis(20)),
        )
        .await
        .expect_err("long cross join should time out");
    assert!(
        matches!(time_err, RunError::Timeout),
        "expected Timeout, got {time_err:?}"
    );

    // Memory limit exceeded classifies as RunError::Timeout.
    let mem_err = exec
        .query(
            "SELECT * FROM (SELECT range AS r, repeat('a', 10000) AS s FROM range(1000000)) ORDER BY random()",
            &[],
            1_000_000,
            Some(Duration::from_secs(30)),
        )
        .await
        .expect_err("oversized sort should hit memory limit");
    assert!(
        matches!(mem_err, RunError::Timeout),
        "expected Timeout on memory limit, got {mem_err:?}"
    );

    // Executor stays healthy after both timeout and OOM.
    let ok = exec
        .query("SELECT 1 AS ok", &[], 10, Some(Duration::from_secs(5)))
        .await
        .expect("executor remains usable after timeout and OOM");
    assert_eq!(ok.rows, vec![vec![json!(1)]]);

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn duckdb_statement_errors_classify_as_query_failed_with_non_empty_class() {
    let dir = temp_dir("stmt-err");
    fs::write(dir.join("orders.csv"), "id,region\n1,west\n").expect("write orders.csv");

    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");

    let cases = [
        ("SELECT CAST(region AS INTEGER) FROM orders", "conversion"),
        ("SELECT no_such_column FROM orders", "binder"),
        ("SELECT * FROM no_such_table", "catalog"),
        ("SELECT FROM orders", "parser"),
    ];
    for (sql, expected_class) in cases {
        let err = exec
            .query(sql, &[], 10, Some(Duration::from_secs(5)))
            .await
            .expect_err(&format!("expected failure for {sql}"));
        assert!(
            matches!(err, RunError::QueryFailed { .. }),
            "{sql}: expected QueryFailed, got {err:?}"
        );
        assert_eq!(
            err.query_error_class(),
            Some(expected_class),
            "{sql}: unexpected class in {err:?}"
        );
    }

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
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
async fn duckdb_stream_supports_max_rows_early_stop_sink_error_and_closed_state() {
    let dir = temp_dir("stream");
    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");

    // max_rows truncation.
    let capped = exec
        .query("SELECT range AS n FROM range(10)", &[], 3, None)
        .await
        .expect("capped query succeeds");
    assert_eq!(capped.row_count, 3);
    assert!(capped.truncated);
    assert_eq!(
        capped.rows,
        vec![vec![json!(0)], vec![json!(1)], vec![json!(2)]]
    );

    // Early stop from RowSink.
    let mut sink = StopAfterSink {
        limit: 2,
        columns: Vec::new(),
        rows: Vec::new(),
    };
    let stream_res = exec
        .stream("SELECT range AS n FROM range(10)", &[], 10, None, &mut sink)
        .await
        .expect("stream stops cleanly");
    assert_eq!(stream_res.row_count, 2);
    assert!(stream_res.truncated);
    assert_eq!(sink.columns.len(), 1);
    assert_eq!(sink.rows, vec![vec![json!(0)], vec![json!(1)]]);

    // Sink error propagation.
    struct FailingSink;
    impl RowSink for FailingSink {
        fn columns<'a>(
            &'a mut self,
            _columns: Vec<Column>,
        ) -> BoxFuture<'a, Result<(), SinkError>> {
            Box::pin(async move { Ok(()) })
        }
        fn row<'a>(&'a mut self, _row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
            Box::pin(async move { Err("sink broken".into()) })
        }
    }
    let sink_err = exec
        .stream("SELECT 1 AS a", &[], 10, None, &mut FailingSink)
        .await
        .expect_err("sink error should abort stream");
    assert!(matches!(sink_err, RunError::Sink(_)), "got {sink_err:?}");

    // Closed executor refuses subsequent queries and pings.
    exec.close().await;
    assert!(matches!(
        exec.query("SELECT 1", &[], 10, None).await,
        Err(RunError::Unreachable { .. })
    ));
    assert!(matches!(
        exec.ping(None).await,
        Err(RunError::Unreachable { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
}

/// The table each stored file name is served as. The control plane derives the same names
/// for its file list and models; both test against this list.
#[test]
fn every_file_name_maps_to_the_table_the_contract_records() {
    let path = snapshots::snapshot_path!("contracts/file_table_names.json");
    let list: Value = snapshots::read(&path);
    for entry in list["names"].as_array().unwrap() {
        let file = entry["file"].as_str().unwrap();
        assert_eq!(
            table_name_for(file),
            entry["table"].as_str().unwrap(),
            "{file}"
        );
    }
}

/// Every DuckDB function that reads a path or URL stays inside the source directory.
#[tokio::test]
async fn duckdb_file_and_url_readers_cannot_leave_the_directory() {
    let dir = temp_dir("escape");
    fs::write(dir.join("a.csv"), "id\n1\n").expect("write a.csv");
    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");
    let inside = dir.join("a.csv");
    let inside = inside.to_str().expect("utf8");
    exec.query(
        &format!("SELECT * FROM read_text('{inside}')"),
        &[],
        10,
        None,
    )
    .await
    .expect("a reader inside the directory works");
    for sql in [
        "SELECT * FROM read_text('/etc/passwd')",
        "SELECT * FROM read_blob('/etc/passwd')",
        "SELECT * FROM glob('/etc/*')",
        "SELECT * FROM read_json_auto('/etc/passwd')",
        "SELECT * FROM read_csv('/proc/self/environ')",
        "SELECT * FROM read_parquet('/etc/hostname')",
        "SELECT * FROM read_csv('http://127.0.0.1:9/x.csv')",
        "SELECT * FROM read_csv('s3://bucket/x.csv')",
        "SELECT * FROM sniff_csv('/etc/passwd')",
    ] {
        assert!(
            exec.query(sql, &[], 10, None).await.is_err(),
            "{sql} must fail"
        );
    }
    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Two files whose names map to one table: neither answers for it, and the error names both.
#[tokio::test]
async fn files_that_map_to_one_table_serve_neither_and_name_each_other() {
    let dir = temp_dir("collide");
    fs::write(dir.join("a-b.csv"), "x\n1\n").expect("write a-b.csv");
    fs::write(dir.join("a_b.csv"), "y\n2\n").expect("write a_b.csv");
    fs::write(dir.join("c.csv"), "z\n3\n").expect("write c.csv");
    write_test_parquet(&dir.join("C.parquet"));
    fs::write(dir.join("d.csv"), "w\n4\n").expect("write d.csv");
    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");
    for table in ["a_b", "c"] {
        let sql = format!(r#"SELECT * FROM "{table}""#);
        assert!(
            exec.query(&sql, &[], 10, None).await.is_err(),
            "{table} must not be served"
        );
    }
    let errors = exec.table_errors();
    assert_eq!(
        errors.get("a_b").map(String::as_str),
        Some("files a-b.csv, a_b.csv all map to this table; rename all but one")
    );
    assert_eq!(
        errors.get("c").map(String::as_str),
        Some("files C.parquet, c.csv all map to this table; rename all but one")
    );
    assert!(!errors.contains_key("d"));
    let ok = exec
        .query(r#"SELECT w FROM "d""#, &[], 10, None)
        .await
        .expect("d is served");
    assert_eq!(ok.row_count, 1);
    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

/// Each DuckDB type is named the same with and without bind parameters, including structs
/// whose field names hold commas and spaces.
#[tokio::test]
async fn duckdb_names_every_type_the_same_with_and_without_parameters() {
    let cases = [
        ("b", "TRUE", "BOOLEAN"),
        ("i8", "1::TINYINT", "TINYINT"),
        ("i16", "1::SMALLINT", "SMALLINT"),
        ("i32", "1::INTEGER", "INTEGER"),
        ("i64", "1::BIGINT", "BIGINT"),
        ("u8", "1::UTINYINT", "UTINYINT"),
        ("u16", "1::USMALLINT", "USMALLINT"),
        ("u32", "1::UINTEGER", "UINTEGER"),
        ("u64", "1::UBIGINT", "UBIGINT"),
        ("hi", "1::HUGEINT", "HUGEINT"),
        ("uhi", "1::UHUGEINT", "UHUGEINT"),
        ("f4", "1.5::FLOAT", "FLOAT"),
        ("f8", "1.5::DOUBLE", "DOUBLE"),
        ("dec", "1.25::DECIMAL(10,2)", "DECIMAL(10,2)"),
        ("s", "'x'", "VARCHAR"),
        ("blob", "'\\xAA'::BLOB", "BLOB"),
        ("d", "DATE '2024-01-02'", "DATE"),
        ("t", "TIME '01:02:03'", "TIME"),
        ("ttz", "'01:02:03+05:30'::TIMETZ", "TIMETZ"),
        ("ts", "TIMESTAMP '2024-01-02 03:04:05'", "TIMESTAMP"),
        (
            "tstz",
            "TIMESTAMPTZ '2024-01-02 03:04:05+00'",
            "TIMESTAMPTZ",
        ),
        ("iv", "INTERVAL 3 DAY", "INTERVAL"),
        ("u", "'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::UUID", "UUID"),
        ("l", "[1,2]", "INTEGER[]"),
        ("al", "[1,2]::INTEGER[2]", "INTEGER[2]"),
        (
            "st",
            "{'a': 1, 'b': 'x'}",
            "STRUCT(\"a\" INTEGER, \"b\" VARCHAR)",
        ),
        (
            "qst",
            "{'a,b': 1, 'c d': 'x'}",
            "STRUCT(\"a,b\" INTEGER, \"c d\" VARCHAR)",
        ),
        ("m", "MAP {'k': 1}", "MAP(VARCHAR, INTEGER)"),
        ("e", "'x'::ENUM('x','y')", "ENUM"),
        (
            "mtz",
            "MAP {'k': TIMESTAMPTZ '2024-01-01 00:00:00+00'}",
            "MAP(VARCHAR, TIMESTAMPTZ)",
        ),
        (
            "ltz",
            "[TIMESTAMPTZ '2024-01-01 00:00:00+00']",
            "TIMESTAMPTZ[]",
        ),
        (
            "atz",
            "[TIMESTAMPTZ '2024-01-01 00:00:00+00']::TIMESTAMPTZ[1]",
            "TIMESTAMPTZ[1]",
        ),
        (
            "odd",
            "{'a\"b': 1, 'c(d': 2, 'e[f': 3}",
            "STRUCT(\"a\"\"b\" INTEGER, \"c(d\" INTEGER, \"e[f\" INTEGER)",
        ),
        (
            "inner",
            "{'t': '01:02:03+05:30'::TIMETZ, 'u': 'a0eebc99-9c0b-4ef8-bb6d-6bb9bd380a11'::UUID}",
            "STRUCT(\"t\" TIMETZ, \"u\" UUID)",
        ),
        ("le", "['x'::ENUM('x')]", "ENUM[]"),
    ];
    let dir = temp_dir("types");
    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");
    let select: Vec<String> = cases
        .iter()
        .map(|(name, expr, _)| format!("{expr} AS {name}"))
        .collect();
    let sql = format!("SELECT {}", select.join(", "));
    let plain = exec.query(&sql, &[], 10, None).await.expect("plain");
    let bound = exec
        .query(&format!("{sql} WHERE $1 = 1"), &[json!(1)], 10, None)
        .await
        .expect("with a parameter");
    for result in [&plain, &bound] {
        let got: Vec<(&str, &str)> = result
            .columns
            .iter()
            .map(|c| (c.name.as_str(), c.type_name.as_str()))
            .collect();
        let want: Vec<(&str, &str)> = cases.iter().map(|(name, _, ty)| (*name, *ty)).collect();
        assert_eq!(got, want);
    }
    assert_eq!(plain.rows, bound.rows);
    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

/// A TIMETZ value keeps its offset, whatever its sign and minutes, written `±HH:MM` as every
/// engine's time with zone is.
#[tokio::test]
async fn duckdb_time_with_zone_keeps_its_offset() {
    let dir = temp_dir("timetz");
    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");
    for (text, want) in [
        ("01:02:03+05:30", "01:02:03+05:30"),
        ("23:59:59.123456-08", "23:59:59.123456-08:00"),
        ("00:00:00+00", "00:00:00+00:00"),
        ("12:00:00+05:45", "12:00:00+05:45"),
        ("12:00:00-03:30", "12:00:00-03:30"),
        ("12:00:00+14", "12:00:00+14:00"),
        ("12:00:00-12", "12:00:00-12:00"),
        ("12:00:00-00:30", "12:00:00-00:30"),
        ("12:00:00+05:30:15", "12:00:00+05:30:15"),
    ] {
        let sql = format!("SELECT '{text}'::TIMETZ AS v");
        let got = exec.query(&sql, &[], 10, None).await.expect(text);
        assert_eq!(got.rows[0][0], json!(want), "{text}");
    }
    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

/// A forbidden word is a whole word: one joined to letters, digits or `_` is an identifier.
#[test]
fn a_forbidden_word_inside_an_identifier_passes_the_word_gate() {
    for sql in [
        "SELECT 1 AS my_set, 2 AS load2, 3 AS copy_count, 4 AS set_",
        "SELECT 1 AS _attach, 2 AS pragma9",
    ] {
        check_forbidden_statement(sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
    }
    for sql in [
        "SELECT 1; SET threads=1",
        "select 1 as x, (load)",
        "COPY(x)",
    ] {
        assert!(check_forbidden_statement(sql).is_err(), "{sql}");
    }
}

#[test]
fn a_forbidden_word_inside_a_string_literal_passes_the_word_gate() {
    for sql in [
        "SELECT 'load-test', 'it''s set', E'a\\' copy', $$create$$, $t$attach$t$",
        "SELECT 'a' AS x, e'install' AS y -- it's fine",
    ] {
        check_forbidden_statement(sql).unwrap_or_else(|err| panic!("{sql}: {err}"));
    }
}

/// A quote that opens no literal must not hide the words after it.
#[test]
fn a_quote_in_a_comment_or_identifier_does_not_hide_a_forbidden_word() {
    for sql in [
        "SELECT 1 -- it's\n; SET threads=1",
        "SELECT 1 /* ' */ ; SET threads=1 /* ' */",
        "SELECT 1 /* /* */ ' */ ; SET threads=1 --'",
        "SELECT \"'\"; SET threads=1; SELECT '",
        "SELECT a$$; SET threads=1; SELECT b$$",
        "SELECT name'\\'; SET threads=1; SELECT ''",
        "SELECT 'unterminated SET",
    ] {
        assert!(check_forbidden_statement(sql).is_err(), "{sql}");
    }
}

/// An empty memory limit or zero threads falls back to the defaults (512MB, 2 threads).
#[tokio::test]
async fn duckdb_options_left_empty_fall_back_to_the_defaults() {
    let dir = temp_dir("defaults");
    let path = dir.to_str().expect("utf8");
    for (options, memory, threads) in [
        (DuckdbOptions::default(), "512MB", 2),
        (
            DuckdbOptions {
                memory_limit: Some(String::new()),
                threads: Some(0),
            },
            "512MB",
            2,
        ),
        (
            DuckdbOptions {
                memory_limit: Some("256MB".into()),
                threads: Some(3),
            },
            "256MB",
            3,
        ),
    ] {
        let exec = open_duckdb(path, options).await.expect("open duckdb");
        let shown = format!("{exec:?}");
        assert!(
            shown.contains(&format!("memory_limit: \"{memory}\"")),
            "{shown}"
        );
        assert!(shown.contains(&format!("threads: {threads}")), "{shown}");
        exec.close().await;
    }
    let _ = fs::remove_dir_all(&dir);
}
