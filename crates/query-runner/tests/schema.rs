use parking_lot::Mutex;
use query_runner::BoxFuture;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use query_runner::run::{
    Column as RunColumn, DuckdbOptions, Executor, QueryResult, RowSink, RunError, StreamResult,
    open_duckdb, open_postgres,
};
use query_runner::schema::{
    Catalog, Column, Introspector, MAX_CATALOG_ROWS, SchemaError, Table, as_string,
};
use serde_json::{Value, json};

#[derive(Debug, Clone)]
struct RecordedCall {
    sql: String,
    args: Vec<Value>,
    max_rows: usize,
    timeout: Option<Duration>,
}

type QueryHandler = Box<dyn Fn(&str, &[Value]) -> QueryResult + Send + Sync>;

struct RecordingExecutor {
    calls: Mutex<Vec<RecordedCall>>,
    handler: Option<QueryHandler>,
    table_errors: BTreeMap<String, String>,
}

impl RecordingExecutor {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            handler: None,
            table_errors: BTreeMap::new(),
        }
    }

    fn with_handler(
        handler: impl Fn(&str, &[Value]) -> QueryResult + Send + Sync + 'static,
    ) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            handler: Some(Box::new(handler)),
            table_errors: BTreeMap::new(),
        }
    }

    fn with_table_errors(mut self, errors: BTreeMap<String, String>) -> Self {
        self.table_errors = errors;
        self
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().clone()
    }
}

impl Executor for RecordingExecutor {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
        Box::pin(async move {
            self.calls.lock().push(RecordedCall {
                sql: sql.to_owned(),
                args: args.to_vec(),
                max_rows,
                timeout,
            });
            if let Some(ref handler) = self.handler {
                return Ok(handler(sql, args));
            }
            Ok(QueryResult {
                columns: vec![RunColumn {
                    name: "c".into(),
                    type_name: "text".into(),
                }],
                rows: vec![vec![
                    json!("public"),
                    json!("orders"),
                    json!("id"),
                    json!("bigint"),
                    json!("NO"),
                ]],
                row_count: 1,
                truncated: false,
                bytes_scanned: 0,
            })
        })
    }

    fn stream<'a>(
        &'a self,
        _sql: &'a str,
        _args: &'a [Value],
        _max_rows: usize,
        _timeout: Option<Duration>,
        _sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move { Ok(StreamResult::default()) })
    }

    fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move { Ok(()) })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {})
    }

    fn table_errors(&self) -> BTreeMap<String, String> {
        self.table_errors.clone()
    }
}

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("qr-schema-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn as_string_converts_text_bytes_numbers_and_null() {
    assert_eq!(as_string(&Value::Null), "");
    assert_eq!(as_string(&json!("ok")), "ok");
    assert_eq!(as_string(&json!(b"ab".as_slice())), "ab");
    assert_eq!(as_string(&json!(3)), "");
    assert_eq!(as_string(&json!(true)), "");
    assert_eq!(as_string(&json!({"k": "v"})), "");
    assert_eq!(as_string(&json!([300])), "");
    assert_eq!(as_string(&json!(["a"])), "");
}

#[tokio::test]
async fn postgres_introspect_uses_array_parameter_and_builds_sorted_catalog() {
    let exec = RecordingExecutor::with_handler(|sql, _args| {
        if sql.contains("information_schema.tables") {
            QueryResult {
                columns: vec![],
                rows: vec![
                    vec![json!("public"), json!("users")],
                    vec![json!("public"), json!("orders")],
                ],
                row_count: 2,
                truncated: false,
                bytes_scanned: 0,
            }
        } else {
            QueryResult {
                columns: vec![],
                rows: vec![
                    vec![
                        json!("public"),
                        json!("orders"),
                        json!("id"),
                        json!("bigint"),
                        json!("NO"),
                    ],
                    vec![
                        json!("public"),
                        json!("orders"),
                        json!("note"),
                        json!("text"),
                        json!("YES"),
                    ],
                ],
                row_count: 2,
                truncated: false,
                bytes_scanned: 0,
            }
        }
    });

    let timeout = Some(Duration::from_secs(7));
    let catalog = Introspector::new(&exec, "postgresql")
        .introspect(&["public"], timeout)
        .await
        .expect("postgres introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema = ANY($1)\n  AND table_type = 'BASE TABLE'\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema = ANY($1)\nORDER BY table_schema, table_name, ordinal_position"
    );
    assert_eq!(calls[0].args, vec![json!(["public"])]);
    assert_eq!(calls[1].args, vec![json!(["public"])]);
    assert_eq!(calls[0].max_rows, MAX_CATALOG_ROWS);
    assert_eq!(calls[1].max_rows, MAX_CATALOG_ROWS);
    assert_eq!(calls[0].timeout, timeout);
    assert_eq!(calls[1].timeout, timeout);

    assert_eq!(
        catalog,
        Catalog {
            tables: vec![
                Table {
                    schema: "public".into(),
                    name: "orders".into(),
                    error: None,
                },
                Table {
                    schema: "public".into(),
                    name: "users".into(),
                    error: None,
                },
            ],
            columns: vec![
                Column {
                    schema: "public".into(),
                    table: "orders".into(),
                    name: "id".into(),
                    type_name: "bigint".into(),
                    nullable: false,
                },
                Column {
                    schema: "public".into(),
                    table: "orders".into(),
                    name: "note".into(),
                    type_name: "text".into(),
                    nullable: true,
                },
            ],
            errors: BTreeMap::new(),
        }
    );

    // Wire JSON shape omits empty `error` and empty `errors`.
    let encoded = serde_json::to_value(&catalog).expect("serialize catalog");
    assert_eq!(
        encoded,
        json!({
            "tables": [
                {"schema": "public", "name": "orders"},
                {"schema": "public", "name": "users"}
            ],
            "columns": [
                {"schema": "public", "table": "orders", "name": "id", "type": "bigint", "nullable": false},
                {"schema": "public", "table": "orders", "name": "note", "type": "text", "nullable": true}
            ]
        })
    );
}

#[tokio::test]
async fn empty_engine_defaults_to_postgres_and_empty_schemas_default_to_public() {
    let exec = RecordingExecutor::new();
    Introspector::new(&exec, "")
        .introspect(&[] as &[&str], None)
        .await
        .expect("empty engine introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert!(calls[0].sql.contains("= ANY($1)"));
    assert!(calls[1].sql.contains("= ANY($1)"));
    assert_eq!(calls[0].args, vec![json!(["public"])]);
    assert_eq!(calls[1].args, vec![json!(["public"])]);
}

#[tokio::test]
async fn mysql_introspect_uses_question_mark_in_clause() {
    let exec = RecordingExecutor::new();
    let catalog = Introspector::new(&exec, "mysql")
        .introspect(&["public", "app"], None)
        .await
        .expect("mysql introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (?, ?)\n  AND table_type = 'BASE TABLE'\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema IN (?, ?)\nORDER BY table_schema, table_name, ordinal_position"
    );
    assert_eq!(calls[0].args, vec![json!("public"), json!("app")]);
    assert_eq!(calls[1].args, vec![json!("public"), json!("app")]);
    assert_eq!(catalog.tables.len(), 1);
    assert_eq!(catalog.tables[0].name, "orders");
}

#[tokio::test]
async fn clickhouse_introspect_queries_system_tables_and_nullable_columns() {
    let exec = RecordingExecutor::with_handler(|sql, _args| {
        if sql.contains("system.tables") {
            QueryResult {
                columns: vec![],
                rows: vec![vec![json!("default"), json!("events")]],
                row_count: 1,
                truncated: false,
                bytes_scanned: 0,
            }
        } else {
            QueryResult {
                columns: vec![],
                rows: vec![
                    vec![
                        json!("default"),
                        json!("events"),
                        json!("id"),
                        json!("UInt64"),
                        json!("NO"),
                    ],
                    vec![
                        json!("default"),
                        json!("events"),
                        json!("note"),
                        json!("Nullable(String)"),
                        json!("YES"),
                    ],
                ],
                row_count: 2,
                truncated: false,
                bytes_scanned: 0,
            }
        }
    });

    let catalog = Introspector::new(&exec, "clickhouse")
        .introspect(&["default"], None)
        .await
        .expect("clickhouse introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT database, name\nFROM system.tables\nWHERE database IN (?)\n  AND is_temporary = 0\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT database, table, name, type, CASE WHEN type LIKE 'Nullable(%' THEN 'YES' ELSE 'NO' END\nFROM system.columns\nWHERE database IN (?)\nORDER BY database, table, position"
    );
    assert_eq!(calls[0].args, vec![json!("default")]);
    assert_eq!(calls[1].args, vec![json!("default")]);
    assert_eq!(catalog.tables.len(), 1);
    assert_eq!(catalog.tables[0].name, "events");
    assert_eq!(catalog.columns.len(), 2);
    assert!(!catalog.columns[0].nullable);
    assert!(catalog.columns[1].nullable);
}

#[tokio::test]
async fn sqlserver_introspect_uses_at_p_placeholders() {
    let exec = RecordingExecutor::new();
    let catalog = Introspector::new(&exec, "sqlserver")
        .introspect(&["dbo", "sales"], None)
        .await
        .expect("sqlserver introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT TABLE_SCHEMA, TABLE_NAME\nFROM INFORMATION_SCHEMA.TABLES\nWHERE TABLE_SCHEMA IN (@p1, @p2)\n  AND TABLE_TYPE = 'BASE TABLE'\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE, IS_NULLABLE\nFROM INFORMATION_SCHEMA.COLUMNS\nWHERE TABLE_SCHEMA IN (@p1, @p2)\nORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION"
    );
    assert_eq!(calls[0].args, vec![json!("dbo"), json!("sales")]);
    assert_eq!(calls[1].args, vec![json!("dbo"), json!("sales")]);
    assert_eq!(catalog.tables.len(), 1);
    assert_eq!(catalog.tables[0].name, "orders");
}

#[tokio::test]
async fn databricks_introspect_includes_managed_and_external_table_types() {
    let exec = RecordingExecutor::new();
    let catalog = Introspector::new(&exec, "databricks")
        .introspect(&["default"], None)
        .await
        .expect("databricks introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (?)\n  AND table_type IN ('BASE TABLE', 'MANAGED', 'EXTERNAL')\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema IN (?)\nORDER BY table_schema, table_name, ordinal_position"
    );
    assert_eq!(calls[0].args, vec![json!("default")]);
    assert_eq!(calls[1].args, vec![json!("default")]);
    assert_eq!(catalog.tables.len(), 1);
}

#[tokio::test]
async fn redshift_introspect_uses_dollar_placeholders_and_svv_columns() {
    let exec = RecordingExecutor::new();
    let catalog = Introspector::new(&exec, "redshift")
        .introspect(&["public", "analytics"], None)
        .await
        .expect("redshift introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN ($1, $2)\n  AND table_type = 'BASE TABLE'\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT schema_name, table_name, column_name, data_type, is_nullable\nFROM svv_columns\nWHERE schema_name IN ($1, $2)\nORDER BY schema_name, table_name, ordinal_position"
    );
    assert_eq!(calls[0].args, vec![json!("public"), json!("analytics")]);
    assert_eq!(calls[1].args, vec![json!("public"), json!("analytics")]);
    assert_eq!(catalog.tables.len(), 1);
}

#[tokio::test]
async fn snowflake_introspect_uses_question_mark_in_clause() {
    let exec = RecordingExecutor::new();
    let catalog = Introspector::new(&exec, "snowflake")
        .introspect(&["PUBLIC"], None)
        .await
        .expect("snowflake introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (?)\n  AND table_type = 'BASE TABLE'\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema IN (?)\nORDER BY table_schema, table_name, ordinal_position"
    );
    assert_eq!(calls[0].args, vec![json!("PUBLIC")]);
    assert_eq!(calls[1].args, vec![json!("PUBLIC")]);
    assert_eq!(catalog.tables.len(), 1);
}

#[tokio::test]
async fn bigquery_introspect_unions_dataset_information_schema_queries_and_strips_backticks() {
    let exec = RecordingExecutor::new();
    let catalog = Introspector::new(&exec, "bigquery")
        .introspect(&["ds1", "ds`2"], None)
        .await
        .expect("bigquery introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "SELECT table_schema, table_name FROM `ds1`.INFORMATION_SCHEMA.TABLES WHERE table_type = 'BASE TABLE'\nUNION ALL\nSELECT table_schema, table_name FROM `ds2`.INFORMATION_SCHEMA.TABLES WHERE table_type = 'BASE TABLE'\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "SELECT table_schema, table_name, column_name, data_type, is_nullable FROM `ds1`.INFORMATION_SCHEMA.COLUMNS\nUNION ALL\nSELECT table_schema, table_name, column_name, data_type, is_nullable FROM `ds2`.INFORMATION_SCHEMA.COLUMNS\nORDER BY table_schema, table_name, ordinal_position"
    );
    assert!(calls[0].args.is_empty());
    assert!(calls[1].args.is_empty());
    assert_eq!(catalog.tables.len(), 1);
}

#[tokio::test]
async fn unsupported_engine_returns_unsupported_engine_error() {
    let exec = RecordingExecutor::new();
    let err = Introspector::new(&exec, "unknown")
        .introspect(&["public"], None)
        .await
        .expect_err("expected unsupported engine error");

    assert!(matches!(
        err,
        SchemaError::UnsupportedEngine { ref engine } if engine == "unknown"
    ));
    assert_eq!(
        err.to_string(),
        "schema introspection is not implemented for this engine: \"unknown\""
    );
    assert!(exec.calls().is_empty());
}

#[tokio::test]
async fn duckdb_introspect_defaults_to_main_queries_views_and_merges_table_errors() {
    let mut table_errors = BTreeMap::new();
    table_errors.insert("broken".into(), "malformed CSV: line 2".into());
    let exec = RecordingExecutor::with_handler(|sql, _args| {
        if sql.contains("information_schema.tables") {
            QueryResult {
                columns: vec![],
                rows: vec![vec![json!("main"), json!("orders")]],
                row_count: 1,
                truncated: false,
                bytes_scanned: 0,
            }
        } else {
            QueryResult {
                columns: vec![],
                rows: vec![vec![
                    json!("main"),
                    json!("orders"),
                    json!("id"),
                    json!("BIGINT"),
                    json!("YES"),
                ]],
                row_count: 1,
                truncated: false,
                bytes_scanned: 0,
            }
        }
    })
    .with_table_errors(table_errors);

    let catalog = Introspector::new(&exec, "duckdb")
        .introspect(&[] as &[&str], None)
        .await
        .expect("duckdb introspect");

    let calls = exec.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[0].sql,
        "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (?)\n  AND table_type IN ('BASE TABLE', 'VIEW')\nORDER BY 1, 2"
    );
    assert_eq!(
        calls[1].sql,
        "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema IN (?)\nORDER BY table_schema, table_name, ordinal_position"
    );
    assert_eq!(calls[0].args, vec![json!("main")]);
    assert_eq!(calls[1].args, vec![json!("main")]);

    // Merged error table is sorted alongside healthy tables.
    assert_eq!(
        catalog.tables,
        vec![
            Table {
                schema: "main".into(),
                name: "broken".into(),
                error: Some("malformed CSV: line 2".into()),
            },
            Table {
                schema: "main".into(),
                name: "orders".into(),
                error: None,
            },
        ]
    );
    assert_eq!(
        catalog.errors.get("broken").map(String::as_str),
        Some("malformed CSV: line 2")
    );
}

#[tokio::test]
async fn live_duckdb_directory_introspects_tables_columns_and_broken_file_errors() {
    let dir = temp_dir("duckdb-live");
    fs::write(dir.join("orders.csv"), "id,amount\n1,42\n").expect("write orders.csv");
    fs::write(dir.join("bad.csv"), [0xFF, 0xFE, 0x00, 0x0A, 0x80]).expect("write bad.csv");

    let exec = open_duckdb(dir.to_str().expect("utf8"), DuckdbOptions::default())
        .await
        .expect("open duckdb");

    let catalog = Introspector::new(&exec, "duckdb")
        .introspect(&[] as &[&str], Some(Duration::from_secs(5)))
        .await
        .expect("live duckdb introspect");

    assert_eq!(catalog.tables.len(), 2);
    assert_eq!(catalog.tables[0].schema, "main");
    assert_eq!(catalog.tables[0].name, "bad");
    assert!(
        catalog.tables[0].error.is_some(),
        "expected malformed file error on bad table: {catalog:?}"
    );
    assert_eq!(catalog.tables[1].schema, "main");
    assert_eq!(catalog.tables[1].name, "orders");
    assert_eq!(catalog.tables[1].error, None);
    assert!(catalog.errors.contains_key("bad"));

    let order_cols: Vec<(&str, &str, bool)> = catalog
        .columns
        .iter()
        .filter(|c| c.schema == "main" && c.table == "orders")
        .map(|c| (c.name.as_str(), c.type_name.as_str(), c.nullable))
        .collect();
    assert_eq!(
        order_cols,
        vec![("id", "BIGINT", true), ("amount", "BIGINT", true)]
    );

    exec.close().await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn live_postgres_schema_introspects_tables_and_columns() {
    let Some(dsn) = crate::live_env::live_dsn("TEST_DATABASE_URL") else {
        return;
    };

    let exec = open_postgres(&dsn, 2).await.expect("open postgres");
    let schema_name = format!("qr_schema_live_{}", std::process::id());

    exec.query(
        &format!("DROP SCHEMA IF EXISTS {schema_name} CASCADE"),
        &[],
        10,
        Some(Duration::from_secs(5)),
    )
    .await
    .expect("drop prior schema");
    exec.query(
        &format!("CREATE SCHEMA {schema_name}"),
        &[],
        10,
        Some(Duration::from_secs(5)),
    )
    .await
    .expect("create schema");
    exec.query(
        &format!(
            "CREATE TABLE {schema_name}.orders (\
                id bigint NOT NULL, \
                note text NULL\
            )"
        ),
        &[],
        10,
        Some(Duration::from_secs(5)),
    )
    .await
    .expect("create orders");
    exec.query(
        &format!(
            "CREATE TABLE {schema_name}.accounts (\
                account_id integer NOT NULL\
            )"
        ),
        &[],
        10,
        Some(Duration::from_secs(5)),
    )
    .await
    .expect("create accounts");

    let catalog = Introspector::new(&exec, "postgresql")
        .introspect(&[schema_name.as_str()], Some(Duration::from_secs(5)))
        .await;

    let _ = exec
        .query(
            &format!("DROP SCHEMA IF EXISTS {schema_name} CASCADE"),
            &[],
            10,
            Some(Duration::from_secs(5)),
        )
        .await;
    exec.close().await;

    let catalog = catalog.expect("live postgres introspect");
    assert_eq!(
        catalog,
        Catalog {
            tables: vec![
                Table {
                    schema: schema_name.clone(),
                    name: "accounts".into(),
                    error: None,
                },
                Table {
                    schema: schema_name.clone(),
                    name: "orders".into(),
                    error: None,
                },
            ],
            columns: vec![
                Column {
                    schema: schema_name.clone(),
                    table: "accounts".into(),
                    name: "account_id".into(),
                    type_name: "integer".into(),
                    nullable: false,
                },
                Column {
                    schema: schema_name.clone(),
                    table: "orders".into(),
                    name: "id".into(),
                    type_name: "bigint".into(),
                    nullable: false,
                },
                Column {
                    schema: schema_name,
                    table: "orders".into(),
                    name: "note".into(),
                    type_name: "text".into(),
                    nullable: true,
                },
            ],
            errors: BTreeMap::new(),
        }
    );
}

#[tokio::test]
async fn query_errors_propagate_from_tables_and_columns_queries() {
    struct FailingExecutor {
        fail_on_call: usize,
        calls: Mutex<usize>,
    }

    impl Executor for FailingExecutor {
        fn query<'a>(
            &'a self,
            _sql: &'a str,
            _args: &'a [Value],
            _max_rows: usize,
            _timeout: Option<Duration>,
        ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
            Box::pin(async move {
                let mut count = self.calls.lock();
                *count += 1;
                if *count == self.fail_on_call {
                    return Err(RunError::Timeout);
                }
                Ok(QueryResult {
                    columns: vec![],
                    rows: vec![],
                    row_count: 0,
                    truncated: false,
                    bytes_scanned: 0,
                })
            })
        }

        fn stream<'a>(
            &'a self,
            _sql: &'a str,
            _args: &'a [Value],
            _max_rows: usize,
            _timeout: Option<Duration>,
            _sink: &'a mut dyn RowSink,
        ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
            Box::pin(async move { Ok(StreamResult::default()) })
        }

        fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
            Box::pin(async move { Ok(()) })
        }

        fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
            Box::pin(async move {})
        }
    }

    let fail_tables = FailingExecutor {
        fail_on_call: 1,
        calls: Mutex::new(0),
    };
    let err = Introspector::new(&fail_tables, "postgresql")
        .introspect(&["public"], None)
        .await
        .expect_err("tables error propagates");
    assert!(matches!(err, SchemaError::Query(RunError::Timeout)));
    assert_eq!(*fail_tables.calls.lock(), 1);

    let fail_columns = FailingExecutor {
        fail_on_call: 2,
        calls: Mutex::new(0),
    };
    let err = Introspector::new(&fail_columns, "postgresql")
        .introspect(&["public"], None)
        .await
        .expect_err("columns error propagates");
    assert!(matches!(err, SchemaError::Query(RunError::Timeout)));
    assert_eq!(*fail_columns.calls.lock(), 2);
}
