//! Warehouse schema introspection over [`crate::run::Executor`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::run::{Executor, RunError};

/// Maximum rows requested per catalog query.
pub const MAX_CATALOG_ROWS: usize = 100_000;

/// One table or view discovered during schema introspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One column discovered during schema introspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    pub schema: String,
    pub table: String,
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub nullable: bool,
}

/// Discovered warehouse catalog returned by [`Introspector::introspect`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Catalog {
    pub tables: Vec<Table>,
    pub columns: Vec<Column>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub errors: BTreeMap<String, String>,
}

/// Failure returned by schema introspection.
#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    /// This warehouse engine does not have a schema introspection query.
    #[error("schema introspection is not implemented for this engine: {engine:?}")]
    UnsupportedEngine { engine: String },

    /// An underlying catalog query failed.
    #[error(transparent)]
    Query(#[from] RunError),
}

/// Reads `information_schema` or engine-native catalog views through an [`Executor`].
///
/// Does not own or close the executor.
pub struct Introspector<'a> {
    executor: &'a dyn Executor,
    engine: &'a str,
}

impl<'a> Introspector<'a> {
    /// Creates an introspector for `engine` backed by `executor`.
    /// An empty `engine` defaults to `"postgresql"`.
    pub fn new(executor: &'a dyn Executor, engine: &'a str) -> Self {
        Self { executor, engine }
    }

    /// Introspects `schemas` and returns the discovered [`Catalog`].
    ///
    /// When `schemas` is empty, defaults to `["main"]` for DuckDB and `["public"]`
    /// for all other engines.
    pub async fn introspect<S: AsRef<str>>(
        &self,
        schemas: &[S],
        timeout: Option<Duration>,
    ) -> Result<Catalog, SchemaError> {
        let owned_schemas: Vec<&str> = if schemas.is_empty() {
            if self.engine == "duckdb" {
                vec!["main"]
            } else {
                vec!["public"]
            }
        } else {
            schemas.iter().map(AsRef::as_ref).collect()
        };

        let engine = if self.engine.is_empty() {
            "postgresql"
        } else {
            self.engine
        };

        let plan = query_plan_for(engine).ok_or_else(|| SchemaError::UnsupportedEngine {
            engine: self.engine.to_owned(),
        })?;

        let (tables_sql, columns_sql, args) = match plan {
            QueryPlan::ArrayParam {
                tables_sql,
                columns_sql,
            } => {
                // WHY: Postgres accepts the schema list directly as a single array
                // parameter via `= ANY($1)` rather than expanding IN placeholders.
                let schema_array = Value::Array(
                    owned_schemas
                        .iter()
                        .map(|s| Value::String((*s).to_owned()))
                        .collect(),
                );
                (
                    tables_sql.to_owned(),
                    columns_sql.to_owned(),
                    vec![schema_array],
                )
            }
            QueryPlan::InClause {
                tables_sql,
                columns_sql,
                placeholder,
            } => {
                let (placeholders, args) = build_in_clause(&owned_schemas, placeholder);
                (
                    tables_sql.replace("%s", &placeholders),
                    columns_sql.replace("%s", &placeholders),
                    args,
                )
            }
            QueryPlan::BigQuery => {
                let (tables_sql, columns_sql) = build_bigquery_queries(&owned_schemas);
                return self
                    .query_catalog(&tables_sql, &columns_sql, &[], timeout)
                    .await;
            }
        };

        let mut catalog = self
            .query_catalog(&tables_sql, &columns_sql, &args, timeout)
            .await?;

        let table_errors = self.executor.table_errors();
        if !table_errors.is_empty() {
            let default_schema = owned_schemas[0];
            for (table_name, error_message) in table_errors {
                catalog.tables.push(Table {
                    schema: default_schema.to_owned(),
                    name: table_name.clone(),
                    error: (!error_message.is_empty()).then(|| error_message.clone()),
                });
                catalog.errors.insert(table_name, error_message);
            }
            catalog
                .tables
                .sort_by(|a, b| a.schema.cmp(&b.schema).then_with(|| a.name.cmp(&b.name)));
        }

        Ok(catalog)
    }

    async fn query_catalog(
        &self,
        tables_sql: &str,
        columns_sql: &str,
        args: &[Value],
        timeout: Option<Duration>,
    ) -> Result<Catalog, SchemaError> {
        let tables = self
            .executor
            .query(tables_sql, args, MAX_CATALOG_ROWS, timeout)
            .await?;
        let columns = self
            .executor
            .query(columns_sql, args, MAX_CATALOG_ROWS, timeout)
            .await?;
        Ok(catalog_from(&tables.rows, &columns.rows))
    }
}

/// Extracts a string value from a warehouse result cell.
///
/// Strings pass through unchanged, byte arrays (JSON arrays of `0..=255`
/// integers) decode as UTF-8, and all other values (null, numbers, booleans,
/// objects) yield an empty string.
pub fn as_string(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => {
            let mut bytes = Vec::with_capacity(items.len());
            for item in items {
                let Some(byte) = item.as_u64().and_then(|n| u8::try_from(n).ok()) else {
                    return String::new();
                };
                bytes.push(byte);
            }
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => String::new(),
    }
}

#[derive(Clone, Copy)]
enum Placeholder {
    Question,
    Dollar,
    AtParam,
}

impl Placeholder {
    fn write_to(self, index: usize, out: &mut String) {
        match self {
            Self::Question => out.push('?'),
            Self::Dollar => {
                let _ = write!(out, "${}", index + 1);
            }
            Self::AtParam => {
                let _ = write!(out, "@p{}", index + 1);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum QueryPlan {
    ArrayParam {
        tables_sql: &'static str,
        columns_sql: &'static str,
    },
    InClause {
        tables_sql: &'static str,
        columns_sql: &'static str,
        placeholder: Placeholder,
    },
    BigQuery,
}

const POSTGRES_TABLES_SQL: &str = "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema = ANY($1)\n  AND table_type = 'BASE TABLE'\nORDER BY 1, 2";
const POSTGRES_COLUMNS_SQL: &str = "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema = ANY($1)\nORDER BY table_schema, table_name, ordinal_position";

const STANDARD_TABLES_SQL: &str = "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (%s)\n  AND table_type = 'BASE TABLE'\nORDER BY 1, 2";
const STANDARD_COLUMNS_SQL: &str = "\nSELECT table_schema, table_name, column_name, data_type, is_nullable\nFROM information_schema.columns\nWHERE table_schema IN (%s)\nORDER BY table_schema, table_name, ordinal_position";

const CLICKHOUSE_TABLES_SQL: &str = "\nSELECT database, name\nFROM system.tables\nWHERE database IN (%s)\n  AND is_temporary = 0\nORDER BY 1, 2";
const CLICKHOUSE_COLUMNS_SQL: &str = "\nSELECT database, table, name, type, CASE WHEN type LIKE 'Nullable(%' THEN 'YES' ELSE 'NO' END\nFROM system.columns\nWHERE database IN (%s)\nORDER BY database, table, position";

const SQLSERVER_TABLES_SQL: &str = "\nSELECT TABLE_SCHEMA, TABLE_NAME\nFROM INFORMATION_SCHEMA.TABLES\nWHERE TABLE_SCHEMA IN (%s)\n  AND TABLE_TYPE = 'BASE TABLE'\nORDER BY 1, 2";
const SQLSERVER_COLUMNS_SQL: &str = "\nSELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, DATA_TYPE, IS_NULLABLE\nFROM INFORMATION_SCHEMA.COLUMNS\nWHERE TABLE_SCHEMA IN (%s)\nORDER BY TABLE_SCHEMA, TABLE_NAME, ORDINAL_POSITION";

const DATABRICKS_TABLES_SQL: &str = "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (%s)\n  AND table_type IN ('BASE TABLE', 'MANAGED', 'EXTERNAL')\nORDER BY 1, 2";

const REDSHIFT_COLUMNS_SQL: &str = "\nSELECT schema_name, table_name, column_name, data_type, is_nullable\nFROM svv_columns\nWHERE schema_name IN (%s)\nORDER BY schema_name, table_name, ordinal_position";

const DUCKDB_TABLES_SQL: &str = "\nSELECT table_schema, table_name\nFROM information_schema.tables\nWHERE table_schema IN (%s)\n  AND table_type IN ('BASE TABLE', 'VIEW')\nORDER BY 1, 2";

fn query_plan_for(engine: &str) -> Option<QueryPlan> {
    match engine {
        "postgresql" => Some(QueryPlan::ArrayParam {
            tables_sql: POSTGRES_TABLES_SQL,
            columns_sql: POSTGRES_COLUMNS_SQL,
        }),
        "mysql" | "snowflake" => Some(QueryPlan::InClause {
            tables_sql: STANDARD_TABLES_SQL,
            columns_sql: STANDARD_COLUMNS_SQL,
            placeholder: Placeholder::Question,
        }),
        "clickhouse" => Some(QueryPlan::InClause {
            tables_sql: CLICKHOUSE_TABLES_SQL,
            columns_sql: CLICKHOUSE_COLUMNS_SQL,
            placeholder: Placeholder::Question,
        }),
        "sqlserver" => Some(QueryPlan::InClause {
            tables_sql: SQLSERVER_TABLES_SQL,
            columns_sql: SQLSERVER_COLUMNS_SQL,
            placeholder: Placeholder::AtParam,
        }),
        "databricks" => Some(QueryPlan::InClause {
            tables_sql: DATABRICKS_TABLES_SQL,
            columns_sql: STANDARD_COLUMNS_SQL,
            placeholder: Placeholder::Question,
        }),
        "redshift" => Some(QueryPlan::InClause {
            tables_sql: STANDARD_TABLES_SQL,
            columns_sql: REDSHIFT_COLUMNS_SQL,
            placeholder: Placeholder::Dollar,
        }),
        "duckdb" => Some(QueryPlan::InClause {
            tables_sql: DUCKDB_TABLES_SQL,
            columns_sql: STANDARD_COLUMNS_SQL,
            placeholder: Placeholder::Question,
        }),
        "bigquery" => Some(QueryPlan::BigQuery),
        _ => None,
    }
}

fn build_in_clause(schemas: &[&str], placeholder: Placeholder) -> (String, Vec<Value>) {
    let mut clause = String::new();
    let mut args = Vec::with_capacity(schemas.len());
    for (index, schema) in schemas.iter().enumerate() {
        if index > 0 {
            clause.push_str(", ");
        }
        placeholder.write_to(index, &mut clause);
        args.push(Value::String((*schema).to_owned()));
    }
    (clause, args)
}

fn build_bigquery_queries(schemas: &[&str]) -> (String, String) {
    let mut table_queries = Vec::with_capacity(schemas.len());
    let mut column_queries = Vec::with_capacity(schemas.len());
    for schema in schemas {
        let clean = schema.replace('`', "");
        table_queries.push(format!(
            "SELECT table_schema, table_name FROM `{clean}`.INFORMATION_SCHEMA.TABLES WHERE table_type = 'BASE TABLE'"
        ));
        column_queries.push(format!(
            "SELECT table_schema, table_name, column_name, data_type, is_nullable FROM `{clean}`.INFORMATION_SCHEMA.COLUMNS"
        ));
    }
    let tables_sql = format!("{}\nORDER BY 1, 2", table_queries.join("\nUNION ALL\n"));
    let columns_sql = format!(
        "{}\nORDER BY table_schema, table_name, ordinal_position",
        column_queries.join("\nUNION ALL\n")
    );
    (tables_sql, columns_sql)
}

fn catalog_from(table_rows: &[Vec<Value>], column_rows: &[Vec<Value>]) -> Catalog {
    let mut tables = Vec::with_capacity(table_rows.len());
    for row in table_rows {
        tables.push(Table {
            schema: row.first().map(as_string).unwrap_or_default(),
            name: row.get(1).map(as_string).unwrap_or_default(),
            error: None,
        });
    }
    tables.sort_by(|a, b| a.schema.cmp(&b.schema).then_with(|| a.name.cmp(&b.name)));

    let mut columns = Vec::with_capacity(column_rows.len());
    for row in column_rows {
        columns.push(Column {
            schema: row.first().map(as_string).unwrap_or_default(),
            table: row.get(1).map(as_string).unwrap_or_default(),
            name: row.get(2).map(as_string).unwrap_or_default(),
            type_name: row.get(3).map(as_string).unwrap_or_default(),
            nullable: row.get(4).is_some_and(|cell| as_string(cell) == "YES"),
        });
    }

    Catalog {
        tables,
        columns,
        errors: BTreeMap::new(),
    }
}
