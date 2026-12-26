//! Warehouse query execution: the backend-agnostic [`Executor`] trait,
//! row collection with byte-cap enforcement, error classification, value
//! normalization, and the native Postgres / Redshift driver.

use crate::BoxFuture;
mod cell;
#[cfg(feature = "clickhouse")]
mod clickhouse;
mod collect;
mod duckdb;
mod error;
#[cfg(feature = "mysql")]
mod mysql;
mod postgres;
#[cfg(feature = "sidecar")]
mod sidecar;
#[cfg(feature = "sqlserver")]
mod sqlserver;
mod value;

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::egress::Mode;

#[cfg(feature = "clickhouse")]
pub use clickhouse::{
    ClickhouseDsnError, ClickhouseEndpoint, ClickhouseExecutor, ClickhouseProgressSum,
    classify_clickhouse_server_message, engine_reports_bytes_scanned, open_clickhouse,
    parse_progress_read_bytes, translate_clickhouse_dsn,
};
pub use collect::{Collector, MAX_MATERIALIZED_BYTES, cell_bytes, collect_query, row_bytes};
pub use duckdb::{
    DuckdbExecutor, DuckdbOptions, check_forbidden_statement, load_error_class, open_duckdb,
    table_name_for,
};
pub use error::{
    RunError, SinkError, classify_driver_error, classify_sqlstate, is_statement_sqlstate,
    redact_secrets,
};
#[cfg(feature = "mysql")]
pub use mysql::{MysqlExecutor, classify_mysql_server_error, open_mysql};
pub use postgres::{
    PostgresExecutor, inline_simple_query_args, open_postgres, open_postgres_with_mode,
    open_redshift,
};
#[cfg(feature = "sidecar")]
pub use sidecar::{
    DEFAULT_SIDECAR_BIN, SIDECAR_BIN_ENV, SIDECAR_ENV_ALLOWLIST, SidecarConfig, SidecarExecutor,
    SidecarSpawner, SpawnedSidecar, is_sidecar_engine, open_sidecar,
};
#[cfg(feature = "sqlserver")]
pub use sqlserver::{
    ParsedSqlServerDsn, SqlServerCell, SqlServerColumnDesc, SqlServerEncryption, SqlServerExecutor,
    SqlServerParam, SqlServerRowSet, SqlServerSession, SqlServerSessionError,
    classify_sqlserver_error_code, classify_sqlserver_session_error, encode_sqlserver_cell,
    json_arg_to_sqlserver, open_sqlserver, parse_sqlserver_dsn,
};
pub use value::{
    decode_pg_binary, decode_pg_text, encode_bytes_cell, format_utc_timestamp, is_binary_type,
    normalize_sql_bytes, type_name_for_oid,
};

/// One result-set column descriptor returned to callers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub type_name: String,
}

/// Materialized result returned by [`Executor::query`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
    pub row_count: usize,
    pub truncated: bool,
    /// Bytes the warehouse reported scanning. Zero means not reported.
    pub bytes_scanned: i64,
}

/// Summary returned by [`Executor::stream`] after streaming completes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamResult {
    pub row_count: usize,
    pub truncated: bool,
    /// Bytes the warehouse reported scanning. Zero means not reported.
    pub bytes_scanned: i64,
}

/// Action returned by [`RowSink::row`] to continue or stop streaming early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowControl {
    /// Continue reading rows from the warehouse.
    Continue,
    /// Stop reading early and mark the stream as truncated.
    Stop,
}

/// Receives a streamed result: [`columns`](Self::columns) once, then each row in order.
pub trait RowSink: Send {
    /// Called once with the result schema before any row is delivered.
    fn columns<'a>(&'a mut self, columns: Vec<Column>) -> BoxFuture<'a, Result<(), SinkError>>;

    /// Called once per row. Returning [`RowControl::Stop`] ends the stream as truncated.
    fn row<'a>(&'a mut self, row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>>;
}

/// One open warehouse connection pool or session.
///
/// Object-safe so higher layers dispatch across backends through `dyn Executor`.
pub trait Executor: Send + Sync {
    /// Executes `sql` with `args` and returns at most `max_rows` rows, stopping
    /// earlier if materialized cell bytes reach [`MAX_MATERIALIZED_BYTES`].
    fn query<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>>;

    /// Streams columns and up to `max_rows` rows into `sink` without holding all
    /// rows in memory. An error before `columns` reaches `sink` is returned and
    /// `sink` receives nothing.
    fn stream<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
        sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>>;

    /// Verifies that the warehouse is reachable.
    fn ping<'a>(&'a self, timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>>;

    /// Releases pooled resources held by this executor.
    fn close<'a>(&'a self) -> BoxFuture<'a, ()>;

    /// Reloads dynamic warehouse metadata or file views without closing the executor.
    fn reload<'a>(&'a self) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move { Ok(()) })
    }

    /// Returns per-table load errors reported by file-backed warehouses.
    fn table_errors(&self) -> BTreeMap<String, String> {
        BTreeMap::new()
    }
}

/// Opens a warehouse executor for `engine`, enforcing `mode` on outbound dials.
///
/// Empty `engine` and `"postgresql"` open the Postgres extended-protocol pool.
/// `"redshift"` opens the Postgres simple-query-protocol pool with client-side
/// parameter inlining. `"duckdb"` opens a locked-down file warehouse over `dsn`.
/// `max_conns == 0` leaves the pool at its default size.
pub async fn open_backend(
    engine: &str,
    dsn: &str,
    max_conns: usize,
    mode: Mode,
) -> Result<Box<dyn Executor>, RunError> {
    match engine {
        "" | "postgresql" => {
            let exec = open_postgres_with_mode(dsn, max_conns, mode).await?;
            Ok(Box::new(exec))
        }
        "redshift" => {
            let exec = open_redshift(dsn, max_conns, mode).await?;
            Ok(Box::new(exec))
        }
        "duckdb" => {
            let exec = open_duckdb(dsn, DuckdbOptions::default()).await?;
            Ok(Box::new(exec))
        }
        #[cfg(feature = "mysql")]
        "mysql" => {
            let exec = open_mysql(dsn, max_conns, mode).await?;
            Ok(Box::new(exec))
        }
        #[cfg(feature = "clickhouse")]
        "clickhouse" => {
            let exec = open_clickhouse(dsn, max_conns, mode).await?;
            Ok(Box::new(exec))
        }
        #[cfg(feature = "sqlserver")]
        "sqlserver" => {
            let exec = open_sqlserver(dsn, max_conns, mode).await?;
            Ok(Box::new(exec))
        }
        #[cfg(feature = "sidecar")]
        "snowflake" | "bigquery" | "databricks" => {
            let exec = open_sidecar(engine, dsn, max_conns, mode)?;
            Ok(Box::new(exec))
        }
        other => Err(RunError::Unreachable {
            detail: Some(format!("unsupported engine {other:?}")),
        }),
    }
}

#[cfg(any(feature = "mysql", feature = "clickhouse", feature = "sqlserver"))]
pub(crate) fn split_host_port(input: &str, default_port: u16) -> Result<(String, u16), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("missing host".into());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "unterminated ipv6 literal".to_owned())?;
        if host.is_empty() {
            return Err("empty ipv6 host".into());
        }
        if after.is_empty() {
            return Ok((host.to_owned(), default_port));
        }
        let port_str = after
            .strip_prefix(':')
            .ok_or_else(|| "invalid port separator after ipv6 host".to_owned())?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port number".to_owned())?;
        return Ok((host.to_owned(), port));
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() {
            return Err("empty host".into());
        }
        let port: u16 = port_str
            .parse()
            .map_err(|_| "invalid port number".to_owned())?;
        return Ok((host.to_owned(), port));
    }
    Ok((trimmed.to_owned(), default_port))
}

#[cfg(any(feature = "mysql", feature = "clickhouse", feature = "sqlserver"))]
pub(crate) fn parse_short_duration(raw: &str) -> Option<Duration> {
    let trimmed = raw.trim();
    if let Some(ms) = trimmed.strip_suffix("ms") {
        return ms.parse::<u64>().ok().map(Duration::from_millis);
    }
    if let Some(s) = trimmed.strip_suffix('s') {
        return s.parse::<u64>().ok().map(Duration::from_secs);
    }
    if let Some(m) = trimmed.strip_suffix('m') {
        return m
            .parse::<u64>()
            .ok()
            .map(|mins| Duration::from_secs(mins.saturating_mul(60)));
    }
    trimmed.parse::<u64>().ok().map(Duration::from_secs)
}

#[cfg(any(
    feature = "mysql",
    feature = "clickhouse",
    feature = "sqlserver",
    feature = "sidecar"
))]
pub(crate) fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte) = u8::from_str_radix(hex_str, 16)
        {
            out.push(byte);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}
