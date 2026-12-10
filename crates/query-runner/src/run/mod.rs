//! Warehouse query execution: the backend-agnostic [`Executor`] trait,
//! row collection with byte-cap enforcement, error classification, value
//! normalization, and the native Postgres / Redshift driver.

use crate::BoxFuture;
mod cell;
mod collect;
mod error;
mod postgres;
mod value;

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::egress::Mode;

pub use collect::{Collector, MAX_MATERIALIZED_BYTES, cell_bytes, collect_query, row_bytes};
pub use error::{
    RunError, SinkError, classify_driver_error, classify_sqlstate, is_statement_sqlstate,
    redact_secrets,
};
pub use postgres::{
    PostgresExecutor, inline_simple_query_args, open_postgres, open_postgres_with_mode,
    open_redshift,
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
/// parameter inlining.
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
        other => Err(RunError::Unreachable {
            detail: Some(format!("unsupported engine {other:?}")),
        }),
    }
}
