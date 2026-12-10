//! Row materialization with in-process cell byte capping.

use crate::BoxFuture;
use std::time::Duration;

use serde_json::Value;

use super::{
    Column, Executor, QueryResult, RowControl, RowSink, RunError, SinkError, StreamResult,
};

/// Cap on one materialized query result's estimated in-process cell bytes.
///
/// `max_rows` alone does not bound wide text cells; 8 MiB per active query keeps
/// four concurrent connections plus JSON encoding scratch inside a 512 MiB VM.
pub const MAX_MATERIALIZED_BYTES: usize = 8 << 20;

/// Initial row vector capacity reserved by [`Collector`].
///
/// Avoids pre-allocating up to `max_rows` (which can be 100k) on small answers.
const COLLECT_INITIAL_ROWS: usize = 64;

/// Conservative per-cell estimate for non-string, non-null values.
const ESTIMATED_SCALAR_BYTES: usize = 16;

/// Estimates the in-process byte size of a single cell.
pub fn cell_bytes(value: &Value) -> usize {
    match value {
        Value::Null => 0,
        Value::String(s) => s.len(),
        // WHY: numbers, bools, and structured values use a fixed floor to keep the cap conservative.
        Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            ESTIMATED_SCALAR_BYTES
        }
    }
}

/// Sums [`cell_bytes`] across every cell in `row`.
pub fn row_bytes(row: &[Value]) -> usize {
    row.iter().map(cell_bytes).sum()
}

/// [`RowSink`] that collects streamed rows into a [`QueryResult`], stopping as
/// truncated once materialized cell bytes reach [`MAX_MATERIALIZED_BYTES`].
#[derive(Debug, Default)]
pub struct Collector {
    columns: Vec<Column>,
    rows: Vec<Vec<Value>>,
    payload_bytes: usize,
}

impl Collector {
    /// Creates an empty collector with [`COLLECT_INITIAL_ROWS`] initial capacity.
    pub fn new() -> Self {
        Self {
            columns: Vec::new(),
            rows: Vec::with_capacity(COLLECT_INITIAL_ROWS),
            payload_bytes: 0,
        }
    }

    /// Combines the collected columns and rows with the completed [`StreamResult`].
    pub fn finish(self, stream: StreamResult) -> QueryResult {
        QueryResult {
            columns: self.columns,
            rows: self.rows,
            row_count: stream.row_count,
            truncated: stream.truncated,
            bytes_scanned: stream.bytes_scanned,
        }
    }
}

impl RowSink for Collector {
    fn columns<'a>(&'a mut self, columns: Vec<Column>) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            self.columns = columns;
            Ok(())
        })
    }

    fn row<'a>(&'a mut self, row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
        Box::pin(async move {
            if self.payload_bytes >= MAX_MATERIALIZED_BYTES {
                return Ok(RowControl::Stop);
            }
            self.payload_bytes = self.payload_bytes.saturating_add(row_bytes(&row));
            self.rows.push(row);
            Ok(RowControl::Continue)
        })
    }
}

/// Executes `executor.stream` into a [`Collector`] and returns the materialized [`QueryResult`].
pub async fn collect_query(
    executor: &(impl Executor + ?Sized),
    sql: &str,
    args: &[Value],
    max_rows: usize,
    timeout: Option<Duration>,
) -> Result<QueryResult, RunError> {
    let mut collector = Collector::new();
    let stream = executor
        .stream(sql, args, max_rows, timeout, &mut collector)
        .await?;
    Ok(collector.finish(stream))
}
