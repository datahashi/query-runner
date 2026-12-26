//! Locked-down in-memory DuckDB file warehouse executor.
//!
//! Serves `.csv` and `.parquet` files from a single directory as lazily evaluated
//! SQL views, applies DuckDB security and resource lockdown before any user SQL
//! runs, refuses forbidden keywords before execution, and streams decoded JSON
//! rows through `tokio::task::spawn_blocking`.

use crate::BoxFuture;
mod decode;
mod types;
mod words;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use duckdb::{Connection, InterruptHandle, params_from_iter};
use parking_lot::Mutex;
use serde_json::Value;
use tokio::sync::mpsc;

use crate::run::{
    Column, Executor, QueryResult, RowControl, RowSink, RunError, StreamResult, collect_query,
};

use decode::decode_arrow_cell;
use types::{build_column_metas, describe_columns, wrap_timetz_projection};
use words::without_literals;

/// Environment variable providing the root directory for relative DuckDB DSNs.
const FILES_ROOT_ENV: &str = "QUERY_RUNNER_FILES_ROOT";

/// Default DuckDB memory limit when none is configured.
const DEFAULT_MEMORY_LIMIT: &str = "512MB";

/// Default DuckDB thread cap when none is configured or zero.
const DEFAULT_THREADS: usize = 2;

/// Bounded channel capacity for streaming rows from the blocking DuckDB thread.
const STREAM_CHANNEL_CAPACITY: usize = 64;

/// Statement keywords refused on DuckDB warehouses before execution.
const FORBIDDEN_KEYWORDS: &[&str] = &[
    "INSTALL", "LOAD", "ATTACH", "COPY", "PRAGMA", "SET", "CREATE",
];

/// DuckDB error message prefixes that indicate a statement fault (`query_failed`)
/// rather than an unreachable warehouse.
const QUERY_FAULT_PREFIXES: &[(&str, &str)] = &[
    ("Out of Range Error", "out of range"),
    ("Conversion Error", "conversion"),
    ("Unknown Type Error", "unknown type"),
    ("Decimal Error", "decimal"),
    ("Mismatch Type Error", "type mismatch"),
    ("Divide by Zero Error", "division by zero"),
    ("Invalid Type Error", "invalid type"),
    ("Not implemented Error", "not implemented"),
    ("Expression Error", "expression"),
    ("Catalog Error", "catalog"),
    ("Parser Error", "parser"),
    ("Syntax Error", "syntax"),
    ("Binder Error", "binder"),
    ("Constraint Error", "constraint"),
    ("Invalid Input Error", "invalid input"),
    ("Parameter Not Resolved Error", "parameter not resolved"),
    ("Parameter Not Allowed Error", "parameter not allowed"),
    ("Permission Error", "permission"),
];

/// Lockdown limits applied to an embedded DuckDB warehouse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DuckdbOptions {
    /// Memory cap string passed to DuckDB (for example `"512MB"`). Defaults to `"512MB"`.
    pub memory_limit: Option<String>,
    /// Worker thread cap. Defaults to `2` when `None` or zero.
    pub threads: Option<usize>,
}

/// Derives a SQL view name from a file name.
///
/// The base name (without its final extension) is lower-cased, contiguous runs
/// of characters outside `[a-z0-9]` become a single `_`, and a leading ASCII
/// digit gets a `t_` prefix.
pub fn table_name_for(filename: &str) -> String {
    let base = file_basename(filename);
    let stem = strip_last_extension(base);
    let lower = stem.to_lowercase();

    let mut out = String::with_capacity(lower.len());
    let mut in_sep = false;
    for ch in lower.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            out.push(ch);
            in_sep = false;
        } else if !in_sep {
            out.push('_');
            in_sep = true;
        }
    }

    if out.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        format!("t_{out}")
    } else {
        out
    }
}

fn file_basename(filename: &str) -> &str {
    let trimmed = filename.trim_end_matches('/');
    match trimmed.rfind('/') {
        Some(idx) => &trimmed[idx + 1..],
        None => trimmed,
    }
}

fn strip_last_extension(base: &str) -> &str {
    match base.rfind('.') {
        Some(idx) => &base[..idx],
        None => base,
    }
}

/// Checks whether `sql` contains a keyword forbidden on DuckDB warehouses.
///
/// Words are split on any character other than an ASCII letter, digit, or
/// underscore, comments included. String literals are data and are not read.
pub fn check_forbidden_statement(sql: &str) -> Result<(), RunError> {
    let upper = without_literals(sql).to_uppercase();
    for word in upper.split(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')) {
        if FORBIDDEN_KEYWORDS.contains(&word) {
            return Err(RunError::query_failed(
                "forbidden statement",
                format!("forbidden statement: {word} is not permitted on duckdb backend"),
            ));
        }
    }
    Ok(())
}

/// Classifies a DuckDB driver error message into [`RunError`].
pub fn classify_duckdb_error(message: &str) -> RunError {
    if message.contains("context deadline exceeded")
        || message.contains("INTERRUPT")
        || message.contains("Out of Memory")
    {
        return RunError::Timeout;
    }
    for &(prefix, class) in QUERY_FAULT_PREFIXES {
        if message.contains(prefix) {
            return RunError::query_failed(class, message);
        }
    }
    RunError::Unreachable {
        detail: Some(message.to_owned()),
    }
}

/// The part of a table's load error that a caller may see: a fixed phrase, never the message,
/// which quotes server paths and file contents.
pub fn load_error_class(message: &str) -> &'static str {
    if message.contains(DUPLICATE_TABLE) {
        return "duplicate table name";
    }
    QUERY_FAULT_PREFIXES
        .iter()
        .find(|(prefix, _)| message.starts_with(prefix))
        .map_or("load error", |&(_, class)| class)
}

/// How the load error for two files that share a table name reads.
const DUPLICATE_TABLE: &str = "all map to this table";

struct DuckdbInner {
    pub(super) conn: Option<Connection>,
    table_errors: BTreeMap<String, String>,
}

struct DuckdbState {
    dir: PathBuf,
    memory_limit: String,
    threads: usize,
    inner: Mutex<DuckdbInner>,
}

/// Embedded DuckDB executor serving `.csv` and `.parquet` files from one directory.
pub struct DuckdbExecutor {
    state: Arc<DuckdbState>,
}

impl std::fmt::Debug for DuckdbExecutor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DuckdbExecutor")
            .field("dir", &self.state.dir)
            .field("memory_limit", &self.state.memory_limit)
            .field("threads", &self.state.threads)
            .finish_non_exhaustive()
    }
}

impl DuckdbExecutor {
    /// Rebuilds the in-memory database from the current directory contents and
    /// swaps it in atomically for subsequent queries.
    pub async fn reload(&self) -> Result<(), RunError> {
        let dir = self.state.dir.clone();
        let mem = self.state.memory_limit.clone();
        let threads = self.state.threads;

        let (new_conn, new_errors) =
            tokio::task::spawn_blocking(move || build_database(&dir, &mem, threads))
                .await
                .map_err(|err| RunError::Unreachable {
                    detail: Some(format!("duckdb reload task failed: {err}")),
                })??;

        let old_conn = {
            let mut guard = self.state.inner.lock();
            let prev = guard.conn.replace(new_conn);
            guard.table_errors = new_errors;
            prev
        };

        if let Some(conn) = old_conn {
            let _ = tokio::task::spawn_blocking(move || drop(conn)).await;
        }
        Ok(())
    }

    /// Returns a snapshot of per-table view load errors from the latest open or reload.
    pub fn table_errors(&self) -> BTreeMap<String, String> {
        let guard = self.state.inner.lock();
        guard.table_errors.clone()
    }

    fn clone_connection(&self) -> Result<Connection, RunError> {
        let guard = self.state.inner.lock();
        let Some(conn) = guard.conn.as_ref() else {
            return Err(RunError::Unreachable {
                detail: Some("duckdb executor is closed".into()),
            });
        };
        conn.try_clone().map_err(|err| RunError::Unreachable {
            detail: Some(format!("clone duckdb connection: {err}")),
        })
    }
}

impl Executor for DuckdbExecutor {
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
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
        sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move {
            check_forbidden_statement(sql)?;
            let conn = self.clone_connection()?;
            let interrupt = conn.interrupt_handle();
            let mut drop_guard = InterruptOnDrop::new(Arc::clone(&interrupt));

            let timed_out = Arc::new(AtomicBool::new(false));
            let timer_task = timeout.map(|dur| {
                let interrupt = Arc::clone(&interrupt);
                let timed_out = Arc::clone(&timed_out);
                AbortOnDrop(tokio::spawn(async move {
                    tokio::time::sleep(dur).await;
                    timed_out.store(true, Ordering::SeqCst);
                    interrupt.interrupt();
                }))
            });

            let sql_owned = sql.to_owned();
            let args_owned = args.to_vec();
            let row_cap = max_rows.max(1);
            let (tx, mut rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);

            let worker = tokio::task::spawn_blocking(move || {
                let res = run_duckdb_stream(&conn, &sql_owned, &args_owned, row_cap, &tx);
                let _ = tx.blocking_send(StreamEvent::Done(res));
            });

            let mut out = StreamResult::default();
            let mut sink_err: Option<RunError> = None;
            let mut worker_result: Option<Result<bool, RunError>> = None;

            while let Some(event) = rx.recv().await {
                match event {
                    StreamEvent::Columns(cols) => {
                        if let Err(err) = sink.columns(cols).await {
                            sink_err = Some(RunError::Sink(err));
                            break;
                        }
                    }
                    StreamEvent::Row(row) => match sink.row(row).await {
                        Ok(RowControl::Continue) => {
                            out.row_count += 1;
                        }
                        Ok(RowControl::Stop) => {
                            out.truncated = true;
                            break;
                        }
                        Err(err) => {
                            sink_err = Some(RunError::Sink(err));
                            break;
                        }
                    },
                    StreamEvent::Done(res) => {
                        worker_result = Some(res);
                        break;
                    }
                }
            }

            // WHY: Dropping `rx` and interrupting DuckDB wakes the blocking thread
            // promptly when the sink requested early stop or failed.
            if worker_result.is_none() {
                drop(rx);
                interrupt.interrupt();
            }
            let _ = worker.await;
            drop(timer_task);
            drop_guard.disarm();

            if let Some(err) = sink_err {
                return Err(err);
            }
            if let Some(res) = worker_result {
                match res {
                    Ok(truncated) => {
                        if truncated {
                            out.truncated = true;
                        }
                        return Ok(out);
                    }
                    Err(err) => {
                        if timed_out.load(Ordering::SeqCst) {
                            return Err(RunError::Timeout);
                        }
                        return Err(err);
                    }
                }
            }
            Ok(out)
        })
    }

    fn ping<'a>(&'a self, timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move {
            let conn = self.clone_connection()?;
            let interrupt = conn.interrupt_handle();
            let mut drop_guard = InterruptOnDrop::new(Arc::clone(&interrupt));

            let timed_out = Arc::new(AtomicBool::new(false));
            let timer_task = timeout.map(|dur| {
                let interrupt = Arc::clone(&interrupt);
                let timed_out = Arc::clone(&timed_out);
                AbortOnDrop(tokio::spawn(async move {
                    tokio::time::sleep(dur).await;
                    timed_out.store(true, Ordering::SeqCst);
                    interrupt.interrupt();
                }))
            });

            let result = tokio::task::spawn_blocking(move || {
                let mut stmt = conn
                    .prepare("SELECT 1")
                    .map_err(|err| classify_duckdb_error(&err.to_string()))?;
                let _ = stmt
                    .query([])
                    .map_err(|err| classify_duckdb_error(&err.to_string()))?;
                Ok::<(), RunError>(())
            })
            .await
            .map_err(|err| RunError::Unreachable {
                detail: Some(format!("duckdb ping task failed: {err}")),
            })?;

            drop(timer_task);
            drop_guard.disarm();

            if result.is_err() && timed_out.load(Ordering::SeqCst) {
                return Err(RunError::Timeout);
            }
            result
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let old = {
                let mut guard = self.state.inner.lock();
                guard.conn.take()
            };
            if let Some(conn) = old {
                let _ = tokio::task::spawn_blocking(move || drop(conn)).await;
            }
        })
    }

    fn reload<'a>(&'a self) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move { Self::reload(self).await })
    }

    fn table_errors(&self) -> BTreeMap<String, String> {
        Self::table_errors(self)
    }
}

/// Opens a locked-down in-memory DuckDB executor over the directory `dsn`.
///
/// Relative paths are joined with `QUERY_RUNNER_FILES_ROOT` when set, then
/// resolved against the current directory and created if missing.
pub async fn open_duckdb(dsn: &str, options: DuckdbOptions) -> Result<DuckdbExecutor, RunError> {
    let mut path = PathBuf::from(dsn);
    if !path.is_absolute()
        && let Ok(root) = std::env::var(FILES_ROOT_ENV)
        && !root.is_empty()
    {
        path = Path::new(&root).join(&path);
    }
    let abs_dir = std::path::absolute(&path).map_err(|err| RunError::Unreachable {
        detail: Some(format!("resolve duckdb directory: {err}")),
    })?;
    fs::create_dir_all(&abs_dir).map_err(|err| RunError::Unreachable {
        detail: Some(format!("create duckdb directory: {err}")),
    })?;

    let memory_limit = options
        .memory_limit
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_MEMORY_LIMIT.to_owned());
    let threads = options
        .threads
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_THREADS);

    let dir_clone = abs_dir.clone();
    let mem_clone = memory_limit.clone();
    let (conn, table_errors) =
        tokio::task::spawn_blocking(move || build_database(&dir_clone, &mem_clone, threads))
            .await
            .map_err(|err| RunError::Unreachable {
                detail: Some(format!("duckdb open task failed: {err}")),
            })??;

    Ok(DuckdbExecutor {
        state: Arc::new(DuckdbState {
            dir: abs_dir,
            memory_limit,
            threads,
            inner: Mutex::new(DuckdbInner {
                conn: Some(conn),
                table_errors,
            }),
        }),
    })
}

enum StreamEvent {
    Columns(Vec<Column>),
    Row(Vec<Value>),
    Done(Result<bool, RunError>),
}

/// Interrupts a running DuckDB query if the async caller drops the future early.
struct InterruptOnDrop {
    handle: Arc<InterruptHandle>,
    armed: bool,
}

impl InterruptOnDrop {
    pub(super) fn new(handle: Arc<InterruptHandle>) -> Self {
        Self {
            handle,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for InterruptOnDrop {
    fn drop(&mut self) {
        if self.armed {
            self.handle.interrupt();
        }
    }
}

/// Aborts a helper task when the call that started it ends, including when the caller drops
/// the call's future part-way.
struct AbortOnDrop(pub(super) tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn build_database(
    dir: &Path,
    memory_limit: &str,
    threads: usize,
) -> Result<(Connection, BTreeMap<String, String>), RunError> {
    let conn = Connection::open_in_memory().map_err(|err| RunError::Unreachable {
        detail: Some(format!("open duckdb: {err}")),
    })?;
    apply_lockdown(&conn, dir, memory_limit, threads)?;

    let mut entries = Vec::new();
    let read_dir = fs::read_dir(dir).map_err(|err| RunError::Unreachable {
        detail: Some(format!("read directory: {err}")),
    })?;
    for entry in read_dir {
        let entry = entry.map_err(|err| RunError::Unreachable {
            detail: Some(format!("read directory entry: {err}")),
        })?;
        entries.push(entry);
    }
    entries.sort_by_key(|e| e.file_name());

    let mut table_errors = BTreeMap::new();
    let mut files_by_table: BTreeMap<String, Vec<(String, &str)>> = BTreeMap::new();
    for entry in entries {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            continue;
        }
        let os_name = entry.file_name();
        let Some(name) = os_name.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let ext = Path::new(name)
            .extension()
            .and_then(|s| s.to_str())
            .map(str::to_ascii_lowercase);
        let reader = match ext.as_deref() {
            Some("csv") => "read_csv_auto",
            Some("parquet") => "read_parquet",
            _ => continue,
        };

        files_by_table
            .entry(table_name_for(name))
            .or_default()
            .push((name.to_owned(), reader));
    }

    for (table_name, files) in files_by_table {
        // WHY: two files that map to one table must not let either one answer for it.
        if files.len() > 1 {
            let names: Vec<&str> = files.iter().map(|(name, _)| name.as_str()).collect();
            table_errors.insert(
                table_name,
                format!(
                    "files {} {DUPLICATE_TABLE}; rename all but one",
                    names.join(", ")
                ),
            );
            continue;
        }
        let (name, reader) = &files[0];
        let file_path = dir.join(name);
        let Some(path_str) = file_path.to_str() else {
            table_errors.insert(table_name, "non-utf8 file path".to_owned());
            continue;
        };
        let escaped_path = path_str.replace('\'', "''");
        let escaped_table = table_name.replace('"', "\"\"");
        let view_sql =
            format!(r#"CREATE VIEW "{escaped_table}" AS SELECT * FROM {reader}('{escaped_path}')"#);
        if let Err(err) = conn.execute_batch(&view_sql) {
            table_errors.insert(table_name, err.to_string());
        }
    }

    Ok((conn, table_errors))
}

fn apply_lockdown(
    conn: &Connection,
    dir: &Path,
    memory_limit: &str,
    threads: usize,
) -> Result<(), RunError> {
    let dir_str = dir.to_str().ok_or_else(|| RunError::Unreachable {
        detail: Some("duckdb directory path is not valid UTF-8".into()),
    })?;
    let escaped_dir = dir_str.replace('\'', "''");
    let escaped_mem = memory_limit.replace('\'', "''");
    let statements = [
        format!("SET allowed_directories=['{escaped_dir}']"),
        "SET enable_external_access=false".to_owned(),
        "SET autoinstall_known_extensions=false".to_owned(),
        "SET autoload_known_extensions=false".to_owned(),
        format!("SET memory_limit='{escaped_mem}'"),
        format!("SET threads={threads}"),
        "SET lock_configuration=true".to_owned(),
    ];
    for stmt in &statements {
        conn.execute_batch(stmt)
            .map_err(|err| RunError::Unreachable {
                detail: Some(format!("apply lockdown ({stmt}): {err}")),
            })?;
    }
    Ok(())
}

fn bind_args(args: &[Value]) -> Vec<duckdb::types::Value> {
    args.iter()
        .map(|val| match val {
            Value::Null => duckdb::types::Value::Null,
            Value::Bool(b) => duckdb::types::Value::Boolean(*b),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    duckdb::types::Value::BigInt(i)
                } else if let Some(u) = n.as_u64() {
                    duckdb::types::Value::UBigInt(u)
                } else if let Some(f) = n.as_f64() {
                    duckdb::types::Value::Double(f)
                } else {
                    duckdb::types::Value::Text(n.to_string())
                }
            }
            Value::String(s) => duckdb::types::Value::Text(s.clone()),
            Value::Array(_) | Value::Object(_) => duckdb::types::Value::Text(val.to_string()),
        })
        .collect()
}

fn run_duckdb_stream(
    conn: &Connection,
    sql: &str,
    args: &[Value],
    max_rows: usize,
    tx: &mpsc::Sender<StreamEvent>,
) -> Result<bool, RunError> {
    let bound = bind_args(args);
    let described = describe_columns(conn, sql, &bound);

    // WHY: DuckDB's Arrow export strips the timezone offset from TIMETZ columns.
    // When DESCRIBE identifies any TIMETZ column, project it as VARCHAR through
    // a positional alias wrapper so the full offset reaches `decode_timetz_text`.
    let exec_sql = described
        .as_deref()
        .and_then(|cols| wrap_timetz_projection(sql, cols))
        .unwrap_or_else(|| sql.to_owned());

    let mut stmt = conn
        .prepare(&exec_sql)
        .map_err(|err| classify_duckdb_error(&err.to_string()))?;
    let arrow = stmt
        .query_arrow(params_from_iter(bound.iter()))
        .map_err(|err| classify_duckdb_error(&err.to_string()))?;

    let schema = arrow.get_schema();
    let metas = build_column_metas(&schema, described.as_deref());
    let columns: Vec<Column> = metas
        .iter()
        .map(|m| Column {
            name: m.name.clone(),
            type_name: m.type_name.clone(),
        })
        .collect();

    if tx.blocking_send(StreamEvent::Columns(columns)).is_err() {
        return Ok(false);
    }

    let mut sent = 0usize;
    let mut truncated = false;

    for batch in arrow {
        let batch_rows = batch.num_rows();
        for row_idx in 0..batch_rows {
            if sent >= max_rows {
                truncated = true;
                return Ok(truncated);
            }
            let mut decoded_row = Vec::with_capacity(metas.len());
            for (col_idx, meta) in metas.iter().enumerate() {
                let array = batch.column(col_idx);
                let cell = decode_arrow_cell(array, row_idx, &meta.kind)?;
                decoded_row.push(cell);
            }
            if tx.blocking_send(StreamEvent::Row(decoded_row)).is_err() {
                return Ok(false);
            }
            sent += 1;
        }
    }

    Ok(truncated)
}
