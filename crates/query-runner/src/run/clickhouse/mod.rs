//! Native ClickHouse warehouse executor built on the official `clickhouse` HTTP client.
//!
//! Translates native `clickhouse://` DSNs into HTTP/HTTPS endpoints, routes
//! every outbound HTTP/HTTPS connection through [`crate::egress::http_connector`],
//! streams results line-by-line using `JSONCompactEachRowWithNamesAndTypes`, and reads
//! scanned bytes from ClickHouse HTTP progress/summary headers.

use crate::BoxFuture;
mod dsn;
mod types;

pub use dsn::{ClickhouseDsnError, ClickhouseEndpoint, translate_clickhouse_dsn};

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use clickhouse::error::Error as ChError;
use clickhouse::{Client, Compression};
use serde_json::Value;
use tokio::io::AsyncBufReadExt;

use crate::egress::http_connector::guarded_http_client;
use crate::egress::{Guard, Mode};
use crate::run::collect::collect_query;
use crate::run::error::{RunError, redact_secrets};
use crate::run::{Column, Executor, QueryResult, RowControl, RowSink, StreamResult};

use types::{ChType, normalize_ch_value, parse_ch_type};

/// Accumulates scanned byte counts from ClickHouse progress/summary headers.
///
/// Mirrors the reference progress-packet accumulator: each incremental progress
/// header adds its `read_bytes` delta atomically, while a final summary header
/// reports the total `read_bytes`.
#[derive(Debug, Default)]
pub struct ClickhouseProgressSum {
    bytes: AtomicI64,
}

impl ClickhouseProgressSum {
    /// Creates a new zero-initialized progress accumulator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an incremental progress byte count.
    pub fn add_bytes(&self, delta: u64) {
        let clamped = i64::try_from(delta).unwrap_or(i64::MAX);
        self.bytes.fetch_add(clamped, Ordering::Relaxed);
    }

    /// Parses a ClickHouse `X-ClickHouse-Progress` or `X-ClickHouse-Summary` JSON
    /// header value and adds its `read_bytes` field to the running total.
    pub fn add_header(&self, raw_json: &str) -> Option<u64> {
        let bytes = parse_progress_read_bytes(raw_json)?;
        self.add_bytes(bytes);
        Some(bytes)
    }

    /// Returns the accumulated scanned bytes so far.
    pub fn bytes(&self) -> i64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

/// Extracts `read_bytes` from a ClickHouse `X-ClickHouse-Progress` or
/// `X-ClickHouse-Summary` JSON header (where ClickHouse encodes integers as strings
/// or numbers).
pub fn parse_progress_read_bytes(raw_json: &str) -> Option<u64> {
    let val: Value = serde_json::from_str(raw_json).ok()?;
    let field = val.get("read_bytes")?;
    match field {
        Value::String(s) => s.parse::<u64>().ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

/// Reports whether `engine` tracks scanned bytes natively during query execution.
pub fn engine_reports_bytes_scanned(engine: &str) -> bool {
    engine == "clickhouse"
}

/// HTTP-backed ClickHouse warehouse executor.
pub struct ClickhouseExecutor {
    client: Client,
    egress_mode: Mode,
    secrets: Arc<Vec<String>>,
}

impl fmt::Debug for ClickhouseExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickhouseExecutor")
            .field("egress_mode", &self.egress_mode)
            .finish_non_exhaustive()
    }
}

impl Executor for ClickhouseExecutor {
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
            let cap = max_rows.max(1);
            let fut = self.stream_inner(sql, args, cap, sink);
            match timeout {
                Some(limit) => match tokio::time::timeout(limit, fut).await {
                    Ok(res) => res,
                    Err(_) => Err(RunError::Timeout),
                },
                None => fut.await,
            }
        })
    }

    fn ping<'a>(&'a self, timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move {
            let fut = async {
                let mut cursor = self
                    .client
                    .query("SELECT 1")
                    .fetch_bytes("TabSeparated")
                    .map_err(|err| self.classify_error(&err))?;
                let _ = cursor
                    .collect()
                    .await
                    .map_err(|err| self.classify_error(&err))?;
                Ok(())
            };
            match timeout {
                Some(limit) => match tokio::time::timeout(limit, fut).await {
                    Ok(res) => res,
                    Err(_) => Err(RunError::Timeout),
                },
                None => fut.await,
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {})
    }
}

impl ClickhouseExecutor {
    async fn stream_inner(
        &self,
        sql: &str,
        args: &[Value],
        max_rows: usize,
        sink: &mut dyn RowSink,
    ) -> Result<StreamResult, RunError> {
        let mut query = self.client.query(sql);
        for arg in args {
            query = bind_json_arg(query, arg);
        }

        let mut cursor = query
            .fetch_bytes("JSONCompactEachRowWithNamesAndTypes")
            .map_err(|err| self.classify_error(&err))?;

        let mut names_line = String::new();
        let n_names = cursor
            .read_line(&mut names_line)
            .await
            .map_err(|err| self.classify_io_error(err))?;

        let mut out = StreamResult::default();
        if n_names == 0 {
            if let Some(bytes) = cursor.summary().and_then(|s| s.read_bytes()) {
                out.bytes_scanned = i64::try_from(bytes).unwrap_or(i64::MAX);
            }
            sink.columns(Vec::new()).await.map_err(RunError::Sink)?;
            return Ok(out);
        }

        let mut types_line = String::new();
        let n_types = cursor
            .read_line(&mut types_line)
            .await
            .map_err(|err| self.classify_io_error(err))?;
        if n_types == 0 {
            return Err(RunError::Unreachable {
                detail: Some("clickhouse response missing column type header".into()),
            });
        }

        let names: Vec<String> =
            serde_json::from_str(names_line.trim()).map_err(|_| RunError::Unreachable {
                detail: Some("invalid clickhouse column names header".into()),
            })?;
        let type_names: Vec<String> =
            serde_json::from_str(types_line.trim()).map_err(|_| RunError::Unreachable {
                detail: Some("invalid clickhouse column types header".into()),
            })?;

        let cols: Vec<Column> = names
            .into_iter()
            .zip(type_names.iter())
            .map(|(name, type_name)| Column {
                name,
                type_name: type_name.clone(),
            })
            .collect();
        let parsed_types: Vec<ChType> = type_names.iter().map(|t| parse_ch_type(t)).collect();

        sink.columns(cols).await.map_err(RunError::Sink)?;

        let mut line = String::new();
        loop {
            line.clear();
            let read = cursor
                .read_line(&mut line)
                .await
                .map_err(|err| self.classify_io_error(err))?;
            if read == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if out.row_count >= max_rows {
                out.truncated = true;
                break;
            }
            let raw_cells: Vec<Value> =
                serde_json::from_str(trimmed).map_err(|_| RunError::Unreachable {
                    detail: Some("invalid clickhouse row payload".into()),
                })?;
            let mut cells = Vec::with_capacity(parsed_types.len());
            for (idx, ch_type) in parsed_types.iter().enumerate() {
                let raw = raw_cells.get(idx).unwrap_or(&Value::Null);
                cells.push(normalize_ch_value(ch_type, raw)?);
            }
            match sink.row(cells).await.map_err(RunError::Sink)? {
                RowControl::Continue => out.row_count += 1,
                RowControl::Stop => {
                    out.truncated = true;
                    break;
                }
            }
        }

        if let Some(bytes) = cursor.summary().and_then(|s| s.read_bytes()) {
            out.bytes_scanned = i64::try_from(bytes).unwrap_or(i64::MAX);
        }
        Ok(out)
    }

    fn classify_error(&self, err: &ChError) -> RunError {
        classify_clickhouse_error(err, &self.secrets)
    }

    fn classify_io_error(&self, err: std::io::Error) -> RunError {
        if let Some(ch_err) = err
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<ChError>())
        {
            return self.classify_error(ch_err);
        }
        let safe = redact_secrets(&err.to_string(), &self.secrets);
        RunError::Unreachable { detail: Some(safe) }
    }
}

/// Opens a ClickHouse executor enforcing `mode` on outbound HTTP/HTTPS dials.
///
/// Unsupported DSN options return an error naming the option (never the password
/// or host). Malformed DSNs and unreachable hosts return an opaque
/// `warehouse_unreachable` error.
pub async fn open_clickhouse(
    dsn: &str,
    _max_conns: usize,
    mode: Mode,
) -> Result<ClickhouseExecutor, RunError> {
    let endpoint = match translate_clickhouse_dsn(dsn) {
        Ok(ep) => ep,
        Err(err @ ClickhouseDsnError::UnsupportedOption(_))
        | Err(err @ ClickhouseDsnError::InvalidOptionValue(_)) => {
            return Err(RunError::Unreachable {
                detail: Some(err.to_string()),
            });
        }
        Err(ClickhouseDsnError::Malformed) => return Err(RunError::opaque_unreachable()),
    };

    let guard = Guard::new(mode);
    let http_client = guarded_http_client(guard, endpoint.dial_timeout, endpoint.skip_verify)
        .map_err(|_| RunError::opaque_unreachable())?;

    let mut client = Client::with_http_client(http_client)
        .with_url(&endpoint.url)
        .with_compression(if endpoint.compress {
            Compression::Lz4
        } else {
            Compression::None
        })
        // WHY: Request ClickHouse progress/summary headers and canonical JSON formatting
        // so 64-bit/128-bit/256-bit ints, decimals, and named tuples decode losslessly.
        .with_setting("send_progress_in_http_headers", "1")
        .with_setting("wait_end_of_query", "1")
        .with_setting("output_format_json_quote_64bit_integers", "1")
        .with_setting("output_format_json_quote_decimals", "1")
        .with_setting("output_format_json_named_tuples_as_objects", "1")
        .with_setting("date_time_output_format", "iso");

    if let Some(ref user) = endpoint.username {
        client = client.with_user(user);
    }
    if let Some(ref pass) = endpoint.password {
        client = client.with_password(pass);
    }
    if let Some(ref db) = endpoint.database {
        client = client.with_database(db);
    }

    let mut secrets = vec![
        dsn.trim().to_owned(),
        endpoint.url.clone(),
        endpoint.host.clone(),
    ];
    if let Some(ref pass) = endpoint.password
        && !pass.is_empty()
    {
        secrets.push(pass.clone());
    }

    let executor = ClickhouseExecutor {
        client,
        egress_mode: mode,
        secrets: Arc::new(secrets),
    };

    if executor.ping(Some(endpoint.dial_timeout)).await.is_err() {
        return Err(RunError::opaque_unreachable());
    }

    Ok(executor)
}

fn bind_json_arg(query: clickhouse::query::Query, val: &Value) -> clickhouse::query::Query {
    match val {
        Value::Null => query.bind(Option::<i64>::None),
        Value::Bool(b) => query.bind(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                query.bind(i)
            } else if let Some(u) = n.as_u64() {
                query.bind(u)
            } else if let Some(f) = n.as_f64() {
                query.bind(f)
            } else {
                query.bind(n.to_string())
            }
        }
        Value::String(s) => query.bind(s.as_str()),
        other => query.bind(other.to_string()),
    }
}

/// Classifies a ClickHouse client/server error into a [`RunError`], scrubbing `secrets`.
pub(crate) fn classify_clickhouse_error(err: &ChError, secrets: &[String]) -> RunError {
    match err {
        ChError::TimedOut => RunError::Timeout,
        ChError::BadResponse(msg) => {
            let safe = redact_secrets(msg, secrets);
            classify_clickhouse_server_message(&safe)
        }
        _ => {
            let safe = redact_secrets(&err.to_string(), secrets);
            RunError::Unreachable { detail: Some(safe) }
        }
    }
}

/// Classifies a ClickHouse server error message (`Code: <n>. DB::Exception: ...`)
/// into `Timeout`, `QueryFailed`, or `Unreachable`.
pub fn classify_clickhouse_server_message(message: &str) -> RunError {
    if let Some(code) = extract_clickhouse_code(message) {
        // 159 = TIMEOUT_EXCEEDED, 394 = QUERY_WAS_CANCELLED
        if code == 159 || code == 394 {
            return RunError::Timeout;
        }
        // Operational / auth / catalog / resource / server codes remain unreachable.
        let operational = matches!(
            code,
            81  // UNKNOWN_DATABASE
            | 192 // UNKNOWN_USER
            | 193 // WRONG_PASSWORD
            | 202 // TOO_MANY_SIMULTANEOUS_QUERIES
            | 209 // SOCKET_TIMEOUT
            | 210 // NETWORK_ERROR
            | 241 // MEMORY_LIMIT_EXCEEDED
            | 242 // TABLE_IS_READ_ONLY
            | 319 // UNKNOWN_STATUS_OF_INSERT
            | 497 // ACCESS_DENIED
            | 516 // AUTHENTICATION_FAILED
            | 999 // KEEPER_EXCEPTION
        );
        if !operational {
            return RunError::QueryFailed {
                class: format!("clickhouse code {code}"),
                detail: message.to_owned(),
            };
        }
    }
    RunError::Unreachable {
        detail: Some(message.to_owned()),
    }
}

fn extract_clickhouse_code(msg: &str) -> Option<u32> {
    let idx = msg.find("Code: ")?;
    let after = &msg[idx + 6..];
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn cell(type_name: &str, value: Value) -> Value {
        normalize_ch_value(&parse_ch_type(type_name), &value).unwrap()
    }

    #[test]
    fn decimals_are_exact_numbers() {
        assert_eq!(cell("Decimal(9, 2)", json!("123.40")).to_string(), "123.40");
        assert_eq!(
            cell("Decimal(38, 6)", json!("12345678901234567890.123456")).to_string(),
            "12345678901234567890.123456"
        );
    }

    #[test]
    fn non_finite_floats_are_strings() {
        assert_eq!(cell("Float64", json!("nan")), json!("NaN"));
        assert_eq!(cell("Float64", json!("-inf")), json!("-Infinity"));
        assert_eq!(cell("Float32", json!("inf")), json!("Infinity"));
    }
}
