//! Native SQL Server warehouse executor built on `tiberius` with `rustls` TLS.
//!
//! Every outbound TCP socket is opened through [`Guard::connect`] and adapted
//! with `tokio_util::compat::TokioAsyncWriteCompatExt` before being handed to
//! `tiberius::Client::connect`. Execution runs behind the [`SqlServerSession`]
//! trait boundary so DSN parsing, `@p1` parameter binding, cell decoding, and
//! error classification are tested deterministically in-process without a live
//! SQL Server container.

use crate::BoxFuture;
mod dsn;
mod pool;

pub use dsn::{ParsedSqlServerDsn, SqlServerEncryption, parse_sqlserver_dsn};

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, NaiveTime, Timelike, Utc};
use serde_json::Value;
use tiberius::Uuid;

use crate::egress::{Guard, Mode};
use crate::run::collect::collect_query;
use crate::run::error::{RunError, redact_secrets};
use crate::run::value::{
    encode_bytes_cell, encode_f32, encode_f64, format_utc_timestamp, is_binary_type,
    normalize_sql_bytes,
};
use crate::run::{Column, Executor, QueryResult, RowControl, RowSink, StreamResult, cell};

use dsn::build_tiberius_config;
use pool::TiberiusPoolSession;

/// Default pool size when caller passes `max_conns == 0`.
const DEFAULT_POOL_MAX_CONNS: usize = 10;

/// Default SQL Server TDS TCP port.
const DEFAULT_SQLSERVER_PORT: u16 = 1433;

/// Column descriptor yielded by a [`SqlServerSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlServerColumnDesc {
    pub name: String,
    pub type_name: String,
}

/// Typed SQL Server wire cell value across the [`SqlServerSession`] seam.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlServerCell {
    Null,
    Bool(bool),
    U8(u8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Decimal { value: i128, scale: u8 },
    String(String),
    Bytes(Vec<u8>),
    Uuid([u8; 16]),
    Date(NaiveDate),
    Time(NaiveTime),
    DateTime(NaiveDateTime),
    DateTimeOffset(DateTime<Utc>),
}

/// Materialized result set returned by a [`SqlServerSession`].
#[derive(Debug, Clone)]
pub struct SqlServerRowSet {
    pub columns: Vec<SqlServerColumnDesc>,
    pub rows: Vec<Vec<SqlServerCell>>,
}

/// Typed `@p1..@pn` parameter value passed across the [`SqlServerSession`] seam.
#[derive(Debug, Clone, PartialEq)]
pub enum SqlServerParam {
    Null,
    Bool(bool),
    I64(i64),
    F64(f64),
    String(String),
}

/// Unclassified session error returned by a [`SqlServerSession`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlServerSessionError {
    Server {
        code: u32,
        class: u8,
        message: String,
    },
    Timeout,
    Transport(String),
}

/// Trait boundary between [`SqlServerExecutor`] and the underlying TDS transport.
///
/// Implemented by the pooled `tiberius` session in production and by in-process
/// fakes in unit tests.
pub trait SqlServerSession: Send + Sync {
    /// Executes `sql` with positional `@p1..@pn` `params` and returns at most
    /// `max_rows` rows (plus a flag if more rows existed).
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlServerParam],
        max_rows: usize,
    ) -> BoxFuture<'a, Result<(SqlServerRowSet, bool), SqlServerSessionError>>;

    /// Verifies connectivity to the SQL Server instance.
    fn ping<'a>(&'a self) -> BoxFuture<'a, Result<(), SqlServerSessionError>>;

    /// Closes any pooled sessions.
    fn close<'a>(&'a self) -> BoxFuture<'a, ()>;
}

/// SQL Server warehouse executor backed by any [`SqlServerSession`].
pub struct SqlServerExecutor {
    session: Arc<dyn SqlServerSession>,
    egress_mode: Mode,
    secrets: Arc<Vec<String>>,
}

impl fmt::Debug for SqlServerExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqlServerExecutor")
            .field("egress_mode", &self.egress_mode)
            .finish_non_exhaustive()
    }
}

impl SqlServerExecutor {
    /// Builds an executor over a custom [`SqlServerSession`] (used for
    /// deterministic in-process testing without a live TDS server).
    pub fn from_session(session: Arc<dyn SqlServerSession>, secrets: Vec<String>) -> Self {
        Self {
            session,
            egress_mode: Mode::Any,
            secrets: Arc::new(secrets),
        }
    }
}

impl Executor for SqlServerExecutor {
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
                self.session
                    .ping()
                    .await
                    .map_err(|err| classify_sqlserver_session_error(&err, &self.secrets))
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
        Box::pin(async move {
            self.session.close().await;
        })
    }
}

impl SqlServerExecutor {
    async fn stream_inner(
        &self,
        sql: &str,
        args: &[Value],
        max_rows: usize,
        sink: &mut dyn RowSink,
    ) -> Result<StreamResult, RunError> {
        let params: Vec<SqlServerParam> = args.iter().map(json_arg_to_sqlserver).collect();
        let (row_set, session_truncated) = self
            .session
            .query(sql, &params, max_rows)
            .await
            .map_err(|err| classify_sqlserver_session_error(&err, &self.secrets))?;

        let cols: Vec<Column> = row_set
            .columns
            .iter()
            .map(|c| Column {
                name: c.name.clone(),
                type_name: c.type_name.clone(),
            })
            .collect();
        let col_types: Vec<String> = cols.iter().map(|c| c.type_name.clone()).collect();

        sink.columns(cols).await.map_err(RunError::Sink)?;

        let mut out = StreamResult {
            row_count: 0,
            truncated: session_truncated,
            bytes_scanned: 0,
        };

        for row in row_set.rows {
            if out.row_count >= max_rows {
                out.truncated = true;
                return Ok(out);
            }
            let mut cells = Vec::with_capacity(col_types.len());
            for (idx, type_name) in col_types.iter().enumerate() {
                let cell = row.get(idx).unwrap_or(&SqlServerCell::Null);
                cells.push(encode_sqlserver_cell(cell, type_name)?);
            }
            match sink.row(cells).await.map_err(RunError::Sink)? {
                RowControl::Continue => out.row_count += 1,
                RowControl::Stop => {
                    out.truncated = true;
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }
}

/// Opens a live SQL Server executor using `tiberius`, enforcing `mode` on every
/// outbound TCP dial through [`Guard::connect`].
pub async fn open_sqlserver(
    dsn: &str,
    max_conns: usize,
    mode: Mode,
) -> Result<SqlServerExecutor, RunError> {
    let parsed = parse_sqlserver_dsn(dsn).map_err(|_| RunError::opaque_unreachable())?;
    let guard = Guard::new(mode);
    let config = build_tiberius_config(&parsed);

    let mut secrets = vec![dsn.trim().to_owned(), parsed.host.clone()];
    if let Some(ref pass) = parsed.password
        && !pass.is_empty()
    {
        secrets.push(pass.clone());
    }

    let pool_size = if max_conns > 0 {
        max_conns
    } else {
        DEFAULT_POOL_MAX_CONNS
    };
    let session = Arc::new(TiberiusPoolSession::new(
        config,
        parsed.host,
        parsed.port,
        parsed.connect_timeout,
        guard,
        pool_size,
    ));

    let executor = SqlServerExecutor {
        session,
        egress_mode: mode,
        secrets: Arc::new(secrets),
    };

    if executor.ping(Some(parsed.connect_timeout)).await.is_err() {
        executor.close().await;
        return Err(RunError::opaque_unreachable());
    }

    Ok(executor)
}

/// Converts a JSON argument into a typed `@p1..@pn` SQL Server parameter.
pub fn json_arg_to_sqlserver(val: &Value) -> SqlServerParam {
    match val {
        Value::Null => SqlServerParam::Null,
        Value::Bool(b) => SqlServerParam::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                SqlServerParam::I64(i)
            } else if let Some(f) = n.as_f64() {
                SqlServerParam::F64(f)
            } else {
                SqlServerParam::String(n.to_string())
            }
        }
        Value::String(s) => SqlServerParam::String(s.clone()),
        other => SqlServerParam::String(other.to_string()),
    }
}

/// Encodes a [`SqlServerCell`] into its canonical JSON wire value.
pub fn encode_sqlserver_cell(cell: &SqlServerCell, type_name: &str) -> Result<Value, RunError> {
    match cell {
        SqlServerCell::Null => Ok(Value::Null),
        SqlServerCell::Bool(b) => Ok(Value::Bool(*b)),
        SqlServerCell::U8(n) => Ok(Value::from(*n)),
        SqlServerCell::I16(n) => Ok(Value::from(*n)),
        SqlServerCell::I32(n) => Ok(Value::from(*n)),
        SqlServerCell::I64(n) => Ok(Value::from(*n)),
        SqlServerCell::F32(f) => encode_f32(*f),
        SqlServerCell::F64(f) => encode_f64(*f),
        SqlServerCell::Decimal { value, scale } => cell::decimal(*value, u32::from(*scale)),
        SqlServerCell::String(s) => Ok(Value::String(s.clone())),
        SqlServerCell::Bytes(raw) => {
            if is_binary_type(type_name) || type_name.is_empty() {
                Ok(encode_bytes_cell(raw))
            } else {
                Ok(normalize_sql_bytes(raw, true))
            }
        }
        SqlServerCell::Uuid(bytes) => {
            let uuid = Uuid::from_bytes(*bytes);
            Ok(Value::String(uuid.to_string()))
        }
        SqlServerCell::Date(d) => Ok(Value::String(format!("{}T00:00:00Z", d.format("%Y-%m-%d")))),
        SqlServerCell::Time(t) => Ok(cell::time(
            i64::from(t.num_seconds_from_midnight()) * 1_000_000
                + i64::from(t.nanosecond() / 1_000),
        )),
        SqlServerCell::DateTime(dt) => {
            let ts = format_utc_timestamp(
                dt.year(),
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
                dt.nanosecond(),
            )?;
            Ok(Value::String(ts))
        }
        SqlServerCell::DateTimeOffset(dt) => {
            let ts = format_utc_timestamp(
                dt.year(),
                dt.month(),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
                dt.nanosecond(),
            )?;
            Ok(Value::String(ts))
        }
    }
}

/// Classifies a [`SqlServerSessionError`] into a [`RunError`], scrubbing `secrets`.
pub fn classify_sqlserver_session_error(
    err: &SqlServerSessionError,
    secrets: &[String],
) -> RunError {
    match err {
        SqlServerSessionError::Timeout => RunError::Timeout,
        SqlServerSessionError::Transport(msg) => {
            let safe = redact_secrets(msg, secrets);
            RunError::Unreachable { detail: Some(safe) }
        }
        SqlServerSessionError::Server {
            code,
            class,
            message,
        } => {
            let safe = redact_secrets(message, secrets);
            classify_sqlserver_error_code(*code, *class, &safe)
        }
    }
}

/// Classifies a SQL Server error number and severity class.
///
/// User statement errors (severity `11..=16`, excluding operational codes like
/// deadlock `1205`, lock timeout `1222`, database unavailable `4060`, and login
/// failure `18456`) classify as `RunError::QueryFailed`. Lock/query timeouts
/// classify as `RunError::Timeout`; severity `>= 17` and operational faults
/// classify as `RunError::Unreachable`.
pub fn classify_sqlserver_error_code(code: u32, class: u8, detail: &str) -> RunError {
    // 1222 = lock request time out period exceeded
    if code == 1222 {
        return RunError::Timeout;
    }
    // Operational / transient / auth / server-resource codes remain unreachable.
    let operational = matches!(
        code,
        1205  // deadlock victim
        | 4060  // cannot open database
        | 18456 // login failed
        | 40197 // transient service error
        | 40501 // service busy
        | 40613 // database unavailable
    );
    if !operational && (11..=16).contains(&class) {
        return RunError::QueryFailed {
            class: format!("mssql {code}"),
            detail: detail.to_owned(),
        };
    }
    RunError::Unreachable {
        detail: Some(detail.to_owned()),
    }
}
