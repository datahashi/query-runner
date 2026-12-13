//! Native MySQL warehouse executor built on `mysql_async` with `rustls` TLS.
//!
//! Under [`Mode::PublicOnly`], the target hostname is resolved and validated
//! through [`Guard::checked_addrs`] before the pool is constructed, and the pool
//! connects exclusively to the checked literal address while preserving the
//! original hostname for TLS certificate verification.

use crate::BoxFuture;
mod dsn;
mod values;

pub(crate) use values::mysql_column_type_name;

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use mysql_async::prelude::Queryable;
use mysql_async::{
    Column as MysqlColumn, OptsBuilder, Params, Pool, PoolConstraints, PoolOpts,
    Value as MysqlValue,
};
use serde_json::Value;

use crate::egress::{Guard, Mode};
use crate::run::collect::collect_query;
use crate::run::error::{RunError, is_statement_sqlstate, redact_secrets};
use crate::run::{Column, Executor, QueryResult, RowControl, RowSink, StreamResult};

use dsn::{build_ssl_opts, parse_mysql_dsn};
use values::{decode_mysql_cell, json_arg_to_mysql};

/// Default pool size when caller passes `max_conns == 0`.
const DEFAULT_POOL_MAX_CONNS: usize = 10;

/// MySQL binary charset id (`binary` collation used for `BINARY`/`VARBINARY`/`BLOB`).
const MYSQL_BINARY_CHARSET: u16 = 63;

/// MySQL error code when a query is interrupted (`KILL QUERY`).
const ER_QUERY_INTERRUPTED: u16 = 1317;

/// MySQL error code when `max_execution_time` elapses.
const ER_QUERY_TIMEOUT: u16 = 3024;

/// Pooled MySQL warehouse executor.
pub struct MysqlExecutor {
    pool: Pool,
    egress_mode: Mode,
    secrets: Arc<Vec<String>>,
}

impl fmt::Debug for MysqlExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MysqlExecutor")
            .field("egress_mode", &self.egress_mode)
            .finish_non_exhaustive()
    }
}

impl Executor for MysqlExecutor {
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
                let mut conn = self
                    .pool
                    .get_conn()
                    .await
                    .map_err(|err| self.classify_error(&err))?;
                conn.ping().await.map_err(|err| self.classify_error(&err))?;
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
        Box::pin(async move {
            let _ = self.pool.clone().disconnect().await;
        })
    }
}

impl MysqlExecutor {
    async fn stream_inner(
        &self,
        sql: &str,
        args: &[Value],
        max_rows: usize,
        sink: &mut dyn RowSink,
    ) -> Result<StreamResult, RunError> {
        let mut conn = self
            .pool
            .get_conn()
            .await
            .map_err(|err| self.classify_error(&err))?;

        if args.is_empty() {
            let mut result = conn
                .query_iter(sql)
                .await
                .map_err(|err| self.classify_error(&err))?;
            self.consume_result_set(&mut result, max_rows, sink).await
        } else {
            let stmt = conn
                .prep(sql)
                .await
                .map_err(|err| self.classify_error(&err))?;
            let params: Vec<MysqlValue> = args.iter().map(json_arg_to_mysql).collect();
            let mut result = conn
                .exec_iter(&stmt, Params::Positional(params))
                .await
                .map_err(|err| self.classify_error(&err))?;
            self.consume_result_set(&mut result, max_rows, sink).await
        }
    }

    async fn consume_result_set<'a, 't, P>(
        &self,
        result: &mut mysql_async::QueryResult<'a, 't, P>,
        max_rows: usize,
        sink: &mut dyn RowSink,
    ) -> Result<StreamResult, RunError>
    where
        P: mysql_async::prelude::Protocol + Send + 'static,
    {
        let raw_cols: Vec<MysqlColumn> = result.columns_ref().to_vec();
        let cols: Vec<Column> = raw_cols
            .iter()
            .map(|c| Column {
                name: c.name_str().into_owned(),
                type_name: mysql_column_type_name(c),
            })
            .collect();
        let col_types: Vec<String> = cols.iter().map(|c| c.type_name.clone()).collect();

        sink.columns(cols).await.map_err(RunError::Sink)?;

        let mut out = StreamResult::default();
        while let Some(row) = result
            .next()
            .await
            .map_err(|err| self.classify_error(&err))?
        {
            if out.row_count >= max_rows {
                out.truncated = true;
                return Ok(out);
            }
            let values = row.unwrap_raw();
            let mut cells = Vec::with_capacity(raw_cols.len());
            for (idx, col) in raw_cols.iter().enumerate() {
                let raw_val = values
                    .get(idx)
                    .and_then(|opt| opt.as_ref())
                    .unwrap_or(&MysqlValue::NULL);
                let cell = decode_mysql_cell(col, &col_types[idx], raw_val)?;
                cells.push(cell);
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

    fn classify_error(&self, err: &mysql_async::Error) -> RunError {
        classify_mysql_error(err, &self.secrets)
    }
}

/// Opens a MySQL executor enforcing `mode` on outbound dials.
///
/// Bad DSNs and connection-phase failures return an opaque `warehouse_unreachable`
/// error so hosts, DSNs, and passwords never leak.
pub async fn open_mysql(
    dsn: &str,
    max_conns: usize,
    mode: Mode,
) -> Result<MysqlExecutor, RunError> {
    let parsed = parse_mysql_dsn(dsn).map_err(|_| RunError::opaque_unreachable())?;
    let guard = Guard::new(mode);

    if guard.is_restricted() && !parsed.protocol.eq_ignore_ascii_case("tcp") {
        return Err(RunError::opaque_unreachable());
    }

    let (dial_host, dial_port) = if guard.is_restricted() {
        let checked = guard
            .checked_addrs(&parsed.host, parsed.port, parsed.connect_timeout)
            .await
            .map_err(|_| RunError::opaque_unreachable())?;
        let first = checked
            .into_iter()
            .next()
            .ok_or_else(RunError::opaque_unreachable)?;
        (first.ip().to_string(), first.port())
    } else {
        (parsed.host.clone(), parsed.port)
    };

    let pool_size = if max_conns > 0 {
        max_conns
    } else {
        DEFAULT_POOL_MAX_CONNS
    };
    let constraints =
        PoolConstraints::new(0, pool_size).ok_or_else(RunError::opaque_unreachable)?;
    let pool_opts = PoolOpts::new().with_constraints(constraints);

    let mut builder = OptsBuilder::default()
        .ip_or_hostname(dial_host)
        .tcp_port(dial_port)
        .pool_opts(pool_opts);

    if let Some(ref user) = parsed.username {
        builder = builder.user(Some(user.as_str()));
    }
    if let Some(ref pass) = parsed.password {
        builder = builder.pass(Some(pass.as_str()));
    }
    if let Some(ref db) = parsed.database {
        builder = builder.db_name(Some(db.as_str()));
    }

    if let Some(ssl_opts) = build_ssl_opts(parsed.tls, &parsed.host, guard.is_restricted()) {
        builder = builder.ssl_opts(ssl_opts);
    }

    let pool = Pool::new(builder);
    let executor = MysqlExecutor {
        pool,
        egress_mode: mode,
        secrets: Arc::new(parsed.secrets),
    };

    if let Err(err) = executor.ping(Some(parsed.connect_timeout)).await {
        executor.close().await;
        return Err(match err {
            RunError::Timeout => RunError::opaque_unreachable(),
            _ => RunError::opaque_unreachable(),
        });
    }

    Ok(executor)
}

/// Classifies a MySQL driver or server error into a [`RunError`], scrubbing `secrets`.
pub(crate) fn classify_mysql_error(err: &mysql_async::Error, secrets: &[String]) -> RunError {
    if let mysql_async::Error::Server(server) = err {
        let safe = redact_secrets(&server.message, secrets);
        return classify_mysql_server_error(server.code, &server.state, &safe);
    }
    let safe = redact_secrets(&err.to_string(), secrets);
    RunError::Unreachable { detail: Some(safe) }
}

/// Classifies a MySQL server error code and 5-character SQLSTATE into a [`RunError`].
pub fn classify_mysql_server_error(code: u16, sqlstate: &str, detail: &str) -> RunError {
    if code == ER_QUERY_INTERRUPTED || code == ER_QUERY_TIMEOUT || sqlstate == "70100" {
        return RunError::Timeout;
    }
    // WHY: Connection, auth, unknown-database, deadlock, lock-timeout, and server-resource
    // errors stay warehouse_unreachable so callers distinguish transient/config faults from bad SQL.
    let operational_code = matches!(
        code,
        1040 | 1044 | 1045 | 1049 | 1053 | 1205 | 1213 | 1226 | 2006 | 2013
    );
    if !operational_code && is_statement_sqlstate(sqlstate) {
        return RunError::QueryFailed {
            class: format!("SQLSTATE {sqlstate}"),
            detail: detail.to_owned(),
        };
    }
    RunError::Unreachable {
        detail: Some(detail.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use mysql_async::consts::ColumnType;
    use serde_json::json;

    use super::*;

    fn cell(column_type: ColumnType, value: MysqlValue) -> Value {
        let col = MysqlColumn::new(column_type);
        let type_name = mysql_column_type_name(&col);
        decode_mysql_cell(&col, &type_name, &value).unwrap()
    }

    #[test]
    fn dates_and_datetimes_are_rfc3339_utc() {
        assert_eq!(
            cell(
                ColumnType::MYSQL_TYPE_DATETIME,
                MysqlValue::Date(2026, 8, 15, 12, 0, 0, 500_000)
            ),
            json!("2026-08-15T12:00:00.5Z")
        );
        assert_eq!(
            cell(
                ColumnType::MYSQL_TYPE_DATE,
                MysqlValue::Date(2026, 8, 15, 0, 0, 0, 0)
            ),
            json!("2026-08-15T00:00:00Z")
        );
        assert_eq!(
            cell(
                ColumnType::MYSQL_TYPE_TIMESTAMP,
                MysqlValue::Bytes(b"2026-08-15 12:00:00".to_vec())
            ),
            json!("2026-08-15T12:00:00Z")
        );
    }

    #[test]
    fn decimals_are_exact_numbers() {
        let got = cell(
            ColumnType::MYSQL_TYPE_NEWDECIMAL,
            MysqlValue::Bytes(b"-9876.543210".to_vec()),
        );
        assert_eq!(got.to_string(), "-9876.543210");
    }

    #[test]
    fn json_is_its_value_and_bit_is_its_number() {
        assert_eq!(
            cell(
                ColumnType::MYSQL_TYPE_JSON,
                MysqlValue::Bytes(br#"{"a": [1, null]}"#.to_vec())
            ),
            json!({"a": [1, null]})
        );
        assert_eq!(
            cell(ColumnType::MYSQL_TYPE_BIT, MysqlValue::Bytes(vec![1, 0])),
            json!(256)
        );
    }

    #[test]
    fn time_keeps_its_duration_form() {
        assert_eq!(
            cell(
                ColumnType::MYSQL_TYPE_TIME,
                MysqlValue::Time(true, 1, 2, 3, 4, 500_000)
            ),
            json!("-26:03:04.5")
        );
    }
}
