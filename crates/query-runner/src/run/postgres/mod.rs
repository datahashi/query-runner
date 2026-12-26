//! Native Postgres and Redshift executor built on `tokio-postgres` and `deadpool-postgres`.
//!
//! Every outbound TCP socket is opened through [`crate::egress::Guard::connect`] and handed
//! to `tokio_postgres::Config::connect_raw`, so `public_only` mode refuses private or
//! loopback targets before any TCP handshake occurs.

use crate::BoxFuture;
mod args;
mod connect;
mod dsn;
mod sniff;
mod tls;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use deadpool_postgres::{
    Hook, Manager, ManagerConfig, Pool, PoolConfig, PoolError, RecyclingMethod, Runtime,
};
use futures_util::{StreamExt, pin_mut};
use serde_json::Value;
use tokio_postgres::{CancelToken, Client, SimpleQueryMessage};

use crate::egress::{DEFAULT_DIAL_TIMEOUT, Guard, Mode};
use crate::run::collect::collect_query;
use crate::run::error::{RunError, classify_sqlstate, redact_secrets};
use crate::run::value::{decode_pg_binary, decode_pg_text, type_name_for_oid};
use crate::run::{Column, Executor, QueryResult, RowControl, RowSink, StreamResult};

pub use args::inline_simple_query_args;
use args::{PgArg, RawPgCell};
use connect::GuardedConnect;
use dsn::{extract_targets, parse_dsn};
use sniff::{OidQueue, SimpleOidRegistry};
use tls::PgTls;

/// Default pool size when caller passes `max_conns == 0`.
const DEFAULT_POOL_MAX_CONNS: usize = 4;

/// Timeout used when sending an out-of-band Postgres `CancelRequest`.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(2);

/// Column alias prefix used once per newly opened Redshift connection to bind its
/// wire-level `RowDescription` OID sniffer to the pooled client handle.
const CONN_TAG_PREFIX: &str = "__qr_conn_";

/// Pooled Postgres / Redshift warehouse executor.
pub struct PostgresExecutor {
    pool: Pool,
    simple_protocol: bool,
    simple_oids: Option<Arc<SimpleOidRegistry>>,
    guard: Guard,
    targets: Vec<(String, u16)>,
    tls: PgTls,
    secrets: Arc<Vec<String>>,
}

impl fmt::Debug for PostgresExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresExecutor")
            .field("simple_protocol", &self.simple_protocol)
            .field("egress_mode", &self.guard.mode())
            .finish_non_exhaustive()
    }
}

impl Executor for PostgresExecutor {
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
                let conn = self.get_conn().await?;
                conn.simple_query("SELECT 1")
                    .await
                    .map_err(|err| self.classify_pg_error(&err))?;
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
            self.pool.close();
        })
    }
}

/// A pooled connection running one statement. It goes back to the pool only through
/// [`Checkout::keep`]; dropped any other way it is closed.
///
/// WHY: a `CancelRequest` travels on its own connection and may arrive late, so a connection
/// that was sent one would have it cancel the next statement that borrowed it.
struct Checkout<'a> {
    conn: Option<deadpool_postgres::Client>,
    oids: Option<&'a SimpleOidRegistry>,
}

impl Checkout<'_> {
    fn keep(mut self) {
        drop(self.conn.take());
    }
}

impl Drop for Checkout<'_> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        if let Some(oids) = self.oids {
            oids.forget(Arc::as_ptr(&conn.statement_cache) as usize);
        }
        drop(deadpool_postgres::Object::take(conn));
    }
}

impl PostgresExecutor {
    async fn get_conn(&self) -> Result<deadpool_postgres::Client, RunError> {
        self.pool.get().await.map_err(|err| match err {
            PoolError::Backend(pg_err) => {
                if let Some(db_err) = pg_err.as_db_error() {
                    let safe = redact_secrets(db_err.message(), &self.secrets);
                    classify_sqlstate(db_err.code().code(), &safe)
                } else {
                    // WHY: Connection-phase errors (DNS, TCP, TLS, egress) stay opaque
                    // so hosts, IPs, and credentials never appear in error text.
                    RunError::opaque_unreachable()
                }
            }
            PoolError::Timeout(_) => RunError::Timeout,
            _ => RunError::opaque_unreachable(),
        })
    }

    async fn stream_inner(
        &self,
        sql: &str,
        args: &[Value],
        max_rows: usize,
        sink: &mut dyn RowSink,
    ) -> Result<StreamResult, RunError> {
        let checkout = Checkout {
            conn: Some(self.get_conn().await?),
            oids: self.simple_oids.as_deref(),
        };
        let Some(conn) = checkout.conn.as_ref() else {
            return Err(RunError::opaque_unreachable());
        };
        let cancel_guard = CancelOnDrop::new(
            conn.cancel_token(),
            self.guard,
            self.targets.clone(),
            self.tls.clone(),
        );

        let res = if self.simple_protocol {
            let cache_ptr = Arc::as_ptr(&conn.statement_cache) as usize;
            let oid_queue = self
                .simple_oids
                .as_ref()
                .and_then(|reg| reg.queue_for(cache_ptr));
            self.stream_simple(conn, sql, args, max_rows, sink, &cancel_guard, oid_queue)
                .await
        } else {
            self.stream_extended(conn, sql, args, max_rows, sink, &cancel_guard)
                .await
        };

        // WHY: still armed means no cancel was sent, so the connection is safe to reuse.
        // Disarming keeps an encode or SQL error from sending one on the way out.
        if cancel_guard.armed.load(Ordering::Relaxed) {
            cancel_guard.disarm();
            checkout.keep();
        }
        res
    }

    async fn stream_extended(
        &self,
        client: &Client,
        sql: &str,
        args: &[Value],
        max_rows: usize,
        sink: &mut dyn RowSink,
        cancel_guard: &CancelOnDrop,
    ) -> Result<StreamResult, RunError> {
        let stmt = client
            .prepare(sql)
            .await
            .map_err(|err| self.classify_pg_error(&err))?;

        let cols: Vec<Column> = stmt
            .columns()
            .iter()
            .map(|c| Column {
                name: c.name().to_owned(),
                type_name: type_name_for_oid(c.type_().oid()),
            })
            .collect();
        let col_oids: Vec<u32> = stmt.columns().iter().map(|c| c.type_().oid()).collect();

        // WHY: the driver refuses this too, but as an error with no SQLSTATE, which would
        // read as an unreachable warehouse.
        if stmt.params().len() != args.len() {
            return Err(RunError::query_failed(
                "argument count",
                format!(
                    "the statement takes {} arguments, {} given",
                    stmt.params().len(),
                    args.len()
                ),
            ));
        }
        let params: Vec<PgArg<'_>> = args.iter().map(PgArg).collect();
        let row_stream = client
            .query_raw(&stmt, params)
            .await
            .map_err(|err| self.classify_pg_error(&err))?;
        pin_mut!(row_stream);

        sink.columns(cols).await.map_err(RunError::Sink)?;

        let mut out = StreamResult::default();
        while let Some(item) = row_stream.next().await {
            if out.row_count >= max_rows {
                out.truncated = true;
                cancel_guard.trigger_now();
                return Ok(out);
            }
            let row = item.map_err(|err| self.classify_pg_error(&err))?;
            let mut cells = Vec::with_capacity(col_oids.len());
            for (idx, &oid) in col_oids.iter().enumerate() {
                let raw_cell: RawPgCell = row
                    .try_get(idx)
                    .map_err(|err| self.classify_pg_error(&err))?;
                let value = match raw_cell {
                    RawPgCell::Null => Value::Null,
                    RawPgCell::Binary(bytes) => decode_pg_binary(oid, &bytes)?,
                    RawPgCell::Text(text) => decode_pg_text(oid, &text)?,
                };
                cells.push(value);
            }
            match sink.row(cells).await.map_err(RunError::Sink)? {
                RowControl::Continue => out.row_count += 1,
                RowControl::Stop => {
                    out.truncated = true;
                    cancel_guard.trigger_now();
                    return Ok(out);
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn stream_simple(
        &self,
        client: &Client,
        sql: &str,
        args: &[Value],
        max_rows: usize,
        sink: &mut dyn RowSink,
        cancel_guard: &CancelOnDrop,
        oid_queue: Option<OidQueue>,
    ) -> Result<StreamResult, RunError> {
        let inlined = inline_simple_query_args(sql, args)?;
        // WHY: Discard any RowDescription OIDs left over from health pings or recycling queries.
        if let Some(ref queue) = oid_queue {
            queue.lock().clear();
        }

        let msg_stream = client
            .simple_query_raw(&inlined)
            .await
            .map_err(|err| self.classify_pg_error(&err))?;
        pin_mut!(msg_stream);

        let mut col_oids: Vec<u32> = Vec::new();
        let mut sent_columns = false;
        let mut out = StreamResult::default();

        while let Some(item) = msg_stream.next().await {
            let msg = item.map_err(|err| self.classify_pg_error(&err))?;
            match msg {
                SimpleQueryMessage::RowDescription(desc) => {
                    let sniffed = oid_queue
                        .as_ref()
                        .and_then(|q| q.lock().pop_front())
                        .unwrap_or_default();
                    col_oids = (0..desc.len())
                        .map(|idx| sniffed.get(idx).copied().unwrap_or(25))
                        .collect();
                    let cols: Vec<Column> = desc
                        .iter()
                        .enumerate()
                        .map(|(idx, c)| Column {
                            name: c.name().to_owned(),
                            type_name: type_name_for_oid(col_oids[idx]),
                        })
                        .collect();
                    sink.columns(cols).await.map_err(RunError::Sink)?;
                    sent_columns = true;
                }
                SimpleQueryMessage::Row(row) => {
                    if !sent_columns {
                        let sniffed = oid_queue
                            .as_ref()
                            .and_then(|q| q.lock().pop_front())
                            .unwrap_or_default();
                        col_oids = (0..row.columns().len())
                            .map(|idx| sniffed.get(idx).copied().unwrap_or(25))
                            .collect();
                        let cols: Vec<Column> = row
                            .columns()
                            .iter()
                            .enumerate()
                            .map(|(idx, c)| Column {
                                name: c.name().to_owned(),
                                type_name: type_name_for_oid(col_oids[idx]),
                            })
                            .collect();
                        sink.columns(cols).await.map_err(RunError::Sink)?;
                        sent_columns = true;
                    }
                    if out.row_count >= max_rows {
                        out.truncated = true;
                        cancel_guard.trigger_now();
                        return Ok(out);
                    }
                    let mut cells = Vec::with_capacity(col_oids.len());
                    for (idx, &oid) in col_oids.iter().enumerate() {
                        let val = match row.get(idx) {
                            None => Value::Null,
                            Some(text) => decode_pg_text(oid, text)?,
                        };
                        cells.push(val);
                    }
                    match sink.row(cells).await.map_err(RunError::Sink)? {
                        RowControl::Continue => out.row_count += 1,
                        RowControl::Stop => {
                            out.truncated = true;
                            cancel_guard.trigger_now();
                            return Ok(out);
                        }
                    }
                }
                SimpleQueryMessage::CommandComplete(_) => {}
                _ => {}
            }
        }
        if !sent_columns {
            sink.columns(Vec::new()).await.map_err(RunError::Sink)?;
        }
        Ok(out)
    }

    fn classify_pg_error(&self, err: &tokio_postgres::Error) -> RunError {
        if let Some(db_err) = err.as_db_error() {
            let safe_msg = redact_secrets(db_err.message(), &self.secrets);
            return classify_sqlstate(db_err.code().code(), &safe_msg);
        }
        let safe_msg = redact_secrets(&err.to_string(), &self.secrets);
        RunError::Unreachable {
            detail: Some(safe_msg),
        }
    }
}

/// Opens a Postgres executor using [`Mode::Any`] egress.
pub async fn open_postgres(dsn: &str, max_conns: usize) -> Result<PostgresExecutor, RunError> {
    open_pg(dsn, max_conns, false, Mode::Any).await
}

/// Opens a Postgres executor enforcing `mode` on outbound dials.
pub async fn open_postgres_with_mode(
    dsn: &str,
    max_conns: usize,
    mode: Mode,
) -> Result<PostgresExecutor, RunError> {
    open_pg(dsn, max_conns, false, mode).await
}

/// Opens a Redshift executor (simple-query protocol with client-side arg inlining)
/// enforcing `mode` on outbound dials.
pub async fn open_redshift(
    dsn: &str,
    max_conns: usize,
    mode: Mode,
) -> Result<PostgresExecutor, RunError> {
    open_pg(dsn, max_conns, true, mode).await
}

async fn open_pg(
    dsn: &str,
    max_conns: usize,
    simple_protocol: bool,
    mode: Mode,
) -> Result<PostgresExecutor, RunError> {
    let parsed = parse_dsn(dsn).map_err(|_| RunError::opaque_unreachable())?;
    let guard = Guard::new(mode);
    let targets = extract_targets(&parsed.config, guard.is_restricted())
        .map_err(|_| RunError::opaque_unreachable())?;
    let tls = PgTls::new(parsed.tls_policy).map_err(|_| RunError::opaque_unreachable())?;
    let secrets = Arc::new(parsed.secrets);
    let simple_oids = simple_protocol.then(|| Arc::new(SimpleOidRegistry::default()));

    let connect_timeout = parsed
        .config
        .get_connect_timeout()
        .copied()
        .unwrap_or(DEFAULT_DIAL_TIMEOUT);

    let connector = GuardedConnect {
        guard,
        targets: targets.clone(),
        connect_timeout,
        tls: tls.clone(),
        tls_policy: parsed.tls_policy,
        simple_oids: simple_oids.clone(),
    };
    let manager = Manager::from_connect(
        parsed.config,
        connector,
        ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        },
    );

    let pool_size = if max_conns > 0 {
        max_conns
    } else {
        DEFAULT_POOL_MAX_CONNS
    };
    let mut builder = Pool::builder(manager)
        .config(PoolConfig::new(pool_size))
        .runtime(Runtime::Tokio1);
    if let Some(ref registry) = simple_oids {
        let reg = Arc::clone(registry);
        builder = builder.post_create(Hook::async_fn(move |client, _metrics| {
            let reg = Arc::clone(&reg);
            Box::pin(async move {
                let tag_id = reg.next_tag_id();
                let sql = format!("SELECT 1 AS {CONN_TAG_PREFIX}{tag_id}");
                if let Err(err) = client.simple_query(&sql).await {
                    return Err(deadpool_postgres::HookError::Backend(err));
                }
                let cache_ptr = Arc::as_ptr(&client.statement_cache) as usize;
                reg.bind_client(cache_ptr, tag_id);
                Ok(())
            })
        }));
    }
    let pool = builder
        .build()
        .map_err(|_| RunError::opaque_unreachable())?;

    let executor = PostgresExecutor {
        pool,
        simple_protocol,
        simple_oids,
        guard,
        targets,
        tls,
        secrets,
    };

    if let Err(err) = executor.ping(Some(connect_timeout)).await {
        executor.close().await;
        return Err(err);
    }

    Ok(executor)
}

/// Sends an out-of-band Postgres `CancelRequest` if a query is abandoned early
/// (timeout, client disconnect, or row-cap truncation).
struct CancelOnDrop {
    pub(super) token: CancelToken,
    pub(super) guard: Guard,
    pub(super) targets: Vec<(String, u16)>,
    pub(super) tls: PgTls,
    armed: std::sync::atomic::AtomicBool,
}

impl CancelOnDrop {
    pub(super) fn new(
        token: CancelToken,
        guard: Guard,
        targets: Vec<(String, u16)>,
        tls: PgTls,
    ) -> Self {
        Self {
            token,
            guard,
            targets,
            tls,
            armed: std::sync::atomic::AtomicBool::new(true),
        }
    }

    fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }

    fn trigger_now(&self) {
        if self.armed.swap(false, Ordering::AcqRel) {
            self.spawn_cancel();
        }
    }

    fn spawn_cancel(&self) {
        let token = self.token.clone();
        let guard = self.guard;
        let targets = self.targets.clone();
        let tls = self.tls.clone();
        tokio::spawn(async move {
            for (host, port) in targets {
                if let Ok(stream) = guard.connect(&host, port, CANCEL_TIMEOUT).await {
                    let _ = tls.cancel(token, &host, stream).await;
                    break;
                }
            }
        });
    }
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if *self.armed.get_mut() {
            self.spawn_cancel();
        }
    }
}
