//! Out-of-process warehouse executor for Snowflake, BigQuery, and Databricks.
//!
//! Each warehouse pool owns at most one lazily started sidecar child process
//! speaking line-delimited JSON over stdin/stdout. Credentials (the DSN) travel
//! only in the initial `open` message over stdin—never in command-line
//! arguments, environment variables, stderr, or error strings.

use crate::BoxFuture;
mod session;
mod wire;

use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use parking_lot::Mutex as SyncMutex;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::Instant;

use crate::egress::{Guard, Mode};
use crate::run::collect::collect_query;
use crate::run::error::{classify_sqlstate, redact_secrets};
use crate::run::{Executor, QueryResult, RowControl, RowSink, RunError, StreamResult};

use session::{
    LiveSession, PendingGuard, PendingMap, SessionEvent, await_with_deadline, write_and_flush,
};
use wire::{
    ClientMessage, OpenReply, ServerMessage, WireError, cell_rule, classify_bigquery_reason,
    encode_row,
};

/// Environment variable overriding the sidecar executable path.
pub const SIDECAR_BIN_ENV: &str = "QUERY_RUNNER_SIDECAR";

/// Default path to the sidecar executable inside the container image.
pub const DEFAULT_SIDECAR_BIN: &str = "/usr/local/bin/query-runner-sidecar";

const DEFAULT_MAX_CONNS: usize = 4;

const OPEN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

const MAX_STDERR_CAPTURE_BYTES: usize = 16 * 1024;

/// Events buffered per in-flight query before the reader waits for the consumer.
const QUERY_EVENT_BUFFER: usize = 256;

/// The only environment variables the sidecar child inherits: the runner's
/// own environment carries AWS credentials and other warehouses' DSNs.
pub const SIDECAR_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "TZ",
    "LANG",
    "LC_ALL",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GOMAXPROCS",
    "GOMEMLIMIT",
    "GOGC",
];

/// Engines routed to the sidecar process.
const SIDECAR_ENGINES: &[&str] = &["snowflake", "bigquery", "databricks"];

/// Reports whether `engine` executes through the sidecar process.
pub fn is_sidecar_engine(engine: &str) -> bool {
    SIDECAR_ENGINES.contains(&engine)
}

/// Configuration for one [`SidecarExecutor`] warehouse pool.
#[derive(Clone)]
pub struct SidecarConfig {
    pub engine: String,
    pub dsn: String,
    pub max_conns: usize,
    pub egress: Mode,
    pub allow_private: bool,
    pub binary: PathBuf,
}

impl fmt::Debug for SidecarConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarConfig")
            .field("engine", &self.engine)
            .field("dsn", &"[redacted]")
            .field("max_conns", &self.max_conns)
            .field("egress", &self.egress)
            .field("allow_private", &self.allow_private)
            .field("binary", &self.binary)
            .finish()
    }
}

/// Live stdio transport returned by a [`SidecarSpawner`].
pub struct SpawnedSidecar {
    stdout: Box<dyn AsyncRead + Send + Unpin>,
    stdin: Box<dyn AsyncWrite + Send + Unpin>,
    pid: Option<u32>,
    child: Option<Child>,
    stderr_buf: Arc<SyncMutex<String>>,
}

impl SpawnedSidecar {
    /// Wraps an arbitrary async reader/writer pair (such as an in-memory duplex)
    /// as a spawned sidecar transport.
    pub fn from_pipes(
        stdout: Box<dyn AsyncRead + Send + Unpin>,
        stdin: Box<dyn AsyncWrite + Send + Unpin>,
    ) -> Self {
        Self {
            stdout,
            stdin,
            pid: None,
            child: None,
            stderr_buf: Arc::new(SyncMutex::new(String::new())),
        }
    }
}

/// Factory seam for starting a sidecar child process or in-memory test double.
pub trait SidecarSpawner: Send + Sync {
    /// Spawns a fresh sidecar transport ready to receive the initial `open` message.
    fn spawn<'a>(&'a self) -> BoxFuture<'a, Result<SpawnedSidecar, RunError>>;
}

struct ProcessSidecarSpawner {
    binary: PathBuf,
    secrets: Vec<String>,
}

impl SidecarSpawner for ProcessSidecarSpawner {
    fn spawn<'a>(&'a self) -> BoxFuture<'a, Result<SpawnedSidecar, RunError>> {
        Box::pin(async move {
            let mut cmd = Command::new(&self.binary);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                // WHY: the private-egress override travels in the `open` message, and
                // nothing else of the runner's environment is the sidecar's business.
                .env_clear()
                .envs(
                    SIDECAR_ENV_ALLOWLIST
                        .iter()
                        .filter_map(|name| std::env::var_os(name).map(|value| (*name, value))),
                )
                .kill_on_drop(true);

            let mut child = cmd.spawn().map_err(|err| RunError::Unreachable {
                detail: Some(redact_secrets(
                    &format!("failed to start sidecar: {err}"),
                    &self.secrets,
                )),
            })?;

            let pid = child.id();
            let stdin = child.stdin.take().ok_or_else(|| RunError::Unreachable {
                detail: Some("sidecar stdin unavailable".to_owned()),
            })?;
            let stdout = child.stdout.take().ok_or_else(|| RunError::Unreachable {
                detail: Some("sidecar stdout unavailable".to_owned()),
            })?;
            let stderr = child.stderr.take();
            let stderr_buf = Arc::new(SyncMutex::new(String::new()));

            if let Some(stderr_pipe) = stderr {
                let buf = Arc::clone(&stderr_buf);
                let secrets = self.secrets.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stderr_pipe);
                    let mut line = String::new();
                    while let Ok(n) = reader.read_line(&mut line).await {
                        if n == 0 {
                            break;
                        }
                        let scrubbed = redact_secrets(&line, &secrets);
                        let mut guard = buf.lock();
                        if guard.len() + scrubbed.len() <= MAX_STDERR_CAPTURE_BYTES {
                            guard.push_str(&scrubbed);
                        }
                        line.clear();
                    }
                });
            }

            Ok(SpawnedSidecar {
                stdout: Box::new(stdout),
                stdin: Box::new(stdin),
                pid,
                child: Some(child),
                stderr_buf,
            })
        })
    }
}

/// Warehouse [`Executor`] backed by a lazily spawned sidecar child process.
pub struct SidecarExecutor {
    config: SidecarConfig,
    secrets: Vec<String>,
    spawner: Arc<dyn SidecarSpawner>,
    slots: Arc<Semaphore>,
    session: Mutex<Option<Arc<LiveSession>>>,
    live_pid: Arc<SyncMutex<Option<u32>>>,
    stderr_buf: Arc<SyncMutex<Arc<SyncMutex<String>>>>,
}

impl fmt::Debug for SidecarExecutor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SidecarExecutor")
            .field("config", &self.config)
            .finish()
    }
}

impl SidecarExecutor {
    /// Creates a lazy sidecar executor that spawns the binary named in `config.binary`.
    pub fn new(config: SidecarConfig) -> Self {
        let secrets = dsn_secrets(&config.dsn);
        let spawner = Arc::new(ProcessSidecarSpawner {
            binary: config.binary.clone(),
            secrets,
        });
        Self::with_spawner(config, spawner)
    }

    /// Creates a lazy sidecar executor using a custom [`SidecarSpawner`].
    pub fn with_spawner(config: SidecarConfig, spawner: Arc<dyn SidecarSpawner>) -> Self {
        let secrets = dsn_secrets(&config.dsn);
        let max_conns = normalized_max_conns(config.max_conns);
        Self {
            config,
            secrets,
            spawner,
            slots: Arc::new(Semaphore::new(max_conns)),
            session: Mutex::new(None),
            live_pid: Arc::new(SyncMutex::new(None)),
            stderr_buf: Arc::new(SyncMutex::new(Arc::new(SyncMutex::new(String::new())))),
        }
    }

    /// Returns the OS process identifier of the currently live sidecar child, if any.
    pub fn child_pid(&self) -> Option<u32> {
        *self.live_pid.lock()
    }

    /// Returns scrubbed stderr lines captured from the most recent sidecar child.
    pub fn captured_stderr(&self) -> String {
        let inner = Arc::clone(&self.stderr_buf.lock());
        inner.lock().clone()
    }

    async fn ensure_session(&self) -> Result<Arc<LiveSession>, RunError> {
        let mut guard = self.session.lock().await;
        if let Some(existing) = guard.as_ref()
            && !existing.is_dead()
        {
            return Ok(Arc::clone(existing));
        }
        *guard = None;

        let mut spawned = self.spawner.spawn().await?;
        *self.live_pid.lock() = spawned.pid;
        *self.stderr_buf.lock() = Arc::clone(&spawned.stderr_buf);

        let max_conns = normalized_max_conns(self.config.max_conns);
        let open_msg = ClientMessage::Open {
            engine: &self.config.engine,
            dsn: &self.config.dsn,
            max_conns,
            egress: self.config.egress.as_str(),
            allow_private: self.config.allow_private,
        };
        let mut encoded =
            serde_json::to_string(&open_msg).map_err(|err| RunError::Unreachable {
                detail: Some(self.scrub(&format!("sidecar encode error: {err}"))),
            })?;
        encoded.push('\n');

        if let Err(err) = write_and_flush(&mut spawned.stdin, encoded.as_bytes()).await {
            self.clear_pid();
            return Err(RunError::Unreachable {
                detail: Some(self.scrub(&format!("sidecar open write failed: {err}"))),
            });
        }

        let mut reader = BufReader::new(spawned.stdout);
        let mut first_line = String::new();
        let read_res =
            tokio::time::timeout(OPEN_HANDSHAKE_TIMEOUT, reader.read_line(&mut first_line)).await;

        let bytes_read = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(err)) => {
                self.clear_pid();
                return Err(RunError::Unreachable {
                    detail: Some(self.scrub(&format!("sidecar open read failed: {err}"))),
                });
            }
            Err(_) => {
                self.clear_pid();
                return Err(RunError::Unreachable {
                    detail: Some("sidecar open handshake timed out".to_owned()),
                });
            }
        };

        if bytes_read == 0 {
            self.clear_pid();
            return Err(RunError::Unreachable {
                detail: Some("sidecar exited during open handshake".to_owned()),
            });
        }

        let reply: OpenReply = serde_json::from_str(first_line.trim()).map_err(|err| {
            self.clear_pid();
            RunError::Unreachable {
                detail: Some(self.scrub(&format!("sidecar malformed open reply: {err}"))),
            }
        })?;

        match reply {
            OpenReply::Opened => {}
            OpenReply::OpenError { detail } => {
                self.clear_pid();
                let scrubbed = self.scrub(&detail);
                let detail = (!scrubbed.is_empty()).then_some(scrubbed);
                return Err(RunError::Unreachable { detail });
            }
        }

        let pending: PendingMap = Arc::new(SyncMutex::new(HashMap::new()));
        let dead = Arc::new(AtomicBool::new(false));
        let pending_reader = Arc::clone(&pending);
        let dead_reader = Arc::clone(&dead);
        let live_pid_reader = Arc::clone(&self.live_pid);

        let reader_task = tokio::spawn(async move {
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let Ok(msg) = serde_json::from_str::<ServerMessage>(trimmed) else {
                            continue;
                        };
                        let event = if let Some(columns) = msg.columns {
                            Some(SessionEvent::Columns(columns))
                        } else if let Some(row) = msg.row {
                            Some(SessionEvent::Row(row))
                        } else if let Some(done) = msg.done {
                            Some(SessionEvent::Done(done))
                        } else {
                            msg.error.map(SessionEvent::Error)
                        };
                        let Some(event) = event else {
                            continue;
                        };
                        let is_terminal =
                            matches!(event, SessionEvent::Done(_) | SessionEvent::Error(_));
                        let sender = {
                            let mut map = pending_reader.lock();
                            if is_terminal {
                                map.remove(&msg.id)
                            } else {
                                map.get(&msg.id).cloned()
                            }
                        };
                        // WHY: waiting here gives a slow consumer back-pressure all the way to the
                        // sidecar instead of buffering every row of a large result in memory.
                        if let Some(tx) = sender {
                            let _ = tx.send(event).await;
                        }
                    }
                }
            }
            dead_reader.store(true, Ordering::SeqCst);
            *live_pid_reader.lock() = None;
            pending_reader.lock().clear();
        });

        let session = Arc::new(LiveSession {
            next_id: AtomicU64::new(1),
            writer: Mutex::new(spawned.stdin),
            pending,
            dead,
            reader_task,
            child: SyncMutex::new(spawned.child),
            live_pid: Arc::clone(&self.live_pid),
        });
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }

    fn clear_pid(&self) {
        *self.live_pid.lock() = None;
    }

    fn scrub(&self, text: &str) -> String {
        redact_secrets(text, &self.secrets)
    }

    fn map_wire_error(&self, err: WireError) -> RunError {
        if err.class == "timeout" {
            return RunError::Timeout;
        }
        let detail = self.scrub(&err.detail);
        if err.class == "argument" {
            return RunError::query_failed("invalid argument", detail);
        }
        let sqlstate = err.sqlstate.filter(|code| !code.is_empty());
        let reason = err.reason.filter(|reason| !reason.is_empty());
        match (sqlstate, reason) {
            (Some(code), _) => classify_sqlstate(&code, &detail),
            (None, Some(reason)) => classify_bigquery_reason(&reason, detail),
            (None, None) => RunError::Unreachable {
                detail: (!detail.is_empty()).then_some(detail),
            },
        }
    }
}

impl Executor for SidecarExecutor {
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
            let deadline = timeout.map(|d| Instant::now() + d);
            let _permit = await_with_deadline(deadline, self.slots.acquire())
                .await?
                .map_err(|_| RunError::opaque_unreachable())?;

            let session = await_with_deadline(deadline, self.ensure_session()).await??;

            let id = session.alloc_id();
            let mut rx = session.register(id);
            let guard = PendingGuard::new(Arc::clone(&session), id);
            let effective_max_rows = max_rows.max(1);
            let timeout_ms = timeout
                .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
                .unwrap_or(0);

            if let Err(err) = session
                .send(&ClientMessage::Query {
                    id,
                    sql,
                    args,
                    max_rows: effective_max_rows,
                    timeout_ms,
                })
                .await
            {
                guard.finish();
                return Err(err);
            }

            let mut out = StreamResult::default();
            let mut rules = Vec::new();
            loop {
                let next_event = match await_with_deadline(deadline, rx.recv()).await {
                    Ok(event) => event,
                    Err(RunError::Timeout) => {
                        guard.finish();
                        let _ = session.send(&ClientMessage::Cancel { id }).await;
                        return Err(RunError::Timeout);
                    }
                    Err(err) => {
                        guard.finish();
                        return Err(err);
                    }
                };

                match next_event {
                    None => {
                        guard.finish();
                        return Err(RunError::Unreachable {
                            detail: Some("sidecar process exited mid-query".to_owned()),
                        });
                    }
                    Some(SessionEvent::Columns(cols)) => {
                        rules = cols.iter().map(|col| cell_rule(&col.type_name)).collect();
                        if let Err(err) = sink.columns(cols).await {
                            guard.finish();
                            let _ = session.send(&ClientMessage::Cancel { id }).await;
                            return Err(RunError::Sink(err));
                        }
                    }
                    Some(SessionEvent::Row(row)) => {
                        if out.row_count >= effective_max_rows {
                            out.truncated = true;
                            guard.finish();
                            let _ = session.send(&ClientMessage::Cancel { id }).await;
                            return Ok(out);
                        }
                        let row = match encode_row(&rules, row) {
                            Ok(row) => row,
                            Err(err) => {
                                guard.finish();
                                let _ = session.send(&ClientMessage::Cancel { id }).await;
                                return Err(err);
                            }
                        };
                        match sink.row(row).await {
                            Ok(RowControl::Continue) => {
                                out.row_count += 1;
                            }
                            Ok(RowControl::Stop) => {
                                out.truncated = true;
                                guard.finish();
                                let _ = session.send(&ClientMessage::Cancel { id }).await;
                                return Ok(out);
                            }
                            Err(err) => {
                                guard.finish();
                                let _ = session.send(&ClientMessage::Cancel { id }).await;
                                return Err(RunError::Sink(err));
                            }
                        }
                    }
                    Some(SessionEvent::Done(done)) => {
                        guard.finish();
                        out.truncated = out.truncated || done.truncated;
                        out.bytes_scanned = done.bytes_scanned;
                        return Ok(out);
                    }
                    Some(SessionEvent::Error(err)) => {
                        guard.finish();
                        return Err(self.map_wire_error(err));
                    }
                }
            }
        })
    }

    fn ping<'a>(&'a self, timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move {
            let deadline = timeout.map(|d| Instant::now() + d);
            let _permit = await_with_deadline(deadline, self.slots.acquire())
                .await?
                .map_err(|_| RunError::opaque_unreachable())?;

            let session = await_with_deadline(deadline, self.ensure_session()).await??;
            let id = session.alloc_id();
            let mut rx = session.register(id);
            if let Err(err) = session.send(&ClientMessage::Ping { id }).await {
                session.unregister(id);
                return Err(err);
            }

            let event = match await_with_deadline(deadline, rx.recv()).await {
                Ok(ev) => ev,
                Err(RunError::Timeout) => {
                    session.unregister(id);
                    let _ = session.send(&ClientMessage::Cancel { id }).await;
                    return Err(RunError::Timeout);
                }
                Err(err) => {
                    session.unregister(id);
                    return Err(err);
                }
            };
            session.unregister(id);

            match event {
                Some(SessionEvent::Done(_)) => Ok(()),
                Some(SessionEvent::Error(err)) => Err(self.map_wire_error(err)),
                _ => Err(RunError::Unreachable {
                    detail: Some("sidecar process exited during ping".to_owned()),
                }),
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let session = self.session.lock().await.take();
            if let Some(sess) = session {
                sess.shutdown().await;
            }
            self.clear_pid();
        })
    }
}

/// Opens a lazily started [`SidecarExecutor`] for `"snowflake"`, `"bigquery"`, or
/// `"databricks"`, resolving the sidecar binary from [`SIDECAR_BIN_ENV`] and the
/// private-egress override from [`crate::egress::ALLOW_PRIVATE_ENV`].
pub fn open_sidecar(
    engine: &str,
    dsn: &str,
    max_conns: usize,
    mode: Mode,
) -> Result<SidecarExecutor, RunError> {
    if !is_sidecar_engine(engine) {
        return Err(RunError::Unreachable {
            detail: Some(format!("unsupported engine {engine:?}")),
        });
    }
    let binary = std::env::var_os(SIDECAR_BIN_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SIDECAR_BIN));
    let allow_private = !Guard::new(Mode::PublicOnly).is_restricted();
    Ok(SidecarExecutor::new(SidecarConfig {
        engine: engine.to_owned(),
        dsn: dsn.to_owned(),
        max_conns,
        egress: mode,
        allow_private,
        binary,
    }))
}

fn normalized_max_conns(max_conns: usize) -> usize {
    if max_conns == 0 {
        DEFAULT_MAX_CONNS
    } else {
        max_conns
    }
}

fn dsn_secrets(dsn: &str) -> Vec<String> {
    let mut secrets = Vec::new();
    if !dsn.is_empty() {
        secrets.push(dsn.to_owned());
    }
    // Extract credential section before '@' (e.g., user:pass@host or token:pat@host).
    let without_scheme = dsn.split_once("://").map_or(dsn, |(_, rest)| rest);
    if let Some((userinfo, _)) = without_scheme.split_once('@') {
        if !userinfo.is_empty() {
            secrets.push(userinfo.to_owned());
        }
        if let Some((_, pass)) = userinfo.split_once(':')
            && !pass.is_empty()
        {
            secrets.push(pass.to_owned());
            let decoded = crate::run::percent_decode(pass);
            if !decoded.is_empty() && decoded != pass {
                secrets.push(decoded);
            }
        }
    }
    // Extract query parameter values such as credJSON or privateKey.
    if let Some((_, query)) = dsn.split_once('?') {
        for pair in query.split('&') {
            if let Some((key, val)) = pair.split_once('=')
                && !val.is_empty()
                && matches!(key, "credJSON" | "privateKey" | "passcode" | "token")
            {
                secrets.push(val.to_owned());
            }
        }
    }
    secrets
}
