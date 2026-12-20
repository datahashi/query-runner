//! Process boot, CLI flags, TLS/HTTP listeners, signal handling, reload, and hosted sync wiring.

mod serve;

use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::{fs, io};

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::config::{SharedConfig, Snapshot};

#[cfg(feature = "hosted-sync")]
use crate::hostedsync::{
    self, AwsS3Client, AwsSecretFetcher, FILES_BUCKET_ENV, FILES_ROOT_ENV, FileSyncer, Syncer,
};
use crate::http::{AsyncReloadCallback, Server, ServerOptions, WarnCallback};
use crate::log::{self, Event};
use crate::pause::PauseFile;
use crate::{audit, config, policy};

use serve::{bind_listener, load_tls_acceptor, serve_listener};

/// Default configuration path when neither `-config` nor `QUERY_RUNNER_CONFIG` is set.
pub const DEFAULT_CONFIG_PATH: &str = "config.yaml";

/// Environment variable naming the configuration file or directory.
pub const CONFIG_ENV: &str = "QUERY_RUNNER_CONFIG";

/// Environment variable naming the AWS Secrets Manager secret ID for hosted sync.
pub const HOSTED_SECRET_ID_ENV: &str = "HOSTED_RUNNER_AWS_SECRET_ID";

/// Environment variable naming the prefix under which each hosted source has its own secret.
pub const HOSTED_SECRET_PREFIX_ENV: &str = "HOSTED_RUNNER_AWS_SECRET_PREFIX";

/// Environment variable configuring the hosted Secrets Manager sync period.
pub const HOSTED_SYNC_INTERVAL_ENV: &str = "HOSTED_RUNNER_SYNC_INTERVAL";

/// Environment variable configuring the S3 DuckDB files sync period.
pub const FILES_SYNC_INTERVAL_ENV: &str = "QUERY_RUNNER_FILES_SYNC_INTERVAL";

/// Default interval between periodic hosted secret or file syncs.
pub const DEFAULT_SYNC_INTERVAL: Duration = Duration::from_secs(30);

/// Maximum time allowed to read HTTP request headers on public and admin listeners.
pub const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum idle duration between keep-alive HTTP requests.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Maximum time allowed for in-flight HTTP requests to drain during graceful shutdown.
pub const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10);

/// Environment lookup callback used during boot and config reloads.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Parsed CLI flags for `query-runner`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub config_path: PathBuf,
}

/// HTTP listener timeout settings applied to both public and admin servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpServerConfig {
    pub addr: String,
    pub read_header_timeout: Duration,
    pub idle_timeout: Duration,
}

impl HttpServerConfig {
    /// Creates an HTTP listener configuration with the runner's standard header and idle timeouts.
    pub fn new(addr: impl Into<String>) -> Self {
        Self {
            addr: addr.into(),
            read_header_timeout: READ_HEADER_TIMEOUT,
            idle_timeout: IDLE_TIMEOUT,
        }
    }
}

/// Errors returned while booting or running the process.
#[derive(Debug, thiserror::Error)]
pub enum BootError {
    #[error("{0}")]
    Flags(String),

    #[error("hosted runner sync: {0}")]
    HostedSync(String),

    #[error("files sync s3 client: {0}")]
    FileSync(String),

    #[error("load config: {0}")]
    LoadConfig(#[from] config::ConfigError),

    #[error("open audit log: {0}")]
    AuditLog(#[from] audit::OpenError),

    #[error("load tls: {0}")]
    Tls(String),

    #[error("bind {addr}: {source}")]
    Bind { addr: String, source: io::Error },

    #[error("serve: {0}")]
    Serve(String),
}

/// Configuration for [`start`], allowing tests to override environment lookups,
/// warnings, and optional hosted syncers while exercising the full boot sequence.
pub struct BootOptions {
    pub config_path: PathBuf,
    pub env: EnvLookup,
    pub warn: WarnCallback,
    pub info: WarnCallback,
    #[cfg(feature = "hosted-sync")]
    pub secret_syncer: Option<Arc<Syncer>>,
    #[cfg(feature = "hosted-sync")]
    pub file_syncer: Option<Arc<FileSyncer>>,
}

impl BootOptions {
    /// Creates boot options targeting `config_path` with system environment lookups
    /// and structured JSON logging.
    pub fn new(config_path: impl Into<PathBuf>) -> Self {
        Self {
            config_path: config_path.into(),
            env: Arc::new(config::system_env),
            warn: Arc::new(log_warn),
            info: Arc::new(log_info),
            #[cfg(feature = "hosted-sync")]
            secret_syncer: None,
            #[cfg(feature = "hosted-sync")]
            file_syncer: None,
        }
    }

    /// Overrides environment variable lookup for boot and subsequent reloads.
    pub fn with_env(
        mut self,
        env: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.env = Arc::new(env);
        self
    }

    /// Overrides the operator warning sink.
    pub fn with_warn(mut self, warn: impl Fn(&Event) + Send + Sync + 'static) -> Self {
        self.warn = Arc::new(warn);
        self
    }

    /// Injects a pre-built Secrets Manager syncer (used by tests to avoid real AWS calls).
    #[cfg(feature = "hosted-sync")]
    pub fn with_secret_syncer(mut self, syncer: Arc<Syncer>) -> Self {
        self.secret_syncer = Some(syncer);
        self
    }
}

/// Parses command-line arguments (`-config <path>`, `--config=<path>`), falling back
/// to `QUERY_RUNNER_CONFIG` and then [`DEFAULT_CONFIG_PATH`].
pub fn parse_args(
    args: &[String],
    getenv: impl Fn(&str) -> Option<String>,
) -> Result<CliArgs, BootError> {
    let mut config_path = getenv(CONFIG_ENV).filter(|val| !val.is_empty());
    let mut index = 0;

    while index < args.len() {
        let arg = &args[index];
        if arg == "-config" || arg == "--config" {
            let Some(value) = args.get(index + 1) else {
                return Err(BootError::Flags(format!("flag needs an argument: {arg}")));
            };
            config_path = Some(value.clone());
            index += 2;
        } else if let Some(value) = arg
            .strip_prefix("-config=")
            .or_else(|| arg.strip_prefix("--config="))
        {
            config_path = Some(value.to_owned());
            index += 1;
        } else if arg == "-h" || arg == "-help" || arg == "--help" {
            return Err(BootError::Flags(
                "usage: query-runner [-config <path>]".to_owned(),
            ));
        } else if arg.starts_with('-') {
            return Err(BootError::Flags(format!("unknown flag: {arg}")));
        } else {
            return Err(BootError::Flags(format!("unexpected argument: {arg}")));
        }
    }

    let path = config_path
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| DEFAULT_CONFIG_PATH.to_owned());
    Ok(CliArgs {
        config_path: PathBuf::from(path),
    })
}

/// Parses environment variable `name` as a positive duration, returning `default` when
/// unset, empty, unparseable, or non-positive (`<= 0`).
pub fn env_duration(
    name: &str,
    default: Duration,
    getenv: impl Fn(&str) -> Option<String>,
    warn: impl Fn(&Event),
) -> Duration {
    let Some(raw) = getenv(name).filter(|val| !val.is_empty()) else {
        return default;
    };
    match config::parse_duration(&raw) {
        Err(_) => {
            warn(
                &Event::new("ignoring unparseable duration env var")
                    .field("name", name)
                    .field("value", format!("{raw:?}")),
            );
            default
        }
        Ok((negative, duration)) if negative || duration.is_zero() => {
            warn(
                &Event::new("ignoring non-positive duration env var")
                    .field("name", name)
                    .field("value", format!("{raw:?}")),
            );
            default
        }
        Ok((_, duration)) => duration,
    }
}

/// Resolves the configuration directory from `path` (parent directory for a file,
/// unchanged for a directory).
pub fn config_dir(path: &Path) -> PathBuf {
    match fs::metadata(path) {
        Ok(meta) if !meta.is_dir() => path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        _ => path.to_path_buf(),
    }
}

/// Live Query Runner instance with active public and admin HTTP listeners.
pub struct RunningRunner {
    public_addr: SocketAddr,
    admin_addr: SocketAddr,
    server: Server,
    audit: Arc<audit::Logger>,
    reload: AsyncReloadCallback,
    env: EnvLookup,
    warn: WarnCallback,
    info: WarnCallback,
    #[cfg(feature = "hosted-sync")]
    secret_syncer: Option<Arc<Syncer>>,
    #[cfg(feature = "hosted-sync")]
    file_syncer: Option<Arc<FileSyncer>>,
    shutdown_tx: watch::Sender<bool>,
    listener_errors: mpsc::Receiver<String>,
    public_task: JoinHandle<()>,
    admin_task: JoinHandle<()>,
}

impl std::fmt::Debug for RunningRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningRunner")
            .field("public_addr", &self.public_addr)
            .field("admin_addr", &self.admin_addr)
            .finish_non_exhaustive()
    }
}

impl RunningRunner {
    /// Returns the bound local socket address of the public listener.
    pub fn public_addr(&self) -> SocketAddr {
        self.public_addr
    }

    /// Returns the bound local socket address of the admin listener.
    pub fn admin_addr(&self) -> SocketAddr {
        self.admin_addr
    }

    /// Returns a reference to the shared HTTP server state.
    pub fn server(&self) -> &Server {
        &self.server
    }

    /// Reloads configuration (and syncs hosted files when configured), swapping the
    /// active snapshot on success or keeping the previous snapshot on error.
    pub async fn reload(&self, reason: &str) -> Result<(), String> {
        match (self.reload)().await {
            Ok(next) => {
                self.server.swap(next).await;
                (self.info)(&Event::new("reloaded config").field("reason", reason));
                Ok(())
            }
            Err(err) => {
                let message = err.to_string();
                (self.warn)(
                    &Event::new("reload refused")
                        .field("reason", reason)
                        .field("error", &message),
                );
                Err(message)
            }
        }
    }

    /// Handles a `SIGHUP` notification by reopening the audit log and reloading config.
    pub async fn handle_sighup(&self) {
        if let Err(err) = self.audit.reopen() {
            (self.warn)(&Event::new("reopen audit log failed on SIGHUP").field("error", err));
        }
        let _ = self.reload("SIGHUP").await;
    }

    /// Gracefully drains both HTTP listeners up to [`SHUTDOWN_TIMEOUT`], closes
    /// pooled warehouse executors, and flushes the audit log.
    pub async fn shutdown(self) -> Result<(), BootError> {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::join!(self.public_task, self.admin_task);
        self.server.close();
        let _ = self.audit.close();
        Ok(())
    }

    /// Runs the signal and periodic hosted-sync loop until `SIGINT`, `SIGTERM`, or
    /// a fatal listener error occurs, then performs graceful shutdown.
    pub async fn run_until_shutdown(mut self) -> Result<(), BootError> {
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|err| BootError::Serve(format!("register SIGTERM handler: {err}")))?;
        let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .map_err(|err| BootError::Serve(format!("register SIGHUP handler: {err}")))?;

        #[cfg(feature = "hosted-sync")]
        let mut secret_tick = self.secret_syncer.as_ref().map(|_| {
            let interval = env_duration(
                HOSTED_SYNC_INTERVAL_ENV,
                DEFAULT_SYNC_INTERVAL,
                |k| (self.env)(k),
                |m| (self.warn)(m),
            );
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker
        });
        #[cfg(feature = "hosted-sync")]
        if let Some(ticker) = &mut secret_tick {
            // WHY: initial sync already ran before startup; skip the immediate zero-delay tick.
            ticker.tick().await;
        }

        #[cfg(feature = "hosted-sync")]
        let mut files_tick = self.file_syncer.as_ref().map(|_| {
            let interval = env_duration(
                FILES_SYNC_INTERVAL_ENV,
                DEFAULT_SYNC_INTERVAL,
                |k| (self.env)(k),
                |m| (self.warn)(m),
            );
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker
        });
        #[cfg(feature = "hosted-sync")]
        if let Some(ticker) = &mut files_tick {
            ticker.tick().await;
        }

        let fatal_error: Option<String> = loop {
            tokio::select! {
                _ = &mut ctrl_c => {
                    break None;
                }
                _ = sigterm.recv() => {
                    break None;
                }
                _ = sighup.recv() => {
                    self.handle_sighup().await;
                }
                _ = wait_optional_tick(&mut secret_tick) => {
                    #[cfg(feature = "hosted-sync")]
                    if let Some(syncer) = &self.secret_syncer {
                        match syncer.sync().await {
                            Ok(true) => {
                                let _ = self.reload("hosted runner sync").await;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                (self.warn)(&Event::new("hosted runner sync failed").field("error", err));
                            }
                        }
                    }
                }
                _ = wait_optional_tick(&mut files_tick) => {
                    #[cfg(feature = "hosted-sync")]
                    if let Some(syncer) = &self.file_syncer {
                        let snap = self.server.snapshot();
                        match syncer.sync(&snap).await {
                            Ok(true) => {
                                let _ = self.reload("files sync").await;
                            }
                            Ok(false) => {}
                            Err(err) => {
                                (self.warn)(&Event::new("files sync failed").field("error", err));
                            }
                        }
                    }
                }
                Some(err) = self.listener_errors.recv() => {
                    break Some(err);
                }
            }
        };

        self.shutdown().await?;
        match fatal_error {
            Some(err) => Err(BootError::Serve(err)),
            None => Ok(()),
        }
    }
}

#[cfg(not(feature = "hosted-sync"))]
async fn wait_optional_tick(_ticker: &mut Option<()>) {
    std::future::pending::<()>().await;
}

#[cfg(feature = "hosted-sync")]
async fn wait_optional_tick(ticker: &mut Option<tokio::time::Interval>) {
    match ticker {
        Some(interval) => {
            interval.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Parses CLI arguments, boots the runner, and serves until `SIGINT`, `SIGTERM`, or
/// a fatal listener error.
pub async fn run(args: &[String]) -> Result<(), BootError> {
    let cli = parse_args(args, config::system_env)?;
    let runner = start(BootOptions::new(cli.config_path)).await?;
    runner.run_until_shutdown().await
}

/// Boots the Query Runner from `options`, binding both the public and admin listeners
/// before returning a live [`RunningRunner`] handle.
pub async fn start(options: BootOptions) -> Result<RunningRunner, BootError> {
    let BootOptions {
        config_path,
        env,
        warn,
        info,
        #[cfg(feature = "hosted-sync")]
        secret_syncer,
        #[cfg(feature = "hosted-sync")]
        file_syncer,
    } = options;

    #[cfg(feature = "hosted-sync")]
    let secret_syncer = match secret_syncer {
        Some(syncer) => Some(syncer),
        None => build_secret_syncer(&config_path, &env).await?,
    };

    #[cfg(feature = "hosted-sync")]
    if let Some(syncer) = &secret_syncer
        && let Err(err) = syncer.sync().await
    {
        // WHY: a boot-time AWS outage must not crash the runner; the next tick retries
        // against whatever tenant files are already on disk.
        warn(
            &Event::new(
                "hosted runner initial sync failed, continuing with what's already on disk",
            )
            .field("error", err),
        );
    }

    #[cfg(feature = "hosted-sync")]
    let file_syncer = match file_syncer {
        Some(syncer) => Some(syncer),
        None => build_file_syncer(&env).await?,
    };

    let snap = config::load(&config_path, |key| env(key))?;

    #[cfg(feature = "hosted-sync")]
    if let Some(syncer) = &file_syncer
        && let Err(err) = syncer.sync(&snap).await
    {
        // WHY: a boot-time S3 outage must not crash the runner; the next tick retries
        // against whatever warehouse files are already on disk.
        warn(
            &Event::new("files initial sync failed, continuing with what's already on disk")
                .field("error", err),
        );
    }

    if let Err(err) = policy::warm_parser() {
        warn(&Event::new("sql parser warmup failed").field("error", err));
    }

    let audit_path = snap.log.path.as_deref().unwrap_or("");
    let audit_warn = Arc::clone(&warn);
    let logger = Arc::new(audit::Logger::open(
        audit_path,
        Some(Box::new(move |msg| audit_warn(msg))),
    )?);

    let reload_callback = build_reload_callback(
        config_path,
        Arc::clone(&env),
        Arc::clone(&warn),
        #[cfg(feature = "hosted-sync")]
        file_syncer.clone(),
    );

    let public_cfg = HttpServerConfig::new(&snap.listen);
    let admin_cfg = HttpServerConfig::new(&snap.admin_listen);
    let tls_acceptor = match &snap.tls {
        Some(tls) => Some(load_tls_acceptor(tls)?),
        None => None,
    };

    let pause_file = env(config::STATE_DIR_ENV)
        .filter(|dir| !dir.is_empty())
        .map(PauseFile::in_dir)
        .unwrap_or_default();
    if pause_file.is_set() {
        warn(&Event::new("starting paused; resume to serve queries"));
    }

    let server = Server::new(
        ServerOptions::new(SharedConfig::new(snap))
            .with_pause_file(pause_file)
            .with_audit(Arc::clone(&logger))
            .with_async_reload(Arc::clone(&reload_callback))
            .with_warn(Arc::clone(&warn)),
    );

    let public_listener = bind_listener(&public_cfg.addr).await?;
    let public_addr = public_listener
        .local_addr()
        .map_err(|source| BootError::Bind {
            addr: public_cfg.addr.clone(),
            source,
        })?;

    let admin_listener = bind_listener(&admin_cfg.addr).await?;
    let admin_addr = admin_listener
        .local_addr()
        .map_err(|source| BootError::Bind {
            addr: admin_cfg.addr.clone(),
            source,
        })?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (err_tx, listener_errors) = mpsc::channel(2);

    let public_task = tokio::spawn(serve_listener(
        public_listener,
        server.public_router(),
        public_cfg,
        tls_acceptor,
        shutdown_rx.clone(),
        err_tx.clone(),
        Arc::clone(&warn),
    ));

    let admin_task = tokio::spawn(serve_listener(
        admin_listener,
        server.admin_router(),
        admin_cfg,
        None,
        shutdown_rx,
        err_tx,
        Arc::clone(&warn),
    ));

    Ok(RunningRunner {
        public_addr,
        admin_addr,
        server,
        audit: logger,
        reload: reload_callback,
        env,
        warn,
        info,
        #[cfg(feature = "hosted-sync")]
        secret_syncer,
        #[cfg(feature = "hosted-sync")]
        file_syncer,
        shutdown_tx,
        listener_errors,
        public_task,
        admin_task,
    })
}

#[cfg(feature = "hosted-sync")]
async fn build_secret_syncer(
    config_path: &Path,
    env: &EnvLookup,
) -> Result<Option<Arc<Syncer>>, BootError> {
    let secret_id = env(HOSTED_SECRET_ID_ENV).unwrap_or_default();
    let prefix = env(HOSTED_SECRET_PREFIX_ENV).unwrap_or_default();
    if secret_id.is_empty() && prefix.is_empty() {
        return Ok(None);
    }
    let setup = hostedsync::AwsSetup::discover(|key| env(key));
    let fetcher = AwsSecretFetcher::from_setup(&setup)
        .await
        .map_err(|err| BootError::HostedSync(err.to_string()))?;
    Ok(Some(Arc::new(
        Syncer::new(Arc::new(fetcher), secret_id, config_dir(config_path)).with_prefix(&prefix),
    )))
}

#[cfg(feature = "hosted-sync")]
async fn build_file_syncer(env: &EnvLookup) -> Result<Option<Arc<FileSyncer>>, BootError> {
    let Some(bucket) = env(FILES_BUCKET_ENV).filter(|val| !val.is_empty()) else {
        return Ok(None);
    };
    let setup = hostedsync::AwsSetup::discover(|key| env(key));
    let client = AwsS3Client::from_setup(&setup)
        .await
        .map_err(|err| BootError::FileSync(err.to_string()))?;
    let files_root = env(FILES_ROOT_ENV)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from);
    let env_clone = Arc::clone(env);
    Ok(Some(Arc::new(FileSyncer::with_env(
        Arc::new(client),
        Some(bucket),
        files_root,
        move |key| env_clone(key),
    ))))
}

fn build_reload_callback(
    config_path: PathBuf,
    env: EnvLookup,
    warn: WarnCallback,
    #[cfg(feature = "hosted-sync")] file_syncer: Option<Arc<FileSyncer>>,
) -> AsyncReloadCallback {
    Arc::new(move || {
        let config_path = config_path.clone();
        let env = Arc::clone(&env);
        let warn = Arc::clone(&warn);
        #[cfg(feature = "hosted-sync")]
        let file_syncer = file_syncer.clone();

        Box::pin(async move {
            let next: Snapshot = config::load(&config_path, |key| env(key))
                .map_err(|err| -> Box<dyn Error + Send + Sync> { Box::new(err) })?;

            #[cfg(feature = "hosted-sync")]
            if let Some(syncer) = &file_syncer
                && let Err(err) = syncer.sync(&next).await
            {
                warn(&Event::new("files sync failed during reload").field("error", err));
            }
            let _ = &warn;

            Ok(next)
        })
    })
}

/// Writes an informational event to the server log.
pub fn log_info(event: &Event) {
    log::emit(log::Level::Info, event);
}

/// Writes a warning to the server log.
pub fn log_warn(event: &Event) {
    log::emit(log::Level::Warn, event);
}

/// Writes an error to the server log.
pub fn log_error(event: &Event) {
    log::emit(log::Level::Error, event);
}
