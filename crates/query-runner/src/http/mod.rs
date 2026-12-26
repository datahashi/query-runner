//! HTTP server state, pause switch, concurrency limits, pool cache, and public/admin routers.

use crate::BoxFuture;
mod admin;
mod error;
mod metrics;
mod pool;
mod public;
mod stream;

use std::collections::HashMap;
use std::error::Error;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use axum::Router;

use crate::audit;
use crate::config::{Engine, SharedConfig, Snapshot, Warehouse};
use crate::log::Event;
use crate::pause::PauseFile;
use crate::run::{Executor, RunError};
use crate::schema::{self, SchemaError};

pub use error::{JSON_CONTENT_TYPE, NDJSON_CONTENT_TYPE};
pub use pool::{ExecutorFactory, MAX_POOL_CONNS, warehouse_pool_size};
pub use public::filter_catalog;

use pool::{DefaultExecutorFactory, PoolCache};

/// Clock callback returning the current wall-clock time for audit timestamps
/// and response durations.
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Callback invoked for operator-facing warnings (driver failures, unreachable
/// warehouses). Must never be exposed in HTTP response bodies.
pub type WarnCallback = Arc<dyn Fn(&Event) + Send + Sync>;

/// Callback invoked by `POST /admin/v1/reload` to load a new configuration snapshot.
pub type ReloadCallback =
    Arc<dyn Fn() -> Result<Snapshot, Box<dyn Error + Send + Sync>> + Send + Sync>;

/// Asynchronous callback invoked by `POST /admin/v1/reload` when reload performs async work
/// such as syncing hosted warehouse files before swapping snapshots.
pub type AsyncReloadCallback = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = Result<Snapshot, Box<dyn Error + Send + Sync>>> + Send>>
        + Send
        + Sync,
>;

pub(crate) enum ReloadHook {
    Sync(ReloadCallback),
    Async(AsyncReloadCallback),
}

impl ReloadHook {
    pub(crate) async fn call(&self) -> Result<Snapshot, Box<dyn Error + Send + Sync>> {
        match self {
            Self::Sync(callback) => callback(),
            Self::Async(callback) => callback().await,
        }
    }
}

/// Seam for introspecting a warehouse catalog during `POST /v1/schema`.
///
/// Production code uses [`schema::Introspector`]; tests may substitute a fake.
pub trait CatalogIntrospector: Send + Sync {
    /// Introspects `schemas` for `engine` using `exec`, giving each catalog query `timeout`.
    fn introspect<'a>(
        &'a self,
        exec: Arc<dyn Executor>,
        engine: Engine,
        schemas: &'a [String],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<schema::Catalog, SchemaError>>;
}

struct DefaultCatalogIntrospector;

impl CatalogIntrospector for DefaultCatalogIntrospector {
    fn introspect<'a>(
        &'a self,
        exec: Arc<dyn Executor>,
        engine: Engine,
        schemas: &'a [String],
        timeout: Duration,
    ) -> BoxFuture<'a, Result<schema::Catalog, SchemaError>> {
        Box::pin(async move {
            schema::Introspector::new(exec.as_ref(), engine.as_str())
                .introspect(schemas, Some(timeout))
                .await
        })
    }
}

const OVERRIDE_NONE: u8 = 0;
const OVERRIDE_FALSE: u8 = 1;
const OVERRIDE_TRUE: u8 = 2;

/// Construction options for [`Server`].
pub struct ServerOptions {
    pub config: SharedConfig,
    pub audit: Option<Arc<audit::Logger>>,
    pub executor_factory: Option<Arc<dyn ExecutorFactory>>,
    pub introspector: Option<Arc<dyn CatalogIntrospector>>,
    pub reload: Option<ReloadCallback>,
    pub async_reload: Option<AsyncReloadCallback>,
    pub clock: Option<Clock>,
    pub warn: Option<WarnCallback>,
    pub wake_detector: Option<&'static crate::resume::Detector>,
    pub pause_file: PauseFile,
}

impl ServerOptions {
    /// Creates options using `config` and default production callbacks.
    pub fn new(config: SharedConfig) -> Self {
        Self {
            config,
            audit: None,
            executor_factory: None,
            introspector: None,
            reload: None,
            async_reload: None,
            clock: None,
            warn: None,
            wake_detector: None,
            pause_file: PauseFile::default(),
        }
    }

    /// Sets the audit logger used to record every authenticated request outcome.
    pub fn with_audit(mut self, audit: Arc<audit::Logger>) -> Self {
        self.audit = Some(audit);
        self
    }

    /// Overrides the warehouse executor factory (used by tests to inject fakes).
    pub fn with_executor_factory(mut self, factory: Arc<dyn ExecutorFactory>) -> Self {
        self.executor_factory = Some(factory);
        self
    }

    /// Overrides the detector that tells the server it woke from a VM suspend (used by tests to
    /// fake a wake).
    pub fn with_wake_detector(mut self, detector: &'static crate::resume::Detector) -> Self {
        self.wake_detector = Some(detector);
        self
    }

    /// Overrides the schema catalog introspector (used by tests to inject fakes).
    pub fn with_introspector(mut self, introspector: Arc<dyn CatalogIntrospector>) -> Self {
        self.introspector = Some(introspector);
        self
    }

    /// Sets the configuration reload callback invoked by `POST /admin/v1/reload`.
    pub fn with_reload(mut self, reload: ReloadCallback) -> Self {
        self.reload = Some(reload);
        self.async_reload = None;
        self
    }

    /// Sets an asynchronous configuration reload callback invoked by `POST /admin/v1/reload`.
    pub fn with_async_reload(mut self, reload: AsyncReloadCallback) -> Self {
        self.async_reload = Some(reload);
        self.reload = None;
        self
    }

    /// Overrides the clock used for audit timestamps and duration measurements.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Keeps the operator's pause on disk; a pause found there holds from the start.
    pub fn with_pause_file(mut self, pause_file: PauseFile) -> Self {
        self.pause_file = pause_file;
        self
    }

    /// Sets the warning sink for operator-facing diagnostics.
    pub fn with_warn(mut self, warn: WarnCallback) -> Self {
        self.warn = Some(warn);
        self
    }
}

pub(crate) struct ServerInner {
    config: SharedConfig,
    // WHY: admin_token_sha256 is restart-only; keeping the startup snapshot lets
    // the admin listener ignore reloads that drop the token.
    pub(crate) startup_snapshot: Arc<Snapshot>,
    enabled_override: AtomicU8,
    pub(crate) pause_file: PauseFile,
    in_flight: AtomicUsize,
    /// Queries running now for each key, while `policy.key_concurrency` is set.
    per_key: Mutex<HashMap<String, usize>>,
    pub(crate) metrics: metrics::Metrics,
    pub(crate) audit: Option<Arc<audit::Logger>>,
    pools: PoolCache,
    pub(crate) introspector: Arc<dyn CatalogIntrospector>,
    pub(crate) reload: Option<ReloadHook>,
    clock: Clock,
    warn: Option<WarnCallback>,
}

impl ServerInner {
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.config.snapshot()
    }

    fn leave_key(&self, key: Option<&str>) {
        let Some(key) = key else {
            return;
        };
        let mut held = self.per_key.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = held.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                held.remove(key);
            }
        }
    }

    pub fn enabled(&self) -> bool {
        match self.enabled_override.load(Ordering::Acquire) {
            OVERRIDE_FALSE => false,
            OVERRIDE_TRUE => true,
            _ => self.config.snapshot().ops.enabled,
        }
    }

    /// Stops serving queries until a resume. Returns whether that survives a restart.
    pub fn pause(&self) -> bool {
        self.enabled_override
            .store(OVERRIDE_FALSE, Ordering::Release);
        self.pause_file.set().unwrap_or_else(|err| {
            self.warn(&Event::new("write the pause down failed").field("error", err));
            false
        })
    }

    /// Serves queries again. Returns whether a restart will too.
    pub fn resume(&self) -> bool {
        self.enabled_override
            .store(OVERRIDE_TRUE, Ordering::Release);
        match self.pause_file.clear() {
            Ok(()) => true,
            Err(err) => {
                self.warn(&Event::new("forget the pause failed").field("error", err));
                false
            }
        }
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    pub async fn swap(&self, next: Snapshot) {
        self.config.swap(next);
        // WHY: a reload puts the configuration back in charge after a resume, and never
        // lifts a pause: a hosted sync reloads on its own.
        let _ = self.enabled_override.compare_exchange(
            OVERRIDE_TRUE,
            OVERRIDE_NONE,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        let active = self.snapshot();
        self.pools.gc(&active);
        self.pools.reload_ready().await;
    }

    pub fn now(&self) -> SystemTime {
        (self.clock)()
    }

    pub fn warn(&self, event: &Event) {
        if let Some(warn) = &self.warn {
            warn(event);
        }
    }

    pub fn append_audit(&self, record: audit::Record) {
        if let Some(logger) = &self.audit {
            logger.append(record);
        }
    }

    /// Takes a place for one query of `key`, unless the runner or, with `per_key`, that key is
    /// at its limit.
    pub fn try_enter(
        self: &Arc<Self>,
        limit: usize,
        key: &str,
        per_key: Option<usize>,
    ) -> Option<InFlightGuard> {
        let key_slot = match per_key {
            Some(cap) => {
                let mut held = self.per_key.lock().unwrap_or_else(PoisonError::into_inner);
                let count = held.entry(key.to_owned()).or_default();
                if *count >= cap {
                    return None;
                }
                *count += 1;
                Some(key.to_owned())
            }
            None => None,
        };
        let cap = limit.max(1);
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= cap {
                self.leave_key(key_slot.as_deref());
                return None;
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(InFlightGuard {
                        server: Arc::clone(self),
                        key: key_slot,
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

pub(crate) struct InFlightGuard {
    server: Arc<ServerInner>,
    key: Option<String>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.server.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.server.leave_key(self.key.as_deref());
    }
}

/// Shared Query Runner HTTP server holding configuration, pause state,
/// concurrency counters, audit logging, and the warehouse executor pool cache.
#[derive(Clone)]
pub struct Server {
    inner: Arc<ServerInner>,
}

impl Server {
    /// Constructs a new [`Server`] from `options`.
    pub fn new(options: ServerOptions) -> Self {
        let startup_snapshot = options.config.snapshot();
        let factory = options
            .executor_factory
            .unwrap_or_else(|| Arc::new(DefaultExecutorFactory));
        let introspector = options
            .introspector
            .unwrap_or_else(|| Arc::new(DefaultCatalogIntrospector));
        let clock = options.clock.unwrap_or_else(|| Arc::new(SystemTime::now));
        let reload = match (options.async_reload, options.reload) {
            (Some(callback), _) => Some(ReloadHook::Async(callback)),
            (None, Some(callback)) => Some(ReloadHook::Sync(callback)),
            (None, None) => None,
        };
        Self {
            inner: Arc::new(ServerInner {
                config: options.config,
                startup_snapshot,
                enabled_override: AtomicU8::new(if options.pause_file.is_set() {
                    OVERRIDE_FALSE
                } else {
                    OVERRIDE_NONE
                }),
                pause_file: options.pause_file,
                in_flight: AtomicUsize::new(0),
                per_key: Mutex::new(HashMap::new()),
                metrics: metrics::Metrics::default(),
                audit: options.audit,
                pools: match options.wake_detector {
                    Some(detector) => PoolCache::with_detector(factory, detector),
                    None => PoolCache::new(factory),
                },
                introspector,
                reload,
                clock,
                warn: options.warn,
            }),
        }
    }

    /// Returns the public HTTP router (`/healthz`, `/v1/readyz`, `/v1/ping`, `/v1/sql`, `/v1/schema`).
    pub fn public_router(&self) -> Router {
        public::router(Arc::clone(&self.inner))
    }

    /// Returns the admin HTTP router (`/admin/v1/*`), kept strictly separate from the public router.
    pub fn admin_router(&self) -> Router {
        admin::router(Arc::clone(&self.inner))
    }

    /// Returns the active configuration snapshot.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.inner.snapshot()
    }

    /// Returns the initial startup snapshot (used for restart-only admin auth).
    pub fn startup_snapshot(&self) -> Arc<Snapshot> {
        Arc::clone(&self.inner.startup_snapshot)
    }

    /// Reports whether the runner currently accepts data requests.
    ///
    /// [`pause`](Self::pause) forces `false` and [`resume`](Self::resume) forces
    /// `true` until [`swap`](Self::swap); otherwise `snapshot.ops.enabled` applies.
    pub fn enabled(&self) -> bool {
        self.inner.enabled()
    }

    /// Pauses the runner until [`resume`](Self::resume). Returns whether a restart keeps it.
    pub fn pause(&self) -> bool {
        self.inner.pause()
    }

    /// Forces the runner into the enabled state until [`pause`](Self::pause) or [`swap`](Self::swap).
    pub fn resume(&self) -> bool {
        self.inner.resume()
    }

    /// Returns the number of requests currently occupying a concurrency slot.
    pub fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }

    /// Atomically swaps in `next`, clears a resume override but never a pause,
    /// evicts pools whose warehouse left the snapshot, and reloads remaining
    /// already-initialized executors.
    pub async fn swap(&self, next: Snapshot) {
        self.inner.swap(next).await;
    }

    /// Returns or initializes the pooled executor for `warehouse`.
    pub async fn executor_for(&self, warehouse: &Warehouse) -> Result<Arc<dyn Executor>, RunError> {
        let concurrency = self.inner.snapshot().ops.concurrency;
        self.inner.pools.get_or_open(warehouse, concurrency).await
    }

    /// Evicts and closes every cached warehouse pool in the background.
    pub fn close(&self) {
        self.inner.pools.close_all();
    }
}

/// The problem answer for a path no route serves.
pub(crate) async fn not_found(headers: axum::http::HeaderMap) -> axum::response::Response {
    error::ApiError::simple(
        axum::http::StatusCode::NOT_FOUND,
        "not_found",
        "no route serves this path",
    )
    .into_response(&error::header_request_id(&headers))
}

/// The problem answer for a known path called with a method it does not serve. The router
/// adds the `Allow` header.
pub(crate) async fn method_not_allowed(headers: axum::http::HeaderMap) -> axum::response::Response {
    error::ApiError::simple(
        axum::http::StatusCode::METHOD_NOT_ALLOWED,
        "method_not_allowed",
        "this path does not serve that method",
    )
    .into_response(&error::header_request_id(&headers))
}

#[cfg(test)]
mod tests {
    use crate::config::{SharedConfig, Snapshot};

    use super::{Server, ServerOptions};

    #[test]
    fn a_key_at_its_own_limit_leaves_room_for_the_others() {
        let empty = std::env::temp_dir().join(format!("qr-limit-{}.yaml", std::process::id()));
        std::fs::write(&empty, "keys:\n  - id: k\n    sha256: \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n    policy: p\npolicies:\n  p:\n    default: deny\nwarehouses:\n  w:\n    engine: postgresql\n    dsn: postgres://u@h/d\n").unwrap();
        let snapshot: Snapshot = crate::config::load(&empty, |_| None).unwrap();
        std::fs::remove_file(&empty).unwrap();
        let server = Server::new(ServerOptions::new(SharedConfig::new(snapshot))).inner;

        let held = server.try_enter(3, "a", Some(1));
        assert!(held.is_some());
        assert!(server.try_enter(3, "a", Some(1)).is_none());
        let other = server.try_enter(3, "b", Some(1));
        assert!(other.is_some());
        drop(held);
        assert!(server.try_enter(3, "a", Some(1)).is_some());
        // A refusal for the whole runner gives the key its place back.
        assert!(server.try_enter(1, "c", Some(1)).is_none());
        drop(other);
        assert!(server.try_enter(1, "c", Some(1)).is_some());
    }
}
