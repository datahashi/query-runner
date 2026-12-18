//! Warehouse executor pool cache: deduplicated lazy opens, connection pool sizing,
//! background eviction on configuration reload, and serialized executor reloads.

use crate::BoxFuture;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use crate::config::{Engine, Snapshot, Warehouse};
use crate::egress;
use crate::resume::{self, Detector};
use crate::run::{self, DuckdbOptions, Executor, RunError};

/// Maximum open connections per warehouse pool regardless of HTTP concurrency.
pub const MAX_POOL_CONNS: usize = 4;

const OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Computes the warehouse connection pool size from the configured HTTP
/// concurrency, capped at [`MAX_POOL_CONNS`].
///
/// Extra callers wait on the pool instead of each buffering a full result set.
pub fn warehouse_pool_size(concurrency: usize) -> usize {
    if concurrency < 1 {
        return MAX_POOL_CONNS;
    }
    concurrency.min(MAX_POOL_CONNS)
}

/// Seam for opening a [`run::Executor`] for a configured [`Warehouse`].
///
/// Production code uses the default factory backed by `run::open_backend` and
/// `run::open_duckdb`; tests substitute an in-memory implementation.
pub trait ExecutorFactory: Send + Sync {
    /// Opens an executor for `warehouse` using the current runner `concurrency`.
    fn open<'a>(
        &'a self,
        warehouse: &'a Warehouse,
        concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>>;
}

/// Default factory that dials real warehouse backends through [`run`].
pub(crate) struct DefaultExecutorFactory;

impl ExecutorFactory for DefaultExecutorFactory {
    fn open<'a>(
        &'a self,
        warehouse: &'a Warehouse,
        concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>> {
        Box::pin(async move {
            if warehouse.engine.reads_files() {
                let exec = run::open_duckdb(
                    &warehouse.dsn,
                    DuckdbOptions {
                        memory_limit: warehouse.memory_limit.clone(),
                        threads: warehouse.threads,
                    },
                )
                .await?;
                return Ok(Arc::new(exec) as Arc<dyn Executor>);
            }
            let exec = run::open_backend(
                warehouse.engine.as_str(),
                &warehouse.dsn,
                warehouse_pool_size(concurrency),
                warehouse.egress,
            )
            .await?;
            Ok(Arc::from(exec))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    name: String,
    engine: Engine,
    dsn: String,
    egress: egress::Mode,
}

impl From<&Warehouse> for PoolKey {
    fn from(warehouse: &Warehouse) -> Self {
        Self {
            name: warehouse.name.clone(),
            engine: warehouse.engine,
            dsn: warehouse.dsn.clone(),
            egress: warehouse.egress,
        }
    }
}

#[derive(Clone)]
enum SlotState {
    Pending,
    Ready(Arc<dyn Executor>),
    Failed(String),
}

struct PoolSlot {
    tx: watch::Sender<SlotState>,
}

impl PoolSlot {
    fn pending() -> Self {
        let (tx, _) = watch::channel(SlotState::Pending);
        Self { tx }
    }
}

/// Concurrent cache of open warehouse executors keyed by warehouse identity,
/// engine, DSN, and egress mode.
pub(crate) struct PoolCache {
    factory: Arc<dyn ExecutorFactory>,
    pools: Arc<Mutex<HashMap<PoolKey, Arc<PoolSlot>>>>,
    // WHY: reloads can wait on active queries, so they run outside `pools` and
    // are serialized here so overlapping swaps never reload an executor twice.
    reload_lock: tokio::sync::Mutex<()>,
    detector: &'static Detector,
    // WHY: the wake whose pools were already dropped, so one wake drops them once.
    handled_wake: Mutex<Option<Instant>>,
}

impl PoolCache {
    pub fn new(factory: Arc<dyn ExecutorFactory>) -> Self {
        Self::with_detector(factory, &resume::PROCESS)
    }

    /// A cache that drops its pools when `detector` sees the process wake from a suspend.
    pub fn with_detector(factory: Arc<dyn ExecutorFactory>, detector: &'static Detector) -> Self {
        let handled_wake = Mutex::new(detector.check());
        Self {
            factory,
            pools: Arc::new(Mutex::new(HashMap::new())),
            reload_lock: tokio::sync::Mutex::new(()),
            detector,
            handled_wake,
        }
    }

    /// Drops every pool once after each wake from a VM suspend: their idle connections slept
    /// through it and would hang the next query.
    fn close_all_after_wake(&self) {
        let woke = self.detector.check();
        let fresh = {
            let mut handled = self.handled_wake.lock();
            let fresh = woke.is_some() && woke != *handled;
            *handled = woke;
            fresh
        };
        if fresh {
            crate::log::emit(
                crate::log::Level::Info,
                &crate::log::Event::new("woke from a suspend; reopening warehouse pools"),
            );
            self.close_all();
        }
    }

    /// Returns a cached executor for `warehouse`, deduplicating concurrent opens
    /// for the same pool key.
    pub async fn get_or_open(
        &self,
        warehouse: &Warehouse,
        concurrency: usize,
    ) -> Result<Arc<dyn Executor>, RunError> {
        self.close_all_after_wake();
        let key = PoolKey::from(warehouse);
        let (slot, is_owner) = {
            let mut guard = self.pools.lock();
            if let Some(existing) = guard.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let created = Arc::new(PoolSlot::pending());
                guard.insert(key.clone(), Arc::clone(&created));
                (created, true)
            }
        };

        let mut rx = slot.tx.subscribe();

        if is_owner {
            // WHY: spawn the open so a disconnected HTTP caller cannot leave a
            // pending slot stranded for sibling callers waiting on the same pool.
            let factory = Arc::clone(&self.factory);
            let pools = Arc::clone(&self.pools);
            let slot_for_task = Arc::clone(&slot);
            let warehouse = warehouse.clone();
            tokio::spawn(async move {
                let outcome =
                    tokio::time::timeout(OPEN_TIMEOUT, factory.open(&warehouse, concurrency)).await;
                let result = match outcome {
                    Ok(res) => res,
                    Err(_) => Err(RunError::Timeout),
                };

                match result {
                    Err(err) => {
                        let detail = err.to_string();
                        let mut guard = pools.lock();
                        if guard
                            .get(&key)
                            .is_some_and(|current| Arc::ptr_eq(current, &slot_for_task))
                        {
                            guard.remove(&key);
                        }
                        let _ = slot_for_task.tx.send(SlotState::Failed(detail));
                    }
                    Ok(exec) => {
                        let evicted = {
                            let guard = pools.lock();
                            let still_present = guard
                                .get(&key)
                                .is_some_and(|current| Arc::ptr_eq(current, &slot_for_task));
                            if still_present {
                                let _ = slot_for_task.tx.send(SlotState::Ready(Arc::clone(&exec)));
                                false
                            } else {
                                let _ = slot_for_task.tx.send(SlotState::Failed(
                                    "warehouse pool evicted during initialization".to_owned(),
                                ));
                                true
                            }
                        };
                        if evicted {
                            // WHY: this slot was removed while open ran; close outside the lock so it does not leak.
                            exec.close().await;
                        }
                    }
                }
            });
        }

        let state = rx
            .wait_for(|state| !matches!(state, SlotState::Pending))
            .await
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| {
                SlotState::Failed("warehouse pool initialization canceled".to_owned())
            });

        match state {
            SlotState::Ready(exec) => Ok(exec),
            SlotState::Failed(detail) => Err(RunError::Unreachable {
                detail: Some(detail),
            }),
            SlotState::Pending => Err(RunError::opaque_unreachable()),
        }
    }

    /// Evicts any cached pool whose warehouse is no longer present in `snapshot`
    /// and closes evicted executors in the background once initialization finishes.
    pub fn gc(&self, snapshot: &Snapshot) {
        let live: HashSet<PoolKey> = snapshot.warehouses.values().map(PoolKey::from).collect();
        let evicted: Vec<Arc<PoolSlot>> = {
            let mut guard = self.pools.lock();
            let stale_keys: Vec<PoolKey> = guard
                .keys()
                .filter(|key| !live.contains(*key))
                .cloned()
                .collect();
            stale_keys
                .into_iter()
                .filter_map(|key| guard.remove(&key))
                .collect()
        };

        for slot in evicted {
            close_when_ready(slot);
        }
    }

    /// Reloads every already-initialized cached executor without holding the pool lock.
    pub async fn reload_ready(&self) {
        let _guard = self.reload_lock.lock().await;
        let ready: Vec<Arc<dyn Executor>> = {
            let guard = self.pools.lock();
            guard
                .values()
                .filter_map(|slot| match &*slot.tx.borrow() {
                    SlotState::Ready(exec) => Some(Arc::clone(exec)),
                    SlotState::Pending | SlotState::Failed(_) => None,
                })
                .collect()
        };

        for exec in ready {
            let _ = exec.reload().await;
        }
    }

    /// Evicts and closes every cached pool in the background.
    pub fn close_all(&self) {
        let drained: Vec<Arc<PoolSlot>> = {
            let mut guard = self.pools.lock();
            guard.drain().map(|(_, slot)| slot).collect()
        };

        for slot in drained {
            close_when_ready(slot);
        }
    }
}

// WHY: closing a pool can wait for active queries, so it runs in a background task
// instead of holding the pool map lock or blocking Swap.
fn close_when_ready(slot: Arc<PoolSlot>) {
    let current = slot.tx.borrow().clone();
    match current {
        SlotState::Ready(exec) => {
            tokio::spawn(async move {
                exec.close().await;
            });
        }
        SlotState::Pending | SlotState::Failed(_) => {
            // WHY: if the slot is still pending, the opener sees it was evicted
            // from the map and closes the executor itself once open completes.
        }
    }
}
