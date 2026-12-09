//! Atomically swappable shared configuration handle for runtime reloads.

use parking_lot::RwLock;
use std::fmt;
use std::path::Path;
use std::sync::Arc;

use super::{ConfigError, Snapshot, load};

/// Thread-safe handle holding the active [`Snapshot`] behind an [`Arc`].
///
/// Readers acquire a cloned [`Arc<Snapshot>`] and continue observing a
/// consistent snapshot even while a reload swaps in a newer one. A failed
/// reload leaves the existing snapshot intact.
#[derive(Clone)]
pub struct SharedConfig {
    inner: Arc<RwLock<Arc<Snapshot>>>,
}

impl SharedConfig {
    /// Creates a shared configuration initialized with `initial`.
    pub fn new(initial: Snapshot) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(initial))),
        }
    }

    /// Returns the currently active configuration snapshot.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        let guard = self.inner.read();
        Arc::clone(&guard)
    }

    /// Atomically replaces the active snapshot with `next` and returns the
    /// previously active snapshot.
    pub fn swap(&self, next: Snapshot) -> Arc<Snapshot> {
        let mut guard = self.inner.write();
        std::mem::replace(&mut *guard, Arc::new(next))
    }

    /// Reloads configuration from `path` with `getenv`. On success, atomically
    /// swaps the new snapshot in and returns it; on error, preserves the
    /// existing snapshot and returns the error.
    pub fn reload<F>(&self, path: impl AsRef<Path>, getenv: F) -> Result<Arc<Snapshot>, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let next = Arc::new(load(path, getenv)?);
        let mut guard = self.inner.write();
        *guard = Arc::clone(&next);
        Ok(next)
    }
}

impl fmt::Debug for SharedConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedConfig")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}
