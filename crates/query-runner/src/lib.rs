//! Warehouse query runner: access policy, execution, schema introspection, audit, and HTTP API.

pub mod audit;
pub mod log;
pub mod policy;
mod timestamp;

/// What an async method of a `dyn` port returns.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
