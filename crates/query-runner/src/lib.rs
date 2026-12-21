//! Warehouse query runner: access policy, execution, schema introspection, audit, and HTTP API.

pub mod audit;
pub mod boot;
pub mod cli;
pub mod config;
pub mod egress;
#[cfg(feature = "hosted-sync")]
pub mod hostedsync;
pub mod http;
pub mod log;
pub mod pause;
pub mod policy;
pub mod resume;
pub mod run;
pub mod schema;
mod timestamp;
mod tls;

/// What an async method of a `dyn` port returns.
pub type BoxFuture<'a, T> = std::pin::Pin<Box<dyn std::future::Future<Output = T> + Send + 'a>>;
