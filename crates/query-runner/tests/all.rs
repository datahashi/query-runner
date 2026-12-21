//! One test binary for the whole crate. Each file in this folder stays where
//! it is, as a module of this binary.
//!
//! WHY: cargo links every `tests/*.rs` into its own binary. On a small machine
//! that means relinking many binaries after each change. `autotests = false`
//! in Cargo.toml turns that off.

// WHY: test helpers may unwrap; a failed unwrap is the assertion.
#![allow(clippy::unwrap_used)]

mod audit;
mod boot;
mod cli;
mod compose;
mod config;
mod config_cases;
mod dependency_allowlist;
mod egress;
#[cfg(feature = "hosted-sync")]
mod hostedsync;
mod house_style;
mod http_public;
mod http_scenarios;
mod http_stream_admin_schema;
mod layers;
mod live_env;
mod log;
mod log_convention;
mod pg_query_spike;
mod policy;
mod policy_cases;
mod policy_spec;
mod rows_cases;
mod run;
mod run_drivers;
mod run_drivers_live;
mod run_duckdb;
mod run_sidecar;
mod schema;
