//! The runner over HTTP, one scenario per test, each checked against
//! `testdata/snapshots/http/<scenario>.json`.

mod access;
mod admin;
mod engine_requests;
mod fakes;
mod files;
mod harness;
mod schema;
mod sql;
mod sql_refusals;
mod stream;
