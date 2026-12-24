# Query Runner: notes for coding agents

A server that runs SQL against a customer's warehouse behind a key and a policy. Rust in `crates/`, a Go sidecar in `sidecar/`. This repository builds and tests on its own.

## Read first

- [`README.md`](./README.md): what it is and how to run it.
- [`docs/terms.md`](./docs/terms.md): the words used in code, configuration and errors.
- [`docs/STYLE.md`](./docs/STYLE.md): the rules a change follows.
- [`docs/security.md`](./docs/security.md): trust boundaries. A change that moves one updates this file.
- [`docs/decisions.md`](./docs/decisions.md): why answers and errors behave as they do.

## Where things are

In `crates/query-runner/src/`, lowest layer first (`tests/layers.rs` enforces the order):

| Module | Holds |
|---|---|
| `policy` | Whether a statement may run, and the SQL that runs instead |
| `log`, `audit` | Server log, audit trail |
| `egress` | Which addresses may be dialled |
| `config` | Files and environment into one snapshot |
| `run` | One driver a warehouse engine; `run/sidecar` talks to `sidecar/` |
| `schema` | Tables and columns of a warehouse |
| `hostedsync` | Configuration and files from AWS |
| `http` | Public and admin APIs |
| `boot` | Startup, reload, shutdown |
| `cli` | Operator commands |

`crates/snapshots` is the test helper for recorded answers in `testdata/`.

## Build and test

DuckDB v1.4.1 is linked: set `DUCKDB_LIB_DIR`, `DUCKDB_INCLUDE_DIR` and `LD_LIBRARY_PATH` to its folder.

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
(cd sidecar && go test ./...)
```

Tests of real warehouses skip unless their variable is set; `TEST_DATABASE_URL` enables the PostgreSQL ones. `UPDATE_SNAPSHOTS=1` rewrites recorded answers: read the diff, a changed answer is a changed behaviour.

## Rules that are easy to break

- Default deny. Nothing widens what a key may read without the operator saying so.
- Never log, return or put in an error a DSN, a key or a result value.
- The configuration stores key hashes only.
- A new dependency goes in `tests/dependency_allowlist.rs` with its reason.
- A new setting or environment variable goes in `docs/config-reference.md`; a new error code in `docs/faq.md`; a new command or option gets help text.
- The runner depends on no other repository. Fixtures it needs live in `testdata/`.
