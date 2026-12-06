---
type: convention
title: Code style
description: The rules a change to this repository follows.
tags: [style, conventions]
timestamp: 2026-12-06
---

# Code style

- `cargo fmt` and `cargo clippy --workspace --all-targets -- -D warnings` pass. Production code does not `unwrap`.
- Comments say why, not what, and start with `WHY:` when they explain a choice.
- A module uses only the layers below it (`tests/layers.rs`).
- Server log messages are fixed sentences; values go in fields, and secrets are never logged (`tests/log_convention.rs`).
- An async method of a `dyn` port returns `crate::BoxFuture`; there is no `async-trait` dependency.
- Warehouse drivers never panic on input from a warehouse or a client; decode errors become `RunError`.
- A source file stays within 800 lines, not counting its `#[cfg(test)]` module, and a file under `tests/` within 1000 (`tests/house_style.rs`). Split by concept.
