---
type: reference
title: Frequently asked questions
description: Short answers about running, securing and troubleshooting the Query Runner.
tags: [query-runner, faq]
timestamp: 2026-12-25
---

# Frequently asked questions

Words used here are explained in [`terms.md`](./terms.md).

## Access and security

### Who can call the runner?

Anyone who can connect to the port and holds a key. A key works like a password, so give each caller its own, limit it with `sources`, and keep the port on a private network. `GET /healthz` needs no key.

### Who can pause or reload it?

Anyone who can reach the admin listener. By default that is only the machine (or container) the runner runs on, and no token is asked. On a shared machine, or with a listener other machines reach, set an admin token ([how](./terms.md#administration)).

Without a token the runner does not look at where an admin request comes from on that machine. If a web browser runs there too, set a token.

### Is the code being public a risk to my keys?

No. The repository holds no key of yours. The keys in `compose/` and in tests are examples: never use them outside your own machine. Your configuration holds only hashes of random keys, which cannot be turned back into keys.

### Can a key change or delete data?

The runner accepts one `SELECT` or `WITH` statement and refuses writes. Treat that as a second line of defence, and give the runner a database user that can only read.

### Does the runner send anything anywhere?

It connects to your warehouses. It connects to AWS only if you turn on hosted sync or file sync.

### Is the connection encrypted?

Not by default: the port is plain HTTP. Set `tls.cert` and `tls.key`, or put a proxy that terminates TLS in front of it.

## Policies

### Why is everything denied?

A policy allows nothing until you say so. List each table with `effect: allow` and its `fields.allow`. Ask the runner what it would do:

```bash
query-runner can --key <key id> --source <warehouse> "SELECT id FROM orders"
```

### Why do column and row rules not work on MySQL (or another engine)?

Table, column and row rules exist for `postgresql` only. For the others a key reads everything its database user can read, or nothing (`allow_unpoliced_backends`). Limit what it sees with the database user's grants or with views.

### How do I rotate a key?

`query-runner create key app-next --policy <p> --source <s>`, give the caller the new key, then `query-runner delete key app`. Both reload the runner.

### I lost a key. Can I read it from the configuration?

No. Only its hash is there. Make a new one.

## Running it

### `/v1/schema` shows an error for a table. What went wrong?

A file in a DuckDB source did not load. The answer names the error class only; the server log line `table failed to load` has the whole message.

### I edited a file. Why did nothing change?

The runner reads files at start and on reload: `query-runner reload`, or `docker kill -s HUP <container>`. A file it cannot load is refused and the old configuration stays; the server log says why. `query-runner check` says the same without reloading. `listen`, `admin_listen`, the admin token, TLS and `log.path` need a restart.

### `status` or `pause` does not work

These call the admin listener of a runner on the same machine, so run them there (`docker exec <container> query-runner status`). With an admin token set, export `QUERY_RUNNER_ADMIN_TOKEN`.

### The runner does not start because of the admin listener

`admin_listen` is not a loopback address and no `admin_token_sha256` is set. Set the token, or listen on `127.0.0.1`.

### It cannot write its files in Docker

The process runs as uid `65532`. Every folder it writes to (configuration, audit log, DuckDB files) must be writable by that uid.

## Error codes

The `code` of an error answer:

| Code | Status | Meaning |
|---|---|---|
| `unauthorized` | 401 | No key, or an unknown one. |
| `forbidden` | 403 | The caller's address is not in `allow_cidrs`. |
| `policy_denied` | 403 | The policy does not allow this table, column, value or function. |
| `forbidden_statement` | 403 | Not a single read-only statement. |
| `unpoliced_backend_denied` | 403 | The warehouse has no table rules and the policy does not open it. |
| `unknown_source` | 404 | No such warehouse, or the key may not use it. |
| `not_found` | 404 | No route serves this path. |
| `method_not_allowed` | 405 | The path does not serve that method. |
| `bad_request` | 400 | The request body is not right, or `args` has no value for a `$n` in the statement (`postgresql`). |
| `query_failed` | 400 | The statement or its `args` cannot run: the warehouse refused it (its SQLSTATE or code is included), the number or type of `args` does not fit it, or it holds a word DuckDB sources refuse. |
| `request_timeout` | 408 | The request body arrived too slowly. |
| `request_too_large` | 413 | The body is over `max_request_bytes`. |
| `busy` | 429 | Too many statements at once (`concurrency`, `key_concurrency`). Retry. |
| `internal` | 500 | The runner failed to write the answer, or an admin reload was refused. |
| `unsupported_backend` | 501 | `/v1/schema` is not implemented for this engine. |
| `runner_paused` | 503 | The runner or this warehouse is turned off. |
| `warehouse_unreachable` | 503 | The runner could not reach or sign in to the warehouse, or the warehouse was short of resources. |
| `timeout` | 504 | Over `statement_timeout` (a `/v1/schema` call included) or `stream_timeout`. |

For the cause of a 503, read the server log: callers are not told.
