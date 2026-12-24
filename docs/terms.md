---
type: reference
title: Terms
description: The words the Query Runner's configuration, commands and errors use.
tags: [query-runner, terms]
timestamp: 2026-12-25
---

# Terms

## Who is who

| Term | Meaning |
|---|---|
| **Runner** | This server. It holds the connection strings, checks each statement and runs it. |
| **Caller** (client) | The program that sends the runner SQL with a key, such as your application or a query engine. |
| **Operator** | Whoever runs the runner: can edit its files, run commands where it runs, and holds the admin token. |

The runner has no user accounts. It does not know which person is behind a request, only which key was sent.

## What you configure

| Term | Meaning |
|---|---|
| **Warehouse**, **Source** | One database the runner can query. Written under `warehouses:` (or `warehouses/`), called `Source` in a manifest, and named `source` in a request. All three are the same thing. |
| **Engine** | The kind of database: `postgresql`, `mysql`, `clickhouse`, `redshift`, `sqlserver`, `databricks`, `snowflake`, `bigquery`, `duckdb`. |
| **DSN** | The connection string of a warehouse, password included. `dsn_env` names the environment variable that holds it. |
| **Key** | The secret a caller sends as `Authorization: Bearer <key>`. The configuration holds only its SHA-256, so a lost key is replaced, not recovered. A key has an **id**, a **policy** and, optionally, **sources** it is limited to. |
| **Policy** | What a key may read: tables, columns and row values. Everything not allowed is denied. |
| **Unpoliced backend** | A warehouse whose engine has no table rules (every engine except `postgresql`). A policy opens it, all or nothing, with `allow_unpoliced_backends: true`; only `SELECT` and `WITH` pass. |
| **Ops settings** (`policy:`) | Limits and the on/off switch of the whole runner. Not the same as `policies:`, and they grant no access. |
| **Manifest** | A YAML file of `Source`, `Key` and `Policy` documents for `apply`, `diff` and `delete`. |
| **Egress** | Which addresses the runner may connect to for a warehouse: `any`, or `public_only` to refuse private ones. |

## Administration

| Term | Meaning |
|---|---|
| **Public listener** | The port callers use, `:8443` by default. |
| **Admin listener** | A second port for `pause`, `resume`, `reload`, `status`, logs and metrics, `127.0.0.1:9090` by default. |
| **Admin token** | A secret that protects the admin listener. It is optional on a loopback address and required on any other. It is not a runner key: a key cannot administer, and the token cannot query. |
| `QUERY_RUNNER_ADMIN_TOKEN_SHA256` | Given to the **runner**: the SHA-256 of the admin token (or `admin_token_sha256` in the configuration). |
| `QUERY_RUNNER_ADMIN_TOKEN` | Given to the **commands** that call the admin API: the token itself. |
| **Pause** | The runner stays up and refuses queries with `503 runner_paused` until `resume`. |
| **Reload** | The runner reads its files again. A bad file is refused and the old configuration keeps serving. |

To set an admin token:

```bash
token=$(openssl rand -hex 32)
printf '%s' "$token" | sha256sum          # macOS: shasum -a 256
# runner:   QUERY_RUNNER_ADMIN_TOKEN_SHA256=<the hash>
# commands: QUERY_RUNNER_ADMIN_TOKEN=<the token>
```

## What it writes

| Term | Meaning |
|---|---|
| **Audit trail** | One record a query, to `log.path` or stdout. It never holds result values or a DSN. |
| **Server log** | What the runner itself is doing, on stderr. |
| **State folder** | `QUERY_RUNNER_STATE_DIR`, where a pause is kept across restarts. |

## Optional parts

| Term | Meaning |
|---|---|
| **Sidecar** | A helper process the runner starts for Snowflake, BigQuery and Databricks. It listens on no port. |
| **File source** | A `duckdb` warehouse over a folder of CSV or Parquet files. |
| **Hosted sync** | The runner takes its warehouses, keys and policies from AWS Secrets Manager instead of your files. You do not need it to run your own. |

Every setting is in [`config-reference.md`](./config-reference.md).
