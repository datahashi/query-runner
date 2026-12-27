---
type: design
title: Query Runner configuration reference
description: Every setting the Query Runner reads, which are required, their defaults, and whether a reload applies them.
tags: [query-runner, config]
timestamp: 2026-12-25
---

# Query Runner configuration reference

The runner is configured by files and environment variables, and has no database. You can write the files by hand or with the [commands](#commands).

Copy [`testdata/config.full.example.yaml`](../testdata/config.full.example.yaml). It lists every setting with its default. The smaller [`config.example.yaml`](../config.example.yaml) is the quick start.

```
config.yaml ──┐
policies/*.yaml ─┤  merge   ┌────────────┐  validate  ┌─────────┐
warehouses/*.yaml ┼────────▶│  snapshot  │───────────▶│ running │
keys/*.yaml ─────┤          └────────────┘   ✗ refuse └─────────┘
env vars ───────┘            (bad file → old snapshot kept on reload)
```

A bad file stops boot. On reload, a bad file is refused and the previous snapshot keeps serving.

## Minimum config

Three sections are required. Everything else has a default.

```yaml
warehouses:
  main: { engine: postgresql, dsn_env: QUERY_RUNNER_WAREHOUSE_DSN }
keys:
  - { id: prod, sha256: "<64 hex>", policy: analytics }
policies:
  analytics:
    default: deny
    tables:
      public.orders: { effect: allow, fields: { allow: ["*"] } }
```

## What can change without a restart

| Applied by | Settings |
|---|---|
| Reload (`SIGHUP` or `POST /admin/v1/reload`) | `warehouses`, `keys`, `policies`, `policy` (ops), `allow_cidrs`, `log.include_sql` |
| Restart only | `listen`, `admin_listen`, `admin_token_sha256`, `tls`, `log.path` |

`SIGHUP` also reopens the audit log file, so log rotation works.

## Settings

Legend: **R** required, **O** optional.

The runner refuses to load a file that has an unknown key, in `config.yaml` and in every file under `policies/`, `warehouses/`, and `keys/`. An explicit `0` (or a negative number) for a size, count, or timeout is a load error; leave the key out to get the default.

### Network

| Key | R/O | Default | Meaning |
|---|---|---|---|
| `listen` | O | `:8443` | Public listener. Env `QUERY_RUNNER_LISTEN` replaces it. |
| `admin_listen` | O | `127.0.0.1:9090` | Admin listener. Without `admin_token_sha256` it has no key check, so the runner starts only when this is a loopback address. |
| `admin_token_sha256` | O | unset | SHA-256 (hex) of a bearer token every admin request must send as `Authorization: Bearer <token>`. Restart only: a reload never changes it. |
| `tls.cert`, `tls.key` | O | off | Both required if `tls` is set. Skip when a proxy terminates TLS. |
| `allow_cidrs` | O | any IP | Source ranges allowed on the public listener. `/healthz` is exempt. |

### Ops (`policy:`)

Ops settings are the kill switch and caps. They grant no access.

| Key | R/O | Default | Meaning |
|---|---|---|---|
| `key_concurrency` | O | no limit of its own | Statements one key may run at once, so that one caller cannot take every place. A key over it gets `429 busy`. Must be ≥ 1. |
| `enabled` | O | `true` | `false` pauses: requests get `503 runner_paused`. Env `QUERY_RUNNER_ENABLED` overrides. |
| `statement_timeout` | O | `60s` | Cancels one statement, and bounds a `/v1/schema` call as a whole (`504 timeout`). Duration string (e.g. `30s`, `2m`). Must be > 0. |
| `concurrency` | O | `8` | Statements in flight at once. Must be ≥ 1. |
| `max_rows` | O | `100000` | Rows per normal request. Must be ≥ 1. |
| `max_request_bytes` | O | `1048576` | Request body cap. Must be ≥ 1. |
| `max_stream_rows` | O | `10000000` | Row cap for `stream: true` requests. Must be ≥ 1. |
| `stream_timeout` | O | `10m` | Time cap for `stream: true` requests. Must be > 0. |

### Warehouses (`warehouses.<name>`)

At least one is required. A client asks for a warehouse by this name (`source`).

| Key | R/O | Default | Meaning |
|---|---|---|---|
| `engine` | R | none | `postgresql`, `mysql`, `clickhouse`, `redshift`, `sqlserver`, `databricks`, `snowflake`, `bigquery`, `duckdb`. |
| `dsn_env` | R, or `dsn` | none | Env var holding the connection string (or directory path for duckdb). Boot fails if empty. Preferred. |
| `dsn` | R, or `dsn_env` | none | Inline connection string (or directory path for duckdb). For duckdb, relative paths resolve under `QUERY_RUNNER_FILES_ROOT`. |
| `schemas` | O | `[public]` (every engine except duckdb, which uses `[main]`) | Schemas that `/v1/schema` introspects. |
| `enabled` | O | `true` | `false` turns this source alone off: its queries, pings and schema reads get `503 runner_paused`. |
| `memory_limit` | O | `512MB` | DuckDB memory cap (e.g. `512MB`, `1GB`). duckdb engine only. |
| `threads` | O | `2` | DuckDB worker thread count. Must be ≥ 1. duckdb engine only. |
| `egress` | O | `any` | `public_only` makes the runner refuse to open a socket to a non-public address (loopback, RFC1918, link-local, CGNAT, and addresses that embed them), checked at connect time so DNS rebinding cannot bypass it. The hosted runner sets it on every tenant warehouse (`hostedsync` forces it). BigQuery has no dial hook; under `public_only` its DSN may carry only `credJSON`, `app` and `priority`, and `credJSON` must be a `service_account` with Google's `token_uri`. Env `QUERY_RUNNER_ALLOW_PRIVATE_EGRESS` set to a truthy boolean (`1`, `t`, `T`, `true`, `TRUE`) lifts the rule, for compose and self-host stacks. |

The DSN is never sent to a caller, logged, or put in an error.

Only `postgresql` gets table, field, and value policy. For any other engine, the key's policy must set `allow_unpoliced_backends: true`, or every request is denied.

#### ClickHouse DSN & HTTP protocol

ClickHouse connections use ClickHouse's HTTP(S) interface rather than the native TCP protocol:

- Explicit `http://` and `https://` DSNs pass through unchanged (port and TLS scheme are preserved as written).
- `clickhouse://user:pass@host[:port]/database?...` DSNs are automatically translated to HTTP(S):
  - Port `9000` or an omitted port maps to `http://host:8123` (or `https://host:8443` when `secure=true`).
  - Port `9440` maps to `https://host:8443`.
  - Any other explicit port is kept intact (`http://` by default, or `https://` when `secure=true`).
- Supported query parameters: `secure`, `skip_verify`, `compress`, `dial_timeout`, `read_timeout`, `max_execution_time`, `database`.
- Any other DSN query option is refused at open time with `unsupported clickhouse DSN option "<name>"` (option values, hostnames, and passwords are never included in errors).
- Ensure firewall rules permit the runner to reach the ClickHouse HTTP(S) port (`8123` / `8443`, or your explicit custom HTTP port) rather than the native TCP port (`9000` / `9440`).

### Keys (`keys[]`)

At least one is required.

| Key | R/O | Default | Meaning |
|---|---|---|---|
| `id` | R | none | Unique. In `keys/<id>.yaml`, the filename is the id. |
| `sha256` | R | none | 64 hex characters, the hash of the key. The key itself is never stored. |
| `policy` | R | none | Name of a policy below. A missing name is a load error. |
| `sources` | O | all warehouses | Limits the key to these warehouses. Others answer `404 unknown_source`. |

`query-runner create key` makes a key and saves its hash. By hand:

```bash
key=$(openssl rand -hex 32)
printf '%s' "$key" | sha256sum      # macOS: shasum -a 256
# put the hash in `sha256`; give $key to the caller
```

Use a random key like this one, never a word or phrase: the hash is only safe to keep in a file because the key cannot be guessed.

Rotate: add `prod-next`, give the caller the new key, then delete `prod`.

### Policies (`policies.<name>`)

Every key names one.

| Key | R/O | Default | Meaning |
|---|---|---|---|
| `default` | R | none | Must be `deny`. `allow` is a load error. |
| `tables` | O | none | Table-centric rules. Do not mix with `rules`. |
| `rules` | O | none | Same rules as a flat list. Do not mix with `tables`. |
| `allow_unpoliced_backends` | O | `false` | Full read access on non-postgresql warehouses. See above. |
| `functions.allow` | O | no allowlist | When the list is non-empty, the only functions a statement may call, matched in lower case by bare or schema-qualified name. The built-in denylist still applies. Omitting `functions`, or an empty list, allows every function the denylist does not refuse. A blank name in the list is a load error. |

Table rule: `tables.<schema.table>` accepts `effect` (`allow`/`deny`), `fields.allow`, `fields.deny`, `values.allow`, `values.deny`. Wildcards: `schema.*` and `*.*` for tables, `"*"` in `fields.allow`. A `*` anywhere else, or in `fields.deny`, is a load error.

Value operators: `eq`, `ne`, `in`, `not_in`, `is_null`, `is_not_null`. Each `values` field must also be in `fields.allow`. Write not-equal as `ne`; `neq` is refused.

### Audit log (`log:`)

| Key | R/O | Default | Meaning |
|---|---|---|---|
| `path` | O | none | JSONL file. Empty or `-` means stdout (no file). `{instance}` becomes `QUERY_RUNNER_ID`, or the hostname. |
| `include_sql` | O | `true` | `false` drops statement text. Applied on reload. Cells, bound values, and the DSN are never logged. `path` is not reloaded: the file is opened at boot, and `SIGHUP` reopens that same path. |

## Environment variables

| Variable | Meaning |
|---|---|
| `QUERY_RUNNER_CONFIG` | Path to the file or directory. Same as `-config`. |
| `QUERY_RUNNER_LISTEN` | Replaces `listen`. |
| `QUERY_RUNNER_ENABLED` | `true` or `false`. Replaces `policy.enabled`. |
| `QUERY_RUNNER_DISABLED_SOURCES` | Source names to turn off, separated by commas; they answer `503 runner_paused`. |
| `QUERY_RUNNER_ADMIN_TOKEN_SHA256` | Replaces `admin_token_sha256`. Read at start only. |
| `QUERY_RUNNER_ADMIN_TOKEN` | Used by `status`, `pause`, `resume`, `reload`, `apply` and `delete` to call the admin API of a runner that has a token. |
| `QUERY_RUNNER_ID` | Fills `{instance}` in `log.path`. |
| `QUERY_RUNNER_SIDECAR` | Overrides the path to `query-runner-sidecar` (default `/usr/local/bin/query-runner-sidecar`). |
| Your `dsn_env` names | The DSN strings, such as `QUERY_RUNNER_WAREHOUSE_DSN`. |
| `HOSTED_RUNNER_AWS_SECRET_ID` | Turns on hosted sync: config is pulled from AWS Secrets Manager into `warehouses/` and `keys/`. Needs `AWS_REGION`. |
| `HOSTED_RUNNER_AWS_SECRET_PREFIX` | Turns on hosted sync with one secret a source, `<prefix>/<source>`, each holding that source's warehouse, key and policy; `policies/` is synced too. May be set together with `HOSTED_RUNNER_AWS_SECRET_ID` while moving: a source's own secret wins. Needs `secretsmanager:ListSecrets` and `GetSecretValue` on the prefix. |
| `HOSTED_RUNNER_SYNC_INTERVAL` | Hosted sync period. Default `30s`. Unset, unparseable, or `<= 0` uses the default. |
| `QUERY_RUNNER_STATE_DIR` | Folder where an admin pause is written, so a restart keeps it. The image sets `/var/lib/query-runner/state`; mount a volume there to keep the pause when the container is recreated. Unset, a pause lasts as long as the process. |
| `LOG_FORMAT`, `LOG_LEVEL` | The server log on stderr: `json` (default) or `text`; `info` (default), `warn` or `error`. |
| `QUERY_RUNNER_FILES_ROOT` | Base directory for duckdb warehouses using relative DSNs. Also the local root for file sync when a warehouse DSN is relative. |
| `QUERY_RUNNER_FILES_BUCKET` | S3-compatible bucket name. When set, the process syncs DuckDB file sources from that bucket. |
| `QUERY_RUNNER_FILES_SYNC_INTERVAL` | Files sync period. Default `30s`. Unset, unparseable, or `<= 0` uses the default. |
| `QUERY_RUNNER_ALLOW_PRIVATE_EGRESS` | Lifts `egress: public_only` for the process when set to `1`, `t`, `T`, `true`, or `TRUE`. Unset or anything else leaves the rule in place. |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` | Long-lived or session keys, when there is no role. Prefer a role. |
| `AWS_ENDPOINT_URL_SECRETSMANAGER`, `AWS_ENDPOINT_URL_STS` | Other addresses for those services, such as a local stand-in. |
| `AWS_REGION` | Required when hosted sync or file sync builds an AWS client. |
| `AWS_ROLE_ARN` | IAM role to use. With a web identity token file the SDK assumes it from the token; without one, the runner assumes it with the default chain's credentials. |
| `AWS_WEB_IDENTITY_TOKEN_FILE` | A token file your platform writes (Kubernetes, Fly and others do), exchanged for `AWS_ROLE_ARN`. No long-lived key is needed. |
| `AWS_ENDPOINT_URL_S3` | Optional S3-compatible endpoint for file sync. If unset, `AWS_ENDPOINT_URL` is used. A set endpoint uses path-style addressing. |

## Running with Docker

The image reads `/etc/query-runner/config.yaml` by default. Mount the file, pass DSNs as env vars, and mount the log directory.

```bash
docker run -d -p 8443:8443 \
  -e QUERY_RUNNER_WAREHOUSE_DSN='postgres://user:pass@host:5432/app?sslmode=require' \
  -v $PWD/config.yaml:/etc/query-runner/config.yaml:ro \
  -v $PWD/logs:/var/log/query-runner \
  ghcr.io/datahashi/query-runner:<tag>
```

The process runs as uid `65532`, so the log directory must be writable by it: `mkdir -p logs && sudo chown 65532:65532 logs`.

Reload after editing the file: `docker kill -s HUP <container>`.

## Commands

With no command the binary serves. Every command takes `--config <file or folder>`, or reads `QUERY_RUNNER_CONFIG`; `query-runner help <command>` lists its options.

| Command | Reads | Writes |
|---|---|---|
| `check [--dsn]` | the whole configuration, and with `--dsn` each warehouse | nothing |
| `get sources\|keys\|policies\|all`, `describe source\|key\|policy <name>` | the files | nothing |
| `can --key <name> --source <name> "<sql>"` | the configuration | nothing; says yes or no, and the statement that would really run |
| `diff -f <file>`, `apply -f <file> --dry-run` | the files | nothing |
| `apply -f <file>` | the files | one file for each object, mode `0600`, then reloads |
| `delete <kind> <name>`, `delete -f <file>` | the files | deletes those files, then reloads |
| `create key <name> --policy <p> --source <s>` | the files | a new key, printed once; its hash in `keys/`, then reloads |
| `draft policy <name> --source <s> [--tables a.b,c.d]` | the warehouse | a manifest on stdout |
| `test <source>` | the warehouse | nothing |
| `init` | the warehouse | stdout, or `--out` (not replaced without `--force`) |
| `status`, `pause`, `resume`, `reload` | `admin_listen`, `tls.cert` | calls the admin API on this machine with `QUERY_RUNNER_ADMIN_TOKEN` |

`apply` and `delete` make every change or none. With hosted sync on, they refuse: sync would delete the file.

### Manifests

`-f` takes YAML documents separated by `---`, or `-` for standard input. Each has a `kind` and a `name`; the rest is what the file under `warehouses/`, `keys/` or `policies/` holds.

```yaml
kind: Source
name: sales
dsn_env: SALES_DSN            # a connection string is never written in a manifest
schemas: [public]
---
kind: Policy
name: completed_orders
tables:
  public.orders:
    effect: allow
    fields: {allow: [id, status, amount]}
    values:
      allow: [{field: status, op: eq, value: completed}]
---
kind: Key
name: app
sha256: "…"                   # 64 hex characters
policy: completed_orders
sources: [sales]              # required; ["*"] for every source
```

```bash
docker exec -i <container> query-runner apply -f - < sales.yaml
```

A thing written in `config.yaml` itself is listed and described, and is changed only there.

## Admin endpoints

All on `admin_listen`. With `admin_token_sha256` set, each call needs `Authorization: Bearer <token>` (`401 unauthorized` otherwise).

| Call | Does |
|---|---|
| `POST /admin/v1/pause` | Turns the runner off until a resume. A reload does not lift it; with `QUERY_RUNNER_STATE_DIR` a restart does not either. The answer's `persisted` says which. |
| `POST /admin/v1/resume` | Turns it back on. |
| `POST /admin/v1/reload` | Reloads files. |
| `GET /admin/v1/status` | Reports state. |
| `GET /admin/v1/logs` | Reads recent audit lines into `items`, oldest first: the last `?n=` of them, `100` when `n` is left out or not a positive number, and never more than `1000`. |
| `GET /metrics` | Prometheus text: requests by operation, status and code; durations; in-flight; enabled. |
