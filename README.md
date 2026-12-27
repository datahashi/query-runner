# Query Runner

The Query Runner is a small server you run next to your data warehouse. Your application sends it SQL over HTTP; the runner checks the statement against your access policy, runs it, and returns the rows.

The application never connects to the warehouse and never receives its password or connection string (DSN). Those stay with the runner. Apache-2.0.

---

## Architecture & Security Boundary

```mermaid
flowchart LR
    subgraph Caller["Caller"]
        direction TB
        Engine["Your application
        or query engine"]
    end

    subgraph CustomerNetwork["Customer Infrastructure"]
        direction TB
        QR["Query Runner :8443
        Holds DSN, enforces physical policy, logs audit"]
        Warehouse[("Warehouse: Postgres, MySQL, ClickHouse, SQL Server, Redshift, Databricks, Snowflake, BigQuery, DuckDB")]
    end

    Engine -->|HTTP POST /v1/sql with Runner Key| QR
    QR -->|Executes query over local network| Warehouse
```

### What the Operator Controls

1. **Warehouse credentials.** The connection string stays on the runner's host.
2. **Kill switch.** `query-runner pause` stops all queries without changing any password.
3. **Access policy.** Which tables, columns and row values each key may read. Everything not allowed is denied. Table rules work on PostgreSQL; for other warehouses a key gets all or nothing.
4. **Audit trail.** One record for every query, never with result values or the connection string.

---

## Run It

### 1. Run with Docker

Make a configuration from your own warehouse, then start the runner. Use the image of a [release](https://github.com/datahashi/query-runner/tags); `<version>` is the tag without its `v`.

```bash
image=ghcr.io/datahashi/query-runner:<version>
export QUERY_RUNNER_WAREHOUSE_DSN='postgres://reader:password@warehouse:5432/app?sslmode=require'

mkdir -p config && sudo chown 65532:65532 config
docker run --rm -e QUERY_RUNNER_WAREHOUSE_DSN -v "$PWD/config:/etc/query-runner" "$image" \
  init --tables public.orders --generate --out /etc/query-runner/config.yaml

docker run -d --name query-runner -p 8443:8443 \
  -e QUERY_RUNNER_WAREHOUSE_DSN -v "$PWD/config:/etc/query-runner" "$image"
```

Settings from the environment can also be kept in a file: copy [`.env.example`](./.env.example) to `.env` and pass `--env-file .env` to `docker run`.

`init` prints the new key once: give it to your application. It switches on only the tables you name. The port is plain HTTP, so put TLS in front of it, or set `tls` in the configuration, before anything outside a private network reaches it.

The process runs as uid `65532`, not root, so every folder it writes to (configuration, audit log, DuckDB files) must be writable by that uid. After editing a file by hand, reload without a restart with `docker kill -s HUP query-runner`.

### 2. Try it locally

A runner with a sample PostgreSQL warehouse, reachable from your own machine only:

```bash
docker compose up -d --build --wait
python3 compose/smoke.py
docker compose down -v
```

Its key is `smoke-runner-key`. The keys and passwords of this stack are public, so do not deploy it. MySQL, ClickHouse and SQL Server start with `docker compose --profile engines up -d`.

### 3. Build from source

The build needs `protoc` and `libclang`, and links the DuckDB library (v1.4.1): download it from DuckDB's releases and set `DUCKDB_LIB_DIR`, `DUCKDB_INCLUDE_DIR` and `LD_LIBRARY_PATH` (`DYLD_LIBRARY_PATH` on macOS) to its folder.

```bash
cargo build --release -p query-runner --bin query-runner
export QUERY_RUNNER_WAREHOUSE_DSN='postgres://reader:password@localhost:5432/app'
./target/release/query-runner init --tables public.orders --generate --out config.yaml
./target/release/query-runner -config config.yaml
```

The server reads `-config <path>`, or `QUERY_RUNNER_CONFIG`, or `config.yaml`.

---

## Operate it

The binary carries its own commands; `query-runner --help` lists them. In a container, run them with `docker exec <container> query-runner ...`; the image already points them at `/etc/query-runner/config.yaml`.

### Connect your own warehouse

Start from the warehouse's own tables. Every table is written switched off, and columns whose names suggest personal or secret data are left out.

```bash
export QUERY_RUNNER_WAREHOUSE_DSN='postgres://reader:...@db:5432/app?sslmode=require'
query-runner init --tables public.orders,public.customers \
  --key-sha256 <hash of a key made elsewhere> --out config/config.yaml
query-runner check --dsn --config config
```

`--generate` makes a key on this machine instead, and prints it once. `--source` (default `warehouse_main`) is the name your application asks for.

### Day to day

| Command | Does |
|---|---|
| `get`, `describe` | What there is: sources, keys, policies, and what each key may read. |
| `apply -f`, `diff -f`, `delete -f` | Create, change and remove them from a manifest file; the runner reloads. |
| `can` | Whether a key may run a statement, and what would really run. |
| `create key`, `draft policy` | A new key; a policy drafted from a warehouse's tables. |
| `check [--dsn]`, `test <source>` | Whether the configuration loads and the warehouse answers. |
| `status`, `pause`, `resume`, `reload` | Ask the running runner. With an admin token set, export `QUERY_RUNNER_ADMIN_TOKEN`. |

[Manifests](docs/config-reference.md#manifests) shows the file format. For example:

```bash
docker exec -i <container> query-runner apply -f - < sales.yaml
docker exec <container> query-runner can --key app --source sales "SELECT id FROM orders"
```

`get` and `describe` never print a connection string or a key hash. `apply` and `delete` never edit `config.yaml`, and refuse a change that would stop the runner from loading. To use `apply` in a container, mount the configuration folder, not the single file.

---

## Configuration

Every setting, required/optional markers, defaults, environment variables, reload rules, and engine-specific DSN notes:

- [`docs/terms.md`](./docs/terms.md): what the words mean.
- [`docs/faq.md`](./docs/faq.md): common questions and error codes.
- [`docs/config-reference.md`](./docs/config-reference.md): every setting, environment variable and command.
- [`docs/security.md`](./docs/security.md): what the runner protects against, and what it does not.
- [`docs/decisions.md`](./docs/decisions.md): how answers and errors behave, and why.
- [`config.example.yaml`](./config.example.yaml): an annotated example. Put your own key hash in it before using it.
- [`testdata/config.full.example.yaml`](./testdata/config.full.example.yaml): every setting with its default.

---

## Logs

Two things are written, and they are not the same:

- **Server log**, on stderr: what the runner itself is doing. One JSON object a line with `time`, `level`, `target`, `msg` and the values as fields. `LOG_FORMAT=text` writes plain text instead; `LOG_LEVEL` is `info` (default), `warn` or `error`.
- **Audit trail**, to `log.path` or stdout: one JSONL record a query, with `time`, `request_id`, `op`, `status`, `rows`, `duration_ms` and more. It is always JSON and `LOG_LEVEL` does not filter it. Records written before the field was named `time` call it `ts`; the runner still reads them.

---

## Supported Warehouses & Sidecar

Native Rust drivers handle PostgreSQL, Amazon Redshift, DuckDB (locked-down CSV/Parquet files, linked against prebuilt `libduckdb` 1.4.1), MySQL, ClickHouse (HTTP protocol), and SQL Server.

**Snowflake, BigQuery, and Databricks** run through a small companion binary (`/usr/local/bin/query-runner-sidecar`, built from [`sidecar/`](./sidecar/)) shipped inside the container image. Each warehouse pool spawns at most one sidecar child lazily over stdin/stdout NDJSON — it never opens a listening network port, receives the DSN only over stdin (never argv or env), enforces `egress: public_only` at connect time inside the sidecar, and respawns cleanly on crash. Override the binary path outside the container with `QUERY_RUNNER_SIDECAR`.

---

## Key Endpoints

| Path | Method | Description |
|---|---|---|
| `/healthz` | `GET` | Health check probe. No key. Stays 200 while paused. |
| `/v1/readyz` | `GET` | Readiness probe. Pings the warehouse. Same key and pause gate as `/v1/sql`. |
| `/v1/sql` | `POST` | Executes parameterized SQL authenticated by bearer key (`"stream": true` for NDJSON streaming). |
| `/v1/schema` | `POST` | Inspects database schema metadata (filtered by the key's access policy on PostgreSQL). |
| `/v1/ping` | `POST` | Warehouse reachability probe with a JSON body. |
| `/admin/v1/pause` | `POST` | Kill switch on the admin listener (default `127.0.0.1:9090`). |
| `/admin/v1/resume` | `POST` | Lifts the pause. A reload does not; a restart does not when `QUERY_RUNNER_STATE_DIR` is set, as in the image. |
| `/admin/v1/status` | `GET` | Reports `enabled`, source names, key IDs, and in-flight query count. |
| `/admin/v1/logs` | `GET` | Recent audit lines in `items` (`?n=`, at most 1000). |
| `/admin/v1/reload` | `POST` | Reloads configuration and DuckDB file views without restarting the process. |
| `/metrics` | `GET` | Prometheus metrics, on the admin listener. |

---

## Changing it

[`AGENTS.md`](./AGENTS.md) says where things are and how to check a change.

---

## License

Apache-2.0. See [`LICENSE`](./LICENSE).
