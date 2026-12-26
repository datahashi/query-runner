# Security

These are the trust boundaries of the Query Runner, with the threats and controls for each. A change that moves a boundary gets a threat-model review before it merges, and that review updates this file.

## Egress guard

Covers `crates/query-runner/src/egress/` and every driver's dial path. File paths below are under `crates/query-runner/`, except `sidecar/`.

**Surface:** a warehouse DSN names a host, and the runner opens a socket to it. On the hosted edition
the control plane writes the DSN from what a tenant typed, so the host is tenant-chosen. Self-host
operators write their own config and default to `any`.

```mermaid
flowchart LR
  subgraph Tenant["Tenant (via control plane)"]
    D[warehouse DSN: host, port, params]
  end
  subgraph Runner["Query runner"]
    S[hosted sync: egress forced to public_only] --> O[open_backend]
    O --> G[Guard: resolve, check every address, dial a checked address]
    O --> X[sidecar: Go dialer Control hook]
  end
  subgraph Net["Network"]
    P[public warehouse]
    I[private network / metadata 169.254.169.254]
  end
  D --> S
  G -- TCP to checked IP --> P
  X -- TCP, checked at connect --> P
  G -. refused .-> I
  X -. refused .-> I
```

**Threats and controls:**
- SSRF to a private address, loopback or the cloud metadata endpoint through a tenant DSN:
  plausible/system. Control: `Guard::check_ips` refuses the whole answer if any address is
  non-public (`src/egress/mod.rs`), `is_public` covers private, loopback, link-local, CGNAT,
  benchmarking, reserved, NAT64 and SIIT-embedded IPv4 (`mod.rs`); tests
  `is_public_classifies_global_unicast_and_non_public_ranges`,
  `is_public_judges_nat64_well_known_by_embedded_ipv4_and_blocks_local_use`.
- DNS rebinding between the check and the dial: plausible/system. Control: `Guard::connect` dials only
  the addresses it checked (`mod.rs`); MySQL pins the checked literal IP and keeps the hostname
  for TLS (`src/run/mysql/`); the sidecar checks the address the kernel is about to connect to
  (`sidecar/egress.go`, `refuseNonPublic`).
- Bypass by a non-TCP transport (Postgres unix socket, MySQL `unix(...)`): plausible/system. Control:
  refused under `public_only` (`src/run/postgres/`, `src/run/mysql/`).
- Bypass through a proxy taken from the environment: plausible/system. Control: the hyper connector
  ignores proxy variables (`src/egress/http_connector.rs`, test
  `public_only_connect_refuses_loopback_and_ignores_proxy_env`); the sidecar sets `Proxy = nil`
  (`sidecar/egress.go`).
- Every driver honours the guard: tests `public_only_egress_never_connects_to_loopback_for_postgres_and_redshift`,
  `public_only_egress_never_connects_to_loopback_for_mysql_clickhouse_and_sqlserver`,
  `real_sidecar_snowflake_public_only_blocks_loopback_and_never_leaks_dsn`, and sidecar
  `TestOpenDB_SnowflakeAndDatabricksPublicOnlyNeverConnectToLoopback`.
- A hosted tenant switching itself to `any`: plausible/system. Control: hosted sync overwrites the
  egress mode, never reads it from the secret (`src/hostedsync/secrets.rs`, test
  `syncer_always_writes_public_only_egress_for_warehouses`).
- Slow DNS or a black-hole host holding a request: plausible/system. Control: resolve and dial share
  one deadline, 10 s by default (`mod.rs`).

**Deferred:**
- `QUERY_RUNNER_ALLOW_PRIVATE_EGRESS` turns the guard off process-wide: accepted because it is an
  operator setting for local stacks.
- ClickHouse `skip_verify=true` disables TLS verification (`src/run/clickhouse/`): accepted
  because it is the DSN owner's choice and the address is still checked.
- No TCP keepalive: accepted, statement timeouts bound every query.

## HTTP API

**Surface:** the public listener (`/healthz`, `/v1/readyz`, `/v1/ping`, `/v1/sql`, `/v1/schema`)
is reached by a client with a runner key, and on self-host possibly by anything that can route to
it. The admin listener (`/admin/v1/*`) is for the operator. Request bodies carry SQL and args;
responses carry warehouse rows.

```mermaid
flowchart LR
  subgraph Caller["Client or anyone who can reach :8443"]
    R[Bearer key + JSON body]
  end
  subgraph Op["Operator"]
    A[admin token]
  end
  subgraph Runner["Query runner"]
    C[allow_cidrs] --> K[key_for: sha256, constant time] --> B[body cap] --> L[concurrency slot]
    L --> P[policy decide / gate] --> E[executor]
    AD[admin router: separate listener + token]
  end
  subgraph WH["Warehouse"]
    W[(data)]
  end
  R --> C
  A --> AD
  E -- rewritten SQL + args --> W
  W -- rows, filtered by policy --> R
```

**Threats and controls:**
- Guessing or timing a runner key: plausible/tenant. Control: keys are stored as SHA-256 and compared
  in constant time against every key with no early exit (`src/config/mod.rs`), test
  `key_hash_is_never_stored_as_plaintext`.
- Reading another source or table than the key allows: plausible/tenant. Control: `warehouse_for`
  scopes the source to the key (`src/config/mod.rs`), the policy decides and rewrites the SQL
  (`src/http/public/`), unpoliced backends are refused for policed keys (`src/http/public/`),
  schema answers are filtered (`filter_catalog`, `src/http/public/`); the HTTP scenarios and the policy snapshots.
- Reading a policy's row-filter values through a caller's own `$n`: plausible/tenant. Control: on
  `postgresql` a statement may only name placeholders that `args` fills, since policy values are
  bound after them (`src/policy/decide.rs`); `policy_spec/values.rs`.
- Admin API reachable from the public port: plausible/system. Control: admin routes live on their
  own router and listener (`src/http/admin.rs`), the `public_does_not_mount_admin` scenario and
  the `http_scenarios` tests; the admin token is checked against the startup
  snapshot so a reload cannot drop it (`admin.rs`).
- Leaking DSNs, hosts or cell values in an error body: plausible/tenant. Control: only the error class
  leaves the runner (`src/http/error.rs`); connection errors are opaque; test
  `non_loopback_unauthenticated_and_wrong_key_requests_never_leak_secrets`.
- Large bodies, floods, slow headers: plausible/system. Control: the body is read only after the key
  check and capped at `max_request_bytes` (`src/http/public/`); one in-flight slot per query up to
  `concurrency`, else `429 busy` (`src/http/public/`); header read timeout 10 s and idle timeout 120 s
  on every connection (`src/boot/`); test
  `pause_body_cap_busy_limit_and_unknown_source_each_write_an_audit_record_without_cells`.
- A client trickling a request body: plausible/system. Control: it must arrive within 30 seconds
  (`408 request_timeout`).
- A request loosening caps: plausible/system. Control: `max_rows` and `timeout_ms` can only lower the
  configured caps (`src/http/public/`), test `request_limits_cannot_loosen_configured_caps_and_bytes_scanned_is_additive`.
- A client walking away from a running stream: plausible/system. Control: dropping the body cancels
  the query (`src/http/stream.rs`), with a test.
- Repudiation: every answered request, including refusals, writes an audit record without cells; the
  SQL text only when `log.include_sql` (`src/http/public/`).

**Deferred:**
- No admin token configured means the admin API is open on a loopback listener: accepted
  because a listener that other machines can reach does not start without
  `admin_token_sha256`.
- Operator warning lines include the driver's message (DSN and password redacted, values possibly
  present): accepted; operator logs are not tenant-facing.

## Warehouse sidecar

**Surface:** for Snowflake, BigQuery and Databricks the runner starts `query-runner-sidecar` and talks
NDJSON over its stdin/stdout. The sidecar holds the DSN and dials the warehouse.

```mermaid
flowchart LR
  subgraph Runner["Query runner (Rust)"]
    X[SidecarExecutor]
  end
  subgraph Child["Sidecar process"]
    M[main: protocol on the saved stdout] --> O[openRestricted: per-driver egress hook]
  end
  subgraph WH["Warehouse (public)"]
    W[(Snowflake / BigQuery / Databricks)]
  end
  X -- stdin: open {dsn, egress, allow_private}, query, cancel --> M
  M -- stdout: columns, rows, done, error --> X
  O -- guarded TLS --> W
```

**Threats and controls:**
- DSN visible to other local users through argv or the environment: plausible/tenant. Control: the
  DSN travels only in the `open` message (`src/run/sidecar/`); test checks `/proc/<pid>/cmdline`
  and `/proc/<pid>/environ` (`real_sidecar_snowflake_public_only_blocks_loopback_and_never_leaks_dsn`).
- The child seeing the runner's AWS credentials and other warehouses' `dsn_env` DSNs: plausible/tenant.
  the child environment is cleared and only `SIDECAR_ENV_ALLOWLIST` passes
  (`src/run/sidecar/`); the e2e test now fails on any other inherited variable.
- DSN or tokens in stderr or errors: plausible/tenant. Control: driver loggers discarded
  (`sidecar/open.go`), stray stdout writes go to stderr (`sidecar/main.go`), every error is
  scrubbed on both sides (`dsn_secrets`, `TestProtocol_OpenErrorScrubsDSN`), captured stderr is
  capped at 16 KiB (`src/run/sidecar/`).
- SSRF through a sidecar engine: plausible/system. Control: `openRestricted` gives each driver a
  guarded transport, BigQuery's DSN is pinned to Google's token endpoint, Databricks DSN parameters
  are allowlisted (`sidecar/open.go`); tests `TestCheckBigQueryDSN`,
  `TestOpenBackend_BigQueryPublicOnlyRejectsEndpointBeforeDialing`.
- Memory exhaustion from a large result read by a slow client: plausible/system. rows were queued per query without bound; each query now has a 256-event channel and the
  reader waits for the consumer, so back-pressure reaches the sidecar (`src/run/sidecar/`, test
  `slow_consumer_holds_the_sidecar_back_instead_of_buffering_every_row`).
- A crashed or hung child: plausible/system. Control: in-flight queries fail as unreachable and the
  next call respawns (`sidecar_crash_mid_query_fails_unreachable_and_next_query_respawns`); the open
  handshake times out after 15 s; `kill_on_drop` (`src/run/sidecar/`).

**Deferred:**
- A slow streaming consumer now stalls other queries on the same warehouse pool until its
  stream timeout: accepted because a pool belongs to one warehouse (one tenant on the hosted edition)
  and `stream_timeout` bounds it; credit-based flow control is a later change if it shows up.
- A single NDJSON line (one huge cell) is read whole: accepted, the same as a direct driver reading
  the cell.

## Hosted sync

**Surface:** on the hosted edition the runner reads its tenants' warehouses and keys from AWS
Secrets Manager and mirrors DuckDB files from S3, with credentials from the AWS SDK's chain.

```mermaid
flowchart LR
  subgraph CP["Control plane (trusted writer)"]
    SM[Secrets Manager secret]
    S3[S3 files bucket]
  end
  subgraph Runner["Query runner"]
    Y[Syncer: validate names, force public_only, 0600 files] --> F[config dir]
    Z[FileSyncer: key and symlink checks, temp + rename] --> D[files root]
  end
  subgraph Host["Cloud platform"]
    T[web identity token file]
  end
  SM -- tenant warehouses + key hashes --> Y
  S3 -- objects --> Z
  T -- web identity --> Runner
```

**Threats and controls:**
- A tenant name or object key escaping its directory (`../`, absolute, hidden files):
  plausible/system. Control: names validated (`src/hostedsync/secrets.rs`,
  `src/hostedsync/files.rs`), the opened temp file is re-checked inside the canonical target
  (`files.rs`); test `file_syncer_rejects_path_traversal_absolute_and_symlink_tricks`.
- A planted symlink redirecting writes: insider/system. Control: the target dir and temp path are
  refused if they are symlinks (`files.rs`, `files.rs`).
- A tenant secret lifting its own egress: plausible/system. Control: `public_only` forced
  (`secrets.rs`).
- Secret values in files other users can read, or in logs: plausible/tenant. Control: config files
  are written 0600 in a 0700 dir by temp + rename (`secrets.rs`, `secrets.rs`); `Debug`
  impls redact; test `secret_values_dsns_keys_and_tokens_never_appear_in_errors_or_debug`.
- Long-lived AWS keys: plausible/system. Control: where the platform gives a web identity token, the
  SDK exchanges it for short-lived role credentials; no key is configured.

**Deferred:**
- No size cap on mirrored objects: accepted because the bucket is written only by the control plane,
  which caps uploads.
- An absolute DuckDB DSN chooses the mirror directory: accepted because the DSN comes from the control
  plane, not the tenant.
