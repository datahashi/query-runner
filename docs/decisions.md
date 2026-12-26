# Decisions

## Drivers

- **Postgres and Redshift use `tokio-postgres` and `deadpool-postgres`.** Values are read as text or raw bytes and mapped by us to JSON. Redshift's simple protocol gets column type OIDs from a wire-level read of `RowDescription`.
- **MySQL uses `mysql_async`.**
- **ClickHouse uses the `clickhouse` crate over HTTP.** The DSN is translated to an HTTP URL (see `config-reference.md`). Int128, UInt128, Int256 and UInt256 cells are exact numbers.
- **SQL Server uses `tiberius`.** Tests use a fake, and an opt-in live test exists.
- **DuckDB is the prebuilt v1.4.1 library.**
- **Snowflake, BigQuery and Databricks run in a sidecar** (`sidecar/`, Go modules from those vendors' SDKs). It is a child process over stdio, never a network port, and ships only in this image.
  - There is one child per warehouse pool, started lazily and restarted on a crash.
  - Requests and answers are NDJSON over stdin and stdout. The DSN travels only over the pipe.
  - `public_only` is enforced by the sidecar's own dialer.
  - The sidecar answers in the same result and error format as the native drivers. It reports what the driver said, and the runner applies the contract:
    - a failure carries its SQLSTATE (Snowflake, Databricks) or BigQuery reason, and goes through the same rule as Postgres and MySQL;
    - a number in `args` is never rounded: an integer that fits 64 bits is bound as an integer, another number as a float only when the float says exactly the same, and otherwise as its text;
  - integer, decimal and float cells are encoded by column type with the native decoders, so `NUMBER` is an exact JSON number and a non-finite float is a string, as it is natively.
  - `testdata/snapshots/sidecar/wire.json` is written by the sidecar's own tests. `sidecar_answers_match_native_answers` plays it and compares each answer with a native driver's answer.

## Answers

- **Errors are RFC 9457 problem documents** with `type: about:blank` and the machine code in `code`. A stream that fails after its header ends with the same document as its last line.
- **Statement errors are `400 query_failed`, with the SQLSTATE or server code, on every engine.** Connection, auth, deadlock, lock-timeout and resource errors are `503 warehouse_unreachable`, so a caller may retry them.
- **A caller's mistake is never a `503`.** `args` that do not fit the statement are `400 query_failed` on PostgreSQL, Redshift and the sidecar engines, and so is a word refused on DuckDB (`INSTALL`, `LOAD`, `ATTACH`, `COPY`, `PRAGMA`, `SET`, `CREATE`). That word check reads comments and quoted identifiers, not string literals.
- **A file that did not load shows only its error class** in `/v1/schema` (`invalid input`, `duplicate table name`, `load error`, ...). DuckDB's message quotes server paths, so it goes to the server log.
- **`numeric` keeps its scale and full precision as a JSON number.** Non-finite numerics are JSON strings.
- **One cell encoding for every engine** (`src/run/cell.rs` has the table). Integers and decimals are exact JSON numbers; floats are numbers, with `NaN`, `Infinity` and `-Infinity` as strings; bytes are base64; UUIDs are hyphenated text; dates and timestamps are RFC 3339 UTC; a time of day is `13:45:30.5`; intervals are ISO 8601 durations in Postgres's `iso_8601` style; JSON, lists, structs and maps are JSON values. A MySQL `TIME` is a duration and keeps MySQL's `-26:03:04.5` form.
- **Column types are the engine's own names.** Postgres arrays are `int4[]`; only extension types fall back to `oid:<n>`.
- **A `$n` with no value in `args` is `400 bad_request`** on `postgresql`, wherever it is written: the policy binds its own values after the caller's, so the number would name one of them.
- **Policy SQL is re-rendered with `pg_query`.** Semantically equal SQL is accepted where the text differs.
