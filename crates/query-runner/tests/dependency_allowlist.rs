//! The runner's dependencies are chosen on purpose and never include any
//! `hashi*` crate: the runner builds on its own.

const ALLOWED: &[(&str, &str)] = &[
    // WHY: Shared AWS configuration loader and STS AssumeRole credential provider for hosted sync.
    (
        "aws-config",
        "AWS SDK config loader and STS AssumeRole provider for hosted sync",
    ),
    // WHY: Credential provider traits for the static credentials tests pass in.
    (
        "aws-credential-types",
        "AWS credential types and provider types",
    ),
    // WHY: Official AWS S3 client for mirroring hosted DuckDB warehouse files.
    (
        "aws-sdk-s3",
        "AWS S3 client for hosted DuckDB file synchronization",
    ),
    // WHY: Official AWS Secrets Manager client for syncing hosted tenant warehouses and keys.
    (
        "aws-sdk-secretsmanager",
        "AWS Secrets Manager client for hosted configuration sync",
    ),
    // WHY: Pure-Rust rustls-ring HTTPS client shared across AWS SDK clients.
    (
        "aws-smithy-http-client",
        "Rustls-ring HTTP client for AWS SDK calls",
    ),
    // WHY: Shared SdkConfig and Region types across AWS SDK clients.
    ("aws-types", "Shared AWS SDK configuration and region types"),
    // WHY: HTTP router and handlers for the public and admin Query Runner endpoints.
    (
        "axum",
        "HTTP router and JSON handlers for public and admin APIs",
    ),
    // WHY: Standard base64 encoding for binary warehouse cells (bytea).
    ("base64", "Base64 encoding for binary result cells"),
    // WHY: Calendar and UTC timestamp formatting (RFC 3339) for Postgres temporal cells.
    (
        "chrono",
        "Calendar math and RFC 3339 UTC timestamp formatting",
    ),
    // WHY: the operator commands and their help text.
    ("clap", "Command line parsing for the operator commands"),
    // WHY: Official ClickHouse HTTP client driver.
    (
        "clickhouse",
        "Official ClickHouse HTTP client for ClickHouse warehouses",
    ),
    // WHY: Connection pooling for Postgres and Redshift executors.
    (
        "deadpool-postgres",
        "Async connection pool for Postgres and Redshift",
    ),
    // WHY: Embedded DuckDB engine for locked-down CSV/Parquet file warehouses, linked against prebuilt libduckdb 1.4.1.
    (
        "duckdb",
        "Embedded DuckDB engine for local CSV and Parquet warehouses",
    ),
    // WHY: Incremental row streaming from tokio-postgres RowStream and SimpleQueryStream.
    (
        "futures-util",
        "Stream polling for incremental warehouse row reads",
    ),
    // WHY: Decoding and encoding 64-character SHA-256 hex digests for bearer keys and admin tokens.
    ("hex", "Encode and decode SHA-256 hex digests"),
    // WHY: HTTP request/response types for egress-guarded HTTP client transport.
    ("http", "HTTP request, URI, and header types"),
    // WHY: Collecting and streaming HTTP body frames for egress-guarded HTTP requests.
    (
        "http-body-util",
        "HTTP body utilities for egress-guarded client requests and tests",
    ),
    // WHY: Low-level HTTP/1 client types shared with the ClickHouse HTTP client transport.
    (
        "hyper",
        "HTTP/1 client primitives for warehouse HTTP transports",
    ),
    // WHY: Pure-Rust TLS wrapper over the egress-guarded TCP HTTP connector.
    (
        "hyper-rustls",
        "Rustls HTTPS connector layered over egress-guarded TCP dials",
    ),
    // WHY: Pooled HTTP/1 client and Tokio I/O adapter for egress-guarded ClickHouse HTTP connections.
    (
        "hyper-util",
        "Pooled hyper HTTP client and Tokio I/O adapter",
    ),
    // WHY: MD5 digest matching against single-part S3 ETags to skip unchanged file downloads.
    ("md-5", "MD5 digest comparison for S3 ETag file sync"),
    // WHY: Native async MySQL protocol driver with rustls TLS.
    (
        "mysql_async",
        "Async MySQL wire protocol driver with rustls TLS",
    ),
    // WHY: In-memory locks that cannot be poisoned, so a panic in one request leaves the state usable.
    ("parking_lot", "Mutex and RwLock without poisoning"),
    // WHY: Postgres SQL parser and deparser for access-policy inspection and value rewrites.
    ("pg_query", "Postgres SQL parser and deparser"),
    // WHY: Pure-Rust TLS transport configured per Postgres sslmode.
    ("rustls", "TLS transport for warehouse connections"),
    // WHY: System trust store certificates for sslmode=verify-ca and verify-full.
    (
        "rustls-native-certs",
        "System CA roots for verified warehouse TLS connections",
    ),
    // WHY: Deserializing raw config and access-policy definitions decoded from YAML or JSON.
    ("serde", "Deserialize raw config and policy definitions"),
    // WHY: Dynamic literal values in policy predicates, query parameters, and result cells.
    (
        "serde_json",
        "Literal values for policy predicates, query arguments, and result cells",
    ),
    // WHY: Maintained serde YAML parser for strict config file and directory loading.
    (
        "serde_yaml_ng",
        "Strict YAML parsing for configuration files",
    ),
    // WHY: Hashing bearer keys and admin tokens so plaintext credentials are never stored.
    ("sha2", "SHA-256 hashing for API keys and admin tokens"),
    // WHY: Constant-time digest comparison to avoid timing leaks during key authentication.
    (
        "subtle",
        "Constant-time key and admin token digest comparison",
    ),
    // WHY: Ergonomic typed error enums across execution boundaries.
    ("thiserror", "Derive typed error enums"),
    // WHY: Native TDS wire protocol driver for SQL Server with rustls TLS.
    (
        "tiberius",
        "Async TDS wire protocol driver for SQL Server with rustls TLS",
    ),
    // WHY: Async DNS lookup, TCP connections, and connect timeouts for egress-guarded dials.
    ("tokio", "Async DNS resolution, TCP connect, and timeouts"),
    // WHY: Native Postgres wire protocol driver for Postgres and Redshift.
    (
        "tokio-postgres",
        "Async Postgres wire protocol client (extended and simple query)",
    ),
    // WHY: Rustls TLS connector for tokio-postgres connections.
    (
        "tokio-postgres-rustls",
        "Rustls TLS adapter for tokio-postgres",
    ),
    // WHY: Pure-Rust TLS listener acceptor for the public HTTPS server when tls is configured.
    (
        "tokio-rustls",
        "Rustls TLS acceptor for the public HTTPS listener",
    ),
    // WHY: Tokio-to-futures AsyncRead/AsyncWrite compatibility adapter required by tiberius.
    (
        "tokio-util",
        "Futures I/O compatibility adapter for SQL Server TDS streams",
    ),
    // WHY: Service trait implementation for the egress-guarded hyper HTTP connector.
    (
        "tower-service",
        "Tower Service trait for egress-guarded hyper connectors",
    ),
];

fn section_dependencies(manifest: &str, header: &str) -> Vec<(String, String)> {
    let Some(section) = manifest.split("\n[").find(|part| part.starts_with(header)) else {
        return Vec::new();
    };
    section
        .lines()
        .skip(1)
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .map(|line| {
            let (name, spec) = line.split_once('=').expect("name = spec");
            (name.trim().to_owned(), spec.trim().to_owned())
        })
        .collect()
}

#[test]
fn depends_only_on_approved_crates() {
    let manifest = include_str!("../Cargo.toml");
    for (name, _) in section_dependencies(manifest, "dependencies]") {
        assert!(
            ALLOWED.iter().any(|(allowed, _)| *allowed == name),
            "{name} is not an approved query-runner dependency"
        );
    }
}

#[test]
fn never_depends_on_any_hashi_crate() {
    let crate_manifest = include_str!("../Cargo.toml");
    let workspace_manifest = include_str!("../../../Cargo.toml");
    for (label, manifest, header) in [
        ("crate dependencies", crate_manifest, "dependencies]"),
        (
            "crate dev-dependencies",
            crate_manifest,
            "dev-dependencies]",
        ),
        (
            "workspace dependencies",
            workspace_manifest,
            "workspace.dependencies]",
        ),
    ] {
        for (name, spec) in section_dependencies(manifest, header) {
            assert!(
                !name.starts_with("hashi") && !spec.contains("hashi"),
                "{label} must not reference a hashi crate: {name} = {spec}"
            );
        }
    }
}
