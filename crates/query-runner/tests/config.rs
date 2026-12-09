//! Hand-written unit and acceptance tests for configuration loading, env overlays,
//! directory provisioning, snapshot accessors, atomic reload, and redaction.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Duration;

use query_runner::config::{DEFAULT_MAX_REQUEST_BYTES, Engine, SharedConfig, load};
use query_runner::egress;
use sha2::{Digest, Sha256};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "qr-config-test-{}-{}-{id}",
            std::process::id(),
            label
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, body: &str) -> PathBuf {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(&full, body).expect("write fixture file");
        full
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sha256_hex(secret: &str) -> String {
    let digest = Sha256::digest(secret.as_bytes());
    hex::encode(digest)
}

fn no_env(_: &str) -> Option<String> {
    None
}

fn minimal_config(extra_top: &str, key_hash: &str) -> String {
    format!(
        r#"{extra_top}
policies:
  analytics:
    default: deny
    tables:
      public.orders:
        effect: allow
        fields:
          allow: [id, amount, region]
keys:
  - id: prod
    sha256: "{key_hash}"
    policy: analytics
warehouses:
  warehouse_main:
    engine: postgresql
    dsn: "postgres://user:super-secret-pass@localhost/db"
"#
    )
}

#[test]
fn valid_file_resolves_ops_policy_warehouse_and_bearer_key() {
    let plain = "test-runner-key";
    let hash = sha256_hex(plain);
    let dir = TempDir::new("valid-file");
    let path = dir.write(
        "config.yaml",
        &format!(
            r#"
listen: ":8443"
admin_listen: "127.0.0.1:9090"
policy:
  enabled: true
  statement_timeout: 30s
  concurrency: 4
  max_rows: 10
  max_request_bytes: 2048
policies:
  analytics:
    default: deny
    tables:
      public.orders:
        effect: allow
        fields:
          allow: [id, amount, region]
        values:
          allow:
            - {{ field: region, op: in, value: [US, EU] }}
keys:
  - id: prod
    sha256: "{hash}"
    policy: analytics
warehouses:
  warehouse_main:
    engine: postgresql
    dsn_env: QUERY_RUNNER_WAREHOUSE_DSN
    schemas: [public]
log:
  path: /tmp/queries.jsonl
  include_sql: true
"#
        ),
    );

    let snap = load(&path, |k| {
        (k == "QUERY_RUNNER_WAREHOUSE_DSN").then(|| "postgres://user:pass@localhost/db".to_owned())
    })
    .expect("valid config loads");

    assert_eq!(snap.listen, ":8443");
    assert_eq!(snap.admin_listen, "127.0.0.1:9090");
    assert!(snap.ops.enabled);
    assert_eq!(snap.ops.statement_timeout, Duration::from_secs(30));
    assert_eq!(snap.ops.concurrency, 4);
    assert_eq!(snap.ops.max_rows, 10);
    assert_eq!(snap.ops.max_request_bytes, 2048);

    let key = snap.key_for(plain).expect("valid key resolves");
    assert_eq!(key.id, "prod");
    assert_eq!(key.policy, "analytics");
    assert!(snap.key_for("wrong").is_none());

    let doc = snap.policy_for(key).expect("policy resolves for key");
    assert_eq!(doc.name(), "analytics");

    let wh = snap
        .warehouse("warehouse_main")
        .expect("named warehouse resolves");
    assert_eq!(wh.engine, Engine::Postgresql);
    assert_eq!(wh.dsn, "postgres://user:pass@localhost/db");
    assert_eq!(wh.egress, egress::Mode::Any);
    // Single-warehouse snapshot resolves an empty source name to that sole warehouse.
    assert_eq!(
        snap.warehouse("").map(|w| w.name.as_str()),
        Some("warehouse_main")
    );

    assert_eq!(snap.source_names(), vec!["warehouse_main"]);
    assert_eq!(snap.key_ids(), vec!["prod"]);
    assert_eq!(snap.log.path.as_deref(), Some("/tmp/queries.jsonl"));
    assert!(snap.log.include_sql);
}

#[test]
fn admin_token_is_verified_in_constant_time_and_rejects_malformed_hash() {
    let key_hash = sha256_hex("caller-key");
    let admin_hash = sha256_hex("admin-secret");
    let dir = TempDir::new("admin-token");
    let path = dir.write(
        "config.yaml",
        &minimal_config(&format!("admin_token_sha256: \"{admin_hash}\""), &key_hash),
    );

    let snap = load(&path, no_env).expect("config with valid admin token loads");
    assert!(!snap.admin_allows(""));
    assert!(!snap.admin_allows("nope"));
    assert!(snap.admin_allows("admin-secret"));

    let open_path = dir.write("open.yaml", &minimal_config("", &key_hash));
    let open_snap = load(&open_path, no_env).expect("config without admin token loads");
    assert!(open_snap.admin_allows(""));
    assert!(open_snap.admin_allows("anything"));

    let bad_path = dir.write(
        "bad.yaml",
        &minimal_config("admin_token_sha256: \"short\"", &key_hash),
    );
    let err = load(&bad_path, no_env).expect_err("short admin token hash rejected");
    assert_eq!(
        err.to_string(),
        "admin_token_sha256: sha256 must be 64 hex characters"
    );
}

#[test]
fn key_sources_restrict_warehouse_resolution() {
    let plain = "scoped-key";
    let hash = sha256_hex(plain);
    let dir = TempDir::new("key-sources-scoped");
    let path = dir.write(
        "config.yaml",
        &format!(
            r#"
policies:
  open:
    default: deny
    tables: {{}}
warehouses:
  beta:
    engine: postgresql
    dsn: "postgres://localhost/b"
  alpha:
    engine: postgresql
    dsn: "postgres://localhost/a"
keys:
  - id: scoped
    sha256: "{hash}"
    policy: open
    sources: [alpha]
"#
        ),
    );

    let snap = load(&path, no_env).expect("scoped config loads");
    assert_eq!(snap.source_names(), vec!["alpha", "beta"]);
    let key = snap.key_for(plain).expect("key resolves");
    assert!(snap.warehouse_for(key, "alpha").is_some());
    assert!(snap.warehouse_for(key, "beta").is_none());
    assert!(snap.warehouse_for(key, "nope").is_none());
    assert!(snap.warehouse_for(key, "").is_none());
}

#[test]
fn key_without_sources_can_reach_every_warehouse() {
    let plain = "open-key";
    let hash = sha256_hex(plain);
    let dir = TempDir::new("key-sources-open");
    let path = dir.write(
        "config.yaml",
        &format!(
            r#"
policies:
  open:
    default: deny
    tables: {{}}
warehouses:
  alpha:
    engine: postgresql
    dsn: "postgres://localhost/a"
  beta:
    engine: postgresql
    dsn: "postgres://localhost/b"
keys:
  - id: open
    sha256: "{hash}"
    policy: open
"#
        ),
    );

    let snap = load(&path, no_env).expect("unrestricted config loads");
    let key = snap.key_for(plain).expect("key resolves");
    assert!(snap.warehouse_for(key, "alpha").is_some());
    assert!(snap.warehouse_for(key, "beta").is_some());
}

#[test]
fn directory_provisioned_key_respects_its_source_scope() {
    let plain = "tenant-a-key";
    let hash = sha256_hex(plain);
    let dir = TempDir::new("dir-key-sources");
    let path = dir.write(
        "config.yaml",
        r#"
policies:
  open:
    default: deny
    tables: {}
warehouses:
  base:
    engine: postgresql
    dsn: "postgres://localhost/base"
"#,
    );
    dir.write(
        "warehouses/tenant_a.yaml",
        "engine: postgresql\ndsn: postgres://localhost/a\n",
    );
    dir.write(
        "keys/tenant_a.yaml",
        &format!("sha256: \"{hash}\"\npolicy: open\nsources: [tenant_a]\n"),
    );

    let snap = load(&path, no_env).expect("directory config loads");
    let key = snap.key_for(plain).expect("provisioned key resolves");
    assert_eq!(key.id, "tenant_a");
    assert!(snap.warehouse_for(key, "tenant_a").is_some());
    assert!(snap.warehouse_for(key, "base").is_none());
}

#[test]
fn ops_stream_caps_and_limits_apply_defaults_and_reject_non_positive_values() {
    let hash = sha256_hex("k");
    let dir = TempDir::new("ops-caps");

    let defaults_path = dir.write("defaults.yaml", &minimal_config("", &hash));
    let defaults = load(&defaults_path, no_env).expect("defaults load");
    assert_eq!(defaults.ops.max_stream_rows, 10_000_000);
    assert_eq!(defaults.ops.stream_timeout, Duration::from_secs(600));
    assert_eq!(defaults.ops.max_request_bytes, DEFAULT_MAX_REQUEST_BYTES);
    assert_eq!(defaults.ops.statement_timeout, Duration::from_secs(60));
    assert_eq!(defaults.ops.concurrency, 8);
    assert_eq!(defaults.ops.max_rows, 100_000);

    let custom_path = dir.write(
        "custom.yaml",
        &minimal_config(
            "policy:\n  max_stream_rows: 500\n  stream_timeout: 30m\n  statement_timeout: 1m30s",
            &hash,
        ),
    );
    let custom = load(&custom_path, no_env).expect("custom stream caps load");
    assert_eq!(custom.ops.max_stream_rows, 500);
    assert_eq!(custom.ops.stream_timeout, Duration::from_secs(30 * 60));
    assert_eq!(custom.ops.statement_timeout, Duration::from_secs(90));

    for (label, policy_block) in [
        ("neg_stream_rows", "policy:\n  max_stream_rows: -1"),
        ("zero_stream_rows", "policy:\n  max_stream_rows: 0"),
        ("zero_concurrency", "policy:\n  concurrency: 0"),
        ("zero_max_rows", "policy:\n  max_rows: 0"),
        ("zero_max_req", "policy:\n  max_request_bytes: 0"),
        ("zero_stmt_timeout", "policy:\n  statement_timeout: 0s"),
        ("neg_stmt_timeout", "policy:\n  statement_timeout: -1s"),
        ("bad_stream_timeout", "policy:\n  stream_timeout: soon"),
        ("zero_stream_timeout", "policy:\n  stream_timeout: 0s"),
    ] {
        let p = dir.write(
            &format!("{label}.yaml"),
            &minimal_config(policy_block, &hash),
        );
        assert!(
            load(&p, no_env).is_err(),
            "{label} should be rejected by config load"
        );
    }
}

#[test]
fn env_overlays_apply_and_validate_enabled_boolean_and_dsn_env() {
    let hash = sha256_hex("k");
    let dir = TempDir::new("env-overlays");
    let path = dir.write(
        "config.yaml",
        &minimal_config(
            "listen: \":8443\"\nlog:\n  path: /var/log/runner-{instance}.jsonl\n  include_sql: false",
            &hash,
        ),
    );

    let snap = load(&path, |k| match k {
        "QUERY_RUNNER_LISTEN" => Some("127.0.0.1:9443".to_owned()),
        "QUERY_RUNNER_ENABLED" => Some("0".to_owned()),
        "QUERY_RUNNER_ID" => Some("node-7".to_owned()),
        "QUERY_RUNNER_ADMIN_TOKEN_SHA256" => Some(sha256_hex("admin-token")),
        _ => None,
    })
    .expect("env overlay config loads");
    let admin_digest: [u8; 32] = Sha256::digest(b"admin-token").into();
    assert_eq!(snap.admin_token_sha256(), Some(&admin_digest));

    assert_eq!(snap.listen, "127.0.0.1:9443");
    assert!(!snap.ops.enabled);
    assert_eq!(
        snap.log.path.as_deref(),
        Some("/var/log/runner-node-7.jsonl")
    );
    assert!(!snap.log.include_sql);

    let err = load(&path, |k| {
        (k == "QUERY_RUNNER_ENABLED").then(|| "maybe".to_owned())
    })
    .expect_err("invalid QUERY_RUNNER_ENABLED rejected");
    assert!(err.to_string().contains("QUERY_RUNNER_ENABLED"));

    // Empty dsn_env fails load with the warehouse name and variable name.
    let env_dsn_path = dir.write(
        "env-dsn.yaml",
        &format!(
            r#"
policies:
  p: {{ default: deny }}
keys:
  - {{ id: k, sha256: "{hash}", policy: p }}
warehouses:
  primary:
    engine: postgresql
    dsn_env: MISSING_WAREHOUSE_DSN
"#
        ),
    );
    let err = load(&env_dsn_path, no_env).expect_err("missing dsn_env fails");
    assert_eq!(
        err.to_string(),
        "warehouse \"primary\": env MISSING_WAREHOUSE_DSN is empty"
    );
}

#[test]
fn allow_cidrs_enforces_ipv4_ipv6_mapped_and_missing_ip_rules() {
    let hash = sha256_hex("k");
    let dir = TempDir::new("allow-cidrs");

    let open_path = dir.write("open.yaml", &minimal_config("", &hash));
    let open = load(&open_path, no_env).expect("empty allow_cidrs loads");
    assert!(open.allows_ip(None));
    assert!(open.allows_ip(Some("203.0.113.5".parse::<IpAddr>().unwrap())));

    let restricted_path = dir.write(
        "restricted.yaml",
        &minimal_config(
            "allow_cidrs:\n  - 203.0.113.42/24\n  - 2001:db8::/32",
            &hash,
        ),
    );
    let restricted = load(&restricted_path, no_env).expect("allow_cidrs config loads");
    assert_eq!(restricted.allow_cidrs[0].to_string(), "203.0.113.0/24");
    assert!(!restricted.allows_ip(None));
    assert!(restricted.allows_ip(Some("203.0.113.99".parse::<IpAddr>().unwrap())));
    assert!(restricted.allows_ip(Some("::ffff:203.0.113.99".parse::<IpAddr>().unwrap())));
    assert!(!restricted.allows_ip(Some("198.51.100.1".parse::<IpAddr>().unwrap())));
    assert!(restricted.allows_ip(Some("2001:db8::abcd".parse::<IpAddr>().unwrap())));
    assert!(!restricted.allows_ip(Some("2001:db9::1".parse::<IpAddr>().unwrap())));

    let bad_cidr_path = dir.write(
        "bad-cidr.yaml",
        &minimal_config("allow_cidrs:\n  - not-a-cidr", &hash),
    );
    let err = load(&bad_cidr_path, no_env).expect_err("invalid CIDR fails");
    assert!(err.to_string().contains("allow_cidrs \"not-a-cidr\""));
}

#[test]
fn policy_directory_loads_named_maps_and_rejects_duplicates() {
    let hash = sha256_hex("k");
    let dir = TempDir::new("policy-dir");
    dir.write(
        "config.yaml",
        &format!(
            r#"
keys:
  - id: k1
    sha256: "{hash}"
    policy: alpha
  - id: k2
    sha256: "{}"
    policy: beta
warehouses:
  main:
    engine: postgresql
    dsn: "postgres://localhost/db"
"#,
            sha256_hex("k2")
        ),
    );
    dir.write(
        "policies/bundle.yml",
        r#"
alpha:
  default: deny
  tables: {}
beta:
  default: deny
  allow_unpoliced_backends: true
"#,
    );
    // Non-yaml files and subdirectories are ignored.
    dir.write("policies/README.txt", "ignored");
    dir.write("policies/nested/ignored.yaml", "bogus: true");

    let snap = load(dir.path(), no_env).expect("named policy map loads");
    assert!(snap.policies.contains_key("alpha"));
    assert!(snap.policies.contains_key("beta"));
    assert!(snap.policies["beta"].allow_unpoliced());

    // Duplicate policy across directory files is rejected.
    dir.write("policies/alpha.yaml", "default: deny\n");
    let err = load(dir.path(), no_env).expect_err("duplicate policy rejected");
    assert_eq!(err.to_string(), "duplicate policy \"alpha\"");
}

#[test]
fn shared_config_swaps_atomically_and_preserves_old_snapshot_on_failed_reload() {
    let hash1 = sha256_hex("key-v1");
    let hash2 = sha256_hex("key-v2");
    let dir = TempDir::new("shared-reload");
    let path = dir.write("config.yaml", &minimal_config("listen: \":8443\"", &hash1));

    let initial = load(&path, no_env).expect("initial load");
    let shared = SharedConfig::new(initial);
    let before = shared.snapshot();
    assert_eq!(before.listen, ":8443");
    assert!(before.key_for("key-v1").is_some());

    // Failed reload leaves existing snapshot untouched.
    dir.write("config.yaml", "unknown_top_field: true\n");
    assert!(shared.reload(&path, no_env).is_err());
    let still_old = shared.snapshot();
    assert_eq!(still_old.listen, ":8443");
    assert!(still_old.key_for("key-v1").is_some());

    // Valid reload swaps atomically; existing Arc readers keep seeing their snapshot.
    dir.write("config.yaml", &minimal_config("listen: \":9443\"", &hash2));
    let after = shared.reload(&path, no_env).expect("reload succeeds");
    assert_eq!(after.listen, ":9443");
    assert!(after.key_for("key-v2").is_some());
    assert!(before.key_for("key-v1").is_some());

    // Direct swap under concurrent readers always yields a valid snapshot.
    let reader_shared = shared.clone();
    let reader = thread::spawn(move || {
        for _ in 0..200 {
            let s = reader_shared.snapshot();
            assert!(s.listen == ":9443" || s.listen == ":7443");
        }
    });
    for i in 0..50 {
        let port = if i % 2 == 0 { ":7443" } else { ":9443" };
        let next_path = dir.write(
            "swap.yaml",
            &minimal_config(&format!("listen: \"{port}\""), &hash2),
        );
        let next = load(&next_path, no_env).expect("swap config loads");
        let _prev = shared.swap(next);
    }
    reader.join().expect("reader thread finishes cleanly");
}

#[test]
fn full_example_config_loads_after_replacing_placeholder_hash() {
    let fixture_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/config.full.example.yaml");
    let raw = std::fs::read_to_string(&fixture_path).expect("full example reads");
    let body = raw.replace("REPLACE_WITH_SHA256_HEX_OF_THE_KEY", &"0".repeat(64));

    let dir = TempDir::new("full-example");
    let path = dir.write("config.yaml", &body);
    let snap = load(&path, |k| {
        (k == "QUERY_RUNNER_WAREHOUSE_DSN").then(|| "postgres://u:p@h/db".to_owned())
    })
    .expect("full example config loads");

    assert_eq!(snap.warehouses.len(), 1);
    assert_eq!(snap.keys.len(), 1);
    assert_eq!(snap.policies.len(), 1);
    assert_eq!(snap.source_names(), vec!["warehouse_main"]);
    assert_eq!(snap.key_ids(), vec!["prod"]);
}

#[test]
fn debug_formatting_redacts_dsn_key_hash_and_admin_token_hash() {
    let key_secret = "top-secret-bearer";
    let key_hash = sha256_hex(key_secret);
    let admin_secret = "top-secret-admin";
    let admin_hash = sha256_hex(admin_secret);
    let secret_dsn = "postgres://admin:extremely-sensitive-password@db.internal:5432/prod";

    let dir = TempDir::new("debug-redaction");
    let path = dir.write(
        "config.yaml",
        &format!(
            r#"
admin_token_sha256: "{admin_hash}"
tls:
  cert: /etc/qr/tls.crt
  key: /etc/qr/tls.key
policies:
  analytics:
    default: deny
keys:
  - id: prod
    sha256: "{key_hash}"
    policy: analytics
warehouses:
  main:
    engine: postgresql
    dsn: "{secret_dsn}"
"#
        ),
    );

    let snap = load(&path, no_env).expect("config loads");
    let wh = snap.warehouse("main").expect("warehouse exists");
    let key = &snap.keys[0];
    let shared = SharedConfig::new(snap.clone());

    for output in [
        format!("{wh:?}"),
        format!("{key:?}"),
        format!("{snap:?}"),
        format!("{shared:?}"),
    ] {
        assert!(
            !output.contains("extremely-sensitive-password"),
            "Debug output leaked DSN: {output}"
        );
        assert!(
            !output.contains(secret_dsn),
            "Debug output leaked full DSN: {output}"
        );
        assert!(
            !output.contains(&key_hash),
            "Debug output leaked key hash: {output}"
        );
        assert!(
            !output.contains(&admin_hash),
            "Debug output leaked admin token hash: {output}"
        );
        assert!(
            output.contains("[REDACTED]"),
            "Debug output should show redaction marker: {output}"
        );
    }
}

#[test]
fn tls_requires_both_cert_and_key() {
    let hash = sha256_hex("k");
    let dir = TempDir::new("tls-check");

    let missing_key = dir.write(
        "missing-key.yaml",
        &minimal_config("tls:\n  cert: /etc/qr/tls.crt", &hash),
    );
    let err = load(&missing_key, no_env).expect_err("tls without key rejected");
    assert_eq!(err.to_string(), "tls requires cert and key");

    let missing_cert = dir.write(
        "missing-cert.yaml",
        &minimal_config("tls:\n  key: /etc/qr/tls.key", &hash),
    );
    let err = load(&missing_cert, no_env).expect_err("tls without cert rejected");
    assert_eq!(err.to_string(), "tls requires cert and key");
}

#[test]
fn a_missing_file_is_named() {
    let missing = Path::new("/nonexistent/query-runner/config.yaml");
    let err = load(missing, no_env).expect_err("there is no such file");
    assert!(
        err.to_string()
            .contains("/nonexistent/query-runner/config.yaml"),
        "{err}"
    );
}

#[test]
fn an_admin_port_open_to_others_needs_a_token() {
    let load_at = |address: &str, token: bool| {
        let dir = TempDir::new("admin-open");
        let mut top = format!("admin_listen: \"{address}\"\n");
        if token {
            top.push_str(&format!(
                "admin_token_sha256: \"{}\"\n",
                sha256_hex("admin")
            ));
        }
        load(
            dir.write("config.yaml", &minimal_config(&top, &sha256_hex("k"))),
            no_env,
        )
    };
    for address in [":9090", "0.0.0.0:9090", "[::]:9090", "10.0.0.5:9090"] {
        assert!(load_at(address, false).is_err(), "{address} is open");
        assert!(load_at(address, true).is_ok(), "{address} with a token");
    }
    for address in ["127.0.0.1:9090", "[::1]:9090", "localhost:9090"] {
        assert!(load_at(address, false).is_ok(), "{address} is local");
    }
}
