//! The Secrets Manager syncer and the S3 bucket mirror: what they write, replace and remove.

use std::fs;

use query_runner::config::Engine;
use query_runner::hostedsync::{FileSyncer, Syncer};
use query_runner::{config, egress};

// --- Secrets Manager config sync ---

use super::{FakeS3, FakeSecretFetcher, TempDir, snapshot_with_warehouses};

#[tokio::test]
async fn syncer_writes_warehouse_and_key_files() {
    let dir = TempDir::new("writes-files");
    let key_hash = "a".repeat(64);
    let payload = format!(
        r#"{{
            "warehouses": {{
                "ten_acme": {{
                    "engine": "postgresql",
                    "dsn": "postgres://u:p@db/app",
                    "schemas": ["public"]
                }}
            }},
            "keys": {{
                "ten_acme": {{
                    "sha256": "{key_hash}",
                    "policy": "hosted_open",
                    "sources": ["ten_acme"]
                }}
            }}
        }}"#
    );
    let fetcher = FakeSecretFetcher::ok(&payload);
    let syncer = Syncer::new(fetcher, "secret", dir.path());

    let changed = syncer.sync().await.expect("first sync succeeds");
    assert!(changed, "first sync must report changed=true");

    let wh_yaml =
        fs::read_to_string(dir.path().join("warehouses").join("ten_acme.yaml")).expect("wh yaml");
    assert!(
        wh_yaml.contains("postgres://u:p@db/app"),
        "warehouse file missing dsn: {wh_yaml}"
    );
    assert!(
        wh_yaml.contains("egress: public_only"),
        "warehouse file missing egress: {wh_yaml}"
    );

    let key_yaml =
        fs::read_to_string(dir.path().join("keys").join("ten_acme.yaml")).expect("key yaml");
    assert!(
        key_yaml.contains(&key_hash),
        "key file missing sha256: {key_yaml}"
    );

    // Verify the generated files load cleanly with config::load.
    let base_config = dir.path().join("config.yaml");
    fs::write(
        &base_config,
        "listen: 127.0.0.1:8080\npolicies:\n  hosted_open:\n    default: deny\n    tables:\n      'public.*':\n        effect: allow\n        fields:\n          allow: ['*']\n",
    )
    .expect("write base config");
    let snap = config::load(&base_config, |_| None).expect("config loads synced files");
    let wh = snap.warehouse("ten_acme").expect("warehouse loaded");
    assert_eq!(wh.engine, Engine::Postgresql);
    assert_eq!(wh.egress, egress::Mode::PublicOnly);
    assert_eq!(wh.schemas, vec!["public".to_owned()]);
    assert_eq!(snap.key_ids(), vec!["ten_acme"]);
}

#[tokio::test]
async fn syncer_removes_stale_tenant_files() {
    let dir = TempDir::new("removes-stale");
    let fetcher = FakeSecretFetcher::ok(
        r#"{
            "warehouses": {"ten_acme": {"engine": "postgresql", "dsn": "postgres://a"}},
            "keys": {"ten_acme": {"sha256": "aaa", "policy": "hosted_open"}}
        }"#,
    );
    let syncer = Syncer::new(fetcher.clone(), "secret", dir.path());
    syncer.sync().await.expect("first sync");

    // Non-YAML sibling files must be preserved.
    let marker = dir.path().join("warehouses").join("README.txt");
    fs::write(&marker, "keep").expect("write marker");

    fetcher
        .set_payload(r#"{"warehouses": {}, "keys": {}}"#)
        .await;
    let changed = syncer.sync().await.expect("second sync");
    assert!(changed, "removing a tenant must report changed=true");
    assert!(!dir.path().join("warehouses").join("ten_acme.yaml").exists());
    assert!(!dir.path().join("keys").join("ten_acme.yaml").exists());
    assert!(marker.exists(), "non-yaml files must not be removed");
}

#[tokio::test]
async fn syncer_reports_false_when_nothing_changed() {
    let dir = TempDir::new("no-change");
    let fetcher = FakeSecretFetcher::ok(
        r#"{
            "warehouses": {"ten_acme": {"engine": "postgresql", "dsn": "postgres://a"}},
            "keys": {"ten_acme": {"sha256": "aaa", "policy": "hosted_open"}}
        }"#,
    );
    let syncer = Syncer::new(fetcher, "secret", dir.path());
    assert!(syncer.sync().await.expect("first sync"));
    assert!(
        !syncer.sync().await.expect("second sync"),
        "identical re-sync must report changed=false"
    );
}

#[tokio::test]
async fn syncer_rejects_warehouse_without_engine() {
    let dir = TempDir::new("missing-engine");
    let fetcher =
        FakeSecretFetcher::ok(r#"{"warehouses":{"t1":{"dsn":"postgres://x"}},"keys":{}}"#);
    let syncer = Syncer::new(fetcher, "id", dir.path());

    let err = syncer
        .sync()
        .await
        .expect_err("warehouse without engine must fail");
    assert_eq!(
        err.to_string(),
        r#"hosted runner config: warehouse "t1" has no engine"#
    );
    assert!(
        !dir.path().join("warehouses").exists(),
        "validation error must write nothing"
    );
}

#[tokio::test]
async fn syncer_always_writes_public_only_egress_for_warehouses() {
    let dir = TempDir::new("public-only-egress");
    let fetcher = FakeSecretFetcher::ok(
        r#"{
            "warehouses": {
                "ten_acme": {
                    "engine": "mysql",
                    "dsn": "u:p@tcp(db.example.com)/app",
                    "egress": "any"
                }
            },
            "keys": {}
        }"#,
    );
    let syncer = Syncer::new(fetcher, "s", dir.path());
    syncer.sync().await.expect("sync succeeds");

    let yaml =
        fs::read_to_string(dir.path().join("warehouses").join("ten_acme.yaml")).expect("read yaml");
    assert!(yaml.contains("egress: public_only"), "got:\n{yaml}");
    assert!(!yaml.contains("egress: any"), "got:\n{yaml}");
}

// --- S3 DuckDB file syncer ---

#[tokio::test]
async fn fs06_bucket_sync_matches_prefix_adds_replaces_skips_and_deletes() {
    let dir = TempDir::new("fs06");
    let source_dir = dir.path().join("source1");

    // Use page size 1 to exercise S3 ListObjectsV2 continuation pagination too.
    let s3 = FakeS3::with_page_size(1);
    s3.put("source1/a.csv", b"id,val\n1,one\n").await;
    s3.put("source1/b.parquet", b"PARQUET_CONTENT_1").await;
    s3.put("other_source/ignored.csv", b"ignored").await;

    let syncer = FileSyncer::new(
        s3.clone(),
        Some("my-files-bucket".to_owned()),
        Some(dir.path().to_path_buf()),
    );

    let snap = snapshot_with_warehouses(
        dir.path(),
        &[
            ("source1", "duckdb", &source_dir.to_string_lossy()),
            ("pg_warehouse", "postgresql", "postgres://ignored"),
        ],
    );

    let changed = syncer.sync(&snap).await.expect("initial sync");
    assert!(changed, "initial sync must report changed=true");
    assert_eq!(s3.get_count(), 2);
    assert_eq!(
        fs::read_to_string(source_dir.join("a.csv")).expect("a.csv"),
        "id,val\n1,one\n"
    );
    assert_eq!(
        fs::read_to_string(source_dir.join("b.parquet")).expect("b.parquet"),
        "PARQUET_CONTENT_1"
    );

    // Unchanged objects must be skipped via size + MD5 ETag comparison.
    let changed = syncer.sync(&snap).await.expect("repeat sync");
    assert!(!changed, "unchanged sync must report changed=false");
    assert_eq!(
        s3.get_count(),
        2,
        "unchanged objects must not be redownloaded"
    );

    // Replace one object.
    s3.put("source1/a.csv", b"id,val\n1,updated\n").await;
    let changed = syncer.sync(&snap).await.expect("replace sync");
    assert!(changed);
    assert_eq!(s3.get_count(), 3);
    assert_eq!(
        fs::read_to_string(source_dir.join("a.csv")).expect("updated a.csv"),
        "id,val\n1,updated\n"
    );

    // Delete one object and add another.
    s3.delete("source1/b.parquet").await;
    s3.put("source1/c.csv", b"id\n3\n").await;
    let changed = syncer.sync(&snap).await.expect("delete+add sync");
    assert!(changed);
    assert_eq!(s3.get_count(), 4);
    assert!(!source_dir.join("b.parquet").exists());
    assert_eq!(
        fs::read_to_string(source_dir.join("c.csv")).expect("c.csv"),
        "id\n3\n"
    );
}
