//! The DuckDB file syncer: unset, unsafe paths, and an unwritable root.

use std::fs;
use std::sync::atomic::Ordering;

use query_runner::hostedsync::FileSyncer;

use super::{FakeS3, TempDir, current_uid, snapshot_with_warehouses};

#[tokio::test]
async fn file_syncer_unset_env_does_nothing() {
    let dir = TempDir::new("unset-env");
    let s3 = FakeS3::new();
    let syncer = FileSyncer::with_env(s3.clone(), None, None, |_| None);
    let snap = snapshot_with_warehouses(dir.path(), &[("source1", "duckdb", "source1")]);

    let changed = syncer.sync(&snap).await.expect("unset bucket is a no-op");
    assert!(!changed);
    assert_eq!(s3.list_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn file_syncer_rejects_path_traversal_absolute_and_symlink_tricks() {
    let dir = TempDir::new("path-traversal");
    let source_dir = dir.path().join("source1");
    let snap = snapshot_with_warehouses(
        dir.path(),
        &[("source1", "duckdb", &source_dir.to_string_lossy())],
    );

    // 1. Parent directory escape (`..`).
    let s3_dotdot = FakeS3::new();
    s3_dotdot.put("source1/../evil.csv", b"evil").await;
    let err = FileSyncer::new(
        s3_dotdot,
        Some("b".to_owned()),
        Some(dir.path().to_path_buf()),
    )
    .sync(&snap)
    .await
    .expect_err(".. key must be rejected");
    assert!(
        err.to_string().contains("path traversal rejected"),
        "unexpected error: {err}"
    );

    // 2. Nested subpath.
    let s3_nested = FakeS3::new();
    s3_nested.put("source1/sub/nested.csv", b"nested").await;
    let err = FileSyncer::new(
        s3_nested,
        Some("b".to_owned()),
        Some(dir.path().to_path_buf()),
    )
    .sync(&snap)
    .await
    .expect_err("nested key must be rejected");
    assert!(
        err.to_string().contains("path traversal rejected"),
        "unexpected error: {err}"
    );

    // 3. Absolute path after prefix.
    let s3_abs = FakeS3::new();
    s3_abs.put("source1//etc/passwd", b"root").await;
    let err = FileSyncer::new(s3_abs, Some("b".to_owned()), Some(dir.path().to_path_buf()))
        .sync(&snap)
        .await
        .expect_err("absolute key must be rejected");
    assert!(
        err.to_string().contains("path traversal rejected"),
        "unexpected error: {err}"
    );

    // 4. Symlink tricks on Unix (target file symlink and temp file symlink).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = TempDir::new("symlink-outside");
        let victim = outside.path().join("victim.csv");
        fs::write(&victim, "original-secret").expect("write victim");
        fs::create_dir_all(&source_dir).expect("create source dir");

        // Pre-planted symlink at destination path.
        let link_dest = source_dir.join("evil.csv");
        symlink(&victim, &link_dest).expect("symlink dest");
        let s3_link = FakeS3::new();
        s3_link.put("source1/evil.csv", b"overwritten").await;
        let err = FileSyncer::new(
            s3_link,
            Some("b".to_owned()),
            Some(dir.path().to_path_buf()),
        )
        .sync(&snap)
        .await
        .expect_err("destination symlink must be rejected");
        assert!(
            err.to_string().contains("path traversal rejected"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read_to_string(&victim).expect("victim untouched"),
            "original-secret"
        );
        fs::remove_file(&link_dest).expect("remove dest symlink");

        // Pre-planted symlink at temp path.
        let link_tmp = source_dir.join(".safe.csv.tmp");
        symlink(&victim, &link_tmp).expect("symlink tmp");
        let s3_tmp_link = FakeS3::new();
        s3_tmp_link.put("source1/safe.csv", b"overwritten").await;
        let err = FileSyncer::new(
            s3_tmp_link,
            Some("b".to_owned()),
            Some(dir.path().to_path_buf()),
        )
        .sync(&snap)
        .await
        .expect_err("temp-file symlink must be rejected");
        assert!(
            err.to_string().contains("path traversal rejected"),
            "unexpected error: {err}"
        );
        assert_eq!(
            fs::read_to_string(&victim).expect("victim still untouched"),
            "original-secret"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn file_syncer_unwritable_root_names_uid_and_chown() {
    use std::os::unix::fs::PermissionsExt;

    let Some(uid) = current_uid() else {
        return;
    };
    if uid == 0 {
        return;
    }

    let root = TempDir::new("unwritable-root");
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o500)).expect("chmod 0500");

    let syncer = FileSyncer::new(
        FakeS3::new(),
        Some("b".to_owned()),
        Some(root.path().to_path_buf()),
    );
    let err = syncer
        .sync_source("b", "source1", &root.path().join("source1"))
        .await
        .expect_err("unwritable root must fail");

    let msg = err.to_string();
    let expected_uid = format!("uid {uid}");
    assert!(
        msg.contains(&expected_uid) && msg.contains("chown"),
        "error {msg:?} should name {expected_uid:?} and the chown fix"
    );
}

/// A source name that is empty, a dot name, or holds a path character is refused before the
/// bucket is listed.
#[tokio::test]
async fn file_syncer_refuses_an_unsafe_source_name_before_listing() {
    let dir = TempDir::new("source-names");
    for source in ["", ".", "..", "a..b", "a/b", "a\\b", "a\0b"] {
        let s3 = FakeS3::new();
        let syncer = FileSyncer::new(s3.clone(), Some("b".to_owned()), None);
        let err = syncer
            .sync_source("b", source, &dir.path().join("target"))
            .await
            .expect_err(source);
        assert!(
            err.to_string().contains("path traversal rejected"),
            "{source:?}: {err}"
        );
        assert_eq!(s3.list_calls.load(Ordering::SeqCst), 0, "{source:?}");
    }
    let snap = snapshot_with_warehouses(dir.path(), &[("../up", "duckdb", "up")]);
    let s3 = FakeS3::new();
    let err = FileSyncer::new(
        s3.clone(),
        Some("b".to_owned()),
        Some(dir.path().to_path_buf()),
    )
    .sync(&snap)
    .await
    .expect_err("a relative warehouse with an unsafe name");
    assert!(err.to_string().contains("path traversal rejected"), "{err}");
    assert_eq!(s3.list_calls.load(Ordering::SeqCst), 0);
}

/// Each key that is not a plain file name under the prefix stops the sync before any download.
#[tokio::test]
async fn file_syncer_refuses_every_key_that_is_not_a_plain_file_name() {
    let dir = TempDir::new("unsafe-keys");
    for rel in [".", "..", ".hidden.csv", "a..b.csv", "a\\b.csv", "a\0b.csv"] {
        let s3 = FakeS3::new();
        s3.put("src/ok.csv", b"id\n1\n").await;
        s3.put(&format!("src/{rel}"), b"x").await;
        let target = dir.path().join(format!("t{}", rel.len()));
        let err = FileSyncer::new(s3.clone(), Some("b".to_owned()), None)
            .sync_source("b", "src", &target)
            .await
            .expect_err(rel);
        assert!(
            err.to_string().contains("path traversal rejected"),
            "{rel:?}: {err}"
        );
        assert_eq!(s3.get_count(), 0, "{rel:?}: nothing is downloaded");
    }
}

/// A temp file left by an interrupted sync is replaced, not written through or kept.
#[tokio::test]
async fn file_syncer_replaces_a_leftover_temp_file() {
    let dir = TempDir::new("leftover-tmp");
    let target = dir.path().join("src");
    fs::create_dir_all(&target).expect("target");
    fs::write(
        target.join(".a.csv.tmp"),
        "half a download, longer than the object",
    )
    .expect("tmp");
    let s3 = FakeS3::new();
    s3.put("src/a.csv", b"id\n1\n").await;
    let changed = FileSyncer::new(s3, Some("b".to_owned()), None)
        .sync_source("b", "src", &target)
        .await
        .expect("sync");
    assert!(changed);
    assert_eq!(fs::read_to_string(target.join("a.csv")).unwrap(), "id\n1\n");
    assert!(!target.join(".a.csv.tmp").exists());
}

/// A replaced object of the same size is downloaded again; an unchanged one is not.
#[tokio::test]
async fn file_syncer_downloads_a_same_size_replacement_and_skips_an_unchanged_file() {
    let dir = TempDir::new("same-size");
    let target = dir.path().join("src");
    let s3 = FakeS3::new();
    s3.put("src/a.csv", b"id\n1\n").await;
    let syncer = FileSyncer::new(s3.clone(), Some("b".to_owned()), None);
    assert!(
        syncer
            .sync_source("b", "src", &target)
            .await
            .expect("first")
    );
    assert!(
        !syncer
            .sync_source("b", "src", &target)
            .await
            .expect("unchanged")
    );
    assert_eq!(s3.get_count(), 1, "an unchanged file is not fetched again");
    s3.put("src/a.csv", b"id\n2\n").await;
    assert!(
        syncer
            .sync_source("b", "src", &target)
            .await
            .expect("replaced")
    );
    assert_eq!(fs::read_to_string(target.join("a.csv")).unwrap(), "id\n2\n");
}
