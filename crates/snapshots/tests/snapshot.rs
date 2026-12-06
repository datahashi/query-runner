//! The snapshot check passes on equal files and names the first difference otherwise.

#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("snapshots-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

#[test]
fn an_equal_document_passes() {
    let path = scratch("equal.json");
    std::fs::write(&path, "{\n  \"a\": [\n    1\n  ]\n}\n").unwrap();
    snapshots::check_json(&path, &serde_json::json!({"a": [1]}));
}

#[test]
fn a_changed_answer_names_its_pointer() {
    let path = scratch("changed.json");
    std::fs::write(
        &path,
        "{\n  \"cases\": [\n    {\n      \"got\": 1\n    }\n  ]\n}\n",
    )
    .unwrap();
    let failure = std::panic::catch_unwind(|| {
        snapshots::check_json(&path, &serde_json::json!({"cases": [{"got": 2}]}));
    })
    .unwrap_err();
    let message = failure.downcast_ref::<String>().unwrap();
    assert!(message.contains("/cases/0/got: want 1, got 2"), "{message}");
}

#[test]
fn a_missing_snapshot_says_how_to_write_it() {
    let failure = std::panic::catch_unwind(|| {
        snapshots::check_text(&scratch("missing.txt"), "x");
    })
    .unwrap_err();
    let message = failure.downcast_ref::<String>().unwrap();
    assert!(message.contains("UPDATE_SNAPSHOTS=1"), "{message}");
}
