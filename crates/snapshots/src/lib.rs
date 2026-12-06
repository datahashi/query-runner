//! Snapshot files for tests.
//!
//! A snapshot holds a test's cases and the answers the code gave for them. A test
//! reads the file, recomputes every answer, and compares the whole document with the
//! file. Run with `UPDATE_SNAPSHOTS=1` to write the new answers instead, then review
//! the diff like any other change.
//!
//! Snapshots live under `testdata/snapshots/` at the workspace root.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// The environment variable that turns checking into rewriting.
pub const UPDATE: &str = "UPDATE_SNAPSHOTS";

/// How many differences a failure lists before it stops.
const SHOWN: usize = 20;

/// `testdata/snapshots/<name>` for the crate at `manifest_dir` (two levels below the root).
pub fn path(manifest_dir: &str, name: &str) -> PathBuf {
    Path::new(manifest_dir)
        .join("../../testdata/snapshots")
        .join(name)
}

/// Reads the snapshot at `path` as `T`.
///
/// # Panics
/// When the file is missing or does not parse; a test cannot run without its cases.
pub fn read<T: DeserializeOwned>(path: &Path) -> T {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("read snapshot {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("parse snapshot {}: {error}", path.display()))
}

/// Compares `got`, written as pretty JSON, with the file at `path`, or rewrites the file
/// when `UPDATE_SNAPSHOTS` is set.
///
/// # Panics
/// When the file differs, listing the first differences by JSON pointer.
pub fn check_json<T: Serialize + ?Sized>(path: &Path, got: &T) {
    let value = serde_json::to_value(got)
        .unwrap_or_else(|error| panic!("snapshot {} serializes: {error}", path.display()));
    let mut text = serde_json::to_string_pretty(&value)
        .unwrap_or_else(|error| panic!("snapshot {} serializes: {error}", path.display()));
    text.push('\n');
    check(path, &text, |want| {
        let want: Value = serde_json::from_str(want).unwrap_or(Value::Null);
        let mut out = Vec::new();
        differences(&want, &value, &mut String::new(), &mut out);
        out
    });
}

/// Compares `got` with the text file at `path`, or rewrites it when `UPDATE_SNAPSHOTS` is set.
///
/// # Panics
/// When the file differs, listing the first lines that differ.
pub fn check_text(path: &Path, got: &str) {
    check(path, got, |want| {
        let mut out = Vec::new();
        let (want, got): (Vec<_>, Vec<_>) = (want.lines().collect(), got.lines().collect());
        for line in 0..want.len().max(got.len()) {
            let (w, g) = (want.get(line), got.get(line));
            if w != g {
                out.push(format!("line {}: want {w:?}, got {g:?}", line + 1));
            }
        }
        out
    });
}

/// Compares `got` (relative path to contents) with the files under `dir`, or rewrites
/// `dir` to hold exactly those files when `UPDATE_SNAPSHOTS` is set.
///
/// # Panics
/// When a file is missing, extra or different, naming each.
pub fn check_dir(dir: &Path, got: &std::collections::BTreeMap<String, String>) {
    if std::env::var_os(UPDATE).is_some() {
        if dir.exists() {
            std::fs::remove_dir_all(dir)
                .unwrap_or_else(|error| panic!("clear {}: {error}", dir.display()));
        }
        for (name, text) in got {
            let path = dir.join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .unwrap_or_else(|error| panic!("create {}: {error}", parent.display()));
            }
            std::fs::write(&path, text)
                .unwrap_or_else(|error| panic!("write snapshot {}: {error}", path.display()));
        }
        return;
    }
    let mut want = std::collections::BTreeMap::new();
    read_dir(dir, dir, &mut want);
    let mut found = Vec::new();
    for name in want
        .keys()
        .chain(got.keys().filter(|name| !want.contains_key(*name)))
    {
        match (want.get(name), got.get(name)) {
            (Some(_), None) => found.push(format!("{name}: no longer written")),
            (None, Some(_)) => found.push(format!("{name}: new")),
            (Some(want), Some(got)) if want != got => found.push(format!("{name}: differs")),
            _ => {}
        }
    }
    if !found.is_empty() {
        let mut message = format!(
            "snapshot {} differs (run with {UPDATE}=1 to accept):",
            dir.display()
        );
        for line in found.iter().take(SHOWN) {
            let _ = write!(message, "\n  {line}");
        }
        panic!("{message}");
    }
}

fn read_dir(root: &Path, dir: &Path, out: &mut std::collections::BTreeMap<String, String>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read snapshot {}: {error}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
            .path();
        if path.is_dir() {
            read_dir(root, &path, out);
        } else {
            let name = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read snapshot {}: {error}", path.display()));
            out.insert(name, text);
        }
    }
}

fn check(path: &Path, got: &str, diff: impl FnOnce(&str) -> Vec<String>) {
    if std::env::var_os(UPDATE).is_some() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .unwrap_or_else(|error| panic!("create {}: {error}", dir.display()));
        }
        std::fs::write(path, got)
            .unwrap_or_else(|error| panic!("write snapshot {}: {error}", path.display()));
        return;
    }
    let Ok(want) = std::fs::read_to_string(path) else {
        panic!(
            "no snapshot {}; run with {UPDATE}=1 to write it",
            path.display()
        );
    };
    if want == got {
        return;
    }
    let found = diff(&want);
    let mut message = format!(
        "snapshot {} differs ({} differences; run with {UPDATE}=1 to accept):",
        path.display(),
        found.len()
    );
    for line in found.iter().take(SHOWN) {
        let _ = write!(message, "\n  {line}");
    }
    if found.is_empty() {
        message.push_str("\n  only formatting differs");
    }
    panic!("{message}");
}

fn differences(want: &Value, got: &Value, at: &mut String, out: &mut Vec<String>) {
    match (want, got) {
        (Value::Object(w), Value::Object(g)) => {
            for key in w.keys().chain(g.keys().filter(|key| !w.contains_key(*key))) {
                let len = at.len();
                at.push('/');
                at.push_str(&key.replace('~', "~0").replace('/', "~1"));
                differences(
                    w.get(key).unwrap_or(&Value::Null),
                    g.get(key).unwrap_or(&Value::Null),
                    at,
                    out,
                );
                at.truncate(len);
            }
        }
        (Value::Array(w), Value::Array(g)) if w.len() == g.len() => {
            for (index, (w, g)) in w.iter().zip(g).enumerate() {
                let len = at.len();
                let _ = write!(at, "/{index}");
                differences(w, g, at, out);
                at.truncate(len);
            }
        }
        _ if want != got => out.push(format!(
            "{}: want {}, got {}",
            if at.is_empty() { "/" } else { at },
            short(want),
            short(got)
        )),
        _ => {}
    }
}

fn short(value: &Value) -> String {
    let text = value.to_string();
    match text.char_indices().nth(160) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text,
    }
}

/// Builds the path to a snapshot of the calling crate: `snapshot_path!("publish/publish.json")`.
#[macro_export]
macro_rules! snapshot_path {
    ($name:expr) => {
        $crate::path(env!("CARGO_MANIFEST_DIR"), $name)
    };
}
