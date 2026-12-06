//! Policy decisions: each file in `testdata/snapshots/policy/decide/` names its policies once,
//! and each case writes what `decide` answers for its statement under one of them: the
//! rewritten statement and arguments, or the typed denial. `policy/engine_corpus.json` does
//! the same for the statements the engine compiles.

use std::collections::BTreeMap;

use query_runner::policy::{Document, Input, Raw, compile, decide};
use serde_json::{Value, json};

fn document(name: &str, raw: &Value) -> Document {
    let raw: Raw = serde_json::from_value(raw.clone())
        .unwrap_or_else(|err| panic!("policy {name:?} decodes: {err}"));
    compile(name, raw).unwrap_or_else(|err| panic!("policy {name:?} compiles: {err}"))
}

fn decided(policy: &Document, case: &Value, default_schema: &str) -> Value {
    let args = case["args"].as_array().cloned().unwrap_or_default();
    let input = Input {
        sql: case["sql"].as_str().unwrap(),
        args: &args,
        policy,
        default_schema,
    };
    match decide(&input) {
        Ok(allowed) => json!({ "allow": { "sql": allowed.sql, "args": allowed.args } }),
        Err(denied) => {
            let mut deny = json!({ "grain": denied.grain, "message": denied.message });
            if let Some(object) = denied.object {
                deny["object"] = json!(object);
            }
            if let Some(rule) = denied.rule {
                deny["rule"] = json!(rule);
            }
            json!({ "deny": deny })
        }
    }
}

/// Answers every case of one snapshot file under the policies it names.
fn check_file(path: &std::path::Path) {
    let mut snapshot: Value = snapshots::read(path);
    let policies: BTreeMap<String, Document> = snapshot["policies"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, raw)| (name.clone(), document(name, raw)))
        .collect();
    for case in snapshot["cases"].as_array_mut().unwrap() {
        let policy = &policies[case["policy"].as_str().unwrap()];
        let schema = case["default_schema"]
            .as_str()
            .unwrap_or("public")
            .to_owned();
        case["got"] = decided(policy, case, &schema);
    }
    snapshots::check_json(path, &snapshot);
}

#[test]
fn decisions_match_the_snapshot() {
    let dir = snapshots::snapshot_path!("policy/decide");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no snapshot in {}", dir.display());
    for path in files {
        check_file(&path);
    }
}

#[test]
fn engine_statement_decisions_match_the_snapshot() {
    check_file(&snapshots::snapshot_path!("policy/engine_corpus.json"));
}
