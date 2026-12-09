//! Config loading: each case in `testdata/snapshots/config/loads.json` writes its files to a
//! fresh folder, loads the target with its environment, and writes a summary of the loaded
//! config or the error. `<tmp>` stands for the folder, in the environment and in what is written.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use query_runner::config::{Snapshot, load};
use serde::Serialize;
use serde_json::{Value, json};

static TEMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

#[derive(Serialize)]
struct SummaryConfig {
    listen: String,
    admin_listen: String,
    admin_token_sha256: Option<String>,
    tls: Option<SummaryTls>,
    ops: SummaryOps,
    policies: BTreeMap<String, SummaryPolicy>,
    keys: Vec<SummaryKey>,
    warehouses: BTreeMap<String, SummaryWarehouse>,
    log: SummaryLog,
    allow_cidrs: Vec<String>,
}

#[derive(Serialize)]
struct SummaryTls {
    cert: String,
    key: String,
}

#[derive(Serialize)]
struct SummaryOps {
    enabled: bool,
    statement_timeout_ms: u64,
    concurrency: usize,
    max_rows: usize,
    max_request_bytes: u64,
    max_stream_rows: usize,
    stream_timeout_ms: u64,
}

#[derive(Serialize)]
struct SummaryPolicy {
    name: String,
    allow_unpoliced_backends: bool,
}

#[derive(Serialize)]
struct SummaryKey {
    id: String,
    sha256: String,
    policy: String,
    sources: Vec<String>,
}

#[derive(Serialize)]
struct SummaryWarehouse {
    name: String,
    engine: String,
    dsn: String,
    schemas: Vec<String>,
    memory_limit: Option<String>,
    threads: usize,
    egress: String,
}

#[derive(Serialize)]
struct SummaryLog {
    path: String,
    include_sql: bool,
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "qr-config-case-{}-{}-{id}",
            std::process::id(),
            label
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn summarize(snap: &Snapshot, tmp_prefix: &str) -> SummaryConfig {
    let mask = |s: &str| s.replace(tmp_prefix, "<tmp>");
    SummaryConfig {
        listen: snap.listen.clone(),
        admin_listen: snap.admin_listen.clone(),
        admin_token_sha256: snap.admin_token_sha256().map(hex::encode),
        tls: snap.tls.as_ref().map(|t| SummaryTls {
            cert: mask(&t.cert),
            key: mask(&t.key),
        }),
        ops: SummaryOps {
            enabled: snap.ops.enabled,
            statement_timeout_ms: snap.ops.statement_timeout.as_millis() as u64,
            concurrency: snap.ops.concurrency,
            max_rows: snap.ops.max_rows,
            max_request_bytes: snap.ops.max_request_bytes,
            max_stream_rows: snap.ops.max_stream_rows,
            stream_timeout_ms: snap.ops.stream_timeout.as_millis() as u64,
        },
        policies: snap
            .policies
            .iter()
            .map(|(name, doc)| {
                (
                    name.clone(),
                    SummaryPolicy {
                        name: doc.name().to_owned(),
                        allow_unpoliced_backends: doc.allow_unpoliced(),
                    },
                )
            })
            .collect(),
        keys: snap
            .keys
            .iter()
            .map(|k| SummaryKey {
                id: k.id.clone(),
                sha256: k.sha256_hex(),
                policy: k.policy.clone(),
                sources: k.sources.clone(),
            })
            .collect(),
        warehouses: snap
            .warehouses
            .iter()
            .map(|(name, w)| {
                (
                    name.clone(),
                    SummaryWarehouse {
                        name: w.name.clone(),
                        engine: w.engine.as_str().to_owned(),
                        dsn: mask(&w.dsn),
                        schemas: w.schemas.clone(),
                        memory_limit: w.memory_limit.clone(),
                        threads: w.threads.unwrap_or(0),
                        egress: w.egress.as_str().to_owned(),
                    },
                )
            })
            .collect(),
        log: SummaryLog {
            path: mask(snap.log.path.as_deref().unwrap_or("")),
            include_sql: snap.log.include_sql,
        },
        allow_cidrs: snap.allow_cidrs.iter().map(ToString::to_string).collect(),
    }
}

fn strings(value: &Value) -> BTreeMap<String, String> {
    value
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, value)| (key.clone(), value.as_str().unwrap().to_owned()))
        .collect()
}

fn loaded(index: usize, case: &Value) -> Value {
    let dir = TempDir::new(&format!("case-{index}"));
    let tmp = dir.path().to_string_lossy().into_owned();
    for (rel, body) in strings(&case["files"]) {
        let full = dir.path().join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent dir");
        }
        std::fs::write(&full, body).expect("write fixture file");
    }
    let env: BTreeMap<String, String> = strings(&case["env"])
        .into_iter()
        .map(|(key, value)| (key, value.replace("<tmp>", &tmp)))
        .collect();
    let target = match case["target"].as_str().unwrap() {
        "." => dir.path().to_path_buf(),
        target => dir.path().join(target),
    };
    match load(&target, |key| env.get(key).cloned()) {
        Ok(config) => json!({ "config": summarize(&config, &tmp) }),
        Err(err) => json!({ "error": err.to_string().replace(&tmp, "<tmp>") }),
    }
}

#[test]
fn config_loads_match_the_snapshot() {
    let path = snapshots::snapshot_path!("config/loads.json");
    let mut snapshot: Value = snapshots::read(&path);
    for (index, case) in snapshot["cases"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        case["got"] = loaded(index, case);
    }
    snapshots::check_json(&path, &snapshot);
}
