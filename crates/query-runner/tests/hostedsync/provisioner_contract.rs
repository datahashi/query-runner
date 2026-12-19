//! A configuration written by a program rather than by hand: warehouse and key files, and the
//! one document a secret store would hold. Both forms must load through the runner's own reader,
//! with each connection's key opening its own source and nothing else. The cases are recorded in
//! `testdata/snapshots/contracts/runner_config.json`.

use std::fs;
use std::path::{Path, PathBuf};

use query_runner::config::{self, Snapshot};
use query_runner::egress;
use query_runner::hostedsync::Syncer;
use serde::{Deserialize, Serialize};

use super::{FakeSecretFetcher, TempDir};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Recorded {
    policy: String,
    egress: String,
    cases: Vec<Case>,
    secret_document: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Case {
    source: String,
    dialect: String,
    engine: String,
    dsn: String,
    schemas: Vec<String>,
    key: String,
    warehouse_yaml: String,
    key_yaml: String,
}

fn recorded_path() -> PathBuf {
    snapshots::path(env!("CARGO_MANIFEST_DIR"), "contracts/runner_config.json")
}

/// A `config.yaml` that defines the policy every hosted key names.
fn write_base_config(dir: &Path, policy: &str) -> PathBuf {
    let path = dir.join("config.yaml");
    fs::write(
        &path,
        format!(
            "listen: 127.0.0.1:8080\npolicies:\n  {policy}:\n    default: deny\n    tables:\n      'public.*':\n        effect: allow\n        fields:\n          allow: ['*']\n"
        ),
    )
    .expect("write base config");
    path
}

fn check_loaded(snap: &Snapshot, recorded: &Recorded, form: &str) {
    let mut sources: Vec<&str> = snap.source_names();
    sources.sort_unstable();
    let mut want: Vec<&str> = recorded
        .cases
        .iter()
        .map(|case| case.source.as_str())
        .collect();
    want.sort_unstable();
    assert_eq!(sources, want, "{form}: sources");
    for case in &recorded.cases {
        let at = format!("{form} {}", case.source);
        let warehouse = snap
            .warehouse(&case.source)
            .unwrap_or_else(|| panic!("{at}: no warehouse"));
        assert_eq!(warehouse.engine.as_str(), case.engine, "{at}: engine");
        // WHY: an entry without schemas takes the documented default (docs/config-reference.md).
        let schemas = match (case.schemas.is_empty(), case.engine.as_str()) {
            (false, _) => case.schemas.clone(),
            (true, "duckdb") => vec!["main".to_owned()],
            (true, _) => vec!["public".to_owned()],
        };
        assert_eq!(warehouse.schemas, schemas, "{at}: schemas");
        assert_eq!(warehouse.egress, egress::Mode::PublicOnly, "{at}: egress");
        assert_eq!(
            warehouse.egress.as_str(),
            recorded.egress,
            "{at}: recorded egress"
        );
        // WHY: a DuckDB entry's DSN is its source name, a path the runner resolves itself.
        if case.engine != "duckdb" {
            assert_eq!(warehouse.dsn, case.dsn, "{at}: dsn");
            assert!(
                !format!("{warehouse:?}").contains(&case.dsn),
                "{at}: the warehouse's Debug shows its DSN"
            );
        }

        let key = snap
            .key_for(&case.key)
            .unwrap_or_else(|| panic!("{at}: its key opens nothing"));
        assert_eq!(key.policy, recorded.policy, "{at}: policy");
        assert!(
            snap.policy_for(key).is_some(),
            "{at}: the key's policy is not loaded"
        );
        for other in &recorded.cases {
            assert_eq!(
                snap.warehouse_for(key, &other.source).is_some(),
                other.source == case.source,
                "{at}: its key and source {}",
                other.source
            );
        }
    }
    assert!(
        snap.key_for("hrk_test_unknown").is_none(),
        "{form}: an unknown key opens a source"
    );
}

#[test]
fn the_runner_loads_warehouse_and_key_files() {
    let recorded: Recorded = snapshots::read(&recorded_path());
    assert!(
        recorded.cases.len() >= 7,
        "only {} cases",
        recorded.cases.len()
    );
    let dir = TempDir::new("provisioner-files");
    for section in ["warehouses", "keys"] {
        fs::create_dir_all(dir.path().join(section)).expect("create section dir");
    }
    for case in &recorded.cases {
        let name = format!("{}.yaml", case.source);
        fs::write(
            dir.path().join("warehouses").join(&name),
            &case.warehouse_yaml,
        )
        .expect("write warehouse file");
        fs::write(dir.path().join("keys").join(&name), &case.key_yaml).expect("write key file");
    }
    let config = write_base_config(dir.path(), &recorded.policy);
    let snap = config::load(&config, |_| None)
        .unwrap_or_else(|error| panic!("the provisioner's files do not load: {error}"));
    check_loaded(&snap, &recorded, "files");
}

#[tokio::test]
async fn the_runner_loads_the_document_a_secret_store_holds() {
    let recorded: Recorded = snapshots::read(&recorded_path());
    let dir = TempDir::new("provisioner-secret");
    let syncer = Syncer::new(
        FakeSecretFetcher::ok(&recorded.secret_document),
        "hosted-runner",
        dir.path(),
    );
    assert!(
        syncer.sync().await.expect("the document syncs"),
        "nothing was written"
    );
    let config = write_base_config(dir.path(), &recorded.policy);
    let snap = config::load(&config, |_| None)
        .unwrap_or_else(|error| panic!("the synced document does not load: {error}"));
    check_loaded(&snap, &recorded, "secret");
}
