//! Compose stack and compose config invariants.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use query_runner::config;
use query_runner::policy::{self, Grain, Input};
use serde::Deserialize;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn compose_config_accepts_smoke_key_and_policy() {
    let config_path = repo_root().join("compose/config.yaml");
    let snap = config::load(&config_path, |key| {
        (key == "QUERY_RUNNER_WAREHOUSE_DSN")
            .then(|| "postgres://runner:runner@warehouse:5432/app?sslmode=disable".to_owned())
    })
    .expect("compose config loads");

    let key = snap
        .key_for("smoke-runner-key")
        .expect("smoke-runner-key resolves");
    assert_eq!(key.id, "smoke");
    assert_eq!(key.policy, "analytics");

    let scoped = snap
        .key_for("smoke-scoped-key")
        .expect("smoke-scoped-key resolves");
    assert_eq!(scoped.id, "smoke_scoped");
    assert_eq!(scoped.policy, "analytics");

    assert!(
        snap.warehouse_for(scoped, "warehouse_main").is_some(),
        "scoped key must reach warehouse_main"
    );
    assert!(
        snap.warehouse_for(scoped, "warehouse_broken").is_none(),
        "scoped key must not reach warehouse_broken"
    );
    assert!(
        snap.warehouse_for(key, "warehouse_broken").is_some(),
        "unscoped smoke key must still reach warehouse_broken"
    );

    let doc = snap.policy_for(key).expect("analytics policy exists");

    let allowed = policy::decide(&Input {
        sql: "SELECT id, amount FROM public.orders",
        args: &[],
        policy: doc,
        default_schema: "public",
    });
    assert!(
        allowed.is_ok(),
        "expected allowed orders select, got {allowed:?}"
    );

    let employees = policy::decide(&Input {
        sql: "SELECT id FROM public.employees",
        args: &[],
        policy: doc,
        default_schema: "public",
    });
    assert!(
        matches!(employees, Err(ref deny) if deny.grain == Grain::Table),
        "expected table deny for employees, got {employees:?}"
    );

    let customers_name = policy::decide(&Input {
        sql: "SELECT name FROM public.customers",
        args: &[],
        policy: doc,
        default_schema: "public",
    });
    assert!(
        customers_name.is_ok(),
        "expected allowed customers name select, got {customers_name:?}"
    );

    let customers_ssn = policy::decide(&Input {
        sql: "SELECT ssn FROM public.customers",
        args: &[],
        policy: doc,
        default_schema: "public",
    });
    assert!(
        matches!(
            customers_ssn,
            Err(ref deny)
                if deny.grain == Grain::Field
                    && deny.object.as_deref() == Some("public.customers.ssn")
        ),
        "expected field deny for public.customers.ssn, got {customers_ssn:?}"
    );
}

#[derive(Debug, Deserialize)]
struct ComposeDoc {
    services: BTreeMap<String, ComposeService>,
}

#[derive(Debug, Deserialize)]
struct ComposeService {
    #[serde(default)]
    profiles: Vec<String>,
}

#[test]
fn docker_compose_default_stack_is_postgres_and_runner_only() {
    let raw = fs::read_to_string(repo_root().join("docker-compose.yml"))
        .expect("docker-compose.yml reads");
    let doc: ComposeDoc = serde_yaml_ng::from_str(&raw).expect("docker-compose.yml parses");

    for (name, svc) in &doc.services {
        let in_default = svc.profiles.is_empty();
        let want = name == "warehouse" || name == "runner";
        assert_eq!(
            in_default, want,
            "service {name:?}: in default stack = {in_default}, want {want} (profiles {:?})",
            svc.profiles
        );
    }
    assert!(
        doc.services.contains_key("sqlserver"),
        "sqlserver service missing"
    );
}

/// The variables named in string literals of the sources under `dir`.
fn variables(dir: &std::path::Path, found: &mut std::collections::BTreeSet<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            variables(&path, found);
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for literal in text.split('"') {
            let ours = ["QUERY_RUNNER_", "HOSTED_RUNNER_", "AWS_", "LOG_"]
                .iter()
                .any(|prefix| literal.starts_with(prefix));
            let name = literal
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
            if ours && name && !literal.ends_with('_') {
                found.insert(literal.to_owned());
            }
        }
    }
}

#[test]
fn the_env_example_names_every_variable_the_runner_reads() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let example = std::fs::read_to_string(root.join("../../.env.example")).unwrap();
    let listed: std::collections::BTreeSet<&str> = example
        .lines()
        .filter_map(|line| line.trim_start_matches("# ").split_once('='))
        .map(|(name, _)| name)
        .collect();
    let mut read = std::collections::BTreeSet::new();
    variables(&root.join("src"), &mut read);
    let missing: Vec<_> = read
        .iter()
        .filter(|v| !listed.contains(v.as_str()))
        .collect();
    assert!(missing.is_empty(), "not in .env.example: {missing:?}");
}
