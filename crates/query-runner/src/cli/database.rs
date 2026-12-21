//! The commands that open a warehouse: test, compare, and draft a policy from its tables.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use crate::config::{self, Engine, Outline, Snapshot, Warehouse};
use crate::egress::Mode;
use crate::run::open_backend;
use crate::schema::{Catalog, Introspector};

use super::edit;
use super::generate::{self, Draft};
use super::{CliError, Env, InitArgs, fail};

const TIMEOUT: Duration = Duration::from_secs(30);

async fn catalog(
    engine: &str,
    dsn: &str,
    mode: Mode,
    schemas: &[String],
) -> Result<Catalog, CliError> {
    let executor = open_backend(engine, dsn, 1, mode).await.map_err(fail)?;
    let found = Introspector::new(executor.as_ref(), engine)
        .introspect(schemas, Some(TIMEOUT))
        .await
        .map_err(fail);
    executor.close().await;
    found
}

/// The warehouse `name`, needing only its own variable.
fn warehouse(path: &Path, env: Env<'_>, name: &str) -> Result<Warehouse, CliError> {
    let outline = config::outline(path).map_err(fail)?;
    let Some(entry) = outline.sources.iter().find(|s| s.name == name) else {
        return Err(fail(format!("there is no source {name}")));
    };
    let own = entry.dsn_env.clone().unwrap_or_default();
    let stand_in = |variable: &str| {
        env(variable).filter(|v| !v.is_empty()).or_else(|| {
            (variable != own
                && outline
                    .sources
                    .iter()
                    .any(|s| s.dsn_env.as_deref() == Some(variable)))
            .then(|| "unset".to_owned())
        })
    };
    let mut snapshot = config::load(path, stand_in).map_err(fail)?;
    snapshot
        .warehouses
        .remove(name)
        .ok_or_else(|| fail(format!("there is no source {name}")))
}

async fn catalog_of(warehouse: &Warehouse) -> Result<Catalog, CliError> {
    catalog(
        warehouse.engine.as_str(),
        &warehouse.dsn,
        warehouse.egress,
        &warehouse.schemas,
    )
    .await
}

pub(super) async fn test(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    name: &str,
) -> Result<(), CliError> {
    let warehouse = warehouse(path, env, name)?;
    let executor = open_backend(
        warehouse.engine.as_str(),
        &warehouse.dsn,
        1,
        warehouse.egress,
    )
    .await
    .map_err(fail)?;
    let answered = executor.ping(Some(TIMEOUT)).await;
    executor.close().await;
    answered.map_err(|err| fail(format!("source {name} does not answer: {err}")))?;
    writeln!(out, "ok: source {name} answers").map_err(fail)
}

/// Reports tables and columns the policies name that the warehouse lacks, and the tables no
/// policy names. Fails when a policy names something that is not there.
pub(super) async fn compare(
    out: &mut (dyn Write + Send),
    snapshot: &Snapshot,
    outline: &Outline,
) -> Result<(), CliError> {
    let mut wrong = 0;
    for (name, warehouse) in &snapshot.warehouses {
        let found = catalog_of(warehouse)
            .await
            .map_err(|err| fail(format!("source {name}: {err}")))?;
        writeln!(out, "{name}: {} table(s)", found.tables.len()).map_err(fail)?;
        if !warehouse.engine.has_table_rules() {
            continue;
        }
        let tables: Vec<String> = found
            .tables
            .iter()
            .map(|t| format!("{}.{}", t.schema, t.name))
            .collect();
        let policies: Vec<_> = outline
            .policies
            .iter()
            .filter(|policy| {
                outline.keys.iter().any(|key| {
                    key.policy == policy.name
                        && (key.sources.is_empty() || key.sources.contains(name))
                })
            })
            .collect();
        let mut named: Vec<&str> = Vec::new();
        for policy in &policies {
            for (table, rule) in &policy.raw.tables {
                named.push(table);
                if table.ends_with(".*") {
                    continue;
                }
                if !tables.contains(table) {
                    wrong += 1;
                    writeln!(out, "  policy {}: no table {table}", policy.name).map_err(fail)?;
                    continue;
                }
                let columns = rule.fields.allow.iter().chain(&rule.fields.deny);
                for column in columns.filter(|c| c.as_str() != "*") {
                    let held = found.columns.iter().any(|c| {
                        format!("{}.{}", c.schema, c.table) == *table && c.name == *column
                    });
                    if !held {
                        wrong += 1;
                        writeln!(out, "  policy {}: no column {table}.{column}", policy.name)
                            .map_err(fail)?;
                    }
                }
            }
            named.extend(policy.raw.rules.iter().map(|rule| rule.table.as_str()));
        }
        for table in &tables {
            let schema = table.split('.').next().unwrap_or_default();
            let covered = named
                .iter()
                .any(|n| *n == table || *n == "*.*" || n.strip_suffix(".*") == Some(schema));
            if !covered {
                writeln!(out, "  not named by any policy: {table}").map_err(fail)?;
            }
        }
    }
    if wrong == 0 {
        Ok(())
    } else {
        Err(fail(format!(
            "{wrong} name(s) in the policies are not in the warehouse"
        )))
    }
}

/// Prints a Policy manifest from a warehouse's tables, each switched off unless named.
pub(super) async fn draft_policy(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    name: &str,
    source: &str,
    tables: &[String],
) -> Result<(), CliError> {
    edit::check_name(name)?;
    let warehouse = warehouse(path, env, source)?;
    let found = catalog_of(&warehouse).await?;
    report_missing(&found, tables)?;
    write!(
        out,
        "# Drafted from source {source}. Read it, then: query-runner apply -f <this file>\n\
         kind: Policy\nname: {name}\n{}",
        generate::policy_body(warehouse.engine.as_str(), &found, tables)
    )
    .map_err(fail)
}

fn report_missing(found: &Catalog, tables: &[String]) -> Result<(), CliError> {
    let missing = generate::missing(found, tables);
    if missing.is_empty() {
        Ok(())
    } else {
        Err(fail(format!(
            "the warehouse has no table {}",
            missing.join(", ")
        )))
    }
}

pub(super) async fn init(
    out: &mut (dyn Write + Send),
    env: Env<'_>,
    args: InitArgs,
) -> Result<(), CliError> {
    if let Some(file) = &args.out
        && file.exists()
        && !args.force
    {
        return Err(fail(format!(
            "{} is already there; --force replaces it",
            file.display()
        )));
    }
    let Some(dsn) = env(&args.dsn_env).filter(|dsn| !dsn.is_empty()) else {
        return Err(fail(format!(
            "set {} to the connection string",
            args.dsn_env
        )));
    };
    let engine: Engine = args
        .engine
        .parse()
        .map_err(|bad| fail(format!("engine {bad:?} is not supported")))?;
    let schemas = if args.schemas.is_empty() {
        vec![engine.default_schema().to_owned()]
    } else {
        args.schemas
    };
    let found = catalog(&args.engine, &dsn, Mode::Any, &schemas).await?;
    report_missing(&found, &args.tables)?;
    let (key, hash) = match args.key_sha256 {
        Some(hash) => (None, hash),
        None => edit::new_key().map(|(key, hash)| (Some(key), hash))?,
    };
    config::parse_sha256(&hash).map_err(|why| fail(format!("--key-sha256: {why}")))?;
    let text = generate::config_file(
        &Draft {
            engine: &args.engine,
            source: &args.source,
            dsn_env: &args.dsn_env,
            schemas: &schemas,
            key_id: &args.key_id,
            key_sha256: &hash,
            policy: &args.policy,
            tables: &args.tables,
        },
        &found,
    );
    match &args.out {
        Some(file) => {
            edit::write_file(file, &text)
                .map_err(|err| fail(format!("{}: {err}", file.display())))?;
            writeln!(
                out,
                "wrote {}: {} table(s) found",
                file.display(),
                found.tables.len()
            )
            .map_err(fail)?;
        }
        None => write!(out, "{text}").map_err(fail)?,
    }
    if let Some(key) = key {
        // WHY: stderr, so that it does not land in a file the terminal output is sent to.
        eprintln!("key (shown once, give it to the caller): {key}");
    }
    Ok(())
}
