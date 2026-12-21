//! Printing what the configuration holds. A connection string or a key hash is never printed.

use std::io::Write;
use std::path::Path;

use crate::config::{self, Outline, PolicyEntry, Snapshot};
use crate::policy::{self, RawPredicate, RawTable};

use super::edit::Kind;
use super::{CliError, Env, admin, fail};

/// Rows as aligned columns under `head`.
pub(super) fn table(
    out: &mut (dyn Write + Send),
    head: &[&str],
    rows: &[Vec<String>],
) -> Result<(), CliError> {
    let mut widths: Vec<usize> = head.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    let head: Vec<String> = head.iter().map(|h| (*h).to_owned()).collect();
    for row in std::iter::once(&head).chain(rows) {
        let cells: Vec<String> = row
            .iter()
            .zip(&widths)
            .map(|(cell, &width)| format!("{cell:<width$}"))
            .collect();
        writeln!(out, "{}", cells.join("  ").trim_end()).map_err(fail)?;
    }
    Ok(())
}

pub(super) fn loaded(out: &mut (dyn Write + Send), snapshot: &Snapshot) -> Result<(), CliError> {
    writeln!(
        out,
        "ok: {} source(s), {} key(s), {} policy(ies)",
        snapshot.warehouses.len(),
        snapshot.keys.len(),
        snapshot.policies.len()
    )
    .map_err(fail)
}

/// Says so when a running runner has not read the files as they are now.
async fn warn_if_stale(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    outline: &Outline,
) -> Result<(), CliError> {
    let running = admin::fingerprint(path, env).await;
    if running.is_some_and(|fingerprint| fingerprint != outline.digest) {
        writeln!(
            out,
            "\nwarning: the running runner has not loaded these files; run `query-runner reload`"
        )
        .map_err(fail)?;
    }
    Ok(())
}

fn or_all(values: &[String], all: &str) -> String {
    if values.is_empty() {
        all.to_owned()
    } else {
        values.join(", ")
    }
}

pub(super) async fn sources(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
) -> Result<(), CliError> {
    let outline = config::outline(path).map_err(fail)?;
    let rows: Vec<Vec<String>> = outline
        .sources
        .iter()
        .map(|source| {
            let keys: Vec<&str> = outline
                .keys
                .iter()
                .filter(|key| key.sources.is_empty() || key.sources.contains(&source.name))
                .map(|key| key.id.as_str())
                .collect();
            vec![
                if source.enabled {
                    source.name.clone()
                } else {
                    format!("{} (off)", source.name)
                },
                source.engine.clone(),
                or_all(&source.schemas, "(default)"),
                source
                    .dsn_env
                    .as_ref()
                    .map_or_else(|| "(in file)".to_owned(), |name| format!("${name}")),
                keys.join(", "),
            ]
        })
        .collect();
    table(out, &["SOURCE", "ENGINE", "SCHEMAS", "DSN", "KEYS"], &rows)?;
    warn_if_stale(out, path, env, &outline).await
}

pub(super) async fn keys(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
) -> Result<(), CliError> {
    let outline = config::outline(path).map_err(fail)?;
    let rows: Vec<Vec<String>> = outline
        .keys
        .iter()
        .map(|key| {
            vec![
                key.id.clone(),
                key.policy.clone(),
                or_all(&key.sources, "(all)"),
            ]
        })
        .collect();
    table(out, &["KEY", "POLICY", "SOURCES"], &rows)?;
    warn_if_stale(out, path, env, &outline).await
}

pub(super) async fn policies(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
) -> Result<(), CliError> {
    let outline = config::outline(path).map_err(fail)?;
    let rows: Vec<Vec<String>> = outline
        .policies
        .iter()
        .map(|policy| {
            let users: Vec<&str> = outline
                .keys
                .iter()
                .filter(|key| key.policy == policy.name)
                .map(|key| key.id.as_str())
                .collect();
            let count = policy.raw.tables.len() + policy.raw.rules.len();
            vec![policy.name.clone(), count.to_string(), users.join(", ")]
        })
        .collect();
    table(out, &["POLICY", "TABLES/RULES", "KEYS"], &rows)?;
    warn_if_stale(out, path, env, &outline).await
}

fn predicates(filters: &[RawPredicate]) -> String {
    let parts: Vec<String> = filters
        .iter()
        .map(|p| {
            if p.value.is_null() {
                format!("{} {}", p.field, p.op)
            } else {
                format!("{} {} {}", p.field, p.op, p.value)
            }
        })
        .collect();
    parts.join(", ")
}

fn columns(rule: &RawTable) -> String {
    let mut text = or_all(&rule.fields.allow, "(all columns)");
    if !rule.fields.deny.is_empty() {
        text.push_str(&format!("; never {}", rule.fields.deny.join(", ")));
    }
    if !rule.values.allow.is_empty() {
        text.push_str(&format!("; only rows {}", predicates(&rule.values.allow)));
    }
    if !rule.values.deny.is_empty() {
        text.push_str(&format!("; hides rows {}", predicates(&rule.values.deny)));
    }
    text
}

/// The tables of one policy, as rows.
fn rules(out: &mut (dyn Write + Send), raw: &policy::Raw) -> Result<(), CliError> {
    if raw.allow_unpoliced_backends {
        writeln!(
            out,
            "every table of a warehouse that is not postgresql is readable (allow_unpoliced_backends)"
        )
        .map_err(fail)?;
    }
    let mut rows: Vec<Vec<String>> = raw
        .tables
        .iter()
        .map(|(table, rule)| vec![table.clone(), rule.effect.clone(), columns(rule)])
        .collect();
    rows.extend(raw.rules.iter().map(|rule| {
        let mut detail = rule.fields.join(", ");
        if !rule.values.is_empty() {
            detail.push_str(&format!(" rows {}", predicates(&rule.values)));
        }
        vec![rule.table.clone(), rule.effect.clone(), detail]
    }));
    if rows.is_empty() {
        return writeln!(
            out,
            "no table is named: a postgresql warehouse refuses every query"
        )
        .map_err(fail);
    }
    table(out, &["TABLE", "EFFECT", "COLUMNS AND ROWS"], &rows)
}

fn entry<'a>(outline: &'a Outline, name: &str) -> Result<&'a PolicyEntry, CliError> {
    outline
        .policies
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| fail(format!("there is no policy {name}")))
}

fn written_in(file: Option<&Path>) -> String {
    file.map_or_else(
        || "the shared config file".to_owned(),
        |f| f.display().to_string(),
    )
}

fn section(out: &mut (dyn Write + Send), outline: &Outline, policy: &str) -> Result<(), CliError> {
    writeln!(out, "\npolicy {policy}:").map_err(fail)?;
    rules(out, &entry(outline, policy)?.raw)
}

pub(super) fn describe(
    out: &mut (dyn Write + Send),
    path: &Path,
    kind: Kind,
    name: &str,
) -> Result<(), CliError> {
    let outline = config::outline(path).map_err(fail)?;
    match kind {
        Kind::Source => {
            let Some(source) = outline.sources.iter().find(|s| s.name == name) else {
                return Err(fail(format!("there is no source {name}")));
            };
            let keys: Vec<_> = outline
                .keys
                .iter()
                .filter(|k| k.sources.is_empty() || k.sources.contains(&source.name))
                .collect();
            writeln!(
                out,
                "source {name}\nengine: {}\nschemas: {}\nconnection: {}\nturned on: {}\nwritten in: {}\nkeys: {}",
                source.engine,
                or_all(&source.schemas, "(default)"),
                source
                    .dsn_env
                    .as_ref()
                    .map_or_else(|| "(in file)".to_owned(), |v| format!("${v}")),
                if source.enabled { "yes" } else { "no" },
                written_in(source.file.as_deref()),
                if keys.is_empty() {
                    "none".to_owned()
                } else {
                    keys.iter()
                        .map(|k| format!("{} (policy {})", k.id, k.policy))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            )
            .map_err(fail)?;
            let mut used: Vec<&str> = keys.iter().map(|k| k.policy.as_str()).collect();
            used.sort_unstable();
            used.dedup();
            for policy in used {
                section(out, &outline, policy)?;
            }
            Ok(())
        }
        Kind::Key => {
            let Some(key) = outline.keys.iter().find(|k| k.id == name) else {
                return Err(fail(format!("there is no key {name}")));
            };
            writeln!(
                out,
                "key {name}\nsources: {}\nwritten in: {}",
                or_all(&key.sources, "(all)"),
                written_in(key.file.as_deref())
            )
            .map_err(fail)?;
            section(out, &outline, &key.policy)
        }
        Kind::Policy => {
            let policy = entry(&outline, name)?;
            let keys: Vec<&str> = outline
                .keys
                .iter()
                .filter(|k| k.policy == name)
                .map(|k| k.id.as_str())
                .collect();
            writeln!(
                out,
                "policy {name}\nwritten in: {}\nused by: {}\n",
                written_in(policy.file.as_deref()),
                if keys.is_empty() {
                    "no key".to_owned()
                } else {
                    keys.join(", ")
                }
            )
            .map_err(fail)?;
            rules(out, &policy.raw)
        }
    }
}
