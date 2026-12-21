//! `can`: what the runner would answer a key, without asking the warehouse.

use std::io::Write;
use std::path::Path;

use crate::policy::{self, Refusal};

use super::{CliError, Env, edit, fail};

pub(super) fn can(
    out: &mut (dyn Write + Send),
    path: &Path,
    env: Env<'_>,
    key: &str,
    source: &str,
    sql: &str,
) -> Result<(), CliError> {
    let (snapshot, _) = edit::loads(path, env).map_err(fail)?;
    let Some(key) = snapshot.keys.iter().find(|k| k.id == key) else {
        return Err(fail(format!("there is no key {key}")));
    };
    let no = |why: String| Err(fail(format!("no: {why}")));
    if !snapshot.ops.enabled {
        return no("the runner is turned off".to_owned());
    }
    let Some(warehouse) = snapshot.warehouse_for(key, source) else {
        return no(format!("key {} does not reach source {source}", key.id));
    };
    if !warehouse.enabled {
        return no(format!("source {source} is turned off"));
    }
    match policy::enforce(
        sql,
        &[],
        snapshot.policy_for(key),
        warehouse.engine.has_table_rules(),
        &warehouse.schemas,
    ) {
        Ok(allowed) => {
            writeln!(out, "yes (policy {})", key.policy).map_err(fail)?;
            if allowed.sql != sql {
                writeln!(out, "runs as: {}", allowed.sql).map_err(fail)?;
                for (at, arg) in allowed.args.iter().enumerate() {
                    writeln!(out, "  ${} = {arg}", at + 1).map_err(fail)?;
                }
            }
            Ok(())
        }
        Err(Refusal::NoPolicy) => no("the key has no policy".to_owned()),
        Err(Refusal::Unpoliced) => no(format!(
            "policy {} does not set allow_unpoliced_backends, and {} has no table rules",
            key.policy, warehouse.engine
        )),
        Err(Refusal::Denied(deny)) => no(format!("{} (policy {})", deny.message, key.policy)),
    }
}
