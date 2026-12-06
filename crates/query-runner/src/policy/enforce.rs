//! What a key's policy does to one statement on one kind of warehouse. The server and
//! `query-runner can` both ask here, so they cannot answer differently.

use serde_json::Value;

use super::{Allow, Deny, Document, Input, decide, gate};

/// Why a statement may not run.
#[derive(Debug)]
pub enum Refusal {
    /// The key names no policy.
    NoPolicy,
    /// The warehouse has no table rules and the policy does not open it.
    Unpoliced,
    Denied(Deny),
}

/// The statement to run in place of `sql`, or why none may. `table_rules` says whether the
/// warehouse's engine enforces tables, columns and rows.
pub fn enforce(
    sql: &str,
    args: &[Value],
    policy: Option<&Document>,
    table_rules: bool,
    schemas: &[String],
) -> Result<Allow, Refusal> {
    if table_rules {
        let policy = policy.ok_or(Refusal::NoPolicy)?;
        let default_schema = match schemas {
            [only] => only.as_str(),
            _ => "",
        };
        return decide(&Input {
            sql,
            args,
            policy,
            default_schema,
        })
        .map_err(Refusal::Denied);
    }
    if !policy.is_some_and(Document::allow_unpoliced) {
        return Err(Refusal::Unpoliced);
    }
    gate(sql).map_err(Refusal::Denied)?;
    Ok(Allow {
        sql: sql.to_owned(),
        args: args.to_vec(),
    })
}
