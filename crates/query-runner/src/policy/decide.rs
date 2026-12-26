//! Top-level access policy decision pipeline: gate, parse, classify, extract,
//! check functions/tables/fields/stars, and rewrite base tables.

use serde_json::Value;

use super::extract::{classify_tree, extract_tree, parse_single_statement};
use super::functions::check_function_allowed;
use super::gate::gate;
use super::parse::placeholders;
use super::rewrite::rewrite;
use super::{Deny, Document, Grain};

/// Approved statement ready to execute against the warehouse.
#[derive(Debug, Clone, PartialEq)]
pub struct Allow {
    pub sql: String,
    pub args: Vec<Value>,
}

/// Inputs required to evaluate a SQL statement against a compiled policy.
#[derive(Debug, Clone)]
pub struct Input<'a> {
    pub sql: &'a str,
    pub args: &'a [Value],
    pub policy: &'a Document,
    pub default_schema: &'a str,
}

/// Inspects `input.sql` against `input.policy` and rewrites base tables so
/// column projections and value predicates hold.
pub fn decide(input: &Input<'_>) -> Result<Allow, Deny> {
    evaluate(input).map_err(|rejection| match rejection {
        Rejection::Denied(deny) => deny,
        Rejection::Unbound(message) => Deny {
            grain: Grain::UnresolvedRef,
            object: None,
            rule: None,
            message,
        },
    })
}

/// Why [`evaluate`] refused: the policy, or a request whose arguments do not fit its SQL.
pub(super) enum Rejection {
    Denied(Deny),
    Unbound(String),
}

impl From<Deny> for Rejection {
    fn from(deny: Deny) -> Self {
        Self::Denied(deny)
    }
}

/// [`decide`], keeping a caller's mistake apart from a policy denial.
pub(super) fn evaluate(input: &Input<'_>) -> Result<Allow, Rejection> {
    gate(input.sql)?;
    let mut tree = parse_single_statement(input.sql).map_err(|_| Deny {
        grain: Grain::UnresolvedRef,
        object: None,
        rule: None,
        message: "unparsable SQL".into(),
    })?;
    classify_tree(&tree)?;
    let extracted = extract_tree(&tree, input.default_schema)?;

    for func in &extracted.functions {
        check_function_allowed(input.policy, func)?;
    }
    if extracted.unreadable_from {
        return Err(Deny::unresolved().into());
    }
    for table in &extracted.tables {
        check_table(input.policy, table)?;
    }
    for col in &extracted.columns {
        check_field(input.policy, &col.table, &col.name)?;
    }
    for star in &extracted.stars {
        check_star(input.policy, &star.table)?;
    }

    check_placeholders(input.sql, input.args.len())?;

    let (sql, args) = rewrite(&mut tree, input.policy, input.args, input.default_schema)?;
    Ok(Allow { sql, args })
}

/// Refuses a `$n` outside the caller's arguments.
///
/// WHY: the rewrite numbers policy parameters after those arguments, so such a placeholder
/// would read the value a row filter is bound to.
fn check_placeholders(sql: &str, args: usize) -> Result<(), Rejection> {
    let found = placeholders(sql).map_err(|_| Deny::unresolved())?;
    for number in found {
        match number {
            Some(n) if (1..=args).contains(&n) => {}
            Some(n) => {
                return Err(Rejection::Unbound(format!(
                    "placeholder ${n} has no value in args"
                )));
            }
            None => {
                return Err(Rejection::Unbound(
                    "a placeholder number is out of range".into(),
                ));
            }
        }
    }
    Ok(())
}

fn check_table(doc: &Document, qualified: &str) -> Result<(), Deny> {
    let (deny, allow) = doc.match_rules(qualified);
    if let Some(rule) = deny {
        return Err(Deny {
            grain: Grain::Table,
            object: Some(qualified.to_owned()),
            rule: Some(rule.id.clone()),
            message: format!("table {qualified} is denied"),
        });
    }
    if allow.is_none() {
        return Err(Deny {
            grain: Grain::Table,
            object: Some(qualified.to_owned()),
            rule: None,
            message: format!("table {qualified} is denied"),
        });
    }
    Ok(())
}

fn check_field(doc: &Document, qualified: &str, col: &str) -> Result<(), Deny> {
    check_table(doc, qualified)?;
    if let Some(rule) = doc.field_deny_rule(qualified, col) {
        let object = format!("{qualified}.{col}");
        return Err(Deny {
            grain: Grain::Field,
            object: Some(object.clone()),
            rule: Some(rule.id.clone()),
            message: format!("field {object} is denied"),
        });
    }
    let Some(allow) = doc.covering_allow(qualified) else {
        let object = format!("{qualified}.{col}");
        return Err(Deny {
            grain: Grain::Field,
            object: Some(object.clone()),
            rule: None,
            message: format!("field {object} is denied"),
        });
    };
    if allow.star_allow {
        return Ok(());
    }
    if !allow.fields_allow.contains(col) {
        let object = format!("{qualified}.{col}");
        return Err(Deny {
            grain: Grain::Field,
            object: Some(object.clone()),
            rule: Some(allow.id.clone()),
            message: format!("field {object} is denied"),
        });
    }
    Ok(())
}

fn check_star(doc: &Document, qualified: &str) -> Result<(), Deny> {
    check_table(doc, qualified)?;
    let Some(allow) = doc.covering_allow(qualified) else {
        let object = format!("{qualified}.*");
        return Err(Deny {
            grain: Grain::Field,
            object: Some(object.clone()),
            rule: None,
            message: format!("field {object} is denied"),
        });
    };
    if let Some((col, rule)) = doc.first_denied_field(qualified) {
        let object = format!("{qualified}.{col}");
        return Err(Deny {
            grain: Grain::Field,
            object: Some(object.clone()),
            rule: Some(rule.id.clone()),
            message: format!("field {object} is denied"),
        });
    }
    if !allow.star_allow {
        let object = format!("{qualified}.*");
        return Err(Deny {
            grain: Grain::Field,
            object: Some(object.clone()),
            rule: Some(allow.id.clone()),
            message: format!("field {object} is denied"),
        });
    }
    Ok(())
}
