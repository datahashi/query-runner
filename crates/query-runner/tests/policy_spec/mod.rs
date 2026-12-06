//! Blind spec tests for the runner access policy
//! (docs/spec/runner-access-policy.md). Every expectation is read from the spec, never from
//! what the code answers. The divergences they found (correlated and LATERAL references, functions
//! and table samples in FROM, empty field names in rules) were fixed in the code.

mod examples;
mod fields;
mod functions;
mod gate;
mod grammar;
mod load;
mod predicates;
mod tables;
mod values;

use query_runner::policy::{Allow, Deny, Document, Input, Raw, compile, decide};
use serde_json::Value;

/// Decodes and compiles a policy document; a decode or compile failure is a load error.
pub(crate) fn load(policy: Value) -> Result<Document, String> {
    let raw: Raw = serde_json::from_value(policy).map_err(|err| format!("decode: {err}"))?;
    compile("spec", raw).map_err(|err| err.to_string())
}

pub(crate) fn doc(policy: Value) -> Document {
    load(policy).unwrap_or_else(|err| panic!("policy should load: {err}"))
}

pub(crate) fn load_fails(policy: Value) {
    let shown = policy.to_string();
    assert!(
        load(policy).is_err(),
        "policy should be a load error: {shown}"
    );
}

pub(crate) fn describe(deny: &Deny) -> String {
    format!(
        "deny grain={} object={:?} rule={:?} message={:?}",
        deny.grain.as_str(),
        deny.object,
        deny.rule,
        deny.message
    )
}

pub(crate) fn run_in(
    policy: &Document,
    sql: &str,
    args: &[Value],
    default_schema: &str,
) -> Result<Allow, Deny> {
    decide(&Input {
        sql,
        args,
        policy,
        default_schema,
    })
}

pub(crate) fn allows_with(policy: &Document, sql: &str, args: &[Value]) -> Allow {
    match run_in(policy, sql, args, "public") {
        Ok(allow) => allow,
        Err(deny) => panic!("{sql:?} should be allowed, got {}", describe(&deny)),
    }
}

pub(crate) fn allows(policy: &Document, sql: &str) -> Allow {
    allows_with(policy, sql, &[])
}

pub(crate) fn denied_in(policy: &Document, sql: &str, default_schema: &str) -> Deny {
    match run_in(policy, sql, &[], default_schema) {
        Ok(allow) => panic!(
            "{sql:?} should be denied, got allow sql={:?} args={:?}",
            allow.sql, allow.args
        ),
        Err(deny) => deny,
    }
}

/// Denied with any grain (fail closed), for cases where the spec fixes only that it is denied.
pub(crate) fn denied(policy: &Document, sql: &str) -> Deny {
    denied_in(policy, sql, "public")
}

pub(crate) fn denies(policy: &Document, sql: &str, grain: &str) -> Deny {
    let deny = denied(policy, sql);
    assert_eq!(deny.grain.as_str(), grain, "{sql:?}: {}", describe(&deny));
    deny
}

pub(crate) fn denies_object(policy: &Document, sql: &str, grain: &str, object: &str) {
    let deny = denies(policy, sql, grain);
    assert_eq!(
        deny.object.as_deref(),
        Some(object),
        "{sql:?}: {}",
        describe(&deny)
    );
}

/// The statement without whitespace or double quotes, so shape checks do not depend on how the
/// rewrite spaces or quotes its output.
pub(crate) fn flat(sql: &str) -> String {
    sql.chars()
        .filter(|c| !c.is_whitespace() && *c != '"')
        .collect()
}

/// True when the rewritten statement hides rows where `col` equals the bound value: the spec
/// writes `NOT (col = $p)`; `NOT col = $p` and `col <> $p` mean the same.
pub(crate) fn hides_eq(allow: &Allow, col: &str) -> bool {
    let sql = flat(&allow.sql);
    [
        format!("NOT({col}=$"),
        format!("NOT{col}=$"),
        format!("{col}<>$"),
    ]
    .iter()
    .any(|form| sql.contains(form.as_str()))
}

/// True when the rewritten statement hides rows where `col` is in the bound list.
pub(crate) fn hides_in(allow: &Allow, col: &str) -> bool {
    let sql = flat(&allow.sql);
    [format!("NOT({col}=ANY($"), format!("NOT{col}=ANY($")]
        .iter()
        .any(|form| sql.contains(form.as_str()))
}

/// The argument bound to the first `$n` placeholder written right after `prefix` in the
/// flattened rewritten statement.
pub(crate) fn param_after<'a>(allow: &'a Allow, prefix: &str) -> &'a Value {
    let sql = flat(&allow.sql);
    let needle = format!("{prefix}$");
    let at = sql
        .find(&needle)
        .unwrap_or_else(|| panic!("{needle:?} not in rewritten sql {:?}", allow.sql));
    let digits: String = sql[at + needle.len()..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    let n: usize = digits
        .parse()
        .unwrap_or_else(|_| panic!("bad placeholder after {prefix:?} in {:?}", allow.sql));
    allow
        .args
        .get(n - 1)
        .unwrap_or_else(|| panic!("${n} has no argument: {:?} {:?}", allow.sql, allow.args))
}
