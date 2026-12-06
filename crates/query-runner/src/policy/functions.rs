//! Built-in function denylist and opt-in function allowlist checks.

use pg_query::protobuf::{FuncCall, node::Node as NodeEnum};

use super::{Deny, Document, Grain};

// WHY: these functions execute dynamic SQL, read server files, mutate session
// or sequence state, or connect to remote databases, bypassing AST-level table
// and column checks.
const DENIED_FUNCTIONS: &[&str] = &[
    "query_to_xml",
    "query_to_xmlschema",
    "query_to_xml_and_xmlschema",
    "cursor_to_xml",
    "cursor_to_xmlschema",
    "table_to_xml",
    "table_to_xmlschema",
    "table_to_xml_and_xmlschema",
    "schema_to_xml",
    "schema_to_xmlschema",
    "schema_to_xml_and_xmlschema",
    "database_to_xml",
    "database_to_xmlschema",
    "database_to_xml_and_xmlschema",
    "ts_stat",
    "ts_rewrite",
    "set_config",
    "current_setting",
    "nextval",
    "setval",
    "currval",
    "lastval",
];

const DENIED_PREFIXES: &[&str] = &["pg_", "lo_", "dblink"];

/// Checks a function call against the built-in denylist and returns its
/// lower-cased name (schema-qualified when written that way).
pub(crate) fn check_function_call(call: &FuncCall) -> Result<Option<String>, Deny> {
    if call.funcname.is_empty() {
        return Ok(None);
    }
    let mut parts = Vec::with_capacity(call.funcname.len());
    for node in &call.funcname {
        match &node.node {
            Some(NodeEnum::String(text)) => parts.push(text.sval.to_lowercase()),
            _ => return Err(Deny::unresolved()),
        }
    }
    let Some(bare) = parts.last() else {
        return Ok(None);
    };
    let full = parts.join(".");
    if DENIED_FUNCTIONS.contains(&bare.as_str())
        || DENIED_PREFIXES
            .iter()
            .any(|prefix| bare.starts_with(prefix))
    {
        return Err(Deny {
            grain: Grain::ForbiddenStatement,
            object: Some(full.clone()),
            rule: None,
            message: format!("function {full} is not allowed"),
        });
    }
    Ok(Some(full))
}

/// Checks a lower-cased function name against the document's optional allowlist.
pub(crate) fn check_function_allowed(doc: &Document, name: &str) -> Result<(), Deny> {
    if doc.allows_listed_function(name) {
        return Ok(());
    }
    Err(Deny {
        grain: Grain::ForbiddenStatement,
        object: Some(name.to_owned()),
        rule: None,
        message: format!("function {name} is not in this key's function allowlist"),
    })
}
