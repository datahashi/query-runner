//! Spec section 4: value predicates, their SQL shape, and their load errors.

use serde_json::{Value, json};

use super::{allows, doc, flat, hides_eq, hides_in, load_fails, param_after};

fn with_allow(predicate: Value) -> serde_json::Value {
    json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["*"] },
            "values": { "allow": [ predicate ] } }
    }})
}

fn with_deny(predicate: Value) -> serde_json::Value {
    json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["*"] },
            "values": { "deny": [ predicate ] } }
    }})
}

fn rewritten(policy: Value) -> query_runner::policy::Allow {
    allows(&doc(policy), "SELECT id FROM public.t")
}

// §4 SQL shape of each op.

#[test]
fn eq_is_col_equals_parameter() {
    let allow = rewritten(with_allow(
        json!({ "field": "c", "op": "eq", "value": "a" }),
    ));
    assert_eq!(param_after(&allow, "c="), &json!("a"));
}

#[test]
fn eq_binds_a_number_scalar() {
    let allow = rewritten(with_allow(json!({ "field": "c", "op": "eq", "value": 7 })));
    assert_eq!(param_after(&allow, "c="), &json!(7));
}

#[test]
fn ne_is_col_not_equal_parameter() {
    let allow = rewritten(with_allow(
        json!({ "field": "c", "op": "ne", "value": "a" }),
    ));
    assert_eq!(param_after(&allow, "c<>"), &json!("a"));
}

#[test]
fn in_is_col_equals_any_parameter() {
    let allow = rewritten(with_allow(
        json!({ "field": "c", "op": "in", "value": ["a", "b"] }),
    ));
    assert_eq!(param_after(&allow, "c=ANY("), &json!(["a", "b"]));
}

#[test]
fn not_in_is_not_col_equals_any_parameter() {
    let allow = rewritten(with_allow(
        json!({ "field": "c", "op": "not_in", "value": ["a", "b"] }),
    ));
    assert!(hides_in(&allow, "c"), "{}", allow.sql);
    assert_eq!(allow.args, vec![json!(["a", "b"])]);
}

#[test]
fn is_null_is_col_is_null() {
    let allow = rewritten(with_allow(json!({ "field": "c", "op": "is_null" })));
    assert!(flat(&allow.sql).contains("cISNULL"), "{}", allow.sql);
}

#[test]
fn is_not_null_is_col_is_not_null() {
    let allow = rewritten(with_allow(json!({ "field": "c", "op": "is_not_null" })));
    assert!(flat(&allow.sql).contains("cISNOTNULL"), "{}", allow.sql);
}

#[test]
fn a_deny_predicate_is_negated() {
    let allow = rewritten(with_deny(json!({ "field": "c", "op": "eq", "value": "x" })));
    assert!(hides_eq(&allow, "c"), "{}", allow.sql);
    assert_eq!(allow.args, vec![json!("x")]);
}

#[test]
fn several_allow_predicates_all_apply() {
    let allow = rewritten(json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["*"] },
            "values": { "allow": [
                { "field": "a", "op": "eq", "value": 1 },
                { "field": "b", "op": "eq", "value": 2 } ] } }
    }}));
    assert_eq!(param_after(&allow, "a="), &json!(1));
    assert_eq!(param_after(&allow, "b="), &json!(2));
    assert!(flat(&allow.sql).contains("AND"), "{}", allow.sql);
}

#[test]
fn several_deny_predicates_hide_a_row_matching_any() {
    let allow = rewritten(json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["*"] },
            "values": { "deny": [
                { "field": "a", "op": "eq", "value": 1 },
                { "field": "b", "op": "eq", "value": 2 } ] } }
    }}));
    // NOT (a = 1 OR b = 2) and a <> 1 AND b <> 2 hide the same rows.
    assert!(
        hides_eq(&allow, "a") || flat(&allow.sql).contains("NOT(a=$"),
        "{}",
        allow.sql
    );
    assert!(
        hides_eq(&allow, "b") || flat(&allow.sql).contains("ORb=$"),
        "{}",
        allow.sql
    );
    assert!(
        allow.args.contains(&json!(1)) && allow.args.contains(&json!(2)),
        "{:?}",
        allow.args
    );
}

// §4 load errors.

#[test]
fn a_predicate_without_field_is_a_load_error() {
    load_fails(with_allow(json!({ "op": "eq", "value": "a" })));
}

#[test]
fn a_predicate_without_op_is_a_load_error() {
    load_fails(with_allow(json!({ "field": "c", "value": "a" })));
}

#[test]
fn unsupported_ops_are_load_errors() {
    for op in ["gt", "gte", "lt", "lte", "between", "like", "contains", ""] {
        load_fails(with_allow(json!({ "field": "c", "op": op, "value": 1 })));
        load_fails(with_deny(json!({ "field": "c", "op": op, "value": 1 })));
    }
}

#[test]
fn in_and_not_in_with_an_empty_list_are_load_errors() {
    for op in ["in", "not_in"] {
        load_fails(with_allow(json!({ "field": "c", "op": op, "value": [] })));
        load_fails(with_deny(json!({ "field": "c", "op": op, "value": [] })));
    }
}

#[test]
fn in_and_not_in_with_a_non_list_are_load_errors() {
    for op in ["in", "not_in"] {
        for value in [json!("a"), json!(1), json!({ "a": 1 })] {
            load_fails(with_allow(
                json!({ "field": "c", "op": op, "value": value }),
            ));
        }
        load_fails(with_allow(json!({ "field": "c", "op": op })));
    }
}

#[test]
fn a_values_field_outside_fields_allow_is_a_load_error() {
    load_fails(json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["id"] },
            "values": { "allow": [ { "field": "region", "op": "eq", "value": "US" } ] } }
    }}));
    load_fails(json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["id"] },
            "values": { "deny": [ { "field": "status", "op": "eq", "value": "x" } ] } }
    }}));
}

#[test]
fn a_values_field_inside_fields_allow_loads() {
    doc(json!({ "default": "deny", "tables": {
        "public.t": { "effect": "allow", "fields": { "allow": ["id", "region"] },
            "values": { "allow": [ { "field": "region", "op": "eq", "value": "US" } ] } }
    }}));
}
