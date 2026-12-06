//! Spec section 8: load-time checks, and the grammar keys of section 2.

use serde_json::{Value, json};

use super::{doc, load_fails};

fn one_table(name: &str, rule: Value) -> Value {
    let mut tables = serde_json::Map::new();
    tables.insert(name.to_owned(), rule);
    json!({ "default": "deny", "tables": tables })
}

// §8 `default` omitted or not `deny`.

#[test]
fn a_missing_default_is_a_load_error() {
    load_fails(json!({ "tables": { "public.orders": { "effect": "allow" } } }));
}

#[test]
fn a_default_other_than_deny_is_a_load_error() {
    for default in ["allow", "", "DENY ", "permit"] {
        load_fails(json!({ "default": default, "tables": {} }));
    }
}

#[test]
fn default_deny_with_nothing_else_loads() {
    doc(json!({ "default": "deny" }));
    doc(json!({ "default": "deny", "tables": {} }));
}

// §8 `tables` and `rules` both present.

#[test]
fn tables_and_rules_together_are_a_load_error() {
    load_fails(json!({ "default": "deny",
        "tables": { "public.a": { "effect": "allow" } },
        "rules": [ { "effect": "allow", "table": "public.b" } ] }));
}

// §8 table names.

#[test]
fn malformed_table_names_are_load_errors() {
    for name in [
        "orders", "*.orders", "a.b.c", ".orders", "public.", "", "*", "*.*.*",
    ] {
        load_fails(one_table(name, json!({ "effect": "allow" })));
    }
}

#[test]
fn malformed_rule_table_names_are_load_errors() {
    for name in ["orders", "*.orders", "a.b.c", ""] {
        load_fails(json!({ "default": "deny", "rules": [ { "effect": "allow", "table": name } ] }));
    }
}

#[test]
fn the_three_table_name_shapes_load() {
    doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow" },
        "sales.*": { "effect": "allow" },
        "*.*": { "effect": "deny" }
    }}));
}

// §8 `effect` and `table`.

#[test]
fn a_missing_effect_is_a_load_error() {
    load_fails(one_table(
        "public.orders",
        json!({ "fields": { "allow": ["id"] } }),
    ));
    load_fails(json!({ "default": "deny", "rules": [ { "table": "public.orders" } ] }));
}

#[test]
fn an_effect_other_than_allow_or_deny_is_a_load_error() {
    for effect in ["", "permit", "Allow ", "block"] {
        load_fails(one_table("public.orders", json!({ "effect": effect })));
        load_fails(json!({ "default": "deny",
            "rules": [ { "effect": effect, "table": "public.orders" } ] }));
    }
}

#[test]
fn a_rule_without_a_table_is_a_load_error() {
    load_fails(json!({ "default": "deny", "rules": [ { "effect": "allow" } ] }));
}

// §8 an empty field name.

#[test]
fn an_empty_name_in_fields_allow_is_a_load_error() {
    load_fails(one_table(
        "public.orders",
        json!({ "effect": "allow",
        "fields": { "allow": ["id", ""] } }),
    ));
}

#[test]
fn an_empty_name_in_fields_deny_is_a_load_error() {
    load_fails(one_table(
        "public.orders",
        json!({ "effect": "allow",
        "fields": { "allow": ["*"], "deny": [""] } }),
    ));
}

#[test]
fn an_empty_name_in_an_allow_rule_fields_is_a_load_error() {
    load_fails(json!({ "default": "deny",
        "rules": [ { "effect": "allow", "table": "public.orders", "fields": [""] } ] }));
    load_fails(json!({ "default": "deny",
        "rules": [ { "effect": "allow", "table": "public.orders", "fields": ["id", ""] } ] }));
}

#[test]
fn an_empty_name_in_a_deny_rule_fields_is_a_load_error() {
    load_fails(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders" },
        { "effect": "deny", "table": "public.orders", "fields": [""] } ] }));
}

#[test]
fn an_empty_field_name_in_a_predicate_is_a_load_error() {
    load_fails(one_table(
        "public.orders",
        json!({ "effect": "allow",
        "fields": { "allow": ["*"] },
        "values": { "allow": [ { "field": "", "op": "eq", "value": "x" } ] } }),
    ));
}

// §8 a predicate breaks section 4 (form B too).

#[test]
fn a_bad_predicate_in_a_rule_is_a_load_error() {
    load_fails(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["*"] },
        { "effect": "allow", "table": "public.orders",
          "values": [ { "field": "amount", "op": "gt", "value": 1 } ] } ] }));
    load_fails(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["*"] },
        { "effect": "deny", "table": "public.orders",
          "values": [ { "field": "status", "op": "in", "value": [] } ] } ] }));
}

#[test]
fn a_rule_values_field_outside_the_merged_fields_allow_is_a_load_error() {
    load_fails(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["id"] },
        { "effect": "allow", "table": "public.orders",
          "values": [ { "field": "region", "op": "eq", "value": "US" } ] } ] }));
}

// §8 a deny on a column that fields.allow already excludes is accepted.

#[test]
fn a_field_deny_on_an_excluded_column_loads() {
    doc(one_table(
        "public.orders",
        json!({ "effect": "allow",
        "fields": { "allow": ["id"], "deny": ["internal_cost"] } }),
    ));
}

// §2 several rules on one table merge, they are not duplicates.

#[test]
fn several_rules_on_one_table_load() {
    doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["id"] },
        { "effect": "allow", "table": "public.orders", "fields": ["amount"] },
        { "effect": "deny", "table": "public.orders", "fields": ["internal_cost"] } ] }));
}
