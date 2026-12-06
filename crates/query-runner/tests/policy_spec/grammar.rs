//! Spec section 2: grammar, form A and form B, rule merging, defaults.

use serde_json::json;

use super::{allows, denies, denies_object, doc, hides_eq, load, load_fails, param_after};

// §2 form A and form B describe the same policy.

fn form_a() -> serde_json::Value {
    json!({
        "default": "deny",
        "tables": {
            "public.orders": {
                "effect": "allow",
                "fields": { "allow": ["id", "amount", "region"], "deny": ["internal_cost"] },
                "values": { "allow": [ { "field": "region", "op": "eq", "value": "US" } ] }
            },
            "public.employees": { "effect": "deny" }
        }
    })
}

fn form_b() -> serde_json::Value {
    json!({
        "default": "deny",
        "rules": [
            { "effect": "allow", "table": "public.orders", "fields": ["id", "amount", "region"] },
            { "effect": "deny", "table": "public.orders", "fields": ["internal_cost"] },
            { "effect": "allow", "table": "public.orders",
              "values": [ { "field": "region", "op": "eq", "value": "US" } ] },
            { "effect": "deny", "table": "public.employees" }
        ]
    })
}

#[test]
fn form_a_and_form_b_give_the_same_decisions() {
    let a = doc(form_a());
    let b = doc(form_b());
    for sql in [
        "SELECT id, amount FROM public.orders",
        "SELECT o.id FROM public.orders o WHERE o.region = 'EU'",
    ] {
        assert_eq!(allows(&a, sql), allows(&b, sql), "{sql}");
    }
    for (sql, grain) in [
        ("SELECT internal_cost FROM public.orders", "field"),
        ("SELECT status FROM public.orders", "field"),
        ("SELECT id FROM public.employees", "table"),
        ("SELECT id FROM public.secret", "table"),
    ] {
        let da = denies(&a, sql, grain);
        let db = denies(&b, sql, grain);
        assert_eq!(da.object, db.object, "{sql}");
    }
}

#[test]
fn a_policy_with_both_tables_and_rules_is_a_load_error() {
    load_fails(json!({
        "default": "deny",
        "tables": { "public.orders": { "effect": "allow" } },
        "rules": [ { "effect": "allow", "table": "public.orders" } ]
    }));
}

// §2 rule merging table (form B).

#[test]
fn a_deny_rule_without_fields_or_values_denies_the_whole_table() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders" },
        { "effect": "deny", "table": "public.orders" }
    ]}));
    denies_object(&p, "SELECT id FROM public.orders", "table", "public.orders");
}

#[test]
fn a_deny_rule_with_fields_denies_only_those_columns() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders" },
        { "effect": "deny", "table": "public.orders", "fields": ["internal_cost"] }
    ]}));
    allows(&p, "SELECT id, amount FROM public.orders");
    denies_object(
        &p,
        "SELECT internal_cost FROM public.orders",
        "field",
        "public.orders.internal_cost",
    );
}

#[test]
fn a_deny_rule_with_values_hides_matching_rows() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["*"] },
        { "effect": "deny", "table": "public.orders",
          "values": [ { "field": "status", "op": "eq", "value": "deleted" } ] }
    ]}));
    let allow = allows(&p, "SELECT id FROM public.orders");
    assert!(hides_eq(&allow, "status"), "{}", allow.sql);
    assert!(allow.args.contains(&json!("deleted")), "{:?}", allow.args);
}

#[test]
fn an_allow_rule_alone_allows_all_columns() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders" }
    ]}));
    allows(&p, "SELECT * FROM public.orders");
    allows(&p, "SELECT anything_at_all FROM public.orders");
}

#[test]
fn an_allow_rule_with_fields_allows_only_those_columns() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["id", "amount"] }
    ]}));
    allows(&p, "SELECT id, amount FROM public.orders");
    denies_object(
        &p,
        "SELECT region FROM public.orders",
        "field",
        "public.orders.region",
    );
}

#[test]
fn an_allow_rule_with_star_fields_allows_all_columns() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["*"] }
    ]}));
    allows(&p, "SELECT * FROM public.orders");
    allows(&p, "SELECT region FROM public.orders");
}

#[test]
fn an_allow_rule_with_values_requires_rows_to_match() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "allow", "table": "public.orders", "fields": ["*"] },
        { "effect": "allow", "table": "public.orders",
          "values": [ { "field": "region", "op": "eq", "value": "US" } ] }
    ]}));
    let allow = allows(&p, "SELECT id FROM public.orders");
    assert_eq!(param_after(&allow, "region="), &json!("US"));
}

#[test]
fn a_table_with_only_deny_field_rules_and_no_allow_is_denied() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "deny", "table": "public.orders", "fields": ["internal_cost"] }
    ]}));
    denies_object(&p, "SELECT id FROM public.orders", "table", "public.orders");
}

#[test]
fn a_table_with_only_deny_value_rules_and_no_allow_is_never_readable() {
    // §2 says such a table is denied; §4 makes its value field a load error (it is not in a
    // fields.allow). Either reading keeps the table unreadable, which is all this asserts.
    let policy = json!({ "default": "deny", "rules": [
        { "effect": "deny", "table": "public.orders",
          "values": [ { "field": "status", "op": "eq", "value": "deleted" } ] }
    ]});
    if let Ok(p) = load(policy) {
        denies_object(&p, "SELECT id FROM public.orders", "table", "public.orders");
    }
}

// §2 form B: `id` is used in the error `rule`; it defaults to the table.

#[test]
fn a_rule_id_is_reported_as_the_denying_rule() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "id": "employees.block", "effect": "deny", "table": "public.employees" }
    ]}));
    let deny = denies(&p, "SELECT id FROM public.employees", "table");
    assert_eq!(deny.rule.as_deref(), Some("employees.block"));
}

#[test]
fn a_rule_without_id_is_reported_by_its_table() {
    let p = doc(json!({ "default": "deny", "rules": [
        { "effect": "deny", "table": "public.employees" }
    ]}));
    let deny = denies(&p, "SELECT id FROM public.employees", "table");
    assert_eq!(deny.rule.as_deref(), Some("public.employees"));
}

// §2 defaults that matter.

#[test]
fn effect_allow_with_nothing_else_means_every_column() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow" }
    }}));
    allows(&p, "SELECT * FROM public.orders");
    allows(&p, "SELECT internal_cost FROM public.orders");
}

#[test]
fn fields_deny_without_fields_allow_allows_no_column() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow", "fields": { "deny": ["internal_cost"] } }
    }}));
    denies_object(
        &p,
        "SELECT id FROM public.orders",
        "field",
        "public.orders.id",
    );
    denies(&p, "SELECT amount FROM public.orders", "field");
}

#[test]
fn values_without_fields_allow_is_a_load_error() {
    load_fails(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow",
            "values": { "allow": [ { "field": "region", "op": "eq", "value": "US" } ] } }
    }}));
}

#[test]
fn values_with_explicit_star_fields_allow_loads() {
    doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow", "fields": { "allow": ["*"] },
            "values": { "allow": [ { "field": "region", "op": "eq", "value": "US" } ] } }
    }}));
}

#[test]
fn a_table_with_effect_deny_blocks_every_column() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.employees": { "effect": "deny" }
    }}));
    denies_object(
        &p,
        "SELECT id FROM public.employees",
        "table",
        "public.employees",
    );
    denies(&p, "SELECT * FROM public.employees", "table");
}
