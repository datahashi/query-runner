//! Spec section 9 worked examples with the exact policy given there, section 3.4 unparseable
//! SQL, and the denial fields of section 7.

use query_runner::policy::Document;
use serde_json::json;

use super::{allows, denies, denies_object, doc, flat, hides_in, param_after};

fn analytics() -> Document {
    doc(json!({ "default": "deny", "tables": {
        "public.orders": {
            "effect": "allow",
            "fields": {
                "allow": ["id", "customer_id", "amount", "region", "status"],
                "deny": ["internal_cost"]
            },
            "values": {
                "allow": [ { "field": "region", "op": "in", "value": ["US", "EU"] } ],
                "deny": [ { "field": "status", "op": "in", "value": ["deleted", "draft"] } ]
            }
        },
        "public.customers": {
            "effect": "allow",
            "fields": { "allow": ["id", "name", "region"], "deny": ["ssn"] }
        },
        "public.employees": { "effect": "deny" }
    }}))
}

// §9 row: orders.id, orders.amount → allow, wrapped.

#[test]
fn example_orders_id_and_amount_are_allowed_and_wrapped() {
    let allow = allows(&analytics(), "SELECT id, amount FROM public.orders");
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
    assert_eq!(
        param_after(&allow, "status=ANY("),
        &json!(["deleted", "draft"])
    );
    assert!(hides_in(&allow, "status"), "{}", allow.sql);
}

#[test]
fn example_predicates_apply_before_any_aggregate() {
    let allow = allows(
        &analytics(),
        "SELECT region, sum(amount) FROM public.orders GROUP BY region",
    );
    let sql = flat(&allow.sql);
    assert!(sql.contains("FROM(SELECT"), "{}", allow.sql);
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
}

// §9 row: orders.internal_cost → deny field.

#[test]
fn example_orders_internal_cost_is_a_field_deny() {
    denies_object(
        &analytics(),
        "SELECT internal_cost FROM public.orders",
        "field",
        "public.orders.internal_cost",
    );
}

// §9 row: SELECT * FROM public.orders → deny field.

#[test]
fn example_select_star_from_orders_is_a_field_deny() {
    denies(&analytics(), "SELECT * FROM public.orders", "field");
}

// §9 row: employees.id → deny table.

#[test]
fn example_employees_id_is_a_table_deny() {
    denies_object(
        &analytics(),
        "SELECT id FROM public.employees",
        "table",
        "public.employees",
    );
}

// §9 row: orders JOIN employees → deny table.

#[test]
fn example_orders_join_employees_is_a_table_deny() {
    denies_object(
        &analytics(),
        "SELECT o.id FROM public.orders o JOIN public.employees e ON e.id = o.customer_id",
        "table",
        "public.employees",
    );
}

// §9 row: customers.name → allow.

#[test]
fn example_customers_name_is_allowed() {
    allows(&analytics(), "SELECT name FROM public.customers");
}

// §9 row: customers WHERE ssn = '…' → deny field.

#[test]
fn example_filtering_customers_on_ssn_is_a_field_deny() {
    denies_object(
        &analytics(),
        "SELECT name FROM public.customers WHERE ssn = '123-45-6789'",
        "field",
        "public.customers.ssn",
    );
}

// §9 row: public.secret → deny table.

#[test]
fn example_public_secret_is_a_table_deny() {
    denies_object(
        &analytics(),
        "SELECT id FROM public.secret",
        "table",
        "public.secret",
    );
}

// §9 row: pg_catalog.pg_user → deny table.

#[test]
fn example_pg_catalog_pg_user_is_a_table_deny() {
    denies_object(
        &analytics(),
        "SELECT usename FROM pg_catalog.pg_user",
        "table",
        "pg_catalog.pg_user",
    );
}

// §9 row: unparseable SQL → deny unresolved_ref. Also §3.4.

#[test]
fn example_unparseable_sql_is_unresolved_ref() {
    let p = analytics();
    for sql in [
        "SELECT id FROM public.orders WHERE (",
        "SELECT id FROM",
        "SELECT 'unterminated FROM public.orders",
        "SELECT id FROM public.orders WHERE id = = 1",
        "SELECT id,, amount FROM public.orders",
    ] {
        denies(&p, sql, "unresolved_ref");
    }
}

// §9 empty lock-down policy.

#[test]
fn example_lock_down_policy_denies_every_table() {
    let p = doc(json!({ "default": "deny", "tables": {} }));
    for sql in [
        "SELECT id FROM public.orders",
        "SELECT name FROM public.customers",
        "SELECT usename FROM pg_catalog.pg_user",
    ] {
        denies(&p, sql, "table");
    }
}

// §7 a denial names its grain and object.

#[test]
fn a_field_denial_names_schema_table_and_column() {
    let deny = denies(&analytics(), "SELECT ssn FROM public.customers", "field");
    assert_eq!(deny.object.as_deref(), Some("public.customers.ssn"));
    assert!(
        deny.message.contains("public.customers.ssn"),
        "{}",
        deny.message
    );
}

#[test]
fn a_denial_never_carries_a_policy_literal() {
    let deny = denies(
        &analytics(),
        "SELECT internal_cost FROM public.orders WHERE region = 'US'",
        "field",
    );
    for literal in ["deleted", "draft"] {
        assert!(!deny.message.contains(literal), "{}", deny.message);
    }
}
