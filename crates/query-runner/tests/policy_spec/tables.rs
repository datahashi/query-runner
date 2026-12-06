//! Spec section 3.1: table rules, specificity, and every place a statement can touch a table.

use query_runner::policy::Document;
use serde_json::json;

use super::{allows, denied_in, denies, denies_object, doc, run_in};

fn shop() -> Document {
    doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow" },
        "public.customers": { "effect": "allow" },
        "public.employees": { "effect": "deny" }
    }}))
}

// §3.1 specificity and deny-wins.

#[test]
fn a_deny_on_the_table_beats_an_allow_on_star_star() {
    let p = doc(json!({ "default": "deny", "tables": {
        "*.*": { "effect": "allow" },
        "public.secret": { "effect": "deny" }
    }}));
    allows(&p, "SELECT id FROM public.orders");
    allows(&p, "SELECT id FROM sales.leads");
    denies_object(&p, "SELECT id FROM public.secret", "table", "public.secret");
}

#[test]
fn a_deny_on_schema_star_beats_an_allow_on_the_table() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.*": { "effect": "deny" },
        "public.orders": { "effect": "allow" }
    }}));
    denies_object(&p, "SELECT id FROM public.orders", "table", "public.orders");
}

#[test]
fn a_deny_on_star_star_beats_an_allow_on_the_table() {
    let p = doc(json!({ "default": "deny", "tables": {
        "*.*": { "effect": "deny" },
        "public.orders": { "effect": "allow" }
    }}));
    denies(&p, "SELECT id FROM public.orders", "table");
}

#[test]
fn a_deny_on_star_star_beats_an_allow_on_schema_star() {
    let p = doc(json!({ "default": "deny", "tables": {
        "*.*": { "effect": "deny" },
        "public.*": { "effect": "allow" }
    }}));
    denies(&p, "SELECT id FROM public.orders", "table");
}

#[test]
fn an_allow_on_schema_star_covers_every_table_of_that_schema_only() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.*": { "effect": "allow" }
    }}));
    allows(&p, "SELECT id FROM public.orders");
    allows(&p, "SELECT id FROM public.anything");
    denies_object(&p, "SELECT id FROM sales.leads", "table", "sales.leads");
}

#[test]
fn the_most_specific_allow_governs_fields() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.*": { "effect": "allow", "fields": { "allow": ["id"] } },
        "public.orders": { "effect": "allow", "fields": { "allow": ["id", "amount"] } }
    }}));
    allows(&p, "SELECT id, amount FROM public.orders");
    allows(&p, "SELECT id FROM public.items");
    denies_object(
        &p,
        "SELECT amount FROM public.items",
        "field",
        "public.items.amount",
    );
}

#[test]
fn a_field_deny_at_a_less_specific_level_still_applies() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.*": { "effect": "allow", "fields": { "allow": ["*"], "deny": ["ssn"] } },
        "public.customers": { "effect": "allow" }
    }}));
    allows(&p, "SELECT name FROM public.customers");
    denies_object(
        &p,
        "SELECT ssn FROM public.customers",
        "field",
        "public.customers.ssn",
    );
}

#[test]
fn a_field_deny_on_star_star_applies_to_every_table() {
    let p = doc(json!({ "default": "deny", "tables": {
        "*.*": { "effect": "allow", "fields": { "allow": ["*"], "deny": ["ssn"] } },
        "public.customers": { "effect": "allow", "fields": { "allow": ["id", "ssn"] } }
    }}));
    allows(&p, "SELECT id FROM public.customers");
    denies(&p, "SELECT ssn FROM public.customers", "field");
}

#[test]
fn a_table_without_a_rule_is_denied_by_default() {
    denies_object(
        &shop(),
        "SELECT id FROM public.secret",
        "table",
        "public.secret",
    );
}

#[test]
fn an_empty_lock_down_policy_denies_every_table() {
    let p = doc(json!({ "default": "deny", "tables": {} }));
    denies(&p, "SELECT id FROM public.orders", "table");
}

// §3.1 joins, CTEs, subqueries count.

#[test]
fn a_joined_denied_table_denies_the_statement() {
    let p = shop();
    denies_object(
        &p,
        "SELECT o.id FROM public.orders o JOIN public.employees e ON e.id = o.id",
        "table",
        "public.employees",
    );
    denies(
        &p,
        "SELECT o.id FROM public.orders o LEFT JOIN public.employees e ON true",
        "table",
    );
    denies(
        &p,
        "SELECT o.id FROM public.orders o, public.employees e",
        "table",
    );
    denies(
        &p,
        "SELECT o.id FROM public.orders o CROSS JOIN public.secret s",
        "table",
    );
}

#[test]
fn a_join_of_allowed_tables_is_allowed() {
    allows(
        &shop(),
        "SELECT o.id, c.name FROM public.orders o JOIN public.customers c ON c.id = o.customer_id",
    );
}

#[test]
fn a_denied_table_inside_a_used_cte_denies_the_statement() {
    denies_object(
        &shop(),
        "WITH e AS (SELECT id FROM public.employees) SELECT id FROM e",
        "table",
        "public.employees",
    );
}

#[test]
fn a_denied_table_inside_an_unused_cte_still_denies_the_statement() {
    denies(
        &shop(),
        "WITH e AS (SELECT id FROM public.employees) SELECT id FROM public.orders",
        "table",
    );
}

#[test]
fn a_cte_name_is_not_a_physical_table() {
    allows(
        &shop(),
        "WITH secret AS (SELECT id FROM public.orders) SELECT id FROM secret",
    );
}

#[test]
fn a_denied_table_in_a_recursive_cte_denies_the_statement() {
    denies(
        &shop(),
        "WITH RECURSIVE r(id) AS (SELECT id FROM public.orders UNION ALL \
         SELECT e.id FROM public.employees e JOIN r ON r.id = e.id) SELECT id FROM r",
        "table",
    );
}

#[test]
fn a_denied_table_in_a_from_subquery_denies_the_statement() {
    denies(
        &shop(),
        "SELECT x.id FROM (SELECT id FROM public.employees) x",
        "table",
    );
}

#[test]
fn a_denied_table_in_a_where_subquery_denies_the_statement() {
    let p = shop();
    denies(
        &p,
        "SELECT id FROM public.orders WHERE id IN (SELECT id FROM public.employees)",
        "table",
    );
    denies(
        &p,
        "SELECT id FROM public.orders WHERE id = (SELECT max(id) FROM public.employees)",
        "table",
    );
    denies(
        &p,
        "SELECT id FROM public.orders WHERE EXISTS (SELECT 1 FROM public.employees)",
        "table",
    );
}

#[test]
fn a_denied_table_in_a_correlated_exists_is_a_table_deny() {
    denies(
        &shop(),
        "SELECT id FROM public.orders o WHERE EXISTS (SELECT 1 FROM public.employees e WHERE e.id = o.id)",
        "table",
    );
}

#[test]
fn a_correlated_subquery_over_allowed_tables_is_allowed() {
    allows(
        &shop(),
        "SELECT o.id FROM public.orders o WHERE EXISTS \
         (SELECT 1 FROM public.customers c WHERE c.id = o.customer_id)",
    );
    allows(
        &shop(),
        "SELECT o.id, (SELECT c.name FROM public.customers c WHERE c.id = o.customer_id) FROM public.orders o",
    );
}

#[test]
fn a_lateral_subquery_over_allowed_tables_is_allowed() {
    allows(
        &shop(),
        "SELECT o.id, c.name FROM public.orders o, \
         LATERAL (SELECT name FROM public.customers WHERE id = o.customer_id) c",
    );
}

#[test]
fn a_denied_table_in_a_scalar_subquery_in_select_denies_the_statement() {
    denies(
        &shop(),
        "SELECT id, (SELECT count(id) FROM public.employees) AS n FROM public.orders",
        "table",
    );
}

#[test]
fn a_denied_table_in_a_having_subquery_denies_the_statement() {
    denies(
        &shop(),
        "SELECT customer_id FROM public.orders GROUP BY customer_id \
         HAVING count(id) > (SELECT count(id) FROM public.employees)",
        "table",
    );
}

#[test]
fn a_denied_table_in_any_branch_of_a_set_operation_denies_the_statement() {
    let p = shop();
    for op in ["UNION", "UNION ALL", "INTERSECT", "EXCEPT"] {
        let sql = format!("SELECT id FROM public.orders {op} SELECT id FROM public.employees");
        denies(&p, &sql, "table");
        let sql = format!("SELECT id FROM public.employees {op} SELECT id FROM public.orders");
        denies(&p, &sql, "table");
    }
}

#[test]
fn a_denied_table_behind_lateral_denies_the_statement() {
    denies(
        &shop(),
        "SELECT o.id, e.id FROM public.orders o, LATERAL (SELECT id FROM public.employees WHERE id = o.id) e",
        "table",
    );
}

#[test]
fn a_denied_table_in_a_case_subquery_denies_the_statement() {
    denies(
        &shop(),
        "SELECT CASE WHEN EXISTS (SELECT 1 FROM public.employees) THEN 1 ELSE 0 END FROM public.orders",
        "table",
    );
}

// §3.1 names: default schema, quoting, case.

#[test]
fn a_schema_less_name_uses_the_default_schema() {
    let p = shop();
    allows(&p, "SELECT id FROM orders");
    denies_object(&p, "SELECT id FROM employees", "table", "public.employees");
    let deny = denied_in(&p, "SELECT id FROM orders", "sales");
    assert_eq!(deny.grain.as_str(), "table");
    assert_eq!(deny.object.as_deref(), Some("sales.orders"));
}

#[test]
fn unquoted_names_fold_to_lower_case_and_match_rules() {
    let p = shop();
    allows(&p, "SELECT ID FROM PUBLIC.ORDERS");
    denies(&p, "SELECT id FROM PUBLIC.EMPLOYEES", "table");
    denies(&p, "SELECT id FROM Public.Employees", "table");
}

#[test]
fn quoted_lower_case_names_are_the_same_table() {
    let p = shop();
    allows(&p, r#"SELECT "id" FROM "public"."orders""#);
    denies(&p, r#"SELECT id FROM "public"."employees""#, "table");
    denies(&p, r#"SELECT id FROM public."employees""#, "table");
}

#[test]
fn quoted_mixed_case_names_are_a_different_table_and_default_to_deny() {
    let p = shop();
    let deny = run_in(&p, r#"SELECT id FROM "Public"."Orders""#, &[], "public")
        .err()
        .unwrap_or_else(|| panic!("\"Public\".\"Orders\" is not public.orders and has no rule"));
    assert_eq!(deny.grain.as_str(), "table");
}

#[test]
fn catalog_tables_are_denied_without_a_rule() {
    let p = shop();
    denies(&p, "SELECT usename FROM pg_catalog.pg_user", "table");
    denies(
        &p,
        "SELECT table_name FROM information_schema.tables",
        "table",
    );
}

#[test]
fn correlated_references_to_denied_tables_are_never_allowed() {
    let p = shop();
    for sql in [
        "SELECT o.id, e.id FROM public.orders o, LATERAL (SELECT id FROM public.employees WHERE id = o.id) e",
        "SELECT id FROM public.orders o WHERE EXISTS (SELECT 1 FROM public.employees e WHERE e.id = o.id)",
    ] {
        super::denied(&p, sql);
    }
}
