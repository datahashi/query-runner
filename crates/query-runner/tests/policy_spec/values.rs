//! Spec section 3.3: value rules rewrite the statement; literals are bound parameters.

use query_runner::policy::Document;
use serde_json::{Value, json};

use super::{
    allows, allows_with, denied, denies, describe, doc, flat, hides_in, param_after, run_in,
};

fn orders(fields: Value) -> Document {
    doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow", "fields": fields,
            "values": {
                "allow": [ { "field": "region", "op": "in", "value": ["US", "EU"] } ],
                "deny": [ { "field": "status", "op": "in", "value": ["deleted", "draft"] } ]
            } },
        "public.customers": { "effect": "allow" }
    }}))
}

fn listed() -> Document {
    orders(json!({
        "allow": ["id", "amount", "region", "status", "internal_cost"],
        "deny": ["internal_cost"]
    }))
}

fn star() -> Document {
    orders(json!({ "allow": ["*"], "deny": ["ssn"] }))
}

fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

// §3.3 rewrite shape.

#[test]
fn the_table_becomes_a_subquery_that_applies_allow_and_not_deny() {
    let allow = allows(&listed(), "SELECT id FROM public.orders");
    let sql = flat(&allow.sql);
    assert!(sql.contains("(SELECT"), "{}", allow.sql);
    assert!(sql.contains("FROMpublic.orders"), "{}", allow.sql);
    assert!(sql.contains("WHERE"), "{}", allow.sql);
    assert!(sql.contains("AND"), "{}", allow.sql);
    assert!(hides_in(&allow, "status"), "{}", allow.sql);
    assert!(
        sql.contains(")ASorders") || sql.contains(")orders"),
        "wrapped table keeps its name: {}",
        allow.sql
    );
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
    assert_eq!(
        param_after(&allow, "status=ANY("),
        &json!(["deleted", "draft"])
    );
}

#[test]
fn policy_literals_are_bound_never_interpolated() {
    let allow = allows(&listed(), "SELECT id FROM public.orders");
    for literal in ["US", "EU", "deleted", "draft"] {
        assert!(
            !allow.sql.contains(&format!("'{literal}'")),
            "{literal} interpolated into {}",
            allow.sql
        );
    }
    assert!(
        allow.args.contains(&json!(["US", "EU"])),
        "{:?}",
        allow.args
    );
    assert!(
        allow.args.contains(&json!(["deleted", "draft"])),
        "{:?}",
        allow.args
    );
}

#[test]
fn a_hostile_policy_literal_is_still_a_parameter() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow", "fields": { "allow": ["*"] },
            "values": { "allow": [
                { "field": "region", "op": "eq", "value": "x' OR '1'='1" } ] } }
    }}));
    let allow = allows(&p, "SELECT id FROM public.orders");
    assert!(!allow.sql.contains("OR '1'"), "{}", allow.sql);
    assert_eq!(param_after(&allow, "region="), &json!("x' OR '1'='1"));
}

#[test]
fn a_request_argument_keeps_its_value_next_to_policy_parameters() {
    let allow = allows_with(
        &listed(),
        "SELECT id FROM public.orders WHERE amount > $1",
        &[json!(100)],
    );
    assert_eq!(param_after(&allow, "amount>"), &json!(100));
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
    assert_eq!(
        param_after(&allow, "status=ANY("),
        &json!(["deleted", "draft"])
    );
    assert_eq!(allow.args.len(), 3, "{:?}", allow.args);
}

#[test]
fn several_request_arguments_keep_their_values() {
    let allow = allows_with(
        &listed(),
        "SELECT id FROM public.orders WHERE amount > $1 AND status = $2 AND id <> $1",
        &[json!(100), json!("open")],
    );
    assert_eq!(param_after(&allow, "amount>"), &json!(100));
    assert_eq!(param_after(&allow, "status="), &json!("open"));
    assert_eq!(param_after(&allow, "id<>"), &json!(100));
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
}

#[test]
fn a_request_cannot_bind_a_value_into_a_policy_parameter() {
    let allow = allows_with(
        &listed(),
        "SELECT id FROM public.orders WHERE amount > $1",
        &[json!(["APAC"])],
    );
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
}

// §3.3 projection.

#[test]
fn an_explicit_fields_allow_projects_only_allowed_columns_minus_denies() {
    let allow = allows(&listed(), "SELECT id FROM public.orders");
    let sql = flat(&allow.sql);
    assert!(
        !sql.contains("internal_cost"),
        "denied column in relation: {}",
        allow.sql
    );
    assert!(!sql.contains("SELECT*FROMpublic.orders"), "{}", allow.sql);
    for col in ["id", "amount", "region", "status"] {
        assert!(
            sql.contains(col),
            "{col} missing from projection: {}",
            allow.sql
        );
    }
}

#[test]
fn star_fields_allow_makes_field_denies_inspect_only() {
    let p = star();
    let allow = allows(&p, "SELECT id FROM public.orders");
    assert!(
        flat(&allow.sql).contains("SELECT*FROMpublic.orders"),
        "{}",
        allow.sql
    );
    denies(&p, "SELECT ssn FROM public.orders", "field");
    denies(&p, "SELECT * FROM public.orders", "field");
    denies(&p, "SELECT o.* FROM public.orders o", "field");
}

#[test]
fn the_original_alias_still_works_after_the_rewrite() {
    let allow = allows(
        &listed(),
        "SELECT o.id FROM public.orders o WHERE o.amount > 0",
    );
    let sql = flat(&allow.sql);
    assert!(sql.contains(")ASo") || sql.contains(")o"), "{}", allow.sql);
    assert!(sql.contains("o.id"), "{}", allow.sql);
}

#[test]
fn a_schema_less_reference_is_wrapped_too() {
    let allow = allows(&listed(), "SELECT id FROM orders");
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
}

#[test]
fn a_table_used_twice_is_wrapped_twice() {
    let allow = allows(
        &listed(),
        "SELECT a.id, b.id FROM public.orders a JOIN public.orders b ON a.id = b.amount",
    );
    let sql = flat(&allow.sql);
    assert_eq!(count(&sql, "FROMpublic.orders"), 2, "{}", allow.sql);
    assert_eq!(count(&sql, "region=ANY("), 2, "{}", allow.sql);
}

#[test]
fn a_table_inside_a_subquery_and_a_cte_is_wrapped() {
    for sql in [
        "SELECT x.id FROM (SELECT id FROM public.orders) x",
        "WITH x AS (SELECT id FROM public.orders) SELECT id FROM x",
        "SELECT id FROM public.customers WHERE id IN (SELECT id FROM public.orders)",
        "SELECT id FROM public.customers UNION SELECT id FROM public.orders",
    ] {
        let allow = allows(&listed(), sql);
        assert_eq!(
            param_after(&allow, "region=ANY("),
            &json!(["US", "EU"]),
            "{sql}"
        );
        assert!(hides_in(&allow, "status"), "{sql}: {}", allow.sql);
    }
}

#[test]
fn a_query_asking_for_hidden_rows_still_runs() {
    let allow = allows(
        &listed(),
        "SELECT id FROM public.orders WHERE region = 'APAC'",
    );
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
    allows(
        &listed(),
        "SELECT id FROM public.orders WHERE status = 'deleted'",
    );
}

#[test]
fn the_wrap_comes_before_aggregates() {
    let allow = allows(&listed(), "SELECT sum(amount) FROM public.orders");
    let sql = flat(&allow.sql);
    assert!(sql.contains("FROM(SELECT"), "{}", allow.sql);
    assert!(
        sql.find("sum(").unwrap_or(usize::MAX) < sql.find("(SELECT").unwrap_or(0),
        "{}",
        allow.sql
    );
}

#[test]
fn a_table_read_with_only_is_wrapped_too() {
    let allow = allows(&listed(), "SELECT id FROM ONLY public.orders");
    assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
}

#[test]
fn a_sampled_table_is_wrapped_or_denied_never_run_unconstrained() {
    match super::run_in(
        &listed(),
        "SELECT id FROM public.orders TABLESAMPLE SYSTEM (50)",
        &[],
        "public",
    ) {
        Ok(allow) => {
            assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
        }
        Err(deny) => assert_eq!(deny.grain.as_str(), "value", "{}", super::describe(&deny)),
    }
}

#[test]
fn a_whole_row_read_of_a_wrapped_table_with_a_field_deny_is_denied() {
    denied(&listed(), "SELECT row_to_json(o) FROM public.orders o");
}

#[test]
fn a_sampled_table_is_never_run_unconstrained() {
    if let Ok(allow) = super::run_in(
        &listed(),
        "SELECT id FROM public.orders TABLESAMPLE SYSTEM (50)",
        &[],
        "public",
    ) {
        assert_eq!(param_after(&allow, "region=ANY("), &json!(["US", "EU"]));
    }
}

// A placeholder the caller has no argument for would be bound to a policy value.

#[test]
fn a_placeholder_without_an_argument_is_refused_wherever_it_hides() {
    let p = listed();
    for sql in [
        "SELECT $1 FROM public.orders",
        "SELECT $1::text AS v FROM public.orders",
        "SELECT id FROM public.orders WHERE status = $1",
        "SELECT id FROM public.orders LIMIT $1",
        "SELECT id FROM public.orders OFFSET $1",
        "SELECT id FROM public.orders ORDER BY $1::int",
        "SELECT count(*) FILTER (WHERE status = $1) FROM public.orders",
        "SELECT sum(amount) OVER (ORDER BY id ROWS $1 PRECEDING) FROM public.orders",
        "SELECT CASE WHEN id = 1 THEN $1 END FROM public.orders",
        "SELECT (SELECT $1) FROM public.orders",
        "WITH c AS (SELECT $1 AS v) SELECT v FROM c, public.orders",
        "SELECT id FROM public.orders UNION SELECT id FROM public.orders WHERE id = $1",
        "SELECT json_object('k': $1) FROM public.orders",
        "SELECT id FROM public.orders WHERE id = $0",
        "SELECT id FROM public.orders WHERE id = $99999999999",
    ] {
        denied(&p, sql);
    }
}

#[test]
fn a_placeholder_past_the_arguments_is_refused() {
    let deny = run_in(
        &listed(),
        "SELECT id, $2 AS stolen FROM public.orders WHERE amount > $1",
        &[json!(100)],
        "public",
    )
    .expect_err("$2 is a policy parameter, not the caller's");
    assert_eq!(deny.grain.as_str(), "unresolved_ref", "{}", describe(&deny));
}

#[test]
fn a_dollar_number_in_a_literal_or_comment_is_not_a_placeholder() {
    allows(
        &listed(),
        "SELECT id, '$7' AS a, $$ $8 $$ AS b FROM public.orders -- $9\n/* $10 */",
    );
}
