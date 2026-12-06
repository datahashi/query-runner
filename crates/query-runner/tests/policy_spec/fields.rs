//! Spec section 3.2: field rules in every clause, stars, and whole-row references.

use query_runner::policy::Document;
use serde_json::json;

use super::{allows, denied, denies, denies_object, doc};

fn crm() -> Document {
    doc(json!({ "default": "deny", "tables": {
        "public.customers": { "effect": "allow",
            "fields": { "allow": ["id", "name", "region"], "deny": ["ssn"] } },
        "public.orders": { "effect": "allow",
            "fields": { "allow": ["id", "customer_id", "amount", "status"] } },
        "public.events": { "effect": "allow" }
    }}))
}

const SSN: &str = "public.customers.ssn";
const EMAIL: &str = "public.customers.email";

// §3.2 allowed columns pass in every clause.

#[test]
fn allowed_columns_pass_in_every_clause() {
    allows(
        &crm(),
        "SELECT c.region, count(o.id), sum(o.amount) OVER (PARTITION BY c.region ORDER BY c.id) \
         FROM public.customers c JOIN public.orders o ON o.customer_id = c.id \
         WHERE c.name <> 'x' GROUP BY c.region, c.id, o.amount HAVING max(o.amount) > 1 ORDER BY c.region",
    );
}

// §3.2 a denied column fails in every clause; filtering on a column is reading it.

#[test]
fn a_denied_column_in_select_is_denied() {
    denies_object(&crm(), "SELECT ssn FROM public.customers", "field", SSN);
}

#[test]
fn an_unlisted_column_in_select_is_denied() {
    denies_object(&crm(), "SELECT email FROM public.customers", "field", EMAIL);
}

#[test]
fn a_denied_column_in_where_is_denied() {
    denies_object(
        &crm(),
        "SELECT id FROM public.customers WHERE ssn = '1'",
        "field",
        SSN,
    );
    denies_object(
        &crm(),
        "SELECT id FROM public.customers WHERE email IS NULL",
        "field",
        EMAIL,
    );
}

#[test]
fn a_denied_column_in_join_on_is_denied() {
    denies_object(
        &crm(),
        "SELECT o.id FROM public.orders o JOIN public.customers c ON c.ssn = o.status",
        "field",
        SSN,
    );
}

#[test]
fn a_denied_column_in_group_by_is_denied() {
    denies_object(
        &crm(),
        "SELECT count(id) FROM public.customers GROUP BY email",
        "field",
        EMAIL,
    );
}

#[test]
fn a_denied_column_in_having_is_denied() {
    denies_object(
        &crm(),
        "SELECT region FROM public.customers GROUP BY region HAVING max(ssn) > '0'",
        "field",
        SSN,
    );
}

#[test]
fn a_denied_column_in_order_by_is_denied() {
    denies_object(
        &crm(),
        "SELECT id FROM public.customers ORDER BY ssn",
        "field",
        SSN,
    );
}

#[test]
fn a_denied_column_in_a_window_partition_is_denied() {
    denies_object(
        &crm(),
        "SELECT id, row_number() OVER (PARTITION BY ssn) FROM public.customers",
        "field",
        SSN,
    );
}

#[test]
fn a_denied_column_in_a_window_order_is_denied() {
    denies_object(
        &crm(),
        "SELECT id, rank() OVER (ORDER BY email) FROM public.customers",
        "field",
        EMAIL,
    );
}

#[test]
fn a_denied_column_as_a_function_argument_is_denied() {
    denies_object(
        &crm(),
        "SELECT lower(ssn) FROM public.customers",
        "field",
        SSN,
    );
    denies_object(
        &crm(),
        "SELECT coalesce(name, email) FROM public.customers",
        "field",
        EMAIL,
    );
}

#[test]
fn a_denied_column_inside_case_is_denied() {
    denies_object(
        &crm(),
        "SELECT CASE WHEN ssn IS NULL THEN 0 ELSE 1 END FROM public.customers",
        "field",
        SSN,
    );
    denies_object(
        &crm(),
        "SELECT CASE WHEN id > 0 THEN email END FROM public.customers",
        "field",
        EMAIL,
    );
}

#[test]
fn a_denied_column_in_a_subquery_is_denied() {
    denies_object(
        &crm(),
        "SELECT id FROM public.orders WHERE customer_id IN (SELECT id FROM public.customers WHERE ssn = '1')",
        "field",
        SSN,
    );
    denies_object(
        &crm(),
        "WITH c AS (SELECT ssn FROM public.customers) SELECT 1 FROM c",
        "field",
        SSN,
    );
}

#[test]
fn a_schema_qualified_column_reference_is_checked() {
    allows(&crm(), "SELECT public.customers.name FROM public.customers");
    denies_object(
        &crm(),
        "SELECT public.customers.ssn FROM public.customers",
        "field",
        SSN,
    );
}

// §3.2 stars count as every column.

#[test]
fn select_star_on_a_table_with_a_field_deny_is_denied() {
    denies(&crm(), "SELECT * FROM public.customers", "field");
}

#[test]
fn table_dot_star_on_a_table_with_a_field_deny_is_denied() {
    denies(
        &crm(),
        "SELECT c.* FROM public.customers c JOIN public.orders o ON o.customer_id = c.id",
        "field",
    );
}

#[test]
fn select_star_over_a_join_with_a_restricted_table_is_denied() {
    denies(
        &crm(),
        "SELECT * FROM public.events e JOIN public.customers c ON c.id = e.id",
        "field",
    );
}

#[test]
fn select_star_on_a_table_with_all_columns_allowed_is_allowed() {
    allows(&crm(), "SELECT * FROM public.events");
    allows(&crm(), "SELECT e.* FROM public.events e");
}

#[test]
fn a_star_from_a_subquery_over_a_restricted_table_is_denied() {
    denies(
        &crm(),
        "SELECT x.* FROM (SELECT * FROM public.customers) x",
        "field",
    );
}

// §3.2 whole-row references count as every column.

#[test]
fn row_to_json_of_an_alias_is_a_whole_row_read() {
    denies(
        &crm(),
        "SELECT row_to_json(c) FROM public.customers c",
        "field",
    );
}

#[test]
fn a_field_selection_from_a_row_is_a_whole_row_read() {
    denies(&crm(), "SELECT (c).ssn FROM public.customers c", "field");
    denies(&crm(), "SELECT (c).name FROM public.customers c", "field");
}

#[test]
fn a_bare_alias_used_as_a_value_is_a_whole_row_read() {
    denies(&crm(), "SELECT c FROM public.customers c", "field");
    denies(
        &crm(),
        "SELECT id FROM public.customers c WHERE c IS NOT NULL",
        "field",
    );
}

#[test]
fn a_bare_table_name_used_as_a_value_is_a_whole_row_read() {
    denies(
        &crm(),
        "SELECT to_jsonb(customers) FROM public.customers",
        "field",
    );
}

#[test]
fn a_name_that_could_be_a_column_or_the_alias_is_a_whole_row_read() {
    let p = doc(json!({ "default": "deny", "tables": {
        "public.customers": { "effect": "allow",
            "fields": { "allow": ["id", "name", "c"], "deny": ["ssn"] } }
    }}));
    denies(&p, "SELECT c FROM public.customers c", "field");
}

#[test]
fn a_whole_row_read_of_a_fully_allowed_table_is_allowed() {
    allows(&crm(), "SELECT row_to_json(e) FROM public.events e");
}

// §3.2 columns are attributed to their own table.

#[test]
fn qualified_columns_with_the_same_name_are_checked_per_table() {
    let p = crm();
    allows(
        &p,
        "SELECT c.region FROM public.customers c JOIN public.orders o ON o.customer_id = c.id",
    );
    denies_object(
        &p,
        "SELECT o.region FROM public.customers c JOIN public.orders o ON o.customer_id = c.id",
        "field",
        "public.orders.region",
    );
}

#[test]
fn an_unqualified_column_that_some_joined_table_may_not_expose_is_not_allowed() {
    // Fail closed: the runner cannot tell which joined table owns `region`.
    denied(
        &crm(),
        "SELECT region FROM public.customers c JOIN public.orders o ON o.customer_id = c.id",
    );
}
