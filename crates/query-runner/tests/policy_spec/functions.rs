//! Spec section 3.2a: the function denylist and the optional allowlist.

use query_runner::policy::Document;
use serde_json::json;

use super::{allows, denies, doc};

fn open() -> Document {
    doc(json!({ "default": "deny", "tables": {
        "public.orders": { "effect": "allow" },
        "public.customers": { "effect": "allow" }
    }}))
}

fn listed(names: serde_json::Value) -> Document {
    doc(json!({
        "default": "deny",
        "functions": { "allow": names },
        "tables": { "public.orders": { "effect": "allow" } }
    }))
}

const FORBIDDEN: &str = "forbidden_statement";

// §3.2a functions that run a query passed as text.

#[test]
fn functions_that_run_query_text_are_forbidden() {
    let p = open();
    for call in [
        "query_to_xml('SELECT * FROM public.employees', true, true, '')",
        "query_to_xmlschema('SELECT 1', true, true, '')",
        "query_to_xml_and_xmlschema('SELECT 1', true, true, '')",
        "cursor_to_xml('c', 1, true, true, '')",
        "cursor_to_xmlschema('c', true, true, '')",
        "table_to_xml('public.employees', true, true, '')",
        "table_to_xmlschema('public.employees', true, true, '')",
        "table_to_xml_and_xmlschema('public.employees', true, true, '')",
        "schema_to_xml('public', true, true, '')",
        "schema_to_xmlschema('public', true, true, '')",
        "database_to_xml(true, true, '')",
        "database_to_xmlschema(true, true, '')",
        "ts_stat('SELECT vector FROM public.employees')",
        "ts_rewrite('a'::tsquery, 'SELECT a, b FROM public.employees')",
    ] {
        denies(&p, &format!("SELECT {call} FROM public.orders"), FORBIDDEN);
    }
}

// §3.2a session, server and sequence state.

#[test]
fn session_server_and_sequence_state_functions_are_forbidden() {
    let p = open();
    for call in [
        "set_config('search_path', 'private', false)",
        "current_setting('search_path')",
        "nextval('s')",
        "setval('s', 1)",
        "currval('s')",
        "lastval()",
    ] {
        denies(&p, &format!("SELECT {call}"), FORBIDDEN);
    }
}

// §3.2a the families pg_*, lo_* and dblink*.

#[test]
fn pg_lo_and_dblink_families_are_forbidden() {
    let p = open();
    for call in [
        "pg_sleep(1)",
        "pg_read_file('/etc/passwd')",
        "pg_ls_dir('.')",
        "pg_advisory_lock(1)",
        "pg_terminate_backend(1)",
        "lo_import('/etc/passwd')",
        "lo_get(1)",
        "lo_export(1, '/tmp/x')",
        "dblink('host=x', 'SELECT 1')",
        "dblink_exec('host=x', 'SELECT 1')",
        "dblink_connect('host=x')",
    ] {
        denies(&p, &format!("SELECT {call}"), FORBIDDEN);
    }
}

#[test]
fn forbidden_functions_are_denied_with_a_schema() {
    let p = open();
    for call in [
        "pg_catalog.query_to_xml('SELECT 1', true, true, '')",
        "pg_catalog.pg_sleep(1)",
        "pg_catalog.current_setting('search_path')",
        "pg_catalog.set_config('a.b', 'c', false)",
        "public.dblink('host=x', 'SELECT 1')",
        "pg_catalog.lo_get(1)",
    ] {
        denies(&p, &format!("SELECT {call}"), FORBIDDEN);
    }
}

#[test]
fn forbidden_functions_are_denied_in_any_case() {
    let p = open();
    for call in [
        "PG_SLEEP(1)",
        "Pg_Sleep(1)",
        "Query_To_Xml('SELECT 1', true, true, '')",
        "CURRENT_SETTING('search_path')",
        "PG_CATALOG.NEXTVAL('s')",
        "DbLink('host=x', 'SELECT 1')",
    ] {
        denies(&p, &format!("SELECT {call}"), FORBIDDEN);
    }
}

#[test]
fn forbidden_functions_are_denied_wherever_they_appear() {
    let p = open();
    for sql in [
        "SELECT id FROM public.orders WHERE id = (SELECT pg_sleep(1)::int)",
        "WITH x AS (SELECT pg_sleep(1)) SELECT id FROM public.orders",
        "SELECT id FROM public.orders ORDER BY pg_sleep(1)",
        "SELECT id FROM public.orders WHERE current_setting('x') = 'y'",
        "SELECT id FROM public.orders GROUP BY id HAVING count(id) > lastval()",
        "SELECT x.id FROM (SELECT id, nextval('s') FROM public.orders) x",
        "SELECT CASE WHEN id > 0 THEN pg_sleep(1) END FROM public.orders",
        "SELECT id FROM public.orders o, LATERAL (SELECT lo_get(o.id)) l",
    ] {
        denies(&p, sql, FORBIDDEN);
    }
}

#[test]
fn other_functions_are_allowed_without_an_allowlist() {
    let p = open();
    allows(
        &p,
        "SELECT upper(name), length(name), md5(name) FROM public.customers",
    );
    allows(
        &p,
        "SELECT date_trunc('day', created_at), sum(amount) FROM public.orders GROUP BY 1",
    );
}

// §3.2a the allowlist.

#[test]
fn a_listed_function_passes_bare_and_qualified() {
    let p = listed(json!(["sum", "count", "lower", "date_trunc"]));
    allows(&p, "SELECT sum(amount) FROM public.orders");
    allows(&p, "SELECT lower(status) FROM public.orders");
    allows(&p, "SELECT pg_catalog.lower(status) FROM public.orders");
    allows(
        &p,
        "SELECT pg_catalog.date_trunc('day', created_at) FROM public.orders",
    );
}

#[test]
fn listed_names_match_in_lower_case() {
    let p = listed(json!(["lower", "SUM"]));
    allows(&p, "SELECT LOWER(status) FROM public.orders");
    allows(&p, "SELECT Sum(amount) FROM public.orders");
}

#[test]
fn an_unlisted_function_is_forbidden_under_an_allowlist() {
    let p = listed(json!(["sum", "lower"]));
    denies(&p, "SELECT upper(status) FROM public.orders", FORBIDDEN);
    denies(
        &p,
        "SELECT pg_catalog.upper(status) FROM public.orders",
        FORBIDDEN,
    );
    denies(
        &p,
        "SELECT id FROM public.orders WHERE md5(status) = 'x'",
        FORBIDDEN,
    );
    denies(
        &p,
        "SELECT id FROM public.orders ORDER BY upper(status)",
        FORBIDDEN,
    );
}

#[test]
fn an_unlisted_aggregate_is_forbidden_under_an_allowlist() {
    let p = listed(json!(["sum", "lower"]));
    denies(&p, "SELECT avg(amount) FROM public.orders", FORBIDDEN);
    denies(&p, "SELECT max(amount) FROM public.orders", FORBIDDEN);
    denies(&p, "SELECT count(id) FROM public.orders", FORBIDDEN);
}

#[test]
fn an_unlisted_function_in_a_subquery_is_forbidden_under_an_allowlist() {
    let p = listed(json!(["sum"]));
    denies(
        &p,
        "SELECT id FROM public.orders WHERE id IN (SELECT abs(id) FROM public.orders)",
        FORBIDDEN,
    );
    denies(
        &p,
        "WITH x AS (SELECT upper(status) AS s FROM public.orders) SELECT s FROM x",
        FORBIDDEN,
    );
}

#[test]
fn the_denylist_still_applies_to_a_listed_name() {
    let p = listed(json!([
        "pg_sleep",
        "current_setting",
        "query_to_xml",
        "lower"
    ]));
    denies(&p, "SELECT pg_sleep(1)", FORBIDDEN);
    denies(&p, "SELECT current_setting('x')", FORBIDDEN);
    denies(
        &p,
        "SELECT query_to_xml('SELECT 1', true, true, '')",
        FORBIDDEN,
    );
    allows(&p, "SELECT lower(status) FROM public.orders");
}

#[test]
fn an_empty_allowlist_means_no_allowlist() {
    let p = listed(json!([]));
    allows(
        &p,
        "SELECT upper(status), avg(amount) FROM public.orders GROUP BY status",
    );
    denies(&p, "SELECT pg_sleep(1)", FORBIDDEN);
}

#[test]
fn an_absent_allowlist_still_denies_the_denylist() {
    denies(
        &open(),
        "SELECT id FROM public.orders WHERE pg_sleep(1) IS NULL",
        FORBIDDEN,
    );
}

#[test]
fn forbidden_functions_are_denied_in_from() {
    let p = open();
    for sql in [
        "SELECT * FROM pg_ls_dir('.') AS f",
        "SELECT * FROM pg_catalog.pg_ls_dir('.') AS f",
        "SELECT * FROM dblink('host=x', 'SELECT 1') AS t(a int)",
        "SELECT * FROM query_to_xml('SELECT 1', true, true, '') AS x",
        "SELECT * FROM ts_stat('SELECT v FROM public.employees') AS s",
        "SELECT o.id FROM public.orders o, LATERAL pg_sleep(1) AS s",
    ] {
        denies(&p, sql, FORBIDDEN);
    }
}

#[test]
fn a_quoted_forbidden_function_name_is_still_denied() {
    denies(&open(), r#"SELECT "pg_sleep"(1)"#, FORBIDDEN);
    denies(
        &open(),
        r#"SELECT "pg_catalog"."current_setting"('x')"#,
        FORBIDDEN,
    );
}

#[test]
fn an_unlisted_function_in_from_is_forbidden_under_an_allowlist() {
    let p = listed(json!(["sum"]));
    denies(&p, "SELECT * FROM generate_series(1, 3) AS g", FORBIDDEN);
    denies(&p, "SELECT * FROM unnest(ARRAY[1, 2]) AS u", FORBIDDEN);
}

#[test]
fn forbidden_and_unlisted_functions_in_from_are_never_allowed() {
    let p = open();
    for sql in [
        "SELECT * FROM pg_ls_dir('.') AS f",
        "SELECT * FROM pg_catalog.pg_ls_dir('.') AS f",
        "SELECT * FROM dblink('host=x', 'SELECT 1') AS t(a int)",
        "SELECT * FROM query_to_xml('SELECT 1', true, true, '') AS x",
        "SELECT * FROM ts_stat('SELECT v FROM public.employees') AS s",
        "SELECT o.id FROM public.orders o, LATERAL pg_sleep(1) AS s",
        "SELECT * FROM lo_get(1) AS l",
    ] {
        super::denied(&p, sql);
    }
    let p = listed(json!(["sum"]));
    super::denied(&p, "SELECT * FROM generate_series(1, 3) AS g");
}
