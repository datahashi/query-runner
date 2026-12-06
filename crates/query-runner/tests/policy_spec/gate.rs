//! Spec section 5: the text-level statement gate, and the PostgreSQL parse-tree checks.

use query_runner::policy::{Document, gate};
use serde_json::json;

use super::{denies, describe, doc};

const FORBIDDEN: &str = "forbidden_statement";

fn passes(sql: &str) {
    if let Err(deny) = gate(sql) {
        panic!("gate({sql:?}) should pass, got {}", describe(&deny));
    }
}

fn rejects(sql: &str) {
    match gate(sql) {
        Ok(()) => panic!("gate({sql:?}) should reject"),
        Err(deny) => assert_eq!(
            deny.grain.as_str(),
            FORBIDDEN,
            "{sql:?}: {}",
            describe(&deny)
        ),
    }
}

// §5.2 comments are stripped; the text must pass whether block comments nest
// (PostgreSQL) or not (MySQL).

#[test]
fn comments_are_stripped_before_the_checks() {
    passes("-- leading comment\nSELECT 1");
    passes("/* leading */ SELECT 1");
    passes("SELECT 1 -- DROP TABLE t");
    passes("SELECT /* DELETE */ 1");
}

#[test]
fn what_follows_the_first_close_of_a_nested_comment_is_checked() {
    rejects("SELECT 1 /* outer /* inner */ DROP TABLE t */");
    rejects("/* a /* b /* c */ b */ a */ SELECT 1");
}

#[test]
fn text_after_a_nested_comment_closes_is_checked() {
    rejects("SELECT 1 /* outer /* inner */ still */ ; DROP TABLE t");
}

// §5.3 trim, reject empty.

#[test]
fn an_empty_statement_is_rejected() {
    for sql in [
        "",
        "   ",
        "\n\t",
        "-- only a comment",
        "/* only */",
        "/* a /* b */ c */",
        "  -- x\n  ",
    ] {
        rejects(sql);
    }
}

// §5.4 a `;` anywhere but at the very end, literal, comment or not.

#[test]
fn a_trailing_semicolon_is_the_end() {
    passes("SELECT 1;");
    passes("SELECT 1;   ");
}

#[test]
fn a_semicolon_followed_by_a_comment_is_rejected() {
    rejects("SELECT 1; -- done");
    rejects("SELECT 1; /* done */");
    rejects("SELECT 1 /* ; SELECT 2 */");
}

#[test]
fn a_second_statement_is_rejected() {
    rejects("SELECT 1; SELECT 2");
    rejects("SELECT 1;SELECT 2");
    rejects("SELECT 'a'; SELECT 'b'");
    rejects("SELECT 1;;");
    rejects("WITH x AS (SELECT 1) SELECT * FROM x; SELECT 2");
}

#[test]
fn a_semicolon_inside_a_string_literal_is_rejected() {
    rejects("SELECT 'a;b'");
    rejects("SELECT 'it''s; fine'");
    rejects("SELECT id FROM t WHERE note = ';'");
}

#[test]
fn a_semicolon_inside_a_quoted_identifier_is_rejected() {
    rejects(r#"SELECT "a;b" FROM t"#);
    rejects(r#"SELECT "x"";y" FROM t"#);
}

#[test]
fn a_semicolon_inside_dollar_quotes_is_rejected() {
    rejects("SELECT $$a;b$$");
    rejects("SELECT $tag$a; b$tag$");
    rejects("SELECT $q$ $$ ; $$ $q$");
}

#[test]
fn a_semicolon_after_a_closed_literal_is_a_statement_end() {
    rejects("SELECT 'a'; SELECT 1");
    rejects("SELECT $$a$$; SELECT 1");
    rejects(r#"SELECT "a"; SELECT 1"#);
}

// §5.5 first keyword.

#[test]
fn select_and_with_are_accepted_in_any_case() {
    for sql in [
        "SELECT 1",
        "select 1",
        "Select 1",
        "WITH x AS (SELECT 1) SELECT * FROM x",
        "with x as (select 1) select * from x",
        "  \n SELECT 1",
    ] {
        passes(sql);
    }
}

#[test]
fn any_other_first_keyword_is_rejected() {
    for sql in [
        "INSERT INTO t VALUES (1)",
        "UPDATE t SET a = 1",
        "DELETE FROM t",
        "EXPLAIN SELECT 1",
        "SHOW search_path",
        "SET search_path = x",
        "VALUES (1)",
        "TABLE t",
        "BEGIN",
        "LISTEN x",
        "PREPARE p AS SELECT 1",
        "SELECTX 1",
    ] {
        rejects(sql);
    }
}

// §5.6 forbidden keywords as whole tokens.

const KEYWORDS: [&str; 15] = [
    "INSERT", "UPDATE", "DELETE", "MERGE", "COPY", "ALTER", "DROP", "CREATE", "GRANT", "REVOKE",
    "TRUNCATE", "VACUUM", "CALL", "DO", "EXECUTE",
];

#[test]
fn each_forbidden_keyword_later_in_the_statement_is_rejected() {
    for kw in KEYWORDS {
        rejects(&format!("SELECT a FROM t WHERE {kw} x"));
        rejects(&format!("WITH x AS (SELECT 1) SELECT {kw}"));
    }
}

#[test]
fn forbidden_keywords_are_matched_in_any_case() {
    for kw in KEYWORDS {
        rejects(&format!("select a from t where {} x", kw.to_lowercase()));
    }
}

#[test]
fn forbidden_keywords_inside_longer_identifiers_are_fine() {
    passes(
        "SELECT created, created_at, updated_at, deleted, inserts, dropped, granted, \
         calls, callback, domain, done, copy_count, merged, executed, alters, do_not FROM t",
    );
}

#[test]
fn a_select_with_for_update_is_rejected() {
    rejects("SELECT id FROM t FOR UPDATE");
}

#[test]
fn a_data_modifying_cte_is_rejected_by_the_gate() {
    rejects("WITH x AS (DELETE FROM t RETURNING id) SELECT id FROM x");
    rejects("WITH x AS (INSERT INTO t VALUES (1) RETURNING id) SELECT id FROM x");
    rejects("WITH x AS (UPDATE t SET a = 1 RETURNING id) SELECT id FROM x");
}

// §5 PostgreSQL parse-tree checks.

fn shop() -> Document {
    doc(json!({ "default": "deny", "tables": { "public.orders": { "effect": "allow" } } }))
}

#[test]
fn select_into_is_a_forbidden_statement() {
    denies(
        &shop(),
        "SELECT id INTO new_table FROM public.orders",
        FORBIDDEN,
    );
    denies(
        &shop(),
        "SELECT * INTO TEMP t2 FROM public.orders",
        FORBIDDEN,
    );
}

#[test]
fn a_data_modifying_cte_is_a_forbidden_statement() {
    let p = shop();
    denies(
        &p,
        "WITH x AS (DELETE FROM public.orders RETURNING id) SELECT id FROM x",
        FORBIDDEN,
    );
    denies(
        &p,
        "WITH x AS (UPDATE public.orders SET amount = 0 RETURNING id) SELECT id FROM x",
        FORBIDDEN,
    );
    denies(
        &p,
        "WITH x AS (INSERT INTO public.orders (id) VALUES (1) RETURNING id) SELECT id FROM x",
        FORBIDDEN,
    );
}
