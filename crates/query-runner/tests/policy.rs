//! Behaviour tests for access policy compilation, statement gating, schema filtering,
//! parser warm-up, and concurrent evaluation.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::thread;

use query_runner::policy::{
    Document, Grain, Input, ProjectedFields, Raw, RawFields, RawFunctions, RawPredicate, RawRule,
    RawTable, RawValues, compile, decide, gate, warm_parser,
};
use serde_json::json;

#[test]
fn rejects_missing_default_effect() {
    let err = compile("p", Raw::default()).expect_err("missing default must fail");
    assert_eq!(
        err.to_string(),
        "policy \"p\": default must be written as deny"
    );
}

#[test]
fn rejects_allow_as_default_effect() {
    let raw = Raw {
        default: Some("allow".into()),
        ..Raw::default()
    };
    let err = compile("p", raw).expect_err("allow default must fail");
    assert_eq!(
        err.to_string(),
        "policy \"p\": default \"allow\" is a load error; only deny is allowed"
    );
}

#[test]
fn allow_unpoliced_defaults_to_false() {
    let raw = Raw {
        default: Some("deny".into()),
        ..Raw::default()
    };
    let doc = compile("p", raw).expect("valid policy compiles");
    assert!(!doc.allow_unpoliced());
}

#[test]
fn allow_unpoliced_round_trips_true() {
    let raw = Raw {
        default: Some("deny".into()),
        allow_unpoliced_backends: true,
        ..Raw::default()
    };
    let doc = compile("p", raw).expect("valid policy compiles");
    assert!(doc.allow_unpoliced());
}

#[test]
fn rejects_mixing_tables_and_rules_forms() {
    let mut tables = BTreeMap::new();
    tables.insert(
        "public.orders".into(),
        RawTable {
            effect: "allow".into(),
            ..RawTable::default()
        },
    );
    let raw = Raw {
        default: Some("deny".into()),
        tables,
        rules: vec![RawRule {
            effect: "allow".into(),
            table: "public.orders".into(),
            ..RawRule::default()
        }],
        ..Raw::default()
    };
    let err = compile("p", raw).expect_err("mixed forms must fail");
    assert_eq!(
        err.to_string(),
        "policy \"p\": do not mix tables: and rules:"
    );
}

#[test]
fn rejects_empty_in_list() {
    let mut tables = BTreeMap::new();
    tables.insert(
        "public.orders".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec!["region".into()],
                ..RawFields::default()
            },
            values: RawValues {
                allow: vec![RawPredicate {
                    field: "region".into(),
                    op: "in".into(),
                    value: json!([]),
                }],
                ..RawValues::default()
            },
        },
    );
    let raw = Raw {
        default: Some("deny".into()),
        tables,
        ..Raw::default()
    };
    let err = compile("p", raw).expect_err("empty in list must fail");
    assert_eq!(
        err.to_string(),
        "policy \"p\": table public.orders: op in on region has an empty list"
    );
}

#[test]
fn rejects_values_field_not_in_fields_allow() {
    let mut tables = BTreeMap::new();
    tables.insert(
        "public.orders".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec!["id".into()],
                ..RawFields::default()
            },
            values: RawValues {
                allow: vec![RawPredicate {
                    field: "region".into(),
                    op: "eq".into(),
                    value: json!("US"),
                }],
                ..RawValues::default()
            },
        },
    );
    let raw = Raw {
        default: Some("deny".into()),
        tables,
        ..Raw::default()
    };
    let err = compile("p", raw).expect_err("values field not allowed must fail");
    assert_eq!(
        err.to_string(),
        "policy \"p\": table public.orders: values field \"region\" is not in fields.allow of public.orders"
    );
}

#[test]
fn rejects_unqualified_or_malformed_table_names() {
    for bad in ["orders", "a.b.c", "*.orders", ".orders", "public."] {
        let mut tables = BTreeMap::new();
        tables.insert(
            bad.into(),
            RawTable {
                effect: "allow".into(),
                ..RawTable::default()
            },
        );
        let raw = Raw {
            default: Some("deny".into()),
            tables,
            ..Raw::default()
        };
        let err = compile("p", raw).expect_err("bad table name must fail");
        assert!(
            err.to_string().contains("schema.name"),
            "bad={bad}: got {err}"
        );
    }
}

#[test]
fn compiles_function_allowlist_and_rejects_empty_names() {
    let doc = compile(
        "p",
        Raw {
            default: Some("deny".into()),
            functions: RawFunctions {
                allow: vec![" SUM ".into(), "count".into()],
            },
            ..Raw::default()
        },
    )
    .expect("valid function allowlist compiles");
    assert!(doc.has_function_allowlist());
    assert!(doc.allows_listed_function("sum"));
    assert!(doc.allows_listed_function("count"));
    assert!(!doc.allows_listed_function("md5"));

    let err = compile(
        "p",
        Raw {
            default: Some("deny".into()),
            functions: RawFunctions {
                allow: vec![String::new()],
            },
            ..Raw::default()
        },
    )
    .expect_err("empty function name must fail");
    assert_eq!(
        err.to_string(),
        "policy \"p\": functions.allow has an empty name"
    );

    let plain = compile(
        "p",
        Raw {
            default: Some("deny".into()),
            ..Raw::default()
        },
    )
    .expect("plain policy compiles");
    assert!(!plain.has_function_allowlist());
}

#[test]
fn gate_allows_single_select_and_with_statements() {
    for sql in [
        "SELECT 1",
        "select id from public.orders",
        "WITH x AS (SELECT 1) SELECT * FROM x",
        "SELECT 1;  ",
        "SELECT id FROM t -- INSERT\n",
        "SELECT /* INSERT */ id FROM t",
        "SELECT * FROM t WHERE note = 'insert your notes'",
        "SELECT 1 /* outer /* inner */ still-comment */",
    ] {
        gate(sql).unwrap_or_else(|err| panic!("gate({sql:?}) failed: {err}"));
    }
}

#[test]
fn gate_rejects_writes_ddl_empty_and_multiple_statements() {
    for sql in [
        "INSERT INTO t VALUES (1)",
        "UPDATE t SET a = 1",
        "DELETE FROM t",
        "SELECT 1; SELECT 2",
        "",
        "-- just a comment",
        "DROP TABLE t",
        "SELECT 1; DELETE FROM t",
        "TRUNCATE TABLE t",
        "CALL do_something()",
        "EXECUTE stmt",
    ] {
        let err = gate(sql).expect_err(&format!("gate({sql:?}) should fail"));
        assert_eq!(err.grain, Grain::ForbiddenStatement);
        assert_eq!(err.message, "statement is not a single SELECT or WITH");
    }
}

#[test]
fn gate_does_not_reject_identifiers_containing_banned_substrings() {
    for sql in [
        "SELECT created_at, updated_at, deleted_at, domain, callback FROM public.orders",
        "SELECT 'it''s a DELETE' FROM public.orders",
    ] {
        gate(sql).unwrap_or_else(|err| panic!("gate({sql:?}) failed: {err}"));
    }
}

fn analytics_doc() -> Document {
    let mut tables = BTreeMap::new();
    tables.insert(
        "public.orders".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec![
                    "id".into(),
                    "customer_id".into(),
                    "amount".into(),
                    "region".into(),
                    "status".into(),
                    "created_at".into(),
                ],
                deny: vec!["internal_cost".into(), "margin".into()],
            },
            values: RawValues {
                allow: vec![RawPredicate {
                    field: "region".into(),
                    op: "in".into(),
                    value: json!(["US", "EU"]),
                }],
                deny: vec![RawPredicate {
                    field: "status".into(),
                    op: "in".into(),
                    value: json!(["deleted", "draft"]),
                }],
            },
        },
    );
    tables.insert(
        "public.customers".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec!["id".into(), "name".into(), "region".into()],
                deny: vec!["ssn".into(), "date_of_birth".into()],
            },
            values: RawValues::default(),
        },
    );
    tables.insert(
        "public.employees".into(),
        RawTable {
            effect: "deny".into(),
            ..RawTable::default()
        },
    );
    compile(
        "analytics",
        Raw {
            default: Some("deny".into()),
            tables,
            ..Raw::default()
        },
    )
    .expect("analytics policy compiles")
}

#[test]
fn rules_form_compiles_identically_to_tables_form() {
    let rules_doc = compile(
        "analytics",
        Raw {
            default: Some("deny".into()),
            rules: vec![
                RawRule {
                    id: Some("orders.allow".into()),
                    effect: "allow".into(),
                    table: "public.orders".into(),
                    fields: vec![
                        "id".into(),
                        "amount".into(),
                        "region".into(),
                        "status".into(),
                    ],
                    values: Vec::new(),
                },
                RawRule {
                    id: Some("orders.hide-cost".into()),
                    effect: "deny".into(),
                    table: "public.orders".into(),
                    fields: vec!["internal_cost".into()],
                    values: Vec::new(),
                },
                RawRule {
                    id: Some("orders.us-eu".into()),
                    effect: "allow".into(),
                    table: "public.orders".into(),
                    fields: Vec::new(),
                    values: vec![RawPredicate {
                        field: "region".into(),
                        op: "in".into(),
                        value: json!(["US", "EU"]),
                    }],
                },
                RawRule {
                    id: Some("employees.block".into()),
                    effect: "deny".into(),
                    table: "public.employees".into(),
                    fields: Vec::new(),
                    values: Vec::new(),
                },
            ],
            ..Raw::default()
        },
    )
    .expect("rules form compiles");

    let mut tables = BTreeMap::new();
    tables.insert(
        "public.orders".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec![
                    "id".into(),
                    "amount".into(),
                    "region".into(),
                    "status".into(),
                ],
                deny: vec!["internal_cost".into()],
            },
            values: RawValues {
                allow: vec![RawPredicate {
                    field: "region".into(),
                    op: "in".into(),
                    value: json!(["US", "EU"]),
                }],
                deny: Vec::new(),
            },
        },
    );
    tables.insert(
        "public.employees".into(),
        RawTable {
            effect: "deny".into(),
            ..RawTable::default()
        },
    );
    let tables_doc = compile(
        "analytics",
        Raw {
            default: Some("deny".into()),
            tables,
            ..Raw::default()
        },
    )
    .expect("tables form compiles");

    let allow_rules = decide(&Input {
        sql: "SELECT id FROM public.orders",
        args: &[],
        policy: &rules_doc,
        default_schema: "public",
    })
    .expect("rules form allows orders");
    let allow_tables = decide(&Input {
        sql: "SELECT id FROM public.orders",
        args: &[],
        policy: &tables_doc,
        default_schema: "public",
    })
    .expect("tables form allows orders");
    assert_eq!(allow_rules, allow_tables);

    let deny_field = decide(&Input {
        sql: "SELECT internal_cost FROM public.orders",
        args: &[],
        policy: &rules_doc,
        default_schema: "public",
    })
    .expect_err("rules form denies internal_cost");
    assert_eq!(deny_field.grain, Grain::Field);
    assert_eq!(
        deny_field.object.as_deref(),
        Some("public.orders.internal_cost")
    );
    assert_eq!(deny_field.rule.as_deref(), Some("orders.allow"));

    let deny_table = decide(&Input {
        sql: "SELECT id FROM public.employees",
        args: &[],
        policy: &rules_doc,
        default_schema: "public",
    })
    .expect_err("rules form denies employees");
    assert_eq!(deny_table.grain, Grain::Table);
    assert_eq!(deny_table.object.as_deref(), Some("public.employees"));
    assert_eq!(deny_table.rule.as_deref(), Some("employees.block"));
}

#[test]
fn schema_filter_answers_match_policy_rules_and_wildcards() {
    let doc = analytics_doc();
    assert!(doc.allows_table("public.orders"));
    assert!(!doc.allows_table("public.employees"));
    assert!(!doc.allows_table("public.secret"));
    assert!(doc.allows_field("public.customers", "name"));
    assert!(!doc.allows_field("public.customers", "ssn"));
    assert!(!doc.allows_field("public.employees", "id"));
    assert_eq!(
        doc.projected_fields("public.customers"),
        ProjectedFields::Columns(vec!["id".into(), "name".into(), "region".into()])
    );
    assert_eq!(
        doc.projected_fields("public.employees"),
        ProjectedFields::None
    );

    let mut tables = BTreeMap::new();
    tables.insert(
        "public.*".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec!["*".into()],
                deny: vec!["secret".into()],
            },
            values: RawValues::default(),
        },
    );
    tables.insert(
        "public.orders".into(),
        RawTable {
            effect: "allow".into(),
            fields: RawFields {
                allow: vec!["id".into(), "secret".into(), "amount".into()],
                deny: Vec::new(),
            },
            values: RawValues::default(),
        },
    );
    tables.insert(
        "public.employees".into(),
        RawTable {
            effect: "deny".into(),
            ..RawTable::default()
        },
    );
    let wild = compile(
        "wild",
        Raw {
            default: Some("deny".into()),
            tables,
            ..Raw::default()
        },
    )
    .expect("wildcard policy compiles");

    assert!(wild.allows_table("public.other"));
    assert!(!wild.allows_table("public.employees"));
    assert!(wild.allows_field("public.other", "anything"));
    assert!(!wild.allows_field("public.other", "secret"));
    assert!(!wild.allows_field("public.orders", "secret"));
    assert_eq!(wild.projected_fields("public.other"), ProjectedFields::Star);
    assert_eq!(
        wild.projected_fields("public.orders"),
        ProjectedFields::Columns(vec!["amount".into(), "id".into()])
    );
}

#[test]
fn warm_parser_parses_trivial_select() {
    warm_parser().expect("warm_parser succeeds");
}

#[test]
fn concurrent_decide_calls_across_threads_all_succeed() {
    let doc = Arc::new(analytics_doc());
    let handles: Vec<_> = (0..12)
        .map(|idx| {
            let doc = Arc::clone(&doc);
            thread::spawn(move || {
                for iter in 0..8 {
                    let caller_arg = json!(idx * 100 + iter);
                    let allowed = decide(&Input {
                        sql: "SELECT id, amount FROM public.orders WHERE id = $1",
                        args: std::slice::from_ref(&caller_arg),
                        policy: &doc,
                        default_schema: "public",
                    })
                    .expect("orders query must allow");
                    assert_eq!(allowed.args.len(), 3);
                    assert_eq!(allowed.args[0], caller_arg);
                    assert!(allowed.sql.contains("$2"));
                    assert!(allowed.sql.contains("$3"));

                    let denied = decide(&Input {
                        sql: "SELECT ssn FROM public.customers",
                        args: &[],
                        policy: &doc,
                        default_schema: "public",
                    })
                    .expect_err("ssn must deny");
                    assert_eq!(denied.grain, Grain::Field);
                }
            })
        })
        .collect();

    for handle in handles {
        handle.join().expect("worker thread must not panic");
    }
}

#[test]
fn caller_arguments_precede_rewritten_policy_parameters_across_operators() {
    let raw: Raw = serde_json::from_value(json!({
        "default": "deny",
        "tables": {
            "public.orders": {
                "effect": "allow",
                "fields": { "allow": ["id", "region", "deleted_at", "note"] },
                "values": {
                    "allow": [
                        { "field": "region", "op": "eq", "value": "US" },
                        { "field": "deleted_at", "op": "is_null" }
                    ],
                    "deny": [
                        { "field": "note", "op": "is_null" },
                        { "field": "region", "op": "ne", "value": "US" }
                    ]
                }
            }
        }
    }))
    .expect("raw policy deserializes");
    let doc = compile("ops", raw).expect("policy compiles");

    let args = [json!(10), json!(20)];
    let allowed = decide(&Input {
        sql: "SELECT id FROM public.orders WHERE id = $1 OR id = $2",
        args: &args,
        policy: &doc,
        default_schema: "public",
    })
    .expect("query allows");

    assert_eq!(
        allowed.args,
        vec![json!(10), json!(20), json!("US"), json!("US")]
    );
    assert!(
        allowed.sql.contains("id = $1 OR id = $2"),
        "got {}",
        allowed.sql
    );
    assert!(allowed.sql.contains("region = $3"), "got {}", allowed.sql);
    assert!(
        allowed.sql.contains("deleted_at IS NULL"),
        "got {}",
        allowed.sql
    );
    assert!(
        allowed.sql.contains("note IS NOT NULL"),
        "got {}",
        allowed.sql
    );
    assert!(allowed.sql.contains("region = $4"), "got {}", allowed.sql);
}

#[test]
fn rewrites_nested_subqueries_and_preserves_parameter_numbering() {
    let doc = analytics_doc();
    let args = [json!(99)];
    let allowed = decide(&Input {
        sql: "SELECT id FROM public.orders WHERE id = $1 AND customer_id IN (SELECT id FROM public.customers)",
        args: &args,
        policy: &doc,
        default_schema: "public",
    })
    .expect("nested subquery allows");

    assert_eq!(
        allowed.args,
        vec![json!(99), json!(["US", "EU"]), json!(["deleted", "draft"])]
    );
    assert!(
        allowed
            .sql
            .contains("SELECT id, name, region FROM public.customers"),
        "inner subquery must also be wrapped: {}",
        allowed.sql
    );
    assert!(allowed.sql.contains("ANY($2)"), "got {}", allowed.sql);
    assert!(allowed.sql.contains("ANY($3)"), "got {}", allowed.sql);
}

/// Each statement hides a second statement or a write from one dialect's reading of literals
/// and comments, while another dialect (MySQL, BigQuery) runs it. The gate is the only check
/// on such warehouses, so every one is refused.
#[test]
fn a_statement_hidden_by_another_dialects_lexing_is_refused() {
    for sql in [
        // MySQL comments do not nest: the first */ ends the comment.
        "SELECT 1 /* /* */ ; DELETE FROM t; /* */",
        "WITH c AS (SELECT 1 /* /* */ ) DELETE FROM t /* */",
        // A backslash escapes a quote in MySQL and BigQuery strings.
        "SELECT '\\'' ; DELETE FROM t; -- '",
        "WITH c AS (SELECT '\\'' ) DELETE FROM t WHERE '' = ''",
        "WITH c AS (SELECT \"\\\"\" ) DELETE FROM t WHERE \"\" = \"\"",
        // # starts a comment in MySQL, so the quote after it opens nothing.
        "WITH c AS (SELECT 1 # '\n) DELETE FROM t WHERE 1 -- '",
        // MySQL runs what a /*! */ comment holds.
        "WITH c AS (SELECT 1) /*! DELETE FROM t */",
        "WITH c AS (SELECT 1) /*!80000 DELETE FROM t */",
        "WITH c AS (SELECT 1) /*M! DELETE FROM t */",
        // A ; inside a literal still ends a statement in a dialect that reads the literal
        // differently (a BigQuery triple-quoted string).
        "SELECT '''a'b'''; DELETE FROM t; SELECT ''",
        "SELECT 'a;b'",
        "SELECT * FROM t WHERE note = 'a; b'",
        // PostgreSQL and SQL Server end a string at the quote after a backslash.
        "WITH c AS (SELECT '\\' ) DELETE FROM t -- '",
        // A quote inside a dollar literal (PostgreSQL, Snowflake) opens nothing.
        "WITH c AS (SELECT $$ ' $$ ) DELETE FROM t -- '",
        "WITH c AS (SELECT $q$ ' $q$ ) DELETE FROM t -- '",
        // One minus sign is an operator, not a comment; one slash is not one either.
        "WITH c AS (SELECT 1 - 1) DELETE FROM t",
        "WITH c AS (SELECT 4 / 2) DELETE FROM t",
        "WITH c AS (SELECT 2 * 3) DELETE FROM t",
        // MySQL reads the keyword after the first */ as code.
        "SELECT 1 /* outer /* inner */ DROP TABLE t */",
        // MySQL has no dollar quotes.
        "SELECT $$ DELETE FROM t $$",
        "SELECT $tag$; DROP TABLE t; $tag$ FROM public.orders",
    ] {
        let err = gate(sql).expect_err(&format!("gate({sql:?}) should fail"));
        assert_eq!(err.grain.as_str(), "forbidden_statement", "{sql:?}");
    }
}

/// What both readings agree is a literal or a comment still passes.
#[test]
fn literals_and_comments_every_dialect_agrees_on_pass_the_gate() {
    for sql in [
        "SELECT 'it''s' AS x",
        "SELECT 'a\\b' AS x",
        "SELECT `order` FROM t",
        "SELECT $$x$$ AS x",
        "SELECT 'a#b' AS x -- DELETE in a comment",
        "SELECT 1 /* DELETE */ AS x",
        "SELECT 1 /*+ hint */ AS x",
        "SELECT status FROM t WHERE status = 'deleted';",
        "  SELECT 1;  \n",
    ] {
        gate(sql).unwrap_or_else(|err| panic!("gate({sql:?}) failed: {err}"));
    }
}

#[test]
fn a_denial_shows_its_message_and_its_grain_shows_its_wire_name() {
    let err = gate("DELETE FROM t").expect_err("a write is refused");
    assert_eq!(err.to_string(), "statement is not a single SELECT or WITH");
    assert_eq!(Grain::Field.to_string(), "field");
    assert_eq!(Grain::ForbiddenStatement.to_string(), "forbidden_statement");
}

#[test]
fn a_missing_or_unknown_effect_is_named_in_the_load_error() {
    for (effect, want) in [
        ("", "effect is required"),
        ("maybe", "effect \"maybe\" is invalid"),
    ] {
        let raw: Raw = serde_json::from_value(json!({
            "default": "deny",
            "tables": { "public.t": { "effect": effect } }
        }))
        .unwrap();
        let err = compile("p", raw).expect_err("the effect does not load");
        assert!(err.to_string().contains(want), "{err}");
    }
}

/// A `*` where it would be read as a name, and so protect or grant nothing, is refused.
#[test]
fn a_star_inside_a_name_is_refused() {
    let load = |table: &str, fields: RawFields| {
        let mut tables = BTreeMap::new();
        tables.insert(
            table.to_owned(),
            RawTable {
                effect: "allow".into(),
                fields,
                values: RawValues::default(),
            },
        );
        compile(
            "p",
            Raw {
                default: Some("deny".into()),
                tables,
                ..Raw::default()
            },
        )
    };
    let fields = |allow: &[&str], deny: &[&str]| RawFields {
        allow: allow.iter().map(|f| (*f).to_owned()).collect(),
        deny: deny.iter().map(|f| (*f).to_owned()).collect(),
    };

    for (table, given) in [
        ("public.orders", fields(&["*"], &["*"])),
        ("public.orders", fields(&["*"], &["secret_*"])),
        ("public.orders", fields(&["amount*"], &[])),
        ("public.cust*", fields(&["*"], &[])),
        ("pub*.orders", fields(&["*"], &[])),
    ] {
        assert!(load(table, given).is_err(), "{table} should be refused");
    }
    for table in ["public.orders", "public.*", "*.*"] {
        assert!(load(table, fields(&["*"], &["secret"])).is_ok(), "{table}");
    }
}
