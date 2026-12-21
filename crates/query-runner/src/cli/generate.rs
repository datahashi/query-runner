//! Writing a configuration draft from a warehouse's tables. Nothing is readable until the
//! operator switches a table on.

use std::collections::BTreeMap;

use crate::config::Engine;
use crate::schema::Catalog;

use super::edit::quoted;

/// Parts of a column name that suggest it says something about a person, or is a secret.
const SENSITIVE: [&str; 17] = [
    "account_number",
    "address",
    "birth",
    "card",
    "cvv",
    "dob",
    "email",
    "iban",
    "ip_address",
    "passport",
    "password",
    "passwd",
    "phone",
    "salary",
    "secret",
    "ssn",
    "token",
];

fn is_sensitive(column: &str) -> bool {
    let column = column.to_ascii_lowercase();
    SENSITIVE.iter().any(|part| column.contains(part))
}

/// A name a policy can hold: `*` and `.` would read as something else.
fn nameable(name: &str) -> bool {
    !name.is_empty() && !name.contains(['*', '.'])
}

/// A YAML scalar: plain names as they are, anything else quoted.
fn scalar(value: &str) -> String {
    let plain = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
        && value.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && !matches!(
            value.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off"
        );
    if plain {
        value.to_owned()
    } else {
        quoted(value)
    }
}

/// The body of one policy, indented under its name. `chosen` tables are switched on.
pub(super) fn policy_body(engine: &str, catalog: &Catalog, chosen: &[String]) -> String {
    let mut out = String::from("default: deny\n");
    if !engine.parse::<Engine>().is_ok_and(Engine::has_table_rules) {
        out.push_str(&format!(
            "# Only postgresql has table and column rules. For {engine}, the line below opens every\n\
             # table the database user can read. Remove the `#` if that is what you mean.\n\
             # allow_unpoliced_backends: true\n"
        ));
        return out;
    }
    let mut tables: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for column in &catalog.columns {
        if nameable(&column.schema) && nameable(&column.table) && nameable(&column.name) {
            tables
                .entry(format!("{}.{}", column.schema, column.table))
                .or_default()
                .push(&column.name);
        }
    }
    let known = |table: &String| {
        catalog
            .tables
            .iter()
            .any(|t| format!("{}.{}", t.schema, t.name) == *table)
    };
    tables.retain(|table, _| known(table));
    out.push_str("# Remove the `#` from each table you want readable.\ntables:\n");
    for (table, columns) in &tables {
        let (withheld, allowed): (Vec<&str>, Vec<&str>) =
            columns.iter().copied().partition(|c| is_sensitive(c));
        let allowed: Vec<String> = allowed.iter().map(|c| scalar(c)).collect();
        let mut lines = vec![
            format!("{}:", scalar(table)),
            "  effect: allow".to_owned(),
            "  fields:".to_owned(),
            format!("    allow: [{}]", allowed.join(", ")),
        ];
        if !withheld.is_empty() {
            lines.push(format!(
                "    # left out, the name suggests personal or secret data: {}",
                withheld.join(", ")
            ));
        }
        // WHY: an allow list left empty reads as every column.
        let on = chosen.contains(table) && !allowed.is_empty();
        for line in lines {
            let mark = if on { "  " } else { "  # " };
            out.push_str(&format!("{mark}{line}\n"));
        }
    }
    out
}

/// The chosen tables that the warehouse does not hold.
pub(super) fn missing<'a>(catalog: &Catalog, chosen: &'a [String]) -> Vec<&'a str> {
    chosen
        .iter()
        .filter(|table| {
            !catalog
                .tables
                .iter()
                .any(|t| format!("{}.{}", t.schema, t.name) == **table)
        })
        .map(String::as_str)
        .collect()
}

/// What `init` needs besides the tables.
pub(super) struct Draft<'a> {
    pub(super) engine: &'a str,
    pub(super) source: &'a str,
    pub(super) dsn_env: &'a str,
    pub(super) schemas: &'a [String],
    pub(super) key_id: &'a str,
    pub(super) key_sha256: &'a str,
    pub(super) policy: &'a str,
    pub(super) tables: &'a [String],
}

/// A whole `config.yaml`.
pub(super) fn config_file(draft: &Draft<'_>, catalog: &Catalog) -> String {
    let body: String = policy_body(draft.engine, catalog, draft.tables)
        .lines()
        .map(|line| format!("    {line}\n"))
        .collect();
    let schemas: Vec<String> = draft.schemas.iter().map(|s| scalar(s)).collect();
    format!(
        "# Written by `query-runner init`. Read it before you run it.\n\
         listen: \":8443\"\n\
         \n\
         warehouses:\n\
         \x20 {source}:\n\
         \x20   engine: {engine}\n\
         \x20   dsn_env: {dsn_env}\n\
         \x20   schemas: [{schemas}]\n\
         \n\
         keys:\n\
         \x20 - id: {key_id}\n\
         \x20   sha256: {sha256}\n\
         \x20   policy: {policy}\n\
         \x20   sources: [{source}]\n\
         \n\
         policies:\n\
         \x20 {policy}:\n\
         {body}",
        source = scalar(draft.source),
        engine = scalar(draft.engine),
        dsn_env = scalar(draft.dsn_env),
        schemas = schemas.join(", "),
        key_id = scalar(draft.key_id),
        sha256 = quoted(draft.key_sha256),
        policy = scalar(draft.policy),
    )
}

#[cfg(test)]
mod tests {
    use super::{Draft, config_file};
    use crate::config;
    use crate::schema::{Catalog, Column, Table};

    fn catalog() -> Catalog {
        let column = |name: &str| Column {
            schema: "public".to_owned(),
            table: "orders".to_owned(),
            name: name.to_owned(),
            type_name: "text".to_owned(),
            nullable: true,
        };
        Catalog {
            tables: vec![Table {
                schema: "public".to_owned(),
                name: "orders".to_owned(),
                error: None,
            }],
            columns: vec![column("id"), column("Customer_Email"), column("on")],
            errors: std::collections::BTreeMap::new(),
        }
    }

    fn loaded(chosen: &[String]) -> (String, config::Snapshot) {
        let schemas = ["public".to_owned()];
        let text = config_file(
            &Draft {
                engine: "postgresql",
                source: "warehouse_main",
                dsn_env: "DSN",
                schemas: &schemas,
                key_id: "hashi",
                key_sha256: &"a".repeat(64),
                policy: "analytics",
                tables: chosen,
            },
            &catalog(),
        );
        let dir = std::env::temp_dir().join(format!(
            "query-runner-draft-{}-{}",
            std::process::id(),
            chosen.len()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.yaml"), &text).unwrap();
        let snapshot = config::load(&dir, |name| {
            (name == "DSN").then(|| "postgres://u@h/d".to_owned())
        });
        std::fs::remove_dir_all(&dir).unwrap();
        (text, snapshot.unwrap())
    }

    #[test]
    fn a_draft_loads_and_opens_nothing_until_a_table_is_switched_on() {
        let (text, snapshot) = loaded(&[]);
        assert!(text.contains("# public.orders:"), "{text}");
        let policy = &snapshot.policies["analytics"];
        assert!(!format!("{policy:?}").contains("orders"), "{text}");
    }

    #[test]
    fn a_chosen_table_lists_its_columns_and_leaves_the_sensitive_ones_out() {
        let (text, snapshot) = loaded(&["public.orders".to_owned()]);
        assert!(text.contains("allow: [id, \"on\"]"), "{text}");
        assert!(
            text.contains("left out") && text.contains("Customer_Email"),
            "{text}"
        );
        assert!(
            format!("{:?}", snapshot.policies["analytics"]).contains("orders"),
            "{text}"
        );
    }
}
