//! The files `apply` and `delete` read: YAML documents, each with a `kind` and a `name`.
//! The rest of a document is what the runner keeps in `<kind>/<name>.yaml`.

use serde::Deserialize;
use serde_yaml_ng::{Mapping, Value};

use crate::config;
use crate::policy;

use super::edit::{Kind, check_name};
use super::{CliError, fail};

/// One thing to write or delete.
#[derive(Debug)]
pub(super) struct Object {
    pub kind: Kind,
    pub name: String,
    /// The text of its file.
    pub body: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Source {
    #[serde(default)]
    engine: Option<String>,
    dsn_env: String,
    #[serde(default)]
    schemas: Vec<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    memory_limit: Option<String>,
    #[serde(default)]
    threads: Option<i64>,
    #[serde(default)]
    egress: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    sha256: String,
    policy: String,
    sources: Vec<String>,
}

fn take(fields: &mut Mapping, name: &str) -> Option<String> {
    fields
        .remove(name)
        .and_then(|value| value.as_str().map(str::to_owned))
}

fn text(fields: &Mapping) -> Result<String, CliError> {
    serde_yaml_ng::to_string(fields).map_err(fail)
}

fn object(mut fields: Mapping) -> Result<Object, CliError> {
    let kind = take(&mut fields, "kind").ok_or_else(|| fail("a document has no `kind`"))?;
    let kind = match kind.as_str() {
        "Source" => Kind::Source,
        "Key" => Kind::Key,
        "Policy" => Kind::Policy,
        other => return Err(fail(format!("kind {other}: use Source, Key or Policy"))),
    };
    let name = take(&mut fields, "name")
        .ok_or_else(|| fail(format!("a {} has no `name`", kind.noun())))?;
    check_name(&name)?;
    let bad = |err: serde_yaml_ng::Error| fail(format!("{} {name}: {err}", kind.noun()));
    let body = match kind {
        Kind::Source => {
            fields
                .entry(Value::from("engine"))
                .or_insert_with(|| Value::from("postgresql"));
            Source::deserialize(Value::Mapping(fields.clone())).map_err(bad)?;
            text(&fields)?
        }
        Kind::Key => {
            let mut key = Key::deserialize(Value::Mapping(fields.clone())).map_err(bad)?;
            config::parse_sha256(&key.sha256)
                .map_err(|why| fail(format!("key {name}: sha256: {why}")))?;
            // WHY: a key reaches what it says it reaches; every warehouse has to be asked for.
            if key.sources.is_empty() {
                return Err(fail(format!(
                    "key {name}: list its sources, or [\"*\"] for every source"
                )));
            }
            if key.sources == ["*"] {
                key.sources.clear();
                fields.remove("sources");
            }
            if key.policy.is_empty() {
                return Err(fail(format!("key {name}: name its policy")));
            }
            text(&fields)?
        }
        Kind::Policy => {
            fields
                .entry(Value::from("default"))
                .or_insert_with(|| Value::from("deny"));
            policy::Raw::deserialize(Value::Mapping(fields.clone())).map_err(bad)?;
            text(&fields)?
        }
    };
    Ok(Object { kind, name, body })
}

/// Every object in `text`, in the order written. Empty documents are skipped.
pub(super) fn parse(text: &str) -> Result<Vec<Object>, CliError> {
    let mut objects: Vec<Object> = Vec::new();
    for document in serde_yaml_ng::Deserializer::from_str(text) {
        let fields = match Value::deserialize(document).map_err(fail)? {
            Value::Null => continue,
            Value::Mapping(fields) => fields,
            _ => return Err(fail("a document is not a mapping with `kind` and `name`")),
        };
        let next = object(fields)?;
        if objects
            .iter()
            .any(|o| o.kind == next.kind && o.name == next.name)
        {
            return Err(fail(format!(
                "{} {} is written twice",
                next.kind.noun(),
                next.name
            )));
        }
        objects.push(next);
    }
    if objects.is_empty() {
        return Err(fail("there is nothing to apply"));
    }
    Ok(objects)
}
