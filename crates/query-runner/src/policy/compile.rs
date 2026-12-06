//! Access policy compilation from raw decoded structs into a table-indexed document,
//! plus schema-filter queries over the compiled document.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::Deserialize;
use serde_json::Value;

/// Whether a table or rule allows or denies access.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Allow,
    Deny,
}

impl FromStr for Effect {
    type Err = EffectParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(Self::Allow),
            "deny" => Ok(Self::Deny),
            "" => Err(EffectParseError::Missing),
            other => Err(EffectParseError::Invalid(other.to_owned())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectParseError {
    Missing,
    Invalid(String),
}

impl fmt::Display for EffectParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("effect is required"),
            Self::Invalid(s) => write!(f, "effect {s:?} is invalid"),
        }
    }
}

/// Supported value predicate operators in access policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueOp {
    Eq,
    Ne,
    In,
    NotIn,
    IsNull,
    IsNotNull,
}

impl ValueOp {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "eq",
            Self::Ne => "ne",
            Self::In => "in",
            Self::NotIn => "not_in",
            Self::IsNull => "is_null",
            Self::IsNotNull => "is_not_null",
        }
    }
}

impl fmt::Display for ValueOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A compiled value constraint from a policy document.
#[derive(Debug, Clone, PartialEq)]
pub struct Predicate {
    pub field: String,
    pub op: ValueOp,
    pub value: Value,
}

/// Columns projected by an inner value-constraint wrapper for a table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectedFields {
    /// Table has no covering allow rule.
    None,
    /// Table allows `*`; inner wrapper uses `SELECT *`.
    Star,
    /// Table allows an explicit column set (already minus denied fields, sorted).
    Columns(Vec<String>),
}

/// Raw decoded policy document (either `tables:` form or `rules:` form).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Raw {
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub tables: BTreeMap<String, RawTable>,
    #[serde(default)]
    pub rules: Vec<RawRule>,
    #[serde(default)]
    pub allow_unpoliced_backends: bool,
    #[serde(default)]
    pub functions: RawFunctions,
}

/// Optional function allowlist. An empty `allow` list means no allowlist.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFunctions {
    #[serde(default)]
    pub allow: Vec<String>,
}

/// Raw table specification under `tables:`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawTable {
    #[serde(default)]
    pub effect: String,
    #[serde(default)]
    pub fields: RawFields,
    #[serde(default)]
    pub values: RawValues,
}

/// Raw allowed and denied field lists for a table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawFields {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

/// Raw allowed and denied value predicate lists for a table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawValues {
    #[serde(default)]
    pub allow: Vec<RawPredicate>,
    #[serde(default)]
    pub deny: Vec<RawPredicate>,
}

/// Raw value predicate decoded from policy config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawPredicate {
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub op: String,
    #[serde(default)]
    pub value: Value,
}

/// Raw rule entry under `rules:`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawRule {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub effect: String,
    #[serde(default)]
    pub table: String,
    #[serde(default)]
    pub fields: Vec<String>,
    #[serde(default)]
    pub values: Vec<RawPredicate>,
}

/// Error returned when a raw policy fails load-time validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    EmptyName,
    MissingDefault { policy: String },
    InvalidDefault { policy: String, default: String },
    MixedForms { policy: String },
    EmptyFunctionName { policy: String },
    PolicyRule { policy: String, detail: String },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyName => f.write_str("policy name is empty"),
            Self::MissingDefault { policy } => {
                write!(f, "policy {policy:?}: default must be written as deny")
            }
            Self::InvalidDefault { policy, default } => write!(
                f,
                "policy {policy:?}: default {default:?} is a load error; only deny is allowed"
            ),
            Self::MixedForms { policy } => {
                write!(f, "policy {policy:?}: do not mix tables: and rules:")
            }
            Self::EmptyFunctionName { policy } => {
                write!(f, "policy {policy:?}: functions.allow has an empty name")
            }
            Self::PolicyRule { policy, detail } => write!(f, "policy {policy:?}: {detail}"),
        }
    }
}

impl std::error::Error for CompileError {}

/// Compiled access policy indexed by physical table name and wildcards.
#[derive(Debug, Clone)]
pub struct Document {
    name: String,
    exact: BTreeMap<String, TableRule>,
    schema_wildcard: BTreeMap<String, TableRule>,
    any: Option<TableRule>,
    allow_unpoliced: bool,
    function_allow: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub(crate) struct TableRule {
    pub(crate) effect: Effect,
    pub(crate) star_allow: bool,
    pub(crate) fields_allow: BTreeSet<String>,
    pub(crate) fields_deny: BTreeSet<String>,
    pub(crate) values_allow: Vec<Predicate>,
    pub(crate) values_deny: Vec<Predicate>,
    pub(crate) id: String,
}

/// Validates a raw policy and compiles it into a table-centric [`Document`].
pub fn compile(name: &str, raw: Raw) -> Result<Document, CompileError> {
    if name.is_empty() {
        return Err(CompileError::EmptyName);
    }
    let default_effect = raw.default.as_deref().unwrap_or("");
    if default_effect.is_empty() {
        return Err(CompileError::MissingDefault {
            policy: name.to_owned(),
        });
    }
    if default_effect != "deny" {
        return Err(CompileError::InvalidDefault {
            policy: name.to_owned(),
            default: default_effect.to_owned(),
        });
    }
    if !raw.tables.is_empty() && !raw.rules.is_empty() {
        return Err(CompileError::MixedForms {
            policy: name.to_owned(),
        });
    }

    let function_allow = if raw.functions.allow.is_empty() {
        None
    } else {
        let mut set = BTreeSet::new();
        for entry in raw.functions.allow {
            let normalized = entry.trim().to_lowercase();
            if normalized.is_empty() {
                return Err(CompileError::EmptyFunctionName {
                    policy: name.to_owned(),
                });
            }
            set.insert(normalized);
        }
        Some(set)
    };

    let mut doc = Document {
        name: name.to_owned(),
        exact: BTreeMap::new(),
        schema_wildcard: BTreeMap::new(),
        any: None,
        allow_unpoliced: raw.allow_unpoliced_backends,
        function_allow,
    };

    if !raw.rules.is_empty() {
        compile_rules(&mut doc, raw.rules).map_err(|detail| CompileError::PolicyRule {
            policy: name.to_owned(),
            detail,
        })?;
        return Ok(doc);
    }

    for (table, spec) in raw.tables {
        compile_table(&mut doc, &table, spec).map_err(|detail| CompileError::PolicyRule {
            policy: name.to_owned(),
            detail,
        })?;
    }
    Ok(doc)
}

impl Document {
    /// Policy name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether this policy opts in to unpoliced non-Postgres backends.
    pub fn allow_unpoliced(&self) -> bool {
        self.allow_unpoliced
    }

    /// Whether an explicit function allowlist is active on this policy.
    pub fn has_function_allowlist(&self) -> bool {
        self.function_allow.is_some()
    }

    /// Reports whether `name` (lower-case, bare or schema-qualified) appears in the
    /// configured function allowlist, or `true` when no allowlist is set.
    pub fn allows_listed_function(&self, name: &str) -> bool {
        let Some(allow) = &self.function_allow else {
            return true;
        };
        if allow.contains(name) {
            return true;
        }
        if let Some((_, bare)) = name.rsplit_once('.') {
            return allow.contains(bare);
        }
        false
    }

    /// Reports whether a physical `schema.table` may appear on `/v1/schema`.
    pub fn allows_table(&self, qualified: &str) -> bool {
        let (deny, allow) = self.match_rules(qualified);
        deny.is_none() && allow.is_some()
    }

    /// Reports whether a physical column on `schema.table` may appear on `/v1/schema`.
    pub fn allows_field(&self, qualified: &str, column: &str) -> bool {
        if !self.allows_table(qualified) {
            return false;
        }
        if self.field_deny_rule(qualified, column).is_some() {
            return false;
        }
        let Some(allow) = self.covering_allow(qualified) else {
            return false;
        };
        allow.star_allow || allow.fields_allow.contains(column)
    }

    /// Returns the inner-SELECT projection list for wrapping `qualified`.
    pub fn projected_fields(&self, qualified: &str) -> ProjectedFields {
        let Some(allow) = self.covering_allow(qualified) else {
            return ProjectedFields::None;
        };
        if allow.star_allow {
            return ProjectedFields::Star;
        }
        let names = allow
            .fields_allow
            .iter()
            .filter(|field| self.field_deny_rule(qualified, field).is_none())
            .cloned()
            .collect();
        ProjectedFields::Columns(names)
    }

    pub(crate) fn candidates(&self, qualified: &str) -> [Option<&TableRule>; 3] {
        [
            self.exact.get(qualified),
            self.schema_wildcard.get(schema_of(qualified)),
            self.any.as_ref(),
        ]
    }

    pub(crate) fn match_rules(&self, qualified: &str) -> (Option<&TableRule>, Option<&TableRule>) {
        let mut deny = None;
        let mut allow = None;
        for rule in self.candidates(qualified).into_iter().flatten() {
            match rule.effect {
                Effect::Deny if deny.is_none() => deny = Some(rule),
                Effect::Allow if allow.is_none() => allow = Some(rule),
                _ => {}
            }
        }
        (deny, allow)
    }

    pub(crate) fn covering_allow(&self, qualified: &str) -> Option<&TableRule> {
        self.match_rules(qualified).1
    }

    pub(crate) fn field_deny_rule(&self, qualified: &str, column: &str) -> Option<&TableRule> {
        self.candidates(qualified)
            .into_iter()
            .flatten()
            .find(|rule| rule.fields_deny.contains(column))
    }

    pub(crate) fn first_denied_field(&self, qualified: &str) -> Option<(&str, &TableRule)> {
        let mut best: Option<(&str, &TableRule)> = None;
        for rule in self.candidates(qualified).into_iter().flatten() {
            for col in &rule.fields_deny {
                if best.is_none_or(|(min_col, _)| col.as_str() < min_col) {
                    best = Some((col.as_str(), rule));
                }
            }
        }
        best
    }
}

fn compile_table(doc: &mut Document, table: &str, spec: RawTable) -> Result<(), String> {
    let target = split_table(table)?;
    let effect = spec
        .effect
        .parse::<Effect>()
        .map_err(|err| format!("table {table}: {err}"))?;
    let rule = build_table_rule(
        table,
        effect,
        spec.fields,
        spec.values.allow,
        spec.values.deny,
    )
    .map_err(|err| format!("table {table}: {err}"))?;
    put_rule(doc, target, rule)
}

struct RuleAccumulator {
    effect: Option<Effect>,
    star_allow: bool,
    fields_allow: BTreeSet<String>,
    fields_deny: BTreeSet<String>,
    values_allow: Vec<Predicate>,
    values_deny: Vec<Predicate>,
    id: String,
    saw_allow: bool,
}

fn compile_rules(doc: &mut Document, rules: Vec<RawRule>) -> Result<(), String> {
    let mut merged: BTreeMap<String, RuleAccumulator> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();

    for (index, raw_rule) in rules.into_iter().enumerate() {
        if raw_rule.table.is_empty() {
            return Err(format!("rule {index}: table is required"));
        }
        let raw_id = raw_rule.id.as_deref().unwrap_or("");
        let effect = raw_rule
            .effect
            .parse::<Effect>()
            .map_err(|err| format!("rule {raw_id:?}: {err}"))?;
        let id = if raw_id.is_empty() {
            raw_rule.table.clone()
        } else {
            raw_id.to_owned()
        };
        if raw_rule.fields.iter().any(String::is_empty) {
            return Err(format!("rule {id:?}: empty field name"));
        }

        let accumulator = merged.entry(raw_rule.table.clone()).or_insert_with(|| {
            order.push(raw_rule.table.clone());
            RuleAccumulator {
                effect: None,
                star_allow: false,
                fields_allow: BTreeSet::new(),
                fields_deny: BTreeSet::new(),
                values_allow: Vec::new(),
                values_deny: Vec::new(),
                id: id.clone(),
                saw_allow: false,
            }
        });

        match effect {
            Effect::Deny => {
                if raw_rule.fields.is_empty() && raw_rule.values.is_empty() {
                    accumulator.effect = Some(Effect::Deny);
                    accumulator.id = id;
                    continue;
                }
                check_denied_fields(&raw_rule.fields)
                    .map_err(|err| format!("rule {id:?}: {err}"))?;
                for field in raw_rule.fields {
                    accumulator.fields_deny.insert(field);
                }
                if !raw_rule.values.is_empty() {
                    let predicates = compile_predicates(raw_rule.values)
                        .map_err(|err| format!("rule {id:?}: {err}"))?;
                    accumulator.values_deny.extend(predicates);
                }
            }
            Effect::Allow => {
                accumulator.saw_allow = true;
                if accumulator.effect != Some(Effect::Deny) {
                    accumulator.effect = Some(Effect::Allow);
                }
                if raw_rule.fields.is_empty() && raw_rule.values.is_empty() {
                    accumulator.star_allow = true;
                }
                check_allowed_fields(&raw_rule.fields)
                    .map_err(|err| format!("rule {id:?}: {err}"))?;
                if !raw_rule.fields.is_empty() {
                    if raw_rule.fields.iter().any(|field| field == "*") {
                        accumulator.star_allow = true;
                    } else {
                        for field in raw_rule.fields {
                            accumulator.fields_allow.insert(field);
                        }
                    }
                }
                if !raw_rule.values.is_empty() {
                    let predicates = compile_predicates(raw_rule.values)
                        .map_err(|err| format!("rule {id:?}: {err}"))?;
                    accumulator.values_allow.extend(predicates);
                }
            }
        }
    }

    for table in order {
        let Some(accumulator) = merged.remove(&table) else {
            continue;
        };
        let effect = accumulator.effect.unwrap_or(if accumulator.saw_allow {
            Effect::Allow
        } else {
            Effect::Deny
        });
        // WHY: a bare allow rule already set star_allow above, so a merged allow needs no
        // second "nothing else means all columns" pass.
        let rule = TableRule {
            effect,
            star_allow: accumulator.star_allow,
            fields_allow: accumulator.fields_allow,
            fields_deny: accumulator.fields_deny,
            values_allow: accumulator.values_allow,
            values_deny: accumulator.values_deny,
            id: accumulator.id,
        };
        validate_rule(&table, &rule)?;
        let target = split_table(&table)?;
        put_rule(doc, target, rule)?;
    }

    Ok(())
}

fn build_table_rule(
    id: &str,
    effect: Effect,
    fields: RawFields,
    allow: Vec<RawPredicate>,
    deny: Vec<RawPredicate>,
) -> Result<TableRule, String> {
    let mut star_allow = false;
    let mut fields_allow = BTreeSet::new();
    let mut fields_deny = BTreeSet::new();

    if fields
        .allow
        .iter()
        .chain(&fields.deny)
        .any(String::is_empty)
    {
        return Err("empty field name".into());
    }
    check_allowed_fields(&fields.allow)?;
    check_denied_fields(&fields.deny)?;
    if fields.allow.iter().any(|field| field == "*") {
        star_allow = true;
    } else {
        fields_allow.extend(fields.allow);
    }
    fields_deny.extend(fields.deny);

    if effect == Effect::Allow
        && !star_allow
        && fields_allow.is_empty()
        && allow.is_empty()
        && deny.is_empty()
        && fields_deny.is_empty()
    {
        star_allow = true;
    }

    let values_allow = compile_predicates(allow)?;
    let values_deny = compile_predicates(deny)?;
    let rule = TableRule {
        effect,
        star_allow,
        fields_allow,
        fields_deny,
        values_allow,
        values_deny,
        id: id.to_owned(),
    };
    validate_rule(id, &rule)?;
    Ok(rule)
}

/// `*` alone allows every column; it is no part of a name.
fn check_allowed_fields(fields: &[String]) -> Result<(), String> {
    match fields.iter().find(|f| f.as_str() != "*" && f.contains('*')) {
        Some(field) => Err(format!("field {field:?}: * stands alone, as [\"*\"]")),
        None => Ok(()),
    }
}

/// A deny names columns one by one: `*` there would read as a column of that name and deny
/// nothing.
fn check_denied_fields(fields: &[String]) -> Result<(), String> {
    match fields.iter().find(|f| f.contains('*')) {
        Some(field) => Err(format!(
            "denied field {field:?}: name each column, or deny the table with effect: deny"
        )),
        None => Ok(()),
    }
}

fn validate_rule(table: &str, rule: &TableRule) -> Result<(), String> {
    if rule.star_allow {
        return Ok(());
    }
    for pred in rule.values_allow.iter().chain(&rule.values_deny) {
        if !rule.fields_allow.contains(&pred.field) {
            return Err(format!(
                "values field {:?} is not in fields.allow of {table}",
                pred.field
            ));
        }
    }
    Ok(())
}

fn compile_predicates(raw: Vec<RawPredicate>) -> Result<Vec<Predicate>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for pred in raw {
        if pred.field.is_empty() {
            return Err("value predicate missing field".into());
        }
        if pred.field.contains('*') {
            return Err(format!(
                "value predicate field {:?} cannot use *",
                pred.field
            ));
        }
        let op = match pred.op.as_str() {
            "eq" => ValueOp::Eq,
            "ne" => ValueOp::Ne,
            "in" => ValueOp::In,
            "not_in" => ValueOp::NotIn,
            "is_null" => ValueOp::IsNull,
            "is_not_null" => ValueOp::IsNotNull,
            "" => return Err(format!("value predicate on {:?} missing op", pred.field)),
            other => {
                return Err(format!("unsupported value op {other:?} on {}", pred.field));
            }
        };
        if matches!(op, ValueOp::In | ValueOp::NotIn) {
            let empty = match &pred.value {
                Value::Array(items) => items.is_empty(),
                _ => true,
            };
            if empty {
                return Err(format!("op {op} on {} has an empty list", pred.field));
            }
        }
        out.push(Predicate {
            field: pred.field,
            op,
            value: pred.value,
        });
    }
    Ok(out)
}

enum TableTarget {
    Exact(String, String),
    SchemaWildcard(String),
    Any,
}

fn split_table(table: &str) -> Result<TableTarget, String> {
    if table == "*.*" {
        return Ok(TableTarget::Any);
    }
    let Some((schema, name)) = table.split_once('.') else {
        return Err(format!(
            "table {table:?} must be schema.name, schema.*, or *.*"
        ));
    };
    // WHY: `public.cust*` would load as a table of that exact name and match nothing.
    let partial = schema.contains('*') || (name != "*" && name.contains('*'));
    if schema.is_empty() || name.is_empty() || name.contains('.') || partial {
        return Err(format!(
            "table {table:?} must be schema.name, schema.*, or *.*"
        ));
    }
    if name == "*" {
        return Ok(TableTarget::SchemaWildcard(schema.to_owned()));
    }
    Ok(TableTarget::Exact(schema.to_owned(), name.to_owned()))
}

fn put_rule(doc: &mut Document, target: TableTarget, rule: TableRule) -> Result<(), String> {
    match target {
        TableTarget::Exact(schema, name) => {
            let qualified = format!("{schema}.{name}");
            if doc.exact.contains_key(&qualified) {
                return Err(format!("duplicate table {qualified}"));
            }
            doc.exact.insert(qualified, rule);
        }
        TableTarget::SchemaWildcard(schema) => {
            if doc.schema_wildcard.contains_key(&schema) {
                return Err(format!("duplicate table {schema}.*"));
            }
            doc.schema_wildcard.insert(schema, rule);
        }
        TableTarget::Any => {
            if doc.any.is_some() {
                return Err("duplicate table *.*".into());
            }
            doc.any = Some(rule);
        }
    }
    Ok(())
}

fn schema_of(qualified: &str) -> &str {
    qualified
        .split_once('.')
        .map_or(qualified, |(schema, _)| schema)
}
