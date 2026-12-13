//! ClickHouse column types and how their values are normalized into answers.

use chrono::{Datelike, NaiveDate, NaiveDateTime, Timelike};
use serde_json::{Map, Number, Value};

use crate::run::cell;
use crate::run::error::RunError;
use crate::run::value::{encode_f32, encode_f64, format_utc_timestamp};

/// Parsed ClickHouse column type tree used to normalize HTTP JSON cells to the
/// runner's canonical JSON wire representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ChType {
    SignedInt,
    UnsignedInt,
    Float32,
    Float64,
    Decimal,
    Bool,
    Date,
    DateTime,
    Array(Box<ChType>),
    Nullable(Box<ChType>),
    LowCardinality(Box<ChType>),
    NamedTuple(Vec<(String, ChType)>),
    UnnamedTuple(Vec<ChType>),
    Map(Box<ChType>, Box<ChType>),
    PassThrough,
}

pub(super) fn parse_ch_type(raw: &str) -> ChType {
    let s = raw.trim();
    if let Some(inner) = strip_wrapper(s, "Nullable") {
        return ChType::Nullable(Box::new(parse_ch_type(inner)));
    }
    if let Some(inner) = strip_wrapper(s, "LowCardinality") {
        return ChType::LowCardinality(Box::new(parse_ch_type(inner)));
    }
    if let Some(inner) = strip_wrapper(s, "Array") {
        return ChType::Array(Box::new(parse_ch_type(inner)));
    }
    if let Some(inner) = strip_wrapper(s, "Tuple") {
        let parts = split_top_level_commas(inner);
        let mut named = Vec::with_capacity(parts.len());
        let mut all_named = !parts.is_empty();
        for part in &parts {
            if let Some((name, ty)) = split_named_tuple_field(part) {
                named.push((name.to_owned(), parse_ch_type(ty)));
            } else {
                all_named = false;
                break;
            }
        }
        if all_named {
            return ChType::NamedTuple(named);
        }
        return ChType::UnnamedTuple(parts.into_iter().map(parse_ch_type).collect());
    }
    if let Some(inner) = strip_wrapper(s, "Map") {
        let parts = split_top_level_commas(inner);
        if parts.len() == 2 {
            return ChType::Map(
                Box::new(parse_ch_type(parts[0])),
                Box::new(parse_ch_type(parts[1])),
            );
        }
    }
    if s.starts_with("Decimal") {
        return ChType::Decimal;
    }
    if s.starts_with("DateTime") {
        return ChType::DateTime;
    }
    match s {
        "Int8" | "Int16" | "Int32" | "Int64" | "Int128" | "Int256" => ChType::SignedInt,
        "UInt8" | "UInt16" | "UInt32" | "UInt64" | "UInt128" | "UInt256" => ChType::UnsignedInt,
        "Float32" => ChType::Float32,
        "Float64" => ChType::Float64,
        "Bool" => ChType::Bool,
        "Date" | "Date32" => ChType::Date,
        _ => ChType::PassThrough,
    }
}

fn strip_wrapper<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let rest = s.strip_prefix(name)?;
    let rest = rest.strip_prefix('(')?;
    rest.strip_suffix(')')
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_single_quote = false;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' => in_single_quote = !in_single_quote,
            '(' if !in_single_quote => depth += 1,
            ')' if !in_single_quote => depth = depth.saturating_sub(1),
            ',' if !in_single_quote && depth == 0 => {
                parts.push(s[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn split_named_tuple_field(field: &str) -> Option<(&str, &str)> {
    let trimmed = field.trim();
    let mut in_backticks = false;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '`' => in_backticks = !in_backticks,
            ' ' if !in_backticks => {
                let name = trimmed[..idx].trim().trim_matches('`');
                let ty = trimmed[idx + 1..].trim();
                if !name.is_empty() && !ty.is_empty() {
                    return Some((name, ty));
                }
                return None;
            }
            '(' if !in_backticks => return None,
            _ => {}
        }
    }
    None
}

pub(super) fn normalize_ch_value(ch_type: &ChType, val: &Value) -> Result<Value, RunError> {
    if val.is_null() {
        return Ok(Value::Null);
    }
    match ch_type {
        ChType::Nullable(inner) | ChType::LowCardinality(inner) => normalize_ch_value(inner, val),
        ChType::SignedInt | ChType::UnsignedInt => match val {
            Value::Number(_) => Ok(val.clone()),
            Value::String(s) => {
                let num: Number =
                    serde_json::from_str(s.trim()).map_err(|_| RunError::Unreachable {
                        detail: Some("invalid clickhouse integer value".into()),
                    })?;
                Ok(Value::Number(num))
            }
            _ => Ok(val.clone()),
        },
        ChType::Float32 => match val {
            Value::Number(n) => {
                let f = n.as_f64().ok_or_else(|| RunError::Unreachable {
                    detail: Some("invalid clickhouse float value".into()),
                })?;
                encode_f32(f as f32)
            }
            Value::String(s) => {
                let f: f32 = s.parse().map_err(|_| RunError::Unreachable {
                    detail: Some("invalid clickhouse float value".into()),
                })?;
                encode_f32(f)
            }
            _ => Ok(val.clone()),
        },
        ChType::Float64 => match val {
            Value::Number(n) => {
                let f = n.as_f64().ok_or_else(|| RunError::Unreachable {
                    detail: Some("invalid clickhouse float value".into()),
                })?;
                encode_f64(f)
            }
            Value::String(s) => {
                let f: f64 = s.parse().map_err(|_| RunError::Unreachable {
                    detail: Some("invalid clickhouse float value".into()),
                })?;
                encode_f64(f)
            }
            _ => Ok(val.clone()),
        },
        ChType::Decimal => match val {
            Value::String(text) => cell::number_text(text.trim()),
            _ => Ok(val.clone()),
        },
        ChType::Bool => match val {
            Value::Bool(_) => Ok(val.clone()),
            Value::Number(n) => Ok(Value::Bool(n.as_i64().unwrap_or(0) != 0)),
            _ => Ok(val.clone()),
        },
        ChType::Date => match val {
            Value::String(s) => Ok(Value::String(format_ch_date(s)?)),
            _ => Ok(val.clone()),
        },
        ChType::DateTime => match val {
            Value::String(s) => Ok(Value::String(format_ch_datetime(s)?)),
            _ => Ok(val.clone()),
        },
        ChType::Array(elem_ty) => match val {
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(normalize_ch_value(elem_ty, item)?);
                }
                Ok(Value::Array(out))
            }
            _ => Ok(val.clone()),
        },
        ChType::UnnamedTuple(elem_tys) => match val {
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for (idx, item) in items.iter().enumerate() {
                    let ty = elem_tys.get(idx).unwrap_or(&ChType::PassThrough);
                    out.push(normalize_ch_value(ty, item)?);
                }
                Ok(Value::Array(out))
            }
            _ => Ok(val.clone()),
        },
        ChType::NamedTuple(fields) => match val {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    let ty = fields
                        .iter()
                        .find(|(name, _)| name == k)
                        .map(|(_, ty)| ty)
                        .unwrap_or(&ChType::PassThrough);
                    out.insert(k.clone(), normalize_ch_value(ty, v)?);
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => {
                let mut out = Map::with_capacity(fields.len());
                for ((name, ty), item) in fields.iter().zip(items.iter()) {
                    out.insert(name.clone(), normalize_ch_value(ty, item)?);
                }
                Ok(Value::Object(out))
            }
            _ => Ok(val.clone()),
        },
        ChType::Map(_, val_ty) => match val {
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                for (k, v) in map {
                    out.insert(k.clone(), normalize_ch_value(val_ty, v)?);
                }
                Ok(Value::Object(out))
            }
            _ => Ok(val.clone()),
        },
        ChType::PassThrough => Ok(val.clone()),
    }
}

fn format_ch_date(text: &str) -> Result<String, RunError> {
    if text.contains('T') {
        return format_ch_datetime(text);
    }
    let date = NaiveDate::parse_from_str(text, "%Y-%m-%d").map_err(|_| RunError::Unreachable {
        detail: Some("invalid clickhouse date value".into()),
    })?;
    Ok(format!("{}T00:00:00Z", date.format("%Y-%m-%d")))
}

fn format_ch_datetime(text: &str) -> Result<String, RunError> {
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(text) {
        let utc = dt.with_timezone(&chrono::Utc);
        return format_utc_timestamp(
            utc.year(),
            utc.month(),
            utc.day(),
            utc.hour(),
            utc.minute(),
            utc.second(),
            utc.nanosecond(),
        );
    }
    let normalized = text.replace(' ', "T");
    let naive = NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(&normalized, "%Y-%m-%dT%H:%M:%S"))
        .map_err(|_| RunError::Unreachable {
            detail: Some("invalid clickhouse datetime value".into()),
        })?;
    format_utc_timestamp(
        naive.year(),
        naive.month(),
        naive.day(),
        naive.hour(),
        naive.minute(),
        naive.second(),
        naive.nanosecond(),
    )
}
