//! DuckDB column types: describing a result's columns and naming their types.

use duckdb::arrow::datatypes::{DataType, Schema, TimeUnit};
use duckdb::{Connection, params_from_iter};

/// Logical DuckDB column kind used to disambiguate types that share an Arrow
/// physical representation (`HUGEINT` vs `DECIMAL(38,0)`, `UUID` vs `VARCHAR`,
/// `TIMETZ`, `UHUGEINT`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum LogicalKind {
    HugeInt,
    UHugeInt,
    Uuid,
    TimeTz,
    Other,
}

pub(super) struct ColumnMeta {
    pub(super) name: String,
    pub(super) type_name: String,
    pub(super) kind: LogicalKind,
}

pub(super) fn describe_columns(
    conn: &Connection,
    sql: &str,
    bound: &[duckdb::types::Value],
) -> Option<Vec<(String, String)>> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return None;
    }
    let describe_sql = format!("DESCRIBE {trimmed}");
    let mut stmt = conn.prepare(&describe_sql).ok()?;
    let mut rows = stmt.query(params_from_iter(bound.iter())).ok()?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().ok()? {
        let name: String = row.get(0).ok()?;
        let col_type: String = row.get(1).ok()?;
        out.push((name, col_type));
    }
    Some(out)
}

pub(super) fn build_column_metas(
    schema: &Schema,
    described: Option<&[(String, String)]>,
) -> Vec<ColumnMeta> {
    let fields = schema.fields();
    fields
        .iter()
        .enumerate()
        .map(|(idx, field)| {
            let desc_entry = described.and_then(|list| list.get(idx));
            let name = desc_entry
                .map(|(col_name, _)| col_name.clone())
                .unwrap_or_else(|| field.name().clone());
            let (type_name, kind) = match desc_entry {
                Some((_, raw)) => normalize_described_type(raw),
                None => infer_type_from_arrow(field.data_type()),
            };
            ColumnMeta {
                name,
                type_name,
                kind,
            }
        })
        .collect()
}

pub(super) fn wrap_timetz_projection(sql: &str, described: &[(String, String)]) -> Option<String> {
    let has_timetz = described
        .iter()
        .any(|(_, ty)| matches!(ty.trim(), "TIME WITH TIME ZONE" | "TIMETZ"));
    if !has_timetz {
        return None;
    }
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let aliases: Vec<String> = (0..described.len()).map(|i| format!("__qr_c{i}")).collect();
    let select_list: Vec<String> = described
        .iter()
        .enumerate()
        .map(|(i, (_, ty))| {
            let alias = &aliases[i];
            if matches!(ty.trim(), "TIME WITH TIME ZONE" | "TIMETZ") {
                format!("CAST({alias} AS VARCHAR) AS {alias}")
            } else {
                alias.clone()
            }
        })
        .collect();
    Some(format!(
        "SELECT {} FROM ({trimmed}) AS __qr_sub({})",
        select_list.join(", "),
        aliases.join(", ")
    ))
}

fn normalize_described_type(raw: &str) -> (String, LogicalKind) {
    let trimmed = raw.trim();
    match trimmed {
        "HUGEINT" => ("HUGEINT".to_owned(), LogicalKind::HugeInt),
        "UHUGEINT" => ("UHUGEINT".to_owned(), LogicalKind::UHugeInt),
        "UUID" => ("UUID".to_owned(), LogicalKind::Uuid),
        "TIME WITH TIME ZONE" | "TIMETZ" => ("TIMETZ".to_owned(), LogicalKind::TimeTz),
        "TIMESTAMP WITH TIME ZONE" | "TIMESTAMPTZ" => {
            ("TIMESTAMPTZ".to_owned(), LogicalKind::Other)
        }
        // WHY: `ENUM('x')[]` is a list of enums; only a bare enum ends at its closing paren.
        _ if trimmed.starts_with("ENUM(") && trimmed.ends_with(')') => {
            ("ENUM".to_owned(), LogicalKind::Other)
        }
        _ => (normalize_complex_type_name(trimmed), LogicalKind::Other),
    }
}

fn normalize_complex_type_name(raw: &str) -> String {
    if let Some(inner) = raw
        .strip_prefix("STRUCT(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts = split_top_level_commas(inner);
        let formatted: Vec<String> = parts
            .into_iter()
            .map(|part| {
                let p = part.trim();
                let (name_part, rest) = split_struct_field(p);
                let quoted = if name_part.starts_with('"') && name_part.ends_with('"') {
                    name_part.to_owned()
                } else {
                    format!("\"{}\"", name_part.replace('"', "\"\""))
                };
                let (norm_ty, _) = normalize_described_type(rest.trim());
                format!("{quoted} {norm_ty}")
            })
            .collect();
        return format!("STRUCT({})", formatted.join(", "));
    }
    if let Some(inner) = raw.strip_prefix("MAP(").and_then(|s| s.strip_suffix(')')) {
        let parts = split_top_level_commas(inner);
        if parts.len() == 2 {
            let (k, _) = normalize_described_type(parts[0].trim());
            let (v, _) = normalize_described_type(parts[1].trim());
            return format!("MAP({k}, {v})");
        }
    }
    if let Some(base) = raw.strip_suffix("[]") {
        let (inner, _) = normalize_described_type(base);
        return format!("{inner}[]");
    }
    if raw.ends_with(']')
        && let Some(bracket) = raw.rfind('[')
    {
        let size_part = &raw[bracket + 1..raw.len() - 1];
        if !size_part.is_empty() && size_part.chars().all(|c| c.is_ascii_digit()) {
            let (inner, _) = normalize_described_type(&raw[..bracket]);
            return format!("{inner}[{size_part}]");
        }
    }
    raw.to_owned()
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut in_quotes = false;
    let mut start = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                in_quotes = !in_quotes;
            }
            b'(' | b'[' if !in_quotes => depth += 1,
            b')' | b']' if !in_quotes => depth = depth.saturating_sub(1),
            b',' if !in_quotes && depth == 0 => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    if start <= input.len() {
        parts.push(&input[start..]);
    }
    parts
}

fn split_struct_field(field: &str) -> (&str, &str) {
    if let Some(rest) = field.strip_prefix('"') {
        let bytes = rest.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                let end = i + 2;
                return (&field[..end], field[end..].trim());
            }
            i += 1;
        }
    }
    match field.find(char::is_whitespace) {
        Some(idx) => (&field[..idx], field[idx..].trim()),
        None => (field, ""),
    }
}

fn infer_type_from_arrow(dt: &DataType) -> (String, LogicalKind) {
    let name = match dt {
        DataType::Boolean => "BOOLEAN".to_owned(),
        DataType::Int8 => "TINYINT".to_owned(),
        DataType::Int16 => "SMALLINT".to_owned(),
        DataType::Int32 => "INTEGER".to_owned(),
        DataType::Int64 => "BIGINT".to_owned(),
        DataType::UInt8 => "UTINYINT".to_owned(),
        DataType::UInt16 => "USMALLINT".to_owned(),
        DataType::UInt32 => "UINTEGER".to_owned(),
        DataType::UInt64 => "UBIGINT".to_owned(),
        DataType::Float16 | DataType::Float32 => "FLOAT".to_owned(),
        DataType::Float64 => "DOUBLE".to_owned(),
        DataType::Decimal128(p, s) => format!("DECIMAL({p},{s})"),
        DataType::Utf8 | DataType::LargeUtf8 => "VARCHAR".to_owned(),
        DataType::Binary | DataType::LargeBinary | DataType::FixedSizeBinary(_) => {
            "BLOB".to_owned()
        }
        DataType::Date32 | DataType::Date64 => "DATE".to_owned(),
        DataType::Time32(_) | DataType::Time64(_) => "TIME".to_owned(),
        DataType::Timestamp(unit, Some(_)) => match unit {
            TimeUnit::Second => "TIMESTAMP_S".to_owned(),
            TimeUnit::Millisecond => "TIMESTAMP_MS".to_owned(),
            TimeUnit::Microsecond => "TIMESTAMPTZ".to_owned(),
            TimeUnit::Nanosecond => "TIMESTAMP_NS".to_owned(),
        },
        DataType::Timestamp(unit, None) => match unit {
            TimeUnit::Second => "TIMESTAMP_S".to_owned(),
            TimeUnit::Millisecond => "TIMESTAMP_MS".to_owned(),
            TimeUnit::Microsecond => "TIMESTAMP".to_owned(),
            TimeUnit::Nanosecond => "TIMESTAMP_NS".to_owned(),
        },
        DataType::Interval(_) => "INTERVAL".to_owned(),
        DataType::List(inner) | DataType::LargeList(inner) => {
            let (inner_name, _) = infer_type_from_arrow(inner.data_type());
            format!("{inner_name}[]")
        }
        DataType::FixedSizeList(inner, len) => {
            let (inner_name, _) = infer_type_from_arrow(inner.data_type());
            format!("{inner_name}[{len}]")
        }
        DataType::Struct(fields) => {
            let parts: Vec<String> = fields
                .iter()
                .map(|f| {
                    let (t, _) = infer_type_from_arrow(f.data_type());
                    format!("\"{}\" {t}", f.name().replace('"', "\"\""))
                })
                .collect();
            format!("STRUCT({})", parts.join(", "))
        }
        DataType::Map(entries, _) => {
            if let DataType::Struct(kv) = entries.data_type()
                && kv.len() == 2
            {
                let (k, _) = infer_type_from_arrow(kv[0].data_type());
                let (v, _) = infer_type_from_arrow(kv[1].data_type());
                return (format!("MAP({k}, {v})"), LogicalKind::Other);
            }
            "MAP".to_owned()
        }
        DataType::Dictionary(_, _) => "ENUM".to_owned(),
        _ => "unknown".to_owned(),
    };
    (name, LogicalKind::Other)
}
