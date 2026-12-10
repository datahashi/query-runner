//! Query arguments: raw cells read back, values bound as parameters, and arguments inlined as
//! literals for the simple query protocol.

use serde_json::Value;
use tokio_postgres::types::{Format, FromSql, IsNull, Kind, ToSql, Type};

use crate::run::error::RunError;

/// Raw Postgres cell bytes captured by `FromSql` so `value.rs` handles all OID decoding.
pub(super) enum RawPgCell {
    Null,
    Binary(Vec<u8>),
    Text(String),
}

impl<'a> FromSql<'a> for RawPgCell {
    fn from_sql(
        _ty: &Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self::Binary(raw.to_vec()))
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Self::Null)
    }

    fn from_sql_nullable(
        ty: &Type,
        raw: Option<&'a [u8]>,
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        match raw {
            None => Ok(Self::Null),
            Some(bytes) => {
                // WHY: tokio-postgres requests binary format for known built-in OIDs
                // and text format for unknown/extension OIDs.
                if Type::from_oid(ty.oid()).is_some() {
                    Ok(Self::Binary(bytes.to_vec()))
                } else {
                    match std::str::from_utf8(bytes) {
                        Ok(text) => Ok(Self::Text(text.to_owned())),
                        Err(_) => Ok(Self::Binary(bytes.to_vec())),
                    }
                }
            }
        }
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

/// Dynamic JSON query parameter sent to Postgres using text format so any target
/// column or cast type (`$1::int4`, `$2::numeric`, `$3::jsonb`, etc.) parses it natively.
#[derive(Debug)]
pub(super) struct PgArg<'a>(pub(super) &'a Value);

impl ToSql for PgArg<'_> {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut tokio_postgres::types::private::BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        match self.0 {
            Value::Null => Ok(IsNull::Yes),
            Value::Bool(b) => {
                out.extend_from_slice(if *b { b"true" } else { b"false" });
                Ok(IsNull::No)
            }
            Value::Number(n) => {
                out.extend_from_slice(n.as_str().as_bytes());
                Ok(IsNull::No)
            }
            Value::String(s) => {
                out.extend_from_slice(s.as_bytes());
                Ok(IsNull::No)
            }
            Value::Array(items) if matches!(ty.kind(), Kind::Array(_)) => {
                let mut literal = String::new();
                write_pg_array_literal(items, &mut literal)?;
                out.extend_from_slice(literal.as_bytes());
                Ok(IsNull::No)
            }
            Value::Array(_) | Value::Object(_) => {
                let text = serde_json::to_string(self.0)?;
                out.extend_from_slice(text.as_bytes());
                Ok(IsNull::No)
            }
        }
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    fn encode_format(&self, _ty: &Type) -> Format {
        Format::Text
    }

    tokio_postgres::types::to_sql_checked!();
}

/// Formats a JSON array as a PostgreSQL text-format array literal (`{...}`).
fn write_pg_array_literal(
    items: &[Value],
    out: &mut String,
) -> Result<(), Box<dyn std::error::Error + Sync + Send>> {
    out.push('{');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        match item {
            Value::Null => out.push_str("NULL"),
            Value::Bool(true) => out.push_str("true"),
            Value::Bool(false) => out.push_str("false"),
            Value::Number(n) => out.push_str(n.as_str()),
            Value::String(s) => write_pg_array_quoted(s, out),
            Value::Array(nested) => write_pg_array_literal(nested, out)?,
            Value::Object(_) => {
                let text = serde_json::to_string(item)?;
                write_pg_array_quoted(&text, out);
            }
        }
    }
    out.push('}');
    Ok(())
}

fn write_pg_array_quoted(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

/// Inlines `$1..$n` positional arguments as escaped SQL literals for simple-query
/// protocol execution (Redshift), preserving string literals, quoted identifiers,
/// dollar-quoted strings, and SQL comments untouched.
pub fn inline_simple_query_args(sql: &str, args: &[Value]) -> Result<String, RunError> {
    if args.is_empty() && !sql.contains('$') {
        return Ok(sql.to_owned());
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + args.len() * 16);
    let mut i = 0;

    while i < bytes.len() {
        let b = bytes[i];

        // Single-quoted string literal ('...' or E'...').
        if b == b'\'' || ((b == b'e' || b == b'E') && bytes.get(i + 1) == Some(&b'\'')) {
            let is_escape_str = b != b'\'';
            if is_escape_str {
                out.push(b as char);
                i += 1;
            }
            out.push('\'');
            i += 1;
            while i < bytes.len() {
                let ch = bytes[i];
                if is_escape_str && ch == b'\\' && i + 1 < bytes.len() {
                    // WHY: the escaped char may be several bytes long; copy all of it so the
                    // scan stays on a char boundary.
                    let escaped = sql[i + 1..].chars().next().unwrap_or('\\');
                    out.push('\\');
                    out.push(escaped);
                    i += 1 + escaped.len_utf8();
                    continue;
                }
                if ch == b'\'' {
                    out.push('\'');
                    i += 1;
                    if bytes.get(i) == Some(&b'\'') {
                        out.push('\'');
                        i += 1;
                        continue;
                    }
                    break;
                }
                let slice = &sql[i..];
                let c = slice.chars().next().expect("non-empty");
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }

        // Double-quoted identifier ("...").
        if b == b'"' {
            out.push('"');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    out.push('"');
                    i += 1;
                    if bytes.get(i) == Some(&b'"') {
                        out.push('"');
                        i += 1;
                        continue;
                    }
                    break;
                }
                let slice = &sql[i..];
                let c = slice.chars().next().expect("non-empty");
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }

        // Line comment (-- ...).
        if b == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() {
                let slice = &sql[i..];
                let c = slice.chars().next().expect("non-empty");
                out.push(c);
                i += c.len_utf8();
                if c == '\n' {
                    break;
                }
            }
            continue;
        }

        // Nested block comment (/* ... */).
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            out.push_str("/*");
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                    out.push_str("/*");
                    i += 2;
                    depth += 1;
                } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    out.push_str("*/");
                    i += 2;
                    depth -= 1;
                } else {
                    let slice = &sql[i..];
                    let c = slice.chars().next().expect("non-empty");
                    out.push(c);
                    i += c.len_utf8();
                }
            }
            continue;
        }

        // Dollar-quoted string ($tag$...$tag$) or positional parameter ($1, $2, ...).
        if b == b'$' {
            let prev_is_ident = i > 0 && is_ident_char(bytes[i - 1]);
            if !prev_is_ident {
                if let Some(tag_end) = match_dollar_quote_tag(bytes, i) {
                    let tag = &sql[i..=tag_end];
                    out.push_str(tag);
                    i = tag_end + 1;
                    if let Some(close_rel) = sql[i..].find(tag) {
                        out.push_str(&sql[i..i + close_rel + tag.len()]);
                        i += close_rel + tag.len();
                    } else {
                        out.push_str(&sql[i..]);
                        i = bytes.len();
                    }
                    continue;
                }

                if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    let start_digits = i + 1;
                    let mut end_digits = start_digits;
                    while bytes.get(end_digits).is_some_and(u8::is_ascii_digit) {
                        end_digits += 1;
                    }
                    // Only treat as a parameter if not immediately followed by an identifier character.
                    if !bytes.get(end_digits).is_some_and(|&c| is_ident_char(c)) {
                        let num_str = &sql[start_digits..end_digits];
                        let idx: usize = num_str.parse().map_err(|_| RunError::Unreachable {
                            detail: Some("invalid positional parameter".into()),
                        })?;
                        if idx == 0 || idx > args.len() {
                            return Err(RunError::Unreachable {
                                detail: Some(format!(
                                    "missing query argument ${idx} ({} provided)",
                                    args.len()
                                )),
                            });
                        }
                        out.push_str(&quote_sql_literal(&args[idx - 1])?);
                        i = end_digits;
                        continue;
                    }
                }
            }
        }

        let slice = &sql[i..];
        let c = slice.chars().next().expect("non-empty");
        out.push(c);
        i += c.len_utf8();
    }

    Ok(out)
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

fn match_dollar_quote_tag(bytes: &[u8], start: usize) -> Option<usize> {
    let mut j = start + 1;
    if bytes.get(j) == Some(&b'$') {
        return Some(j);
    }
    let first = *bytes.get(j)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    j += 1;
    while j < bytes.len() {
        let c = bytes[j];
        if c == b'$' {
            return Some(j);
        }
        if !(c.is_ascii_alphanumeric() || c == b'_') {
            return None;
        }
        j += 1;
    }
    None
}

fn quote_sql_literal(value: &Value) -> Result<String, RunError> {
    match value {
        Value::Null => Ok("null".to_owned()),
        Value::Bool(true) => Ok("true".to_owned()),
        Value::Bool(false) => Ok("false".to_owned()),
        Value::Number(n) => Ok(n.as_str().to_owned()),
        Value::String(s) => quote_sql_string(s),
        Value::Array(_) | Value::Object(_) => {
            let text = serde_json::to_string(value).map_err(|_| RunError::Unreachable {
                detail: Some("failed to serialize json argument".into()),
            })?;
            quote_sql_string(&text)
        }
    }
}

fn quote_sql_string(s: &str) -> Result<String, RunError> {
    // WHY: NUL bytes truncate C strings in Postgres protocol parsers and are rejected.
    if s.contains('\0') {
        return Err(RunError::Unreachable {
            detail: Some("string argument contains NUL byte".into()),
        });
    }
    let escaped = s.replace('\'', "''");
    Ok(format!("'{escaped}'"))
}
