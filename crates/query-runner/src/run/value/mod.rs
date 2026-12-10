//! Postgres wire value decoding and JSON normalization.
//!
//! Converts Postgres binary and text wire payloads into JSON values matching the
//! HTTP contract and the typed-value snapshots.

mod array;
mod time;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use chrono::{DateTime, NaiveDate, Utc};
use serde_json::{Number, Value};

use crate::run::{RunError, cell};

use array::{array_element_oid, decode_array_binary, decode_array_text};
use time::{
    decode_date_binary, decode_date_text, decode_interval_binary, decode_interval_text,
    decode_time_binary, decode_time_text, decode_timestamp_binary, decode_timestamp_text,
    decode_timetz_binary, decode_timetz_text,
};

/// Postgres epoch (`2000-01-01T00:00:00Z`) expressed as Unix epoch seconds.
const PG_EPOCH_UNIX_SECS: i64 = 946_684_800;

/// Maps a Postgres type OID to its type name; an array is its element's name and `[]`.
///
/// A type outside this list, such as an extension's, formats as `oid:<n>`.
pub fn type_name_for_oid(oid: u32) -> String {
    if let Some(element) = array_element_oid(oid) {
        return format!("{}[]", type_name_for_oid(element));
    }
    let name = match oid {
        16 => "bool",
        17 => "bytea",
        18 => "char",
        19 => "name",
        20 => "int8",
        21 => "int2",
        23 => "int4",
        25 => "text",
        26 => "oid",
        114 => "json",
        142 => "xml",
        650 => "cidr",
        700 => "float4",
        701 => "float8",
        774 => "macaddr8",
        790 => "money",
        829 => "macaddr",
        869 => "inet",
        1042 => "bpchar",
        1043 => "varchar",
        1082 => "date",
        1083 => "time",
        1114 => "timestamp",
        1184 => "timestamptz",
        1186 => "interval",
        1266 => "timetz",
        1560 => "bit",
        1562 => "varbit",
        1700 => "numeric",
        2950 => "uuid",
        3802 => "jsonb",
        other => return format!("oid:{other}"),
    };
    name.to_owned()
}

/// Encodes raw binary bytes as a standard base64 JSON string.
pub fn encode_bytes_cell(bytes: &[u8]) -> Value {
    cell::bytes(bytes)
}

/// Reports whether a SQL database type name represents raw binary data
/// (as opposed to text encoded in wire bytes).
pub fn is_binary_type(type_name: &str) -> bool {
    let upper = type_name.to_ascii_uppercase();
    upper.contains("BLOB")
        || upper.contains("BINARY")
        || upper.contains("BYTEA")
        || upper.contains("RAW")
        || upper.contains("BYTES")
}

/// Normalizes raw SQL cell bytes according to whether the column carries text.
///
/// Text columns decode as UTF-8 (replacing invalid sequences with U+FFFD);
/// binary or unknown columns encode as standard base64.
pub fn normalize_sql_bytes(bytes: &[u8], is_text: bool) -> Value {
    if is_text {
        Value::String(String::from_utf8_lossy(bytes).into_owned())
    } else {
        encode_bytes_cell(bytes)
    }
}

/// Formats a UTC calendar timestamp in RFC 3339 with minimal fractional seconds
/// (trailing zeros stripped, no decimal point when sub-second is zero).
pub fn format_utc_timestamp(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nanos: u32,
) -> Result<String, RunError> {
    let date = NaiveDate::from_ymd_opt(year, month, day).ok_or_else(|| RunError::Unreachable {
        detail: Some("invalid timestamp date".into()),
    })?;
    let dt = date
        .and_hms_nano_opt(hour, minute, second, nanos)
        .ok_or_else(|| RunError::Unreachable {
            detail: Some("invalid timestamp time".into()),
        })?;
    Ok(format_datetime_utc(
        DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc),
    ))
}

fn format_datetime_utc(dt: DateTime<Utc>) -> String {
    match cell::timestamp(dt) {
        Value::String(text) => text,
        _ => unreachable!("a timestamp cell is a string"),
    }
}

/// Decodes a non-null Postgres binary wire cell for `oid` into its JSON value.
pub fn decode_pg_binary(oid: u32, raw: &[u8]) -> Result<Value, RunError> {
    match oid {
        16 => {
            if raw.len() != 1 {
                return Err(decode_err("invalid bool binary length"));
            }
            Ok(Value::Bool(raw[0] != 0))
        }
        17 => Ok(encode_bytes_cell(raw)),
        20 => {
            let bytes: [u8; 8] = raw
                .try_into()
                .map_err(|_| decode_err("invalid int8 length"))?;
            Ok(Value::from(i64::from_be_bytes(bytes)))
        }
        21 => {
            let bytes: [u8; 2] = raw
                .try_into()
                .map_err(|_| decode_err("invalid int2 length"))?;
            Ok(Value::from(i16::from_be_bytes(bytes)))
        }
        23 => {
            let bytes: [u8; 4] = raw
                .try_into()
                .map_err(|_| decode_err("invalid int4 length"))?;
            Ok(Value::from(i32::from_be_bytes(bytes)))
        }
        26 => {
            let bytes: [u8; 4] = raw
                .try_into()
                .map_err(|_| decode_err("invalid oid length"))?;
            Ok(Value::from(u32::from_be_bytes(bytes)))
        }
        114 => decode_json_bytes(raw),
        650 | 869 => decode_inet_binary(raw),
        700 => {
            let bytes: [u8; 4] = raw
                .try_into()
                .map_err(|_| decode_err("invalid float4 length"))?;
            encode_f32(f32::from_be_bytes(bytes))
        }
        701 => {
            let bytes: [u8; 8] = raw
                .try_into()
                .map_err(|_| decode_err("invalid float8 length"))?;
            encode_f64(f64::from_be_bytes(bytes))
        }
        1082 => decode_date_binary(raw),
        1083 => decode_time_binary(raw),
        1114 | 1184 => decode_timestamp_binary(raw),
        1186 => decode_interval_binary(raw),
        1266 => decode_timetz_binary(raw),
        1700 => decode_numeric_binary(raw),
        2950 => decode_uuid_binary(raw),
        3802 => {
            // WHY: Postgres jsonb binary format prefixes the UTF-8 JSON payload with a 1-byte version (1).
            if raw.first() != Some(&1) {
                return Err(decode_err("unsupported jsonb binary version"));
            }
            decode_json_bytes(&raw[1..])
        }
        oid if array_element_oid(oid).is_some() => decode_array_binary(raw),
        _ => match std::str::from_utf8(raw) {
            Ok(text) => Ok(Value::String(text.to_owned())),
            Err(_) => Ok(encode_bytes_cell(raw)),
        },
    }
}

/// Decodes a non-null Postgres text wire cell for `oid` into its JSON value.
pub fn decode_pg_text(oid: u32, text: &str) -> Result<Value, RunError> {
    match oid {
        16 => match text {
            "t" | "true" | "TRUE" | "1" => Ok(Value::Bool(true)),
            "f" | "false" | "FALSE" | "0" => Ok(Value::Bool(false)),
            _ => Err(decode_err("invalid bool text")),
        },
        17 => {
            let bytes = decode_bytea_text(text)?;
            Ok(encode_bytes_cell(&bytes))
        }
        20 | 21 | 23 => {
            let n: i64 = text
                .parse()
                .map_err(|_| decode_err("invalid integer text"))?;
            Ok(Value::from(n))
        }
        26 => {
            let n: u32 = text.parse().map_err(|_| decode_err("invalid oid text"))?;
            Ok(Value::from(n))
        }
        114 | 3802 => {
            serde_json::from_str::<Value>(text).map_err(|_| decode_err("invalid json text"))
        }
        650 | 869 => decode_inet_text(text),
        700 => {
            let f: f32 = parse_pg_f32(text)?;
            encode_f32(f)
        }
        701 => {
            let f: f64 = parse_pg_f64(text)?;
            encode_f64(f)
        }
        1082 => decode_date_text(text),
        1083 => decode_time_text(text),
        1114 | 1184 => decode_timestamp_text(text),
        1186 => decode_interval_text(text),
        1266 => decode_timetz_text(text),
        1700 => decode_numeric_text(text),
        2950 => decode_uuid_text(text),
        oid if array_element_oid(oid).is_some() => {
            let elem_oid = array_element_oid(oid).expect("checked is_some");
            decode_array_text(elem_oid, text)
        }
        _ => Ok(Value::String(text.to_owned())),
    }
}

fn decode_err(msg: &str) -> RunError {
    RunError::Unreachable {
        detail: Some(msg.to_owned()),
    }
}

pub(crate) fn encode_f32(val: f32) -> Result<Value, RunError> {
    cell::float32(val)
}

pub(crate) fn encode_f64(val: f64) -> Result<Value, RunError> {
    cell::float(val)
}

fn parse_pg_f32(text: &str) -> Result<f32, RunError> {
    text.parse::<f32>()
        .map_err(|_| decode_err("invalid float4 text"))
}

fn parse_pg_f64(text: &str) -> Result<f64, RunError> {
    text.parse::<f64>()
        .map_err(|_| decode_err("invalid float8 text"))
}

fn decode_numeric_binary(raw: &[u8]) -> Result<Value, RunError> {
    if raw.len() < 8 {
        return Err(decode_err("invalid numeric binary header"));
    }
    let ndigits = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let weight = i16::from_be_bytes([raw[2], raw[3]]);
    let sign = u16::from_be_bytes([raw[4], raw[5]]);
    let dscale = u16::from_be_bytes([raw[6], raw[7]]) as usize;

    match sign {
        0xC000 => return Ok(Value::String("NaN".into())),
        0xD000 => return Ok(Value::String("Infinity".into())),
        0xF000 => return Ok(Value::String("-Infinity".into())),
        0x0000 | 0x4000 => {}
        _ => return Err(decode_err("unknown numeric sign flag")),
    }

    if raw.len() != 8 + ndigits * 2 {
        return Err(decode_err("invalid numeric binary digit payload"));
    }
    let mut digits = Vec::with_capacity(ndigits);
    for &chunk in raw[8..].as_chunks::<2>().0 {
        digits.push(u16::from_be_bytes(chunk));
    }

    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }

    if ndigits == 0 || weight < 0 {
        out.push('0');
    } else {
        let int_groups = (weight as usize) + 1;
        for group_idx in 0..int_groups {
            let val = digits.get(group_idx).copied().unwrap_or(0);
            if group_idx == 0 {
                out.push_str(&val.to_string());
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "{val:04}");
            }
        }
    }

    if dscale > 0 {
        out.push('.');
        let mut remaining = dscale;
        let mut frac_pos: i32 = -1;
        while remaining > 0 {
            let digit_idx = (weight as i32) - frac_pos;
            let val = if digit_idx >= 0 && (digit_idx as usize) < ndigits {
                digits[digit_idx as usize]
            } else {
                0
            };
            let group = format!("{val:04}");
            let take = remaining.min(4);
            out.push_str(&group[..take]);
            remaining -= take;
            frac_pos -= 1;
        }
    }

    let num: Number =
        serde_json::from_str(&out).map_err(|_| decode_err("invalid numeric json number"))?;
    Ok(Value::Number(num))
}

pub(crate) fn decode_numeric_text(text: &str) -> Result<Value, RunError> {
    match text {
        "NaN" | "Infinity" | "-Infinity" => Ok(Value::String(text.to_owned())),
        _ => {
            let num: Number =
                serde_json::from_str(text).map_err(|_| decode_err("invalid numeric text"))?;
            Ok(Value::Number(num))
        }
    }
}

fn decode_json_bytes(raw: &[u8]) -> Result<Value, RunError> {
    serde_json::from_slice::<Value>(raw).map_err(|_| decode_err("invalid json binary payload"))
}

fn decode_uuid_binary(raw: &[u8]) -> Result<Value, RunError> {
    cell::uuid(raw)
}

fn decode_uuid_text(text: &str) -> Result<Value, RunError> {
    cell::uuid_text(text)
}

fn decode_inet_binary(raw: &[u8]) -> Result<Value, RunError> {
    if raw.len() < 4 {
        return Err(decode_err("invalid inet binary header"));
    }
    let family = raw[0];
    let bits = raw[1];
    let addr_len = raw[3] as usize;
    if raw.len() != 4 + addr_len {
        return Err(decode_err("invalid inet binary payload length"));
    }
    let ip = match (family, addr_len) {
        (2, 4) => IpAddr::V4(Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7])),
        (3, 16) => {
            let octets: [u8; 16] = raw[4..20].try_into().expect("16 bytes");
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return Err(decode_err("invalid inet address family")),
    };
    // WHY: Postgres writes an `inet` host without its full mask; a `cidr` always keeps it.
    let is_cidr = raw[2] != 0;
    let full_mask = if ip.is_ipv4() { 32 } else { 128 };
    if !is_cidr && bits == full_mask {
        return Ok(Value::String(ip.to_string()));
    }
    Ok(Value::String(format!("{ip}/{bits}")))
}

fn decode_inet_text(text: &str) -> Result<Value, RunError> {
    let host = text.split('/').next().unwrap_or_default();
    host.parse::<IpAddr>()
        .map_err(|_| decode_err("invalid inet text"))?;
    Ok(Value::String(text.to_owned()))
}

fn decode_bytea_text(text: &str) -> Result<Vec<u8>, RunError> {
    if let Some(hex_str) = text.strip_prefix("\\x") {
        return hex::decode(hex_str).map_err(|_| decode_err("invalid bytea hex text"));
    }
    // Legacy Postgres escape format fallback.
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\\' {
                out.push(b'\\');
                i += 2;
                continue;
            }
            if i + 3 < bytes.len() {
                let oct = std::str::from_utf8(&bytes[i + 1..i + 4])
                    .map_err(|_| decode_err("invalid bytea octal escape"))?;
                let val = u8::from_str_radix(oct, 8)
                    .map_err(|_| decode_err("invalid bytea octal value"))?;
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Ok(out)
}
