//! MySQL values: binding arguments, naming column types and decoding cells.

use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::{Column as MysqlColumn, Value as MysqlValue};
use serde_json::Value;

use crate::run::cell;
use crate::run::error::RunError;
use crate::run::value::{
    encode_f32, encode_f64, format_utc_timestamp, is_binary_type, normalize_sql_bytes,
};

use super::MYSQL_BINARY_CHARSET;

/// Maps a JSON argument value to a MySQL prepared-statement parameter value.
pub(super) fn json_arg_to_mysql(val: &Value) -> MysqlValue {
    match val {
        Value::Null => MysqlValue::NULL,
        Value::Bool(b) => MysqlValue::Int(i64::from(*b)),
        Value::Number(n) => {
            // WHY: JSON numbers whose exact value fits in IEEE-754 f64 bind as DOUBLE
            // so untyped `SELECT ?` matches the JSON-decoded float64 wire convention,
            // while 64-bit integers beyond 2^53 bind as Int/UInt to avoid precision loss.
            if let Some(i) = n.as_i64() {
                const MAX_EXACT: i64 = 1_i64 << 53;
                if (-MAX_EXACT..=MAX_EXACT).contains(&i) {
                    MysqlValue::Double(i as f64)
                } else {
                    MysqlValue::Int(i)
                }
            } else if let Some(u) = n.as_u64() {
                const MAX_EXACT: u64 = 1_u64 << 53;
                if u <= MAX_EXACT {
                    MysqlValue::Double(u as f64)
                } else {
                    MysqlValue::UInt(u)
                }
            } else if let Some(f) = n.as_f64() {
                MysqlValue::Double(f)
            } else {
                MysqlValue::Bytes(n.to_string().into_bytes())
            }
        }
        Value::String(s) => MysqlValue::Bytes(s.as_bytes().to_vec()),
        other => MysqlValue::Bytes(other.to_string().into_bytes()),
    }
}

/// Maps a MySQL wire column descriptor to its uppercase database type name.
pub(crate) fn mysql_column_type_name(col: &MysqlColumn) -> String {
    let flags = col.flags();
    let unsigned = flags.contains(ColumnFlags::UNSIGNED_FLAG);
    let is_binary_charset = col.character_set() == MYSQL_BINARY_CHARSET;

    match col.column_type() {
        ColumnType::MYSQL_TYPE_TINY => {
            if unsigned {
                "UNSIGNED TINYINT".into()
            } else {
                "TINYINT".into()
            }
        }
        ColumnType::MYSQL_TYPE_SHORT => {
            if unsigned {
                "UNSIGNED SMALLINT".into()
            } else {
                "SMALLINT".into()
            }
        }
        ColumnType::MYSQL_TYPE_INT24 => {
            if unsigned {
                "UNSIGNED MEDIUMINT".into()
            } else {
                "MEDIUMINT".into()
            }
        }
        ColumnType::MYSQL_TYPE_LONG => {
            if unsigned {
                "UNSIGNED INT".into()
            } else {
                "INT".into()
            }
        }
        ColumnType::MYSQL_TYPE_LONGLONG => {
            if unsigned {
                "UNSIGNED BIGINT".into()
            } else {
                "BIGINT".into()
            }
        }
        ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => "DECIMAL".into(),
        ColumnType::MYSQL_TYPE_FLOAT => "FLOAT".into(),
        ColumnType::MYSQL_TYPE_DOUBLE => "DOUBLE".into(),
        ColumnType::MYSQL_TYPE_BIT => "BIT".into(),
        ColumnType::MYSQL_TYPE_DATE | ColumnType::MYSQL_TYPE_NEWDATE => "DATE".into(),
        ColumnType::MYSQL_TYPE_DATETIME | ColumnType::MYSQL_TYPE_DATETIME2 => "DATETIME".into(),
        ColumnType::MYSQL_TYPE_TIMESTAMP | ColumnType::MYSQL_TYPE_TIMESTAMP2 => "TIMESTAMP".into(),
        ColumnType::MYSQL_TYPE_TIME | ColumnType::MYSQL_TYPE_TIME2 => "TIME".into(),
        ColumnType::MYSQL_TYPE_YEAR => "YEAR".into(),
        ColumnType::MYSQL_TYPE_JSON => "JSON".into(),
        ColumnType::MYSQL_TYPE_NULL => "NULL".into(),
        ColumnType::MYSQL_TYPE_ENUM => "ENUM".into(),
        ColumnType::MYSQL_TYPE_SET => "SET".into(),
        ColumnType::MYSQL_TYPE_STRING => {
            if flags.contains(ColumnFlags::ENUM_FLAG) {
                "ENUM".into()
            } else if flags.contains(ColumnFlags::SET_FLAG) {
                "SET".into()
            } else if is_binary_charset {
                "BINARY".into()
            } else {
                "CHAR".into()
            }
        }
        ColumnType::MYSQL_TYPE_VAR_STRING | ColumnType::MYSQL_TYPE_VARCHAR => {
            if is_binary_charset {
                "VARBINARY".into()
            } else {
                "VARCHAR".into()
            }
        }
        ColumnType::MYSQL_TYPE_TINY_BLOB
        | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
        | ColumnType::MYSQL_TYPE_LONG_BLOB
        | ColumnType::MYSQL_TYPE_BLOB => {
            if is_binary_charset {
                "BLOB".into()
            } else {
                "TEXT".into()
            }
        }
        ColumnType::MYSQL_TYPE_GEOMETRY => "GEOMETRY".into(),
        _ => "UNKNOWN".into(),
    }
}

pub(super) fn decode_mysql_cell(
    col: &MysqlColumn,
    type_name: &str,
    val: &MysqlValue,
) -> Result<Value, RunError> {
    match val {
        MysqlValue::NULL => Ok(Value::Null),
        MysqlValue::Int(i) => Ok(Value::from(*i)),
        MysqlValue::UInt(u) => Ok(Value::from(*u)),
        MysqlValue::Float(f) => encode_f32(*f),
        MysqlValue::Double(d) => encode_f64(*d),
        MysqlValue::Date(year, month, day, hour, minute, second, micros) => {
            // WHY: DATETIME has no zone; like Postgres `timestamp`, it is read as UTC.
            let ts = format_utc_timestamp(
                i32::from(*year),
                u32::from(*month),
                u32::from(*day),
                u32::from(*hour),
                u32::from(*minute),
                u32::from(*second),
                *micros * 1_000,
            )?;
            Ok(Value::String(ts))
        }
        MysqlValue::Time(is_neg, days, hours, minutes, seconds, micros) => {
            // WHY: a MySQL TIME is a duration (-838:59:59 to 838:59:59), so it keeps
            // MySQL's own form rather than a time of day.
            let sign = if *is_neg { "-" } else { "" };
            let total_hours = days.saturating_mul(24).saturating_add(u32::from(*hours));
            let mut out = format!("{sign}{total_hours:02}:{minutes:02}:{seconds:02}");
            if *micros > 0 {
                let frac = format!("{micros:06}");
                out.push('.');
                out.push_str(frac.trim_end_matches('0'));
            }
            Ok(Value::String(out))
        }
        MysqlValue::Bytes(raw) => decode_mysql_text_or_bytes(col, type_name, raw),
    }
}

fn decode_mysql_text_or_bytes(
    col: &MysqlColumn,
    type_name: &str,
    raw: &[u8],
) -> Result<Value, RunError> {
    let unsigned = col.flags().contains(ColumnFlags::UNSIGNED_FLAG);
    match col.column_type() {
        ColumnType::MYSQL_TYPE_TINY
        | ColumnType::MYSQL_TYPE_SHORT
        | ColumnType::MYSQL_TYPE_INT24
        | ColumnType::MYSQL_TYPE_LONG
        | ColumnType::MYSQL_TYPE_LONGLONG
        | ColumnType::MYSQL_TYPE_YEAR => {
            let text = std::str::from_utf8(raw).map_err(|_| RunError::Unreachable {
                detail: Some("invalid integer utf-8 payload".into()),
            })?;
            if unsigned {
                let n: u64 = text.parse().map_err(|_| RunError::Unreachable {
                    detail: Some("invalid unsigned integer payload".into()),
                })?;
                Ok(Value::from(n))
            } else {
                let n: i64 = text.parse().map_err(|_| RunError::Unreachable {
                    detail: Some("invalid signed integer payload".into()),
                })?;
                Ok(Value::from(n))
            }
        }
        ColumnType::MYSQL_TYPE_FLOAT => {
            let text = std::str::from_utf8(raw).map_err(|_| RunError::Unreachable {
                detail: Some("invalid float utf-8 payload".into()),
            })?;
            let f: f32 = text.parse().map_err(|_| RunError::Unreachable {
                detail: Some("invalid float payload".into()),
            })?;
            encode_f32(f)
        }
        ColumnType::MYSQL_TYPE_DOUBLE => {
            let text = std::str::from_utf8(raw).map_err(|_| RunError::Unreachable {
                detail: Some("invalid double utf-8 payload".into()),
            })?;
            let f: f64 = text.parse().map_err(|_| RunError::Unreachable {
                detail: Some("invalid double payload".into()),
            })?;
            encode_f64(f)
        }
        ColumnType::MYSQL_TYPE_DATE
        | ColumnType::MYSQL_TYPE_NEWDATE
        | ColumnType::MYSQL_TYPE_DATETIME
        | ColumnType::MYSQL_TYPE_DATETIME2
        | ColumnType::MYSQL_TYPE_TIMESTAMP
        | ColumnType::MYSQL_TYPE_TIMESTAMP2 => {
            let text = String::from_utf8_lossy(raw);
            Ok(Value::String(parse_mysql_datetime_to_rfc3339(&text)?))
        }
        ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => {
            let text = std::str::from_utf8(raw).map_err(|_| RunError::Unreachable {
                detail: Some("invalid decimal utf-8 payload".into()),
            })?;
            cell::number_text(text)
        }
        ColumnType::MYSQL_TYPE_JSON => {
            serde_json::from_slice(raw).map_err(|_| RunError::Unreachable {
                detail: Some("invalid json payload".into()),
            })
        }
        ColumnType::MYSQL_TYPE_BIT => {
            // WHY: BIT(n) holds at most 64 bits, sent big-endian; it answers as its number.
            if raw.len() > 8 {
                return Err(RunError::Unreachable {
                    detail: Some("invalid bit payload".into()),
                });
            }
            Ok(Value::from(
                raw.iter()
                    .fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte)),
            ))
        }
        _ => {
            let is_text = !type_name.is_empty() && !is_binary_type(type_name);
            Ok(normalize_sql_bytes(raw, is_text))
        }
    }
}

fn parse_mysql_datetime_to_rfc3339(text: &str) -> Result<String, RunError> {
    if let Ok(date) = chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return Ok(format!("{}T00:00:00Z", date.format("%Y-%m-%d")));
    }
    let dt = chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S"))
        .map_err(|_| RunError::Unreachable {
            detail: Some("invalid mysql temporal value".into()),
        })?;
    use chrono::{Datelike, Timelike};
    format_utc_timestamp(
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.nanosecond(),
    )
}
