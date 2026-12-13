//! Decoding Arrow cells from DuckDB into answer values.

use std::sync::Arc;

use chrono::{DateTime, Duration as ChronoDuration, NaiveDate, Utc};
use duckdb::arrow::array::{
    Array, ArrayRef, BinaryArray, BooleanArray, Date32Array, Decimal128Array, DictionaryArray,
    FixedSizeBinaryArray, FixedSizeListArray, Float32Array, Float64Array, Int8Array, Int16Array,
    Int32Array, Int64Array, IntervalMonthDayNanoArray, LargeBinaryArray, LargeListArray,
    LargeStringArray, ListArray, MapArray, StringArray, StructArray, Time64MicrosecondArray,
    TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
    TimestampSecondArray, UInt8Array, UInt16Array, UInt32Array, UInt64Array,
};
use duckdb::arrow::datatypes::{
    DataType, Field, IntervalUnit, TimeUnit, UInt8Type, UInt16Type, UInt32Type,
};
use serde_json::{Map, Number, Value};

use crate::run::{RunError, cell, encode_bytes_cell};

use super::types::LogicalKind;

pub(super) fn decode_arrow_cell(
    array: &ArrayRef,
    row: usize,
    kind: &LogicalKind,
) -> Result<Value, RunError> {
    if array.is_null(row) {
        return Ok(Value::Null);
    }

    match array.data_type() {
        DataType::Null => Ok(Value::Null),
        DataType::Boolean => {
            let arr = downcast::<BooleanArray>(array)?;
            Ok(Value::Bool(arr.value(row)))
        }
        DataType::Int8 => Ok(Value::from(downcast::<Int8Array>(array)?.value(row))),
        DataType::Int16 => Ok(Value::from(downcast::<Int16Array>(array)?.value(row))),
        DataType::Int32 => Ok(Value::from(downcast::<Int32Array>(array)?.value(row))),
        DataType::Int64 => Ok(Value::from(downcast::<Int64Array>(array)?.value(row))),
        DataType::UInt8 => Ok(Value::from(downcast::<UInt8Array>(array)?.value(row))),
        DataType::UInt16 => Ok(Value::from(downcast::<UInt16Array>(array)?.value(row))),
        DataType::UInt32 => Ok(Value::from(downcast::<UInt32Array>(array)?.value(row))),
        DataType::UInt64 => Ok(Value::from(downcast::<UInt64Array>(array)?.value(row))),
        DataType::Float32 => cell::float32(downcast::<Float32Array>(array)?.value(row)),
        DataType::Float64 => cell::float(downcast::<Float64Array>(array)?.value(row)),
        DataType::Decimal128(_, scale) => {
            let arr = downcast::<Decimal128Array>(array)?;
            let unscaled = arr.value(row);
            let num: Number =
                serde_json::from_str(&unscaled.to_string()).map_err(|_| RunError::Unreachable {
                    detail: Some("invalid decimal integer value".into()),
                })?;
            if matches!(kind, LogicalKind::HugeInt | LogicalKind::UHugeInt) {
                Ok(Value::Number(num))
            } else {
                cell::decimal(unscaled, u32::try_from(*scale).unwrap_or_default())
            }
        }
        DataType::Utf8 => {
            let text = downcast::<StringArray>(array)?.value(row);
            decode_text_cell(text, kind)
        }
        DataType::LargeUtf8 => {
            let text = downcast::<LargeStringArray>(array)?.value(row);
            decode_text_cell(text, kind)
        }
        DataType::Binary => {
            let bytes = downcast::<BinaryArray>(array)?.value(row);
            decode_binary_cell(bytes, kind)
        }
        DataType::LargeBinary => {
            let bytes = downcast::<LargeBinaryArray>(array)?.value(row);
            decode_binary_cell(bytes, kind)
        }
        DataType::FixedSizeBinary(_) => {
            let bytes = downcast::<FixedSizeBinaryArray>(array)?.value(row);
            decode_binary_cell(bytes, kind)
        }
        DataType::Date32 => {
            let days = downcast::<Date32Array>(array)?.value(row);
            let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).expect("1970-01-01 is valid");
            let date = epoch
                .checked_add_signed(ChronoDuration::days(i64::from(days)))
                .ok_or_else(|| RunError::Unreachable {
                    detail: Some("date out of range".into()),
                })?;
            Ok(cell::date(date))
        }
        DataType::Time64(TimeUnit::Microsecond) => Ok(cell::time(
            downcast::<Time64MicrosecondArray>(array)?.value(row),
        )),
        DataType::Timestamp(unit, _) => {
            let dt = match unit {
                TimeUnit::Second => {
                    let v = downcast::<TimestampSecondArray>(array)?.value(row);
                    DateTime::<Utc>::from_timestamp(v, 0)
                }
                TimeUnit::Millisecond => {
                    let v = downcast::<TimestampMillisecondArray>(array)?.value(row);
                    DateTime::<Utc>::from_timestamp(
                        v.div_euclid(1_000),
                        (v.rem_euclid(1_000) as u32) * 1_000_000,
                    )
                }
                TimeUnit::Microsecond => {
                    let v = downcast::<TimestampMicrosecondArray>(array)?.value(row);
                    DateTime::<Utc>::from_timestamp(
                        v.div_euclid(1_000_000),
                        (v.rem_euclid(1_000_000) as u32) * 1_000,
                    )
                }
                TimeUnit::Nanosecond => {
                    let v = downcast::<TimestampNanosecondArray>(array)?.value(row);
                    DateTime::<Utc>::from_timestamp(
                        v.div_euclid(1_000_000_000),
                        v.rem_euclid(1_000_000_000) as u32,
                    )
                }
            }
            .ok_or_else(|| RunError::Unreachable {
                detail: Some("timestamp out of range".into()),
            })?;
            Ok(cell::timestamp(dt))
        }
        DataType::Interval(IntervalUnit::MonthDayNano) => {
            let val = downcast::<IntervalMonthDayNanoArray>(array)?.value(row);
            Ok(cell::interval(
                i64::from(val.months),
                i64::from(val.days),
                val.nanoseconds / 1_000,
            ))
        }
        DataType::List(_) => {
            let arr = downcast::<ListArray>(array)?;
            let slice = arr.value(row);
            decode_list_elements(&slice)
        }
        DataType::LargeList(_) => {
            let arr = downcast::<LargeListArray>(array)?;
            let slice = arr.value(row);
            decode_list_elements(&slice)
        }
        DataType::FixedSizeList(_, _) => {
            let arr = downcast::<FixedSizeListArray>(array)?;
            let slice = arr.value(row);
            decode_list_elements(&slice)
        }
        DataType::Struct(fields) => {
            let arr = downcast::<StructArray>(array)?;
            decode_struct_row(fields, arr, row)
        }
        DataType::Dictionary(key_type, _) => decode_enum_cell(array, key_type, row),
        DataType::Map(_, _) => decode_map_cell(downcast::<MapArray>(array)?, row),
        other => Err(RunError::Unreachable {
            detail: Some(format!("unsupported duckdb arrow type: {other:?}")),
        }),
    }
}

fn decode_text_cell(text: &str, kind: &LogicalKind) -> Result<Value, RunError> {
    match kind {
        LogicalKind::Uuid => cell::uuid_text(text),
        LogicalKind::TimeTz => decode_timetz_text(text),
        _ => Ok(Value::String(text.to_owned())),
    }
}

fn decode_binary_cell(bytes: &[u8], kind: &LogicalKind) -> Result<Value, RunError> {
    match kind {
        LogicalKind::Uuid => cell::uuid(bytes),
        LogicalKind::UHugeInt => {
            // WHY: DuckDB hands UHUGEINT over as its 16 little-endian bytes.
            let raw: [u8; 16] = bytes.try_into().map_err(|_| RunError::Unreachable {
                detail: Some("invalid UHUGEINT value".into()),
            })?;
            cell::number_text(&u128::from_le_bytes(raw).to_string())
        }
        _ => Ok(encode_bytes_cell(bytes)),
    }
}

pub(super) fn decode_timetz_text(text: &str) -> Result<Value, RunError> {
    if let Some(clock) = text.strip_suffix('Z') {
        return Ok(cell::time_with_offset(parse_hms_micros(clock)?, 0));
    }
    // DuckDB writes TIMETZ as `HH:MM:SS[.ffffff]+HH[:MM[:SS]]`.
    let sign_pos = text
        .rfind(['+', '-'])
        .ok_or_else(|| RunError::Unreachable {
            detail: Some(format!("invalid timetz text: {text}")),
        })?;
    let (clock, offset) = text.split_at(sign_pos);
    Ok(cell::time_with_offset(
        parse_hms_micros(clock)?,
        parse_tz_offset_secs(offset)?,
    ))
}

fn parse_hms_micros(text: &str) -> Result<i64, RunError> {
    let mut parts = text.split(':');
    let hours: i64 =
        parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| RunError::Unreachable {
                detail: Some("invalid time hours".into()),
            })?;
    let mins: i64 =
        parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| RunError::Unreachable {
                detail: Some("invalid time minutes".into()),
            })?;
    let sec_part = parts.next().ok_or_else(|| RunError::Unreachable {
        detail: Some("invalid time seconds".into()),
    })?;
    let (secs, frac_micros) = if let Some((s, f)) = sec_part.split_once('.') {
        let secs: i64 = s.parse().map_err(|_| RunError::Unreachable {
            detail: Some("invalid time seconds".into()),
        })?;
        let mut padded = f.to_owned();
        while padded.len() < 6 {
            padded.push('0');
        }
        let frac: i64 = padded[..6].parse().map_err(|_| RunError::Unreachable {
            detail: Some("invalid time fractional seconds".into()),
        })?;
        (secs, frac)
    } else {
        let secs: i64 = sec_part.parse().map_err(|_| RunError::Unreachable {
            detail: Some("invalid time seconds".into()),
        })?;
        (secs, 0)
    };
    Ok((hours * 3600 + mins * 60 + secs) * 1_000_000 + frac_micros)
}

fn parse_tz_offset_secs(off: &str) -> Result<i64, RunError> {
    let sign = match off.as_bytes().first() {
        Some(b'+') => 1_i64,
        Some(b'-') => -1_i64,
        _ => {
            return Err(RunError::Unreachable {
                detail: Some("invalid timezone offset sign".into()),
            });
        }
    };
    let rest = &off[1..];
    let parts: Vec<&str> = rest.split(':').collect();
    let hours: i64 =
        parts
            .first()
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| RunError::Unreachable {
                detail: Some("invalid timezone offset hours".into()),
            })?;
    let mins: i64 = parts
        .get(1)
        .map(|p| {
            p.parse().map_err(|_| RunError::Unreachable {
                detail: Some("invalid timezone offset minutes".into()),
            })
        })
        .transpose()?
        .unwrap_or(0);
    let secs: i64 = parts
        .get(2)
        .map(|p| {
            p.parse().map_err(|_| RunError::Unreachable {
                detail: Some("invalid timezone offset seconds".into()),
            })
        })
        .transpose()?
        .unwrap_or(0);
    Ok(sign * (hours * 3600 + mins * 60 + secs))
}

fn decode_map_cell(map: &MapArray, row: usize) -> Result<Value, RunError> {
    let entries = map.value(row);
    let keys = entries.column(0);
    let values = entries.column(1);
    let mut out = Map::with_capacity(entries.len());
    for i in 0..entries.len() {
        let key = match decode_arrow_cell(keys, i, &LogicalKind::Other)? {
            Value::String(text) => text,
            other => other.to_string(),
        };
        out.insert(key, decode_arrow_cell(values, i, &LogicalKind::Other)?);
    }
    Ok(Value::Object(out))
}

fn decode_list_elements(slice: &ArrayRef) -> Result<Value, RunError> {
    let mut items = Vec::with_capacity(slice.len());
    for i in 0..slice.len() {
        items.push(decode_arrow_cell(slice, i, &LogicalKind::Other)?);
    }
    Ok(Value::Array(items))
}

fn decode_struct_row(
    fields: &[Arc<Field>],
    arr: &StructArray,
    row: usize,
) -> Result<Value, RunError> {
    let mut map = Map::with_capacity(fields.len());
    for (idx, field) in fields.iter().enumerate() {
        let col = arr.column(idx);
        let val = decode_arrow_cell(col, row, &LogicalKind::Other)?;
        map.insert(field.name().clone(), val);
    }
    Ok(Value::Object(map))
}

fn decode_enum_cell(array: &ArrayRef, key_type: &DataType, row: usize) -> Result<Value, RunError> {
    let (key_idx, values): (usize, &ArrayRef) = match key_type {
        DataType::UInt8 => {
            let dict = downcast::<DictionaryArray<UInt8Type>>(array)?;
            (usize::from(dict.keys().value(row)), dict.values())
        }
        DataType::UInt16 => {
            let dict = downcast::<DictionaryArray<UInt16Type>>(array)?;
            (usize::from(dict.keys().value(row)), dict.values())
        }
        DataType::UInt32 => {
            let dict = downcast::<DictionaryArray<UInt32Type>>(array)?;
            (dict.keys().value(row) as usize, dict.values())
        }
        other => {
            return Err(RunError::Unreachable {
                detail: Some(format!("unsupported enum key type: {other:?}")),
            });
        }
    };
    let strings = downcast::<StringArray>(values)?;
    Ok(Value::String(strings.value(key_idx).to_owned()))
}

fn downcast<T: 'static>(array: &ArrayRef) -> Result<&T, RunError> {
    array
        .as_any()
        .downcast_ref::<T>()
        .ok_or_else(|| RunError::Unreachable {
            detail: Some(format!(
                "unexpected arrow array type: {:?}",
                array.data_type()
            )),
        })
}
