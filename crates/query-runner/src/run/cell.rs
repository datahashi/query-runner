//! The answer's cell encoding, shared by every driver.
//!
//! | Value | JSON |
//! |---|---|
//! | integer of any width | number |
//! | decimal | number with the warehouse's scale; `NaN`, `Infinity`, `-Infinity` as strings |
//! | float | number; `NaN`, `Infinity`, `-Infinity` as strings |
//! | bytes | standard base64 string |
//! | UUID | lowercase hyphenated string |
//! | date | RFC 3339 UTC midnight, `2026-08-15T00:00:00Z` |
//! | timestamp | RFC 3339 UTC, trailing fractional zeros dropped |
//! | time of day | `13:45:30.5` |
//! | time with offset | `13:45:30+02:00` |
//! | interval | ISO 8601 duration as Postgres writes it in `iso_8601` style, `P1Y2M3DT4H5M6.5S` |
//! | JSON | the JSON value |
//! | list, array | array |
//! | struct, named tuple, map | object |

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};
use serde_json::{Number, Value};

use super::RunError;

fn malformed(what: &str) -> RunError {
    RunError::Unreachable {
        detail: Some(format!("invalid {what} value")),
    }
}

/// An exact number written from its decimal text.
pub(crate) fn number_text(text: &str) -> Result<Value, RunError> {
    serde_json::from_str::<Number>(text)
        .map(Value::Number)
        .map_err(|_| malformed("number"))
}

/// A decimal `unscaled` × 10^−`scale`, written with its scale.
pub(crate) fn decimal(unscaled: i128, scale: u32) -> Result<Value, RunError> {
    let digits = unscaled.unsigned_abs().to_string();
    let sign = if unscaled < 0 { "-" } else { "" };
    let scale = scale as usize;
    if scale == 0 {
        return number_text(&format!("{sign}{digits}"));
    }
    let digits = format!("{digits:0>width$}", width = scale + 1);
    let (whole, fraction) = digits.split_at(digits.len() - scale);
    number_text(&format!("{sign}{whole}.{fraction}"))
}

/// A float; non-finite values, which JSON numbers cannot hold, are strings.
pub(crate) fn float(value: f64) -> Result<Value, RunError> {
    if value.is_nan() {
        return Ok(Value::String("NaN".into()));
    }
    if value.is_infinite() {
        let text = if value > 0.0 { "Infinity" } else { "-Infinity" };
        return Ok(Value::String(text.into()));
    }
    let text = if value == 0.0 && value.is_sign_positive() {
        "0".to_owned()
    } else {
        value.to_string()
    };
    number_text(&text)
}

/// A 32-bit float, written with the digits that round-trip at 32 bits.
pub(crate) fn float32(value: f32) -> Result<Value, RunError> {
    if !value.is_finite() || value == 0.0 {
        return float(f64::from(value));
    }
    number_text(&value.to_string())
}

pub(crate) fn bytes(raw: &[u8]) -> Value {
    Value::String(STANDARD.encode(raw))
}

pub(crate) fn uuid(raw: &[u8]) -> Result<Value, RunError> {
    let raw: [u8; 16] = raw.try_into().map_err(|_| malformed("uuid"))?;
    let hex = hex::encode(raw);
    Ok(Value::String(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )))
}

pub(crate) fn uuid_text(text: &str) -> Result<Value, RunError> {
    let hex_only: String = text.chars().filter(|&c| c != '-').collect();
    uuid(&hex::decode(hex_only).map_err(|_| malformed("uuid"))?)
}

pub(crate) fn date(date: NaiveDate) -> Value {
    Value::String(format!("{}T00:00:00Z", date.format("%Y-%m-%d")))
}

pub(crate) fn timestamp(dt: DateTime<Utc>) -> Value {
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        dt.year(),
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
    );
    Value::String(format!("{base}{}Z", fraction(dt.nanosecond())))
}

/// `.5` for half a second, empty for none.
fn fraction(nanos: u32) -> String {
    if nanos == 0 {
        return String::new();
    }
    let digits = format!("{nanos:09}");
    format!(".{}", digits.trim_end_matches('0'))
}

fn clock(micros: i64) -> String {
    let secs = micros.div_euclid(1_000_000);
    let rest = micros.rem_euclid(1_000_000) as u32;
    format!(
        "{:02}:{:02}:{:02}{}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        fraction(rest * 1_000)
    )
}

/// A time of day from microseconds since midnight.
pub(crate) fn time(micros: i64) -> Value {
    Value::String(clock(micros))
}

/// A time of day with its UTC offset in seconds east.
pub(crate) fn time_with_offset(micros: i64, offset_east_secs: i64) -> Value {
    let sign = if offset_east_secs < 0 { '-' } else { '+' };
    let abs = offset_east_secs.unsigned_abs();
    let mut out = format!(
        "{}{sign}{:02}:{:02}",
        clock(micros),
        abs / 3600,
        (abs % 3600) / 60
    );
    if !abs.is_multiple_of(60) {
        out.push_str(&format!(":{:02}", abs % 60));
    }
    Value::String(out)
}

/// An interval as Postgres writes it in `iso_8601` style: each part keeps its own sign.
pub(crate) fn interval(months: i64, days: i64, micros: i64) -> Value {
    if months == 0 && days == 0 && micros == 0 {
        return Value::String("PT0S".into());
    }
    let mut out = String::from("P");
    let (years, months) = (months / 12, months % 12);
    for (amount, unit) in [(years, 'Y'), (months, 'M'), (days, 'D')] {
        if amount != 0 {
            out.push_str(&format!("{amount}{unit}"));
        }
    }
    if micros != 0 {
        out.push('T');
        let hours = micros / 3_600_000_000;
        let minutes = (micros % 3_600_000_000) / 60_000_000;
        let seconds = micros % 60_000_000;
        if hours != 0 {
            out.push_str(&format!("{hours}H"));
        }
        if minutes != 0 {
            out.push_str(&format!("{minutes}M"));
        }
        if seconds != 0 {
            let sign = if seconds < 0 { "-" } else { "" };
            let abs = seconds.unsigned_abs();
            out.push_str(&format!(
                "{sign}{}{}S",
                abs / 1_000_000,
                fraction((abs % 1_000_000) as u32 * 1_000)
            ));
        }
    }
    Value::String(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intervals_follow_the_postgres_iso_8601_style() {
        let cases = [
            ((0, 0, 0), "PT0S"),
            ((14, 3, 14_706_500_000), "P1Y2M3DT4H5M6.5S"),
            ((-14, 3, -14_706_500_000), "P-1Y-2M3DT-4H-5M-6.5S"),
            ((0, 0, 500_000), "PT0.5S"),
            ((0, 1, 0), "P1D"),
        ];
        for ((months, days, micros), want) in cases {
            assert_eq!(interval(months, days, micros), Value::String(want.into()));
        }
    }

    #[test]
    fn times_and_offsets() {
        assert_eq!(time(49_530_000_000), Value::String("13:45:30".into()));
        assert_eq!(time(49_530_120_000), Value::String("13:45:30.12".into()));
        assert_eq!(
            time_with_offset(49_530_000_000, -9_000),
            Value::String("13:45:30-02:30".into())
        );
        assert_eq!(
            time_with_offset(0, 0),
            Value::String("00:00:00+00:00".into())
        );
    }

    #[test]
    fn decimals_keep_their_scale() {
        assert_eq!(decimal(12_345, 2).unwrap().to_string(), "123.45");
        assert_eq!(decimal(-5, 3).unwrap().to_string(), "-0.005");
        assert_eq!(decimal(0, 2).unwrap().to_string(), "0.00");
    }

    #[test]
    fn non_finite_floats_are_strings() {
        assert_eq!(float(f64::NAN).unwrap(), Value::String("NaN".into()));
        assert_eq!(
            float(f64::NEG_INFINITY).unwrap(),
            Value::String("-Infinity".into())
        );
        assert_eq!(float32(1.1).unwrap().to_string(), "1.1");
    }

    #[test]
    fn uuids_are_hyphenated() {
        assert_eq!(
            uuid_text("550E8400E29B41D4A716446655440000").unwrap(),
            Value::String("550e8400-e29b-41d4-a716-446655440000".into())
        );
    }
}
