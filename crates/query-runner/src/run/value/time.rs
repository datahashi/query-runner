//! Postgres dates, times, timestamps and intervals, in binary and text form.

use chrono::{
    DateTime, Duration as ChronoDuration, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime,
    TimeZone, Timelike, Utc,
};
use serde_json::Value;

use crate::run::{RunError, cell};

use super::{PG_EPOCH_UNIX_SECS, decode_err, format_datetime_utc};

pub(super) fn decode_date_binary(raw: &[u8]) -> Result<Value, RunError> {
    let bytes: [u8; 4] = raw
        .try_into()
        .map_err(|_| decode_err("invalid date length"))?;
    let days = i32::from_be_bytes(bytes);
    if days == i32::MAX {
        return Ok(Value::String("infinity".into()));
    }
    if days == i32::MIN {
        return Ok(Value::String("-infinity".into()));
    }
    let pg_epoch = NaiveDate::from_ymd_opt(2000, 1, 1).expect("2000-01-01 is valid");
    let date = pg_epoch
        .checked_add_signed(ChronoDuration::days(i64::from(days)))
        .ok_or_else(|| decode_err("date out of range"))?;
    Ok(cell::date(date))
}

pub(super) fn decode_date_text(text: &str) -> Result<Value, RunError> {
    if text == "infinity" || text == "-infinity" {
        return Ok(Value::String(text.to_owned()));
    }
    let date =
        NaiveDate::parse_from_str(text, "%Y-%m-%d").map_err(|_| decode_err("invalid date text"))?;
    Ok(cell::date(date))
}

pub(super) fn decode_time_binary(raw: &[u8]) -> Result<Value, RunError> {
    let bytes: [u8; 8] = raw
        .try_into()
        .map_err(|_| decode_err("invalid time length"))?;
    Ok(cell::time(i64::from_be_bytes(bytes)))
}

fn time_micros(text: &str) -> Result<i64, RunError> {
    let time = NaiveTime::parse_from_str(text, "%H:%M:%S%.f")
        .map_err(|_| decode_err("invalid time text"))?;
    Ok(i64::from(time.num_seconds_from_midnight()) * 1_000_000
        + i64::from(time.nanosecond() / 1_000))
}

pub(super) fn decode_time_text(text: &str) -> Result<Value, RunError> {
    Ok(cell::time(time_micros(text)?))
}

pub(super) fn decode_timetz_binary(raw: &[u8]) -> Result<Value, RunError> {
    if raw.len() != 12 {
        return Err(decode_err("invalid timetz binary length"));
    }
    let micros = i64::from_be_bytes(raw[0..8].try_into().expect("8 bytes"));
    // WHY: Postgres stores the zone as seconds west of UTC (UTC+02:30 is -9000).
    let tz_west_secs = i32::from_be_bytes(raw[8..12].try_into().expect("4 bytes"));
    Ok(cell::time_with_offset(micros, -i64::from(tz_west_secs)))
}

pub(super) fn decode_timetz_text(text: &str) -> Result<Value, RunError> {
    let split = text
        .rfind(['+', '-'])
        .ok_or_else(|| decode_err("invalid timetz text"))?;
    let (clock, offset) = text.split_at(split);
    let offset = parse_short_offset(offset)?;
    Ok(cell::time_with_offset(
        time_micros(clock)?,
        i64::from(offset.local_minus_utc()),
    ))
}

pub(super) fn decode_timestamp_binary(raw: &[u8]) -> Result<Value, RunError> {
    let bytes: [u8; 8] = raw
        .try_into()
        .map_err(|_| decode_err("invalid timestamp length"))?;
    let micros = i64::from_be_bytes(bytes);
    if micros == i64::MAX {
        return Ok(Value::String("infinity".into()));
    }
    if micros == i64::MIN {
        return Ok(Value::String("-infinity".into()));
    }
    let unix_secs = PG_EPOCH_UNIX_SECS + micros.div_euclid(1_000_000);
    let nanos = (micros.rem_euclid(1_000_000) as u32) * 1_000;
    let dt = DateTime::<Utc>::from_timestamp(unix_secs, nanos)
        .ok_or_else(|| decode_err("timestamp out of range"))?;
    Ok(Value::String(format_datetime_utc(dt)))
}

pub(super) fn decode_timestamp_text(text: &str) -> Result<Value, RunError> {
    if text == "infinity" || text == "-infinity" {
        return Ok(Value::String(text.to_owned()));
    }
    // Check if the timestamp has a trailing timezone offset (+HH, +HH:MM, +HH:MM:SS, Z).
    let normalized = text.replace(' ', "T");
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Ok(Value::String(format_datetime_utc(dt.with_timezone(&Utc))));
    }
    // Postgres often emits short offsets like `+00` or `+02` without `:00`.
    if let Some((main, offset_str)) = split_pg_tz_offset(&normalized) {
        let offset = parse_short_offset(offset_str)?;
        let naive = parse_naive_datetime(main)?;
        let dt = offset
            .from_local_datetime(&naive)
            .single()
            .ok_or_else(|| decode_err("ambiguous timestamp offset"))?;
        return Ok(Value::String(format_datetime_utc(dt.with_timezone(&Utc))));
    }
    let naive = parse_naive_datetime(&normalized)?;
    Ok(Value::String(format_datetime_utc(
        DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc),
    )))
}

fn parse_naive_datetime(s: &str) -> Result<NaiveDateTime, RunError> {
    NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S"))
        .map_err(|_| decode_err("invalid timestamp text"))
}

fn split_pg_tz_offset(s: &str) -> Option<(&str, &str)> {
    let t_idx = s.find('T')?;
    let time_part = &s[t_idx + 1..];
    let sign_rel = time_part.rfind(['+', '-'])?;
    let split = t_idx + 1 + sign_rel;
    Some((&s[..split], &s[split..]))
}

fn parse_short_offset(off: &str) -> Result<FixedOffset, RunError> {
    let sign = match off.as_bytes().first() {
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return Err(decode_err("invalid timezone offset sign")),
    };
    let parts: Vec<&str> = off[1..].split(':').collect();
    let hours: i32 = parts
        .first()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| decode_err("invalid timezone offset hours"))?;
    let mins: i32 = parts
        .get(1)
        .map(|p| {
            p.parse()
                .map_err(|_| decode_err("invalid timezone offset minutes"))
        })
        .transpose()?
        .unwrap_or(0);
    let secs: i32 = parts
        .get(2)
        .map(|p| {
            p.parse()
                .map_err(|_| decode_err("invalid timezone offset seconds"))
        })
        .transpose()?
        .unwrap_or(0);
    let total = sign * (hours * 3600 + mins * 60 + secs);
    FixedOffset::east_opt(total).ok_or_else(|| decode_err("timezone offset out of range"))
}

pub(super) fn decode_interval_binary(raw: &[u8]) -> Result<Value, RunError> {
    if raw.len() != 16 {
        return Err(decode_err("invalid interval binary length"));
    }
    let micros = i64::from_be_bytes(raw[0..8].try_into().expect("8 bytes"));
    let days = i32::from_be_bytes(raw[8..12].try_into().expect("4 bytes"));
    let months = i32::from_be_bytes(raw[12..16].try_into().expect("4 bytes"));
    Ok(cell::interval(i64::from(months), i64::from(days), micros))
}

pub(super) fn decode_interval_text(text: &str) -> Result<Value, RunError> {
    let mut months: i32 = 0;
    let mut days: i32 = 0;
    let mut micros: i64 = 0;
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i];
        if tok.contains(':') {
            micros += parse_hms_micros(tok)?;
            i += 1;
            continue;
        }
        if i + 1 < tokens.len() {
            let val: i32 = tok
                .parse()
                .map_err(|_| decode_err("invalid interval component"))?;
            let unit = tokens[i + 1];
            match unit {
                "year" | "years" => months += val * 12,
                "mon" | "mons" => months += val,
                "day" | "days" => days += val,
                _ => return Err(decode_err("unsupported interval unit")),
            }
            i += 2;
            continue;
        }
        return Err(decode_err("unrecognized interval text"));
    }
    Ok(cell::interval(i64::from(months), i64::from(days), micros))
}

fn parse_hms_micros(tok: &str) -> Result<i64, RunError> {
    let (sign, rest) = if let Some(r) = tok.strip_prefix('-') {
        (-1_i64, r)
    } else if let Some(r) = tok.strip_prefix('+') {
        (1_i64, r)
    } else {
        (1_i64, tok)
    };
    let mut parts = rest.split(':');
    let hours: i64 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| decode_err("invalid interval hours"))?;
    let mins: i64 = parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| decode_err("invalid interval minutes"))?;
    let sec_part = parts
        .next()
        .ok_or_else(|| decode_err("invalid interval seconds"))?;
    let (secs, frac_micros) = if let Some((s, f)) = sec_part.split_once('.') {
        let secs: i64 = s
            .parse()
            .map_err(|_| decode_err("invalid interval seconds"))?;
        let mut padded = f.to_owned();
        while padded.len() < 6 {
            padded.push('0');
        }
        let frac: i64 = padded[..6]
            .parse()
            .map_err(|_| decode_err("invalid interval fractional seconds"))?;
        (secs, frac)
    } else {
        let secs: i64 = sec_part
            .parse()
            .map_err(|_| decode_err("invalid interval seconds"))?;
        (secs, 0)
    };
    Ok(sign * ((hours * 3600 + mins * 60 + secs) * 1_000_000 + frac_micros))
}
