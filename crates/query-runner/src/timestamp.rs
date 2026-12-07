//! RFC 3339 UTC timestamp formatting and parsing for audit records.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECONDS_PER_DAY: i64 = 86_400;
const NANOS_PER_SECOND: u32 = 1_000_000_000;

/// Constructs a UTC [`SystemTime`] from calendar fields and nanoseconds.
pub fn utc_timestamp(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nanos: u32,
) -> SystemTime {
    let days = days_from_civil(i64::from(year), month, day);
    let secs = days * SECONDS_PER_DAY
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);
    system_time_from_unix(secs, nanos)
}

/// Formats a [`SystemTime`] as an RFC 3339 UTC timestamp, omitting trailing
/// fractional zeros.
pub(crate) fn format_rfc3339_utc(time: SystemTime) -> String {
    let (secs, nanos) = unix_from_system_time(time);
    let days = secs.div_euclid(SECONDS_PER_DAY);
    let day_secs = secs.rem_euclid(SECONDS_PER_DAY) as u32;
    let (year, month, day) = civil_from_days(days);
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;

    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        let padded = format!("{nanos:09}");
        let frac = padded.trim_end_matches('0');
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{frac}Z")
    }
}

/// Parses an RFC 3339 timestamp string into a [`SystemTime`].
pub(crate) fn parse_rfc3339(raw: &str) -> Result<SystemTime, String> {
    let bytes = raw.as_bytes();
    if bytes.len() < 20 {
        return Err(format!("invalid rfc3339 timestamp {raw:?}"));
    }
    let year: i64 = parse_digits(&raw[0..4])?;
    expect_byte(bytes[4], b'-', raw)?;
    let month: u32 = parse_digits(&raw[5..7])?;
    expect_byte(bytes[7], b'-', raw)?;
    let day: u32 = parse_digits(&raw[8..10])?;
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return Err(format!("invalid rfc3339 separator in {raw:?}"));
    }
    let hour: u32 = parse_digits(&raw[11..13])?;
    expect_byte(bytes[13], b':', raw)?;
    let minute: u32 = parse_digits(&raw[14..16])?;
    expect_byte(bytes[16], b':', raw)?;
    let second: u32 = parse_digits(&raw[17..19])?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(format!("out-of-range rfc3339 timestamp {raw:?}"));
    }

    let mut rest = &raw[19..];
    let nanos = if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return Err(format!("empty fractional seconds in {raw:?}"));
        }
        let frac_str = &after_dot[..frac_len];
        rest = &after_dot[frac_len..];
        parse_nanos(frac_str)?
    } else {
        0
    };

    let offset_secs: i64 = match rest {
        "Z" | "z" => 0,
        _ => parse_offset(rest, raw)?,
    };

    let clamped_second = second.min(59);
    let days = days_from_civil(year, month, day);
    let utc_secs = days * SECONDS_PER_DAY
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(clamped_second)
        - offset_secs;

    Ok(system_time_from_unix(utc_secs, nanos))
}

fn parse_digits<T: std::str::FromStr>(slice: &str) -> Result<T, String> {
    if !slice.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("expected digits, found {slice:?}"));
    }
    slice
        .parse::<T>()
        .map_err(|_| format!("invalid integer {slice:?}"))
}

fn expect_byte(got: u8, want: u8, raw: &str) -> Result<(), String> {
    if got == want {
        Ok(())
    } else {
        Err(format!("invalid rfc3339 timestamp {raw:?}"))
    }
}

fn parse_nanos(frac: &str) -> Result<u32, String> {
    let mut nanos: u32 = 0;
    let mut scale: u32 = 100_000_000;
    for b in frac.bytes().take(9) {
        nanos += u32::from(b - b'0') * scale;
        scale /= 10;
    }
    Ok(nanos)
}

fn parse_offset(rest: &str, raw: &str) -> Result<i64, String> {
    let bytes = rest.as_bytes();
    if bytes.len() != 6 || bytes[3] != b':' {
        return Err(format!("invalid timezone offset in {raw:?}"));
    }
    let sign: i64 = match bytes[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return Err(format!("invalid timezone offset in {raw:?}")),
    };
    let hours: u32 = parse_digits(&rest[1..3])?;
    let minutes: u32 = parse_digits(&rest[4..6])?;
    if hours > 23 || minutes > 59 {
        return Err(format!("out-of-range timezone offset in {raw:?}"));
    }
    Ok(sign * (i64::from(hours) * 3_600 + i64::from(minutes) * 60))
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn system_time_from_unix(secs: i64, nanos: u32) -> SystemTime {
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, nanos)
    } else if nanos == 0 {
        UNIX_EPOCH - Duration::new(secs.unsigned_abs(), 0)
    } else {
        // WHY: a negative timestamp with sub-second nanoseconds sits after floor(secs).
        let abs_secs = (secs + 1).unsigned_abs();
        UNIX_EPOCH - Duration::new(abs_secs, NANOS_PER_SECOND - nanos)
    }
}

fn unix_from_system_time(time: SystemTime) -> (i64, u32) {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => (dur.as_secs() as i64, dur.subsec_nanos()),
        Err(err) => {
            let dur = err.duration();
            if dur.subsec_nanos() == 0 {
                (-(dur.as_secs() as i64), 0)
            } else {
                (
                    -(dur.as_secs() as i64) - 1,
                    NANOS_PER_SECOND - dur.subsec_nanos(),
                )
            }
        }
    }
}

// Howard Hinnant's civil-calendar conversion (proleptic Gregorian).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

pub(crate) mod serde_opt {
    use std::time::SystemTime;

    use serde::{Deserialize, Deserializer, Serializer};

    use super::{format_rfc3339_utc, parse_rfc3339};

    pub(crate) fn serialize<S>(value: &Option<SystemTime>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(time) => serializer.serialize_str(&format_rfc3339_utc(*time)),
            None => serializer.serialize_str("0001-01-01T00:00:00Z"),
        }
    }

    pub(crate) fn deserialize<'de, D>(deserializer: D) -> Result<Option<SystemTime>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Option::<String>::deserialize(deserializer)?;
        match raw {
            None => Ok(None),
            Some(text) if text.is_empty() => Ok(None),
            Some(text) => parse_rfc3339(&text)
                .map(Some)
                .map_err(serde::de::Error::custom),
        }
    }
}
