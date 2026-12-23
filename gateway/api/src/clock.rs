//! Times as the TypeScript API writes them.

use std::time::SystemTime;

const DAY_MS: i64 = 86_400_000;

/// `new Date().toISOString()`.
pub fn now_iso() -> String {
    iso(unix_ms()).unwrap_or_default()
}

/// The minute the per-process guards count in.
pub fn minute() -> u64 {
    u64::try_from(unix_ms() / 60_000).unwrap_or_default()
}

/// `Date.now()`.
pub fn unix_ms() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| {
        i64::try_from(since.as_millis()).unwrap_or(i64::MAX)
    })
}

/// `new Date(text).toISOString()` of a timestamptz Postgres wrote as text: milliseconds cut, not rounded, and UTC.
pub fn iso_from_postgres(text: &str) -> Option<String> {
    iso(ms_from_postgres(text.as_bytes())?)
}

/// `Date.parse` of a timestamptz as jsonb writes it (2026-11-29T14:30:00.123456+00:00): milliseconds since the epoch.
pub fn ms_from_json(text: &str) -> Option<i64> {
    let mut bytes = text.as_bytes().to_vec();
    match bytes.get_mut(10) {
        Some(separator) if *separator == b'T' => *separator = b' ',
        _ => return None,
    }
    ms_from_postgres(&bytes)
}

/// Parses an ISO-8601 or Postgres timestamp (`T` or space separator, 0..=6 fractional digits, `Z` or `±HH[:MM]`)
/// with strict calendar-day validation into epoch milliseconds (truncated, matching `Date.parse`).
pub fn ms_from_iso(text: &str) -> Option<i64> {
    let mut bytes = text.as_bytes().to_vec();
    if bytes.get(10) == Some(&b'T') {
        bytes[10] = b' ';
    }
    if bytes.last() == Some(&b'Z') {
        bytes.pop();
        bytes.extend_from_slice(b"+00");
    }
    let y = std::str::from_utf8(bytes.get(0..4)?)
        .ok()?
        .parse::<i64>()
        .ok()?;
    let m = std::str::from_utf8(bytes.get(5..7)?)
        .ok()?
        .parse::<i64>()
        .ok()?;
    let d = std::str::from_utf8(bytes.get(8..10)?)
        .ok()?
        .parse::<i64>()
        .ok()?;
    if y == 0 || !valid_calendar_day(y, m, d) {
        return None;
    }
    ms_from_postgres(&bytes)
}

/// Parses `YYYY-MM-DD` (valid Gregorian calendar day, year 0001..=9999) into days since `1970-01-01`.
pub fn days_from_date(text: &str) -> Option<i64> {
    let b = text.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let num = |at: usize, len: usize| -> Option<i64> {
        let slice = b.get(at..at + len)?;
        slice.iter().all(u8::is_ascii_digit).then(|| {
            slice
                .iter()
                .fold(0i64, |acc, byte| acc * 10 + i64::from(byte - b'0'))
        })
    };
    let (year, month, day) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    if year == 0 || !valid_calendar_day(year, month, day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

fn valid_calendar_day(year: i64, month: i64, day: i64) -> bool {
    if day <= 0 {
        return false;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    day <= max
}

fn ms_from_postgres(bytes: &[u8]) -> Option<i64> {
    let number = |at: usize, length: usize| -> Option<i64> {
        let digits = bytes.get(at..at + length)?;
        digits.iter().all(u8::is_ascii_digit).then(|| {
            digits
                .iter()
                .fold(0, |value, digit| value * 10 + i64::from(digit - b'0'))
        })
    };
    let separated = [(4, b'-'), (7, b'-'), (10, b' '), (13, b':'), (16, b':')]
        .iter()
        .all(|(at, separator)| bytes.get(*at) == Some(separator));
    if !separated {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 2)?, number(8, 2)?);
    let (hour, minute, second) = (number(11, 2)?, number(14, 2)?, number(17, 2)?);
    let in_range = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60;
    if !in_range {
        return None;
    }
    let mut at = 19;
    let mut millis = 0;
    if bytes.get(at) == Some(&b'.') {
        let digits = bytes[at + 1..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=6).contains(&digits) {
            return None;
        }
        for place in 0..3 {
            let digit = if place < digits {
                number(at + 1 + place, 1)?
            } else {
                0
            };
            millis = millis * 10 + digit;
        }
        at += 1 + digits;
    }
    let sign = match bytes.get(at)? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours = number(at + 1, 2)?;
    let minutes = match bytes.get(at + 3..)? {
        [] => 0,
        [b':', _, _] => number(at + 4, 2)?,
        _ => return None,
    };
    let offset = sign * (hours * 60 + minutes) * 60_000;
    let time = ((hour * 60 + minute) * 60 + second) * 1000 + millis;
    Some(days_from_civil(year, month, day) * DAY_MS + time - offset)
}

/// Nothing for a year that does not fit in four digits.
pub fn iso(ms: i64) -> Option<String> {
    let (year, month, day) = civil_from_days(ms.div_euclid(DAY_MS));
    let time = ms.rem_euclid(DAY_MS);
    let (hour, minute) = (time / 3_600_000, time / 60_000 % 60);
    let (second, millis) = (time / 1000 % 60, time % 1000);
    (0..=9999).contains(&year).then(|| {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
    })
}

/// Days since 1970-01-01 in the proleptic Gregorian calendar, counted in 400-year eras that start on 1 March.
pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let day = days.rem_euclid(146_097);
    let of_era = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let of_year = day - (365 * of_era + of_era / 4 - of_era / 100);
    let shifted = (5 * of_year + 2) / 153;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = era * 400 + of_era + i64::from(month <= 2);
    (year, month, of_year - (153 * shifted + 2) / 5 + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_text_reads_as_javascript_reads_it() {
        for (text, expected) in [
            ("2026-11-29 14:30:00+00", "2026-11-29T14:30:00.000Z"),
            ("2026-11-29 14:30:00.5+00", "2026-11-29T14:30:00.500Z"),
            ("2026-11-29 14:30:00.12+00", "2026-11-29T14:30:00.120Z"),
            ("2026-11-29 14:30:12.9996+00", "2026-11-29T14:30:12.999Z"),
            ("2026-11-29 14:30:00.123456+00", "2026-11-29T14:30:00.123Z"),
            ("2026-11-29 14:30:00.001999+00", "2026-11-29T14:30:00.001Z"),
            ("2026-11-29 20:00:00.25+05:30", "2026-11-29T14:30:00.250Z"),
            ("2026-12-31 23:30:00-02", "2027-01-01T01:30:00.000Z"),
            ("2027-01-01 00:15:00+01", "2026-12-31T23:15:00.000Z"),
            ("2024-02-29 12:00:00+00", "2024-02-29T12:00:00.000Z"),
            ("2024-03-01 00:00:00+14", "2024-02-29T10:00:00.000Z"),
            ("2000-02-29 00:00:00-03:30", "2000-02-29T03:30:00.000Z"),
            ("1969-12-31 23:59:59.999+00", "1969-12-31T23:59:59.999Z"),
            ("0001-01-01 00:00:00+00", "0001-01-01T00:00:00.000Z"),
            ("9999-12-31 23:59:59+00", "9999-12-31T23:59:59.000Z"),
        ] {
            assert_eq!(iso_from_postgres(text).as_deref(), Some(expected), "{text}");
        }
    }

    #[test]
    fn other_text_is_refused() {
        for text in [
            "",
            "infinity",
            "-infinity",
            "2026-11-29",
            "2026-11-29T14:30:00Z",
            "2026-11-29 14:30:00",
            "2026-11-29 14:30:00.+00",
            "2026-11-29 14:30:00.1234567+00",
            "2026-11-29 14:30:00+0",
            "2026-11-29 14:30:00+00 BC",
            "2026-13-29 14:30:00+00",
            "2026-00-29 14:30:00+00",
            "2026-11-29 24:30:00+00",
            "10000-01-01 00:00:00+00",
            "Sun Nov 29 14:30:00 2026 UTC",
            "9999-12-31 23:59:59-01",
            "2026-11-29 14:30:00é00",
        ] {
            assert_eq!(iso_from_postgres(text), None, "{text}");
        }
    }

    #[test]
    fn jsonb_timestamps_read_as_date_parse_reads_them() {
        assert_eq!(ms_from_json("1970-01-01T00:00:01.5+00:00"), Some(1500));
        assert_eq!(
            ms_from_json("2026-11-29T20:00:00.123456+05:30"),
            ms_from_postgres(b"2026-11-29 14:30:00.123+00")
        );
        for text in ["", "1970-01-01 00:00:01+00:00", "1970-01-01T00:00:01", "x"] {
            assert_eq!(ms_from_json(text), None, "{text}");
        }
    }

    #[test]
    fn every_day_survives_the_calendar() {
        for days in -800_000..800_000 {
            let (year, month, day) = civil_from_days(days);
            assert_eq!(days_from_civil(year, month, day), days);
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(20_786), (2026, 11, 29));
    }

    #[test]
    fn now_is_written_as_to_iso_string_writes_it() {
        let now = now_iso();
        let pattern: String = now
            .chars()
            .map(|c| if c.is_ascii_digit() { '0' } else { c })
            .collect();
        assert_eq!(pattern, "0000-00-00T00:00:00.000Z");
        assert!(minute() > 29_000_000);
    }

    #[test]
    fn ms_from_iso_and_days_from_date() {
        assert_eq!(ms_from_iso("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(ms_from_iso("1970-01-01 00:00:00.123999+00"), Some(123));
        assert_eq!(
            ms_from_iso("2024-02-29T00:00:00.000Z")
                .and_then(iso)
                .as_deref(),
            Some("2024-02-29T00:00:00.000Z")
        );
        assert_eq!(ms_from_iso("2023-02-29T00:00:00Z"), None);
        assert_eq!(ms_from_iso("0000-01-01T00:00:00Z"), None);
        assert_eq!(days_from_date("1970-01-01"), Some(0));
        assert_eq!(days_from_date("1970-01-02"), Some(1));
        assert_eq!(days_from_date("2023-02-29"), None);
        assert_eq!(days_from_date("2024-02-29"), Some(19_782));
    }
}
