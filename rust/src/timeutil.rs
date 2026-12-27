//! Tiny UTC time helpers (no `chrono` / `time` dependency): ISO-8601 with milliseconds, and the
//! `since` parser of the ledger API (`24h`, `7d`, or an ISO timestamp).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `2026-12-27T11:00:00.123+00:00` for a Unix time in milliseconds.
pub fn iso_from_millis(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let milli = ms.rem_euclid(1000);
    let (days, sod) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{milli:03}+00:00", sod / 3600, (sod % 3600) / 60, sod % 60)
}

pub fn now_millis() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_millis() as i64
}

pub fn now_iso() -> String {
    iso_from_millis(now_millis())
}

pub fn iso_at_offset(delta_ms: i64) -> String {
    iso_from_millis(now_millis() + delta_ms)
}

pub fn unix_secs() -> i64 {
    now_millis() / 1000
}

fn num(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parse the subset of ISO-8601 that `datetime.fromisoformat` accepts and that makes sense for a
/// log filter: `YYYY-MM-DD[T| ]HH:MM[:SS[.f{1,9}]][Z|±HH:MM]`, or a bare date. Naive times are UTC.
fn parse_iso_millis(text: &str) -> Option<i64> {
    let t = text.trim();
    let (date, rest) = match t.find(['T', 't', ' ']) {
        Some(i) => (&t[..i], Some(&t[i + 1..])),
        None => (t, None),
    };
    let mut dp = date.split('-');
    let (y, m, d) = (num(dp.next()?)?, num(dp.next()?)?, num(dp.next()?)?);
    if dp.next().is_some() || date.len() != 10 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let mut ms = days_from_civil(y, m as u32, d as u32) * 86_400_000;
    if let Some(rest) = rest {
        let (clock, offset_ms) = if let Some(c) = rest.strip_suffix(['Z', 'z']) {
            (c, 0)
        } else if let Some(i) = rest.rfind(['+', '-']).filter(|i| *i >= 4) {
            let sign = if rest.as_bytes()[i] == b'-' { -1 } else { 1 };
            let mut op = rest[i + 1..].split(':');
            let (oh, om) = (num(op.next()?)?, op.next().map(num).unwrap_or(Some(0))?);
            (&rest[..i], sign * (oh * 3_600_000 + om * 60_000))
        } else {
            (rest, 0)
        };
        let mut cp = clock.split(':');
        let h = num(cp.next()?)?;
        let mi = num(cp.next()?)?;
        let (s, frac) = match cp.next() {
            Some(sec) => match sec.split_once('.') {
                Some((s, f)) if !f.is_empty() && f.len() <= 9 => (num(s)?, (num(f)? * 10_i64.pow(9 - f.len() as u32)) / 1_000_000),
                Some(_) => return None,
                None => (num(sec)?, 0),
            },
            None => (0, 0),
        };
        if cp.next().is_some() || h > 23 || mi > 59 || s > 59 {
            return None;
        }
        ms += h * 3_600_000 + mi * 60_000 + s * 1000 + frac - offset_ms;
    }
    Some(ms)
}

/// `"24h"` / `"7d"` / an ISO timestamp -> an ISO timestamp usable in `ts >= ?`.
pub fn parse_since(value: Option<&str>) -> Result<Option<String>, String> {
    let Some(value) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let compact: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(unit) = compact.chars().last().filter(|c| "smhdw".contains(*c)) {
        if let Some(n) = num(&compact[..compact.len() - 1]) {
            let secs = match unit {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                _ => 604_800,
            };
            return Ok(Some(iso_at_offset(-n.saturating_mul(secs).saturating_mul(1000))));
        }
    }
    match parse_iso_millis(value) {
        Some(ms) => Ok(Some(iso_from_millis(ms))),
        None => Err(format!("since must look like 24h, 7d or an ISO timestamp, got {}", crate::jsonx::py_repr(&serde_json::Value::String(value.to_string())))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_format_and_roundtrip() {
        assert_eq!(iso_from_millis(0), "1970-01-01T00:00:00.000+00:00");
        assert_eq!(iso_from_millis(1_798_369_200_123), "2026-12-27T11:00:00.123+00:00");
        assert_eq!(parse_iso_millis("2026-12-27T11:00:00.123Z"), Some(1_798_369_200_123));
        assert_eq!(parse_iso_millis("2026-12-27T19:00:00+08:00"), Some(1_798_369_200_000));
        assert_eq!(parse_iso_millis("2026-12-27"), Some(1_798_329_600_000));
        assert_eq!(parse_iso_millis("yesterday"), None);
    }

    #[test]
    fn since_forms() {
        assert!(parse_since(Some("24h")).unwrap().is_some());
        assert_eq!(parse_since(Some("2999-01-01T00:00:00Z")).unwrap().unwrap(), "2999-01-01T00:00:00.000+00:00");
        assert!(parse_since(Some("yesterday")).is_err());
        assert_eq!(parse_since(None).unwrap(), None);
        assert_eq!(parse_since(Some("  ")).unwrap(), None);
    }
}
