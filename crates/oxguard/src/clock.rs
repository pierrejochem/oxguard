//! Calendar arithmetic without a time zone database: everything here is UTC.

/// Year, month, day, hour, minute, second of an epoch time (Howard Hinnant's civil-from-days).
pub fn civil(t: i64) -> (i64, i64, i64, i64, i64, i64) {
    let days = t.div_euclid(86_400);
    let secs = t.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d, secs / 3600, secs % 3600 / 60, secs % 60)
}

/// `2015-01-01 00:10:00`.
pub fn ymd_hms(t: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil(t);
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02}")
}

/// `2015-01-01T00:10:00+0000`, the layout of `journalctl -o short-iso`.
pub fn iso_utc(t: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil(t);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+0000")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates() {
        assert_eq!(ymd_hms(0), "1970-01-01 00:00:00");
        assert_eq!(ymd_hms(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(iso_utc(951_782_400), "2000-02-29T00:00:00+0000");
        assert_eq!(iso_utc(-1), "1969-12-31T23:59:59+0000");
    }
}
