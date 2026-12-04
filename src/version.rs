//! RPM version comparison.
//!
//! The `rpmvercmp` core is the `sandogasa-rpmvercmp` crate: versions are
//! compared segment by segment, where a segment is a run of digits or a run
//! of letters. Numeric segments compare numerically (so 1.10 > 1.9); alpha
//! segments compare lexically. `~` sorts before everything, including the
//! end of the string (pre-release: 1.0~rc1 < 1.0). `^` sorts after the end
//! of the string but before any other character (post-release snapshot:
//! 1.0 < 1.0^git1 < 1.0.1). Separators (anything that is not alphanumeric,
//! `~`, or `^`) are skipped.
//!
//! `rpmvercmp(a, b)` returns `Ordering::Less` if a < b, `Equal` if a == b,
//! `Greater` if a > b.
//!
//! `compare_evr` is freshcrab's own EVR splitting on top of that core, and
//! it deliberately does NOT follow the crate's `compare_evr`: a huge epoch
//! saturates to `u64::MAX` instead of falling through to 0, a non-numeric
//! `:` prefix stays part of the version, and a trailing `-` yields an empty
//! release that compares equal to no release. The unit tests below pin all
//! three.

use std::cmp::Ordering;

// The segment comparison core lives in the `sandogasa-rpmvercmp` crate;
// `compare_evr` below keeps freshcrab's own EVR splitting (see the module
// docs) on top of it. The re-export keeps `crate::version::rpmvercmp` the
// name every caller already uses.
pub use sandogasa_rpmvercmp::rpmvercmp;

fn parse_epoch(version: &str) -> (u64, &str) {
    if let Some((epoch, rest)) = version.split_once(':') {
        if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) {
            // A huge epoch saturates to u64::MAX (it sorts above every
            // real epoch); falling through to 0 would sort it below everything.
            return (epoch.parse::<u64>().unwrap_or(u64::MAX), rest);
        }
    }
    (0, version)
}

/// Compare two (epoch:)version-release strings the way RPM does.
///
/// Accepts "1.0-1", "2:1.0-1", or a bare version. The epoch defaults to 0;
/// the release defaults to "".
pub fn compare_evr(a: &str, b: &str) -> Ordering {
    let (epoch_a, rest_a) = parse_epoch(a);
    let (epoch_b, rest_b) = parse_epoch(b);
    if epoch_a != epoch_b {
        return epoch_a.cmp(&epoch_b);
    }

    // The release is split on the LAST `-`: the version is everything
    // before it, the release everything after (RPM's parseEVR rule).
    let (version_a, release_a) = match rest_a.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (rest_a, ""),
    };
    let (version_b, release_b) = match rest_b.rsplit_once('-') {
        Some((v, r)) => (v, r),
        None => (rest_b, ""),
    };

    let rc = rpmvercmp(version_a, version_b);
    if rc != Ordering::Equal {
        return rc;
    }
    rpmvercmp(release_a, release_b)
}

/// True if `candidate` is a newer version than `current`.
pub fn is_newer(candidate: &str, current: &str) -> bool {
    compare_evr(candidate, current) == Ordering::Greater
}

/// Days from civil (Howard Hinnant's algorithm): days since 1970-01-01
/// on the proleptic Gregorian calendar. Turns an RFC 3339 date into
/// epoch seconds without a date library.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Days in a month on the proleptic Gregorian calendar (February has 29
/// on leap years).
fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parse an RFC 3339 timestamp (`2021-03-04T05:06:07Z`, with an
/// optional fractional second and a `Z` or numeric `±HH:MM` offset)
/// into epoch seconds. Returns None for anything that is not a valid
/// timestamp — the caller treats an unparsable date as "no date",
/// never as 0.
pub fn parse_rfc3339_to_epoch(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    // `YYYY-MM-DDTHH:MM:SS` is 19 bytes; a zone designator follows.
    // Every digit position must hold an ASCII digit: `str::parse`
    // would accept a leading `+`, so the check cannot be left to it.
    let digit_at = |at: usize| bytes.get(at).is_some_and(|b| b.is_ascii_digit());
    if bytes.len() < 20
        || !digit_at(0)
        || !digit_at(1)
        || !digit_at(2)
        || !digit_at(3)
        || bytes[4] != b'-'
        || !digit_at(5)
        || !digit_at(6)
        || bytes[7] != b'-'
        || !digit_at(8)
        || !digit_at(9)
        || (bytes[10] != b'T' && bytes[10] != b't')
        || !digit_at(11)
        || !digit_at(12)
        || bytes[13] != b':'
        || !digit_at(14)
        || !digit_at(15)
        || bytes[16] != b':'
        || !digit_at(17)
        || !digit_at(18)
    {
        return None;
    }
    let num = |start: usize, len: usize| -> Option<i64> {
        value.get(start..start + len)?.parse::<i64>().ok()
    };
    let year = num(0, 4)?;
    let month = num(5, 2)?;
    let day = num(8, 2)?;
    let hour = num(11, 2)?;
    let minute = num(14, 2)?;
    let second = num(17, 2)?;
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    // Optional fractional second (truncated: release dates compare at
    // second precision).
    let mut pos = 19;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let start = pos;
        while pos < bytes.len() && bytes[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == start {
            return None;
        }
    }
    let zone = value.get(pos..)?;
    let offset_seconds = if zone == "Z" || zone == "z" {
        0
    } else {
        let z = zone.as_bytes();
        if z.len() != 6
            || (z[0] != b'+' && z[0] != b'-')
            || z[3] != b':'
            || !z[1].is_ascii_digit()
            || !z[2].is_ascii_digit()
            || !z[4].is_ascii_digit()
            || !z[5].is_ascii_digit()
        {
            return None;
        }
        let hours = num(pos + 1, 2)?;
        let minutes = num(pos + 4, 2)?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        let offset = hours * 3600 + minutes * 60;
        if z[0] == b'+' {
            offset
        } else {
            -offset
        }
    };
    let days = days_from_civil(year, month, day);
    Some(days * 86_400 + hour * 3600 + minute * 60 + second - offset_seconds)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal() {
        assert_eq!(rpmvercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpmvercmp("2.3.4", "2.3.4"), Ordering::Equal);
    }

    #[test]
    fn numeric_segments() {
        // Numeric comparison: 1.10 > 1.9.
        assert_eq!(rpmvercmp("1.10", "1.9"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.9", "1.10"), Ordering::Less);
        assert_eq!(rpmvercmp("2.0", "10.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", "2.0"), Ordering::Less);
    }

    #[test]
    fn leading_zeros_ignored() {
        assert_eq!(rpmvercmp("1.01", "1.1"), Ordering::Equal);
        assert_eq!(rpmvercmp("1.001", "1.1"), Ordering::Equal);
    }

    #[test]
    fn alpha_segments() {
        assert_eq!(rpmvercmp("1.0a", "1.0b"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0b", "1.0a"), Ordering::Greater);
    }

    #[test]
    fn numeric_beats_alpha() {
        assert_eq!(rpmvercmp("1.01", "1.0a"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0a", "1.01"), Ordering::Less);
    }

    #[test]
    fn longer_is_newer() {
        assert_eq!(rpmvercmp("1.0", "1.0.1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0.1", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0", "1.0a"), Ordering::Less);
    }

    #[test]
    fn tilde_sorts_before_everything() {
        // Pre-release: 1.0~rc1 < 1.0.
        assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", "1.0~rc1"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0~rc1", "1.0~rc2"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~rc1~git2", "1.0~rc1"), Ordering::Less);
    }

    #[test]
    fn caret_sorts_after_end_before_char() {
        // Post-release snapshot: 1.0 < 1.0^git1 < 1.0.1.
        assert_eq!(rpmvercmp("1.0^git1", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0", "1.0^git1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0^git1", "1.0.1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0.1", "1.0^git1"), Ordering::Greater);
    }

    #[test]
    fn separators_skipped() {
        assert_eq!(rpmvercmp("1.0", "1-0"), Ordering::Equal);
        assert_eq!(rpmvercmp("1_0", "1.0"), Ordering::Equal);
    }

    #[test]
    fn epoch_wins() {
        assert_eq!(compare_evr("2:1.0", "1:9.9"), Ordering::Greater);
        assert_eq!(compare_evr("1:1.0", "1.0"), Ordering::Greater);
        assert_eq!(compare_evr("1.0", "1:1.0"), Ordering::Less);
    }

    #[test]
    fn version_then_release() {
        assert_eq!(compare_evr("1.0-1", "1.0-2"), Ordering::Less);
        assert_eq!(compare_evr("1.0-2", "1.0-1"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1", "1.1-1"), Ordering::Less);
        assert_eq!(compare_evr("1.0-1", "1.0-1"), Ordering::Equal);
    }

    #[test]
    fn is_newer_cases() {
        assert!(is_newer("2.0", "1.9"));
        assert!(is_newer("1.10", "1.9"));
        assert!(!is_newer("1.0~rc1", "1.0"));
        assert!(!is_newer("1.0", "1.0"));
    }

    #[test]
    fn empty_versions() {
        assert_eq!(rpmvercmp("", ""), Ordering::Equal);
        assert_eq!(rpmvercmp("", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", ""), Ordering::Greater);
        assert!(!is_newer("", "1.0"));
        // A real version is newer than an absent (empty) one.
        assert!(is_newer("1.0", ""));
    }

    #[test]
    fn tilde_only_sorts_before_everything() {
        assert_eq!(rpmvercmp("~", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("~", "~"), Ordering::Equal);
    }

    #[test]
    fn huge_epoch_saturates_to_max() {
        // A 21-digit epoch overflows u64: it saturates to MAX (sorts
        // above every real epoch).
        assert_eq!(
            compare_evr("99999999999999999999999:1.0", "1:9.9"),
            Ordering::Greater
        );
        assert_eq!(
            compare_evr("99999999999999999999999:1.0", "18446744073709551615:1.0"),
            Ordering::Equal
        );
    }

    #[test]
    fn non_numeric_colon_prefix_stays_in_version() {
        // A `:` prefix that is not a numeric epoch is not an epoch at
        // all: the whole string stays the version (RPM's rule). The
        // crate's `compare_evr` parses it as epoch 0 with version
        // "1.0", which would read Equal here.
        assert_eq!(compare_evr("foo:1.0", "1.0"), Ordering::Less);
        assert_eq!(compare_evr("1.0", "foo:1.0"), Ordering::Greater);
        assert_eq!(compare_evr("foo:1.0", "foo:1.0"), Ordering::Equal);
    }

    #[test]
    fn trailing_dash_release_is_empty() {
        // "1.0-" is version "1.0" with an empty release, which compares
        // equal to no release. The crate's `compare_evr` treats a
        // present-but-empty release as newer than no release.
        assert_eq!(compare_evr("1.0-", "1.0"), Ordering::Equal);
        assert_eq!(compare_evr("1.0-", "1.0-"), Ordering::Equal);
        assert_eq!(compare_evr("1.0-", "1.0-1"), Ordering::Less);
    }

    #[test]
    fn multi_dash_release_splits_on_last_dash() {
        // The release is after the LAST `-`: "1.0-2-1" is version
        // "1.0-2", release "1".
        assert_eq!(compare_evr("1.0-2-1", "1.0-1-9"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1-2", "1.0-1-1"), Ordering::Greater);
        assert_eq!(compare_evr("1.0-1", "1.0-1"), Ordering::Equal);
    }

    #[test]
    fn rfc3339_zulu_parses_to_epoch() {
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T05:06:07Z"),
            Some(1_614_834_367)
        );
        assert_eq!(parse_rfc3339_to_epoch("1970-01-01T00:00:00Z"), Some(0));
    }

    #[test]
    fn rfc3339_numeric_offset_normalizes_to_utc() {
        // 07:06:07 at +02:00 is 05:06:07 UTC.
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T07:06:07+02:00"),
            Some(1_614_834_367)
        );
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T03:06:07-02:00"),
            Some(1_614_834_367)
        );
    }

    #[test]
    fn rfc3339_fractional_seconds_truncate() {
        assert_eq!(
            parse_rfc3339_to_epoch("2021-03-04T05:06:07.123Z"),
            Some(1_614_834_367)
        );
    }

    #[test]
    fn rfc3339_invalid_is_none() {
        assert_eq!(parse_rfc3339_to_epoch(""), None);
        assert_eq!(parse_rfc3339_to_epoch("not a date"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-13-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-02-30T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04 05:06:07Z"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04T05:06:07"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04T25:06:07Z"), None);
    }
}
