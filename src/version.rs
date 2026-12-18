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
//! three. Re-evaluated against sandogasa-rpmvercmp 0.29.1 (2026-12-18):
//! the crate still diverges on all three (huge epoch sorts below a real
//! epoch, `foo:1.0` reads equal to `1.0`, `1.0-` reads newer than `1.0`),
//! so the local splitting stays until upstream semantics match.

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

/// The `Version:` field of one spec line, when the line sets it.
/// A trailing comment is not part of the version: the value is the
/// first whitespace token after the tag. This is the one reader both
/// the Factory path and the review-queue bump classifier use — the
/// two readers used to disagree on comments (the Factory reader
/// kept the whole rest of the line, so `Version: 1.1 # comment`
/// read as newer than `Version: 1.1` through rpmvercmp).
/// A value that names the `version` macro (`%{version}` /
/// `%version`) is returned as-is: it is not a version on its own,
/// and callers that need a concrete version resolve it through
/// `spec_version_macro_value` (or treat it as unavailable — see
/// `is_version_macro_reference`).
pub fn spec_version_line(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let rest = trimmed.strip_prefix("Version:")?;
    let version = rest.split('#').next().unwrap_or(rest).trim();
    let version = version.split_whitespace().next().unwrap_or("");
    if version.is_empty() {
        return None;
    }
    Some(version.to_string())
}

/// True for a version value that names the `version` macro
/// (`%{version}` / `%version`) instead of stating a version.
pub fn is_version_macro_reference(value: &str) -> bool {
    value == "%{version}" || value == "%version"
}

/// The text after the macro name of a `%define` / `%global` line
/// whose macro name is exactly `version`, or None when the line is
/// not such a definition. The keyword and the name match
/// ASCII-casefolded (spec macros are ASCII); the keyword needs a
/// following space (`%defineversion` is a macro invocation, not a
/// definition), and a name that merely mentions "version"
/// (`%define foo_version 1`) does not match.
fn version_macro_definition_rest(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    // `to_ascii_lowercase` preserves byte length, so offsets in the
    // lowercased line are offsets in the original.
    let lower = trimmed.to_ascii_lowercase();
    let after_keyword = lower
        .strip_prefix("%define")
        .or_else(|| lower.strip_prefix("%global"))?;
    if !after_keyword.is_empty() && !after_keyword.starts_with(char::is_whitespace) {
        return None;
    }
    let after_keyword = after_keyword.trim_start();
    if after_keyword.split_whitespace().next() != Some("version") {
        return None;
    }
    let name_start = trimmed.len() - after_keyword.len();
    Some(&trimmed[name_start + "version".len()..])
}

/// True for a `%define` / `%global` whose macro name is exactly
/// `version` — whether or not it carries a value.
pub fn is_spec_version_macro(line: &str) -> bool {
    version_macro_definition_rest(line).is_some()
}

/// The value of a `%define` / `%global version` definition: the
/// first whitespace token after the macro name, with a trailing
/// comment stripped — the same shape as `spec_version_line`.
/// None when the line does not define the `version` macro, or when
/// it defines it with no value.
pub fn spec_version_macro_value(line: &str) -> Option<String> {
    let rest = version_macro_definition_rest(line)?;
    let value = rest.split('#').next().unwrap_or(rest).trim();
    let value = value.split_whitespace().next().unwrap_or("");
    if value.is_empty() {
        return None;
    }
    Some(value.to_string())
}

/// Parse an RFC 3339 timestamp (`2021-03-04T05:06:07Z`, with an
/// optional fractional second and a `Z` or numeric `±HH:MM` offset)
/// into epoch seconds. Returns None for anything that is not a valid
/// timestamp — the caller treats an unparsable date as "no date",
/// never as 0.
///
/// time is more lenient than the hand-rolled parser it replaces
/// (a space in place of `T`, second 60 read as 59 at 23:59:60 UTC on
/// the last day of any month); GitHub emits canonical timestamps, so
/// neither leniency can change a verdict.
pub fn parse_rfc3339_to_epoch(value: &str) -> Option<i64> {
    // time's parser; `unix_timestamp()` truncates a fractional second at
    // second precision, as the hand-rolled parser did.
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(|dt| dt.unix_timestamp())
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
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04T05:06:07"), None);
        assert_eq!(parse_rfc3339_to_epoch("2021-03-04T25:06:07Z"), None);
    }

    #[test]
    fn spec_version_line_reads_first_token() {
        assert_eq!(
            spec_version_line("Version:        1.1").as_deref(),
            Some("1.1")
        );
        assert_eq!(spec_version_line("  Version: 1.1").as_deref(), Some("1.1"));
        assert_eq!(spec_version_line("Version:").as_deref(), None);
        assert_eq!(spec_version_line("Name: foo").as_deref(), None);
    }

    #[test]
    fn spec_version_line_strips_trailing_comment() {
        // The Factory reader used to keep the whole rest of the
        // line, so a commented `Version:` read as newer than the
        // same uncommented one through rpmvercmp.
        assert_eq!(
            spec_version_line("Version:        1.1 # comment").as_deref(),
            Some("1.1")
        );
    }

    #[test]
    fn spec_version_line_returns_macro_reference_as_is() {
        // A macro reference is not a version on its own; the
        // caller resolves it (Factory) or ignores it (review queue).
        assert_eq!(
            spec_version_line("Version: %{version}").as_deref(),
            Some("%{version}")
        );
        assert!(is_version_macro_reference("%{version}"));
        assert!(is_version_macro_reference("%version"));
        assert!(!is_version_macro_reference("1.1"));
        assert!(!is_version_macro_reference("1.1%{?dist}"));
    }

    #[test]
    fn spec_version_macro_value_reads_define() {
        assert_eq!(
            spec_version_macro_value("%define version 1.2").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            spec_version_macro_value("%global version 1.2 # comment").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            spec_version_macro_value("  %define   version   1.2").as_deref(),
            Some("1.2")
        );
        assert_eq!(
            spec_version_macro_value("%DEFINE Version 1.2").as_deref(),
            Some("1.2")
        );
    }

    #[test]
    fn spec_version_macro_value_rejects_non_version_macros() {
        assert_eq!(
            spec_version_macro_value("%define foo_version 1").as_deref(),
            None
        );
        assert_eq!(
            spec_version_macro_value("%defineversion 1").as_deref(),
            None
        );
        assert_eq!(spec_version_macro_value("%define version").as_deref(), None);
        assert_eq!(spec_version_macro_value("Version: 1.1").as_deref(), None);
        // ...but a bare `%define version` still defines the macro.
        assert!(is_spec_version_macro("%define version"));
        assert!(!is_spec_version_macro("%define foo_version 1"));
    }
}
