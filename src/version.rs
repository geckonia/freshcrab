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
    if let Some((epoch, rest)) = version.split_once(':')
        && !epoch.is_empty()
        && epoch.chars().all(|c| c.is_ascii_digit())
    {
        // A huge epoch saturates to u64::MAX (it sorts above every
        // real epoch); falling through to 0 would sort it below everything.
        return (epoch.parse::<u64>().unwrap_or(u64::MAX), rest);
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
/// The tag matches ASCII-casefolded. A trailing comment is not
/// part of the version: the value is the first whitespace token
/// after the tag. This is the one reader both the Factory path
/// and the review-queue bump classifier use, so both read
/// comments the same way: `Version: 1.1 # comment` reads as
/// `1.1`, never as newer than `Version: 1.1` through rpmvercmp.
/// A macro value (`%{major}.%{minor}`) is returned as written:
/// it is not a version on its own, and callers that need a
/// concrete version expand it through `parse_spec_version`.
pub fn spec_version_line(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    // `to_ascii_lowercase` preserves byte length, so offsets in
    // the lowercased line are offsets in the original.
    let lower = trimmed.to_ascii_lowercase();
    lower.strip_prefix("version:")?;
    let rest = &trimmed["version:".len()..];
    let version = rest.split('#').next().unwrap_or(rest).trim();
    let version = version.split_whitespace().next().unwrap_or("");
    if version.is_empty() {
        return None;
    }
    Some(version.to_string())
}

/// True for a version value that names the `version` macro
/// (`%{version}` / `%version`, either case) instead of stating
/// a version.
pub fn is_version_macro_reference(value: &str) -> bool {
    value.eq_ignore_ascii_case("%{version}") || value.eq_ignore_ascii_case("%version")
}

/// One `%define` / `%global` line: `(name, value)`, the value
/// `None` when the definition carries none, or `None` when the
/// line is not a definition. The keyword matches
/// ASCII-casefolded and needs a following space
/// (`%defineversion` is a macro invocation, not a definition);
/// the name is one word and the value is the rest of the line
/// with a trailing comment stripped. This is the one macro
/// definition reader: the `Version:` expansion below and the
/// Source0 resolution both read definitions through it.
fn spec_macro_definition_parts(line: &str) -> Option<(String, Option<String>)> {
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    let after_keyword = lower
        .strip_prefix("%define")
        .or_else(|| lower.strip_prefix("%global"))?;
    if !after_keyword.is_empty() && !after_keyword.starts_with(char::is_whitespace) {
        return None;
    }
    // Offsets in the lowercased line are offsets in the original.
    let after_keyword = &trimmed[trimmed.len() - after_keyword.len()..];
    let mut parts = after_keyword.split_whitespace();
    let name = parts.next()?;
    let rest = after_keyword.trim_start();
    let rest = rest[name.len()..].trim_start();
    let value = rest.split('#').next().unwrap_or("").trim();
    let value = if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    };
    Some((name.to_string(), value))
}

/// One `%define` / `%global` line with a value: `(name, value)`,
/// or None when the line is not a definition or carries no value.
pub(crate) fn spec_macro_definition(line: &str) -> Option<(String, String)> {
    let (name, value) = spec_macro_definition_parts(line)?;
    Some((name, value?))
}

/// True for a `%define` / `%global` whose macro name is exactly
/// `version` (either case) — whether or not it carries a value.
pub fn is_spec_version_macro(line: &str) -> bool {
    spec_macro_definition_parts(line).is_some_and(|(name, _)| name.eq_ignore_ascii_case("version"))
}

/// The value of a `%define` / `%global version` definition: the
/// first whitespace token after the macro name, with a trailing
/// comment stripped — the same shape as `spec_version_line`.
/// None when the line does not define the `version` macro, or
/// when it defines it with no value.
pub fn spec_version_macro_value(line: &str) -> Option<String> {
    let (name, value) = spec_macro_definition_parts(line)?;
    if !name.eq_ignore_ascii_case("version") {
        return None;
    }
    let value = value?;
    value.split_whitespace().next().map(str::to_string)
}

/// Expand the spec's own `%define` / `%global` macros in
/// `value`: `%{name}` and `%name` from the definitions, an
/// unknown `%{name}` left literal, `%{?name}` empty when
/// undefined. A definition recorded as `None` (the Source0
/// reader's ambiguous duplicate) or one rpm evaluates
/// (`%(...)`, `%{lua`) leaves the use literal. `%%` is the
/// escape for a literal `%`: it is copied through the passes
/// untouched and collapsed only after the last one, so it is
/// never re-expanded — not even when another macro in the same
/// value expands. With `preserve_version`, `%{version}` is
/// left as written: the Source0 reader reads the tag scheme
/// from it, while the `Version:` reader expands it like any
/// other macro.
pub(crate) fn expand_spec_macros(
    value: &str,
    defs: &std::collections::HashMap<String, Option<String>>,
    preserve_version: bool,
) -> String {
    // Byte-wise: the output is built from slices of the (valid UTF-8)
    // input and definition values, so it stays valid UTF-8 without
    // ever decoding a character.
    let mut value = value.to_string();
    for _ in 0..5 {
        let mut out: Vec<u8> = Vec::with_capacity(value.len());
        let bytes = value.as_bytes();
        let mut i = 0;
        let mut changed = false;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 1 < bytes.len() && bytes[i + 1] == b'%' {
                // `%%` is the escape for a literal `%`: copy both
                // bytes and never re-expand them — the collapsed
                // `%` is restored after the loop, so a `%{name}`
                // the collapse produces (or one another macro's
                // expansion in the same pass sits next to) stays
                // literal.
                out.extend_from_slice(b"%%");
                i += 2;
            } else if bytes[i] == b'%' && i + 1 < bytes.len() {
                // `%{?name}`, `%{name}`, or `%name`.
                let (name, conditional, end) = if bytes[i + 1] == b'{' {
                    let Some(close) = value[i + 2..].find('}') else {
                        out.push(b'%');
                        i += 1;
                        continue;
                    };
                    let inner = &value[i + 2..i + 2 + close];
                    let (conditional, name) = match inner.strip_prefix('?') {
                        Some(rest) => (true, rest),
                        None => (false, inner),
                    };
                    (name.to_string(), conditional, i + 2 + close + 1)
                } else {
                    let rest = &value[i + 1..];
                    let len = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .map(char::len_utf8)
                        .sum::<usize>();
                    if len == 0 {
                        out.push(b'%');
                        i += 1;
                        continue;
                    }
                    (rest[..len].to_string(), false, i + 1 + len)
                };
                if preserve_version && name == "version" {
                    out.extend_from_slice(&value.as_bytes()[i..end]);
                    i = end;
                    continue;
                }
                match defs.get(&name) {
                    Some(Some(def)) if !def.contains("%(") && !def.contains("%{lua") => {
                        out.extend_from_slice(def.as_bytes());
                        changed = true;
                    }
                    Some(None) => {
                        // Defined twice with different text: leave
                        // the use literal.
                        out.extend_from_slice(&value.as_bytes()[i..end]);
                    }
                    None if conditional => {
                        changed = true;
                    }
                    None => {
                        out.extend_from_slice(&value.as_bytes()[i..end]);
                    }
                    _ => {
                        out.extend_from_slice(&value.as_bytes()[i..end]);
                    }
                }
                i = end;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        let expanded = String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        if !changed || expanded == value {
            value = expanded;
            break;
        }
        value = expanded;
    }
    // The `%%` escapes survive the passes untouched; collapse them
    // to literal `%` only now that no further expansion runs.
    value.replace("%%", "%")
}

/// Extract the Version field from a spec file, macro-expanded.
/// Returns None if absent or unresolvable. The tag matches
/// ASCII-casefolded through `spec_version_line`; the value
/// expands through the spec's own `%define` / `%global`
/// definitions (the shared `expand_spec_macros` machinery the
/// Source0 reader uses), so a composite `Version:
/// %{major}.%{minor}` reads as the version it names. The last
/// definition of a macro wins, as in RPM. A value still
/// carrying a `%` after expansion — an undefined macro, a
/// cycle, a macro rpm evaluates — is no version: it yields
/// None, never the literal through rpmvercmp.
pub fn parse_spec_version(spec_text: &str) -> Option<String> {
    // Definitions may sit anywhere in the file, so they are
    // collected before the `Version:` tag is read.
    let mut defs: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut raw: Option<String> = None;
    for line in spec_text.lines() {
        if let Some((name, value)) = spec_macro_definition(line) {
            // The `version` macro also answers to its canonical
            // lowercase name, whichever case defined it.
            if name.eq_ignore_ascii_case("version") {
                defs.insert("version".to_string(), Some(value.clone()));
            }
            defs.insert(name, Some(value));
        }
        if raw.is_none() {
            raw = spec_version_line(line);
        }
    }
    let expanded = expand_spec_macros(&raw?, &defs, false);
    if expanded.is_empty() || expanded.contains('%') || expanded.chars().any(char::is_whitespace) {
        return None;
    }
    Some(expanded)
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
        // A commented `Version:` reads as the bare version, never
        // as newer than the same uncommented one through
        // rpmvercmp: the trailing comment is stripped.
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
