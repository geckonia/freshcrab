//! CVE validation: is a given CVE fixed in a given package version?
//!
//! The validation rule (see `docs/leap-and-cve.md`): a security fix's
//! changelog (`.changes`) entry must carry the CVE reference. Validation
//! compares the package's changelog entries against the CVE list — if
//! the changelog for a version names the CVE, the CVE is fixed in that
//! version; otherwise it is unfixed. This module holds the rule; the
//! worker applies it to a submission's `.changes` entry, the gates
//! validate expected CVE references through geectl's changelog
//! validator, and the Leap watcher applies it to the Leap
//! package's changelog: a listed CVE the changelog does not name
//! is unfixed on that release. There is no validator trait seam.
//!
//! Security is the reason this exists: automated agents get exploited,
//! so the highest-priority work this system does is security fixes, and
//! the changelog check is the verification that a security fix actually
//! landed: the changelog names the fix, while the version number stays put.

/// The CVE identifier, from geectl: the one CVE type, re-exported
/// so callers (and the integration tests) name it here instead of
/// reaching into geectl's `obs` module.
pub use geectl::obs::CveId;

/// The primary check: does the changelog text reference this CVE?
///
/// Case-insensitive on the id. The match must be a standalone id: a
/// word character (alphanumeric or `_`) right after means the
/// changelog names a longer token that merely starts with this id
/// (`CVE-2026-123` skips a changelog that names `CVE-2026-1234`,
/// and `CVE-2026-12345a` is not `CVE-2026-12345`), and a word
/// character right before means the match is part of a longer
/// token (`XCVE-2026-12345` and `_CVE-2026-12345` skip
/// `CVE-2026-12345`). An empty changelog returns false.
pub fn changelog_names_cve(changelog: &str, cve: &CveId) -> bool {
    let haystack = changelog.to_ascii_lowercase();
    let needle = cve.as_str().to_ascii_lowercase();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(&needle) {
        let match_start = start + pos;
        let after = match_start + needle.len();
        // Boundaries: the char before/after must not be a word
        // character. Unicode alphanumeric counts — a non-ASCII
        // letter glued to the id is still a longer token — and
        // so does `_`.
        let word_char = |ch: char| ch.is_alphanumeric() || ch == '_';
        let leading_ok = haystack[..match_start]
            .chars()
            .next_back()
            .is_none_or(|ch| !word_char(ch));
        let trailing_ok = haystack[after..]
            .chars()
            .next()
            .is_none_or(|ch| !word_char(ch));
        if leading_ok && trailing_ok {
            return true;
        }
        start = after;
    }
    false
}

/// The CVEs from `cves` the changelog does not name: the unfixed
/// set a Leap entry carries. Order follows `cves`.
pub fn unfixed_cves(changelog: &str, cves: &[CveId]) -> Vec<CveId> {
    cves.iter()
        .filter(|cve| !changelog_names_cve(changelog, cve))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfixed_cves_names_only_the_absent() {
        let fixed = CveId::parse("CVE-2026-11111").unwrap();
        let open = CveId::parse("CVE-2026-22222").unwrap();
        let changelog = "- Fix CVE-2026-11111.\n";
        assert_eq!(
            unfixed_cves(changelog, &[fixed.clone(), open.clone()]),
            vec![open]
        );
        assert!(unfixed_cves(changelog, &[fixed]).is_empty());
        assert!(unfixed_cves("", &[]).is_empty());
    }

    #[test]
    fn changelog_names_cve_present() {
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        let changelog = "- Fix a heap overflow (CVE-2026-12345, boo#1234567).\n";
        assert!(changelog_names_cve(changelog, &cve));
    }

    #[test]
    fn changelog_names_cve_absent() {
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        let changelog = "- Update to 2.0.\n- Fix a crash on empty input.\n";
        assert!(!changelog_names_cve(changelog, &cve));
        assert!(!changelog_names_cve("", &cve));
    }

    #[test]
    fn changelog_names_cve_case_insensitive() {
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        assert!(changelog_names_cve("fixed cve-2026-12345\n", &cve));
    }

    #[test]
    fn changelog_names_cve_no_prefix_collision() {
        // CVE-2026-123 must not match a changelog naming CVE-2026-1234.
        let short = CveId::parse("CVE-2026-0123").unwrap();
        let changelog = "- Fix CVE-2026-01234.\n";
        assert!(!changelog_names_cve(changelog, &short));
        // But the full id does match.
        let full = CveId::parse("CVE-2026-01234").unwrap();
        assert!(changelog_names_cve(changelog, &full));
    }

    #[test]
    fn changelog_names_cve_no_leading_collision() {
        // "XCVE-..." is a longer token, not the CVE id.
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        assert!(!changelog_names_cve("- Fix XCVE-2026-12345.\n", &cve));
        // A non-alphanumeric before the id is a boundary: it matches.
        assert!(changelog_names_cve("- Fix (CVE-2026-12345).\n", &cve));
        assert!(changelog_names_cve("- Fix CVE-2026-12345.\n", &cve));
    }

    #[test]
    fn changelog_names_cve_collision_then_standalone() {
        // A longer-token collision first must not stop the scan:
        // the standalone id later in the text still matches.
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        assert!(changelog_names_cve(
            "- Mention CVE-2026-123456 first.\n- Fix CVE-2026-12345.\n",
            &cve
        ));
        assert!(!changelog_names_cve(
            "- Mention CVE-2026-123456 only.\n",
            &cve
        ));
    }

    #[test]
    fn changelog_names_cve_no_trailing_letter() {
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        assert!(!changelog_names_cve("- Fix CVE-2026-12345a.\n", &cve));
        assert!(changelog_names_cve("- Fix CVE-2026-12345-fixed.\n", &cve));
        // Underscore and non-ASCII letters are word characters:
        // glued to the id they make a longer token, either side.
        assert!(!changelog_names_cve("- Fix _CVE-2026-12345.\n", &cve));
        assert!(!changelog_names_cve("- Fix CVE-2026-12345_x.\n", &cve));
        assert!(!changelog_names_cve("- Fix \u{e9}CVE-2026-12345.\n", &cve));
        assert!(!changelog_names_cve("- Fix CVE-2026-12345\u{e9}.\n", &cve));
    }
}
