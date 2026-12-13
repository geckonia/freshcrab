//! CVE validation: is a given CVE fixed in a given package version?
//!
//! The validation rule (see `docs/leap-and-cve.md`): a security fix's
//! changelog (`.changes`) entry must carry the CVE reference. Validation
//! compares the package's changelog entries against the CVE list — if
//! the changelog for a version names the CVE, the CVE is fixed in that
//! version; otherwise it is unfixed. This module holds the rule and
//! the validator interface. The data-source integration (fetching the
//! CVE list and the changelog from OBS) is the remaining work.
//!
//! Security is the reason this exists: automated agents get exploited,
//! so the highest-priority work this system does is security fixes, and
//! the changelog check is the verification that a security fix actually
//! landed: the changelog names the fix, while the version number stays put.

use geectl::error::{ErrorKind, GeectlError};
/// The CVE identifier, from geectl: the one CVE type, re-exported
/// so callers (and the integration tests) name it here instead of
/// reaching into geectl's `obs` module.
pub use geectl::obs::CveId;

/// The outcome of validating one CVE against one package version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CveValidation {
    /// The changelog for this version names the CVE: the fix is present.
    Fixed,
    /// The changelog for this version lacks the CVE: unfixed.
    NotFixed,
    /// Could not determine (changelog or CVE data unavailable).
    Unknown,
}

/// The primary check: does the changelog text reference this CVE?
///
/// Case-insensitive on the id. The match must be a standalone id: a
/// digit right after means the changelog names a longer number that
/// merely starts with this id (`CVE-2026-123` skips a changelog that
/// names `CVE-2026-1234`), and an alphanumeric right before means the
/// match is part of a longer token (`XCVE-2026-12345` skips
/// `CVE-2026-12345`). An empty changelog returns false.
pub fn changelog_names_cve(changelog: &str, cve: &CveId) -> bool {
    let haystack = changelog.to_ascii_lowercase();
    let needle = cve.as_str().to_ascii_lowercase();
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(&needle) {
        let match_start = start + pos;
        let after = match_start + needle.len();
        // Leading boundary: the char before must not be alphanumeric.
        let leading_ok =
            match_start == 0 || !haystack.as_bytes()[match_start - 1].is_ascii_alphanumeric();
        // Trailing boundary: a digit right after means the changelog
        // names a longer CVE number that merely starts with this id.
        let trailing_ok = after >= haystack.len() || !haystack.as_bytes()[after].is_ascii_digit();
        if leading_ok && trailing_ok {
            return true;
        }
        start = after;
    }
    false
}

/// Validates whether CVEs are fixed in a package version.
///
/// An implementation applies this against the CVE
/// data source and the package changelog from OBS; the check it applies is
/// `changelog_names_cve`. The Factory path skips the validator:
/// for Factory, the version comparison alone decides.
///
/// `has_regression_test` is the second half of the evidence: the
/// `%check` regression test that proves the fix (see
/// `docs/leap-and-cve.md`). The changelog entry is the tracking layer
/// (the CVE is claimed fixed); the regression test is the correctness
/// layer (the CVE is actually fixed, and stays fixed). The trait
/// requires the implementation to report whether the package carries a
/// `%check` regression test exercising the CVE.
pub trait CveValidator {
    /// Validate one CVE against one version of a package.
    fn validate(
        &self,
        package: &str,
        version: &str,
        cve: &CveId,
    ) -> Result<CveValidation, GeectlError>;

    /// True when the package version carries a `%check` regression test
    /// exercising this CVE — a test that fails on the unpatched code
    /// and passes with the fix applied. Err when it cannot be
    /// determined (e.g. the spec is unavailable).
    fn has_regression_test(
        &self,
        package: &str,
        version: &str,
        cve: &CveId,
    ) -> Result<bool, GeectlError>;
}

/// A validator that is explicitly unimplemented. It exists so the
/// Factory path (and tests) can prove the seam: calling it always
/// errors.
pub struct NotImplementedValidator;

impl CveValidator for NotImplementedValidator {
    fn validate(
        &self,
        _package: &str,
        _version: &str,
        _cve: &CveId,
    ) -> Result<CveValidation, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "CVE validation is not implemented yet (see docs/leap-and-cve.md)",
        ))
    }

    fn has_regression_test(
        &self,
        _package: &str,
        _version: &str,
        _cve: &CveId,
    ) -> Result<bool, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::InternalError,
            "CVE validation is not implemented yet (see docs/leap-and-cve.md)",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn not_implemented_validator_fails_loudly() {
        let validator = NotImplementedValidator;
        let cve = CveId::parse("CVE-2026-12345").unwrap();
        let err = validator.validate("foo", "1.9", &cve).unwrap_err();
        assert!(err.to_string().contains("not implemented"));
        // The regression-test hook fails loudly too.
        let err = validator
            .has_regression_test("foo", "1.9", &cve)
            .unwrap_err();
        assert!(err.to_string().contains("not implemented"));
    }
}
