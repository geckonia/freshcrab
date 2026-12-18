//! Integration tests for CVE validation: the changelog rule.

use freshcrab::cve::{CveId, changelog_names_cve};

#[test]
fn cve_id_parses_and_normalizes() {
    assert_eq!(
        CveId::parse("CVE-2026-12345").unwrap().as_str(),
        "CVE-2026-12345"
    );
    assert_eq!(
        CveId::parse("cve-2024-1234").unwrap().as_str(),
        "CVE-2024-1234"
    );
    assert!(CveId::parse("CVE-2026-123").is_err());
    assert!(CveId::parse("not-a-cve").is_err());
}

#[test]
fn changelog_rule_is_the_validation() {
    // The validation rule: a CVE is fixed in a version when the
    // changelog for that version names the CVE.
    let cve = CveId::parse("CVE-2026-12345").unwrap();
    let fixed = "- Fix a heap overflow (CVE-2026-12345).\n";
    assert!(changelog_names_cve(fixed, &cve));
    let not_fixed = "- Update to 2.0.\n";
    assert!(!changelog_names_cve(not_fixed, &cve));
}
