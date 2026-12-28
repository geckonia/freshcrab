//! Integration tests for the watcher-facing version contract
//! (via the library). The rpmvercmp segment grammar itself is
//! pinned in opensuse-spec-model; what stays here is the
//! consumer policy over it.

use freshcrab::version::is_newer;

#[test]
fn is_newer_contract() {
    assert!(is_newer("2.0", "1.9"));
    assert!(!is_newer("1.0~rc1", "1.0"));
    assert!(!is_newer("1.0", "1.0"));
}
