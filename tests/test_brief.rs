//! The worker brief stays under the skill's 48 KB playbook cap.
//! The observer's pacing counts the brief as spend, so the brief
//! is bounded: a worker that hands back a short report, not a
//! transcript, starts from a short brief.

#[test]
fn worker_brief_stays_under_the_playbook_cap() {
    let brief = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/worker/brief.md"));
    assert!(
        brief.len() <= 48 * 1024,
        "worker/brief.md is {} bytes, over the 48 KB playbook cap",
        brief.len()
    );
}

#[test]
fn worker_never_runs_spec_cleaner_daemon_cleans_in_container() {
    // Spec-cleaner is a daemon step in an isolated container:
    // no worker variant (container, Muse SSH, external) runs
    // it, mounts a checkout for it, or checks a host tool or
    // version. The brief names the daemon step instead.
    let brief = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/worker/brief.md"));
    let muse_template = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/worker/muse-spawn-template.md"
    ));
    let external_template = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/worker/external-spawn-template.md"
    ));
    let dockerfile = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Dockerfile"));
    let pin = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("ARG SPEC_CLEANER_VERSION="))
        .expect("Dockerfile spec-cleaner pin")
        .trim();
    assert!(!pin.is_empty());
    for text in [brief, muse_template, external_template] {
        for forbidden in [
            "spec-cleaner -i",
            "spec-cleaner --version",
            "podman run",
            "<container-image-quoted>",
            "spec_cleaner",
            pin,
        ] {
            assert!(
                !text.contains(forbidden),
                "worker text must not carry {forbidden:?}"
            );
        }
    }
    assert!(
        brief.contains("daemon cleans"),
        "brief names the daemon spec-cleaner step"
    );
    assert!(
        brief.contains("never run spec-cleaner"),
        "brief forbids worker spec-cleaner runs"
    );
}
