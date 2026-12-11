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
