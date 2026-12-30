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
fn ssh_brief_requires_the_dockerfile_spec_cleaner_pin() {
    // The SSH worker runs spec-cleaner natively, outside the
    // pinned image: the brief must require the host tool to
    // report the Dockerfile pin exactly, or the worker
    // attests a clean the daemon's pinned cleaner refuses.
    let brief = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/worker/brief.md"));
    let dockerfile = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/Dockerfile"));
    let pin = dockerfile
        .lines()
        .find_map(|line| line.strip_prefix("ARG SPEC_CLEANER_VERSION="))
        .expect("Dockerfile spec-cleaner pin")
        .trim();
    assert!(!pin.is_empty());
    let ssh = brief
        .split("### Tools via SSH")
        .nth(1)
        .expect("SSH tools section")
        .split("### Step 7")
        .next()
        .expect("SSH tools section end");
    assert!(
        ssh.contains("spec-cleaner --version"),
        "SSH brief names the version check"
    );
    assert!(ssh.contains(pin), "SSH brief names the pinned {pin}");
    assert!(
        ssh.contains("escalate"),
        "SSH brief escalates a mismatch or absent tool"
    );
}
