use super::*;
use crate::queue::{Queue, UpdateKind};
use crate::target::Target;
use crate::test_support::FakeObsGateway;

fn muse_agent() -> AgentSettings {
    AgentSettings {
        command: "opencode".to_string(),
        model: String::new(),
        container_image: "localhost/freshcrab-worker:latest".to_string(),
        workdir_root: String::new(),
        max_run_secs: 6 * 60 * 60,
        backend: AgentBackend::Muse,
        agent: None,
        grader_prefix: None,
        muse_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
        external_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
        egress_allowlist: Vec::new(),
    }
}

fn external_agent() -> AgentSettings {
    AgentSettings {
        command: "opencode".to_string(),
        model: String::new(),
        container_image: String::new(),
        workdir_root: String::new(),
        max_run_secs: 6 * 60 * 60,
        backend: AgentBackend::External,
        agent: None,
        grader_prefix: Some("skill-changes-review".to_string()),
        muse_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
        external_claim_window_secs: crate::config::DEFAULT_CLAIM_WINDOW_SECS,
        egress_allowlist: Vec::new(),
    }
}

#[test]
fn watcher_liveness_touch_creates_a_fresh_signal() {
    // The touch is the signal: absent reads as no watcher,
    // present reads as alive, and the path names the backend.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    assert!(!watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::Muse,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
    touch_watcher_liveness(&handover_dir, AgentBackend::Muse).expect("touch liveness");
    assert_eq!(
        watcher_liveness_path(&handover_dir, AgentBackend::Muse),
        handover_dir.join("muse.alive")
    );
    assert!(watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::Muse,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
fn watcher_liveness_stale_after_the_window() {
    // A touch older than the window is no signal: the
    // watcher stopped reporting.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
    let now = crate::queue::now_unix();
    let stale = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(now - crate::config::DEFAULT_CLAIM_WINDOW_SECS - 1);
    std::fs::File::open(handover_dir.join("external.alive"))
        .unwrap()
        .set_modified(stale)
        .unwrap();
    assert!(!watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        now,
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
fn watcher_liveness_is_per_backend() {
    // One backend's touch never clears another's: a live
    // Muse watcher says nothing about the external watcher.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    touch_watcher_liveness(&handover_dir, AgentBackend::Muse).expect("touch liveness");
    assert!(!watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
fn watcher_liveness_touch_does_not_truncate() {
    // The marker's content is meaningless, but the touch must
    // not erase it: a marker another writer is using as its
    // own signal is never truncated away by a touch.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
    let path = handover_dir.join("external.alive");
    std::fs::write(&path, b"keep me").unwrap();
    touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
    assert_eq!(std::fs::read(&path).unwrap(), b"keep me");
    assert!(watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
#[cfg(unix)]
fn watcher_liveness_touch_refuses_a_symlink() {
    // A symlink at the marker path is refused outright: a
    // planted link must not redirect the signal onto another
    // file, and the link's target must stay untouched.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let victim = dir.path().join("victim");
    std::fs::write(&victim, b"victim").unwrap();
    std::os::unix::fs::symlink(&victim, handover_dir.join("external.alive")).unwrap();
    assert!(touch_watcher_liveness(&handover_dir, AgentBackend::External).is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"victim");
    assert!(!watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
#[cfg(unix)]
fn watcher_liveness_touch_refuses_a_fifo() {
    // A FIFO at the marker path is refused — and must never
    // block the open: the open carries `O_NONBLOCK`, so a
    // planted FIFO stalls nothing. Without it this test hangs
    // on the open.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let fifo = handover_dir.join("external.alive");
    // `mkfifo` has no safe std wrapper; the coreutils
    // binary is the way the live-executor tests make one.
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed: {status}");
    assert!(touch_watcher_liveness(&handover_dir, AgentBackend::External).is_err());
}

#[test]
#[cfg(unix)]
fn watcher_liveness_touch_refuses_a_fifo_with_a_reader() {
    // A FIFO with a reader attached: the O_NONBLOCK open
    // succeeds (a reader is present), so only the fstat
    // refuses it — this pins the regular-file check, which
    // the no-reader test cannot reach (its open fails with
    // ENXIO before the fstat runs).
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let fifo = handover_dir.join("external.alive");
    // `mkfifo` has no safe std wrapper; the coreutils
    // binary is the way the live-executor tests make one.
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed: {status}");
    // Hold a nonblocking read end open: a reader must be
    // attached before the touch, or the touch's write open
    // fails with ENXIO instead of reaching the fstat.
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStrExt as _;
    let cpath = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    let _reader = rustix::fs::open(
        cpath.as_c_str(),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let err = touch_watcher_liveness(&handover_dir, AgentBackend::External).unwrap_err();
    assert!(err.contains("not a regular file"), "error was: {err}");
}

#[test]
fn watcher_liveness_touch_refuses_a_non_regular_marker() {
    // A directory at the marker path is not a marker: the
    // touch refuses it instead of following it or replacing
    // it with a file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    std::fs::create_dir_all(handover_dir.join("external.alive")).unwrap();
    assert!(touch_watcher_liveness(&handover_dir, AgentBackend::External).is_err());
    assert!(handover_dir.join("external.alive").is_dir());
}

#[test]
#[cfg(unix)]
fn watcher_liveness_fresh_rejects_a_symlink() {
    // A symlinked marker is not a signal even when its target
    // is fresh: the reader reads the link itself, never
    // through it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let target = dir.path().join("target");
    std::fs::write(&target, b"fresh").unwrap();
    std::os::unix::fs::symlink(&target, handover_dir.join("external.alive")).unwrap();
    assert!(!watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[cfg(unix)]
#[test]
fn shadow_handover_dir_symlink_is_refused() {
    // A planted symlink aliasing handover.dry-run onto the
    // live handover dir must not let a dry heartbeat touch
    // live watcher liveness, nor read it as shadow signal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let live = dir.path().join("handover");
    touch_watcher_liveness(&live, AgentBackend::Muse).unwrap();
    let shadow = dir.path().join("handover.dry-run");
    std::os::unix::fs::symlink(&live, &shadow).unwrap();
    assert!(touch_watcher_liveness(&shadow, AgentBackend::Muse).is_err());
    assert!(!watcher_liveness_fresh(
        &shadow,
        AgentBackend::Muse,
        crate::queue::now_unix(),
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
fn watcher_liveness_fresh_rejects_a_far_future_marker() {
    // A far-future mtime is a bad clock, not a live watcher:
    // it would read as fresh forever and suppress the
    // fallback indefinitely, so it reads as no signal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
    let now = crate::queue::now_unix();
    let far_future = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(now + crate::config::DEFAULT_CLAIM_WINDOW_SECS + 1);
    std::fs::File::open(handover_dir.join("external.alive"))
        .unwrap()
        .set_modified(far_future)
        .unwrap();
    assert!(!watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        now,
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

#[test]
fn watcher_liveness_fresh_tolerates_clock_skew_within_the_window() {
    // A future mtime inside the window is clock skew between
    // the watcher host and the daemon: the watcher touched it
    // more recently than the daemon's clock believes, so it
    // still reads as fresh.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    touch_watcher_liveness(&handover_dir, AgentBackend::External).expect("touch liveness");
    let now = crate::queue::now_unix();
    let skewed = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(now + crate::config::DEFAULT_CLAIM_WINDOW_SECS - 1);
    std::fs::File::open(handover_dir.join("external.alive"))
        .unwrap()
        .set_modified(skewed)
        .unwrap();
    assert!(watcher_liveness_fresh(
        &handover_dir,
        AgentBackend::External,
        now,
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    ));
}

use crate::test_support::factory_plan;

#[test]
fn run_worktree_target_removal_keeps_sources() {
    // The spawn-clear cleanup removes the run worktree's
    // build cache and nothing else: the sources stay for
    // forensics, and a missing `target/` is already gone.
    // Only the deletion itself is Unix-gated — without a
    // confined walk the cleanup skips and the target stays,
    // so the sources-kept, missing-target and dry-run pins
    // run on every platform.
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let worktree = muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    std::fs::create_dir_all(worktree.join("src")).unwrap();
    std::fs::write(worktree.join("Cargo.toml"), "[package]").unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    #[cfg(unix)]
    assert!(!worktree.join("target").exists());
    #[cfg(not(unix))]
    assert!(
        worktree.join("target").exists(),
        "without a confined walk the cleanup skips and the target stays"
    );
    assert!(worktree.join("Cargo.toml").exists());
    assert!(worktree.join("src").exists());
    // A missing `target/` is already gone: no panic.
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    // A dry run plans, it never deletes.
    std::fs::create_dir_all(worktree.join("target")).unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(true));
    assert!(worktree.join("target").exists());
}

#[test]
fn run_worktree_target_removal_refuses_a_path_run_id() {
    // The worktree component is one literal dirname: a run
    // id naming a path must not escape it. The fixture builds
    // the walk the guard refuses: `worktrees/` and the
    // `freshcrab-muse-..` intermediate exist, so an unchecked
    // `remove_dir_all` on the joined path would resolve
    // through them to `worktrees/outside/target` and delete
    // it — the sentinel survives only because the run-id
    // validation refuses before any walk. A fixture without
    // the intermediate would pass vacuously: the walk would
    // stop at the missing directory before reaching the
    // sentinel. `freshcrab-muse-..` is one literal
    // component, so `../../outside` resolves to
    // `worktrees/outside`, not to `outside` beside the data
    // dir: the sentinel goes at the reachable destination.
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    std::fs::create_dir_all(dir.join("worktrees").join("freshcrab-muse-..")).unwrap();
    let outside = dir.join("worktrees").join("outside");
    std::fs::create_dir_all(outside.join("target")).unwrap();
    std::fs::write(outside.join("target").join("keep"), "unrelated").unwrap();
    remove_run_worktree_target(&dir, "../../outside", &DryRun::new(false));
    assert!(
        outside.join("target").join("keep").exists(),
        "a run id naming a path must not remove anything"
    );
    // A backslash id is refused the same way: on a Windows
    // host the separators would resolve as a path, so the
    // validation refuses them on every platform. The literal
    // dirname exists, so survival pins the refusal, not a
    // missing directory.
    let backslash = dir.join("worktrees").join("freshcrab-muse-..\\..\\outside");
    std::fs::create_dir_all(backslash.join("target")).unwrap();
    std::fs::write(backslash.join("target").join("keep"), "unrelated").unwrap();
    remove_run_worktree_target(&dir, "..\\..\\outside", &DryRun::new(false));
    assert!(
        backslash.join("target").join("keep").exists(),
        "a run id with backslash separators must not remove anything"
    );
    remove_run_worktree_target(&dir, "", &DryRun::new(false));
}

#[test]
fn run_worktree_cleanup_safe_requires_a_watcher_confirmed_state() {
    // A completion sidecar on a `revoked` or `requested`
    // handover is unattested: the watcher marks `completed`
    // only once the verdict sidecar lands too, so the cache
    // stays. `collected` counts: the daemon only writes it
    // after `completed`.
    let dir = crate::test_support::test_tempdir().unwrap();
    for state in [HANDOVER_STATE_REVOKED, HANDOVER_STATE_REQUESTED] {
        let recorded = write_handover_file(dir.path(), "run-1.json", state);
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        assert!(
            !run_worktree_cleanup_safe(&recorded, "run-1"),
            "an unattested sidecar on a {state} handover must not clear the cache"
        );
    }
    let collected = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COLLECTED);
    assert!(run_worktree_cleanup_safe(&collected, "run-1"));
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert!(run_worktree_cleanup_safe(&completed, "run-1"));
    let failed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_FAILED);
    assert!(run_worktree_cleanup_safe(&failed, "run-1"));
    assert!(run_worktree_cleanup_safe(
        &dir.path().join("run-9.json"),
        "run-9"
    ));
}

#[test]
fn run_worktree_cleanup_safe_requires_the_matching_run() {
    // A terminal handover naming another run proves nothing
    // about this run: the file may be stale or replaced, so
    // the cache stays.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let mut file = read_handover_file(&recorded);
    file.run_id = "run-2".to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert!(!run_worktree_cleanup_safe(&recorded, "run-1"));
    assert!(run_worktree_cleanup_safe(&recorded, "run-2"));
}

#[test]
#[cfg(unix)]
fn run_worktree_target_removal_refuses_symlinked_worktrees() {
    // A `worktrees` symlink must not redirect the cleanup
    // outside the data dir: the unrelated tree survives.
    use std::os::unix::fs::symlink;
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().join("data");
    std::fs::create_dir_all(&dir).unwrap();
    let elsewhere = crate::test_support::test_tempdir().unwrap();
    let sentinel = elsewhere
        .path()
        .join("freshcrab-muse-run-1")
        .join("target")
        .join("keep");
    std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
    std::fs::write(&sentinel, "unrelated").unwrap();
    symlink(elsewhere.path(), dir.join("worktrees")).unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    assert!(
        sentinel.exists(),
        "a symlinked worktrees dir must not redirect the cleanup outside the data dir"
    );
}

#[test]
#[cfg(unix)]
fn run_worktree_target_removal_refuses_symlinked_run_dir() {
    // A symlinked per-run directory must not redirect the
    // cleanup: the unrelated tree survives.
    use std::os::unix::fs::symlink;
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().join("data");
    let worktrees = dir.join("worktrees");
    std::fs::create_dir_all(&worktrees).unwrap();
    let elsewhere = crate::test_support::test_tempdir().unwrap();
    let sentinel = elsewhere.path().join("target").join("keep");
    std::fs::create_dir_all(sentinel.parent().unwrap()).unwrap();
    std::fs::write(&sentinel, "unrelated").unwrap();
    symlink(elsewhere.path(), worktrees.join("freshcrab-muse-run-1")).unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    assert!(
        sentinel.exists(),
        "a symlinked run dir must not redirect the cleanup outside the data dir"
    );
}

#[test]
#[cfg(unix)]
fn run_worktree_target_removal_unlinks_symlinked_target_only() {
    // A symlinked `target/` is unlinked as a link, never
    // followed: the unrelated tree survives, and the link
    // itself is gone.
    use std::os::unix::fs::symlink;
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().join("data");
    let worktree = muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(&worktree).unwrap();
    let elsewhere = crate::test_support::test_tempdir().unwrap();
    let sentinel = elsewhere.path().join("keep");
    std::fs::write(&sentinel, "unrelated").unwrap();
    symlink(elsewhere.path(), worktree.join("target")).unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    assert!(
        sentinel.exists(),
        "a symlinked target must not redirect the cleanup outside the data dir"
    );
    assert!(
        !worktree.join("target").exists(),
        "the symlinked target link itself is removed"
    );
}

#[test]
#[cfg(unix)]
fn run_worktree_target_removal_unlinks_symlink_inside_target() {
    // A symlink planted inside the build cache is unlinked
    // as a link, never followed: the unrelated tree survives
    // while the cache itself goes.
    use std::os::unix::fs::symlink;
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().join("data");
    let worktree = muse_worktree_path(&dir, "run-1");
    let target = worktree.join("target");
    std::fs::create_dir_all(target.join("debug")).unwrap();
    std::fs::write(target.join("debug").join("foo"), "build artifact").unwrap();
    let elsewhere = crate::test_support::test_tempdir().unwrap();
    let sentinel = elsewhere.path().join("keep");
    std::fs::create_dir_all(elsewhere.path()).unwrap();
    std::fs::write(&sentinel, "unrelated").unwrap();
    symlink(elsewhere.path(), target.join("debug").join("escape")).unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    assert!(!target.exists(), "the run worktree target dir is removed");
    assert!(
        sentinel.exists(),
        "a symlink inside the target must not redirect the cleanup outside the data dir"
    );
}

#[test]
#[cfg(not(unix))]
fn run_worktree_target_removal_skips_without_a_confined_walk() {
    // Without a confined walk the cleanup is a no-op: the
    // target/ stays, whatever it contains.
    let tmp = crate::test_support::test_tempdir().unwrap();
    let dir = tmp.path().to_path_buf();
    let worktree = muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    remove_run_worktree_target(&dir, "run-1", &DryRun::new(false));
    assert!(
        worktree.join("target").exists(),
        "without a confined walk the cleanup skips and the target stays"
    );
}

#[test]
fn rfc3339_vectors() {
    assert_eq!(rfc3339_from_unix(0), "1970-01-01T00:00:00Z");
    assert_eq!(rfc3339_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
    assert_eq!(rfc3339_from_unix(1_797_069_509), "2026-12-12T09:58:29Z");
    // Out-of-range input saturates instead of wrapping.
    assert_eq!(rfc3339_from_unix(u64::MAX), "9999-12-31T23:59:59Z");
}

#[test]
fn new_run_id_is_a_v4_uuid() {
    let id = new_run_id();
    // 8-4-4-4-12 hex, version 4.
    let parts: Vec<&str> = id.split('-').collect();
    assert_eq!(
        parts.iter().map(|p| p.len()).collect::<Vec<_>>(),
        vec![8, 4, 4, 4, 12]
    );
    assert!(
        parts
            .iter()
            .all(|p| p.chars().all(|c| c.is_ascii_hexdigit()))
    );
    assert_eq!(&parts[2][..1], "4");
    assert_ne!(new_run_id(), id);
}

#[test]
fn render_replaces_tools_and_old_step_7() {
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(!brief.contains("## Tools in the container"));
    assert!(brief.contains("## Tools via SSH"));
    assert!(!brief.contains("7. **File the SR.**"));
    assert!(brief.contains("Hand the filing over — you never file in this run"));
    assert!(brief.contains("never write `verdict.json`"));
    assert!(brief.contains("- Package: foo (instance default)"));
    assert!(brief.contains("/srv/freshcrab"));
    assert!(brief.contains("CARGO_PROFILE_DEV_DEBUG=0 cargo run"));
    // Spec-cleaner is a daemon step: the SSH worker never
    // runs it, mounts no checkout for it, and checks no host
    // tool or version.
    assert!(brief.contains("daemon cleans"));
    assert!(brief.contains("never run it over SSH"));
    assert!(!brief.contains("podman run"));
    assert!(!brief.contains("spec-cleaner -i"));
    assert!(!brief.contains("spec-cleaner --version"));
    assert!(!brief.contains("<container-image-quoted>"));
    assert!(brief.contains("--target-dir '/srv/freshcrab/worktrees/freshcrab-muse-run-1/target'"));
    assert!(brief.contains("/srv/freshcrab/worktrees/freshcrab-muse-run-1"));
    // The heartbeat names the resolved queue path.
    assert!(brief.contains("--queue '/srv/freshcrab/queue.json' --live heartbeat"));
    // Steps 1-6 survive verbatim.
    assert!(brief.contains("1. **Branch from the devel project.**"));
    assert!(brief.contains("6. **Adversarial audit.**"));
    // The manual-service snapshot step rides step 2 in
    // every variant: service-run generates the snapshot,
    // never a hand-edited Version or tarball.
    assert!(brief.contains("geectl local-build service-run --mode manualrun"));
    assert!(brief.contains("--mode precommit"));
    assert!(brief.contains("exactly ONE new"));
    assert!(brief.contains("generated `Version:` equals the assigned version"));
    // The appendix is the source, never content: it is dropped.
    assert!(!brief.contains("## Muse variant"));
    // The Muse step 7 never tells the worker to run the grader.
    assert!(!brief.contains("ocr review --format json"));
    // The Muse completion section pins the null verdict/tokens.
    assert!(brief.contains("always `null`"));
}

#[test]
fn render_muse_brief_uses_the_resolved_instance_alias() {
    // The brief names the resolved alias, never the raw entry
    // label: an unlabeled entry files through the filing alias,
    // and the worker must see that alias in its assignment —
    // the same alias the handover file carries.
    let mut plan = factory_plan();
    plan.instance = String::new();
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &plan,
        "run-1",
        "suse",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(brief.contains("- Package: foo (instance suse)"));
    assert!(!brief.contains("(instance )"));
}

#[test]
fn render_muse_brief_uses_the_resolved_queue_path() {
    // The heartbeat names the daemon's resolved queue path,
    // never <data-dir>/queue.json: the daemon may run a
    // staged queue with a non-default basename.
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json.tmux-staged",
    )
    .unwrap();
    assert!(brief.contains("--queue '/srv/freshcrab/queue.json.tmux-staged' --live heartbeat"));
    assert!(!brief.contains("<data-dir>/queue.json"));
    assert!(!brief.contains("<queue-path>"));
}

#[test]
fn render_muse_brief_quotes_a_queue_path_with_a_space_and_an_apostrophe() {
    // A staged queue basename with a space
    // or an apostrophe must stay one shell argument in the
    // heartbeat command — the template single-quotes it and
    // the renderer escapes the apostrophe.
    for (queue_path, quoted) in [
        (
            "/srv/freshcrab/queue staged.json",
            "--queue '/srv/freshcrab/queue staged.json' --live heartbeat",
        ),
        (
            "/srv/freshcrab/queue o'brien.json",
            "--queue '/srv/freshcrab/queue o'\\''brien.json' --live heartbeat",
        ),
    ] {
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            queue_path,
        )
        .unwrap();
        assert!(brief.contains(quoted), "{brief}");
        assert!(!brief.contains("<queue-path>"));
    }
}

#[test]
fn render_muse_brief_keeps_literal_paths_raw_and_quotes_shell_arguments() {
    // The worktree is both a literal path (the
    // clone destination) and a shell argument (the heartbeat's
    // --manifest-path/--target-dir), and the queue path is a
    // shell argument — one token cannot serve both. An
    // apostrophe, dollar sign and double quote in the
    // directory: the literal line names the raw path, the
    // heartbeat names the single-quote-escaped form.
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/fresh'crab $dir \"x\""),
        "/srv/fresh'crab/queue $staged \"x\".json",
    )
    .unwrap();
    assert!(brief.contains(
        "Clone fresh once into `/srv/fresh'crab $dir \"x\"/worktrees/freshcrab-muse-run-1` and work there."
    ));
    assert!(brief.contains(
        "--manifest-path '/srv/fresh'\\''crab $dir \"x\"/worktrees/freshcrab-muse-run-1/Cargo.toml'"
    ));
    assert!(brief.contains(
        "--target-dir '/srv/fresh'\\''crab $dir \"x\"/worktrees/freshcrab-muse-run-1/target'"
    ));
    assert!(
        brief.contains("--queue '/srv/fresh'\\''crab/queue $staged \"x\".json' --live heartbeat")
    );
    assert!(!brief.contains("<worktree>"));
    assert!(!brief.contains("<worktree-quoted>"));
    assert!(!brief.contains("<queue-path>"));
    assert!(!brief.contains("<queue-path-quoted>"));
}

#[test]
fn render_muse_brief_substitutes_tokens_in_one_pass() {
    // A literal `<queue-path>` in the worktree
    // path must not be expanded again, and a literal
    // `<worktree>` in the queue path must not be expanded
    // either — substitution is one pass, values verbatim.
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/<queue-path>"),
        "/srv/<worktree>/queue.json",
    )
    .unwrap();
    assert!(
        brief.contains(
            "--manifest-path '/srv/<queue-path>/worktrees/freshcrab-muse-run-1/Cargo.toml'"
        )
    );
    assert!(brief.contains("--queue '/srv/<worktree>/queue.json' --live heartbeat"));
    assert!(!brief.contains("<data-dir>"));
}

#[test]
fn render_muse_brief_resolves_sections_before_interpolating_paths() {
    // A queue named `queue ## Steps (in order).json`
    // carries the Steps heading into the tools section when
    // the paths are interpolated — the section lookup must
    // run on the pristine brief, so the heading-like filename
    // can never match first and break the step 7 lookup.
    // The same holds for a queue named after either variant
    // appendix: the appendix drop must not splice into the
    // tools section.
    for queue_path in [
        "/srv/freshcrab/queue ## Steps (in order).json",
        "/srv/freshcrab/queue ## Muse variant.json",
        "/srv/freshcrab/queue ## External variant.json",
        "/srv/freshcrab/queue o'brien.json",
    ] {
        let brief = render_muse_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            queue_path,
        )
        .unwrap();
        // The heartbeat command carries the queue path
        // escaped for the shell, never raw: an apostrophe in
        // the path must stay one argument (same pattern as the
        // external renderer's section-resolution test).
        assert!(
            brief.contains(&format!(
                "--queue '{}' --live heartbeat",
                escape_shell_single_quotes(queue_path),
            )),
            "{brief}"
        );
        assert!(brief.contains("Hand the filing over — you never file in this run"));
        assert!(!brief.contains("ocr review --format json"));
        assert!(brief.contains("1. **Branch from the devel project.**"));
        assert!(brief.contains("6. **Adversarial audit.**"));
        assert!(!brief.contains("## Muse variant (Muse backend only)"));
        assert!(!brief.contains("The daemon renders the Muse worker's brief from this file"));
        assert!(!brief.contains("## External variant (external backend only)"));
        assert!(!brief.contains("The daemon renders the external watcher's brief from this file"));
    }
}

#[test]
fn render_muse_brief_resolves_sections_before_interpolating_data_dir() {
    // A directory named
    // after the Steps heading carries it into the worktree
    // paths in the tools section.
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/fresh ## Steps (in order)"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(brief.contains("Hand the filing over — you never file in this run"));
    assert!(!brief.contains("ocr review --format json"));
    assert!(brief.contains("1. **Branch from the devel project.**"));
    assert!(brief.contains("6. **Adversarial audit.**"));
}

#[test]
fn substitute_brief_tokens_once_resumes_at_a_nested_opening_delimiter() {
    // A literal `<` before the next `>` is literal text,
    // not the start of a token -- the scan resumes at the
    // nested opening delimiter.
    let values = [("worktree", "/srv/wt"), ("queue-path", "/srv/q.json")];
    assert_eq!(
        substitute_brief_tokens_once("Use < 2 jobs and clone into <worktree>", &values),
        "Use < 2 jobs and clone into /srv/wt"
    );
    assert_eq!(
        substitute_brief_tokens_once("a <<worktree> b", &values),
        "a </srv/wt b"
    );
    assert_eq!(
        substitute_brief_tokens_once("a < b <worktree>", &values),
        "a < b /srv/wt"
    );
    // Unknown tokens stay, a `<` with no `>` is literal, and
    // a substituted value is never rescanned.
    assert_eq!(
        substitute_brief_tokens_once("a <step> b", &values),
        "a <step> b"
    );
    assert_eq!(substitute_brief_tokens_once("a < b", &values), "a < b");
    // A run of openers is all literal: every opener in the
    // run precedes the token, so only the final `<worktree>`
    // substitutes.
    let run = "<".repeat(64);
    assert_eq!(
        substitute_brief_tokens_once(&format!("{run}<worktree>"), &values),
        format!("{run}/srv/wt")
    );
    assert_eq!(
        substitute_brief_tokens_once("<worktree>", &[("worktree", "<queue-path>")]),
        "<queue-path>"
    );
}

#[test]
fn render_muse_brief_keeps_a_literal_less_than_before_a_token() {
    // A literal `<` in the
    // tools section must not swallow the token after it.
    // `Use < 2 jobs and clone into <worktree>` keeps the
    // literal comparison and substitutes `<worktree>`.
    let brief_md = r#"# Worker brief

## Tools in the container

Old tools.

## Steps (in order)

1. **Branch from the devel project.**
2. **Step two.**
3. **Step three.**
4. **Step four.**
5. **Step five.**
6. **Adversarial audit.**
7. **File the SR.**

## Completion file

Old completion.

## Muse variant (Muse backend only)

### Tools via SSH

Use < 2 jobs and clone into <worktree>.

### Step 7 (Muse)

7. **Hand the filing over -- you never file in this run.**

### Completion file (Muse)

always `null`
"#;
    let brief = render_muse_brief(
        brief_md,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(
        brief
            .contains("Use < 2 jobs and clone into /srv/freshcrab/worktrees/freshcrab-muse-run-1.")
    );
    assert!(!brief.contains("<worktree>"));
}

fn spawn_fixture() -> HandoverFile {
    let brief = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    HandoverFile {
        run_id: "run-1".to_string(),
        backend: AgentBackend::Muse,
        package: "foo".to_string(),
        instance: "default".to_string(),
        // Mirrors factory_plan(): the item's versions are the
        // plan's versions, not independent values.
        factory_version: "1.9".to_string(),
        upstream_version: "2.0".to_string(),
        target: Target::Factory,
        kind: UpdateKind::Routine,
        brief_text: brief,
        plan: factory_plan(),
        handoff: None,
        handoff_decision: None,
        workdir: "/srv/freshcrab/handover/work/run-1".to_string(),
        worktree: None,
        completion_path: "/srv/freshcrab/handover/work/run-1/completion.json".to_string(),
        verdict_path: "/srv/freshcrab/handover/work/run-1/verdict.json".to_string(),
        log_path: "/srv/freshcrab/handover/work/run-1/agent-log.txt".to_string(),
        heartbeat: HandoverHeartbeat {
            package: "foo".to_string(),
            instance: "default".to_string(),
        },
        max_run_secs: 21_600,
        observer_reservation: None,
        expected_grader: "muse-ocr-delegate:run-1".to_string(),
        config_path: String::new(),
        queue_path: String::new(),
        state: HANDOVER_STATE_REQUESTED.to_string(),
        created_at: "2026-12-12T09:58:29Z".to_string(),
        revoked: None,
    }
}

#[test]
fn render_spawn_brief_fills_every_placeholder() {
    let item = spawn_fixture();
    let brief = render_spawn_brief(
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    assert!(brief.contains("run-1"));
    assert!(brief.contains("Package: foo (instance default)"));
    assert!(brief.contains("/srv/freshcrab/handover/run-1.json"));
    assert!(brief.contains("/srv/freshcrab/handover/work/run-1/completion.json"));
    assert!(brief.contains("never write `verdict.json`"));
    assert!(brief.contains("Hand the filing over"));
    assert!(brief.contains("Maximum run time: 21600 seconds"));
    assert!(brief.contains("kind routine"));
    assert!(brief.contains("Factory 1.9 → upstream 2.0"));
    // Wrapper-specific phrasing: the outer template, covered
    // independently of the embedded brief.
    assert!(brief.contains("Muse live-operation worker — run run-1"));
    assert!(brief.contains("## Handover"));
    assert!(brief.contains("## Venue"));
    assert!(brief.contains("## Completion"));
    assert!(brief.contains("A separate submitter agent run files the submit request"));
    assert!(brief.contains("say so in the final report instead of going silent"));
    for name in SPAWN_PLACEHOLDERS {
        assert!(
            !brief.contains(&format!("{{{{{name}}}}}")),
            "placeholder {name} left unfilled"
        );
    }
}

#[test]
fn render_spawn_brief_is_single_pass() {
    // A field value containing marker-like text passes through
    // verbatim: the single pass never rescans substituted
    // values, and the unfilled sweep never sees them. Brief
    // prose with marker-like text is verbatim too.
    let mut item = spawn_fixture();
    item.package = "pkg-{{target}}".to_string();
    item.brief_text = "Do the thing. Note {{run_id}} here is prose, not a marker.".to_string();
    let brief = render_spawn_brief(
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    assert!(brief.contains("pkg-{{target}}"));
    assert!(brief.contains("Note {{run_id}} here is prose, not a marker."));
    // The wrapper's own placeholders still filled.
    assert!(brief.contains("target factory"));
    assert!(!brief.contains("{{package}}"));
}

#[test]
fn render_spawn_brief_rejects_unknown_placeholders() {
    let item = spawn_fixture();
    let handover = Path::new("/srv/freshcrab/handover/run-1.json");
    let data_dir = Path::new("/srv/freshcrab");
    let err =
        render_spawn_brief_template("run {{run_id}} typo {{typo}}", &item, handover, data_dir)
            .unwrap_err();
    assert!(err.contains("{{typo}}"), "{err}");
    assert!(err.contains("allowlist"), "{err}");
    // A spaced marker is not a known placeholder either.
    let err =
        render_spawn_brief_template("run {{ run_id }}", &item, handover, data_dir).unwrap_err();
    assert!(err.contains("allowlist"), "{err}");
    // An empty marker is not a known placeholder either.
    let err = render_spawn_brief_template("run {{}} here", &item, handover, data_dir).unwrap_err();
    assert!(err.contains("{{}}"), "{err}");
    assert!(err.contains("allowlist"), "{err}");
    // An unterminated marker fails closed too.
    let err = render_spawn_brief_template("run {{run_id", &item, handover, data_dir).unwrap_err();
    assert!(err.contains("unterminated"), "{err}");
}

#[test]
fn render_spawn_brief_unfilled_marker_fails_closed() {
    let err = check_no_unfilled_markers(
        "run {{run_id}} left",
        &SPAWN_PLACEHOLDERS,
        Some("brief_text"),
        "run-1",
    )
    .unwrap_err();
    assert!(err.contains("{{run_id}}"), "{err}");
    assert!(err.contains("run-1"), "{err}");
    // The brief slot is exempt: it is filled after the check.
    assert!(
        check_no_unfilled_markers(
            "brief {{brief_text}} here",
            &SPAWN_PLACEHOLDERS,
            Some("brief_text"),
            "run-1",
        )
        .is_ok()
    );
    assert!(
        check_no_unfilled_markers(
            "nothing to fill",
            &SPAWN_PLACEHOLDERS,
            Some("brief_text"),
            "run-1",
        )
        .is_ok()
    );
}

#[test]
fn render_spawn_brief_sweep_never_fires_via_template() {
    // The unfilled-marker sweep in
    // `render_spawn_brief_template` can never fire through
    // the template path. The single pass consumes every `{{`
    // in the template — known names are substituted,
    // `brief_text` is slotted for later, and anything else
    // (unknown, empty, spaced) or an unterminated marker
    // fails closed before the sweep runs — so the sweep's
    // input, the template's own literal text, can never hold
    // a known marker. The sweep stays as defense-in-depth
    // for a future renderer change; this test pins that it
    // never trips on the all-placeholders template, and the
    // sibling tests cover the other shapes (unknown, empty,
    // spaced, and unterminated markers, marker-like values).
    let mut item = spawn_fixture();
    item.brief_text = "Do the thing.".to_string();
    let template = SPAWN_PLACEHOLDERS
        .iter()
        .map(|name| format!("{{{{{name}}}}}"))
        .collect::<Vec<_>>()
        .join(" ");
    let rendered = render_spawn_brief_template(
        &template,
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    for name in SPAWN_PLACEHOLDERS {
        assert!(
            !rendered.contains(&format!("{{{{{name}}}}}")),
            "placeholder {name} left unfilled"
        );
    }
    // A substituted value carrying marker-like text still
    // renders: the sweep sees the template's literal text
    // only, never a value.
    item.package = "pkg-{{run_id}}".to_string();
    let rendered = render_spawn_brief_template(
        &template,
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    assert!(rendered.contains("pkg-{{run_id}}"));
}

#[test]
fn render_spawn_brief_kind_is_lowercase() {
    let mut item = spawn_fixture();
    item.kind = UpdateKind::Security;
    let brief = render_spawn_brief(
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    assert!(brief.contains("kind security"));
    assert!(!brief.contains("kind Security"));
    item.kind = UpdateKind::Hotfix;
    let brief = render_spawn_brief(
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    assert!(brief.contains("kind hotfix"));
}

fn delegate_fixture() -> OcrDelegateBrief {
    OcrDelegateBrief {
        run_id: "muse-run-1".to_string(),
        package: "foo".to_string(),
        branch_project: "home:scarabeus_iv".to_string(),
        gate_stamp_tree: "abc123".to_string(),
        workdir: "/srv/freshcrab/handover/work/muse-run-1".to_string(),
        completion_path: "/srv/freshcrab/handover/work/muse-run-1/completion.json".to_string(),
        verdict_path: "/srv/freshcrab/handover/work/muse-run-1/verdict.json".to_string(),
        handover_path: "/srv/freshcrab/handover/muse-run-1.claimed.json".to_string(),
        data_dir: "/srv/freshcrab".to_string(),
        expected_grader: "muse-ocr-delegate:muse-run-1".to_string(),
    }
}

#[test]
fn render_ocr_delegate_brief_fills_every_placeholder() {
    let brief = render_ocr_delegate_brief(&delegate_fixture()).unwrap();
    assert!(brief.contains("muse-run-1"));
    assert!(brief.contains("home:scarabeus_iv"));
    assert!(brief.contains("abc123"));
    assert!(brief.contains("/srv/freshcrab/handover/work/muse-run-1/verdict.json"));
    assert!(brief.contains("muse-ocr-delegate:muse-run-1"));
    assert!(brief.contains("OcrVerdictShape"));
    // The brief names both checkout trees and the diff operands,
    // so a literal-following delegate grades the right trees.
    // The diff operands are quoted: the paths come from the
    // worker-written completion file, so each must stay one argument.
    assert!(brief.contains(
        "diff -ruN '/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<devel project, : as %3A>/foo' '/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<branch project, : as %3A>/foo'"
    ));
    assert!(brief.contains(
        "/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/<branch project, : as %3A>/foo/"
    ));
    // The temp-dir creation is quoted too: an unterminated
    // quote breaks the delegate's first step outright.
    assert!(brief.contains("mkdir -p '/srv/freshcrab/worktrees/freshcrab-muse-ocr-muse-run-1/'"));
    // The verdict claim is atomic: a second delegate's link
    // fails instead of overwriting the first verdict. The
    // claim single-quotes the verdict path, as the template's
    // other interpolated paths are single-quoted: a space in
    // the data dir must stay one argument in both the move
    // and the link.
    assert!(brief.contains("ln <temp> '/srv/freshcrab/handover/work/muse-run-1/verdict.json'"));
    assert!(brief.contains("mv <temp> '/srv/freshcrab/handover/work/muse-run-1/verdict.json'"));
    assert!(brief.contains("the first verdict for a tree stands"));
    assert!(brief.contains("the latest grading of the latest tree supersedes"));
    assert!(!brief.contains("`mv` it into place"));
    // The temp name is unique per delegate, and a failed
    // link reports the cause it observed, not a guess.
    assert!(brief.contains("mktemp <verdict-dir>/verdict.XXXXXX"));
    assert!(brief.contains(
        "read the verdict at /srv/freshcrab/handover/work/muse-run-1/verdict.json if one is present"
    ));
    assert!(brief.contains("instead of writing over it"));

    for name in DELEGATE_PLACEHOLDERS {
        assert!(
            !brief.contains(&format!("{{{{{name}}}}}")),
            "placeholder {name} left unfilled"
        );
    }
}

#[test]
fn render_delegate_briefs_keep_literal_paths_raw_and_quote_shell_arguments() {
    // One token cannot serve both contexts.
    // The verdict and data-dir paths carry a space, an
    // apostrophe, a dollar sign and a double quote: the
    // literal lines name the raw paths, the shell commands
    // (`mv`/`ln`, `mkdir`/`cd`/`diff`) name the
    // single-quote-escaped form — a dollar inside double
    // quotes would change the destination.
    let mut brief = delegate_fixture();
    brief.verdict_path =
        "/srv/fresh crab's $dir \"x\"/handover/work/muse-run-1/verdict.json".to_string();
    brief.data_dir = "/srv/fresh crab's $dir \"x\"".to_string();
    let raw_verdict = "/srv/fresh crab's $dir \"x\"/handover/work/muse-run-1/verdict.json";
    let quoted_verdict = "/srv/fresh crab'\\''s $dir \"x\"/handover/work/muse-run-1/verdict.json";
    let raw_data_dir = "/srv/fresh crab's $dir \"x\"";
    let quoted_data_dir = "/srv/fresh crab'\\''s $dir \"x\"";
    for rendered in [
        render_ocr_delegate_brief(&brief).unwrap(),
        render_external_delegate_brief(&brief).unwrap(),
    ] {
        // Literal lines: the raw paths.
        assert!(
            rendered.contains(&format!("Verdict sidecar: {raw_verdict}")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("Write the verdict to {raw_verdict}")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!(
                "read the verdict at {raw_verdict} if one is present"
            )),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("Daemon data dir: {raw_data_dir}")),
            "{rendered}"
        );
        // Shell commands: the single-quote-escaped form.
        assert!(
            rendered.contains(&format!("mv <temp> '{quoted_verdict}'")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("ln <temp> '{quoted_verdict}'")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("mkdir -p '{quoted_data_dir}/worktrees/")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("diff -ruN '{quoted_data_dir}/worktrees/")),
            "{rendered}"
        );
        // No double-quoted form remains: a dollar inside one
        // would expand.
        assert!(
            !rendered.contains(&format!("mv <temp> \"{raw_verdict}\"")),
            "{rendered}"
        );
        assert!(
            !rendered.contains(&format!("ln <temp> \"{raw_verdict}\"")),
            "{rendered}"
        );
    }
}

#[test]
fn render_delegate_briefs_quote_completion_values_in_shell_commands() {
    // The branch project and package come from the
    // worker-written completion file, so the shell commands
    // (`package-meta`, `checkout`, `diff`) must name the
    // single-quote-escaped form, never the raw values in
    // double quotes: a `$`, backtick or apostrophe in either
    // would otherwise expand or break out of the argument.
    // The literal lines keep the raw values.
    let mut brief = delegate_fixture();
    brief.branch_project = "home:evil'$(id)".to_string();
    brief.package = "foo'bar $x `y`".to_string();
    let raw_branch = "home:evil'$(id)";
    let raw_package = "foo'bar $x `y`";
    let quoted_branch = "home:evil'\\''$(id)";
    let quoted_package = "foo'\\''bar $x `y`";
    for rendered in [
        render_ocr_delegate_brief(&brief).unwrap(),
        render_external_delegate_brief(&brief).unwrap(),
    ] {
        // Literal lines: the raw values.
        assert!(
            rendered.contains(&format!("Package: {raw_package}")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("Branch project: {raw_branch}")),
            "{rendered}"
        );
        // Shell commands: the single-quote-escaped form.
        assert!(
            rendered.contains(&format!(
                "geectl remote package-meta '{quoted_branch}' '{quoted_package}'"
            )),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!(
                "geectl checkout '{quoted_branch}' '{quoted_package}'"
            )),
            "{rendered}"
        );
        // The second checkout is a separate command from
        // the branch checkout above: assert it on its own,
        // or a devel checkout that reverted to the raw
        // package would pass the test unnoticed.
        assert!(
            rendered.contains(&format!(
                "geectl checkout <devel project> '{quoted_package}'"
            )),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("<devel project, : as %3A>/{quoted_package}'")),
            "{rendered}"
        );
        assert!(
            rendered.contains(&format!("<branch project, : as %3A>/{quoted_package}'")),
            "{rendered}"
        );
        // No double-quoted form remains: a dollar or
        // backtick inside one would expand.
        assert!(
            !rendered.contains("geectl remote package-meta \""),
            "{rendered}"
        );
        assert!(!rendered.contains("geectl checkout \""), "{rendered}");
    }
}

#[test]
fn render_ocr_delegate_brief_rejects_unknown_placeholders() {
    let brief = delegate_fixture();
    let err =
        render_ocr_delegate_brief_template("run {{run_id}} typo {{typo}}", &brief).unwrap_err();
    assert!(err.contains("{{typo}}"), "{err}");
    assert!(err.contains("allowlist"), "{err}");
    let err = render_ocr_delegate_brief_template("run {{run_id", &brief).unwrap_err();
    assert!(err.contains("unterminated"), "{err}");
}

#[test]
fn render_handles_post_489_step_7() {
    let post_489 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **Grade the final diff and hand the filing over — you never\n   file in this run.** A separate submitter agent run files the SR.\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
    let brief = render_muse_brief(
        post_489,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv"),
        "/srv/queue.json",
    )
    .unwrap();
    assert!(brief.contains("Hand the filing over — you never file in this run"));
    assert!(!brief.contains("Grade the final diff and hand the filing over"));
    assert!(brief.contains("## Tools via SSH"));
    assert!(brief.contains("Muse completion."));
    assert!(!brief.contains("## Muse variant"));
}

#[test]
fn render_refuses_a_step_7_found_only_in_the_appendix() {
    // The appendix's own step 7 carries a "7. " line: without
    // the Steps-section bound, the search would splice into
    // the appendix instead of failing closed when the base
    // step 7 is absent.
    let no_base_step_7 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
    let err = render_muse_brief(
        no_base_step_7,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv"),
        "/srv/queue.json",
    )
    .unwrap_err();
    assert!(err.contains("step 7"), "{err}");
}

#[test]
fn render_refuses_empty_variant_subsections() {
    // An empty Step 7 (Muse) subsection splices as Ok today;
    // it must fail closed like a missing one.
    let empty_step_7 = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n### Completion file (Muse)\n\nMuse completion.\n";
    let err = render_muse_brief(
        empty_step_7,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv"),
        "/srv/queue.json",
    )
    .unwrap_err();
    assert!(err.contains("no Step 7 subsection"), "{err}");
    // Same for an empty Tools subsection.
    let empty_tools = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n\n## Muse variant\n\n### Tools via SSH\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
    let err = render_muse_brief(
        empty_tools,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv"),
        "/srv/queue.json",
    )
    .unwrap_err();
    assert!(err.contains("no Tools via SSH subsection"), "{err}");
}

#[test]
fn render_refuses_a_brief_without_a_base_completion_section() {
    // The appendix's own "### Completion file (Muse)" contains
    // "## Completion file" as a substring: without the anchor,
    // the lookup would splice into the appendix instead of
    // failing closed when the base section is absent.
    let no_base_completion = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Muse variant\n\n### Tools via SSH\n\nMuse tools.\n\n### Step 7 (Muse)\n\n7. **Hand the filing over — you never file in this run.** Muse step 7.\n\n### Completion file (Muse)\n\nMuse completion.\n";
    let err = render_muse_brief(
        no_base_completion,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv"),
        "/srv/queue.json",
    )
    .unwrap_err();
    assert!(err.contains("no Completion file section"), "{err}");
}

#[test]
fn render_refuses_a_brief_without_the_variant_appendix() {
    let no_appendix = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Steps (in order)\n\n1. **Branch.**\n7. **File the SR.**\n\n## Completion file\n\nWrite `completion.json`.\n";
    let err = render_muse_brief(
        no_appendix,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv"),
        "/srv/queue.json",
    )
    .unwrap_err();
    assert!(err.contains("Muse variant appendix"), "{err}");
}

#[test]
fn strip_muse_variant_appendix_drops_the_appendix_only() {
    let with_appendix = "## Tools in the container\n\n- `geectl` — the OBS client.\n\n## Muse variant (Muse backend only)\n\n### Tools via SSH\n\nWork natively.\n\n## Steps (in order)\n\n1. **Branch.**\n";
    let stripped = strip_muse_variant_appendix(with_appendix);
    assert!(!stripped.contains("Muse variant"));
    assert!(!stripped.contains("Tools via SSH"));
    assert!(stripped.contains("## Tools in the container"));
    assert!(stripped.contains("## Steps (in order)"));
    let plain = "## Tools in the container\n\n- `geectl` — the OBS client.\n";
    assert_eq!(strip_muse_variant_appendix(plain).as_str(), plain);
}

#[test]
fn render_is_idempotent_on_a_rendered_brief() {
    let once = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let twice = render_muse_brief(
        &once,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert_eq!(twice.matches("## Tools via SSH").count(), 1);
    assert!(!twice.contains("## Muse variant"));
    assert!(!twice.contains("## Tools in the container"));
}

#[test]
fn render_refuses_an_unknown_brief_shape() {
    let weird = "# Brief\n\nNo tools section, no step 7.\n";
    assert!(
        render_muse_brief(
            weird,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/queue.json",
        )
        .is_err()
    );
}

#[test]
fn handover_executor_stop_spawn_is_backend_agnostic() {
    // The handover executor's explicit stop: an invalid run
    // id is unconfirmed, never a silent true that clears an
    // opencode orphan this backend never touched.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let spawn = SpawnRecord::new(
        "../escape",
        "cid-1",
        "freshcrab-worker-escape",
        "/srv/work/escape",
    );
    assert!(!executor.stop_spawn(&spawn));
}

#[test]
fn handover_executor_dir_follows_the_store_namespace() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    assert_eq!(executor.handover_dir(), dir.path().join("handover"));
    let shadow = executor.with_shadow_store(true);
    assert_eq!(
        shadow.handover_dir(),
        dir.path().join("handover.dry-run"),
        "shadow store must not dispatch into the live handover dir"
    );
}

#[test]
fn execute_writes_a_valid_handover_and_parks() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let plan = factory_plan();
    let mut gateway = FakeObsGateway::new();
    gateway.obs_url.clear();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    assert_eq!(spawn.backend, AgentBackend::Muse);
    assert!(spawn.build_target.is_none());
    assert_eq!(spawn.container_id, None);
    let handover_path = spawn.handover_path.clone().unwrap();
    let text = std::fs::read_to_string(&handover_path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["run_id"], spawn.run_id);
    assert_eq!(value["backend"], "muse");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["instance"], "default");
    assert_eq!(value["state"], "requested");
    assert_eq!(value["worktree"], serde_json::Value::Null);
    assert_eq!(value["revoked"], serde_json::Value::Null);
    assert_eq!(value["handoff"], serde_json::Value::Null);
    assert_eq!(value["max_run_secs"], 21600);
    assert_eq!(
        value["expected_grader"],
        format!("muse-ocr-delegate:{}", spawn.run_id)
    );
    assert_eq!(value["config_path"], "/srv/freshcrab/config.yaml");
    assert_eq!(value["queue_path"], "/srv/freshcrab/queue.json");
    assert_eq!(value["target"], serde_json::json!("factory"));
    assert_eq!(value["kind"], "routine");
    assert_eq!(value["plan"]["package"], "foo");
    assert!(
        value["brief_text"]
            .as_str()
            .unwrap()
            .contains("## Tools via SSH")
    );
    assert!(value["created_at"].as_str().unwrap().ends_with('Z'));
    // The file deserializes through the schema, not just JSON.
    let back: HandoverFile = serde_json::from_str(&text).unwrap();
    assert_eq!(back.run_id, spawn.run_id);
    assert_eq!(
        back.completion_path,
        format!("{}/completion.json", back.workdir)
    );
    // The workdir exists for the worker's completion + verdict.
    assert!(Path::new(&back.workdir).is_dir());
}

#[test]
fn execute_refuses_an_unjudged_sle_incident_plan() {
    // A stamped sle_incident beside an end-of-life Leap
    // target, a Factory target, or an unproven update
    // shape never hands over, in dry-run or live, on
    // either handover backend: no report, no handover
    // dir, no spawn. A judged SLE plan beside the
    // Gitea-route Leap target hands over and stamps the
    // maintained instance's target package.
    fn sle_plan(target: Target, update_project: &str) -> UpdatePlan {
        let mut plan = factory_plan();
        plan.target = target;
        plan.devel_project = None;
        plan.devel_package = None;
        plan.branch_project = Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string());
        plan.sle_incident = Some(crate::worker::SleIncidentPlan {
            sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
            update_project: update_project.to_string(),
            source_project: "SUSE:SLE-15-SP6:Update".to_string(),
            source_package: "foo".to_string(),
            target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
            target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
            proven_maintenance_target: "fixture:Maintenance".to_string(),
        });
        plan
    }
    let leap = |version: &str| Target::Leap {
        version: version.to_string(),
    };
    for (backend, agent) in [
        (AgentBackend::Muse, muse_agent()),
        (AgentBackend::External, external_agent()),
    ] {
        for plan in [
            sle_plan(leap("15.6"), "SUSE:SLE-15-SP6:Update"),
            sle_plan(Target::Factory, "SUSE:SLE-15-SP6:Update"),
            sle_plan(leap("16.0"), "openSUSE:Leap:15.6:Update"),
        ] {
            for live in [false, true] {
                let dir = crate::test_support::test_tempdir().unwrap();
                let executor = HandoverExecutor::new(
                    dir.path().to_path_buf(),
                    Some(agent.clone()),
                    backend,
                    "/srv/freshcrab/config.yaml".to_string(),
                    "/srv/freshcrab/queue.json".to_string(),
                );
                let gateway = FakeObsGateway::new();
                let mut reports = 0;
                let err = executor
                    .execute(
                        &plan,
                        &gateway,
                        &DryRun::new(!live),
                        &mut |_, _| {
                            reports += 1;
                            Ok(())
                        },
                        None,
                        None,
                    )
                    .unwrap_err();
                assert!(
                    err.contains("does not match entry target"),
                    "backend {backend:?} live {live}: {err}"
                );
                assert_eq!(reports, 0, "backend {backend:?} live {live}");
                assert!(
                    !dir.path().join("handover").exists(),
                    "backend {backend:?} live {live}: refused plan wrote a handover"
                );
            }
        }
    }
    // The judged shape hands over: the spawn stamps the
    // maintained instance's dotted target package, never
    // the plain entry package.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let plan = sle_plan(leap("16.0"), "SUSE:SLE-15-SP6:Update");
    let gateway = FakeObsGateway::new();
    let execution = executor
        .execute(
            &plan,
            &gateway,
            &DryRun::new(false),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap();
    let Execution::Started { spawn } = execution else {
        panic!("expected Started");
    };
    let target = serde_json::to_value(spawn.build_target).unwrap();
    assert_eq!(target["package"], "foo.SUSE_SLE-15-SP6_Update");
    assert_eq!(
        target["project"],
        "home:scarabeus_iv:branches:OBS_Maintained:foo"
    );
}

#[test]
fn execute_uses_the_dispatch_intent_run_id() {
    // The spawn carries the dispatcher's pre-assigned run
    // id, so the durable intent names this handover file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let mut plan = factory_plan();
    plan.dispatch_run_id = Some("intent-run".to_string());
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let Execution::Started { spawn } = execution else {
        panic!("expected Started");
    };
    assert_eq!(spawn.run_id, "intent-run");
    assert_eq!(
        spawn.handover_path.as_deref(),
        Some(
            dir.path()
                .join("handover")
                .join("intent-run.json")
                .to_str()
                .unwrap()
        )
    );
}

#[test]
fn execute_refuses_to_replace_a_standing_handover_or_workdir() {
    // Exclusive create: a claimed/completed handover or a
    // standing workdir at the intent run id refuses the
    // execute and stands untouched, for every backend.
    for backend in [AgentBackend::Muse, AgentBackend::External] {
        for standing in ["claimed", "completed", "workdir"] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let agent = match backend {
                AgentBackend::External => external_agent(),
                _ => muse_agent(),
            };
            let executor = HandoverExecutor::new(
                dir.path().to_path_buf(),
                Some(agent),
                backend,
                "/srv/freshcrab/config.yaml".to_string(),
                "/srv/freshcrab/queue.json".to_string(),
            );
            let handover_dir = dir.path().join("handover");
            std::fs::create_dir_all(&handover_dir).unwrap();
            let claimed = handover_dir.join("intent-run.claimed.json");
            let file = handover_dir.join("intent-run.json");
            let workdir = handover_dir.join("work").join("intent-run");
            match standing {
                "claimed" => std::fs::write(&claimed, "standing").unwrap(),
                "completed" => std::fs::write(&file, "standing").unwrap(),
                _ => std::fs::create_dir_all(&workdir).unwrap(),
            }
            let mut plan = factory_plan();
            plan.dispatch_run_id = Some("intent-run".to_string());
            let gateway = FakeObsGateway::new();
            let dry = DryRun::new(false);
            let result = executor.execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None);
            assert!(
                result.is_err(),
                "backend {backend:?} standing {standing}: execute replaced it"
            );
            if standing == "claimed" {
                assert_eq!(std::fs::read_to_string(&claimed).unwrap(), "standing");
                assert!(!file.exists());
            }
            if standing == "completed" {
                assert_eq!(std::fs::read_to_string(&file).unwrap(), "standing");
            }
        }
    }
    // Invalid dispatch run id refuses before any write.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let mut plan = factory_plan();
    plan.dispatch_run_id = Some("../escape".to_string());
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    assert!(
        executor
            .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
            .is_err()
    );
    assert!(!dir.path().join("handover").exists());
    // External backend carries the intent run id too.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(external_agent()),
        AgentBackend::External,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let mut plan = factory_plan();
    plan.dispatch_run_id = Some("intent-run".to_string());
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let Execution::Started { spawn } = execution else {
        panic!("expected Started");
    };
    assert_eq!(spawn.run_id, "intent-run");
    assert_eq!(spawn.backend, AgentBackend::External);
}

#[test]
fn valid_run_id_is_a_path_and_container_component() {
    for good in [
        "run-1",
        "a",
        "A.b_c-9",
        "923891ba-039f-4989-a63b-bd6776257971",
    ] {
        assert!(valid_run_id(good), "{good}");
        assert_eq!(
            derived_container_name(good).as_deref(),
            Some(format!("freshcrab-worker-{good}").as_str())
        );
    }
    for bad in [
        "",
        "../x",
        "a/b",
        "a\\b",
        "-x",
        ".x",
        "a..b",
        "has space",
        "a:b",
    ] {
        assert!(!valid_run_id(bad), "{bad}");
        assert!(derived_container_name(bad).is_none());
        assert!(derived_handover_path_in(Path::new("/data/handover"), bad).is_none());
    }
}

#[test]
fn execute_writes_a_muse_handover_with_the_resolved_queue_path() {
    // The Muse brief names the daemon's resolved queue path:
    // a staged queue with a non-default basename must reach
    // the worker's heartbeat command, not <data-dir>/queue.json.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json.tmux-staged".to_string(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    let handover_path = spawn.handover_path.clone().unwrap();
    let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
    assert_eq!(back.queue_path, "/srv/freshcrab/queue.json.tmux-staged");
    assert!(
        back.brief_text
            .contains("--queue '/srv/freshcrab/queue.json.tmux-staged' --live heartbeat")
    );
    assert!(!back.brief_text.contains("<data-dir>/queue.json"));
}

#[test]
fn review_handover_read_live_rechecks_the_claimed_name_after_a_rename_between_reads() {
    // The claim race: the watcher renames the recorded file
    // to the claimed name between the two reads, so both
    // reads miss and dispatch would publish another request
    // for a handover already claimed. The hook lands the
    // claim after the first claimed-path miss, before the
    // recorded-path read; the re-attempt must find it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let key = "a".repeat(64);
    let path = write_review_handover(
        &handover_dir,
        "default",
        "obs:42",
        "foo",
        &key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let claimed = claimed_handover_path(&path);
    let (read_path, file) = ReviewHandoverFile::read_live_with_hook(&path, &mut || {
        std::fs::rename(&path, &claimed).unwrap();
    })
    .unwrap();
    assert_eq!(read_path, claimed);
    assert_eq!(file.handle, "obs:42");
    assert_eq!(file.stamp_key, key);
}

#[test]
fn write_review_handover_absolutizes_relative_config_and_queue_paths() {
    // The watcher runs in another working directory, whose
    // cwd is not the daemon's: relative CLI defaults stored
    // verbatim would be unresolvable there. The write
    // absolutizes them against the daemon's cwd, like the
    // update handover's executor. The test never mutates the
    // process cwd; cargo test's cwd is the package root.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let key = "a".repeat(64);
    let path = write_review_handover(
        &handover_dir,
        "default",
        "obs:42",
        "foo",
        &key,
        "config.yaml",
        "queue.json",
    )
    .unwrap();
    let back = ReviewHandoverFile::read_from(&path).unwrap();
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        back.config_path,
        cwd.join("config.yaml").to_string_lossy().into_owned()
    );
    assert_eq!(
        back.queue_path,
        cwd.join("queue.json").to_string_lossy().into_owned()
    );
}

#[test]
fn write_review_handover_refuses_empty_config_and_queue_paths() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let key = "a".repeat(64);
    assert!(
        write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "foo",
            &key,
            "",
            "/srv/freshcrab/queue.json",
        )
        .is_err()
    );
    assert!(
        write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "foo",
            &key,
            "/srv/freshcrab/config.yaml",
            "",
        )
        .is_err()
    );
    // Nothing was written for either refused handover.
    assert!(std::fs::read_dir(&handover_dir).unwrap().next().is_none());
}

#[test]
fn review_handover_write_read_roundtrip_pins_the_schema() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let key = "a".repeat(64);
    let path = write_review_handover(
        &handover_dir,
        "default",
        "obs:42",
        "foo",
        &key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert_eq!(
        path.file_name().unwrap().to_str().unwrap(),
        format!("review-default-obs-3a42-{key}.json")
    );
    let raw = std::fs::read_to_string(&path).unwrap();
    let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(value["kind"], "review");
    assert_eq!(value["handle"], "obs:42");
    assert_eq!(value["instance"], "default");
    assert_eq!(value["package"], "foo");
    assert_eq!(value["stamp_key"], key);
    assert_eq!(value["expected_grader"], "skill-incoming-review");
    assert_eq!(value["config_path"], "/srv/freshcrab/config.yaml");
    assert_eq!(value["queue_path"], "/srv/freshcrab/queue.json");
    assert_eq!(value["state"], "requested");
    assert!(value["created_at"].as_str().unwrap().ends_with('Z'));
    // The file deserializes through the schema, not just JSON.
    let back = ReviewHandoverFile::read_from(&path).unwrap();
    assert_eq!(back.kind, "review");
    assert_eq!(back.handle, "obs:42");
    assert_eq!(back.stamp_key, key);
    assert_eq!(back.expected_grader, "skill-incoming-review");
}

#[test]
fn review_handover_belongs_folds_folding_forge_handle() {
    // A case-variant Gitea handle names the same pull
    // request (the stored reference spelling may have
    // changed after the file was written); an OBS handle
    // stays exact.
    let file = ReviewHandoverFile {
        kind: REVIEW_HANDOVER_KIND.to_string(),
        handle: "gitea:OpenSUSE/Foo#7".to_string(),
        instance: "default".to_string(),
        package: "foo".to_string(),
        stamp_key: "a".repeat(64),
        expected_grader: SkillVerdictSource::IncomingReview.grader().to_string(),
        config_path: "/srv/freshcrab/config.yaml".to_string(),
        queue_path: "/srv/freshcrab/queue.json".to_string(),
        state: HANDOVER_STATE_REQUESTED.to_string(),
        created_at: "2026-12-22T00:00:00Z".to_string(),
    };
    assert!(review_handover_belongs_to_review(
        &file,
        "default",
        "gitea:opensuse/foo#7"
    ));
    assert!(!review_handover_belongs_to_review(
        &file,
        "default",
        "gitea:opensuse/bar#7"
    ));
    let obs = ReviewHandoverFile {
        handle: "obs:42".to_string(),
        ..file
    };
    assert!(review_handover_belongs_to_review(&obs, "default", "obs:42"));
    assert!(!review_handover_belongs_to_review(
        &obs, "default", "obs:43"
    ));
}

#[test]
fn review_handover_cleanup_selects_a_changed_casing_file() {
    // The file was written under the server's old casing;
    // the record now spells the same Gitea pull request in
    // another case. Both cleanup scans select by forge
    // identity, not by the exact sanitized prefix, so the
    // superseded reap and the unclaimed retire both find it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let old_key = "a".repeat(64);
    let new_key = "b".repeat(64);
    let written = write_review_handover(
        &handover_dir,
        "default",
        "gitea:OpenSUSE/Foo#7",
        "foo",
        &old_key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    // The legacy name the old casing produced on disk:
    // selection must find it under the new casing.
    let reap_path = handover_dir.join(format!(
        "review-default-gitea-3aOpenSUSE-2fFoo-237-{old_key}.json"
    ));
    std::fs::rename(&written, &reap_path).unwrap();
    assert_eq!(
        reap_superseded_review_handovers(
            &handover_dir,
            "default",
            "gitea:opensuse/foo#7",
            &new_key,
        ),
        1
    );
    assert!(!reap_path.exists());
    let written = write_review_handover(
        &handover_dir,
        "default",
        "gitea:OpenSUSE/Foo#7",
        "foo",
        &old_key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let retire_path = handover_dir.join(format!(
        "review-default-gitea-3aOpenSUSE-2fFoo-237-{old_key}.json"
    ));
    std::fs::rename(&written, &retire_path).unwrap();
    assert_eq!(
        retire_unclaimed_review_handovers(&handover_dir, "default", "gitea:opensuse/foo#7", false,),
        1
    );
    assert!(!retire_path.exists());
    // Both spellings on disk for one key: the reap keeps
    // the canonical file and removes the legacy duplicate,
    // so only one request stays claimable.
    let canonical = write_review_handover(
        &handover_dir,
        "default",
        "gitea:opensuse/foo#7",
        "foo",
        &old_key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let legacy = handover_dir.join(format!(
        "review-default-gitea-3aOpenSUSE-2fFoo-237-{old_key}.json"
    ));
    // On a case-insensitive filesystem (macOS APFS) the
    // two spellings are one file: there is no duplicate
    // to reap, and the segment below cannot be built.
    if !legacy.exists() {
        std::fs::copy(&canonical, &legacy).unwrap();
        assert_eq!(
            reap_superseded_review_handovers(
                &handover_dir,
                "default",
                "gitea:opensuse/foo#7",
                &old_key,
            ),
            1
        );
        assert!(canonical.exists());
        assert!(!legacy.exists());
    }
    std::fs::remove_file(&canonical).unwrap();
}

#[test]
fn review_handover_file_name_sanitizes_and_refuses_a_malformed_key() {
    let key = "b".repeat(64);
    assert_eq!(
        review_handover_file_name("default", "gitea:owner/repo#7", &key).unwrap(),
        format!("review-default-gitea-3aowner-2frepo-237-{key}.json")
    );
    assert!(review_handover_file_name("default", "obs:42", "xyz").is_err());
    assert!(review_handover_file_name("default", "obs:42", &"c".repeat(63)).is_err());
    assert!(review_handover_file_name("default", "obs:42", &"G".repeat(64)).is_err());
    // A case-variant folding-forge handle names the same
    // file; an exact forge keeps its case.
    assert_eq!(
        review_handover_file_name("default", "gitea:OpenSUSE/Foo#7", &key).unwrap(),
        review_handover_file_name("default", "gitea:opensuse/foo#7", &key).unwrap()
    );
}

#[test]
fn review_handover_file_name_keeps_distinct_aliases_apart() {
    let key = "b".repeat(64);
    let slash = review_handover_file_name("a/b", "obs:42", &key).unwrap();
    let dash = review_handover_file_name("a-b", "obs:42", &key).unwrap();
    assert_ne!(slash, dash);
    // The dash alias keeps its readable form; the slash
    // alias encodes the separator instead of merging into it.
    assert_eq!(dash, format!("review-a--b-obs-3a42-{key}.json"));
    assert_eq!(slash, format!("review-a-2fb-obs-3a42-{key}.json"));
}

#[test]
fn review_handover_read_live_reads_the_claimed_variant() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let key = "d".repeat(64);
    let path = write_review_handover(
        &handover_dir,
        "default",
        "obs:42",
        "foo",
        &key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let claimed = claimed_handover_path(&path);
    std::fs::rename(&path, &claimed).unwrap();
    let (read_path, back) = ReviewHandoverFile::read_live(&path).unwrap();
    assert_eq!(read_path, claimed);
    assert_eq!(back.handle, "obs:42");
    assert_eq!(back.stamp_key, key);
    // The recorded path alone reads as gone once claimed.
    assert!(matches!(
        ReviewHandoverFile::read_from(&path),
        Err(WorkdirReadError::NotFound(_))
    ));
}

#[test]
fn execute_writes_an_external_handover_with_the_configured_grader() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(external_agent()),
        AgentBackend::External,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    assert_eq!(spawn.backend, AgentBackend::External);
    assert_eq!(spawn.container_id, None);
    let handover_path = spawn.handover_path.clone().unwrap();
    let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
    assert_eq!(back.backend, AgentBackend::External);
    assert_eq!(
        back.expected_grader,
        format!("skill-changes-review:{}", back.run_id)
    );
    assert_eq!(back.config_path, "/srv/freshcrab/config.yaml");
    assert_eq!(back.queue_path, "/srv/freshcrab/queue.json");
    // The external brief is container-local: tools on PATH
    // with the freshcrab binary and the daemon's real paths,
    // and no trace of the Muse variant.
    assert!(back.brief_text.contains("## Tools on PATH"));
    assert!(back.brief_text.contains(
        "freshcrab --config '/srv/freshcrab/config.yaml' --queue '/srv/freshcrab/queue.json' --live heartbeat"
    ));
    assert!(!back.brief_text.contains("## Tools via SSH"));
    assert!(!back.brief_text.contains("## Muse variant"));
    assert!(!back.brief_text.contains("## External variant"));
    // The completion section accepts metered usage.
    assert!(back.brief_text.contains("your metered token counts"));
}

#[test]
fn execute_absolutizes_relative_config_and_queue_paths() {
    // The daemon is normally invoked with the relative CLI
    // defaults (`config.yaml` / `queue.json`); the watcher
    // container's cwd is not the daemon's, so the written
    // file and brief must carry absolute paths.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(external_agent()),
        AgentBackend::External,
        "config.yaml".to_string(),
        "queue.json".to_string(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    let handover_path = spawn.handover_path.clone().unwrap();
    let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(back.config_path, cwd.join("config.yaml").to_str().unwrap());
    assert_eq!(back.queue_path, cwd.join("queue.json").to_str().unwrap());
    // The heartbeat line carries the absolute paths,
    // escaped for the shell: the relative CLI defaults were
    // absolutized to the daemon's cwd. The raw field
    // assertions above pin the literal paths; the command
    // expectation uses the escaped form. Apostrophe coverage
    // lives in the renderer's quoting tests, not here: these
    // paths come from the daemon cwd.
    assert!(back.brief_text.contains(&format!(
        "freshcrab --config '{}' --queue '{}' --live heartbeat",
        escape_shell_single_quotes(&back.config_path),
        escape_shell_single_quotes(&back.queue_path),
    )));
}

#[test]
fn execute_refuses_empty_config_and_queue_paths() {
    // An empty config or queue path is refused before
    // resolving: the resolved empty path is the working
    // directory itself, which is absolute, so the absolute
    // check below would not catch it — and the handover
    // file must never carry the daemon's cwd as its config
    // or queue path.
    let dir = crate::test_support::test_tempdir().unwrap();
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let empty_config = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(external_agent()),
        AgentBackend::External,
        String::new(),
        "queue.json".to_string(),
    );
    let err = empty_config
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("config path is empty"), "{err}");
    let empty_queue = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(external_agent()),
        AgentBackend::External,
        "config.yaml".to_string(),
        String::new(),
    );
    let err = empty_queue
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("queue path is empty"), "{err}");
}

#[test]
fn execute_external_without_a_grader_prefix_refuses() {
    // The executor fails closed when the agent section
    // carries no grader prefix: no handover file, no spawn.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut agent = external_agent();
    agent.grader_prefix = None;
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(agent),
        AgentBackend::External,
        "/srv/freshcrab/config.yaml".to_string(),
        "/srv/freshcrab/queue.json".to_string(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("grader_prefix"), "{err}");
    assert!(
        crate::test_support::test_tempdir_unowned_entry_names(dir.path())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn expected_grader_names_the_review_agent_for_the_run() {
    assert_eq!(
        expected_grader(AgentBackend::Muse, None, "run-1").unwrap(),
        "muse-ocr-delegate:run-1"
    );
    assert_eq!(
        expected_grader(
            AgentBackend::External,
            Some("skill-changes-review"),
            "run-1"
        )
        .unwrap(),
        "skill-changes-review:run-1"
    );
    assert!(expected_grader(AgentBackend::External, None, "run-1").is_err());
    assert!(expected_grader(AgentBackend::Opencode, None, "run-1").is_err());
    assert!(expected_grader(AgentBackend::Auto, None, "run-1").is_err());
}

#[test]
fn render_external_brief_fails_closed_without_the_appendix() {
    // No appendix at all, and a Muse-only appendix: both
    // fail instead of handing the watcher a container brief.
    let plain = "# Update worker brief\n\n## Tools in the container\n\n## Steps (in order)\n\n7. file\n\n## Completion file\n";
    assert!(
        render_external_brief(
            plain,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .is_err()
    );
    let muse_only = format!(
        "{plain}\n## Muse variant\n\n### Tools via SSH\n\ntools\n\n### Step 7 (Muse)\n\nstep\n\n### Completion file (Muse)\n\ncompletion\n"
    );
    assert!(
        render_external_brief(
            &muse_only,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv"),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .is_err()
    );
}

#[test]
fn render_external_brief_quotes_config_and_queue_paths() {
    // The external heartbeat names the daemon's config
    // and queue paths, so a space or an apostrophe in either
    // must stay one shell argument.
    let brief = render_external_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/fresh crab/config.yaml",
        "/srv/queue $o'brien \"x\".json",
    )
    .unwrap();
    assert!(brief.contains(
        "--config '/srv/fresh crab/config.yaml' --queue '/srv/queue $o'\\''brien \"x\".json' --live heartbeat",
    ));
    assert!(!brief.contains("<config-path>"));
    assert!(!brief.contains("<config-path-quoted>"));
    assert!(!brief.contains("<queue-path>"));
    assert!(!brief.contains("<queue-path-quoted>"));
}

#[test]
fn render_external_brief_resolves_sections_before_interpolating_paths() {
    // The same heading-like
    // filenames, in the queue path and in the config path —
    // both are interpolated into the tools section, so the
    // section lookup must run on the pristine brief.
    for (config_path, queue_path) in [
        (
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue ## Steps (in order).json",
        ),
        (
            "/srv/freshcrab/config ## Steps (in order).yaml",
            "/srv/freshcrab/queue.json",
        ),
        (
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue ## External variant.json",
        ),
        (
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue ## Muse variant.json",
        ),
        (
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue o'brien.json",
        ),
    ] {
        let brief = render_external_brief(
            WORKER_BRIEF_MD,
            &factory_plan(),
            "run-1",
            "default",
            Path::new("/srv/freshcrab"),
            config_path,
            queue_path,
        )
        .unwrap();
        // The heartbeat command carries the paths escaped
        // for the shell, never raw: an apostrophe in either
        // path must stay one argument (same pattern as the
        // absolutize test above).
        assert!(
            brief.contains(&format!(
                "--config '{}' --queue '{}' --live heartbeat",
                escape_shell_single_quotes(config_path),
                escape_shell_single_quotes(queue_path),
            )),
            "{brief}"
        );
        assert!(brief.contains("Hand the filing over — you never file in this run"));
        assert!(!brief.contains("ocr review --format json"));
        assert!(brief.contains("1. **Branch from the devel project.**"));
        assert!(brief.contains("6. **Adversarial audit.**"));
        assert!(!brief.contains("## Muse variant (Muse backend only)"));
        assert!(!brief.contains("The daemon renders the Muse worker's brief from this file"));
        assert!(!brief.contains("## External variant (external backend only)"));
        assert!(!brief.contains("The daemon renders the external watcher's brief from this file"));
    }
}

#[test]
fn render_muse_brief_ignores_inline_external_variant_mention() {
    // In a Muse-only brief, an inline mention of
    // `## External variant` in the Muse appendix must not
    // become a second range ending at EOF: deleting from the
    // mention to EOF and reusing the original outer end for
    // the appendix drop panics in replace_range. The mention
    // sits in the appendix intro prose — dropped with the
    // appendix, never spliced — so the rendered brief must
    // not carry it.
    let brief = strip_external_variant_appendix(WORKER_BRIEF_MD);
    let brief = brief.replacen(
        "## Muse variant (Muse backend only)\n",
        "## Muse variant (Muse backend only)\n\nSee `## External variant` for the other backend.\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(!rendered.contains("## Muse variant"));
    assert!(!rendered.contains("## External variant"));
    assert!(rendered.contains("## Tools via SSH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("1. **Branch from the devel project.**"));
}

#[test]
fn render_external_brief_ignores_inline_muse_variant_mention() {
    // In an External-only brief, an inline
    // mention of `## Muse variant` in the External appendix
    // must not become a second range ending at EOF.
    let brief = strip_muse_variant_appendix(WORKER_BRIEF_MD);
    let brief = brief.replacen(
        "## External variant (external backend only)\n",
        "## External variant (external backend only)\n\nSee `## Muse variant` for the other backend.\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(!rendered.contains("## External variant"));
    assert!(!rendered.contains("## Muse variant"));
    assert!(rendered.contains("## Tools on PATH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("1. **Branch from the devel project.**"));
}

#[test]
fn render_muse_brief_ignores_inline_steps_mention() {
    // An inline mention of the Steps heading must not
    // be mistaken for the section — the section lookup must
    // match a top-level heading line.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Steps (in order)\n",
        "See ## Steps (in order) for the order.\n\n## Steps (in order)\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    // The inserted mention is base-brief prose before
    // the section, so it must survive the splice.
    assert!(rendered.contains("See ## Steps (in order) for the order."));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("1. **Branch from the devel project.**"));
}

#[test]
fn find_heading_line_matches_complete_titles_only() {
    // The heading is a complete title - a longer-titled
    // section (`## External variant notes`) must not match a
    // search for `## External variant`, and the search must
    // continue to the complete title below it. The variant
    // headings carry a parenthetical suffix, so that shape
    // still matches.
    let text = "## External variant notes\n\nnotes.\n\n## External variant (external backend only)\n\nreal.\n";
    assert_eq!(
        find_heading_line(text, "## External variant"),
        Some(
            text.find("## External variant (external backend only)")
                .unwrap()
        )
    );
    // Exact title, no suffix, at the end of the text.
    assert_eq!(
        find_heading_line("## Tools in the container", "## Tools in the container"),
        Some(0)
    );
    // A parenthetical suffix that never closes is not a
    // complete title.
    assert_eq!(
        find_heading_line("## External variant (notes\n", "## External variant"),
        None
    );
    // A longer title with no complete title below it.
    assert_eq!(
        find_heading_line("## External variant notes\n", "## External variant"),
        None
    );
    // Text after the closing paren is not a complete title.
    assert_eq!(
        find_heading_line(
            "## External variant (external backend only) notes\n",
            "## External variant"
        ),
        None
    );
}

#[test]
fn find_heading_line_rejects_parenthetical_decoys() {
    // Any parenthetical text is not a
    // complete title — only the bare heading and that heading's
    // own appendix suffix match (see the cross-matched test).
    // A decoy before the real heading must be skipped.
    let text = "## External variant (notes) extra (draft)\n\ndecoy.\n\n## External variant (external backend only)\n\nreal.\n";
    assert_eq!(
        find_heading_line(text, "## External variant"),
        Some(
            text.find("## External variant (external backend only)")
                .unwrap()
        )
    );
    // A Tools decoy is not the Tools section.
    assert_eq!(
        find_heading_line(
            "## Tools in the container (notes)\n\ndecoy.\n",
            "## Tools in the container"
        ),
        None
    );
    // A second suffix after a supported one is not a
    // complete title either.
    assert_eq!(
        find_heading_line(
            "## Muse variant (Muse backend only) (draft)\n",
            "## Muse variant"
        ),
        None
    );
    // An unknown suffix alone is not a complete title.
    assert_eq!(
        find_heading_line("## External variant (draft)\n", "## External variant"),
        None
    );
    // The two supported suffixes still match.
    assert_eq!(
        find_heading_line("## Muse variant (Muse backend only)\n", "## Muse variant"),
        Some(0)
    );
    assert_eq!(
        find_heading_line(
            "## External variant (external backend only)\n",
            "## External variant"
        ),
        Some(0)
    );
}

#[test]
fn find_heading_line_rejects_cross_matched_suffix() {
    // The suffix allowlist was
    // global, so `## Muse variant (external backend only)`
    // matched a search for `## Muse variant` — a heading
    // carrying the other variant suffix is
    // self-contradictory, not that variant appendix. The
    // suffix is scoped per heading: each variant heading
    // accepts only its own suffix, any other heading accepts
    // no suffix at all.
    assert_eq!(
        find_heading_line(
            "## Muse variant (external backend only)\n",
            "## Muse variant"
        ),
        None
    );
    assert_eq!(
        find_heading_line(
            "## External variant (Muse backend only)\n",
            "## External variant"
        ),
        None
    );
    // A cross-matched decoy before the real appendix is
    // skipped, not resolved.
    let text = "## Muse variant (external backend only)\n\ndecoy.\n\n## Muse variant (Muse backend only)\n\nreal.\n";
    assert_eq!(
        find_heading_line(text, "## Muse variant"),
        Some(text.find("## Muse variant (Muse backend only)").unwrap())
    );
    // A supported suffix on a non-variant heading is not a
    // complete title either.
    assert_eq!(
        find_heading_line(
            "## Tools in the container (Muse backend only)\n\ndecoy.\n",
            "## Tools in the container"
        ),
        None
    );
    assert_eq!(
        find_heading_line(
            "### Tools via SSH (external backend only)\n",
            "### Tools via SSH"
        ),
        None
    );
}

#[test]
fn find_heading_line_rejects_unseparated_suffix() {
    // `## External variant(external
    // backend only)` — no separator between the title and
    // the suffix — is a different, longer-titled section,
    // not the appendix: trim() accepted it, it won before
    // the real appendix and then failed to find Tools. The
    // suffix must be separated from the title by
    // whitespace. Pinned for both variants.
    assert_eq!(
        find_heading_line(
            "## External variant(external backend only)\n",
            "## External variant"
        ),
        None
    );
    assert_eq!(
        find_heading_line("## Muse variant(Muse backend only)\n", "## Muse variant"),
        None
    );
    // A no-separator decoy before the real appendix is
    // skipped, not resolved.
    let text = "## External variant(external backend only)\n\ndecoy.\n\n## External variant (external backend only)\n\nreal.\n";
    assert_eq!(
        find_heading_line(text, "## External variant"),
        Some(
            text.find("## External variant (external backend only)")
                .unwrap()
        )
    );
    let text = "## Muse variant(Muse backend only)\n\ndecoy.\n\n## Muse variant (Muse backend only)\n\nreal.\n";
    assert_eq!(
        find_heading_line(text, "## Muse variant"),
        Some(text.find("## Muse variant (Muse backend only)").unwrap())
    );
}

#[test]
fn render_muse_brief_skips_a_similarly_named_section_before_the_appendix() {
    // A `## Muse variant notes` section before the real
    // `## Muse variant (Muse backend only)` appendix must not
    // be mistaken for the appendix: a prefix match would
    // resolve the notes section as the appendix and fail
    // closed on the missing Tools subsection.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Muse variant (Muse backend only)\n",
        "## Muse variant notes\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools via SSH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("## Muse variant notes"));
    assert!(!rendered.contains("## Muse variant (Muse backend only)"));
}

#[test]
fn render_external_brief_skips_a_similarly_named_section_before_the_appendix() {
    // A `## External variant notes` section
    // before the real `## External variant (external backend
    // only)` appendix must not be mistaken for the appendix.
    let brief = WORKER_BRIEF_MD.replacen(
        "## External variant (external backend only)\n",
        "## External variant notes\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools on PATH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("## External variant notes"));
    assert!(!rendered.contains("## External variant (external backend only)"));
}

#[test]
fn render_muse_brief_skips_parenthetical_external_appendix_decoy() {
    // A `## External variant (notes)
    // extra (draft)` decoy before the real appendix must not
    // be resolved as the appendix — the renderer would select
    // the decoy and fail closed on its missing subsections.
    let brief = WORKER_BRIEF_MD.replacen(
        "## External variant (external backend only)\n",
        "## External variant (notes) extra (draft)\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools via SSH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real external appendix was dropped, not left behind.
    assert!(!rendered.contains("## External variant (external backend only)"));
    assert!(!rendered.contains("### Tools on PATH"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## External variant (notes) extra (draft)"));
}

#[test]
fn render_muse_brief_skips_parenthetical_tools_decoy() {
    // A `## Tools in the container
    // (notes)` decoy before the real Tools section must not
    // be resolved as the Tools section — the splice would
    // replace the decoy and leave the real section behind.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Tools in the container\n",
        "## Tools in the container (notes)\n\nThese notes are not the Tools section.\n\n## Tools in the container\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools via SSH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real Tools section was replaced, not left behind.
    assert!(!rendered.contains("## Tools in the container\n"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## Tools in the container (notes)"));
}

#[test]
fn render_muse_brief_skips_cross_matched_muse_appendix_decoy() {
    // A `## Muse variant
    // (external backend only)` decoy before the real appendix
    // must not be resolved as the appendix — the suffix
    // belongs to the other variant.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Muse variant (Muse backend only)\n",
        "## Muse variant (external backend only)\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools via SSH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real appendix was dropped, not left behind.
    assert!(!rendered.contains("## Muse variant (Muse backend only)"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## Muse variant (external backend only)"));
}

#[test]
fn render_muse_brief_fails_closed_on_cross_matched_only_appendix() {
    // When the only Muse appendix
    // heading carries the other variant suffix, there is no
    // Muse appendix to render from — fail closed instead of
    // splicing the wrong variant subsections.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Muse variant (Muse backend only)\n",
        "## Muse variant (external backend only)\n",
        1,
    );
    let err = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap_err();
    assert_eq!(err, "brief has no Muse variant appendix to render from");
}

#[test]
fn render_external_brief_fails_closed_on_cross_matched_only_appendix() {
    // When the
    // only External appendix heading carries the other
    // variant suffix, there is no External appendix to render
    // from — fail closed instead of splicing the wrong
    // variant subsections.
    let brief = WORKER_BRIEF_MD.replacen(
        "## External variant (external backend only)\n",
        "## External variant (Muse backend only)\n",
        1,
    );
    let err = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap_err();
    assert_eq!(err, "brief has no External variant appendix to render from");
}

#[test]
fn render_external_brief_skips_parenthetical_muse_appendix_decoy() {
    // A `## Muse variant
    // (notes) extra (draft)` decoy before the real appendix
    // must not be resolved as the appendix.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Muse variant (Muse backend only)\n",
        "## Muse variant (notes) extra (draft)\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools on PATH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real Muse appendix was dropped, not left behind.
    assert!(!rendered.contains("## Muse variant (Muse backend only)"));
    assert!(!rendered.contains("### Tools via SSH"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## Muse variant (notes) extra (draft)"));
}

#[test]
fn render_external_brief_skips_parenthetical_tools_decoy() {
    // A `## Tools in the
    // container (notes)` decoy before the real Tools section
    // must not be resolved as the Tools section.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Tools in the container\n",
        "## Tools in the container (notes)\n\nThese notes are not the Tools section.\n\n## Tools in the container\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools on PATH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real Tools section was replaced, not left behind.
    assert!(!rendered.contains("## Tools in the container\n"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## Tools in the container (notes)"));
}

#[test]
fn render_external_brief_skips_cross_matched_external_appendix_decoy() {
    // A `## External
    // variant (Muse backend only)` decoy before the real
    // appendix must not be resolved as the appendix.
    let brief = WORKER_BRIEF_MD.replacen(
        "## External variant (external backend only)\n",
        "## External variant (Muse backend only)\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools on PATH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real appendix was dropped, not left behind.
    assert!(!rendered.contains("## External variant (external backend only)"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## External variant (Muse backend only)"));
}

#[test]
fn render_external_brief_skips_unseparated_external_appendix_decoy() {
    // A `## External variant(external
    // backend only)` decoy — no separator — before the real
    // appendix must not be resolved as the appendix: it won
    // the heading search and then failed to find Tools.
    let brief = WORKER_BRIEF_MD.replacen(
        "## External variant (external backend only)\n",
        "## External variant(external backend only)\n\nThese notes are not the appendix.\n\n## External variant (external backend only)\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools on PATH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real appendix was dropped, not left behind.
    assert!(!rendered.contains("## External variant (external backend only)"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## External variant(external backend only)"));
}

#[test]
fn render_muse_brief_skips_unseparated_muse_appendix_decoy() {
    // A `## Muse variant(Muse
    // backend only)` decoy — no separator — before the real
    // appendix must not be resolved as the appendix.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Muse variant (Muse backend only)\n",
        "## Muse variant(Muse backend only)\n\nThese notes are not the appendix.\n\n## Muse variant (Muse backend only)\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("## Tools via SSH"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    // The real appendix was dropped, not left behind.
    assert!(!rendered.contains("## Muse variant (Muse backend only)"));
    // The decoy itself survives as ordinary text.
    assert!(rendered.contains("## Muse variant(Muse backend only)"));
}

#[test]
fn render_external_brief_ignores_inline_steps_mention() {
    // Same inline Steps mention.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Steps (in order)\n",
        "See ## Steps (in order) for the order.\n\n## Steps (in order)\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    // The inserted mention is base-brief prose before
    // the section, so it must survive the splice.
    assert!(rendered.contains("See ## Steps (in order) for the order."));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("1. **Branch from the devel project.**"));
}

#[test]
fn render_muse_brief_ignores_inline_tools_mention() {
    // An inline mention of the Tools heading must not
    // be mistaken for the section either.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Tools in the container\n",
        "See ## Tools in the container for the tools.\n\n## Tools in the container\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    // The inserted mention is base-brief prose before
    // the section, so it must survive the splice.
    assert!(rendered.contains("See ## Tools in the container for the tools."));
    assert!(rendered.contains("## Tools via SSH"));
    // The genuine Tools section body must be gone: a splice
    // ending at the genuine heading would leave the
    // container Tools section behind.
    // (The mention line itself is base-brief prose before
    // the section, so it survives — only the section goes.)
    assert!(!rendered.contains("pinned to defined versions"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
}

#[test]
fn render_external_brief_ignores_inline_tools_mention() {
    // Same inline Tools mention —
    // the external render resolves the Tools section the
    // same way, so the mention must not be mistaken for
    // the section either.
    let brief = WORKER_BRIEF_MD.replacen(
        "## Tools in the container\n",
        "See ## Tools in the container for the tools.\n\n## Tools in the container\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    // The inserted mention is base-brief prose before
    // the section, so it must survive the splice.
    assert!(rendered.contains("See ## Tools in the container for the tools."));
    assert!(rendered.contains("## Tools on PATH"));
    // The genuine Tools section body must be gone: a splice
    // ending at the genuine heading would leave the
    // container Tools section behind.
    // (The mention line itself is base-brief prose before
    // the section, so it survives — only the section goes.)
    assert!(!rendered.contains("pinned to defined versions"));
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
}

#[test]
fn splice_ranges_must_be_disjoint() {
    // The splice ranges resolved on the pristine brief
    // must be disjoint — an overlap means the resolved
    // sections are inconsistent, and applying the splices
    // would panic or delete the wrong text.
    assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 10, 20), ("c", 30, 40)]).is_ok());
    assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 20, 30)]).is_ok());
    // An empty range on a replaced span's boundary, and two
    // empty ranges at one point, are disjoint -- but an empty
    // insertion strictly inside a replaced span is rejected:
    // the later replacement would swallow the insertion.
    assert!(check_ranges_disjoint(&[("a", 5, 5), ("b", 5, 5)]).is_ok());
    assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 10, 10)]).is_ok());
    assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 0, 0)]).is_ok());
    assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 5, 5)]).is_err());
    // A partial overlap, and a range nested inside another.
    assert!(check_ranges_disjoint(&[("a", 0, 10), ("b", 5, 15)]).is_err());
    assert!(check_ranges_disjoint(&[("a", 0, 20), ("b", 5, 10)]).is_err());
    assert!(check_ranges_disjoint(&[("a", 10, 20), ("b", 0, 10), ("c", 15, 25)]).is_err());
    // The error names each overlapping section together with
    // its byte range, so a failure says which sections
    // collided and where.
    let err = check_ranges_disjoint(&[("Tools", 0, 10), ("Step 7", 5, 15)]).unwrap_err();
    assert!(err.contains("Tools 0..10"), "{err}");
    assert!(err.contains("Step 7 5..15"), "{err}");
}

#[test]
fn strip_variant_appendix_ignores_inline_mention() {
    // An inline mention of an appendix heading is not
    // the appendix — the strip must leave the brief alone.
    let brief = "## Tools in the container\n\nSee `## Muse variant` for the other backend.\n\n## Steps (in order)\n\n1. **Branch.**\n";
    assert_eq!(strip_muse_variant_appendix(brief), brief);
    assert_eq!(strip_external_variant_appendix(brief), brief);
}

#[test]
fn render_muse_brief_ignores_inline_step_7_mention() {
    // An inline mention of a variant subsection
    // heading inside the appendix must not be mistaken for
    // the subsection — the subsection lookup matches a
    // heading line too.
    let brief = WORKER_BRIEF_MD.replacen(
        "### Step 7 (Muse)\n",
        "See ### Step 7 (Muse) below.\n\n### Step 7 (Muse)\n",
        1,
    );
    let rendered = render_muse_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("1. **Branch from the devel project.**"));
}

#[test]
fn render_external_brief_ignores_inline_step_7_mention() {
    // Same inline Step 7 mention
    // inside the appendix — the subsection lookup matches
    // a heading line too.
    let brief = WORKER_BRIEF_MD.replacen(
        "### Step 7 (External)\n",
        "See ### Step 7 (External) below.\n\n### Step 7 (External)\n",
        1,
    );
    let rendered = render_external_brief(
        &brief,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    assert!(rendered.contains("Hand the filing over — you never file in this run"));
    assert!(rendered.contains("1. **Branch from the devel project.**"));
}

#[test]
fn render_external_spawn_brief_fills_every_placeholder() {
    let mut item = spawn_fixture();
    item.backend = AgentBackend::External;
    item.expected_grader = "skill-changes-review:run-1".to_string();
    item.config_path = "/srv/freshcrab/config.yaml".to_string();
    item.queue_path = "/srv/freshcrab/queue.json".to_string();
    let brief = render_external_spawn_brief(
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    assert!(brief.contains("skill-changes-review:run-1"));
    assert!(brief.contains("/srv/freshcrab/config.yaml"));
    assert!(brief.contains("/srv/freshcrab/queue.json"));
    assert!(brief.contains("external watcher container"));
    assert!(!brief.contains("{{"));
}

#[test]
fn render_external_spawn_brief_quotes_config_and_queue_paths() {
    // The spawn wrapper names the same two paths in its own
    // heartbeat line, so the same quoting applies there: a
    // space in the config path, an apostrophe in the queue
    // path, each staying one shell argument.
    let mut item = spawn_fixture();
    item.backend = AgentBackend::External;
    item.expected_grader = "skill-changes-review:run-1".to_string();
    item.config_path = "/srv/fresh crab/config.yaml".to_string();
    item.queue_path = "/srv/queue $o'brien \"x\".json".to_string();
    let brief = render_external_spawn_brief(
        &item,
        Path::new("/srv/freshcrab/handover/run-1.json"),
        Path::new("/srv/freshcrab"),
    )
    .unwrap();
    // The literal fields name the raw paths —
    // the escaped form there would disagree with the files
    // the daemon holds — while the heartbeat line names the
    // single-quote-escaped form.
    assert!(brief.contains("- Daemon config: /srv/fresh crab/config.yaml"));
    assert!(brief.contains("- Daemon queue: /srv/queue $o'brien \"x\".json"));
    assert!(brief.contains(
        "--config '/srv/fresh crab/config.yaml' --queue '/srv/queue $o'\\''brien \"x\".json' --live heartbeat",
    ));
}

#[test]
fn render_external_delegate_brief_fills_every_placeholder() {
    let mut brief = delegate_fixture();
    brief.expected_grader = "skill-changes-review:muse-run-1".to_string();
    let rendered = render_external_delegate_brief(&brief).unwrap();
    assert!(rendered.contains("skill-changes-review:muse-run-1"));
    assert!(rendered.contains("the latest grading of the latest tree supersedes"));
    assert!(!rendered.contains("{{"));
}

#[test]
fn leap_spawn_pins_maintained_package() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        dir.path()
            .join("config.yaml")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("queue.json").to_string_lossy().into_owned(),
    );
    let mut plan = factory_plan();
    plan.target = Target::Leap {
        version: "15.6".into(),
    };
    plan.devel_project = None;
    plan.devel_package = None;
    let execution = executor
        .execute(
            &plan,
            &FakeObsGateway::new(),
            &DryRun::new(false),
            &mut |_, _| Ok(()),
            None,
            None,
        )
        .unwrap();
    let Execution::Started { spawn } = execution else {
        panic!("expected Started")
    };
    let target = serde_json::to_value(spawn.build_target).unwrap();
    assert_eq!(target["package"], "foo");
    assert_eq!(target["project"], "home:scarabeus_iv");
}

#[test]
fn execute_writes_the_resolved_alias_for_an_unlabeled_entry() {
    // The handover file and its brief name the resolved alias
    // for an unlabeled entry, not the empty label: the worker
    // files through the filing alias, so the file must say so.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        dir.path()
            .join("config.yaml")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("queue.json").to_string_lossy().into_owned(),
    );
    let mut plan = factory_plan();
    plan.instance = String::new();
    plan.devel_package = Some("renamed".into());
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    let target = serde_json::to_value(&spawn.build_target).unwrap();
    assert_eq!(target["instance"], "default");
    assert_eq!(target["project"], "home:scarabeus_iv");
    assert_eq!(target["package"], "renamed");
    let handover_path = spawn.handover_path.clone().unwrap();
    let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
    assert_eq!(back.instance, "default");
    // The heartbeat keeps the entry identity, not the alias:
    // the queue entry for this run is labeled with the empty
    // string, so the heartbeat must carry that.
    assert_eq!(back.heartbeat.instance, "");
    assert!(
        back.brief_text
            .contains("- Package: foo (instance default)")
    );
}

#[test]
fn heartbeat_uses_the_handover_identity_for_an_unlabeled_run() {
    // The handover
    // wrote the resolved alias into heartbeat.instance, so the
    // worker reported `default` while the queue entry is
    // labeled with the empty string, and the heartbeat CLI
    // refused with "no queue entry for foo on default" — the
    // lock then went stale and the worker was told to stop.
    // Heartbeat the unlabeled entry using the handover's own
    // heartbeat identity: it must land on the entry.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        dir.path()
            .join("config.yaml")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("queue.json").to_string_lossy().into_owned(),
    );
    let mut plan = factory_plan();
    plan.instance = String::new();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    let handover_path = spawn.handover_path.clone().unwrap();
    let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
    assert_eq!(back.heartbeat.package, "foo");
    assert_eq!(back.heartbeat.instance, "");
    // The unlabeled queue entry, locked as the daemon leaves
    // it for a running worker.
    let queue_path = dir.path().join("queue.json");
    let entry = r#"{"package": "foo", "instance": "", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-1", "locked_at": "1000", "last_progress_at": "1000"}}"#;
    std::fs::write(
        &queue_path,
        format!("{{\"entries\": [{entry}], \"reviews\": []}}"),
    )
    .unwrap();
    let mut q = Queue::open(queue_path.to_str().unwrap()).unwrap();
    q.heartbeat_entry_for(
        &back.heartbeat.package,
        &back.heartbeat.instance,
        Some("build".to_string()),
        HandoffProgress::default(),
        2000,
        &dry,
    )
    .unwrap();
    let lock = q.find_for("foo", "").unwrap().lock.clone().unwrap();
    assert_eq!(lock.step.as_deref(), Some("build"));
}

#[test]
fn handover_round_trips_plan_cves_through_cve_id() {
    // The handover file carries the plan's CVEs as geectl
    // CveIds: the write serializes them and the read
    // deserializes them back to the same ids.
    let mut plan = factory_plan();
    plan.cves = vec![
        crate::cve::CveId::parse("CVE-2026-12345").unwrap(),
        crate::cve::CveId::parse("cve-2024-1234").unwrap(),
    ];
    let mut file = spawn_fixture();
    file.plan = plan;
    let text = serde_json::to_string_pretty(&file).unwrap();
    let back: HandoverFile = serde_json::from_str(&text).unwrap();
    assert_eq!(
        back.plan
            .cves
            .iter()
            .map(|c| c.as_str())
            .collect::<Vec<_>>(),
        vec!["CVE-2026-12345", "CVE-2024-1234"]
    );
}

#[test]
fn handover_read_from_round_trips_the_written_file() {
    // The collect path reads the handover the daemon wrote:
    // the read must return the same run id and state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        dir.path()
            .join("config.yaml")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("queue.json").to_string_lossy().into_owned(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let spawn = match execution {
        Execution::Started { spawn } => spawn,
        other => panic!("expected Started, got {other:?}"),
    };
    let handover_path = spawn.handover_path.clone().unwrap();
    let back = HandoverFile::read_from(Path::new(&handover_path)).unwrap();
    assert_eq!(back.run_id, spawn.run_id);
    assert_eq!(back.state, HANDOVER_STATE_REQUESTED);
    assert_eq!(back.package, "foo");
}

#[test]
fn handover_read_from_refuses_a_missing_or_malformed_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let missing = dir.path().join("handover").join("nope.json");
    let err = HandoverFile::read_from(&missing).unwrap_err();
    assert!(
        err.to_string().contains("cannot read handover file"),
        "{err}"
    );
    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, "{\"run_id\": 1}").unwrap();
    let err = HandoverFile::read_from(&bad).unwrap_err();
    assert!(
        err.to_string().contains("cannot parse handover file"),
        "{err}"
    );
}

#[test]
fn handover_path_split_is_shared_by_both_readers() {
    // Both readers derive the parent/name split through
    // handover_parent_and_name, so a path with no parent,
    // no file name, or a non-UTF-8 file name fails the same
    // way on either reader.
    use std::os::unix::ffi::OsStrExt;
    let non_utf8 = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff.json"));
    for path in [
        PathBuf::from("x.json"),
        PathBuf::from("/"),
        PathBuf::from("foo/.."),
        non_utf8.clone(),
    ] {
        let from_err = HandoverFile::read_from(&path).unwrap_err();
        let (_, bounded_err) = read_bounded_handover(&path).unwrap_err();
        assert_eq!(from_err.to_string(), bounded_err.to_string(), "{path:?}");
    }
    // The non-UTF-8 name fails at the to_str() step, before
    // any file read: the error names the missing file name.
    let err = HandoverFile::read_from(&non_utf8).unwrap_err();
    assert!(err.to_string().contains("has no file name"), "{err}");
}

#[test]
fn execute_dry_run_plans_and_writes_nothing() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        String::new(),
        String::new(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    assert!(!dir.path().join("handover").exists());
}

#[test]
fn execute_live_without_backend_refuses() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        None,
        AgentBackend::Muse,
        String::new(),
        String::new(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("not configured"), "{err}");
    assert!(!dir.path().join("handover").exists());
}

#[test]
fn execute_live_reports_a_failed_heartbeat() {
    // A report failure fails the execution: the lock may have
    // been reclaimed mid-run, and no handover file must
    // outlive an entry the daemon no longer believes is held.
    let dir = crate::test_support::test_tempdir().unwrap();
    let executor = HandoverExecutor::new(
        dir.path().to_path_buf(),
        Some(muse_agent()),
        AgentBackend::Muse,
        dir.path()
            .join("config.yaml")
            .to_string_lossy()
            .into_owned(),
        dir.path().join("queue.json").to_string_lossy().into_owned(),
    );
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(
            &plan,
            &gateway,
            &dry,
            &mut |_, _| Err("lock gone".to_string()),
            None,
            None,
        )
        .unwrap_err();
    assert!(err.contains("lock gone"), "{err}");
    assert!(!dir.path().join("handover").exists());
}

fn write_handover_file(dir: &std::path::Path, name: &str, state: &str) -> std::path::PathBuf {
    let mut file = spawn_fixture();
    file.state = state.to_string();
    let workdir = dir.join("work").join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    file.workdir = workdir.to_string_lossy().into_owned();
    file.completion_path = workdir
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    file.verdict_path = workdir.join("verdict.json").to_string_lossy().into_owned();
    file.log_path = workdir.join("agent-log.txt").to_string_lossy().into_owned();
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    path
}

fn read_handover_file(path: &std::path::Path) -> HandoverFile {
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn write_sibling_handover_file(
    dir: &std::path::Path,
    run_id: &str,
    state: &str,
) -> std::path::PathBuf {
    // A second run sharing the handover dir: its own
    // handover file and its own work directory, so a test
    // can point one run's completion path at the other's
    // file. `write_handover_file` always writes a run-1
    // file, so the run id and paths are rewritten here.
    let path = write_handover_file(dir, &format!("{run_id}.json"), state);
    let workdir = dir.join("work").join(run_id);
    std::fs::create_dir_all(&workdir).unwrap();
    let mut file = read_handover_file(&path);
    file.run_id = run_id.to_string();
    file.workdir = workdir.to_string_lossy().into_owned();
    file.completion_path = workdir
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    file.verdict_path = workdir.join("verdict.json").to_string_lossy().into_owned();
    file.log_path = workdir.join("agent-log.txt").to_string_lossy().into_owned();
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    path
}

#[test]
fn preview_revoke_outcome_mirrors_live_without_mutating() {
    let dir = crate::test_support::test_tempdir().unwrap();
    // Requested at its recorded path would be removed.
    let requested = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let before = std::fs::read(&requested).unwrap();
    assert_eq!(
        preview_revoke_outcome(&requested, "run-1").unwrap(),
        RevokeOutcome::Removed
    );
    assert_eq!(std::fs::read(&requested).unwrap(), before);
    // Claimed/working with a sidecar would revoke with it.
    let working = write_handover_file(dir.path(), "run-1.json", "working");
    std::fs::write(dir.path().join("work/run-1/completion.json"), "{}").unwrap();
    assert_eq!(
        preview_revoke_outcome(&working, "run-1").unwrap(),
        RevokeOutcome::RevokedWithCompletion
    );
    assert_eq!(read_handover_file(&working).state, "working");
    // Terminal parks; gone is gone.
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert_eq!(
        preview_revoke_outcome(&completed, "run-1").unwrap(),
        RevokeOutcome::Completed
    );
    assert_eq!(
        preview_revoke_outcome(&dir.path().join("gone.json"), "run-1").unwrap(),
        RevokeOutcome::Gone
    );
}

#[test]
fn inspect_handover_for_revoke_reports_without_mutating() {
    // The read-only inspect mirrors the revoke's first phase:
    // completed and failed park, a revocable file reports
    // none, a gone file reports gone, a malformed file errors
    // permanent — and the file bytes never change.
    let dir = crate::test_support::test_tempdir().unwrap();
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert_eq!(
        inspect_handover_for_revoke(&completed, "run-1").unwrap(),
        Some(RevokeOutcome::Completed)
    );
    let failed = write_handover_file(dir.path(), "run-2.json", HANDOVER_STATE_FAILED);
    assert_eq!(
        inspect_handover_for_revoke(&failed, "run-1").unwrap(),
        Some(RevokeOutcome::Failed)
    );
    let requested = write_handover_file(dir.path(), "run-3.json", HANDOVER_STATE_REQUESTED);
    let bytes_before = std::fs::read(&requested).unwrap();
    assert_eq!(
        inspect_handover_for_revoke(&requested, "run-1").unwrap(),
        None
    );
    assert_eq!(std::fs::read(&requested).unwrap(), bytes_before);
    assert_eq!(
        inspect_handover_for_revoke(&dir.path().join("run-9.json"), "run-1").unwrap(),
        Some(RevokeOutcome::Gone)
    );
    let malformed = dir.path().join("run-4.json");
    std::fs::write(&malformed, "{not json").unwrap();
    let err = inspect_handover_for_revoke(&malformed, "run-1").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(malformed.exists());
}

#[test]
fn revoke_writes_revoked_into_claimed_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let claimed = dir.path().join("run-1.claimed.json");
    // The watcher claims by rename, not copy: after the
    // claim the recorded path is gone (nit 2).
    std::fs::rename(&recorded, &claimed).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Revoked);
    let revoked = read_handover_file(&claimed);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
    assert!(!recorded.exists());
}

#[test]
fn revoke_removes_unclaimed_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
}

#[test]
fn revoke_on_gone_file_is_gone() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let outcome = revoke_handover_file(
        &dir.path().join("run-1.json"),
        "run-1",
        "reclaimed stale lock",
    )
    .unwrap();
    assert_eq!(outcome, RevokeOutcome::Gone);
}

#[test]
fn revoke_errors_on_malformed_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("run-1.json");
    std::fs::write(&path, "{not json").unwrap();
    let err = revoke_handover_file(&path, "run-1", "reclaimed stale lock").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(
        err.message().contains("cannot parse handover file"),
        "{err}"
    );
    assert!(path.exists());
}

#[test]
#[cfg(unix)]
fn revoke_errors_when_claimed_is_unreadable() {
    // Resolution is by read attempts: only `NotFound`
    // falls back to the recorded path. A claimed path
    // that exists but cannot be read errors instead of
    // silently revoking the superseded recorded file.
    // The claimed path is a symlink loop: a probe-based
    // resolution stats it, fails, and falls through to
    // the recorded file (removing it), while read attempts
    // surface the loop as an error. A directory at the
    // claimed path would not discriminate: it errors under
    // either resolution.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    std::os::unix::fs::symlink("run-1.claimed.json", dir.path().join("run-1.claimed.json"))
        .unwrap();
    let err = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(err.message().contains("is not a regular file"), "{err}");
    let untouched = read_handover_file(&recorded);
    assert_eq!(untouched.state, HANDOVER_STATE_REQUESTED);
    assert_eq!(untouched.revoked, None);
}

#[test]
#[cfg(unix)]
fn revoke_errors_when_a_parent_component_is_a_symlink_loop() {
    // The loop sits in a parent component, so the metadata
    // pre-check never sees the file itself: the no-follow
    // open fails ELOOP, and the same file must read as
    // permanent there as it does under the pre-check.
    let dir = crate::test_support::test_tempdir().unwrap();
    std::os::unix::fs::symlink("b", dir.path().join("a")).unwrap();
    std::os::unix::fs::symlink("a", dir.path().join("b")).unwrap();
    let recorded = dir.path().join("a").join("run-1.json");
    let err = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(err.message().contains("is not a regular file"), "{err}");
}

#[test]
fn revoke_revokes_non_requested_file_at_recorded_path() {
    // A recorded-path file past `requested` was claimed and
    // written back, or the watcher left it: a worker may
    // exist, so it is revoked, never removed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Revoked);
    let revoked = read_handover_file(&recorded);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
}

#[test]
fn mark_collected_marks_from_completed_only() {
    // The collect mark is the daemon's own terminal write:
    // it transitions out of `completed` only. A watcher
    // failed/revoked transition landing between collect's
    // read and this write must not be clobbered to
    // collected — the terminal state stands for the watcher.
    let dir = crate::test_support::test_tempdir().unwrap();
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert_eq!(
        mark_handover_collected(&completed, "run-1").unwrap(),
        MarkCollectedOutcome::Marked
    );
    assert!(!completed.exists());
    assert_eq!(
        read_handover_file(&dir.path().join("done").join("run-1.json")).state,
        HANDOVER_STATE_COLLECTED
    );
    for state in [
        HANDOVER_STATE_FAILED,
        HANDOVER_STATE_REVOKED,
        HANDOVER_STATE_REQUESTED,
    ] {
        let path = write_handover_file(dir.path(), "run-2.json", state);
        assert_eq!(
            mark_handover_collected(&path, "run-1").unwrap(),
            MarkCollectedOutcome::NotCompleted
        );
        assert_eq!(read_handover_file(&path).state, state);
    }
}

#[test]
fn mark_collected_archives_claimed_handover_under_done() {
    // The terminal location is `done/<run_id>.json`: the
    // claimed name is the in-flight marker, so a collected
    // run leaves the claimed scan and the archive keeps the
    // collected state. A replay finds the archive instead
    // of reporting the run gone.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let claimed = dir.path().join("run-1.claimed.json");
    std::fs::rename(&recorded, &claimed).unwrap();
    assert_eq!(
        mark_handover_collected(&recorded, "run-1").unwrap(),
        MarkCollectedOutcome::Marked
    );
    assert!(!recorded.exists());
    assert!(!claimed.exists());
    let archived = dir.path().join("done").join("run-1.json");
    assert_eq!(
        read_handover_file(&archived).state,
        HANDOVER_STATE_COLLECTED
    );
    assert_eq!(
        mark_handover_collected(&recorded, "run-1").unwrap(),
        MarkCollectedOutcome::Marked
    );
    assert_eq!(
        read_handover_file(&archived).state,
        HANDOVER_STATE_COLLECTED
    );
}

#[test]
fn mark_collected_refuses_a_completed_file_for_another_run() {
    // The collect mark is bound to the run collect routed:
    // a completed file naming another run is left in place,
    // not stamped `collected` — the replacement must keep
    // its own state for its own collect.
    let dir = crate::test_support::test_tempdir().unwrap();
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert_eq!(
        mark_handover_collected(&completed, "run-2").unwrap(),
        MarkCollectedOutcome::NotCompleted
    );
    assert_eq!(
        read_handover_file(&completed).state,
        HANDOVER_STATE_COMPLETED
    );
    assert_eq!(
        mark_handover_collected(&completed, "run-1").unwrap(),
        MarkCollectedOutcome::Marked
    );
    assert!(!completed.exists());
    assert_eq!(
        read_handover_file(&dir.path().join("done").join("run-1.json")).state,
        HANDOVER_STATE_COLLECTED
    );
}

#[test]
fn collected_mark_requires_durable_rename_even_on_replay() {
    // The mark rename and the archive rename each need
    // their directory sync confirmed before the pending
    // mark clears: a sync failure on either leaves the
    // collected file for the replay, at the live path
    // after the mark and under `done/` after the archive.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    crate::atomic::FAIL_DIR_SYNC.replace(Some(path.clone()));
    assert!(mark_handover_collected(&path, "run-1").is_err());
    assert_eq!(read_handover_file(&path).state, HANDOVER_STATE_COLLECTED);
    crate::atomic::FAIL_DIR_SYNC.replace(Some(path.clone()));
    assert!(mark_handover_collected(&path, "run-1").is_err());
    assert!(!path.exists());
    let archived = dir.path().join("done").join("run-1.json");
    assert_eq!(
        read_handover_file(&archived).state,
        HANDOVER_STATE_COLLECTED
    );
    assert_eq!(
        mark_handover_collected(&path, "run-1").unwrap(),
        MarkCollectedOutcome::Marked
    );
}

#[test]
fn mark_collected_refuses_to_clobber_a_standing_archive() {
    // An archive already standing at the target is the
    // audit record of an earlier collect: the mark refuses
    // and leaves the collected file at its live path
    // instead of renaming over it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    std::fs::create_dir(dir.path().join("done")).unwrap();
    let archived = dir.path().join("done").join("run-1.json");
    std::fs::write(&archived, "earlier collect").unwrap();
    let err = mark_handover_collected(&completed, "run-1").unwrap_err();
    assert!(err.contains("already stands"), "{err}");
    assert_eq!(
        read_handover_file(&completed).state,
        HANDOVER_STATE_COLLECTED
    );
    assert_eq!(
        std::fs::read_to_string(&archived).unwrap(),
        "earlier collect"
    );
}

#[test]
fn mark_collected_replay_finishes_a_link_then_remove_crash() {
    // Crash between the archive hard link and removing
    // the live name: both names stand with the collected
    // bytes. The replay finishes the move instead of
    // refusing on the standing archive forever.
    let dir = crate::test_support::test_tempdir().unwrap();
    let live = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COLLECTED);
    std::fs::create_dir(dir.path().join("done")).unwrap();
    let archived = dir.path().join("done").join("run-1.json");
    std::fs::hard_link(&live, &archived).unwrap();
    assert_eq!(
        mark_handover_collected(&live, "run-1").unwrap(),
        MarkCollectedOutcome::Marked
    );
    assert!(!live.exists(), "live name left standing after replay");
    assert_eq!(
        read_handover_file(&archived).state,
        HANDOVER_STATE_COLLECTED
    );
}

#[test]
fn mark_collected_replay_refuses_an_identical_copy_archive() {
    // Identical bytes at both names is not the
    // link-then-remove crash window unless both names are
    // the same inode: a copy standing in done/ beside a
    // live collected file is triage, and removing the live
    // name would delete a record the archive does not hold
    // as the same file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let live = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COLLECTED);
    std::fs::create_dir(dir.path().join("done")).unwrap();
    let archived = dir.path().join("done").join("run-1.json");
    std::fs::copy(&live, &archived).unwrap();
    let err = mark_handover_collected(&live, "run-1").unwrap_err();
    assert!(err.contains("already stands"), "{err}");
    assert!(live.exists(), "live collected file removed for a copy");
    assert_eq!(read_handover_file(&live).state, HANDOVER_STATE_COLLECTED);
}

#[test]
fn archive_link_finish_distinguishes_live_gone_from_replaced() {
    // Live gone beside the linked archive is a concurrent
    // collector's completed move — rolling back would
    // delete the sole copy. Live replaced beside the
    // linked archive rolls the link back. An archive not
    // provably the linked file is never touched.
    assert_eq!(
        archive_link_finish(true, true),
        ArchiveLinkFinish::CompletedMove
    );
    assert_eq!(
        archive_link_finish(false, true),
        ArchiveLinkFinish::RollbackLink
    );
    assert_eq!(
        archive_link_finish(true, false),
        ArchiveLinkFinish::LeaveForTriage
    );
    assert_eq!(
        archive_link_finish(false, false),
        ArchiveLinkFinish::LeaveForTriage
    );
}

#[test]
fn brief_variants_share_assignment_and_steps() {
    // The shared variant splice: both renders carry the
    // identical assignment block and steps 1-6, drop both
    // appendices, and differ only in their variant
    // sections (tools/step 7/completion).
    let muse = render_muse_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let external = render_external_brief(
        WORKER_BRIEF_MD,
        &factory_plan(),
        "run-1",
        "default",
        Path::new("/srv/freshcrab"),
        "/srv/freshcrab/config.json",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let assignment_end = "- Run id: run-1\n\n";
    let muse_assignment = &muse[..muse.find(assignment_end).unwrap() + assignment_end.len()];
    let external_assignment =
        &external[..external.find(assignment_end).unwrap() + assignment_end.len()];
    assert_eq!(muse_assignment, external_assignment);
    for brief in [&muse, &external] {
        assert!(brief.contains("1. **Branch from the devel project.**"));
        assert!(brief.contains("6. **Adversarial audit.**"));
        assert!(!brief.contains("## Muse variant"));
        assert!(!brief.contains("## External variant"));
        assert!(!brief.contains("## Tools in the container"));
    }
    assert!(muse.contains("## Tools via SSH"));
    assert!(!muse.contains("## Tools on PATH"));
    assert!(external.contains("## Tools on PATH"));
    assert!(!external.contains("## Tools via SSH"));
}

#[cfg(unix)]
#[test]
fn mark_collected_refuses_a_symlinked_archive_dir() {
    // A symlinked `done/` would archive out of the
    // handover dir: the mark refuses and leaves the
    // collected file at its live path.
    let dir = crate::test_support::test_tempdir().unwrap();
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let outside = dir.path().join("outside");
    std::fs::create_dir(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, dir.path().join("done")).unwrap();
    let err = mark_handover_collected(&completed, "run-1").unwrap_err();
    assert!(err.contains("not a real directory"), "{err}");
    assert_eq!(
        read_handover_file(&completed).state,
        HANDOVER_STATE_COLLECTED
    );
    assert!(!outside.join("run-1.json").exists());
    // With the live file gone, a collected file behind the
    // link confirms nothing: the replay errors for triage
    // instead of clearing the mark through the symlink.
    std::fs::copy(&completed, outside.join("run-1.json")).unwrap();
    std::fs::remove_file(&completed).unwrap();
    let err = mark_handover_collected(&completed, "run-1").unwrap_err();
    assert!(err.contains("not a real directory"), "{err}");
}

#[test]
fn mark_collected_replay_refuses_an_archive_for_another_run() {
    // The live file is gone and the archive names another
    // run: that is corruption for triage, not a gone run
    // whose pending mark may clear.
    let dir = crate::test_support::test_tempdir().unwrap();
    std::fs::create_dir(dir.path().join("done")).unwrap();
    write_handover_file(
        &dir.path().join("done"),
        "run-1.json",
        HANDOVER_STATE_COLLECTED,
    );
    let err = mark_handover_collected(&dir.path().join("run-1.json"), "run-2").unwrap_err();
    assert!(err.contains("left for human triage"), "{err}");
}

#[test]
fn mark_collected_refuses_a_file_that_moved_since_the_read() {
    // The mark writes through the guarded write: a watcher
    // failed transition landing after the read refuses
    // instead of being clobbered to collected — the file
    // keeps the terminal state for the watcher.
    let dir = crate::test_support::test_tempdir().unwrap();
    let completed = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let text = std::fs::read_to_string(&completed).unwrap();
    let mtime = std::fs::metadata(&completed)
        .and_then(|m| m.modified())
        .ok();
    let mut failed = read_handover_file(&completed);
    failed.state = HANDOVER_STATE_FAILED.to_string();
    std::fs::write(&completed, serde_json::to_string_pretty(&failed).unwrap()).unwrap();
    assert_eq!(
        write_collected_mark(&completed, &text, mtime, "run-1").unwrap(),
        MarkCollectedOutcome::NotCompleted
    );
    assert_eq!(read_handover_file(&completed).state, HANDOVER_STATE_FAILED);
}

#[test]
fn mark_collected_refuses_an_over_cap_file() {
    // The mark reads through the bounded reader: a handover
    // file over the cap errors instead of reading unbounded.
    use crate::live_executor::MAX_COMPLETION_FILE_BYTES;
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("run-1.json");
    std::fs::write(&path, " ".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize)).unwrap();
    let err = mark_handover_collected(&path, "run-1").unwrap_err();
    assert!(err.contains("over the"), "{err}");
}

#[test]
fn mark_collected_on_gone_file_is_gone() {
    // The mark reads by attempt, not by probe: a file that
    // vanished between the probe and the read maps its inner
    // NotFound to Gone instead of erroring, like `read_live`
    // does — the collect already routed, so a vanished file
    // must not fail the bookkeeping.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("run-1.json");
    assert_eq!(
        mark_handover_collected(&path, "run-1").unwrap(),
        MarkCollectedOutcome::Gone
    );
}

#[test]
fn revoke_leaves_completed_file_parked() {
    // A run that finished between reclaim's filter and the
    // revoke write stays parked for collect: revoking it
    // would drop the run collect is about to finish.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Completed);
    let parked = read_handover_file(&recorded);
    assert_eq!(parked.revoked, None);
    assert_eq!(parked.state, HANDOVER_STATE_COMPLETED);
}

#[test]
fn revoke_leaves_completed_claimed_file_parked() {
    // The same guard on the claimed variant: the watcher
    // claimed the run, it finished, reclaim's filter raced it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let claimed = dir.path().join("run-1.claimed.json");
    std::fs::rename(&recorded, &claimed).unwrap();
    let mut file = read_handover_file(&claimed);
    file.state = HANDOVER_STATE_COMPLETED.to_string();
    std::fs::write(&claimed, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Completed);
    let parked = read_handover_file(&claimed);
    assert_eq!(parked.revoked, None);
    assert_eq!(parked.state, HANDOVER_STATE_COMPLETED);
}

#[test]
fn revoke_revokes_requested_file_with_completion_file() {
    // A completion file alone proves nothing: the watcher
    // marks `completed` only once the verdict sidecar lands
    // too, so a run awaiting its delegate still shows a
    // completion file with a pre-completed state — and the
    // sidecar may belong to another run entirely. The revoke
    // proceeds; collect's revoked-with-completion path owns
    // the finished run from there.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    // The claimed variant: the watcher claimed the run, so
    // the revoke takes the write path, not the removal path
    // for a never-claimed file.
    let claimed = dir.path().join("run-1.claimed.json");
    std::fs::rename(&recorded, &claimed).unwrap();
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
    let revoked = read_handover_file(&claimed);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_revoked_when_completion_lands_between_recheck_and_write() {
    // The sidecar lands after the re-check read the file as
    // live and before the revoke mutation writes: the
    // hash/mtime guard cannot see it, so the post-write
    // re-read sees it too — and still reports the revoke,
    // not the completion: the sidecar is unattested until
    // the watcher marks the pair `completed`, so the outcome
    // names the sidecar and the caller keeps the collect
    // path instead of requeuing a fresh run. The `revoked`
    // bytes stay as published: the watcher saw them, so
    // restoring the pre-revoke bytes would rewrite history
    // it already acted on. The file is `working` at its
    // recorded path so the attempt takes the write path, not
    // the removal path.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let fresh = match recheck_revoke_target(&recorded, "run-1").unwrap() {
        RecheckedRevoke::Proceed(fresh) => fresh,
        other => panic!("expected Proceed, got {other:?}"),
    };
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let attempt = revoke_fresh_file(&recorded, fresh, "run-1", "reclaimed stale lock").unwrap();
    assert!(matches!(
        attempt,
        RevokeAttempt::Done(RevokeOutcome::RevokedWithCompletion)
    ));
    let revoked = read_handover_file(&recorded);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_removed_when_completion_lands_between_recheck_and_remove() {
    // The same window on the removal path: the sidecar lands
    // after the re-check and before the removal of an
    // unclaimed `requested` file. The file stays gone — the
    // bytes are never rewritten after a visible removal — and
    // the outcome reports removed, so reclaim requeues a
    // fresh run: the sidecar is unattested, so it cannot park
    // the spawn for a collect that has no file to read.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let fresh = match recheck_revoke_target(&recorded, "run-1").unwrap() {
        RecheckedRevoke::Proceed(fresh) => fresh,
        other => panic!("expected Proceed, got {other:?}"),
    };
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let attempt = revoke_fresh_file(&recorded, fresh, "run-1", "reclaimed stale lock").unwrap();
    assert!(matches!(
        attempt,
        RevokeAttempt::Done(RevokeOutcome::Removed)
    ));
    assert!(!recorded.exists());
}

#[test]
fn revoke_parks_a_failed_file() {
    // A watcher terminal stop is collect's crash path, not a
    // revoke: revoking it would drop the failure report.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_FAILED);
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Failed);
    let parked = read_handover_file(&recorded);
    assert_eq!(parked.revoked, None);
    assert_eq!(parked.state, HANDOVER_STATE_FAILED);
}

#[test]
fn recheck_parks_a_failed_file() {
    // The re-check parks a failure landing after the first
    // read, with the failed outcome reclaim reports.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_FAILED);
    assert!(matches!(
        recheck_revoke_target(&recorded, "run-1").unwrap(),
        RecheckedRevoke::Park(RevokeOutcome::Failed)
    ));
}

#[test]
fn recheck_after_revoke_parse_failure_is_permanent() {
    // A post-revoke parse failure is permanent like every
    // other parse failure: the file will not un-malform
    // itself, so the revoke escalates instead of retrying
    // a file that fails the same way every cycle.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = dir.path().join("run-1.json");
    std::fs::write(&recorded, "{not json").unwrap();
    let err = recheck_after_revoke(&recorded, "run-1").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(err.message().contains("cannot parse"), "{err}");
}

#[test]
fn restore_reports_a_stat_error_as_a_failed_restore_not_a_taken_path() {
    // The restore relies on the hard_link EEXIST result,
    // not on a stat pre-check: an over-long recorded name
    // fails the stat without the path being taken, so the
    // restore reports the failed link instead of claiming
    // the path is taken again — and the moved-aside copy
    // stays for triage.
    let dir = crate::test_support::test_tempdir().unwrap();
    let trash = dir.path().join("run-1.revoke-trash-1-1");
    std::fs::write(&trash, "{}").unwrap();
    let live = dir.path().join("x".repeat(300));
    let err = restore_removed_handover(&trash, &live).unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(err.message().contains("cannot put moved-aside"), "{err}");
    assert!(!err.message().contains("taken again"), "{err}");
    assert!(trash.exists());
}

#[test]
fn recheck_after_revoke_reports_the_watchers_completed() {
    // The watcher writes `completed` after the revoke write
    // lands: the watcher's write stands, the outcome reports
    // completed, and the bytes are never restored.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let mut revoked = read_handover_file(&recorded);
    revoked.state = HANDOVER_STATE_REVOKED.to_string();
    revoked.revoked = Some("reclaimed stale lock".to_string());
    std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
    let mut completed = read_handover_file(&recorded);
    completed.state = HANDOVER_STATE_COMPLETED.to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&completed).unwrap()).unwrap();
    let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
    assert!(matches!(
        attempt,
        RevokeAttempt::Done(RevokeOutcome::Completed)
    ));
    assert_eq!(
        read_handover_file(&recorded).state,
        HANDOVER_STATE_COMPLETED
    );
}

#[test]
fn recheck_after_revoke_reports_revoked_when_the_sidecar_appears() {
    // The completion file appears after the revoke write: the
    // outcome reports the revoke, not the completion — the
    // sidecar is unattested until the watcher marks the pair
    // `completed` — and names the sidecar, so the caller
    // keeps the collect path instead of reclaiming the run.
    // The `revoked` bytes stay as published for the watcher
    // to attest.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let mut revoked = read_handover_file(&recorded);
    revoked.state = HANDOVER_STATE_REVOKED.to_string();
    revoked.revoked = Some("reclaimed stale lock".to_string());
    std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
    assert!(matches!(
        attempt,
        RevokeAttempt::Done(RevokeOutcome::RevokedWithCompletion)
    ));
    let revoked = read_handover_file(&recorded);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
}

#[test]
fn recheck_after_revoke_reports_revoked_when_nothing_changed() {
    // The clean revoke: the write stands, no completion
    // evidence appeared since, so the outcome is revoked.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let mut revoked = read_handover_file(&recorded);
    revoked.state = HANDOVER_STATE_REVOKED.to_string();
    revoked.revoked = Some("reclaimed stale lock".to_string());
    std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
    let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
    assert!(matches!(
        attempt,
        RevokeAttempt::Done(RevokeOutcome::Revoked)
    ));
}

#[test]
fn recheck_after_revoke_retries_when_the_watcher_rewrites() {
    // The watcher overwrites the revoked bytes with a
    // non-terminal state after the write: the outcome is a
    // change, so the caller re-checks instead of reporting
    // a revoke it no longer owns.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let mut revoked = read_handover_file(&recorded);
    revoked.state = HANDOVER_STATE_REVOKED.to_string();
    revoked.revoked = Some("reclaimed stale lock".to_string());
    std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
    let mut working = read_handover_file(&recorded);
    working.state = "working".to_string();
    working.revoked = None;
    std::fs::write(&recorded, serde_json::to_string_pretty(&working).unwrap()).unwrap();
    let attempt = recheck_after_revoke(&recorded, "run-1").unwrap();
    assert_eq!(attempt, RevokeAttempt::Changed);
}

#[test]
#[cfg(unix)]
fn revoke_reports_unusable_completion_for_a_dangling_symlink_sidecar() {
    // A dangling symlink stats as a link, not a regular file:
    // the probe never follows it, so it is unusable like a
    // directory — not absent, which would park the run on a
    // path that can never become a completion.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    std::os::unix::fs::symlink(
        dir.path().join("work").join("run-1").join("gone.json"),
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
    )
    .unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
#[cfg(unix)]
fn revoke_reports_unusable_completion_for_a_fifo_sidecar() {
    // A FIFO at the completion path is not a regular file
    // either: the probe reports it unusable instead of
    // parking the run — or, worse, opening it and blocking.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    // `mkfifo` has no safe std wrapper; the coreutils
    // binary is the way the atomic tests make one.
    let status = std::process::Command::new("mkfifo")
        .arg(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
        )
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo failed: {status}");
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
fn recheck_revoke_target_refuses_a_handover_for_another_run() {
    // The re-check binds the run id directly, not only
    // through the revoke entry point: a file naming another
    // run never proceeds to the revoke write.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let err = recheck_revoke_target(&recorded, "run-2").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(
        err.message()
            .contains("names run run-1 but the expected run is run-2"),
        "{err}"
    );
    assert_eq!(read_handover_file(&recorded).state, "working");
}

#[test]
fn unattested_completion_age_is_none_for_another_run() {
    // The age read is bound to the run: a file naming
    // another run lends no age to this run's window — a
    // swapped-in file must not escalate or park this run on
    // its sidecar's age.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    assert_eq!(
        unattested_completion_age_secs(&recorded, "run-2", 4600),
        None
    );
    assert_eq!(
        unattested_completion_age_secs(&recorded, "run-1", 4600),
        Some(0)
    );
}

#[test]
fn normalize_path_lexically_keeps_leading_dotdot() {
    // A `..` with nothing left to drop stays in the path:
    // collapsing it would hide an escape above the base.
    assert_eq!(
        normalize_path_lexically(Path::new("../../a")),
        PathBuf::from("../../a")
    );
    assert_eq!(
        normalize_path_lexically(Path::new("../..")),
        PathBuf::from("../..")
    );
    assert_eq!(
        normalize_path_lexically(Path::new("a/../../b")),
        PathBuf::from("../b")
    );
    assert_eq!(
        normalize_path_lexically(Path::new("/../etc/passwd")),
        PathBuf::from("/etc/passwd")
    );
    assert_eq!(
        normalize_path_lexically(Path::new("work/run-1/../run-1/completion.json")),
        PathBuf::from("work/run-1/completion.json")
    );
}

#[test]
#[cfg(unix)]
fn unattested_completion_age_is_none_for_a_symlinked_parent() {
    // The age read is confined like the presence probe: a
    // real file below a symlinked parent is not this run's
    // sidecar, so it lends no age to this run's window — a
    // symlinked parent must not supply an unrelated file's
    // mtime for the park/escalate decision.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
    let run_dir = dir.path().join("work").join("run-1");
    let target = run_dir.join("evil-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("completion.json"), "{}").unwrap();
    std::os::unix::fs::symlink(&target, run_dir.join("evil")).unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = run_dir
        .join("evil")
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert_eq!(
        unattested_completion_age_secs(&recorded, "run-1", 4600),
        None
    );
}

#[test]
fn unattested_completion_age_is_none_for_an_outside_file() {
    // An absolute path to a real regular file outside the
    // run directory is not this run's sidecar: it lends no
    // age to this run's window.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
    let outside_dir = crate::test_support::test_tempdir().unwrap();
    let outside = outside_dir.path().join("completion.json");
    std::fs::write(&outside, "{}").unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = outside.to_string_lossy().into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert_eq!(
        unattested_completion_age_secs(&recorded, "run-1", 4600),
        None
    );
}

#[test]
fn unattested_completion_age_is_none_for_a_sibling_runs_completion() {
    // The age read is bound to the run's work directory,
    // not the shared handover dir: a sibling run's fresh
    // completion lends no age to this run's window — A
    // referencing B's file reads as no sidecar at all,
    // while B's own age still reads from its own file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
    let sibling = write_sibling_handover_file(dir.path(), "run-2", "revoked");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-2")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = dir
        .path()
        .join("work")
        .join("run-2")
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert_eq!(
        unattested_completion_age_secs(&recorded, "run-1", 4600),
        None
    );
    assert_eq!(
        unattested_completion_age_secs(&sibling, "run-2", 4600),
        Some(0)
    );
}

#[test]
fn unattested_completion_age_is_none_for_a_dot_run_id() {
    // `.` would collapse `work/<run id>` to `work/`, so a
    // sibling run's completion would read as this run's
    // sidecar and lend its age: a `.` run id has no age to
    // bound, while the sibling's own age still reads.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "revoked");
    let sibling = write_sibling_handover_file(dir.path(), "run-2", "revoked");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-2")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let mut file = read_handover_file(&recorded);
    file.run_id = ".".to_string();
    file.completion_path = dir
        .path()
        .join("work")
        .join("run-2")
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert_eq!(unattested_completion_age_secs(&recorded, ".", 4600), None);
    assert_eq!(
        unattested_completion_age_secs(&sibling, "run-2", 4600),
        Some(0)
    );
}

#[test]
fn revoke_reports_unusable_completion_for_a_directory_sidecar() {
    // A directory at the completion path can never attest the
    // run: the revoke reports it unusable instead of parking
    // the run indefinitely, so the caller escalates with the
    // evidence intact.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    std::fs::create_dir(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
    )
    .unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    assert!(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json")
            .is_dir()
    );
}

#[test]
#[cfg(unix)]
fn revoke_reports_unusable_completion_for_a_symlinked_parent() {
    // A symlink in a parent component escapes the run
    // directory even though the spelled path stays inside
    // it: `work/run-1/evil` points at a real directory with
    // a real file below it, but that file is not this run's
    // completion — the revoke reports the sidecar unusable
    // instead of parking the run on an unrelated file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let run_dir = dir.path().join("work").join("run-1");
    let target = run_dir.join("evil-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("completion.json"), "{}").unwrap();
    std::os::unix::fs::symlink(&target, run_dir.join("evil")).unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = run_dir
        .join("evil")
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_unusable_completion_for_an_outside_file() {
    // An absolute path to a real regular file outside the
    // run directory is unusable, not present: the file is
    // not this run's completion, so the revoke escalates
    // instead of parking the run on an unrelated file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let outside_dir = crate::test_support::test_tempdir().unwrap();
    let outside = outside_dir.path().join("completion.json");
    std::fs::write(&outside, "{}").unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = outside.to_string_lossy().into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_unusable_completion_for_a_sibling_runs_completion() {
    // The presence probe is bound to the run's work
    // directory, not the shared handover dir: A keeps its
    // correct run id but points its completion path at B's
    // real completion, and the revoke reports the sidecar
    // unusable instead of parking A on B's file — while
    // B's own revoke still sees its own sidecar.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let sibling = write_sibling_handover_file(dir.path(), "run-2", "working");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-2")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = dir
        .path()
        .join("work")
        .join("run-2")
        .join("completion.json")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
    let outcome = revoke_handover_file(&sibling, "run-2", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
    assert_eq!(read_handover_file(&sibling).state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_unusable_completion_for_a_dotdot_run_id() {
    // The run-id guard is one plain component: `..` would
    // collapse `work/<run id>` back to the handover dir,
    // so any file below it would read as this run's
    // sidecar — the exact shared boundary this round
    // closes. A `..` run id reads unusable instead.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let mut file = read_handover_file(&recorded);
    file.run_id = "..".to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "..", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
#[cfg(unix)]
fn revoke_reports_unusable_completion_for_a_symlinked_work_dir() {
    // `work` is the leading component of the confined
    // walk: a symlinked `work` dir must fail the walk
    // closed instead of lending the file below it — the
    // no-follow checks cover the run-directory components,
    // not just the final file.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let real_work = dir.path().join("real-work");
    std::fs::create_dir_all(real_work.join("run-1")).unwrap();
    std::fs::write(real_work.join("run-1").join("completion.json"), "{}").unwrap();
    std::fs::remove_dir_all(dir.path().join("work")).unwrap();
    std::os::unix::fs::symlink(&real_work, dir.path().join("work")).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
#[cfg(unix)]
fn revoke_reports_unusable_completion_for_a_symlink_sidecar() {
    // A symlink at the completion path is unusable the same
    // way a directory is: the probe never follows it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let target = dir
        .path()
        .join("work")
        .join("run-1")
        .join("real-completion.json");
    std::fs::write(&target, "{}").unwrap();
    std::os::unix::fs::symlink(
        &target,
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
    )
    .unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithUnusableCompletion);
    assert_eq!(read_handover_file(&recorded).state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_refuses_a_handover_for_another_run() {
    // The revoke read is bound to the run reclaim routed: a
    // file naming another run is left in place, not revoked —
    // the replacement must keep its own state for its own
    // reclaim.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let err = revoke_handover_file(&recorded, "run-2", "reclaimed stale lock").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(
        err.message()
            .contains("names run run-1 but the expected run is run-2"),
        "{err}"
    );
    assert_eq!(read_handover_file(&recorded).state, "working");
    assert!(read_handover_file(&recorded).revoked.is_none());
}

#[test]
fn inspect_refuses_a_handover_for_another_run() {
    // The read-only inspect checks the run id too: a takeover
    // probe must not report another run's file as revocable.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let err = inspect_handover_for_revoke(&recorded, "run-2").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(
        err.message()
            .contains("names run run-1 but the expected run is run-2"),
        "{err}"
    );
    assert_eq!(read_handover_file(&recorded).state, "working");
}

#[test]
fn recheck_after_revoke_refuses_a_handover_for_another_run() {
    // The post-revoke re-check checks the run id too: a
    // replacement file landing between the write and the
    // re-check is never reported as this run's revoke.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let mut revoked = read_handover_file(&recorded);
    revoked.state = HANDOVER_STATE_REVOKED.to_string();
    revoked.revoked = Some("reclaimed stale lock".to_string());
    std::fs::write(&recorded, serde_json::to_string_pretty(&revoked).unwrap()).unwrap();
    let err = recheck_after_revoke(&recorded, "run-2").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(
        err.message()
            .contains("names run run-1 but the expected run is run-2"),
        "{err}"
    );
}

#[test]
fn revoke_reports_completion_when_the_sidecar_precedes_the_revoke() {
    // Ordering A: the completion lands before the revoke
    // probe — the outcome reports the revoke with the
    // sidecar, so the caller keeps the collect path instead
    // of reclaiming the run.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
    let revoked = read_handover_file(&recorded);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_completion_when_the_sidecar_lands_after_the_revoke() {
    // Ordering B: the completion lands just after the revoke
    // probe — the first revoke reports plain revoked, and a
    // second revoke on the still-revoked file sees the
    // sidecar, so the caller still keeps the collect path.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Revoked);
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
    let revoked = read_handover_file(&recorded);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, HANDOVER_STATE_REVOKED);
}

#[test]
fn revoke_reports_completion_for_a_relative_path_inside_the_run_dir() {
    // A relative recorded path staying inside the run
    // directory still reads as the run's sidecar,
    // including one that collapses an interior `..` back
    // inside: the confinement is by resolution, not by
    // spelling the path absolute.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", "working");
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = "work/run-1/completion.json".to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
    let mut file = read_handover_file(&recorded);
    file.completion_path = "work/run-1/../run-1/completion.json".to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::RevokedWithCompletion);
}

#[test]
fn restore_removed_handover_links_the_file_back() {
    // The restore is a hard link, not a rename: the file
    // returns to its recorded path and the trash name is gone.
    let dir = crate::test_support::test_tempdir().unwrap();
    let live = dir.path().join("run-1.json");
    let trash = dir.path().join("run-1.revoke-trash-1-1");
    std::fs::write(&trash, "{}\n").unwrap();
    assert_eq!(
        restore_removed_handover(&trash, &live).unwrap(),
        RevokeAttempt::Changed
    );
    assert_eq!(std::fs::read_to_string(&live).unwrap(), "{}\n");
    assert!(!trash.exists());
}

#[test]
fn restore_removed_handover_refuses_a_taken_path() {
    // A file created at the recorded path since the move
    // stands: the link fails, the trash is left for triage,
    // and the existing file is never clobbered.
    let dir = crate::test_support::test_tempdir().unwrap();
    let live = dir.path().join("run-1.json");
    let trash = dir.path().join("run-1.revoke-trash-1-1");
    std::fs::write(&trash, "{}\n").unwrap();
    std::fs::write(&live, "{\"state\":\"completed\"}\n").unwrap();
    let err = restore_removed_handover(&trash, &live).unwrap_err();
    assert!(err.is_permanent());
    assert_eq!(
        std::fs::read_to_string(&live).unwrap(),
        "{\"state\":\"completed\"}\n"
    );
    assert!(trash.exists());
}

#[test]
fn revoke_removal_refuses_a_replaced_file() {
    // A watcher rewrite landing between the re-check and the
    // removal must read as a change: the replaced file is
    // never deleted, and the attempt reports Changed so the
    // caller re-checks it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let fresh = match recheck_revoke_target(&recorded, "run-1").unwrap() {
        RecheckedRevoke::Proceed(fresh) => fresh,
        other => panic!("expected Proceed, got {other:?}"),
    };
    let mut replaced = read_handover_file(&recorded);
    replaced.state = "working".to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&replaced).unwrap()).unwrap();
    let attempt = revoke_fresh_file(&recorded, fresh, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(attempt, RevokeAttempt::Changed);
    let kept = read_handover_file(&recorded);
    assert_eq!(kept.state, "working");
    assert_eq!(kept.revoked, None);
}

#[test]
fn revoke_removal_leaves_no_trash_behind() {
    // The validated removal moves the file aside and unlinks
    // it: no moved-aside copy may survive a clean removal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
    let leftovers: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.contains("revoke-trash"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

fn revoke_trash_nanos_old() -> u128 {
    // Older than the sweep's age bound: the nanos baked
    // into a trash name are its creation time.
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        .saturating_sub(2 * 60 * 60 * 1_000_000_000)
}

fn revoke_trash_nanos_now() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

#[test]
fn sweep_revoke_trash_removes_stale_litter() {
    // A moved-aside file whose live sibling is gone — the
    // revoke already removed it — and one whose sibling
    // holds the same bytes — the restore already linked it
    // back — are both litter once aged, and go. The gone
    // sibling goes only because the trash still holds the
    // `requested` bytes the revoke validated: a moved-aside
    // replacement is triage, not litter.
    let dir = crate::test_support::test_tempdir().unwrap();
    let old = revoke_trash_nanos_old();
    let gone = write_handover_file(
        dir.path(),
        &format!("run-1.json.revoke-trash-1-{old}"),
        HANDOVER_STATE_REQUESTED,
    );
    let twin = dir.path().join(format!("run-2.json.revoke-trash-1-{old}"));
    std::fs::write(&twin, "same bytes").unwrap();
    std::fs::write(dir.path().join("run-2.json"), "same bytes").unwrap();
    sweep_revoke_trash(dir.path());
    assert!(!gone.exists());
    assert!(!twin.exists());
    assert!(dir.path().join("run-2.json").exists());
}

#[test]
fn sweep_revoke_trash_keeps_triage_copy() {
    // A moved-aside file whose live sibling holds different
    // bytes is the only copy of the pre-replacement file:
    // triage evidence, never swept whatever its age.
    let dir = crate::test_support::test_tempdir().unwrap();
    let old = revoke_trash_nanos_old();
    let trash = dir.path().join(format!("run-1.json.revoke-trash-1-{old}"));
    std::fs::write(&trash, "moved-aside bytes").unwrap();
    std::fs::write(dir.path().join("run-1.json"), "watcher replacement").unwrap();
    sweep_revoke_trash(dir.path());
    assert!(trash.exists());
    assert!(dir.path().join("run-1.json").exists());
}

#[test]
fn sweep_revoke_trash_keeps_replacement_copy_without_sibling() {
    // A gone sibling is not proof the revoke removed the
    // file: the move-aside path can crash after moving a
    // replaced file aside and before restoring it, and then
    // the trash holds the watcher's replacement bytes as
    // the only copy. A trash file holding anything but the
    // validated `requested` bytes stays for triage, as does
    // one whose bytes do not parse as a handover at all.
    let dir = crate::test_support::test_tempdir().unwrap();
    let old = revoke_trash_nanos_old();
    let replaced = write_handover_file(
        dir.path(),
        &format!("run-1.json.revoke-trash-1-{old}"),
        HANDOVER_STATE_COMPLETED,
    );
    let unparsable = dir.path().join(format!("run-2.json.revoke-trash-1-{old}"));
    std::fs::write(&unparsable, "not a handover file").unwrap();
    sweep_revoke_trash(dir.path());
    assert!(replaced.exists());
    assert!(unparsable.exists());
}

#[test]
fn sweep_revoke_trash_keeps_fresh_trash() {
    // A young trash file may still be mid-flight in a
    // revoke running beside this one: the sweep leaves it
    // until it ages out.
    let dir = crate::test_support::test_tempdir().unwrap();
    let now = revoke_trash_nanos_now();
    let trash = dir.path().join(format!("run-1.json.revoke-trash-1-{now}"));
    std::fs::write(&trash, "just moved aside").unwrap();
    sweep_revoke_trash(dir.path());
    assert!(trash.exists());
}

#[test]
fn sweep_revoke_trash_ignores_other_names() {
    // Live files, plain files, and malformed trash names
    // are never touched by the sweep.
    let dir = crate::test_support::test_tempdir().unwrap();
    let old = revoke_trash_nanos_old();
    let live = dir.path().join("run-1.json");
    std::fs::write(&live, "live").unwrap();
    let malformed = dir
        .path()
        .join(format!("run-1.json.revoke-trash-abc-{old}"));
    std::fs::write(&malformed, "not a stamp").unwrap();
    let no_stamp = dir.path().join("run-1.json.revoke-trash-1");
    std::fs::write(&no_stamp, "no nanos").unwrap();
    let plain = dir.path().join("notes.txt");
    std::fs::write(&plain, "notes").unwrap();
    sweep_revoke_trash(dir.path());
    assert!(live.exists());
    assert!(malformed.exists());
    assert!(no_stamp.exists());
    assert!(plain.exists());
}

#[test]
fn revoke_handover_file_sweeps_stale_trash() {
    // The sweep runs on every revoke, not only on the file
    // being revoked: a stale trash file left by an earlier
    // cycle is gone after an unrelated revoke in the same
    // directory.
    let dir = crate::test_support::test_tempdir().unwrap();
    let old = revoke_trash_nanos_old();
    let litter = write_handover_file(
        dir.path(),
        &format!("run-9.json.revoke-trash-1-{old}"),
        HANDOVER_STATE_REQUESTED,
    );
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!litter.exists());
}

#[test]
#[cfg(unix)]
fn revoke_error_is_transient_for_an_unreadable_file() {
    // A permission failure can heal (the operator fixes the
    // permissions), so it is transient: the entry stays for
    // the next cycle instead of escalating for triage.
    use std::os::unix::fs::PermissionsExt as _;
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A privileged container (root / DAC override) can still
    // read a 0000 file, so a successful probe skips only this
    // permission-dependent case instead of failing the suite.
    if crate::test_support::file_is_readable(&recorded) {
        eprintln!("skipping: chmod 0000 did not deny reads (running as root?)");
        std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o644)).unwrap();
        return;
    }
    let err = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap_err();
    assert!(!err.is_permanent(), "{err}");
    std::fs::set_permissions(&recorded, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(recorded.exists());
}

#[test]
fn recheck_parks_a_completed_file() {
    // The re-check reads the file as it stands at write
    // time: a run that finished after the first read parks
    // instead of being revoked.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert!(matches!(
        recheck_revoke_target(&recorded, "run-1").unwrap(),
        RecheckedRevoke::Park(RevokeOutcome::Completed)
    ));
}

#[test]
fn recheck_proceeds_for_a_run_with_a_completion_file() {
    // A completion file alone no longer parks the re-check:
    // the sidecar is unattested, so the revoke proceeds.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    assert!(matches!(
        recheck_revoke_target(&recorded, "run-1").unwrap(),
        RecheckedRevoke::Proceed(_)
    ));
}

#[test]
fn recheck_reports_a_vanished_file_as_gone() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("run-1.json");
    assert!(matches!(
        recheck_revoke_target(&path, "run-1").unwrap(),
        RecheckedRevoke::Gone
    ));
}

#[test]
fn recheck_returns_the_fresh_file_for_a_live_run() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    match recheck_revoke_target(&recorded, "run-1").unwrap() {
        RecheckedRevoke::Proceed(fresh) => {
            assert_eq!(fresh.live, recorded);
            assert_eq!(fresh.file.state, HANDOVER_STATE_REQUESTED);
        }
        RecheckedRevoke::Park(_) => panic!("expected Proceed, got Park"),
        RecheckedRevoke::Gone => panic!("expected Proceed, got Gone"),
    }
}

#[test]
fn revoke_refuses_an_over_cap_file() {
    // The revoke read goes through the bounded reader: a
    // handover file over the cap errors instead of reading
    // unbounded.
    use crate::live_executor::MAX_COMPLETION_FILE_BYTES;
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("run-1.json");
    std::fs::write(&path, " ".repeat((MAX_COMPLETION_FILE_BYTES + 1) as usize)).unwrap();
    let err = revoke_handover_file(&path, "run-1", "reclaimed stale lock").unwrap_err();
    assert!(err.is_permanent(), "{err}");
    assert!(err.message().contains("over the"), "{err}");
    assert!(path.exists());
}

#[test]
fn revoke_removes_requested_file_with_directory_at_completion_path() {
    // The sidecar is never consulted: a directory at the
    // completion path changes nothing, so revoke removes
    // the requested file instead of parking it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    std::fs::create_dir(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
    )
    .unwrap();
    assert!(!handover_completion_present(&recorded));
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
}

#[test]
#[cfg(unix)]
fn revoke_removes_requested_file_with_symlink_at_completion_path() {
    // The sidecar is never consulted: a symlink at the
    // completion path changes nothing, so revoke removes
    // the requested file instead of parking it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let target = dir
        .path()
        .join("work")
        .join("run-1")
        .join("real-completion.json");
    std::fs::write(&target, "{}").unwrap();
    std::os::unix::fs::symlink(
        &target,
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
    )
    .unwrap();
    assert!(!handover_completion_present(&recorded));
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
}

#[test]
#[cfg(unix)]
fn revoke_removes_requested_file_with_symlinked_intermediate_at_completion_path() {
    // The sidecar is never consulted: a symlinked
    // intermediate at the completion path changes nothing,
    // so revoke removes the requested file instead of
    // parking it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let run_dir = dir.path().join("work").join("run-1");
    let target = run_dir.join("evil-target");
    std::fs::create_dir(&target).unwrap();
    std::fs::write(target.join("passwd"), "x").unwrap();
    std::os::unix::fs::symlink(&target, run_dir.join("evil")).unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = run_dir
        .join("evil")
        .join("passwd")
        .to_string_lossy()
        .into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert!(!handover_completion_present(&recorded));
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
}

#[test]
fn mark_collected_errors_on_a_claimed_directory() {
    // A directory at the claimed path is corruption, not an
    // absent run: the mark surfaces it instead of routing
    // around it to the recorded path.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    std::fs::create_dir(dir.path().join("run-1.claimed.json")).unwrap();
    let err = mark_handover_collected(&recorded, "run-1").unwrap_err();
    assert!(err.contains("is not a regular file"), "{err}");
    assert_eq!(
        read_handover_file(&recorded).state,
        HANDOVER_STATE_COMPLETED
    );
}

#[test]
fn completion_present_ignores_unattested_sidecar() {
    // A completion file with a pre-completed state proves
    // nothing: the watcher marks `completed` only once the
    // verdict sidecar lands too, so the sidecar alone never
    // reads as finished — reclaim and the spawn filters
    // must act on the run instead of parking it for a
    // collect that can never finish it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    assert!(!handover_completion_present(&recorded));
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    assert!(!handover_completion_present(&recorded));
}

#[test]
fn completion_present_reads_completed_state() {
    // The watcher marks `completed` only when the completion
    // is present, so the state alone proves the run finished
    // even if the completion file moved.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    assert!(handover_completion_present(&recorded));
}

#[test]
fn completion_present_resolves_claimed_completed_file() {
    // The watcher claims by rename: after any claim the
    // recorded path is gone, so the check must resolve the
    // claimed variant — and a completed claimed file still
    // reads as finished, for this run only.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let claimed = dir.path().join("run-1.claimed.json");
    std::fs::rename(&recorded, &claimed).unwrap();
    assert!(handover_completion_present(&recorded));
    assert!(handover_completion_present_for(&recorded, "run-1"));
    assert!(!handover_completion_present_for(&recorded, "run-2"));
}

#[test]
fn completion_present_is_false_for_gone_or_malformed() {
    let dir = crate::test_support::test_tempdir().unwrap();
    assert!(!handover_completion_present(&dir.path().join("run-1.json")));
    let path = dir.path().join("run-1.json");
    std::fs::write(&path, "{not json").unwrap();
    assert!(!handover_completion_present(&path));
}

#[test]
fn revoke_removes_requested_file_with_outside_completion_path() {
    // The sidecar is never consulted: an absolute path to
    // a real file outside the run directory changes
    // nothing, so revoke removes the requested file
    // instead of parking it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    let outside_dir = crate::test_support::test_tempdir().unwrap();
    let outside = outside_dir.path().join("completion.json");
    std::fs::write(&outside, "{}").unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = outside.to_string_lossy().into_owned();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert!(!handover_completion_present(&recorded));
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
}

#[test]
fn revoke_removes_requested_file_with_dotdot_completion_path() {
    // The sidecar is never consulted: a relative path
    // escaping the run directory via `..` changes nothing,
    // so revoke removes the requested file instead of
    // parking it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let recorded = write_handover_file(&handover_dir, "run-1.json", HANDOVER_STATE_REQUESTED);
    let escape = dir.path().join("escape.json");
    std::fs::write(&escape, "{}").unwrap();
    let mut file = read_handover_file(&recorded);
    file.completion_path = "../escape.json".to_string();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert!(!handover_completion_present(&recorded));
    let outcome = revoke_handover_file(&recorded, "run-1", "reclaimed stale lock").unwrap();
    assert_eq!(outcome, RevokeOutcome::Removed);
    assert!(!recorded.exists());
}

#[test]
fn completion_present_reads_completed_state_with_empty_path() {
    // The state alone proves the run finished even when
    // the path is empty: the watcher marks `completed`
    // only after the completion landed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let recorded = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_COMPLETED);
    let mut file = read_handover_file(&recorded);
    file.completion_path = String::new();
    std::fs::write(&recorded, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert!(handover_completion_present(&recorded));
}

#[test]
fn completion_present_for_requires_matching_run() {
    // The run-bound probe needs the watcher-attested state
    // for this run: a completed file naming another run, and
    // a requested file with a sidecar, both read as
    // unfinished for this run; a collected file names a
    // finished run too. The file's `run_id` rules, not its
    // filename: these files are all named for other runs.
    let dir = crate::test_support::test_tempdir().unwrap();
    let requested = write_handover_file(dir.path(), "run-1.json", HANDOVER_STATE_REQUESTED);
    std::fs::write(
        dir.path()
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    assert!(!handover_completion_present_for(&requested, "run-1"));
    assert!(!handover_completion_present_for(&requested, "run-2"));
    let completed = write_handover_file(dir.path(), "run-2.json", HANDOVER_STATE_COMPLETED);
    assert!(handover_completion_present_for(&completed, "run-1"));
    assert!(!handover_completion_present_for(&completed, "run-2"));
    let collected = write_handover_file(dir.path(), "run-3.json", HANDOVER_STATE_COLLECTED);
    assert!(handover_completion_present_for(&collected, "run-1"));
    assert!(!handover_completion_present_for(&collected, "run-2"));
}

#[test]
fn write_review_handover_refuses_to_overwrite_a_standing_file() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let handover_dir = dir.path().join("handover");
    let key = "a".repeat(64);
    let path = write_review_handover(
        &handover_dir,
        "default",
        "obs:42",
        "foo",
        &key,
        "/srv/freshcrab/config.yaml",
        "/srv/freshcrab/queue.json",
    )
    .unwrap();
    let before = std::fs::read_to_string(&path).unwrap();
    assert!(
        write_review_handover(
            &handover_dir,
            "default",
            "obs:42",
            "bar",
            &key,
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .is_err(),
        "second write overwrote the standing handover"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
}

#[cfg(unix)]
#[test]
fn write_review_handover_refuses_a_non_utf8_path() {
    use std::os::unix::ffi::OsStrExt as _;
    let dir = crate::test_support::test_tempdir().unwrap();
    let bad = dir
        .path()
        .join(std::ffi::OsStr::from_bytes(b"hand\xffover"));
    assert!(
        write_review_handover(
            &bad,
            "default",
            "obs:42",
            "foo",
            &"a".repeat(64),
            "/srv/freshcrab/config.yaml",
            "/srv/freshcrab/queue.json",
        )
        .is_err(),
        "non-UTF-8 handover path lossy-converted into the payload"
    );
}
