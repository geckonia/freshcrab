//! Integration tests for the queue: deduplication, persistence, dry-run.

// Uses the test doubles: packaging strips the path-only self
// dev-dependency that enables test-support in the workspace,
// so packaged runs need cargo test --features test-support.
#![cfg(feature = "test-support")]

use freshcrab::dry_run::DryRun;
use freshcrab::queue::{DedupChecks, Queue, QueueEntry, UpdateKind};
use freshcrab::target::Target;
use freshcrab::test_support::live;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
#[ignore = "offline performance suite"]
fn perf_queue_status() {
    use freshcrab::status::{run_status_in_flight, run_status_json};
    use std::time::Instant;

    let dir = freshcrab::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let config = dir.path().join("config.yaml");
    // A valid live config: an unreadable config fails the
    // in-flight gate closed, so the benchmark must not seed one.
    fs::write(&config, "dry_run: false\n").unwrap();
    let (path, config) = (path.to_str().unwrap(), config.to_str().unwrap());
    freshcrab::observer::Observer::initialize(
        &freshcrab::config::Config::default().observer,
        path,
        &live(),
    )
    .unwrap();
    for (rows, packages) in [(1_000, 1_000), (10_000, 10_000), (10_000, 100)] {
        let entries: Vec<_> = (0..rows)
            .map(|i| {
                serde_json::json!({
                    "package": format!("pkg-{:06}", i % packages),
                    "factory_version": "1", "upstream_version": "2",
                    "status": "pending", "created_at": "0", "updated_at": i.to_string()
                })
            })
            .collect();
        serde_json::to_writer(
            fs::File::create(path).unwrap(),
            &serde_json::json!({"entries": entries}),
        )
        .unwrap();

        let start = Instant::now();
        let (_, busy) = run_status_in_flight(
            path,
            config,
            &format!("{}/review_ruleset.json", env!("CARGO_MANIFEST_DIR")),
            true,
        )
        .unwrap();
        let gate = start.elapsed();
        assert!(!busy);
        let start = Instant::now();
        let text = run_status_json(
            None,
            path,
            config,
            &format!("{}/review_ruleset.json", env!("CARGO_MANIFEST_DIR")),
        )
        .unwrap()
        .0;
        let status = start.elapsed();
        let doc: serde_json::Value = serde_json::from_str(&text).unwrap();
        let open = doc["open"].as_array().unwrap();
        assert_eq!(open.len(), packages);
        for (i, entry) in open.iter().enumerate() {
            assert_eq!(entry["package"], format!("pkg-{i:06}"));
            assert_eq!(entry["updated_at"], (rows - packages + i).to_string());
        }
        eprintln!("queue rows={rows} packages={packages} gate={gate:?} status={status:?}");
    }
}

fn tmp_path() -> String {
    // A process-wide counter alongside the clock makes the path
    // unique: parallel tests can otherwise share a nanosecond and
    // collide on the same queue file. The thread id is in the name
    // too, so two threads can never share a path even if their
    // counter values ever coincided.
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-queue-{}-{:?}-{n}-{nanos}.json",
        freshcrab::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}

#[test]
fn add_and_deduplicate() {
    let path = tmp_path();
    let mut q = Queue::open(&path).unwrap();
    let live_run = live();
    assert!(
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live_run
        )
        .unwrap()
        .is_some()
    );
    // In flight: a second add for the same package is skipped.
    assert!(
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.1",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live_run
        )
        .unwrap()
        .is_none()
    );
    // Devel already new: skipped.
    let devel = |_pkg: &str| Ok(Some("2.0".to_string()));
    assert!(
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks {
                devel_version: Some(&devel),
                devel_package: None,
                has_open_sr: None,
            },
            &live_run
        )
        .unwrap()
        .is_none()
    );
    // Open SR: skipped.
    let has_sr = |_pkg: &str| Ok(true);
    assert!(
        q.add(
            QueueEntry::new(
                "baz",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks {
                devel_version: None,
                devel_package: None,
                has_open_sr: Some(&has_sr),
            },
            &live_run
        )
        .unwrap()
        .is_none()
    );
    // Devel behind and no open SR: queued.
    let devel_behind = |_pkg: &str| Ok(Some("1.9".to_string()));
    let no_sr = |_pkg: &str| Ok(false);
    assert!(
        q.add(
            QueueEntry::new(
                "qux",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks {
                devel_version: Some(&devel_behind),
                devel_package: None,
                has_open_sr: Some(&no_sr),
            },
            &live_run
        )
        .unwrap()
        .is_some()
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn save_and_load_roundtrip() {
    let path = tmp_path();
    let mut q = Queue::open(&path).unwrap();
    let live_run = live();
    q.add(
        QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        ),
        DedupChecks::none(),
        &live_run,
    )
    .unwrap();
    q.add(
        QueueEntry::new(
            "bar",
            "1.0",
            "1.1",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        ),
        DedupChecks::none(),
        &live_run,
    )
    .unwrap();
    q.set_status("bar", "blocked", &live_run).unwrap();
    q.save(&live_run).unwrap();

    // The first Queue holds the flock; drop it before reopening.
    drop(q);
    let q2 = Queue::open(&path).unwrap();
    assert_eq!(q2.entries().len(), 2);
    assert_eq!(q2.find("foo").unwrap().status, "pending");
    assert_eq!(q2.find("foo").unwrap().source, "repology");
    assert_eq!(q2.find("bar").unwrap().status, "blocked");
    let _ = fs::remove_file(&path);
}

#[test]
fn dry_run_on_live_store_writes_nothing() {
    let path = tmp_path();
    let mut q = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    // A dry call against the live store records the would-do and
    // mutates nothing; the plan names the shadow path.
    assert!(
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run
        )
        .unwrap()
        .is_none()
    );
    assert!(q.entries().is_empty());
    q.save(&dry_run).unwrap();
    assert!(!Path::new(&path).exists());
    assert!(!Path::new(&format!("{path}.dry-run")).exists());
    assert_eq!(
        dry_run.plan(),
        vec![
            "[dry-run] would: enqueue foo 1.9 -> 2.0 (source: repology)".to_string(),
            format!("[dry-run] would: write queue state file {path}.dry-run"),
        ]
    );
    let _ = fs::remove_file(&path);
}

#[test]
fn live_add_and_save_take_effect() {
    let path = tmp_path();
    let mut q = Queue::open(&path).unwrap();
    let live_run = live();
    assert!(
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live_run
        )
        .unwrap()
        .is_some()
    );
    q.save(&live_run).unwrap();
    assert!(Path::new(&path).exists());
    assert!(live_run.plan().is_empty());
    let _ = fs::remove_file(&path);
}

#[test]
fn pending_orders_security_before_routine() {
    // Security (CVE-driven) updates are dispatched before routine
    // version bumps; within a kind, insertion order is kept.
    let path = tmp_path();
    let mut q = Queue::open(&path).unwrap();
    let live_run = live();
    for (pkg, kind) in [
        ("routine-a", UpdateKind::Routine),
        ("security-a", UpdateKind::Security),
        ("routine-b", UpdateKind::Routine),
    ] {
        q.add(
            QueueEntry::new(pkg, "1.9", "2.0", "repology", &Target::Factory, kind),
            DedupChecks::none(),
            &live_run,
        )
        .unwrap();
    }
    let pending: Vec<&str> = q.pending().iter().map(|e| e.package.as_str()).collect();
    assert_eq!(pending, vec!["security-a", "routine-a", "routine-b"]);
    let _ = fs::remove_file(&path);
}

#[test]
fn entry_carries_target_and_kind() {
    let path = tmp_path();
    let mut q = Queue::open(&path).unwrap();
    let live_run = live();
    let entry = q
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Security,
            ),
            DedupChecks::none(),
            &live_run,
        )
        .unwrap()
        .unwrap();
    assert_eq!(entry.target, Target::Factory);
    assert_eq!(entry.kind, UpdateKind::Security);
    // Persisted and reloaded, the target and kind survive.
    q.save(&live_run).unwrap();
    // The first Queue holds the flock; drop it before reopening.
    drop(q);
    let q2 = Queue::open(&path).unwrap();
    let reloaded = q2.find("foo").unwrap();
    assert_eq!(reloaded.target, Target::Factory);
    assert_eq!(reloaded.kind, UpdateKind::Security);
    let _ = fs::remove_file(&path);
}
