use super::*;
use crate::dry_run::DryRun;
use crate::http::{FakeHttpClient, HttpClient, HttpError};
use crate::live_executor::StubInspector;
use crate::notify::{Notifier, NotifyEvent};
use crate::obs_gateway::{FakeObsGateway, ObsGateway};
use crate::queue::EntryMembership;
use crate::queue::HandoffProgress;
use crate::queue::{
    DedupChecks, HandoffDecision, PendingFiling, QueueEntry, SpawnRecord, UpdateKind,
};
use crate::sources::registry::{ForgePoll, PollOutcome};
use crate::target::Target;
use crate::test_support::{
    can_leap_16_gitea_foo_files, factory_plan_with_instance, gateway_for_foo,
    gateway_for_leap_16_foo, go_verdict_with_model,
};
use crate::worker::{
    CompletedSteps, DryRunExecutor, Execution, OcrFinding, OcrGrade, OcrVerdict, OcrVerdictKind,
    UpdateExecutor, UpdatePlan,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::PoolResolution;
use geectl::pull_request::{PullRequestRef, Submitted};
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

fn tmp_path() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-dispatch-{}-{:?}-{n}-{nanos}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}

fn entry(package: &str, kind: UpdateKind) -> QueueEntry {
    QueueEntry::new(package, "1.9", "2.0", "repology", &Target::Factory, kind)
}

#[test]
fn dispatch_legs_names_the_three_legs_in_order() {
    // The shared legs, pinned once: the status view and the
    // budget panel both render these labels in this order.
    let legs = dispatch_legs(&ForgeDispatchCounts {
        dispatched: 2,
        skipped: 1,
        cap_stopped: 3,
    });
    assert_eq!(
        legs,
        [("dispatched", 2), ("skipped", 1), ("cap-stopped", 3)]
    );
}

#[test]
fn format_dispatch_by_forge_strips_newlines_from_the_key() {
    // A newline in a forge or instance name must not forge an
    // extra line in the cycle log or the status view: the
    // shared formatter strips the key itself, so no call site
    // has to remember to.
    let by_forge = std::collections::BTreeMap::from([(
        "obs/bad\ninstance".to_string(),
        ForgeDispatchCounts {
            dispatched: 1,
            skipped: 2,
            cap_stopped: 0,
        },
    )]);
    assert_eq!(
        format_dispatch_by_forge(&by_forge),
        "obs/badinstance dispatched 1 skipped 2 cap-stopped 0"
    );
}

/// A gate source returning a canned input and a canned
/// build-results matrix for every package.
struct FakeGateSource {
    input: GateInput,
    results: BuildMatrix,
    /// The devel package name the canned matrix belongs to:
    /// the judge runs on this name, not the entry's Factory
    /// name.
    results_package: String,
    /// Fail the gate for this package (a test-injected abort);
    /// `None` gates every package normally.
    fail_gate_for: Option<String>,
    /// Return a STOP verdict for this package only (a
    /// test-injected gate); `None` gates every package from the
    /// canned input.
    stop_for: Option<String>,
}

impl GateSource for FakeGateSource {
    fn gate_input(
        &self,
        _queue: &Queue,
        package: &str,
        _entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        if self.fail_gate_for.as_deref() == Some(package) {
            return Err(GateError::Usage(format!(
                "gate input unreadable for {package} (test-injected failure)"
            )));
        }
        if self.stop_for.as_deref() == Some(package) {
            // A STOP verdict for this package only: an
            // outgoing request already in flight — the batch
            // must still process later packages.
            return Ok(GateInput {
                outgoing: vec!["obs:1".to_string()],
                ..self.input.clone()
            });
        }
        Ok(self.input.clone())
    }

    fn build_results(&self, _entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
        Ok((self.results.clone(), self.results_package.clone()))
    }
}

/// A gate source counting its gate reads, so a test can prove
/// an entry skipped before any read: gate_input and
/// build_results are counted separately, since a skip must
/// prove neither ran.
struct CountingGateSource {
    inner: FakeGateSource,
    gate_calls: Arc<Mutex<usize>>,
    build_results_calls: Arc<Mutex<usize>>,
}

impl GateSource for CountingGateSource {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        *self.gate_calls.lock().unwrap() += 1;
        self.inner.gate_input(queue, package, entry)
    }

    fn build_results(&self, entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
        *self.build_results_calls.lock().unwrap() += 1;
        self.inner.build_results(entry)
    }
}

/// A gate source that sleeps before answering build results,
/// so the batch is slow: the wait timestamps must read a
/// fresh clock per entry, not the batch-start `now`.
struct SlowGateSource {
    inner: FakeGateSource,
    delay: std::time::Duration,
}

impl GateSource for SlowGateSource {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        self.inner.gate_input(queue, package, entry)
    }

    fn build_results(&self, entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
        std::thread::sleep(self.delay);
        self.inner.build_results(entry)
    }
}

/// A gate source whose gate rejects the credentials for one
/// package: the dispatcher's auth arm must abort the run on
/// it, never skip the entry like a usage error.
struct AuthGateSource {
    inner: FakeGateSource,
    fail_auth_for: String,
}

impl GateSource for AuthGateSource {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        if package == self.fail_auth_for {
            return Err(GateError::Auth(format!(
                "devel project lookup failed: unauthorized for {package} (test-injected auth failure)"
            )));
        }
        self.inner.gate_input(queue, package, entry)
    }

    fn build_results(&self, entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
        self.inner.build_results(entry)
    }
}

/// A gate source whose build-results read fails with a
/// forge-flavoured error of the given kind: a network error
/// records a stripped "skipped" reason, an auth failure must
/// abort the run instead.
struct FailingBuildResultsGateSource {
    inner: FakeGateSource,
    kind: ErrorKind,
    error: String,
}

impl GateSource for FailingBuildResultsGateSource {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        self.inner.gate_input(queue, package, entry)
    }

    fn build_results(&self, _entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
        Err(GeectlError::new(self.kind, self.error.clone()))
    }
}

/// A gate source that STOPs every package: every entry records
/// a "gated" outcome and never reaches the worker, so the run
/// exercises the scan bound with no dispatch at all.
struct StopAllGateSource {
    inner: FakeGateSource,
}

impl GateSource for StopAllGateSource {
    fn gate_input(
        &self,
        _queue: &Queue,
        _package: &str,
        _entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        Ok(GateInput {
            outgoing: vec!["obs:1".to_string()],
            ..self.inner.input.clone()
        })
    }

    fn build_results(&self, entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
        self.inner.build_results(entry)
    }
}

/// A Proceed-shaped gate input: no devel scmsync, nothing in
/// flight, nothing landed — the worker runs.
fn proceed_input(package: &str) -> GateInput {
    GateInput {
        package: package.to_string(),
        devel_scmsync: Some(false),
        ..GateInput::default()
    }
}

/// An empty build-results matrix: the wait judge reads
/// NoAnswer and the dispatcher proceeds.
fn empty_results() -> BuildMatrix {
    BuildMatrix::new(
        "devel:languages:python",
        BuildResults {
            state: None,
            results: Vec::new(),
        },
    )
}

fn allow_gate() -> FakeGateSource {
    FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    }
}

/// A spec that passes geectl's changelog validation, at the
/// given version: the shape the `gates` fixtures use.
fn changelog_spec(package: &str, version: &str) -> String {
    format!(
        "Name:           {package}\nVersion:        {version}\nRelease:        0\nSummary:        {package} test package\nLicense:        MIT\nSource0:        {package}-{version}.tar.gz\n\n%description\n{package} test package.\n\n%changelog\n"
    )
}

/// A `.changes` file with one entry for the target version.
fn changelog_target_changes() -> String {
    "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string()
}

/// A `.changes` file with one new entry for 2.0 on top of the
/// target's entry. The new entry carries a detail line:
/// geectl's `entry-needs-detail` fails a bare `Update to
/// <version>` line, so a plain bump states the nested `* No
/// user-visible changes` marker and a security bump names the
/// fix.
fn changelog_branch_changes(cve: Option<&str>) -> String {
    let (detail, cve_suffix) = match cve {
        Some(cve) => (format!("  * Fix {cve}."), format!(" ({cve})")),
        None => ("  * No user-visible changes.".to_string(), String::new()),
    };
    format!(
        "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 2.0{cve_suffix}.\n{detail}\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
    )
}

/// The branch tree the gate stamps read.
fn gate_tree_files(package: &str) -> std::collections::BTreeMap<String, String> {
    std::collections::BTreeMap::from([
        (
            format!("{package}.spec"),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
        (
            format!("{package}.changes"),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
        (
            format!("{package}-2.0.tar.gz"),
            "d41d8cd98f00b204e9800998ecf8427e".to_string(),
        ),
    ])
}

/// Pin the changelog content the worker's gate recording reads
/// for a live dispatch of `package`: the branch snapshot (2.0)
/// and the devel snapshot (1.9), plus the branch tree.
fn pin_changelog(gateway: &mut FakeObsGateway, package: &str) {
    gateway.source_files = Ok(gate_tree_files(package));
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            package.to_string(),
            format!("{package}.spec"),
        ),
        changelog_spec(package, "2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            "home:scarabeus_iv".to_string(),
            package.to_string(),
            format!("{package}.changes"),
        ),
        changelog_branch_changes(None),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            package.to_string(),
            format!("{package}.spec"),
        ),
        changelog_spec(package, "1.9"),
    );
    gateway.source_file_by_key.insert(
        (
            "devel:languages:python".to_string(),
            package.to_string(),
            format!("{package}.changes"),
        ),
        changelog_target_changes(),
    );
}

/// Pin the changelog content the worker's gate recording reads
/// for a live Leap 16.0 dispatch: the fix-branch snapshot
/// (2.0, security) and the pool base snapshot.
fn pin_leap_changelog(gateway: &mut FakeObsGateway) {
    can_leap_16_gitea_foo_files(
        gateway,
        &changelog_spec("foo", "2.0"),
        &changelog_branch_changes(Some("CVE-2026-12345")),
        &changelog_spec("foo", "1.9"),
        &changelog_target_changes(),
    );
}

/// An executor that reports the update as completed (for live-mode
/// filing tests with a fake HTTP POST).
struct CompletedExecutor;
impl UpdateExecutor for CompletedExecutor {
    fn execute(
        &self,
        plan: &UpdatePlan,
        _gateway: &dyn ObsGateway,
        _dry_run: &DryRun,
        _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        _handoff: Option<&HandoffRecord>,
        _handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        // The verdict tree is the gate tree the worker stamps
        // for this plan's branch listing: the dispatcher
        // binds the verdict to the filing's tree, so a verdict
        // on any other tree escalates instead of filing.
        let tree = if plan.target.is_git_maintained() {
            std::collections::BTreeMap::from([
                (
                    format!("{}.spec", plan.package),
                    crate::worker::gitea_blob_sha(&changelog_spec(&plan.package, "2.0")),
                ),
                (
                    format!("{}.changes", plan.package),
                    crate::worker::gitea_blob_sha(&changelog_branch_changes(Some(
                        "CVE-2026-12345",
                    ))),
                ),
                (
                    "foo-2.0.tar.gz".to_string(),
                    crate::worker::gitea_blob_sha("tarball:foo-2.0.tar.gz"),
                ),
            ])
        } else {
            gate_tree_files(&plan.package)
        };
        Ok(Execution::Completed(
            CompletedSteps::all(),
            go_verdict(&QueueEntry::gate_tree_key(&tree)),
            crate::worker::CompletedEvidence::clean(),
        ))
    }

    fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
        // Fake confirmer: this stub spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

fn config(concurrency: u32, daily_sr_cap: Option<u32>) -> Config {
    // Dispatcher tests judge live dispatch: report-only
    // would drain at the LiveGate and dispatch nothing.
    Config {
        concurrency,
        daily_sr_cap,
        report_only: false,
        ..Config::default()
    }
}

/// An [`HttpClient`] that fails the first `n` `post_json`
/// calls, then succeeds: a transient webhook outage, for the
/// abort-path retry tests. Mirrors the flaky client in the
/// notify tests; the dispatcher cannot see that one.
struct FlakyHttpClient {
    failures_left: Mutex<usize>,
    posted: Mutex<Vec<(String, String)>>,
}

impl FlakyHttpClient {
    fn new(failures: usize) -> Self {
        FlakyHttpClient {
            failures_left: Mutex::new(failures),
            posted: Mutex::new(Vec::new()),
        }
    }

    fn posted(&self) -> Vec<(String, String)> {
        self.posted.lock().unwrap().clone()
    }
}

impl HttpClient for FlakyHttpClient {
    fn get(&self, _url: &str) -> Result<String, HttpError> {
        Err(HttpError::Other("flaky get".to_string()))
    }

    fn post(
        &self,
        url: &str,
        body: &str,
        _auth: Option<(&str, &str)>,
    ) -> Result<String, HttpError> {
        self.posted
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_string()));
        Ok(String::new())
    }

    fn post_json(&self, url: &str, body: &str) -> Result<String, HttpError> {
        let mut left = self.failures_left.lock().unwrap();
        if *left > 0 {
            *left -= 1;
            return Err(HttpError::Other("flaky post_json".to_string()));
        }
        drop(left);
        self.post(url, body, None)
    }
}

/// Attach a webhook sink whose first two sends fail, then seed
/// a retry: one event notified and flushed while the webhook
/// is down (both channel sends fail, so the event is queued
/// for retry), plus a second event recorded since that must
/// not survive an abort. Returns the client so the test can
/// assert on what the abort-path flush sent.
fn seed_retry(queue: &mut Queue) -> Arc<FlakyHttpClient> {
    let client = Arc::new(FlakyHttpClient::new(2));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        Some("https://slack.example/hook".to_string()),
        client.clone(),
    ));
    let live = DryRun::new(false);
    // The seed event reports already-landed state (an earlier
    // save succeeded and only the send failed): the abort must
    // still send it.
    queue.notifier().notify(&NotifyEvent::blocked_package(
        &entry("seed-pkg", UpdateKind::Routine),
        "seed reason",
    ));
    queue.notifier().flush(&live);
    assert!(client.posted().is_empty());
    // The retry's backoff has elapsed by the abort flush.
    queue.notifier().make_retries_due();
    // Recorded since: the abort discards this one, so it must
    // never post.
    queue.notifier().notify(&NotifyEvent::blocked_package(
        &entry("other-pkg", UpdateKind::Routine),
        "other reason",
    ));
    client
}

#[test]
fn factory_comparison_follows_the_gated_filing_without_get_time_reads() {
    use crate::api::{QueueSnapshot, get_for_test};
    use geectl::obs::{DirectoryListing, SourceFile};

    struct Graded(String);
    impl UpdateExecutor for Graded {
        fn execute(
            &self,
            _: &UpdatePlan,
            _: &dyn ObsGateway,
            _: &DryRun,
            _: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
            _: Option<&HandoffRecord>,
            _: Option<&HandoffDecision>,
        ) -> Result<Execution, String> {
            Ok(Execution::Completed(
                CompletedSteps::all(),
                go_verdict(&self.0),
                crate::worker::CompletedEvidence::clean(),
            ))
        }

        fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
            // Fake confirmer: this stub spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }

    for case in [
        "public",
        "private",
        "denied",
        "baseline",
        "branch",
        "generated.spec",
        "generated.changes",
    ] {
        let mut gateway = crate::worker::factory_gateway();
        gateway.default_alias = Some("obs".into());
        if case == "private" {
            gateway.obs_url = "https://private.invalid".into();
        }
        let mut gated = std::collections::BTreeMap::new();
        for ((project, package, name), validated) in &gateway.source_file_by_key {
            let branch = project.starts_with("home:");
            let rev = if branch { "b" } else { "a" }.repeat(32);
            let body = if case == "baseline" && !branch && name.ends_with(".spec") {
                "drifted private marker"
            } else {
                validated.as_str()
            };
            let hash = format!("{:x}", md5::compute(body));
            if branch {
                gated.insert(name.clone(), hash.clone());
            }
            let listing = gateway
                .display_listings
                .entry((project.clone(), package.clone()))
                .or_insert_with(|| DirectoryListing {
                    entries: vec![],
                    linkinfo: None,
                    link_error: None,
                    link_present: false,
                    link_lsrcmd5: None,
                    link_xsrcmd5: None,
                    serviceinfo: None,
                    srcmd5: Some(rev.clone()),
                });
            listing.entries.push(SourceFile {
                name: name.clone(),
                md5: Some(hash),
                size: Some(body.len() as u64),
                mtime: None,
            });
            if case != "denied" {
                gateway.public_files.insert(
                    format!("https://api.opensuse.org/public/source/{project}/{package}/{name}?rev={rev}"),
                    body.as_bytes().to_vec(),
                );
            }
            if branch && name.ends_with(".spec") {
                listing.entries.push(SourceFile {
                    name: "foo-2.0.tar.gz".into(),
                    md5: Some("c".repeat(32)),
                    size: Some(0),
                    mtime: None,
                });
            }
            if branch
                && name.ends_with(".spec")
                && (case == "branch" || case.starts_with("generated"))
            {
                listing.entries.push(SourceFile {
                    name: if case == "branch" {
                        "unexpected.tar".into()
                    } else {
                        format!("_service:generate:{case}")
                    },
                    md5: Some("c".repeat(32)),
                    size: Some(0),
                    mtime: None,
                });
            }
        }
        gated.insert("foo-2.0.tar.gz".to_string(), "c".repeat(32));
        let tree = QueueEntry::gate_tree_key(&gated);
        gateway.source_files = Ok(gated);
        let executor = Graded(tree.clone());
        let dry = DryRun::new(false);
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        if case == "public" {
            let mut other = entry("foo", UpdateKind::Routine);
            other.instance = "other".into();
            queue.add(other, DedupChecks::none(), &dry).unwrap();
            queue
                .set_status_for("foo", "other", "blocked", &dry)
                .unwrap();
        }
        let mut item = entry("foo", UpdateKind::Routine);
        item.instance = "obs".into();
        queue.add(item, DedupChecks::none(), &dry).unwrap();
        queue.save(&dry).unwrap();
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let report = Dispatcher::new(&worker, &config(1, None), &dry, true, &allow_gate())
            .dispatch(&mut queue, None)
            .unwrap();
        let item = queue.find_for("foo", "obs").unwrap();
        if case == "public" {
            let other = queue.find_for("foo", "other").unwrap();
            assert!(other.gate_stamp.is_none());
            assert!(other.comparison_id.is_none());
        }
        assert!(item.testing, "{case}: {report:?}");
        assert_eq!(item.pending_filing.as_ref().unwrap().tree, tree);
        assert_eq!(item.gate_stamp.as_ref().unwrap().tree, tree);
        let snapshot = QueueSnapshot::from_queue_at(&queue, 1_800_000_000);
        let calls = gateway.display_calls.get();
        assert_eq!(
            calls,
            match case {
                "private" => 0,
                "denied" => 3,
                "baseline" => 4,
                _ => 6,
            },
            "{case}"
        );
        for _ in 0..2 {
            let api = get_for_test("/api/item?kind=updater&package=foo&instance=obs", &snapshot);
            let json: serde_json::Value = serde_json::from_str(&api).unwrap();
            let diff = &json["comparison"];
            if case == "public" {
                assert_eq!(diff["tree"], tree, "{diff}");
                assert_eq!(diff["baseline"], "a".repeat(32));
                assert_eq!(diff["revision"], "b".repeat(32));
                for line in [
                    "-Version:        1.9",
                    "+Version:        2.0",
                    "+- Update to version 2.0.",
                ] {
                    assert!(diff["patch"].as_str().unwrap().contains(line), "{diff}");
                }
            } else {
                assert_eq!(diff["status"], "unavailable", "{case}");
                let reason = diff["reason"].as_str().unwrap();
                if case.starts_with("generated") {
                    assert!(reason.contains("Generated"));
                }
                assert!(!api.contains("No spec or changelog edits"));
                assert!(diff.get("patch").is_none());
                let cache = fs::read_to_string(dir.path().join("queue.comparisons")).unwrap();
                for value in [&api, &cache] {
                    assert!(!value.contains("drifted private marker"));
                    assert!(!value.contains("Version:        1.9"));
                }
            }
        }
        assert_eq!(gateway.display_calls.get(), calls, "{case}");
        let cache = dir.path().join("queue.comparisons");
        if case == "public" {
            assert!(
                fs::read_to_string(&cache)
                    .unwrap()
                    .contains("Version:        1.9")
            );
            queue
                .set_status_for("foo", "obs", "escalated", &dry)
                .unwrap();
            let mut next = entry("foo", UpdateKind::Routine);
            next.instance = "obs".into();
            next.upstream_version = "3.0".into();
            queue.add(next, DedupChecks::none(), &dry).unwrap().unwrap();
            queue.save(&dry).unwrap();
        } else {
            assert!(queue.clear_pending_filing_for("foo", "obs", &dry));
            assert!(matches!(
                queue.save_if_unmodified(&dry).unwrap(),
                crate::queue::GuardedSave::Written
            ));
        }
        assert_eq!(fs::read_to_string(cache).unwrap(), "[]", "{case}");
        assert!(
            queue
                .find_for("foo", "obs")
                .unwrap()
                .comparison_id
                .is_none()
        );
    }
}

#[test]
fn renamed_fix_requires_a_current_unique_mapping_on_the_review_instance() {
    let mut queue = Queue::open(&tmp_path()).unwrap();
    let live = DryRun::new(false);
    crate::review_queue::route_obs_fix(&mut queue, "bar");
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let gate = allow_gate();
    let eligible = |queue: &Queue, gateway: &FakeObsGateway, cfg: &Config, names: &[&str]| {
        let members = names.iter().map(|name| name.to_string()).collect();
        Dispatcher::new(&worker, cfg, &live, false, &gate)
            .with_membership(EntryMembership::Maintained(&members), gateway)
            .in_scope(queue, queue.find_for("bar", "default").unwrap())
    };
    let mut gateway = FakeObsGateway::new();
    gateway.obs_url = geectl::obs::OBS_API_BASE.into();
    gateway.devel_project = Ok(None);
    let pair = ("devel:tools".to_string(), "bar".to_string());
    gateway
        .devel_project_by_key
        .insert("foo".into(), pair.clone());
    let mut cfg = Config::default();
    let foo = &["foo"];
    gateway.devel_project = Ok(Some(("unrelated".into(), "bar".into())));
    assert!(eligible(&queue, &gateway, &cfg, foo));
    assert!(!eligible(&queue, &gateway, &cfg, &["bar"]));
    cfg.packages = vec!["foo".into()];
    assert!(eligible(&queue, &gateway, &cfg, foo));
    cfg.packages = vec!["bar".into()];
    assert!(!eligible(&queue, &gateway, &cfg, &["bar"]));
    cfg.packages.clear();
    assert!(!eligible(&queue, &gateway, &cfg, &[]));
    assert!(!eligible(&queue, &gateway, &cfg, &["other"]));
    for excluded in ["foo", "bar"] {
        cfg.exclusions = vec![excluded.into()];
        assert!(!eligible(&queue, &gateway, &cfg, foo));
    }
    cfg.exclusions.clear();
    cfg.packages = vec!["other/bar".into()];
    assert!(!eligible(&queue, &gateway, &cfg, foo));
    cfg.packages.clear();
    gateway.obs_url = "https://other.example".into();
    assert!(!eligible(&queue, &gateway, &cfg, foo));
    gateway.obs_url = geectl::obs::OBS_API_BASE.into();
    gateway.devel_project = Ok(Some(pair.clone()));
    assert!(!eligible(&queue, &gateway, &cfg, foo));
    assert!(!eligible(&queue, &gateway, &cfg, &["bar", "foo"]));
    gateway.devel_project_by_key.clear();
    assert!(eligible(&queue, &gateway, &cfg, &["bar"]));
    gateway
        .devel_project_by_key
        .insert("foo".into(), pair.clone());
    gateway.devel_project = Ok(None);
    gateway
        .devel_project_by_key
        .insert("other".into(), pair.clone());
    assert!(!eligible(&queue, &gateway, &cfg, foo));
    gateway.devel_project_by_key.clear();
    gateway.factory_packages_for_devel = Ok(vec!["foo".into()]);
    gateway
        .devel_project_by_key
        .insert("foo".into(), ("moved".into(), "bar".into()));
    assert!(!eligible(&queue, &gateway, &cfg, foo));
    gateway.devel_project_by_key.insert("foo".into(), pair);
    gateway.factory_packages_for_devel = Err(GeectlError::new(ErrorKind::NetworkError, "offline"));
    assert!(!eligible(&queue, &gateway, &cfg, foo));
    gateway.factory_packages_for_devel = Ok(Vec::new());
    assert!(eligible(&queue, &gateway, &cfg, foo));
    queue.reviews_mut()[0].status = "terminal".into();
    assert!(!eligible(&queue, &gateway, &cfg, foo));
}

#[test]
fn dispatch_rechecks_scope_without_dropping_queued_work() {
    let mut queue = Queue::open(&tmp_path()).unwrap();
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &DryRun::new(false),
        )
        .unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
    let gate = allow_gate();
    let mut cfg = config(4, Some(20));
    cfg.exclusions.push("foo".into());
    assert_eq!(
        Dispatcher::new(&worker, &cfg, &dry, false, &gate)
            .dispatch(&mut queue, None)
            .unwrap()
            .dispatched,
        0
    );
    cfg.exclusions.clear();
    assert_eq!(
        Dispatcher::new(&worker, &cfg, &dry, false, &gate)
            .with_membership(EntryMembership::Maintained(&Default::default()), &gateway)
            .dispatch(&mut queue, None)
            .unwrap()
            .dispatched,
        0
    );
    assert_eq!(queue.find("foo").unwrap().status, "pending");
}

#[test]
fn dispatch_dry_run_on_live_store_plans_and_changes_nothing() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &DryRun::new(false),
        )
        .unwrap();
    queue.save(&DryRun::new(false)).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.escalated, 0);
    // Dry-run changed no queue state: the entry is still pending.
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn forge_dispatch_counts_loads_pre_cap_stopped_rows() {
    // Queue files written before `cap_stopped` existed carry
    // only `dispatched`/`skipped`: the field defaults to zero
    // instead of failing the load (see
    // `LastCycleDispatch::cap_stopped`).
    let counts: ForgeDispatchCounts =
        serde_json::from_str(r#"{"dispatched":2,"skipped":1}"#).unwrap();
    assert_eq!(counts.dispatched, 2);
    assert_eq!(counts.skipped, 1);
    assert_eq!(counts.cap_stopped, 0);
}

#[test]
fn dispatch_skips_down_forge_entry_without_gate_read_or_save() {
    // A down forge's entries skip before the gate read: no
    // live read, no save, recorded in the report only. The
    // entry stays pending for the next cycle.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let build_results_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::clone(&build_results_calls),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "default".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_down_set(down)
        .with_filing_alias(Some("default".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(
        report.outcomes[0].reason,
        "skipped (forge down): obs is down"
    );
    // Zero gate reads — gate_input and build_results both —
    // and no decision recorded, so no per-entry save ran
    // either. The cursor still advanced past the entry, so
    // rotation moves on.
    assert_eq!(*gate_calls.lock().unwrap(), 0);
    assert_eq!(*build_results_calls.lock().unwrap(), 0);
    assert_eq!(queue.scan_cursor(), Some("foo"));
    assert!(queue.decisions().is_empty());
    // The entry stays pending for the next cycle.
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_entry_with_unresolved_prior_filing() {
    // A prior filing whose outcome the delta watch
    // could not read defers the filing — the dispatcher
    // skips before the worker runs, so the same version is
    // never re-filed blind.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &live)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before dispatch runs.
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let mut unresolved = std::collections::BTreeSet::new();
    unresolved.insert("api::obs:1400001".to_string());
    queue.set_submission_baseline(
        crate::queue::SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming: std::collections::BTreeMap::new(),
            prs: std::collections::BTreeMap::new(),
            unresolved_obs: unresolved,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &live,
    );
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_filing_alias(Some("default".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(report.outcomes[0].reason.contains("unresolved"));
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert_eq!(stored.pending_filing, None);
    assert_eq!(stored.sr_id, None);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn down_skip_entry_drops_its_pending_filing() {
    // Like the five sibling skip arms: a down-skipped entry's
    // pending filing was recorded under a previous attempt, and
    // the submitter re-checks filings after dispatch in this
    // cycle - it must not see a stale filing for a forge that
    // is down. The worker rebuilds it next cycle if the forge
    // reads then.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "obs".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    // The unstamped entry's OBS lookup resolves through the
    // filing alias: without it the entry matches no
    // down instance and runs instead of skipping.
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .with_down_set(down)
        .with_filing_alias(Some("obs".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a down-skipped entry keeps no pending filing for the submitter"
    );
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn skip_entry_clears_counts_and_records_or_defers() {
    // The six skip arms share one helper: clear the filing,
    // count the skip, push the outcome — and record it, which
    // persists the clear with the outcome save. Only the
    // down-forge arm defers persistence, explicitly.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let entry = queue.find("foo").unwrap().clone();
    let mut report = empty_report();
    // Persisted skip: the clear lands with the outcome save,
    // so a decision is recorded for it.
    dispatcher
        .skip_entry(
            &mut queue,
            &mut report,
            &entry,
            Skip {
                forge: ForgeKind::Obs.as_str(),
                instance: &entry.instance,
                outcome: "skipped",
                reason: "gate failed".to_string(),
                persist: true,
            },
        )
        .unwrap();
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a skipped entry keeps no pending filing for the submitter"
    );
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(queue.decisions().len(), 1);
    // Deferred skip: the same clear, count, and outcome — but
    // no decision, so no per-entry save ran.
    let mut testing = self::entry("bar", UpdateKind::Routine);
    testing.testing = true;
    testing.updated_at = "1".into();
    queue
        .add(testing.clone(), DedupChecks::none(), &live)
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    let state = crate::api::watch_test_cycle(queue, std::path::Path::new(&path));
    let mut queue = state.queue.lock().unwrap();
    let persisted = fs::read(&path).unwrap();
    assert!(
        state.read_published().unwrap().snapshot.entries[0]
            .pending_filing
            .is_some()
    );
    for skipped in [&entry, &testing] {
        dispatcher
            .skip_entry(
                &mut queue,
                &mut report,
                skipped,
                Skip {
                    forge: ForgeKind::Obs.as_str(),
                    instance: &skipped.instance,
                    outcome: "skipped",
                    reason: "forge down".to_string(),
                    persist: false,
                },
            )
            .unwrap();
        assert_eq!(
            state.read_published().unwrap().snapshot.entries,
            queue.entries()
        );
    }
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a deferred skip still drops the filing in memory"
    );
    let bar = queue.find("bar").unwrap();
    assert!(!bar.testing);
    assert_ne!(bar.updated_at, testing.updated_at);
    assert_eq!(fs::read(&path).unwrap(), persisted);
    assert_eq!(report.skipped, 3);
    assert_eq!(report.outcomes.len(), 3);
    assert_eq!(queue.decisions().len(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_unstamped_entry_runs_when_only_another_obs_instance_is_down() {
    // The empty-instance wildcard is narrowed to the filing
    // instance: an unstamped entry's OBS work runs on
    // the filing instance, so another instance down does not
    // skip it — its work runs on a healthy instance.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "staging".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_down_set(down)
        .with_filing_alias(Some("default".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(*gate_calls.lock().unwrap(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_stamped_entry_skips_when_the_filing_instance_is_down() {
    // A stamped entry checks its own instance first, then the
    // filing one: the gate's devel lookup always reads
    // the filing instance's client, so a down filing instance
    // skips the entry even when its own instance is up.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut stamped = entry("foo", UpdateKind::Routine);
    stamped.instance = "staging".to_string();
    queue.add(stamped, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "default".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_down_set(down)
        .with_filing_alias(Some("default".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(
        report.outcomes[0].reason,
        "skipped (forge down): obs on default is down"
    );
    assert_eq!(*gate_calls.lock().unwrap(), 0);
    assert!(queue.decisions().is_empty());
    assert_eq!(queue.find_for("foo", "staging").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dispatches_entry_when_the_forge_returns() {
    // The same entry with an empty down set dispatches: a
    // forge that returns is re-polled next cycle and its items
    // dispatch then.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let dispatcher =
        Dispatcher::new(&worker, &cfg, &dry, false, &gate).with_down_set(DownSet::default());
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(*gate_calls.lock().unwrap(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_down_set_matches_stamped_instance_exactly() {
    // A stamped instance matches only its own down entry: an
    // entry stamped for api.opensuse.org skips when that
    // instance is down.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut stamped = entry("foo", UpdateKind::Routine);
    stamped.instance = "api.opensuse.org".to_string();
    queue.add(stamped, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(false);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "api.opensuse.org".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate).with_down_set(down);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(
        report.outcomes[0].reason,
        "skipped (forge down): obs on api.opensuse.org is down"
    );
    assert_eq!(*gate_calls.lock().unwrap(), 0);
    assert!(queue.decisions().is_empty());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_down_set_other_instance_does_not_skip_stamped_entry() {
    // ...and dispatches when only another instance is down:
    // with no filing alias here, a down entry under another
    // label matches nothing — the entry's own instance is
    // the only lookup that can skip it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut stamped = entry("foo", UpdateKind::Routine);
    stamped.instance = "api.opensuse.org".to_string();
    queue.add(stamped, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let mut gateway = gateway_for_foo("1.9", false);
    // The entry is tagged "api.opensuse.org": the worker
    // resolves it through its own gateway view, so the
    // gateway carries a view for that tag (a fresh helper has
    // the same canned answers as the root).
    gateway.by_instance.insert(
        "api.opensuse.org".to_string(),
        gateway_for_foo("1.9", false),
    );
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "obs".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate).with_down_set(down);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(*gate_calls.lock().unwrap(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_gitea_routed_entry_when_maintenance_gitea_is_down() {
    // A Gitea-routed entry skips when the maintenance Gitea
    // instance is down: its worker reads the Gitea pool
    // through the maintenance client, so running it would fail
    // the pool read. The gate never runs.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut foo = leap_entry("foo");
    foo.target = Target::Leap {
        version: "16.0".to_string(),
    };
    queue.add(foo, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Gitea,
        instance: "gitea-pool".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_down_set(down)
        .with_maintenance_gitea_alias(Some("gitea-pool".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(
        report.outcomes[0].reason,
        "skipped (forge down): gitea is down"
    );
    assert_eq!(*gate_calls.lock().unwrap(), 0);
    assert!(queue.decisions().is_empty());
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dispatches_gitea_routed_entry_when_another_gitea_is_down() {
    // Only the maintenance instance matters: another Gitea
    // instance down does not skip the entry.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut foo = leap_entry("foo");
    foo.target = Target::Leap {
        version: "16.0".to_string(),
    };
    queue.add(foo, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Gitea,
        instance: "other".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_down_set(down)
        .with_maintenance_gitea_alias(Some("gitea-pool".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(*gate_calls.lock().unwrap(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dispatches_obs_routed_entry_when_gitea_is_down() {
    // The Gitea check applies to Gitea-routed entries only: an
    // OBS-routed entry runs when Gitea is down.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate_calls = Arc::new(Mutex::new(0usize));
    let gate = CountingGateSource {
        inner: allow_gate(),
        gate_calls: Arc::clone(&gate_calls),
        build_results_calls: Arc::new(Mutex::new(0)),
    };
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Gitea,
        instance: "gitea-pool".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate)
        .with_down_set(down)
        .with_maintenance_gitea_alias(Some("gitea-pool".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(*gate_calls.lock().unwrap(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_scan_rotates_past_the_cursor_across_runs() {
    // Concurrency 1 scans at most 2 entries per run. Without
    // rotation, a persistent head would occupy both slots every
    // run and the tail would never be scanned; with the cursor,
    // the second run resumes after the first run's last
    // evaluated entry — not after the batch tail, which the
    // batch-full break left unevaluated. No entry is skipped:
    // each run evaluates the next entry in order.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["a-pkg", "b-pkg", "c-pkg", "d-pkg", "e-pkg"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let dry = DryRun::new(true);
    let mut queue = Queue::open_for_mode(&path, &dry).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(1, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let first = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(first.outcomes[0].package, "a-pkg");
    // "b-pkg" was the batch tail but never evaluated (the batch
    // was full after "a-pkg"), so the cursor stays on "a-pkg".
    assert_eq!(queue.scan_cursor(), Some("a-pkg"));
    let second = dispatcher.dispatch(&mut queue, None).unwrap();
    // The second run resumes after "a-pkg": it evaluates
    // "b-pkg" first, not "c-pkg".
    assert_eq!(second.outcomes[0].package, "b-pkg");
    assert_eq!(queue.scan_cursor(), Some("b-pkg"));
    let third = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(third.outcomes[0].package, "c-pkg");
    assert_eq!(queue.scan_cursor(), Some("c-pkg"));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn abort_restores_the_cursor_to_the_entry_before_the_aborted_one() {
    // An abort (here: the gate rejecting the credentials on
    // "b-pkg") must not move the cursor past the entry it
    // aborted on: the entry recorded no outcome, so the next
    // run retries it instead of resuming after it and making
    // it wait a full cycle. The counterfactual is the batch-full
    // cursor above — an evaluated entry keeps the advanced
    // cursor, so "a-pkg" (planned this run) stays the cursor
    // and the next run starts at "b-pkg".
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["a-pkg", "b-pkg"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let dry = DryRun::new(true);
    let mut queue = Queue::open_for_mode(&path, &dry).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = AuthGateSource {
        inner: allow_gate(),
        fail_auth_for: "b-pkg".to_string(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    assert!(
        err.to_string().contains("authentication rejected"),
        "expected an auth abort, got: {err}"
    );
    // "a-pkg" was evaluated (its planned outcome recorded);
    // "b-pkg" recorded nothing, so the cursor is back on
    // "a-pkg" and the next run retries "b-pkg" first. (The
    // decisions are not asserted: in dry-run `record_decision`
    // is a no-op, so the ledger stays empty here.)
    assert_eq!(queue.scan_cursor(), Some("a-pkg"));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn excluded_security_work_does_not_consume_the_urgent_prefix() {
    let mut queue = Queue::open(&tmp_path()).unwrap();
    for (name, kind) in [
        ("excluded", UpdateKind::Security),
        ("eligible", UpdateKind::Security),
        ("routine-a", UpdateKind::Routine),
        ("routine-b", UpdateKind::Routine),
    ] {
        queue
            .add(entry(name, kind), DedupChecks::none(), &DryRun::new(false))
            .unwrap();
    }
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:alice", &dry);
    let mut cfg = config(1, Some(20));
    cfg.exclusions.push("excluded".into());
    let report = Dispatcher::new(&worker, &cfg, &dry, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.outcomes[0].package, "eligible");
}

#[test]
fn dispatch_security_first() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    // Routine first, security second — the dispatcher must still
    // take the security entry first (Queue::pending orders it).
    queue
        .add(
            entry("routine-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let sec = entry("sec-pkg", UpdateKind::Security).with_cves(vec!["CVE-2026-12345".to_string()]);
    queue.add(sec, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.planned, 2);
    // Security first.
    assert_eq!(report.outcomes[0].package, "sec-pkg");
    assert_eq!(report.outcomes[1].package, "routine-pkg");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A worker that records every package it runs, and skips
/// each one: the fix-work arm test's witness that the worker
/// never sees a Hotfix entry.
struct RecordingWorker {
    called: Mutex<Vec<String>>,
}

impl WorkerRunner for RecordingWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        self.called.lock().unwrap().push(entry.package.clone());
        WorkerOutcome::Skipped {
            reason: "test stub: no work".to_string(),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

/// A Hotfix entry as the fix-work router builds it: the record
/// starts un-attempted (attempt 0), named by the daemon — the
/// first dispatch rebuilds it to attempt 1 through `from_entry`.
fn fix_work_entry(package: &str) -> QueueEntry {
    let mut entry = self::entry(package, UpdateKind::Hotfix);
    entry.handoff = Some(HandoffRecord::new(
        HandoffKind::Llm,
        "fix",
        HandoffProgress::from_entry(&entry),
        Vec::new(),
        "fix the graded finding on obs:42",
        "verdict FIXABLE by ocr (contributor)",
        0,
        "daemon",
        None,
    ));
    entry
}

#[test]
fn dispatch_routes_fix_work_first_and_never_runs_the_worker_on_it() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    // Routine first, fix work second — the dispatcher must
    // still take the fix work first, and the worker must
    // never see it.
    queue
        .add(
            entry("routine-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(fix_work_entry("hotfix-pkg"), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.skipped, 1);
    // Fix work first.
    assert_eq!(report.outcomes[0].package, "hotfix-pkg");
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert_eq!(report.outcomes[1].package, "routine-pkg");
    assert_eq!(report.outcomes[1].outcome, "skipped");
    // The worker ran only for the Routine entry.
    assert_eq!(*worker.called.lock().unwrap(), vec!["routine-pkg"]);
    // The fix-work entry stays pending with its record, for
    // the next dispatch to route again.
    let entry = queue.find("hotfix-pkg").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff.is_some());
    assert_eq!(entry.handoff.as_ref().unwrap().step, "fix");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_routes_fix_work_for_both_instances_of_a_package() {
    // Two Hotfix entries for one package, from different
    // review instances, both route: the dispatcher's handoff
    // routing names the entry's instance, so the second entry
    // is not mistaken for the first.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut first = fix_work_entry("hotfix-pkg");
    first.instance = "github:example".to_string();
    queue.add(first, DedupChecks::none(), &live).unwrap();
    let mut second = fix_work_entry("hotfix-pkg");
    second.instance = "gitlab:example".to_string();
    queue.add(second, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 2);
    assert!(worker.called.lock().unwrap().is_empty());
    let entries: Vec<&QueueEntry> = queue
        .entries()
        .iter()
        .filter(|e| e.package == "hotfix-pkg")
        .collect();
    assert_eq!(entries.len(), 2);
    assert!(entries.iter().all(|e| e.status == "pending"));
    assert!(
        entries
            .iter()
            .all(|e| e.handoff.as_ref().unwrap().attempt == 1)
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_hotfix_entry_escalates_when_the_attempt_budget_is_spent() {
    // A Hotfix entry parks at attempt 1, then routes again at
    // attempt 2: past the one-re-spawn budget, so the second
    // routing escalates with the record instead of parking
    // forever. Unresolvable fix work must escalate, never park
    // in a loop.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(fix_work_entry("hotfix-pkg"), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    assert!(worker.called.lock().unwrap().is_empty());
    let entry = queue.find("hotfix-pkg").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.handoff.as_ref().unwrap().attempt, 1);
    queue.save(&live).unwrap();
    drop(queue);

    // The re-parked record routes again: the attempt advances
    // past the budget, so this run escalates.
    let mut queue = Queue::open(&path).unwrap();
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].package, "hotfix-pkg");
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(worker.called.lock().unwrap().is_empty());
    let entry = queue.find("hotfix-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff.is_some());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_escalates_a_hotfix_entry_without_a_handoff() {
    // A Hotfix entry without a handoff record is malformed
    // input: it escalates to a human (210-3) instead of
    // skipping every run while staying pending. The single
    // skip below is the Routine entry, whose worker stub
    // returns Skipped.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("hotfix-pkg", UpdateKind::Hotfix),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("routine-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes[0].package, "hotfix-pkg");
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0]
            .reason
            .contains("without a handoff record")
    );
    assert_eq!(*worker.called.lock().unwrap(), vec!["routine-pkg"]);
    let entry = queue.find("hotfix-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert_eq!(
        entry.escalation_reason.as_deref(),
        Some("hotfix entry without a handoff record: the fix work has no instruction to route")
    );
    assert!(entry.handoff.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_fix_work_while_an_outage_is_declared() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(fix_work_entry("hotfix-pkg"), DedupChecks::none(), &live)
        .unwrap();
    queue.declare_llm_outage(now_iso(), 1, &live);
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes[0].package, "hotfix-pkg");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(report.outcomes[0].reason.contains("outage"));
    assert!(worker.called.lock().unwrap().is_empty());
    // The fix work stays pending with its record, and the
    // outage stays declared: the skip is not a probe.
    let entry = queue.find("hotfix-pkg").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff.is_some());
    assert!(queue.llm_backend_outage().is_some());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_hotfix_routing_never_declares_an_outage() {
    // Three Hotfix entries routing in one run are three
    // ordinary fix-work tasks, not backend failures: the
    // router created their records, so they carry no failure
    // evidence and must never trip the outage detector. All
    // three park with their records, and no outage declares.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["a", "b", "c"] {
        queue
            .add(fix_work_entry(package), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    let worker = RecordingWorker {
        called: Mutex::new(Vec::new()),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 3);
    assert!(worker.called.lock().unwrap().is_empty());
    assert!(queue.llm_backend_outage().is_none());
    assert!(queue.llm_outage_packages().is_empty());
    let posted = client.posted();
    assert_eq!(
        posted
            .iter()
            .filter(|(_, body)| body.contains("LLM backend outage"))
            .count(),
        0,
        "posted was: {posted:?}"
    );
    for package in ["a", "b", "c"] {
        let found = queue.find(package).unwrap();
        assert_eq!(found.status, "pending");
        assert!(found.handoff.is_some());
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_respects_concurrency() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for pkg in ["a", "b", "c"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(2, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // Concurrency 2: only two of the three entries dispatched.
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.planned, 2);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reviewer_stage_counts_two_concurrency_slots() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for pkg in ["a", "b", "c"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // Concurrency 4 with a reviewer stage on: each entry counts
    // 2 slots, so the batch is 2, not 4.
    let cfg = Config {
        review_comment_stage: true,
        ..config(4, Some(20))
    };
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.planned, 2);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_concurrency_bounds_live_parked_workers_across_cycles() {
    // Concurrency bounds live workers, not one cycle's batch:
    // a parked spawn from an earlier cycle still holds its
    // slot, so concurrency 1 spawns once across three cycles.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for pkg in ["a", "b", "c"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let mut parked = 0;
    for _ in 0..3 {
        parked += dispatcher.dispatch(&mut queue, None).unwrap().parked;
    }
    assert_eq!(parked, 1);
    assert_eq!(
        queue
            .entries()
            .iter()
            .filter(|e| e.spawn_record.is_some())
            .count(),
        1
    );
}

#[test]
fn dispatch_live_parked_workers_count_reviewer_weight() {
    // A parked worker holds the reviewer-weighted slots it
    // was dispatched with: concurrency 4 with a reviewer
    // stage parks 2, and the next cycle parks none.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for pkg in ["a", "b", "c", "d"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = Config {
        review_comment_stage: true,
        ..config(4, None)
    };
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    assert_eq!(dispatcher.dispatch(&mut queue, None).unwrap().parked, 2);
    assert_eq!(dispatcher.dispatch(&mut queue, None).unwrap().parked, 0);
}

#[test]
fn dispatch_without_recovery_reports_only_final_progress() {
    // No stranded in_progress entry recovered: progress
    // reports once for the empty dispatch; the recovery
    // report must not add another.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let reports = Arc::new(Mutex::new(0usize));
    let reports_hook = Arc::clone(&reports);
    queue.on_progress = Some(Box::new(move |_queue, _progress| {
        *reports_hook.lock().unwrap() += 1;
    }));
    let cfg = config(2, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(*reports.lock().unwrap(), 1);
}

#[test]
fn dispatch_dry_run_leaves_terminal_residue_standing() {
    // Terminal-residue reconciliation runs live on the real
    // store only: a dry-run preview leaves the escalated
    // entry's spawn standing instead of resolving it.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.status = "escalated".to_string();
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let dry = DryRun::new(true);
    // A preview must not stop the possible orphan either:
    // reconciliation resolving it would call stop_spawn.
    struct CountingStopWorker(Arc<Mutex<usize>>);
    impl WorkerRunner for CountingStopWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("no fresh dispatch in this preview");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            *self.0.lock().unwrap() += 1;
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let stops = Arc::new(Mutex::new(0usize));
    let worker = CountingStopWorker(Arc::clone(&stops));
    let cfg = config(2, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.escalated, 0, "{:?}", report.outcomes);
    assert_eq!(
        *stops.lock().unwrap(),
        0,
        "dry-run stopped terminal residue"
    );
    assert!(
        queue.find("held").unwrap().spawn_record.is_some(),
        "dry-run reconciled terminal residue"
    );
}

#[test]
fn dispatch_dry_run_guard_residue_is_ordinary_preview_candidate() {
    // The guard arm runs live on the real store only: in a
    // dry-run preview a pending spawn residue gets no guard
    // evaluation beside the batch.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    for pkg in ["a", "b", "c"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // Concurrency 1 is already held by the residue worker,
    // so the preview batch is empty: no guard evaluation
    // rides beside it in dry-run.
    let cfg = config(1, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0, "{:?}", report.outcomes);
    assert!(
        report.outcomes.is_empty(),
        "dry-run guard-evaluated residue: {:?}",
        report.outcomes
    );
    assert_eq!(queue.find("held").unwrap().status, "pending");
}

#[test]
fn dispatch_parked_worker_batch_divides_by_reviewer_weight() {
    // One unresolved worker beside fresh capacity: the fresh
    // batch is what remains of concurrency after the parked
    // worker's reviewer-weighted slots, divided by the same
    // weight. Concurrency 6, one parked worker at weight 2:
    // (6 - 2) / 2 = 2 fresh parks, not the whole tail.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    for pkg in ["a", "b", "c", "d"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = Config {
        review_comment_stage: true,
        ..config(6, None)
    };
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 2, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
}

#[test]
fn each_reviewer_stage_alone_counts_two_concurrency_slots() {
    // Any one reviewer stage on its own doubles the slot
    // weight: concurrency 4 dispatches 2 of 3, whichever
    // stage is enabled.
    for stage in ["comment", "request-changes", "accept"] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        for pkg in ["a", "b", "c"] {
            queue
                .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
                .unwrap();
        }
        queue.save(&live).unwrap();
        drop(queue);
        let mut queue = Queue::open(&path).unwrap();
        let dry = DryRun::new(true);
        let gateway = gateway_for_foo("1.9", false);
        let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut cfg = config(4, Some(20));
        match stage {
            "comment" => cfg.review_comment_stage = true,
            "request-changes" => cfg.review_request_changes_stage = true,
            _ => cfg.review_accept_stage = true,
        }
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(report.dispatched, 2, "{stage}");
        assert_eq!(report.planned, 2, "{stage}");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn dispatch_terminal_spawn_holds_a_concurrency_slot_until_resolved() {
    // An escalated entry with an unfinished spawn is an
    // unresolved worker: while resolution cannot confirm
    // it stopped, it holds its concurrency slot, so
    // dispatch never runs a second worker beside it.
    // Confirmed resolution clears it (see
    // dispatch_terminal_residue_reconciles_and_frees_slot).
    struct UnconfirmedWorker;
    impl WorkerRunner for UnconfirmedWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("no fresh dispatch beside unconfirmed terminal residue");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            false
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.status = "escalated".to_string();
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&UnconfirmedWorker, &cfg, &live, false, &gate);
    assert_eq!(dispatcher.dispatch(&mut queue, None).unwrap().parked, 0);
    assert!(queue.find("a").unwrap().spawn_record.is_none());
    assert!(
        queue.find("held").unwrap().spawn_record.is_some(),
        "unconfirmed terminal spawn cleared"
    );
}

#[test]
fn dispatch_cancelling_residue_does_not_starve_actionable_guard() {
    // Urgent cancelling residue evaluates every pass and
    // is skipped for cancellation; it must not consume
    // the one guard evaluation, or the Routine actionable
    // residue behind it never reaches the guard (urgent
    // entries do not rotate through the Routine cursor).
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cancelling = entry("cancelling", UpdateKind::Security);
    cancelling.spawn_record = Some(SpawnRecord::new("run-a", "ca", "ca", "/srv/work/run-a"));
    cancelling.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-a".to_string(),
        generation: 0,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 1,
        kill: crate::queue::KillProgress::Unsent,
    });
    queue.add(cancelling, DedupChecks::none(), &live).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-b", "cb", "cb", "/srv/work/run-b"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 0, "guard granted fresh capacity");
    assert_eq!(
        report.escalated, 1,
        "actionable residue starved by cancelling residue: {:?}",
        report.outcomes
    );
    assert_eq!(queue.find("held").unwrap().status, "escalated");
    assert!(
        queue.find("cancelling").unwrap().spawn_record.is_some(),
        "cancelling residue touched"
    );
}

#[test]
fn dispatch_two_guard_classes_keep_fresh_refill() {
    // Both guard classes present beside fresh capacity:
    // each class reserves its own evaluation, so neither
    // eats the fresh refill candidates. Concurrency 3,
    // two residue workers, one fresh slot: both fresh
    // refill candidates evaluate.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cancelling = entry("cancelling", UpdateKind::Routine);
    cancelling.spawn_record = Some(SpawnRecord::new("run-a", "ca", "ca", "/srv/work/run-a"));
    cancelling.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-a".to_string(),
        generation: 0,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: crate::queue::KillProgress::Unsent,
    });
    queue.add(cancelling, DedupChecks::none(), &live).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-b", "cb", "cb", "/srv/work/run-b"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    // First fresh refill candidate is lock-held: it
    // spends no slot, so the second must still dispatch.
    let mut locked = entry("a", UpdateKind::Routine);
    locked.lock = Some(crate::queue::ItemLock::new("worker", now_unix()));
    queue.add(locked, DedupChecks::none(), &live).unwrap();
    queue
        .add(entry("b", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(3, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 1, "{:?}", report.outcomes);
    assert_eq!(report.escalated, 1, "{:?}", report.outcomes);
    assert!(
        queue.find("b").unwrap().spawn_record.is_some(),
        "second fresh refill candidate bound-skipped by guard classes: {:?}",
        report.outcomes
    );
}

#[test]
fn dispatch_guard_residue_does_not_fill_urgent_head() {
    // Cancelling guard residue in the urgent head must
    // not spend the urgent cap: the urgent fresh entry
    // behind it evaluates in the head and dispatches
    // ahead of Routine refill, every pass — the
    // cancelling class never progresses, so a head slot
    // it fills is a slot urgent fresh starves behind
    // while Routine supply lasts.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cancelling = entry("cancelling", UpdateKind::Security);
    cancelling.spawn_record = Some(SpawnRecord::new("run-a", "ca", "ca", "/srv/work/run-a"));
    cancelling.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-a".to_string(),
        generation: 0,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: crate::queue::KillProgress::Unsent,
    });
    queue.add(cancelling, DedupChecks::none(), &live).unwrap();
    queue
        .add(
            entry("urgent", UpdateKind::Security),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    for pkg in ["r1", "r2"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(2, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 1, "{:?}", report.outcomes);
    assert!(
        queue.find("urgent").unwrap().spawn_record.is_some(),
        "urgent fresh starved behind cancelling guard head: {:?}",
        report.outcomes
    );
    assert!(queue.find("r1").unwrap().spawn_record.is_none());
}

#[test]
fn dispatch_terminal_residue_reconciles_and_frees_slot() {
    // Terminal residue (escalated spawn + distinct orphan)
    // reconciles through the orphan authority before batch
    // sizing: confirmed resolution clears the records, the
    // escalation stands, and the freed slot dispatches
    // fresh work at concurrency 1.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.status = "escalated".to_string();
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    held.dispatch_orphans = vec![crate::queue::DispatchIntent::new("run-1", "1000")];
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    let held = queue.find("held").unwrap();
    assert_eq!(held.status, "escalated", "reconciliation moved the entry");
    assert!(held.spawn_record.is_none(), "terminal spawn not reconciled");
    assert!(
        !held.has_dispatch_intent(),
        "terminal orphan not reconciled"
    );
    assert_eq!(
        report.parked, 1,
        "reconciled slot did not free fresh dispatch"
    );
}

#[test]
fn dispatch_terminal_finished_spawn_beside_distinct_orphan_reconciles_orphan_only() {
    // A finished spawn is filing evidence and stands, but
    // a distinct orphan beside it is still a possible
    // worker: terminal reconciliation resolves the orphan
    // and leaves the finished spawn (and a finished-only
    // entry) untouched, freeing the orphan slot for fresh
    // work at concurrency 1.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.status = "escalated".to_string();
    let mut spawn = SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0");
    spawn.finished = true;
    held.spawn_record = Some(spawn);
    held.dispatch_orphans = vec![crate::queue::DispatchIntent::new("run-1", "1000")];
    queue.add(held, DedupChecks::none(), &live).unwrap();
    let mut done = entry("done", UpdateKind::Routine);
    done.status = "done".to_string();
    let mut spawn = SpawnRecord::new("run-2", "c2", "c2", "/srv/work/run-2");
    spawn.finished = true;
    done.spawn_record = Some(spawn);
    done.dispatch_intent = Some(crate::queue::DispatchIntent::new("run-2", "1000"));
    queue.add(done, DedupChecks::none(), &live).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    let held = queue.find("held").unwrap();
    assert_eq!(held.status, "escalated");
    assert!(
        held.spawn_record
            .as_ref()
            .is_some_and(|spawn| spawn.finished),
        "finished spawn cleared beside its distinct orphan"
    );
    assert!(
        !held.has_dispatch_intent(),
        "distinct orphan beside finished spawn not reconciled"
    );
    let done = queue.find("done").unwrap();
    assert!(done.spawn_record.is_some(), "finished-only spawn touched");
    assert!(
        done.has_dispatch_intent(),
        "finished-only matching intent touched"
    );
    assert_eq!(report.parked, 1, "orphan slot did not free fresh dispatch");
}

#[test]
fn dispatch_live_parked_counts_every_worker_and_pending_residue() {
    // Multiple unresolved workers on one entry each hold a
    // slot against fresh capacity, and the guard evaluation
    // beside them is not a dispatch slot: concurrency 2
    // beside three residue workers parks nothing fresh and
    // escalates the residue through the guard.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    held.dispatch_intent = Some(crate::queue::DispatchIntent::new("run-1", "1000"));
    held.dispatch_orphans = vec![crate::queue::DispatchIntent::new("run-2", "1000")];
    queue.add(held, DedupChecks::none(), &live).unwrap();
    for pkg in ["a", "b", "c"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(2, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(
        report.parked, 0,
        "pending residue workers uncounted: parked {}",
        report.parked
    );
    assert_eq!(report.escalated, 1, "residue never reached the guard");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
    // A non-pending entry's spawn plus two orphans is
    // three workers: while resolution cannot confirm
    // them stopped, at concurrency 2 nothing fresh parks.
    struct UnconfirmedWorker;
    impl WorkerRunner for UnconfirmedWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("no fresh dispatch beside unconfirmed terminal residue");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            false
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.status = "escalated".to_string();
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    held.dispatch_intent = Some(crate::queue::DispatchIntent::new("run-1", "1000"));
    held.dispatch_orphans = vec![crate::queue::DispatchIntent::new("run-2", "1000")];
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let dispatcher = Dispatcher::new(&UnconfirmedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 0, "three workers on one entry counted once");
}

#[test]
fn dispatch_pending_residue_counts_against_fresh_capacity_in_scan_order() {
    // The guard slot is not fresh capacity: concurrency 2
    // beside one unfinished pending spawn leaves one fresh
    // slot, however many fresh entries scan ahead of the
    // residue, and the residue still reaches the guard.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for pkg in ["a", "b"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(2, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 1, "residue slot spent on fresh work");
    assert!(queue.find("a").unwrap().spawn_record.is_some());
    assert!(queue.find("b").unwrap().spawn_record.is_none());
    assert_eq!(report.escalated, 1, "residue never reached the guard");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
}

#[test]
fn dispatch_guard_evaluation_keeps_cursor_before_skipped_fresh() {
    // Fresh A, fresh B, residue, one fresh slot: A
    // dispatches, B is skipped at the dispatch limit,
    // and the guard candidate behind B still evaluates.
    // The guard evaluation must not overwrite the scan
    // cursor: the next cycle resumes after A and
    // evaluates B first, not after the residue.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for pkg in ["a", "b"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    // Concurrency 2 beside the residue worker leaves one
    // fresh slot.
    let cfg = config(2, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 1, "residue slot spent on fresh work");
    assert!(queue.find("a").unwrap().spawn_record.is_some());
    assert!(queue.find("b").unwrap().spawn_record.is_none());
    assert_eq!(report.escalated, 1, "residue never reached the guard");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
    assert_eq!(
        queue.scan_cursor(),
        Some("a"),
        "guard evaluation moved the cursor past the skipped fresh entry"
    );
}

#[test]
fn dispatch_budget_abort_keeps_cursor_before_fresh_beside_guard() {
    // Pinned mid-month: on the last day one unit past the
    // day allowance is past the month cap, so the abort
    // would read as exhaustion, not throttling.
    let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 15));
    // Fresh A ahead of the residue, throttled budget: A
    // aborts at the budget check with no outcome recorded,
    // and the guard candidate behind it still evaluates.
    // The guard evaluation must not overwrite the cursor
    // restore: the next cycle resumes before A, not after
    // the residue, so A does not wait a full rotation for
    // a bound it never spent.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    // One unit past the day allowance throttles the first
    // budget check; the month cap stays wide.
    let probe = observer_in(dir.path(), 1_000_000, u64::MAX / 2, 0, 0);
    let allowance = probe.daily_allowance_tokens().unwrap();
    drop(probe);
    let mut observer = observer_in(dir.path(), 1_000_000, u64::MAX / 2, allowance + 1, 0);
    let cfg = config(2, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    assert_eq!(report.parked, 0, "throttled fresh work dispatched");
    assert_eq!(queue.find("a").unwrap().status, "pending");
    assert!(queue.find("a").unwrap().spawn_record.is_none());
    assert_eq!(report.escalated, 1, "residue never reached the guard");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
    assert_eq!(
        queue.scan_cursor(),
        None,
        "guard evaluation moved the cursor past the budget-aborted fresh entry"
    );
}

#[test]
fn dispatch_urgent_guard_keeps_routine_prefix_progress_across_scans() {
    // A cancelling Security residue evaluates in the
    // urgent head every cycle and skips; beside it a
    // scope-rejected Routine prefix fills the evaluated
    // bound (concurrency 2 beside the residue worker:
    // batch 1, max_evaluated 24; the urgent evaluation
    // plus 23 rejected Routine entries spend it). The
    // cursor is Routine rotation state: the urgent guard
    // evaluation must not overwrite it, and the rejected
    // prefix progress must save, so the next scan resumes
    // after the prefix and reaches the Routine tail
    // instead of resetting rotation to the head forever.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cfg = config(2, None);
    for i in 1..=24 {
        let pkg = format!("x{i}");
        cfg.exclusions.push(pkg.clone());
        queue
            .add(entry(&pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue
        .add(
            entry("tail", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let mut held = entry("held", UpdateKind::Security);
    held.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-0".to_string(),
        generation: 999,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: crate::queue::KillProgress::Unsent,
    });
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let first = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(first.parked, 0, "excluded work dispatched");
    assert_eq!(queue.find("held").unwrap().status, "pending");
    assert!(queue.find("tail").unwrap().spawn_record.is_none());
    assert_eq!(
        queue.scan_cursor(),
        Some("x23"),
        "urgent guard evaluation discarded the Routine prefix progress"
    );
    let second = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(
        second.parked, 1,
        "Routine tail starved behind the rejected prefix"
    );
    assert!(queue.find("tail").unwrap().spawn_record.is_some());
}

#[test]
fn dispatch_guard_behind_classification_skipped_fresh_keeps_cursor_on_prefix() {
    // Gated a, b fill the refill bound (concurrency 2
    // beside the residue worker: batch 1, fresh
    // candidates 2), fresh c is classification-skipped
    // unevaluated, and the cancelling Routine residue
    // behind c evaluates through the guard. The guard
    // evaluation must not jump the cursor over c: the
    // cursor stays on the evaluated prefix end b, so the
    // next scan rotates c in instead of re-gating a, b
    // and the residue with c unattempted forever.
    struct StopFreshGate;
    impl GateSource for StopFreshGate {
        fn gate_input(
            &self,
            _queue: &Queue,
            package: &str,
            _entry: &QueueEntry,
        ) -> Result<GateInput, GateError> {
            if package == "held" {
                Ok(proceed_input(package))
            } else {
                Ok(GateInput {
                    outgoing: vec!["obs:1".to_string()],
                    ..proceed_input(package)
                })
            }
        }

        fn build_results(&self, _entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
            Ok((empty_results(), "foo".to_string()))
        }
    }
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for pkg in ["a", "b", "c"] {
        queue
            .add(entry(pkg, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    let mut held = entry("held", UpdateKind::Routine);
    held.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-0".to_string(),
        generation: 999,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: crate::queue::KillProgress::Unsent,
    });
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(2, None);
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &StopFreshGate);
    let first = dispatcher.dispatch(&mut queue, None).unwrap();
    let packages = |report: &DispatchReport| {
        report
            .outcomes
            .iter()
            .map(|outcome| outcome.package.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(packages(&first), vec!["a", "b", "held"]);
    assert_eq!(queue.find("c").unwrap().attempts, 0);
    assert_eq!(
        queue.scan_cursor(),
        Some("b"),
        "guard evaluation jumped the cursor over the skipped fresh entry"
    );
    // The next scan resumes after b and evaluates c; the
    // rotation then walks on through b and the residue.
    let second = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(packages(&second), vec!["c", "held", "a"]);
    assert_eq!(queue.scan_cursor(), Some("a"));
    let third = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(packages(&third), vec!["b", "c", "held"]);
    assert_eq!(queue.scan_cursor(), Some("held"));
}

#[test]
fn dispatch_guard_behind_bound_walked_routine_keeps_cursor_before_gap() {
    // 24 scope-rejected Security entries spend the whole
    // evaluated bound (concurrency 2 beside the residue
    // worker: batch 1, max_evaluated 24), Routine r1 is
    // walked past unevaluated, and the cancelling Routine
    // residue behind it evaluates beside the bound. No
    // Routine prefix evaluated, so the completed-scan
    // save has no prefix end to reset to: the guard
    // evaluation itself must not advance the cursor over
    // r1.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cfg = config(2, None);
    for i in 1..=24 {
        let pkg = format!("s{i}");
        cfg.exclusions.push(pkg.clone());
        queue
            .add(
                entry(&pkg, UpdateKind::Security),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue
        .add(entry("r1", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-0".to_string(),
        generation: 999,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: crate::queue::KillProgress::Unsent,
    });
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].package, "held");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(queue.find("r1").unwrap().attempts, 0);
    assert_eq!(queue.find("r1").unwrap().status, "pending");
    assert_eq!(
        queue.scan_cursor(),
        None,
        "guard evaluation jumped the cursor over the bound-walked Routine entry"
    );
    // The guard lock attempts held, so attempted-first
    // ordering puts held ahead of r1 next scan: held is
    // then the evaluated prefix end, and a cursor on
    // held resumes at r1 in the rotated order. The scan
    // after that walks r1 past the spent bound ahead of
    // held again and the cursor stands on held, before
    // r1 in rotation, instead of jumping it.
    for _ in 0..2 {
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].package, "held");
        assert_eq!(queue.find("r1").unwrap().attempts, 0);
        assert_eq!(queue.scan_cursor(), Some("held"));
    }
}

#[test]
fn dispatch_guard_evaluates_residue_when_no_fresh_slots_free() {
    // A full batch still evaluates one residue entry
    // guard-only: concurrency 1 beside one unfinished
    // pending spawn dispatches nothing fresh, and the
    // residue escalates instead of starving at the bound.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 0, "fresh work dispatched at the bound");
    assert!(queue.find("a").unwrap().spawn_record.is_none());
    assert_eq!(report.escalated, 1, "residue starved at the bound");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
    // Reviewer weight: concurrency 2 with a reviewer stage
    // is one weighted slot, held by the residue worker.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = Config {
        review_comment_stage: true,
        ..config(2, None)
    };
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 0, "weighted residue slot spent fresh");
    assert!(queue.find("a").unwrap().spawn_record.is_none());
    assert_eq!(report.escalated, 1, "weighted residue starved");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
}

#[test]
fn dispatch_guard_reaches_residue_behind_urgent_prefix() {
    // Batch 0 beside the residue worker: the eight urgent
    // fresh entries ahead of the Routine residue are
    // classification-rejected (no fresh capacity, no scope
    // read), so they must not spend the evaluated bound
    // (max_scanned 1 x 8) and starve the guard evaluation
    // behind them.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for pkg in ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"] {
        queue
            .add(entry(pkg, UpdateKind::Security), DedupChecks::none(), &live)
            .unwrap();
    }
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 0, "fresh work dispatched at the bound");
    for pkg in ["s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8"] {
        assert!(queue.find(pkg).unwrap().spawn_record.is_none());
    }
    assert_eq!(report.escalated, 1, "residue starved behind urgent prefix");
    assert_eq!(queue.find("held").unwrap().status, "escalated");
}

#[test]
fn dispatch_guard_reaches_residue_behind_scope_rejected_urgent_prefix() {
    // Concurrency 2 beside the residue worker: batch 1,
    // fresh candidates 2, max_evaluated 24. The 24
    // excluded Security entries ahead of the Routine
    // residue each pay a scope evaluation, so they spend
    // the whole evaluated bound; the one guard candidate
    // evaluates beside that bound and escalates instead
    // of starving behind the scope-rejected prefix.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cfg = config(2, None);
    for i in 1..=24 {
        let pkg = format!("s{i}");
        cfg.exclusions.push(pkg.clone());
        queue
            .add(
                entry(&pkg, UpdateKind::Security),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    let mut held = entry("held", UpdateKind::Routine);
    held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
    queue.add(held, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.parked, 0, "excluded work dispatched");
    assert_eq!(
        report.escalated, 1,
        "residue starved behind excluded prefix"
    );
    assert_eq!(queue.find("held").unwrap().status, "escalated");
}

#[test]
fn dispatch_guard_beside_bounds_covers_starvation_shapes() {
    // The beside guard evaluation covers every scan
    // shape that spends a bound ahead of the residue: a
    // scope-rejected Routine prefix, a Security residue
    // behind a scope-rejected urgent prefix, and a
    // scope-rejected residue ahead of the residue that
    // resolves.
    let live = DryRun::new(false);
    let gate = allow_gate();
    // (prefix kind, residue kind, concurrency, excluded
    // residue ahead of the resolving residue)
    for (prefix, residue, concurrency, excluded_ahead) in [
        (UpdateKind::Routine, UpdateKind::Routine, 2, false),
        (UpdateKind::Security, UpdateKind::Security, 2, false),
        (UpdateKind::Security, UpdateKind::Routine, 3, true),
    ] {
        let dir = observer_dir();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let mut cfg = config(concurrency, None);
        for i in 1..=24 {
            let pkg = format!("x{i}");
            cfg.exclusions.push(pkg.clone());
            queue
                .add(entry(&pkg, prefix), DedupChecks::none(), &live)
                .unwrap();
        }
        if excluded_ahead {
            cfg.exclusions.push("held1".into());
            let mut held1 = entry("held1", UpdateKind::Routine);
            held1.spawn_record = Some(SpawnRecord::new("run-1", "c1", "c1", "/srv/work/run-1"));
            queue.add(held1, DedupChecks::none(), &live).unwrap();
        }
        let mut held = entry("held", residue);
        held.spawn_record = Some(SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0"));
        queue.add(held, DedupChecks::none(), &live).unwrap();
        queue.save(&live).unwrap();
        drop(queue);
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(report.parked, 0, "excluded work dispatched");
        assert_eq!(
            report.escalated, 1,
            "residue starved: {prefix:?}/{residue:?}"
        );
        assert_eq!(queue.find("held").unwrap().status, "escalated");
        if excluded_ahead {
            assert_eq!(queue.find("held1").unwrap().status, "pending");
        }
    }
}

#[test]
fn dispatch_finished_cap_park_does_not_hold_a_concurrency_slot() {
    // A ReadyToFile worker cap-stopped at the daily SR cap
    // is proven finished awaiting filing: its spawn stays
    // as evidence, but at concurrency 1 it must not starve
    // unrelated pending work.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut capped = entry("capped", UpdateKind::Routine);
    capped.status = "in_progress".to_string();
    let mut spawn = SpawnRecord::new("run-0", "c0", "c0", "/srv/work/run-0");
    spawn.finished = true;
    capped.spawn_record = Some(spawn);
    queue.add(capped, DedupChecks::none(), &live).unwrap();
    queue
        .add(entry("a", UpdateKind::Routine), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    assert_eq!(dispatcher.dispatch(&mut queue, None).unwrap().parked, 1);
    assert!(queue.find("a").unwrap().spawn_record.is_some());
    assert!(
        queue
            .find("capped")
            .unwrap()
            .spawn_record
            .as_ref()
            .is_some_and(|s| s.finished),
        "cap park keeps its finished spawn evidence"
    );
}

#[test]
fn dispatch_records_decisions_for_escalated_entries() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    pin_changelog(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks both with handoff records: the LLM
    // re-spawn takes them, so no escalation is recorded yet.
    assert_eq!(report.stuck, 2);
    assert_eq!(report.escalated, 0);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so the cap is spent
    // and both escalate. The dispatcher files nothing, and the
    // cap is not consumed here — nothing files. Each escalation
    // records an escalated decision with no landed id yet.
    assert_eq!(report.filed, 0);
    assert_eq!(report.dispatched, 2);
    let decisions = queue.decisions();
    assert_eq!(decisions.len(), 4);
    assert_eq!(decisions[0].package, "foo");
    assert_eq!(decisions[0].decision, "stuck");
    assert_eq!(decisions[1].package, "bar");
    assert_eq!(decisions[1].decision, "stuck");
    assert_eq!(decisions[2].package, "foo");
    assert_eq!(decisions[2].decision, "escalated");
    assert_eq!(decisions[2].landed_id, None);
    assert!(!decisions[2].at.is_empty());
    assert_eq!(decisions[3].package, "bar");
    assert_eq!(decisions[3].decision, "escalated");
    assert_eq!(decisions[3].landed_id, None);
    // The ledger survives a save/load roundtrip.
    queue.save(&live).unwrap();
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    assert_eq!(queue.decisions().len(), 4);
    assert_eq!(queue.decisions()[0].package, "foo");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_stop_skips_worker_and_records_gated() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: GateInput {
            outgoing: vec!["obs:1".to_string()],
            ..proceed_input("foo")
        },
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "gated");
    assert!(report.outcomes[0].reason.contains("STOP"));
    assert!(report.outcomes[0].reason.contains("obs:1"));
    // A gated entry takes no lock and changes no queue state.
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A pending filing for `package`: a submit filing recorded by
/// the worker in an earlier cycle, with a dummy tree.
fn pending_filing(package: &str) -> PendingFiling {
    PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:scarabeus_iv:branches:devel:languages:python".to_string(),
        source_packages: vec![package.to_string()],
        target_project: "devel:languages:python".to_string(),
        target_releaseproject: None,
        description: format!("Update {package} to 2.0"),
        changes_entry: "- Update to 2.0".to_string(),
        cves: Vec::new(),
        tree: "0".repeat(64),
        identity: Default::default(),
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

#[test]
fn gated_entry_drops_its_pending_filing() {
    // A gated entry's pending filing was recorded under legs
    // that just failed: the submitter re-checks
    // tree/open-SR/cap/backoff and the stranded/landed legs,
    // never the build leg, so the filing must not reach it —
    // the worker rebuilds it next cycle if the gate passes
    // then.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Live mode: the filing drops only on a live run — in
    // dry-run the guard keeps it (see
    // `clear_pending_filing_respects_dry_run`).
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: GateInput {
            outgoing: vec!["obs:1".to_string()],
            ..proceed_input("foo")
        },
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "gated");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a gated entry keeps no pending filing for the submitter"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn waiting_entry_drops_its_pending_filing() {
    // A waiting entry's pending filing was recorded before the
    // build judge stopped it: the submitter never re-checks the
    // build leg, so the filing must not reach it — the worker
    // rebuilds it next cycle if the build goes green then.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Live mode: the filing drops only on a live run — in
    // dry-run the guard keeps it (see
    // `clear_pending_filing_respects_dry_run`).
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: results_for("foo", "scheduled"),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "waiting");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a waiting entry keeps no pending filing for the submitter"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn waiting_skip_preserves_pending_filing_beside_action_intent() {
    // Every skip arm shares the preserve rule: beside an
    // unresolved action intent the pending filing is
    // reconciliation evidence and stands for the
    // submitter, not only on the landed-stop arm.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue
        .lock_entry_for("foo", "", "worker-1", crate::queue::now_unix(), &live)
        .unwrap();
    queue
        .record_action_intent("foo", "filed sr 1400001", &live)
        .unwrap();
    queue.unlock_entry_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: results_for("foo", "scheduled"),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes[0].outcome, "waiting");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_some(),
        "skip cleared the filing beside an unresolved action intent"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_read_error_entry_drops_its_pending_filing() {
    // A gate-read error skips the entry without running the
    // worker: the pending filing was recorded under a leg that
    // just failed to read, and the submitter never re-checks
    // the gate leg — so the filing must not reach it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Live mode: the filing drops only on a live run — in
    // dry-run the guard keeps it (see
    // `clear_pending_filing_respects_dry_run`).
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: Some("foo".to_string()),
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a gate-read-error entry keeps no pending filing for the submitter"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn build_read_error_entry_drops_its_pending_filing() {
    // A build-read error skips the entry without running the
    // worker: the pending filing was recorded before a leg the
    // submitter never re-checks, so the filing must not reach
    // it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Live mode: the filing drops only on a live run — in
    // dry-run the guard keeps it (see
    // `clear_pending_filing_respects_dry_run`).
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FailingBuildResultsGateSource {
        inner: allow_gate(),
        kind: ErrorKind::NetworkError,
        error: "transport error".to_string(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a build-read-error entry keeps no pending filing for the submitter"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn lock_held_entry_drops_its_pending_filing() {
    // A concurrent run owns the entry: the dispatcher skips it
    // without running the worker, and the pending filing it
    // carries predates the owner run — the owner records its
    // own filing when its worker finishes, and recording
    // clears the lock, so a filing on a locked entry is stale
    // and must not reach the submitter while the owner may
    // file it too.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    // A concurrent run owns foo: its lock is fresh, so the
    // reclaim at dispatch start leaves it alone.
    queue
        .lock_entry("foo", "other-daemon", now_unix(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Live, not dry-run: lock_entry dry on the live store
    // returns Ok without checking contention, so the lock
    // arm never fires under DryRun::new(true) on this store
    // — the entry would dispatch.
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "a lock-held entry keeps no pending filing for the submitter"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_incoming_records_gated() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: GateInput {
            contributor_incoming: vec!["obs:2".to_string()],
            ..proceed_input("foo")
        },
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.outcomes[0].outcome, "gated");
    assert!(report.outcomes[0].reason.contains("INCOMING"));
    assert!(report.outcomes[0].reason.contains("obs:2"));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_check_failed_skips_the_package() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: GateInput {
            devel_scmsync: None,
            ..proceed_input("foo")
        },
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    // CheckFailed is a "gated" outcome for this package, not a
    // run failure: the gate could not read foo's inputs, so foo
    // waits for the next run — one unreadable package must not
    // abort the whole batch.
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "gated");
    assert!(report.outcomes[0].reason.contains("CHECK-FAILED"));
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_error_skips_the_package_and_later_packages_still_run() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: Some("foo".to_string()),
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // A gate that errors skips this package, never the batch:
    // foo's unreadable input records "skipped" and bar still
    // runs — and parks stuck on its own unproven gate.
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.stuck, 1);
    assert_eq!(report.outcomes[1].outcome, "stuck");
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so bar escalates.
    assert_eq!(report.filed, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(report.outcomes[1].package, "bar");
    assert_eq!(report.outcomes[1].outcome, "escalated");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert_eq!(queue.find("bar").unwrap().status, "escalated");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn gate_auth_failure_aborts_the_run() {
    // Rotated credentials must abort the run loudly, never
    // gate/skip every package with a green exit: the gate
    // runs first, so a per-package skip here would file
    // nothing and report success while the worker's
    // AuthRejected arm never fires. The counterfactual is the
    // usage-error test above — a usage error skips foo and
    // files bar in the same run.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["foo", "bar"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = AuthGateSource {
        inner: allow_gate(),
        fail_auth_for: "foo".to_string(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    assert!(
        err.to_string().contains("authentication rejected"),
        "an auth failure must abort loudly, got: {err}"
    );
    // Nothing filed: the abort happened on the first entry,
    // so bar was never evaluated — and foo stays pending for
    // the next run, once the credentials are fixed.
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    assert!(queue.decisions().is_empty());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn build_results_auth_failure_aborts_the_run() {
    // The bounded wait's build read rejects the credentials:
    // a run-level failure, not a per-package skip — skipping
    // here would wait/skip every package with a green exit.
    // The counterfactual is the network-error test below,
    // which records a "skipped" outcome and continues.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FailingBuildResultsGateSource {
        inner: allow_gate(),
        kind: ErrorKind::AuthFailed,
        error: "unauthorized".to_string(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    assert!(
        err.to_string().contains("authentication rejected"),
        "an auth failure must abort loudly, got: {err}"
    );
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn landed_gate_lock_and_intent_matrix() {
    // Retire refuses over a live lock or an unreconciled
    // intent. Both together: the lock wins — escalating
    // would clear the lock, pending filing and intent while
    // the submitter may be posting. Intent only escalates
    // (intent retained); lock only gates with filing intact.
    for (lock, intent, outcome) in [
        (true, true, "gated"),
        (false, true, "escalated"),
        (true, false, "gated"),
    ] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .record_pending_filing("foo", pending_filing("foo"), &live)
            .unwrap();
        if lock || intent {
            queue
                .lock_entry("foo", "submitter", now_unix(), &live)
                .unwrap();
        }
        if intent {
            queue
                .record_action_intent("foo", "file SR for foo", &live)
                .unwrap();
        }
        if !lock {
            queue.unlock_entry("foo", &live).unwrap();
        }
        queue.save(&live).unwrap();
        drop(queue);
        let mut queue = Queue::open(&path).unwrap();
        let gateway = gateway_for_foo("1.9", false);
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
        let gate = FakeGateSource {
            input: GateInput {
                landed: true,
                ..proceed_input("foo")
            },
            results: empty_results(),
            results_package: "foo".to_string(),
            fail_gate_for: None,
            stop_for: None,
        };
        let report = Dispatcher::new(&worker, &config(4, Some(20)), &live, false, &gate)
            .dispatch(&mut queue, None)
            .unwrap();
        assert_eq!(report.outcomes.len(), 1, "lock={lock} intent={intent}");
        assert_eq!(
            report.outcomes[0].outcome, outcome,
            "lock={lock} intent={intent}"
        );
        let found = queue.find("foo").unwrap();
        if lock {
            assert!(found.lock.is_some(), "live lock stands");
            assert!(found.pending_filing.is_some(), "pending filing stands");
            assert_eq!(found.status, "pending");
        }
        if intent {
            assert_eq!(found.action_intent.as_deref(), Some("file SR for foo"));
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn landed_gate_dry_run_previews_retirement() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let gate = FakeGateSource {
        input: GateInput {
            landed: true,
            ..proceed_input("foo")
        },
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let report = Dispatcher::new(&worker, &config(4, Some(20)), &dry, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.outcomes[0].outcome, "landed");
    assert!(
        dry.plan()
            .iter()
            .any(|line| line.contains("retire landed entry for foo")),
        "dry-run previews the retirement: {:?}",
        dry.plan()
    );
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    // With an unreconciled intent the dry-run mirrors the
    // live escalation instead of previewing a retirement.
    queue
        .lock_entry("foo", "submitter", now_unix(), &live)
        .unwrap();
    queue
        .record_action_intent("foo", "file SR for foo", &live)
        .unwrap();
    queue.unlock_entry("foo", &live).unwrap();
    let dry = DryRun::new(true);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let report = Dispatcher::new(&worker, &config(4, Some(20)), &dry, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        !dry.plan()
            .iter()
            .any(|line| line.contains("retire landed entry for foo")),
        "no retirement preview over an intent: {:?}",
        dry.plan()
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert_eq!(found.action_intent.as_deref(), Some("file SR for foo"));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn landed_gate_dry_shadow_escalates_intent_in_preview() {
    // On the shadow store the dry landed gate mirrors live:
    // an unreconciled intent escalates in the preview
    // (intent retained), and the live file is untouched.
    let path = tmp_path();
    let live = DryRun::new(false);
    let mut queue = Queue::open(&path).unwrap();
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry("foo", "submitter", now_unix(), &live)
        .unwrap();
    queue
        .record_action_intent("foo", "file SR for foo", &live)
        .unwrap();
    queue.unlock_entry("foo", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let live_before = fs::read(&path).unwrap();
    let dry = DryRun::new(true);
    let mut queue = Queue::open_for_mode(&path, &dry).unwrap();
    assert!(queue.is_shadow());
    let gateway = gateway_for_foo("1.9", false);
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let gate = FakeGateSource {
        input: GateInput {
            landed: true,
            ..proceed_input("foo")
        },
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let report = Dispatcher::new(&worker, &config(4, Some(20)), &dry, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.outcomes[0].outcome, "escalated");
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated", "preview escalates like live");
    assert_eq!(found.action_intent.as_deref(), Some("file SR for foo"));
    assert_eq!(fs::read(&path).unwrap(), live_before, "live untouched");
    let shadow = format!("{path}.dry-run");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(&shadow);
    let _ = fs::remove_file(format!("{path}.lock"));
    let _ = fs::remove_file(format!("{shadow}.lock"));
}

#[test]
fn gated_entries_do_not_consume_batch_slots() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["foo", "bar", "baz"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    // One slot, three entries, the first gated: a batch that
    // took its size upfront would dispatch nothing at all —
    // the refill lets the gated entry spend no slot, so bar
    // is still processed in the same run. Baz waits for the
    // next run: bar spent the one slot.
    let cfg = config(1, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: Some("foo".to_string()),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks bar stuck; baz waits for the next
    // run: bar spent the one slot.
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.stuck, 1);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "gated");
    assert_eq!(report.outcomes[1].package, "bar");
    assert_eq!(report.outcomes[1].outcome, "stuck");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    assert!(queue.find("bar").unwrap().handoff.is_some());
    assert_eq!(queue.find("baz").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn auth_rejected_flushes_landed_state_and_saves_the_escalation() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["foo", "bar", "baz"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // A landed event whose send failed (queued for retry) plus
    // a pending event recorded since: the auth abort must flush
    // both, not discard them — the queue saves first, so both
    // report state that landed.
    let client = seed_retry(&mut queue);
    let mut gateway = gateway_for_foo("1.9", false);
    // The open-SR check names the devel package, so the fake
    // must return bar's own devel name for bar: the canned
    // answer names foo for every package, which would route
    // bar's check at foo and never trip the rejection.
    gateway.devel_project_by_key.insert(
        "bar".to_string(),
        ("devel:languages:python".to_string(), "bar".to_string()),
    );
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    gateway.auth_reject_for = Some("bar".to_string());
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    assert!(
        err.to_string().contains("authentication rejected"),
        "error was: {err}"
    );
    // foo parked stuck before bar hit the bad credentials, and
    // the park is saved — in memory and on disk.
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert!(queue.find("foo").unwrap().handoff.is_some());
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    // The batch stops at the first auth rejection: baz is never
    // checked, let alone dispatched.
    assert_eq!(queue.find("baz").unwrap().status, "pending");
    assert_eq!(gateway.has_open_sr_calls(), vec!["foo", "bar"]);
    // The abort flushed the landed notifications instead of
    // discarding them: the retry and the pending event both post.
    let posted = client.posted();
    assert!(
        posted.iter().any(|(_, body)| body.contains("seed reason")),
        "posted was: {posted:?}"
    );
    assert!(
        posted.iter().any(|(_, body)| body.contains("other reason")),
        "posted was: {posted:?}"
    );
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert!(queue.find("foo").unwrap().handoff.is_some());
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    let decisions = queue.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].package, "foo");
    assert_eq!(decisions[0].decision, "stuck");
    assert_eq!(decisions[0].landed_id, None);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A one-cell build-results matrix for `package` with the
/// given package code.
fn results_for(package: &str, code: &str) -> BuildMatrix {
    BuildMatrix::new(
        "devel:languages:python",
        BuildResults {
            state: None,
            results: vec![geectl::obs::BuildResult {
                project: "devel:languages:python".to_string(),
                repository: "openSUSE_Factory".to_string(),
                arch: "x86_64".to_string(),
                code: "published".to_string(),
                state: "published".to_string(),
                dirty: false,
                details: None,
                statuses: vec![geectl::obs::PackageBuildStatus {
                    package: package.to_string(),
                    code: code.to_string(),
                    details: None,
                }],
            }],
        },
    )
}

#[test]
fn waiting_recheck_keeps_the_window_start() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Pending for 1700s already — inside the 1800s STUCK
    // window — and due for recheck: the re-dispatch must keep
    // the verdict Pending and the original window start, not
    // restart the window at the batch clock.
    let window_start = now_unix() - 1700;
    queue
        .set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                next_check_at: now_unix() - 10,
                reason: "build in flight".to_string(),
                recorded_at: window_start,
            },
            &live,
        )
        .unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: results_for("foo", "scheduled"),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "waiting");
    let wait = queue
        .find("foo")
        .unwrap()
        .wait
        .as_ref()
        .expect("wait state kept");
    assert_eq!(wait.verdict, BuildWaitVerdict::Pending);
    assert_eq!(wait.recorded_at, window_start);
    // The next check moves forward from the fresh per-entry
    // clock, not the stale window start.
    assert!(wait.next_check_at > now_unix());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_unlimited_cap_gitea_entry_still_evaluates() {
    // The cap is unlimited (0), so a Gitea-routed Leap entry
    // evaluates: it can hand over a pull request, which the
    // cap does not count, and the route is known before the
    // worker runs (`Target::maintenance_route`), so the
    // loop-top skip passes it by. In dry-run the worker plans
    // without filing — the point is that it ran at all. A
    // loop-top break on the cap would leave it unevaluated
    // with no outcome.
    // With a spent cap the Factory entry skips instead (see
    // `dispatch_spent_cap_factory_entry_skips_but_gitea_entry_behind_it_evaluates`).
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut foo = leap_entry("foo");
    foo.target = Target::Leap {
        version: "16.0".to_string(),
    };
    queue.add(foo, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "planned");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_spent_cap_factory_entry_skips_but_gitea_entry_behind_it_evaluates() {
    // With the cap spent, a Factory entry must skip
    // at the loop top with an outcome row, and the loop must
    // continue: running its full worker and discarding the
    // filing at the handoff would break with the cursor
    // restored, so every later run would retry the same entry
    // while a Gitea entry ordered behind it never evaluated.
    // The Gitea entry behind it still evaluates in the same
    // run. (A 0 cap spends nothing: it is unlimited, so this
    // test spends the cap with a filing made earlier today.)
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let mut bar = leap_entry("bar");
    bar.target = Target::Leap {
        version: "16.0".to_string(),
    };
    queue.add(bar, DedupChecks::none(), &live).unwrap();
    queue
        .add(
            entry("baz", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // One SR already filed today: the cap (1) is exhausted
    // before this run starts.
    queue.mark_filed("baz", "1400001", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_leap_16_foo();
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.outcomes.len(), 2);
    let foo = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "foo")
        .expect("foo outcome");
    assert_eq!(foo.outcome, "cap-stopped");
    assert!(
        foo.reason.contains("daily SR cap"),
        "foo skip names the cap: {}",
        foo.reason
    );
    let bar = report
        .outcomes
        .iter()
        .find(|outcome| outcome.package == "bar")
        .expect("bar outcome");
    assert_eq!(bar.outcome, "planned");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_backoff_entry_without_running_the_worker() {
    // A pending filing in retry backoff waits: the dispatcher
    // records a skip without running the gate or the worker —
    // a live DryRunExecutor would escalate, so a skip proves
    // the worker never ran, and the filing stays for the next
    // run.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let mut filing = pending_filing("foo");
    filing.retry_after = Some((now_unix() + 3600).to_string());
    queue.record_pending_filing("foo", filing, &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0].reason.contains("retry backoff"),
        "skip names the backoff: {}",
        report.outcomes[0].reason
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.pending_filing.is_some());
    assert!(
        found
            .pending_filing
            .as_ref()
            .expect("filing")
            .retry_after
            .is_some(),
        "the backoff survives the skip"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_approved_testing_filing_without_running_the_worker() {
    // An approved held filing waits for the submitter: the
    // dispatcher records a skip without running the worker — a
    // live DryRunExecutor would escalate, so a skip proves the
    // worker never ran, and the filing stays for the submitter
    // to file later in this run.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    // Proven evidence: consistent stamp proving the
    // filing tree plus the bound daemon GO, so the
    // approved filing is the submitter's, not a re-grade.
    let mut proven = entry("foo", UpdateKind::Routine);
    assert!(proven.record_gate_green_stamped(
        std::collections::BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
        ]),
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks(),
    ));
    assert!(
        proven.record_gate_identity(&crate::queue::StampIdentity::obs(
            "foo",
            crate::test_support::TEST_SOURCE_SRCMD5,
        ))
    );
    let tree = proven.gate_stamp.as_ref().expect("stamp").tree.clone();
    assert!(
        proven.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(proven.record_gate_review_stamped(
        &tree[..12],
        crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
        crate::provenance::EvidenceProvenance::Proven,
    ));
    let verdict = crate::test_support::daemon_go_verdict(&proven);
    queue.add(proven, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    let mut filing = pending_filing("foo");
    filing.tree = tree.clone();
    filing.identity =
        crate::queue::StampIdentity::obs("foo", crate::test_support::TEST_SOURCE_SRCMD5);
    queue.record_pending_filing("foo", filing, &live).unwrap();
    queue
        .record_daemon_ocr_verdict_target(&Target::Factory, "foo", "", verdict, &tree, &live)
        .unwrap();
    queue.mark_testing_for("foo", "", &live).unwrap();
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0]
            .reason
            .contains("approved testing filing"),
        "skip names the approval: {}",
        report.outcomes[0].reason
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.pending_filing.is_some());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_undecided_held_filing_and_decide_still_records() {
    // The #579 redispatch: collect records a held filing,
    // then the same cycle's dispatcher re-ran the worker,
    // flipping the entry to `in_progress` where `decide`
    // refuses the testing-review fingerprint. An undecided
    // held filing waits for the human: no worker run, the
    // entry stays pending, and decide records afterwards.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.mark_testing_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0, "held filing must not redispatch");
    assert_eq!(report.skipped, 1);
    assert!(
        report.outcomes[0]
            .reason
            .contains("awaiting a human decision"),
        "skip names the hold: {}",
        report.outcomes[0].reason
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending", "decide needs a pending entry");
    assert!(found.pending_filing.is_some());
    // The operator flow the proof could not complete without
    // freezing the daemon: decide records on the held tree.
    let fingerprint = found.testing_review_fingerprint().expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live,
        )
        .unwrap();
    assert!(queue.find("foo").unwrap().testing_review_approved());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_down_forge_preserves_approved_unproven_filing() {
    // An approved held filing whose evidence still needs
    // grading re-dispatches for the re-run; a transient
    // skip (the forge is down) must preserve both the
    // filing and the approval, or the skip voids the
    // approval the re-run exists to honour.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    // No stamp, no verdict: the evidence cannot file
    // as-is and still needs grading.
    queue
        .record_pending_filing("foo", pending_filing("foo"), &live)
        .unwrap();
    queue.mark_testing_for("foo", "", &live).unwrap();
    let fingerprint = queue
        .find("foo")
        .unwrap()
        .testing_review_fingerprint()
        .expect("filing present");
    queue
        .record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live,
        )
        .unwrap();
    let filing = queue
        .find("foo")
        .unwrap()
        .pending_filing
        .clone()
        .expect("filing");
    assert!(
        !queue.find("foo").unwrap().approved_filing_proven(&filing),
        "evidence still needs grading"
    );
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let down = DownSet::from_outcomes(&[ForgePoll {
        forge: ForgeKind::Obs,
        instance: "obs".to_string(),
        outcome: PollOutcome::SkippedDown {
            reason: "down".to_string(),
        },
    }]);
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .with_down_set(down)
        .with_filing_alias(Some("obs".to_string()));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert!(
        report.outcomes[0].reason.contains("forge down"),
        "the transient skip is the down forge: {}",
        report.outcomes[0].reason
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(
        found.pending_filing.is_some(),
        "the filing survives the transient skip"
    );
    assert!(
        found.testing_review_approved(),
        "the approval survives the transient skip"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_backoff_beats_spent_cap() {
    // A backoff entry with a spent cap skips for the backoff,
    // not the cap: the submitter checks the backoff first too,
    // so both stages record the same reason and the fold counts
    // the skip once — a cap reason here would leave the
    // submitter's backoff row unmatched and count it twice.
    // (A 0 cap is unlimited, so the spent cap is made with a
    // filing from earlier today.)
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("baz", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // One SR already filed today: the cap (1) is exhausted
    // before this run starts.
    queue.mark_filed("baz", "1400001", &live).unwrap();
    queue.save(&live).unwrap();
    let mut filing = pending_filing("foo");
    filing.retry_after = Some((now_unix() + 3600).to_string());
    queue.record_pending_filing("foo", filing, &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0].reason.contains("retry backoff"),
        "backoff wins over the cap: {}",
        report.outcomes[0].reason
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.pending_filing.is_some());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn failed_build_results_read_records_a_stripped_skipped_reason() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FailingBuildResultsGateSource {
        inner: allow_gate(),
        kind: ErrorKind::NetworkError,
        error: "transport error\nforged ledger line".to_string(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(!report.outcomes[0].reason.contains('\n'));
    assert!(report.outcomes[0].reason.contains("transport error"));
    assert!(report.outcomes[0].reason.contains("forged ledger line"));
    let decisions = queue.decisions();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].decision, "skipped");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn parity_reason_is_stripped_and_dispatch_proceeds() {
    // A settled failed devel cell is the parity baseline:
    // dispatch proceeds, and no wait state persists the
    // build-log detail.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: BuildMatrix::new(
            "devel:foo",
            BuildResults {
                state: None,
                results: vec![geectl::obs::BuildResult {
                    project: "devel:foo".to_string(),
                    repository: "openSUSE_Factory".to_string(),
                    arch: "x86_64".to_string(),
                    code: "published".to_string(),
                    state: "published".to_string(),
                    dirty: false,
                    details: None,
                    statuses: vec![geectl::obs::PackageBuildStatus {
                        package: "foo".to_string(),
                        code: "failed".to_string(),
                        details: Some("first line\nforged second line".to_string()),
                    }],
                }],
            },
        ),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_ne!(report.outcomes[0].outcome, "waiting");
    assert!(!report.outcomes[0].reason.contains('\n'));
    assert!(queue.find("foo").unwrap().wait.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn waiting_records_a_fresh_timestamp_on_a_slow_batch() {
    // The build-results read takes two seconds: the wait
    // state must be stamped with the fresh per-entry clock,
    // not the batch-start `now` — a batch-start stamp would
    // read `start` (or `start + 1` across a second
    // boundary), never `start + 2`.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = SlowGateSource {
        inner: FakeGateSource {
            input: proceed_input("foo"),
            results: results_for("foo", "scheduled"),
            results_package: "foo".to_string(),
            fail_gate_for: None,
            stop_for: None,
        },
        delay: std::time::Duration::from_secs(2),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let start = now_unix();
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "waiting");
    let wait = queue
        .find("foo")
        .unwrap()
        .wait
        .as_ref()
        .expect("wait state recorded");
    assert_eq!(wait.verdict, BuildWaitVerdict::Pending);
    assert!(
        wait.recorded_at > start + 1,
        "wait stamped with the batch-start clock: recorded_at={} start={}",
        wait.recorded_at,
        start
    );
    assert_eq!(
        wait.next_check_at,
        wait.recorded_at + next_check_delay(BuildWaitVerdict::Pending)
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn judge_uses_a_fresh_clock_on_a_slow_batch() {
    // The build-results read takes two seconds, and the entry
    // has already been Pending for 1799 seconds: the judge must
    // read a fresh clock per entry — the build was read at
    // start + 2, so 1801 seconds have passed and the verdict is
    // QueuedStuck. A batch-start clock would read 1799 and stay
    // Pending, letting a stuck build wait past its deadline.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let start = now_unix();
    queue
        .set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                next_check_at: start - 10,
                reason: "build in flight".to_string(),
                recorded_at: start - 1799,
            },
            &live,
        )
        .unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = SlowGateSource {
        inner: FakeGateSource {
            input: proceed_input("foo"),
            results: results_for("foo", "scheduled"),
            results_package: "foo".to_string(),
            fail_gate_for: None,
            stop_for: None,
        },
        delay: std::time::Duration::from_secs(2),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "waiting");
    let wait = queue
        .find("foo")
        .unwrap()
        .wait
        .as_ref()
        .expect("wait state recorded");
    assert_eq!(wait.verdict, BuildWaitVerdict::QueuedStuck);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn skipped_package_still_flushes_the_landed_escalation() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    // foo's worker escalates on a devel-version read failure;
    // bar's gate then skips bar, and the run completes.
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: Some("bar".to_string()),
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // foo parks stuck on the devel-version read failure; bar's
    // gate then skips bar, and the run completes.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert_eq!(report.outcomes[1].package, "bar");
    assert_eq!(report.outcomes[1].outcome, "skipped");
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so foo escalates.
    assert_eq!(report.escalated, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    // Foo's escalation posts with foo's outcome (the
    // per-entry flush after a successful save), not only at
    // the end of the run: the parked escalation never
    // re-notifies on the next run, so this flush is the only
    // send.
    let posted = client.posted();
    assert!(!posted.is_empty());
    assert!(
        posted
            .iter()
            .any(|(_, body)| body.contains("foo escalated")),
        "posted was: {posted:?}"
    );
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn scan_bound_stops_after_twice_the_batch_size() {
    // Six pending entries, all gated, batch size 2: the refill
    // would walk the whole pending list, each gated entry
    // costing a live gate read and a full-queue save. The scan
    // stops at twice the batch size — four gated outcomes —
    // and the other two entries get no outcome and no decision
    // record, for the next run.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for name in ["a", "b", "c", "d", "e", "f"] {
        queue
            .add(entry(name, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = StopAllGateSource {
        inner: allow_gate(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 4);
    assert!(
        report.outcomes.iter().all(|o| o.outcome == "gated"),
        "outcomes was: {:?}",
        report.outcomes
    );
    assert_eq!(queue.decisions().len(), 4);
    let decided: std::collections::HashSet<&str> = queue
        .decisions()
        .iter()
        .map(|d| d.package.as_str())
        .collect();
    assert_eq!(decided.len(), 4);
    for outcome in &report.outcomes {
        assert!(decided.contains(outcome.package.as_str()));
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}
#[test]
fn record_less_hotfix_entry_escalates_once() {
    // A Hotfix entry without a handoff record is malformed
    // input: it escalates to a human instead of recording a
    // skipped outcome every run while staying pending.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(entry("foo", UpdateKind::Hotfix), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(report.outcomes[0].package, "foo");
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert_eq!(
        entry.escalation_reason.as_deref(),
        Some("hotfix entry without a handoff record: the fix work has no instruction to route")
    );
    // A second run does not re-skip it: the escalated entry
    // is no longer pending.
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.outcomes.len(), 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.skipped, 0);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn outage_hotfix_prefix_does_not_starve_routine_behind_the_scan_bound() {
    // Five record-less Hotfix entries wait out a declared
    // LLM-backend outage while three Routine entries sit
    // behind them. Batch size 2, scan bound 4: without the
    // urgent cap the Hotfix prefix would occupy the whole
    // bound and no Routine entry would evaluate. With the cap
    // at the batch size, two Hotfix entries lead and Routine
    // entries follow within the bound.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for name in ["h1", "h2", "h3", "h4", "h5"] {
        queue
            .add(entry(name, UpdateKind::Hotfix), DedupChecks::none(), &live)
            .unwrap();
    }
    for name in ["r1", "r2", "r3"] {
        queue
            .add(entry(name, UpdateKind::Routine), DedupChecks::none(), &live)
            .unwrap();
    }
    queue.declare_llm_outage(now_iso(), 3, &live);
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(2, Some(20));
    let gate = StopAllGateSource {
        inner: allow_gate(),
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // Two Hotfix entries skip on the outage; two Routine
    // entries reach the gate inside the scan bound. (A gated
    // outcome counts toward `skipped` too, like the gate arm.)
    assert_eq!(report.outcomes.len(), 4);
    let skipped: Vec<&str> = report
        .outcomes
        .iter()
        .filter(|o| o.outcome == "skipped")
        .map(|o| o.package.as_str())
        .collect();
    assert_eq!(skipped, vec!["h1", "h2"]);
    let gated: Vec<&str> = report
        .outcomes
        .iter()
        .filter(|o| o.outcome == "gated")
        .map(|o| o.package.as_str())
        .collect();
    assert_eq!(gated, vec!["r1", "r2"]);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn record_outcome_flushes_after_a_successful_save() {
    // An escalation queued by `escalate` is landed work once
    // its outcome's save succeeds: the per-entry flush sends
    // it at once, so a later entry's failed save cannot
    // discard it — pending never holds landed work.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    queue.escalate("foo", "no devel project", &live).unwrap();
    assert!(client.posted().is_empty());
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    dispatcher
        .record_outcome(
            &mut queue,
            &DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "".to_string(),
                outcome: "escalated".to_string(),
                reason: "no devel project".to_string(),
                sr_id: None,
                forward: false,
            },
        )
        .unwrap();
    let posted = client.posted();
    assert!(
        posted
            .iter()
            .any(|(_, body)| body.contains("foo escalated")),
        "posted was: {posted:?}"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn record_outcome_drops_the_notification_when_the_save_fails() {
    // The companion case: the outcome's save fails, so the
    // queued escalation reports state that never landed — the
    // save-failure path discards it and nothing posts.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    // The save fails: the queue path becomes a directory after
    // opening (see `failed_save_cleans_up_its_tmp`).
    fs::create_dir(&path).unwrap();
    queue.escalate("foo", "no devel project", &live).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher
        .record_outcome(
            &mut queue,
            &DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "".to_string(),
                outcome: "escalated".to_string(),
                reason: "no devel project".to_string(),
                sr_id: None,
                forward: false,
            },
        )
        .unwrap_err();
    let _ = format!("{err}");
    assert!(
        client.posted().is_empty(),
        "posted was: {:?}",
        client.posted()
    );
    drop(queue);
    let _ = fs::remove_dir(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn preexisting_failed_build_dispatches_by_parity() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: results_for("foo", "failed"),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // Settled broken at the previous version is parity: the
    // worker runs instead of waiting on a pre-existing
    // failure. The candidate is judged against this baseline
    // before filing.
    assert_eq!(report.outcomes.len(), 1);
    assert_ne!(report.outcomes[0].outcome, "waiting");
    assert!(queue.find("foo").unwrap().wait.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn renamed_devel_build_is_judged_on_the_devel_name() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    // The devel package is renamed: the matrix carries a
    // building cell for `foo-renamed`, nothing for the
    // Factory name `foo`. Judged on the Factory name the
    // matrix would read NoAnswer and dispatch; judged on the
    // devel name it waits for the baseline to settle.
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: results_for("foo-renamed", "building"),
        results_package: "foo-renamed".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "waiting");
    assert!(report.outcomes[0].reason.contains("building"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    let wait = entry.wait.as_ref().expect("wait state recorded");
    assert_eq!(wait.verdict, BuildWaitVerdict::Pending);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn green_build_clears_stale_wait_and_dispatches() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                // Due: the batch only reconsiders entries whose
                // next-check time has passed.
                next_check_at: now_unix() - 10,
                reason: "build in flight".to_string(),
                recorded_at: now_unix() - 100,
            },
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: results_for("foo", "succeeded"),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert!(report.outcomes.iter().all(|o| o.outcome != "waiting"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.wait.is_none());
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(report.outcomes.iter().all(|o| o.outcome != "waiting"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.wait.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn no_answer_build_clears_stale_wait_and_dispatches() {
    // Like the green build: a package with no build cells reads
    // NoAnswer and proceeds — nothing builds it there, so there
    // is nothing to wait on, and a wait recorded against an
    // earlier read must clear instead of lingering for a later
    // scheduled-only read to escalate off its stale window.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                // Due: the batch only reconsiders entries whose
                // next-check time has passed.
                next_check_at: now_unix() - 10,
                reason: "build in flight".to_string(),
                recorded_at: now_unix() - 100,
            },
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    // No build cells at all: the judge reads NoAnswer.
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: None,
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert!(report.outcomes.iter().all(|o| o.outcome != "waiting"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.wait.is_none());
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(report.outcomes.iter().all(|o| o.outcome != "waiting"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.wait.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reclaim_for_cycle_parks_intent_lock_before_dispatch_reset() {
    // Crash-recovery order: the pipeline reclaim runs
    // before dispatch's `in_progress` reset, so a stale lock carrying an
    // unreconciled action intent parks (escalates) instead of
    // being stripped by the reset and requeued. Before the
    // swap the reset cleared the lock first, reclaim saw
    // nothing, and the entry dispatched again.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.set_status("foo", "in_progress", &live).unwrap();
    // Locked long ago: the lock is reclaimable at dispatch
    // time (`now_unix()` is far past 1000 + 1h).
    queue.lock_entry("foo", "worker-1", 1000, &live).unwrap();
    queue
        .record_action_intent("foo", "file SR 1401757 for foo", &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // The reclaim runs in the pipeline before dispatch (see
    // `reclaim_for_cycle`): the entry is reclaimed or parked
    // there, so dispatch only resets what is left.
    crate::pipeline::reclaim_for_cycle(&mut queue, now_unix(), &live, &StubInspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert!(report.outcomes.is_empty());
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(
        entry
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("file SR 1401757 for foo")
    );
    assert!(entry.lock.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reclaim_for_cycle_escalates_content_silent_lock_before_dispatch_reset() {
    // Escalation order, like reclaim: the content-silence
    // escalation runs in the pipeline reclaim, before
    // dispatch's `in_progress` reset, so a
    // heartbeating lock with frozen content escalates instead
    // of being stripped by the reset and requeued.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.set_status("foo", "in_progress", &live).unwrap();
    // Locked long ago, content reported at take time, then a
    // bare heartbeat at dispatch time: alive, never advancing.
    queue.lock_entry("foo", "worker-1", 1000, &live).unwrap();
    queue
        .heartbeat_entry(
            "foo",
            Some("validate".to_string()),
            HandoffProgress::default(),
            1000,
            &live,
        )
        .unwrap();
    let now = now_unix();
    queue
        .heartbeat_entry("foo", None, HandoffProgress::default(), now, &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // The reclaim runs in the pipeline before dispatch (see
    // `reclaim_for_cycle`): the entry is reclaimed or parked
    // there, so dispatch only resets what is left.
    crate::pipeline::reclaim_for_cycle(&mut queue, now_unix(), &live, &StubInspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert!(report.outcomes.is_empty());
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(
        entry
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("frozen at step 'validate'")
    );
    assert!(entry.lock.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_live_escalates_without_consuming_cap() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    pin_changelog(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    // Daily cap 1: the dispatcher files nothing, so the cap is
    // not consumed here — both entries escalate on their
    // unproven gates, and nothing files.
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks both stuck; the cap is not consumed
    // by a park, and nothing files.
    assert_eq!(report.stuck, 2);
    assert_eq!(report.filed, 0);
    assert_eq!(report.cap_remaining, Some(1));
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.outcomes.len(), 2);
    assert_eq!(report.cap_remaining, Some(1));
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(report.outcomes[0].sr_id, None);
    assert_eq!(report.outcomes[1].outcome, "escalated");
    assert_eq!(report.outcomes[1].sr_id, None);
    // Both entries escalated with no filing recorded; no
    // SR was filed today.
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    assert_eq!(queue.find("bar").unwrap().status, "escalated");
    assert!(queue.find("bar").unwrap().pending_filing.is_none());
    assert_eq!(queue.srs_filed_today(), 0);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_when_devel_already_new() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // Devel already at 2.0: the worker skips, the dispatcher marks
    // the entry done, and the cap is not consumed.
    let gateway = gateway_for_foo("2.0", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.cap_remaining, Some(20));
    assert_eq!(queue.find("foo").unwrap().status, "done");
    queue.load().unwrap();
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(
        queue.outcomes.runs[0].state,
        crate::outcomes::Run::Cancelled
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_fails_loudly_on_auth_rejection() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    // The open-SR check rejects the credentials for foo (rotated
    // credentials): the run fails loudly instead of escalating foo
    // and moving on to bar. Both entries stay pending for the next
    // run.
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    let err = format!("{err}");
    assert!(err.contains("OBS authentication rejected"), "{err}");
    // The hint names every credential source, not only the
    // plain pair: the rejection can come from an alias's
    // variables, and the operator must check the right ones.
    assert!(err.contains("GEECTL_OBS_USERNAME_<ALIAS>"), "{err}");
    assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
    // bar was never reached: the batch stopped at foo — the
    // open-SR check ran only for foo, never for bar — so both
    // entries are still pending.
    assert_eq!(gateway.has_open_sr_calls(), vec!["foo".to_string()]);
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    queue.load().unwrap();
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Failed);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_gitea_auth_rejection_names_the_gitea_token() {
    // A Gitea 401 on the maintenance arm aborts the batch with
    // the Gitea forge: the failure names the Gitea token, never
    // the OBS credentials.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut e = leap_entry("foo");
    e.target = Target::Leap {
        version: "16.0".to_string(),
    };
    queue.add(e, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.acting_login = Some("scarabeus_iv".to_string());
    gateway.maintenance_pool = Ok(PoolResolution {
        owner: "pool".to_string(),
        repo: "foo".to_string(),
        branch: "slfo-1.2".to_string(),
        head: "abc123def456".to_string(),
    });
    gateway.gitea_login = Err(GeectlError::new(
        ErrorKind::AuthFailed,
        "Gitea authentication failed: check GEECTL_GITEA_TOKEN",
    ));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    let err = format!("{err}");
    assert!(err.contains("Gitea authentication rejected"), "{err}");
    assert!(err.contains("GEECTL_GITEA_TOKEN"), "{err}");
    assert!(!err.contains("OBS authentication rejected"), "{err}");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_auth_rejection_flushes_landed_retries() {
    // The dispatcher is the last stage: an auth rejection
    // aborts the run, so a retry from an earlier transient
    // webhook failure would die here if the abort dropped
    // it — the abort saves the queue first, then flushes, so
    // the retry and the recorded event both post: both report
    // state that landed.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let client = seed_retry(&mut queue);
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized"));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    assert!(format!("{err}").contains("authentication rejected"));
    // The retry fired on the abort path — and the recorded
    // event fired too, because the abort saved first.
    let posted = client.posted();
    assert_eq!(posted.len(), 4);
    assert!(posted.iter().any(|(_, body)| body.contains("seed-pkg")));
    assert!(posted.iter().any(|(_, body)| body.contains("other-pkg")));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_filed_save_failure_flushes_landed_retries() {
    // The filing succeeds but the immediate save fails: the
    // abort drops the recorded events, then flushes the
    // retries — the state they report already landed.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let client = seed_retry(&mut queue);
    // The save fails: the queue path becomes a directory
    // after opening (see `failed_save_cleans_up_its_tmp`).
    fs::create_dir(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let _err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    // The retry fired on the abort path; the recorded event
    // did not.
    let posted = client.posted();
    assert_eq!(posted.len(), 2);
    assert!(posted.iter().all(|(_, body)| body.contains("seed-pkg")));
    assert!(posted.iter().all(|(_, body)| !body.contains("other-pkg")));
    drop(queue);
    let _ = fs::remove_dir(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_final_save_failure_flushes_landed_retries() {
    // The batch escalates (no devel project) and records the
    // escalation, then the final save fails: the abort drops
    // the recorded escalation but still flushes the retry.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let client = seed_retry(&mut queue);
    fs::create_dir(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_project = Ok(None);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let _err = dispatcher.dispatch(&mut queue, None).unwrap_err();
    // The retry fired on the abort path; the escalation
    // recorded during this run did not (its save failed).
    let posted = client.posted();
    assert_eq!(posted.len(), 2);
    assert!(posted.iter().all(|(_, body)| body.contains("seed-pkg")));
    assert!(
        posted
            .iter()
            .all(|(_, body)| !body.contains("foo escalated"))
    );
    drop(queue);
    let _ = fs::remove_dir(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_recovers_stale_in_progress_entries() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // Simulate a crash mid-dispatch: the entry was marked
    // in_progress and the run never saved its outcome.
    queue.set_status("foo", "in_progress", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The stranded entry was reset to pending, dispatched,
    // and parked stuck — not lost.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert!(queue.find("foo").unwrap().handoff.is_some());
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_locks_entry_for_assignment_and_releases_it() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.stuck, 1);
    // The assignment lock is released once the outcome is
    // recorded: the parked entry carries no lock, and the
    // assignment bumped the attempt count once.
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.handoff.is_some());
    assert!(found.pending_filing.is_none());
    assert!(found.lock.is_none());
    assert_eq!(found.attempts, 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dry_run_plans_the_lock_and_takes_none() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.planned, 1);
    // Dry-run plans the lock and takes none: no lock, no
    // attempt bump.
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert_eq!(found.attempts, 0);
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("lock foo for dispatcher"))
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_skips_entry_locked_by_another_executor() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // A concurrent run owns foo: its lock is fresh, so the
    // reclaim at dispatch start leaves it alone.
    queue
        .lock_entry("foo", "other-daemon", now_unix(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "bar");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // foo is skipped, not stolen; bar parks stuck.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.stuck, 1);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so bar escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(
        report.outcomes[0]
            .reason
            .contains("already locked by other-daemon")
    );
    assert_eq!(report.outcomes[1].package, "bar");
    assert_eq!(report.outcomes[1].outcome, "escalated");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert!(queue.find("foo").unwrap().lock.is_some());
    assert_eq!(queue.find("bar").unwrap().status, "escalated");
    assert!(queue.find("bar").unwrap().pending_filing.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reclaim_for_cycle_requeues_stale_lock_before_dispatch() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // A crashed run left foo locked two hours ago with no
    // progress: the dispatch reclaims the lock, requeues the
    // entry, and escalates it — the crashed attempt stays
    // counted, so the re-dispatch bumps attempts to 2.
    let crashed_at = now_unix().saturating_sub(7200);
    queue
        .lock_entry("foo", "crashed-daemon", crashed_at, &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // The reclaim runs in the pipeline before dispatch (see
    // `reclaim_for_cycle`): the entry is reclaimed or parked
    // there, so dispatch only resets what is left.
    crate::pipeline::reclaim_for_cycle(&mut queue, now_unix(), &live, &StubInspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.lock.is_none());
    assert_eq!(found.attempts, 2);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The re-spawn hits the same unknown, so it escalates; the
    // re-dispatch bumped the attempt count once more.
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(found.lock.is_none());
    assert_eq!(found.attempts, 3);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn reclaim_for_cycle_parks_intent_lock_with_unreconciled_intent_before_dispatch() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // A crashed run left foo locked two hours ago with a
    // recorded action intent: the pipeline reclaim parks it
    // for manual handling instead of auto-retrying.
    let crashed_at = now_unix().saturating_sub(7200);
    queue
        .lock_entry("foo", "crashed-daemon", crashed_at, &live)
        .unwrap();
    queue
        .record_action_intent("foo", "file SR 1400001 for foo", &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // The reclaim runs in the pipeline before dispatch (see
    // `reclaim_for_cycle`): the entry is reclaimed or parked
    // there, so dispatch only resets what is left.
    crate::pipeline::reclaim_for_cycle(&mut queue, now_unix(), &live, &StubInspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // The park happens in the reclaim before the batch is
    // taken, so it is not a batch outcome: the report counts
    // nothing, while the entry itself is escalated.
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.escalated, 0);
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(
        found
            .escalation_reason
            .as_deref()
            .unwrap_or("")
            .contains("unreconciled action intent")
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dry_run_does_not_recover_stale_in_progress() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.set_status("foo", "in_progress", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // Dry on the live store: the reset is a would-do only —
    // the entry stays in_progress in the file and is not
    // dispatched. (Dry on the shadow resets the preview;
    // dispatch still plans, never executes.)
    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(queue.find("foo").unwrap().status, "in_progress");
    assert!(
        dry.plan()
            .iter()
            .any(|l| l.contains("set foo status to pending"))
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dedup_recheck_error_escalates_with_persisted_reason() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // Dispatch-time dedup re-check fails: the devel project
    // resolves, but the devel-version check fails, so the worker
    // escalates fail-closed — and the dispatcher persists the
    // reason on the entry instead of only printing it.
    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.devel_version = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks the failure with its handoff record;
    // the re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.escalated, 1);
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(
        found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("devel version check failed")
    );
    assert!(found.escalated_at.is_some());
    // The reason survives a save + reload.
    queue.save(&live).unwrap();
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(
        found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("devel version check failed")
    );
    drop(queue);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_open_sr_recheck_error_escalates() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // The devel version check passes, but the open-SR check fails
    // — escalate fail-closed.
    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    gateway.has_open_sr = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks the failure with its handoff record;
    // the re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.escalated, 1);
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(
        found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("open-SR check failed")
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_unlimited_cap_dispatches_everything() {
    // A 0 daily SR cap is unlimited (None): nothing is
    // cap-stopped, the entry plans in dry-run and the report
    // carries no remaining count.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.planned, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.skipped, 0);
    assert_eq!(report.cap_stopped, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "planned");
    assert_eq!(report.cap_remaining, None);
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_cap_already_reached_dispatches_nothing() {
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // One SR already filed today: the cap (1) is exhausted before
    // this run starts.
    queue.mark_filed("foo", "1400001", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    // The cap skip records an outcome now (see
    // `dispatch_unlimited_cap_dispatches_everything`): counted apart
    // from skips, in `cap_stopped`.
    assert_eq!(report.skipped, 0);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "cap-stopped");
    assert!(
        report.outcomes[0].reason.contains("daily SR cap"),
        "skip names the cap: {}",
        report.outcomes[0].reason
    );
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_live_escalates_despite_filing_failure() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // Live mode, executor completes, but the filing would fail:
    // the worker escalates on the unproven gate before any
    // filing is attempted, so the gateway failure is never
    // reached — the entry escalates and carries no SR id.
    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks stuck on the unproven gate; the
    // re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(found.pending_filing.is_none());
    assert_eq!(found.sr_id, None);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_devel_lookup_error_escalates() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("föö", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // The devel lookup fails (the entry keeps its non-ASCII name,
    // so the unicode path through the queue is exercised too):
    // the entry escalates fail-closed before anything is filed.
    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.devel_project = Err(GeectlError::new(ErrorKind::NetworkError, "transport error"));
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks stuck; the re-spawn hits the same
    // unknown, so it escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.escalated, 1);
    assert_eq!(queue.find("föö").unwrap().status, "escalated");
    queue.load().unwrap();
    let runs = &queue.outcomes.runs;
    assert_eq!(runs.len(), 2);
    assert_ne!(runs[0].id, runs[1].id);
    assert!(runs.iter().all(|r| r.state == crate::outcomes::Run::Failed));
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_maintenance_not_maintained_escalates() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let leap = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "15.6".to_string(),
        },
        UpdateKind::Security,
    )
    .with_cves(vec!["CVE-2026-12345".to_string()]);
    queue.add(leap, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // Leap 15.6 is end-of-life: the worker reports
    // NotMaintained and the dispatcher escalates the entry.
    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = FakeObsGateway::new();
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0]
            .reason
            .contains("leap-15.6 is not a maintained Leap release")
    );
    // Dry-run changed no queue state: the entry is still pending.
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A Leap 16.0 security entry for `package` (CVE-driven, as
/// the Leap watcher produces; see docs/leap-and-cve.md).
fn leap_entry(package: &str) -> QueueEntry {
    let mut e = QueueEntry::new(
        package,
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Security,
    );
    e.cves = vec!["CVE-2026-12345".to_string()];
    // A Leap entry holds for testing review whatever run
    // files it; the fixture is graduated, so the filing
    // machinery under test files live.
    e.testing_graduated = true;
    e
}

#[test]
fn dispatch_live_maintenance_escalates_on_unproven_gate() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(leap_entry("foo"), DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_leap_16_foo();
    pin_leap_changelog(&mut gateway);
    gateway.file_maintenance_update = Ok(Some(Submitted {
        reference: PullRequestRef::Obs(1400002),
        superseded: Vec::new(),
        warnings: Vec::new(),
        validator_findings: Vec::new(),
        validator_skipped: Vec::new(),
        provenance: None,
        freshness: None,
    }));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    // First dispatch parks stuck on the unproven gate; the
    // re-spawn hits the same unknown, so it escalates.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0].reason.contains("unjudged"),
        "escalation names the unproven gate: {}",
        report.outcomes[0].reason
    );
    assert!(
        report.outcomes[0].reason.contains("changelog-validate"),
        "escalation names the unproven changelog check: {}",
        report.outcomes[0].reason
    );
    assert_eq!(report.outcomes[0].sr_id, None);
    // The entry escalates on the unproven gate: no
    // maintenance filing is recorded for the submitter.
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_live_maintenance_not_maintained_persists_escalation() {
    // Live mode, end-of-life target: the worker reports
    // NotMaintained and the dispatcher persists the
    // escalation — the entry is not marked done and carries
    // no filing id.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut eol = leap_entry("foo");
    eol.target = Target::Leap {
        version: "15.6".to_string(),
    };
    queue.add(eol, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let gateway = FakeObsGateway::new();
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.filed, 0);
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert_eq!(found.sr_id, None);
    assert!(
        found
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("leap-15.6 is not a maintained Leap release")
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// An observer over a fresh ledger in `dir`, with the test-model
/// price and a per-action-unit estimate of 20 input / 10 output
/// tokens (30 tokens, 40 micro-dollars per unit). The numbers are
/// test fixtures, not documented defaults. The ledger lives beside
/// the queue file in the same temp dir, so parallel tests never
/// share one.
fn observer_in(
    dir: &std::path::Path,
    token_cap: u64,
    money_cap: u64,
    estimate_input: u64,
    estimate_output: u64,
) -> Observer {
    use crate::config::{ModelPrice, ObserverSettings};
    use std::collections::BTreeMap;
    let mut prices = BTreeMap::new();
    prices.insert(
        "test-model".to_string(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    let settings = ObserverSettings {
        token_cap: Some(token_cap),
        money_cap_micros: Some(money_cap),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: "test-model".to_string(),
        action_unit_estimate_input_tokens: estimate_input,
        action_unit_estimate_output_tokens: estimate_output,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    };
    let queue = dir.join("queue.json");
    Observer::initialize(&settings, queue.to_str().unwrap(), &DryRun::new(false)).unwrap()
}

fn observer_dir() -> crate::test_support::TestTempDir {
    crate::test_support::test_tempdir().unwrap()
}

/// Queue two routine entries in `dir`'s queue file, for the
/// observer dispatch tests: the live executor is the
/// DryRunExecutor, so live units escalate (no live executor)
/// — the reservation still commits after the outcome.
fn queue_with_two(dir: &std::path::Path) {
    let path = dir.join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
}

#[test]
fn dispatch_with_observer_commits_the_unit_estimate() {
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    // First dispatch parks both stuck: the estimate still
    // commits after each outcome, and no reservation is held.
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.stuck, 2);
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today(), (60, 80));
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    // The re-spawn hits the same unknown, so both escalate;
    // two more units commit.
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.escalated, 2);
    // Four units at 30 tokens / 40 micros each: the estimate is
    // the recorded spend, and no reservation is left held.
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_today(), (120, 160));
}

#[test]
fn dispatch_with_observer_keeps_the_hold_when_the_commit_fails() {
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    // Break the ledger after the observer is up: the commit's
    // save fails. The ledger file becomes a directory, so the
    // atomic write cannot land.
    let ledger = observer.path().to_path_buf();
    fs::remove_file(&ledger).unwrap();
    fs::create_dir(&ledger).unwrap();
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    // The batch stopped after the first entry: foo parked stuck,
    // bar never attempted and still pending.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert!(queue.find("foo").unwrap().handoff.is_some());
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    // The hold is kept — its estimate still counts — and no
    // spend is recorded: a failed commit changes nothing but
    // degrading the observer.
    assert_eq!(observer.reserved(), (30, 40));
    assert_eq!(observer.spent_today(), (0, 0));
}

/// A worker that hands the entry to a live-executor backend:
/// returns Started with a Muse spawn record naming a handover
/// file the test creates. The file itself is the test's: the
/// double only names it, like the executor would.
struct StartedWorker {
    handover_path: String,
}

impl WorkerRunner for StartedWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        let run_id = entry
            .dispatch_intent
            .as_ref()
            .map(|intent| intent.run_id.clone())
            .unwrap_or_else(|| "run-1".to_string());
        // The executor's handover file, valid and naming
        // this run, when its directory exists.
        if std::path::Path::new(&self.handover_path)
            .parent()
            .is_some_and(|parent| parent.exists())
        {
            let file = crate::handover::HandoverFile {
                run_id: run_id.clone(),
                backend: crate::config::AgentBackend::Muse,
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                factory_version: "1.9".to_string(),
                upstream_version: "2.0".to_string(),
                target: Target::Factory,
                kind: UpdateKind::Routine,
                brief_text: "brief".to_string(),
                plan: collect_plan(),
                handoff: None,
                handoff_decision: None,
                workdir: format!("/srv/work/{run_id}"),
                worktree: None,
                completion_path: format!("/srv/work/{run_id}/completion.json"),
                verdict_path: format!("/srv/work/{run_id}/verdict.json"),
                log_path: format!("/srv/work/{run_id}/agent-log.txt"),
                heartbeat: crate::handover::HandoverHeartbeat {
                    package: entry.package.clone(),
                    instance: entry.instance.clone(),
                },
                max_run_secs: 21_600,
                observer_reservation: None,
                expected_grader: format!("muse-ocr-delegate:{run_id}"),
                config_path: String::new(),
                queue_path: String::new(),
                state: crate::handover::HANDOVER_STATE_REQUESTED.to_string(),
                created_at: "2026-12-12T09:58:29Z".to_string(),
                revoked: None,
            };
            let _ = fs::write(&self.handover_path, serde_json::to_string(&file).unwrap());
        }
        WorkerOutcome::Started {
            spawn: crate::queue::SpawnRecord::new_muse(
                &run_id,
                &self.handover_path,
                &format!("/srv/work/{run_id}"),
            ),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner simulates a Started
        // outcome but spawns no container, so no orphan
        // stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

/// A worker that hands the entry to the opencode backend:
/// returns Started with a container spawn record (no
/// handover file). The container id is the test's: the
/// double only names it, like the executor would.
struct OpencodeStartedWorker;

/// Dispatch a fixture spawn through the real dispatcher:
/// the spawn adopts the dispatch intent's pre-assigned run
/// id (handover file renamed and re-identified to match),
/// like a real executor. Returns the run id.
pub(crate) fn dispatch_spawn(
    queue: &mut Queue,
    observer: &mut Observer,
    spawn: SpawnRecord,
) -> String {
    struct Started(SpawnRecord);
    impl WorkerRunner for Started {
        fn run(&self, entry: &QueueEntry, _: &mut Queue) -> WorkerOutcome {
            let mut spawn = self.0.clone();
            if let Some(intent) = &entry.dispatch_intent {
                let old = spawn.run_id.clone();
                spawn.run_id = intent.run_id.clone();
                if let Some(path) = &spawn.handover_path {
                    let new_path = std::path::Path::new(path)
                        .with_file_name(format!("{}.json", intent.run_id));
                    if let Ok(text) = fs::read_to_string(path) {
                        fs::write(&new_path, text.replace(&old, &intent.run_id)).unwrap();
                        let _ = fs::remove_file(path);
                    }
                    spawn.handover_path = Some(new_path.to_string_lossy().into_owned());
                }
            }
            WorkerOutcome::Started { spawn }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner simulates a Started
            // outcome but spawns no container, so no orphan
            // stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let dry = DryRun::new(false);
    let report = Dispatcher::new(
        &Started(spawn),
        &config(1, None),
        &dry,
        false,
        &allow_gate(),
    )
    .dispatch(queue, Some(observer))
    .unwrap();
    assert_eq!(report.parked, 1);
    queue
        .entries()
        .iter()
        .find_map(|e| e.spawn_record.as_ref().map(|spawn| spawn.run_id.clone()))
        .expect("parked spawn")
}

impl WorkerRunner for OpencodeStartedWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        let run_id = entry
            .dispatch_intent
            .as_ref()
            .map(|intent| intent.run_id.clone())
            .unwrap_or_else(|| "run-1".to_string());
        WorkerOutcome::Started {
            spawn: SpawnRecord::new(
                &run_id,
                "container-1",
                &format!("freshcrab-worker-{run_id}"),
                &format!("/srv/work/{run_id}"),
            ),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner simulates a Started
        // outcome but spawns no container, so no orphan
        // stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

/// A worker that hands the entry to the opencode backend:
/// returns Started with an opencode spawn record carrying a
/// container id and no handover file. Records every
/// `stop_spawn` call, so the test can pin the container kill
/// on the outcome-save-failure path.
struct RecordingOpencodeStartedWorker {
    killed: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    obstruct_save: bool,
}

impl WorkerRunner for RecordingOpencodeStartedWorker {
    fn run(&self, _entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        if self.obstruct_save {
            fs::rename(
                queue.path(),
                std::path::Path::new(queue.path()).with_extension("backup"),
            )
            .unwrap();
            fs::create_dir(queue.path()).unwrap();
        }
        let run_id = _entry
            .dispatch_intent
            .as_ref()
            .map(|intent| intent.run_id.clone())
            .unwrap_or_else(|| "run-1".to_string());
        WorkerOutcome::Started {
            spawn: crate::queue::SpawnRecord::new(
                &run_id,
                "cid-1",
                &format!("freshcrab-worker-{run_id}"),
                &format!("/srv/work/{run_id}"),
            ),
        }
    }

    fn stop_spawn(&self, spawn: &crate::queue::SpawnRecord) -> bool {
        // Record the full identity set the authority stops:
        // derived name + recorded id + recorded name.
        self.killed
            .borrow_mut()
            .extend(spawn.container_targets().unwrap_or_default());
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

#[test]
fn dispatch_intent_is_durable_before_the_worker_runs() {
    // Crash-orphan probe: the worker reads the queue file
    // from disk mid-run. The assignment lock (and, with the
    // fix, the dispatch intent naming the pre-assigned run)
    // must already be durable there — a crash after the
    // spawn must leave a record reclaim can act on, never a
    // pending entry with no trace of the orphan.
    struct DiskReadingWorker {
        seen: std::rc::Rc<std::cell::RefCell<String>>,
    }
    impl WorkerRunner for DiskReadingWorker {
        fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
            let run_id = entry
                .dispatch_intent
                .as_ref()
                .expect("worker entry carries the dispatch intent")
                .run_id
                .clone();
            *self.seen.borrow_mut() =
                format!("{run_id}\n{}", fs::read_to_string(queue.path()).unwrap());
            WorkerOutcome::Skipped {
                reason: "already handled".to_string(),
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
    let worker = DiskReadingWorker { seen: seen.clone() };
    Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    let seen = seen.borrow();
    let (run_id, disk) = seen.split_once('\n').unwrap();
    assert!(
        disk.contains("\"locked_by\": \"dispatcher\""),
        "lock not durable before worker ran: {disk}"
    );
    assert!(
        disk.contains(&format!("\"run_id\": \"{run_id}\"")),
        "dispatch intent naming the worker's run not durable before worker ran: {disk}"
    );
    // The outcome save clears the intent: no residue parks
    // the next dispatch.
    assert!(queue.find("foo").unwrap().dispatch_intent.is_none());
    let disk = fs::read_to_string(&path).unwrap();
    assert!(
        !disk.contains("\"dispatch_intent\""),
        "dispatch intent survived the outcome save: {disk}"
    );
}

/// A worker that breaks the queue store mid-run, then
/// delegates: the dispatch intent persist (before the
/// worker) lands, the outcome save (after it) fails.
struct ObstructingWorker<W> {
    inner: W,
    obstruct: Box<dyn Fn(&Queue)>,
}

impl<W: WorkerRunner> WorkerRunner for ObstructingWorker<W> {
    fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        (self.obstruct)(queue);
        self.inner.run(entry, queue)
    }

    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        self.inner.stop_spawn(spawn)
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        self.inner.spawn_backend()
    }

    fn take_grader_spends(&self) -> Vec<crate::worker::GraderSpend> {
        self.inner.take_grader_spends()
    }

    fn grader_model(&self) -> Option<String> {
        self.inner.grader_model()
    }

    fn set_grader_budget(&self, budget: crate::worker::GraderBudget) {
        self.inner.set_grader_budget(budget);
    }

    fn take_grader_budget(&self) -> crate::worker::GraderBudget {
        self.inner.take_grader_budget()
    }
}

#[test]
fn dispatch_with_standing_dispatch_intent_escalates_without_spawning() {
    // Crash residue: an intent with no spawn record stands
    // on a pending entry. Dispatch must not overwrite it or
    // spawn a second worker beside the possible orphan.
    struct PanicWorker {
        stopped: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for PanicWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over a standing dispatch intent");
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.stopped
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry_for("foo", "", "crashed-daemon", 1000, &live)
        .unwrap();
    queue
        .record_dispatch_intent_for("foo", "", "orphan-run", 1000, &live)
        .unwrap();
    queue.unlock_entry_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = PanicWorker {
        stopped: stopped.clone(),
    };
    let report = Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.dispatched, 0);
    assert!(
        report.outcomes[0].reason.contains("orphan-run"),
        "unexpected reason: {}",
        report.outcomes[0].reason
    );
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    // The possible orphan container is stopped by its
    // derived name before the intent clears.
    assert_eq!(
        *stopped.borrow(),
        vec!["freshcrab-worker-orphan-run".to_string()]
    );
    assert!(
        queue.find("foo").unwrap().dispatch_intent.is_none(),
        "orphan stopped: the intent record clears"
    );
}

#[test]
fn dispatch_guard_handover_intent_resolves_without_a_container_stop() {
    // Crash residue from a handover dispatch: the intent
    // names the muse backend and no container identity,
    // so no container can stand under the run. The guard
    // resolves it by revoke alone — a deployment without
    // podman (the shipped image, a handover-only daemon)
    // must not park the intent on an inspect that cannot
    // run. The stop seam fails if called, so a container
    // leg would keep the intent standing.
    struct NoContainerWorker {
        stopped: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for NoContainerWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over a standing dispatch intent");
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.stopped
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            false
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry_for("foo", "", "crashed-daemon", 1000, &live)
        .unwrap();
    queue
        .record_dispatch_intent_with_backend_for(
            "foo",
            "",
            "orphan-run",
            1000,
            Some(crate::config::AgentBackend::Muse),
            &live,
        )
        .unwrap();
    queue.unlock_entry_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = NoContainerWorker {
        stopped: stopped.clone(),
    };
    let report = Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.dispatched, 0);
    assert!(
        stopped.borrow().is_empty(),
        "handover intent resolved through a container stop: {:?}",
        stopped.borrow()
    );
    assert!(
        queue.find("foo").unwrap().dispatch_intent.is_none(),
        "handover orphan revoked: the intent record clears"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_guard_failed_stop_keeps_the_dispatch_intent() {
    // The guard's kill is unconfirmed: clearing the intent
    // would orphan a possibly-live worker with no record.
    // The entry escalates, the intent stands for the retry.
    struct FailingStopWorker;
    impl WorkerRunner for FailingStopWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over a standing dispatch intent");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            false
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry_for("foo", "", "crashed-daemon", 1000, &live)
        .unwrap();
    queue
        .record_dispatch_intent_for("foo", "", "orphan-run", 1000, &live)
        .unwrap();
    queue.unlock_entry_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    let report = Dispatcher::new(
        &FailingStopWorker,
        &config(1, None),
        &live,
        false,
        &allow_gate(),
    )
    .dispatch(&mut queue, None)
    .unwrap();
    assert_eq!(report.escalated, 1);
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert_eq!(
        found.dispatch_intent.as_ref().map(|i| i.run_id.as_str()),
        Some("orphan-run"),
        "unconfirmed kill: the intent record stands"
    );
}

#[test]
fn dispatch_guard_mismatched_intent_and_spawn_resolves_both_runs() {
    // Intent A beside spawn B: distinct orphans. The guard
    // stops and revokes both runs and clears both records
    // only on confirmation of each.
    struct RecordingWorker {
        stopped: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for RecordingWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over standing residue");
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.stopped
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry_for("foo", "", "crashed-daemon", 1000, &live)
        .unwrap();
    queue
        .record_dispatch_intent_for("foo", "", "run-a", 1000, &live)
        .unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new(
                "run-b",
                "cid-b",
                "freshcrab-worker-run-b",
                "/srv/work/run-b",
            ),
            &live,
        )
        .unwrap();
    queue.unlock_entry_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = RecordingWorker {
        stopped: stopped.clone(),
    };
    let report = Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    let mut stopped = stopped.borrow().clone();
    stopped.sort();
    assert_eq!(
        stopped,
        vec![
            "cid-b".to_string(),
            "freshcrab-worker-run-a".to_string(),
            "freshcrab-worker-run-b".to_string()
        ]
    );
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(!found.has_dispatch_intent(), "both intents resolved");
    assert!(found.spawn_record.is_none(), "spawn resolved");
}

#[test]
fn dispatch_guard_revoke_failure_keeps_the_intent() {
    // Stop confirms but the handover revoke fails
    // (permanently unreadable file): the intent stands.
    struct OkStopWorker;
    impl WorkerRunner for OkStopWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over standing residue");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry_for("foo", "", "crashed-daemon", 1000, &live)
        .unwrap();
    let handover = dir.path().join("run-a.json");
    fs::write(&handover, "{}").unwrap();
    let mut intent = crate::queue::DispatchIntent::new("run-a", "1000");
    intent.handover_path = Some(handover.to_string_lossy().to_string());
    queue.add_dispatch_intent_for(&crate::target::Target::Factory, "foo", "", intent);
    queue.unlock_entry_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    let report = Dispatcher::new(&OkStopWorker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(
        queue
            .find("foo")
            .unwrap()
            .dispatch_intent
            .as_ref()
            .map(|i| i.run_id.as_str()),
        Some("run-a"),
        "failed revoke: the intent record stands"
    );
}

#[test]
fn dispatch_outcome_escalated_and_planned_resolve_the_intent() {
    // Executor-error Escalated and live Planned may follow a
    // partial spawn: the intent run resolves before the arm
    // records, and an unconfirmed resolution keeps it.
    struct OutcomeWorker {
        planned: bool,
        stop_ok: bool,
        stopped: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for OutcomeWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            if self.planned {
                WorkerOutcome::Planned {
                    plan: collect_plan(),
                    payload: None,
                }
            } else {
                WorkerOutcome::Escalated {
                    reason: "execute failed".to_string(),
                    handoff: None,
                }
            }
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.stopped
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            self.stop_ok
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // The outcome may follow a partial opencode
            // spawn, so the intent names that backend.
            Some(crate::config::AgentBackend::Opencode)
        }
    }
    for (planned, stop_ok) in [(false, true), (true, true), (false, false)] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let worker = OutcomeWorker {
            planned,
            stop_ok,
            stopped: stopped.clone(),
        };
        Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
            .dispatch(&mut queue, None)
            .unwrap();
        assert_eq!(stopped.borrow().len(), 1, "intent run stop attempted");
        assert!(
            stopped.borrow()[0].starts_with("freshcrab-worker-"),
            "derived container stopped: {:?}",
            stopped.borrow()
        );
        assert_eq!(
            queue.find("foo").unwrap().has_dispatch_intent(),
            !stop_ok,
            "planned={planned} stop_ok={stop_ok}"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn dispatch_started_failed_stop_keeps_the_spawn_record() {
    // Outcome save fails after a landed spawn and the
    // rollback kill is unconfirmed: clearing the spawn
    // would drop its record (and worktree cache) under a
    // possibly-live worker. Spawn and lock stand.
    struct FailingStopStartedWorker;
    impl WorkerRunner for FailingStopStartedWorker {
        fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
            fs::rename(
                queue.path(),
                std::path::Path::new(queue.path()).with_extension("backup"),
            )
            .unwrap();
            fs::create_dir(queue.path()).unwrap();
            let run_id = entry
                .dispatch_intent
                .as_ref()
                .map(|intent| intent.run_id.clone())
                .unwrap_or_else(|| "run-1".to_string());
            WorkerOutcome::Started {
                spawn: SpawnRecord::new(
                    &run_id,
                    "cid-1",
                    &format!("freshcrab-worker-{run_id}"),
                    &format!("/srv/work/{run_id}"),
                ),
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            false
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let backup = std::path::Path::new(&path).with_extension("backup");
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let err = Dispatcher::new(
        &FailingStopStartedWorker,
        &config(1, None),
        &live,
        false,
        &allow_gate(),
    )
    .dispatch(&mut queue, None)
    .unwrap_err();
    assert!(!format!("{err}").is_empty());
    let found = queue.find("foo").unwrap();
    assert!(
        found.spawn_record.is_some(),
        "unconfirmed kill: the spawn record stands"
    );
    assert!(found.lock.is_some(), "unconfirmed kill: the lock stands");
    fs::remove_dir(&path).unwrap();
    fs::rename(&backup, &path).unwrap();
}

#[test]
fn dispatch_refused_spawn_failed_stop_keeps_the_handover_file() {
    // A wrong-run spawn is refused and its kill is
    // unconfirmed: the handover file and the restored
    // intent both stand for the next guard stop/revoke.
    struct FailingStopWrongRunWorker {
        handover_path: String,
    }
    impl WorkerRunner for FailingStopWrongRunWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            let mut spawn = SpawnRecord::new(
                "someone-else",
                "cid-9",
                "freshcrab-worker-someone-else",
                "/srv/work/someone-else",
            );
            spawn.handover_path = Some(self.handover_path.clone());
            WorkerOutcome::Started { spawn }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            false
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            Some(crate::config::AgentBackend::Opencode)
        }
    }
    let path = tmp_path();
    let handover_path = format!(
        "{}/freshcrab-handover-failed-stop-{}",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    fs::write(&handover_path, "{}").unwrap();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let worker = FailingStopWrongRunWorker {
        handover_path: handover_path.clone(),
    };
    Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap_err();
    assert!(
        std::path::Path::new(&handover_path).exists(),
        "unconfirmed kill: the handover file stands"
    );
    let found = queue.find("foo").unwrap();
    let mut runs: Vec<String> = found
        .dispatch_intents()
        .iter()
        .map(|i| i.run_id.clone())
        .collect();
    runs.sort();
    assert_eq!(runs.len(), 2, "both orphan runs recorded: {runs:?}");
    assert!(
        runs.iter().any(|r| r == "someone-else"),
        "actual spawn run recorded"
    );
    let actual = found
        .dispatch_intents()
        .into_iter()
        .find(|i| i.run_id == "someone-else")
        .unwrap();
    assert_eq!(actual.container_id.as_deref(), Some("cid-9"));
    assert_eq!(
        actual.handover_path.as_deref(),
        Some(handover_path.as_str())
    );
    // The actual orphan identity is durable before the
    // error returns — a crash before any rescue save (or
    // the one-shot path) must not lose it beside the
    // never-spawned intent run.
    let disk = fs::read_to_string(&path).unwrap();
    assert!(
        disk.contains("\"run_id\": \"someone-else\""),
        "wrong-run orphan identity not persisted: {disk}"
    );
    assert!(
        disk.contains("\"container_id\": \"cid-9\""),
        "wrong-run container identity not persisted: {disk}"
    );
    let _ = fs::remove_file(&handover_path);
}

#[test]
fn dispatch_guard_leaves_cancellation_residue_untouched() {
    // A cancelling/cancelled entry is
    // cancellation's — the guard skips it without stopping
    // or revoking its residue and without spawning.
    struct PanicWorker {
        stopped: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for PanicWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over cancellation residue");
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.stopped
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    let mut queued = entry("foo", UpdateKind::Routine);
    queued.cancellation = Some(crate::queue::Cancellation {
        run_id: "run-a".to_string(),
        generation: 999,
        phase: crate::queue::CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: crate::queue::KillProgress::Unsent,
    });
    queued.spawn_record = Some(SpawnRecord::new(
        "run-a",
        "cid-a",
        "freshcrab-worker-run-a",
        "/srv/work/run-a",
    ));
    queued.dispatch_intent = Some(crate::queue::DispatchIntent::new("run-b", "1000"));
    queue.add(queued, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = PanicWorker {
        stopped: stopped.clone(),
    };
    let report = Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(report.outcomes[0].reason, "cancellation pending");
    assert!(
        stopped.borrow().is_empty(),
        "guard stopped a cancelling run"
    );
    let found = queue.find("foo").unwrap();
    assert!(found.spawn_record.is_some(), "spawn record stands");
    assert!(found.has_dispatch_intent(), "intent record stands");
    assert!(found.lock.is_none(), "guard lock released");
}

#[test]
fn started_spawn_rollback_confirmed_clears_unconfirmed_keeps() {
    // The Started post-record rollback (status
    // move / outcome save failure) resolves through the
    // authority — confirmed clears spawn + matching
    // intent, unconfirmed keeps both standing.
    struct StopWorker(bool);
    impl WorkerRunner for StopWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("rollback pin runs no worker");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            self.0
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    for stop_ok in [true, false] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .lock_entry_for("foo", "", "dispatcher", 1000, &live)
            .unwrap();
        queue
            .record_dispatch_intent_for("foo", "", "run-a", 1000, &live)
            .unwrap();
        let spawn = SpawnRecord::new(
            "run-a",
            "cid-a",
            "freshcrab-worker-run-a",
            "/srv/work/run-a",
        );
        queue
            .record_spawn_for("foo", "", spawn.clone(), &live)
            .unwrap();
        // record_spawn cleared the matching intent; restore
        // it so the rollback sees the pair the status-move
        // arm holds.
        queue.add_dispatch_intent_for(
            &crate::target::Target::Factory,
            "foo",
            "",
            crate::queue::DispatchIntent::new("run-a", "1000"),
        );
        let intent = crate::queue::DispatchIntent::new("run-a", "1000");
        let queued = queue.find("foo").unwrap().clone();
        let worker = StopWorker(stop_ok);
        let cfg = config(1, None);
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        let cleared = dispatcher.rollback_started_spawn(
            &mut queue,
            &queued,
            &spawn,
            Some(&intent),
            "status move failure",
        );
        assert_eq!(cleared, stop_ok, "stop_ok={stop_ok}");
        let found = queue.find("foo").unwrap();
        assert_eq!(found.spawn_record.is_none(), stop_ok, "stop_ok={stop_ok}");
        assert_eq!(
            found.has_dispatch_intent(),
            !stop_ok,
            "stop_ok={stop_ok}: matching intent follows the spawn"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn matching_pair_union_identity_stops_in_guard_and_rollback() {
    // Same-run spawn+intent pair with complementary and
    // differing recorded identity: the guard and the
    // Started rollback stop the union target set, never
    // one record's half alone.
    struct RecordingWorker {
        stopped: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for RecordingWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run over standing residue");
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.stopped
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let pair = |queue: &mut Queue, live: &DryRun| {
        queue
            .add(entry("foo", UpdateKind::Routine), DedupChecks::none(), live)
            .unwrap();
        queue
            .record_spawn_for(
                "foo",
                "",
                SpawnRecord::new_muse("run-a", "/srv/handover/spawn-a.json", "/srv/work/run-a"),
                live,
            )
            .unwrap();
        let mut intent = crate::queue::DispatchIntent::new("run-a", "1000");
        intent.container_id = Some("cid-a".to_string());
        intent.container_name = Some("renamed-a".to_string());
        queue.add_dispatch_intent_for(&crate::target::Target::Factory, "foo", "", intent);
    };
    // Guard.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    pair(&mut queue, &live);
    queue.save(&live).unwrap();
    let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = RecordingWorker {
        stopped: stopped.clone(),
    };
    let report = Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    let mut stopped = stopped.borrow().clone();
    stopped.sort();
    assert_eq!(
        stopped,
        vec![
            "cid-a".to_string(),
            "freshcrab-worker-run-a".to_string(),
            "renamed-a".to_string()
        ],
        "guard stopped only one half of the matching pair"
    );
    // Rollback: spawn carries its own id/name, the matching
    // intent carries differing recorded identity beside it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .lock_entry_for("foo", "", "dispatcher", 1000, &live)
        .unwrap();
    let spawn = SpawnRecord::new("run-a", "cid-spawn", "name-spawn", "/srv/work/run-a");
    queue
        .record_spawn_for("foo", "", spawn.clone(), &live)
        .unwrap();
    let mut intent = crate::queue::DispatchIntent::new("run-a", "1000");
    intent.container_id = Some("cid-intent".to_string());
    intent.container_name = Some("renamed-intent".to_string());
    queue.add_dispatch_intent_for(&crate::target::Target::Factory, "foo", "", intent.clone());
    let queued = queue.find("foo").unwrap().clone();
    let stopped = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = RecordingWorker {
        stopped: stopped.clone(),
    };
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    assert!(dispatcher.rollback_started_spawn(
        &mut queue,
        &queued,
        &spawn,
        Some(&intent),
        "status move failure",
    ));
    let mut stopped = stopped.borrow().clone();
    stopped.sort();
    assert_eq!(
        stopped,
        vec![
            "cid-intent".to_string(),
            "cid-spawn".to_string(),
            "freshcrab-worker-run-a".to_string(),
            "name-spawn".to_string(),
            "renamed-intent".to_string()
        ],
        "rollback stopped only the spawn half of the matching pair"
    );
    let found = queue.find("foo").unwrap();
    assert!(found.spawn_record.is_none());
    assert!(!found.has_dispatch_intent());
}

#[test]
fn dispatch_intent_persist_failure_spawns_nothing() {
    // No spawn without a durable intent: when the intent
    // persist fails, the worker never runs and the batch
    // aborts loudly.
    struct PanicWorker;
    impl WorkerRunner for PanicWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            panic!("worker must not run without a durable dispatch intent");
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let err = Dispatcher::new(&PanicWorker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap_err();
    assert!(
        format!("{err}").contains("cannot persist the dispatch intent"),
        "unexpected error: {err}"
    );
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert!(found.dispatch_intent.is_none());
    assert_eq!(found.status, "pending");
}

#[test]
fn dispatch_refuses_a_spawn_that_ignores_the_dispatch_intent_run_id() {
    // A spawn carrying a different run id than the durable
    // intent is untracked by any crash recovery: refuse it
    // and resolve both distinct runs; confirmed resolution
    // clears both records, no phantom intent stands.
    struct WrongRunWorker {
        killed: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for WrongRunWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            WorkerOutcome::Started {
                spawn: SpawnRecord::new(
                    "someone-else",
                    "cid-9",
                    "freshcrab-worker-someone-else",
                    "/srv/work/someone-else",
                ),
            }
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.killed
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            Some(crate::config::AgentBackend::Opencode)
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let killed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = WrongRunWorker {
        killed: killed.clone(),
    };
    let err = Dispatcher::new(&worker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap_err();
    assert!(
        format!("{err}").contains("does not match the dispatch intent"),
        "unexpected error: {err}"
    );
    let killed = killed.borrow();
    assert_eq!(killed.len(), 3, "both runs stopped: {killed:?}");
    assert!(killed.iter().any(|item| item == "cid-9"), "{killed:?}");
    assert!(
        killed
            .iter()
            .any(|item| item == "freshcrab-worker-someone-else"),
        "{killed:?}"
    );
    drop(killed);
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert!(found.spawn_record.is_none());
    assert!(
        !found.has_dispatch_intent(),
        "both runs confirmed resolved: no orphan record stands"
    );
}

#[test]
fn dispatch_auth_rejection_clears_the_dispatch_intent() {
    // No spawn happened on an auth rejection: the intent
    // clear stands (durable), so the entry retries once
    // credentials are fixed instead of escalating as an
    // orphan.
    struct AuthWorker;
    impl WorkerRunner for AuthWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            WorkerOutcome::AuthRejected {
                reason: "unauthorized".to_string(),
                forge: AuthForge::Obs,
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let err = Dispatcher::new(&AuthWorker, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, None)
        .unwrap_err();
    assert!(
        format!("{err}").contains("unauthorized"),
        "unexpected: {err}"
    );
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert!(found.dispatch_intent.is_none());
    let disk = fs::read_to_string(&path).unwrap();
    assert!(
        !disk.contains("\"dispatch_intent\""),
        "intent survived the auth abort save: {disk}"
    );
}

#[test]
fn dispatch_outcome_save_failure_after_recorded_outcome_keeps_intent_cleared() {
    // The outcome arms clear the intent in memory so the
    // outcome save persists outcome-without-intent atomically.
    // When an arm already recorded its outcome mutation and
    // only the save failed, the shared cleanup must not
    // restore the intent beside that outcome: the cycle-end
    // rescue save would persist both, and the submitter /
    // dispatch guard would then refuse the recorded outcome
    // beside a phantom orphan. Every arm that records an
    // outcome mutation is pinned: skipped (done), no-devel /
    // not-maintained / escalated (escalated), stuck (parked
    // handoff), escalated-with-handoff, ready-to-file
    // (pending filing), and the verdict-tree-mismatch
    // escalation.
    struct OutcomeWorker {
        kind: &'static str,
    }
    impl WorkerRunner for OutcomeWorker {
        fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
            match self.kind {
                "skipped" => WorkerOutcome::Skipped {
                    reason: "already handled".to_string(),
                },
                "no-devel" => WorkerOutcome::NoDevelProject,
                "not-maintained" => WorkerOutcome::NotMaintained {
                    reason: "not maintained".to_string(),
                },
                "escalated" => WorkerOutcome::Escalated {
                    reason: "needs a human".to_string(),
                    handoff: None,
                },
                "stuck" => StuckWorker.run(entry, queue),
                "escalated-handoff" => WorkerOutcome::Escalated {
                    reason: "needs a human".to_string(),
                    handoff: Some(HandoffRecord::from_entry(
                        entry,
                        HandoffKind::Human,
                        "execute",
                        Vec::new(),
                        "is this failure mechanical?",
                        "",
                        None,
                    )),
                },
                "ready" => ReadyWorker {
                    verdict: go_verdict("tree"),
                }
                .run(entry, queue),
                "ready-mismatch" => ReadyWorker {
                    verdict: go_verdict("other-tree"),
                }
                .run(entry, queue),
                other => panic!("unknown outcome kind {other}"),
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    for (kind, status, filing) in [
        ("skipped", "done", false),
        ("no-devel", "escalated", false),
        ("not-maintained", "escalated", false),
        ("escalated", "escalated", false),
        ("stuck", "pending", false),
        ("escalated-handoff", "escalated", false),
        ("ready", "pending", true),
        ("ready-mismatch", "escalated", false),
    ] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        // Break the queue store mid-run: the dispatch intent
        // persist lands, the outcome save cannot.
        let queue_path = path.clone();
        let worker = ObstructingWorker {
            inner: OutcomeWorker { kind },
            obstruct: Box::new(move |_queue| {
                fs::rename(
                    &queue_path,
                    std::path::Path::new(&queue_path).with_extension("backup"),
                )
                .unwrap();
                fs::create_dir(&queue_path).unwrap();
            }),
        };
        let err = Dispatcher::new(&worker, &config(1, Some(20)), &live, false, &allow_gate())
            .dispatch(&mut queue, None)
            .unwrap_err();
        let found = queue.find("foo").unwrap();
        assert_eq!(found.status, status, "{kind}: {err}");
        assert_eq!(found.pending_filing.is_some(), filing, "{kind}: {err}");
        assert!(
            found.dispatch_intent.is_none(),
            "{kind}: intent restored beside the recorded outcome: {err}"
        );
        // The rescue save persists the recorded outcome
        // without the intent.
        fs::remove_dir(&path).unwrap();
        queue.save(&live).unwrap();
        let disk = fs::read_to_string(&path).unwrap();
        assert!(
            !disk.contains("\"dispatch_intent\""),
            "{kind}: rescue save persisted intent beside outcome: {disk}"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = fs::remove_file(
            std::path::Path::new(&path)
                .with_extension("backup")
                .to_str()
                .unwrap(),
        );
    }
}

#[test]
fn dispatch_outcome_save_failure_revokes_the_orphan_handover_file() {
    // A failed outcome save after a landed spawn removes the
    // handover file: the spawn record lives only
    // in memory, so the next queue load has no parked entry
    // behind the file and the watcher would spawn a worker
    // for nothing. The spawn-refused case is separate; this is
    // the save-failed-after-spawn case.
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let state = crate::api::watch_test_cycle(queue, &path);
    let mut queue = state.queue.lock().unwrap();
    // The handover file the Started arm's executor wrote.
    let handover = dir.path().join("run-1.json");
    fs::write(&handover, "{\"run_id\": \"run-1\"}").unwrap();
    // Break the queue file mid-run: the dispatch intent
    // persist lands, the outcome save cannot. The file
    // becomes a directory, so the atomic write fails.
    let queue_path = path.clone();
    let worker = ObstructingWorker {
        inner: StartedWorker {
            handover_path: handover.to_str().unwrap().to_string(),
        },
        obstruct: Box::new(move |_queue| {
            fs::remove_file(&queue_path).unwrap();
            fs::create_dir(&queue_path).unwrap();
        }),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap_err();
    assert!(
        !handover.exists(),
        "orphan handover file was not revoked/removed: {err}"
    );
    let published = state.read_published().unwrap();
    let rolled_back = published
        .snapshot
        .entries
        .iter()
        .find(|e| e.package == "foo")
        .unwrap();
    assert_eq!(rolled_back.status, "pending");
    assert!(rolled_back.lock.is_none());
    assert!(rolled_back.spawn_record.is_none());
    assert_eq!(published.snapshot.entries, queue.entries());
    // The in-memory spawn record is rolled back with the file:
    // a rescue save must not persist a parked entry pointing
    // at a deleted file.
    assert!(
        queue.find("foo").unwrap().spawn_record.is_none(),
        "a failed outcome save rolls back the in-memory spawn record"
    );
    // The rollback confirmed the orphan resolved, so the
    // dispatch intent clears with the spawn: no phantom
    // orphan record stands for the guard to escalate.
    assert!(
        !queue.find("foo").unwrap().has_dispatch_intent(),
        "a confirmed rollback clears the dispatch intent"
    );
}

#[test]
fn failed_started_rename_cannot_publish_a_cancellable_spawn_or_receipt() {
    struct FailStarted;
    impl WorkerRunner for FailStarted {
        fn run(&self, item: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
            crate::atomic::FAIL_RENAME.set(Some(queue.path().into()));
            OpencodeStartedWorker.run(item, queue)
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner simulates a Started
            // outcome but spawns no container, so no orphan
            // stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    let dir = observer_dir();
    let live = DryRun::new(false);
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let result = Dispatcher::new(&FailStarted, &config(1, None), &live, false, &allow_gate())
        .dispatch(&mut queue, Some(&mut observer));
    assert!(result.is_err());
    assert!(crate::atomic::FAIL_RENAME.take().is_none());
    for _ in 0..2 {
        let disk = Queue::open_read(queue.path()).unwrap();
        let item = disk.find("foo").unwrap();
        assert!(item.run_request(crate::queue::RunAction::Cancel).is_none());
        assert!(item.spawn_record.is_none() && disk.pending_dispatch.is_none());
        queue.save(&live).unwrap();
    }
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(observer.spent_in_current_month(), (0, 0));
}

#[test]
fn dispatch_hold_survives_queue_sync_failure_until_replay() {
    dispatch_hold_failure("queue");
}

#[test]
fn dispatch_hold_survives_failed_ledger_write_without_phantom_spend() {
    dispatch_hold_failure("write");
}

#[test]
fn dispatch_hold_released_before_ledger_sync_retry() {
    dispatch_hold_failure("sync");
}

fn dispatch_hold_failure(failure: &str) {
    let dir = observer_dir();
    let live = DryRun::new(false);
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let item = entry("foo", UpdateKind::Routine);
    queue.add(item.clone(), DedupChecks::none(), &live).unwrap();
    let BudgetDecision::Proceed(res) = observer.check_action_unit().unwrap() else {
        panic!("no budget")
    };
    let charge = observer.dispatch_charge(&res).unwrap();
    queue.pending_dispatch = Some(charge.pending(queue.path(), &item, "run"));
    queue.save(&live).unwrap();
    match failure {
        "queue" => crate::atomic::FAIL_DIR_SYNC.set(Some(path.clone())),
        "write" => crate::atomic::FAIL_RENAME.set(Some(observer.path().to_owned())),
        "sync" => {
            // An existing receipt avoids consuming the sync fault in the atomic writer.
            observer
                .commit_dispatch(queue.pending_dispatch.as_ref().unwrap(), &live)
                .unwrap();
            crate::atomic::FAIL_DIR_SYNC.set(Some(observer.path().to_owned()));
        }
        _ => unreachable!(),
    }
    let err = finish_dispatch_charge(&mut queue, &mut observer, &live, Some(res.id)).unwrap_err();
    assert!(queue.pending_dispatch.is_some());
    if failure == "sync" {
        assert!(err.to_string().contains("ledger directory sync"));
        assert_eq!(observer.reserved(), (0, 0));
    } else {
        assert_eq!(observer.reserved(), (100, 100));
        assert_eq!(observer.spent_in_current_month(), (0, 0));
    }
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    if failure == "write" {
        assert!(observer.degraded().is_some());
        observer = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
        assert!(matches!(
            observer.check_action_unit().unwrap(),
            BudgetDecision::Proceed(_)
        ));
    }
    finish_dispatch_charge(&mut queue, &mut observer, &live, None).unwrap();
    assert!(queue.pending_dispatch.is_none());
    assert_eq!(observer.spent_in_current_month(), (100, 100));
    assert_eq!(
        observer.reserved(),
        if failure == "write" {
            (100, 100)
        } else {
            (0, 0)
        }
    );
}

#[test]
fn shared_ledger_distinguishes_dispatches_across_queues() {
    let dir = observer_dir();
    let live = DryRun::new(false);
    let mut a = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
    let mut b = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
    let pending = |name: &str, obs: &mut Observer| {
        let path = dir.path().join(name);
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let item = entry("foo", UpdateKind::Routine);
        queue.add(item.clone(), DedupChecks::none(), &live).unwrap();
        let BudgetDecision::Proceed(res) = obs.check_action_unit().unwrap() else {
            panic!("no budget")
        };
        let charge = obs.dispatch_charge(&res).unwrap();
        queue.pending_dispatch = Some(charge.pending(queue.path(), &item, "same-run"));
        queue.save(&live).unwrap();
        queue
    };
    let mut first = pending("first.json", &mut a);
    let mut second = pending("second.json", &mut b);
    a.commit_dispatch(first.pending_dispatch.as_ref().unwrap(), &live)
        .unwrap();
    b.commit_dispatch(second.pending_dispatch.as_ref().unwrap(), &live)
        .unwrap();
    assert_eq!(b.spent_in_current_month(), (200, 200));
    finish_dispatch_charge(&mut first, &mut a, &live, None).unwrap();
    finish_dispatch_charge(&mut second, &mut b, &live, None).unwrap();
    assert_eq!(b.spent_in_current_month(), (200, 200));
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(b.path()).unwrap()).unwrap();
    assert!(saved.get("pending_charges").is_none());
}

fn prepare_retry(queue: &mut Queue) {
    use crate::queue::{CancelPhase, RunAction};
    let live = DryRun::new(false);
    queue
        .transition_to_working_for("foo", "", "worker", None, now_unix(), &live)
        .unwrap();
    queue
        .record_spawn_for("foo", "", SpawnRecord::new("one", "id", "name", "."), &live)
        .unwrap();
    queue.save(&live).unwrap();
    for action in [RunAction::Cancel, RunAction::Retry(1)] {
        let body = queue.find("foo").unwrap().run_request(action).unwrap();
        assert!(queue.request_run_action(action, &body, &live).unwrap());
        if matches!(action, RunAction::Cancel) {
            queue
                .reconcile_cancel(
                    &queue.find("foo").unwrap().clone(),
                    CancelPhase::Cancelled,
                    now_unix(),
                    &live,
                )
                .unwrap();
            queue.save(&live).unwrap();
        }
    }
}

#[test]
fn first_live_dispatch_creates_only_a_never_persisted_ledger() {
    let dir = observer_dir();
    queue_with_two(dir.path());
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut settings = crate::config::ObserverSettings {
        action_unit_model: "test-model".into(),
        action_unit_estimate_input_tokens: 100,
        ..Default::default()
    };
    settings.model_prices.insert(
        "test-model".into(),
        crate::config::ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 0,
        },
    );
    let mut observer = Observer::initialize(&settings, path, &DryRun::new(true)).unwrap();
    assert!(observer.path().exists(), "shadow ledger persisted");
    let live = DryRun::new(false);
    let cfg = config(1, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    assert_eq!(
        dispatcher
            .dispatch(&mut queue, Some(&mut observer))
            .unwrap()
            .parked,
        1
    );
    assert_eq!(
        Observer::load(&settings, path, &live)
            .unwrap()
            .spent_in_current_month(),
        (100, 100)
    );
    std::fs::remove_file(observer.path()).unwrap();
    // Concurrency 2 for the second dispatch: the parked entry
    // holds one slot, the other entry still attempts, so the
    // deleted ledger is hit instead of the batch stopping at
    // zero under the live-worker bound.
    let cfg = config(2, None);
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    assert!(
        dispatcher
            .dispatch(&mut queue, Some(&mut observer))
            .is_err()
    );
    assert!(
        !observer.path().exists(),
        "live dispatch does not recreate shadow"
    );
}

#[test]
fn retry_only_dispatch_requires_checkpoint_sync_and_watched_scope() {
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    prepare_retry(&mut queue);
    drop(queue);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut cfg = config(1, None);
    cfg.watch_all_packages = false;
    cfg.packages.clear();
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
    assert!(queue.pending_prioritized(&cfg, now_unix()).is_empty());
    queue.retry_scope.insert("foo".into());
    assert_eq!(queue.pending_prioritized(&cfg, now_unix()).len(), 1);
    assert_eq!(dispatcher.dispatch(&mut queue, None).unwrap().parked, 0);
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    crate::atomic::FAIL_DIR_SYNC.set(Some(path));
    assert!(
        dispatcher
            .dispatch(&mut queue, Some(&mut observer))
            .is_err()
    );
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    assert_eq!(
        dispatcher
            .dispatch(&mut queue, Some(&mut observer))
            .unwrap()
            .parked,
        1
    );
}

#[test]
fn one_shot_defers_persisted_retry_but_dispatches_unrelated_work() {
    for watch_all in [false, true] {
        let dir = observer_dir();
        queue_with_two(dir.path());
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let live = DryRun::new(false);
        let mut queue = Queue::open(path).unwrap();
        prepare_retry(&mut queue);
        drop(queue);
        let mut queue = Queue::open(path).unwrap();
        let mut cfg = config(2, None);
        cfg.watch_all_packages = watch_all;
        if !watch_all {
            cfg.packages = vec!["foo".into(), "bar".into()];
        }
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&OpencodeStartedWorker, &cfg, &live, false, &gate);
        let before = queue.find("foo").unwrap().clone();
        dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(queue.find("foo").unwrap().status, "pending");
        assert_eq!(queue.find("foo").unwrap(), &before);
        assert!(queue.find("bar").unwrap().spawn_record.is_some());
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
        dispatcher
            .dispatch(&mut queue, Some(&mut observer))
            .unwrap();
        assert!(queue.find("foo").unwrap().spawn_record.is_some());
        assert_eq!(observer.spent_in_current_month(), (100, 100));
    }
}

#[test]
fn dispatch_budget_commit_failure_keeps_a_parked_spawn() {
    // A failed budget commit after a landed spawn keeps lock
    // and spawn together: the commit failure
    // stops the batch, it does not release the parked run.
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    // Break the ledger after the observer is up: the commit's
    // save fails. The ledger file becomes a directory, so the
    // atomic write cannot land.
    let ledger = observer.path().to_path_buf();
    fs::remove_file(&ledger).unwrap();
    fs::create_dir(&ledger).unwrap();
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let worker = StartedWorker {
        handover_path: "/srv/handover/run-1.json".to_string(),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    // The batch stopped after the first entry: foo parked with
    // its spawn, bar never attempted and still pending.
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.parked, 1);
    let foo = queue.find("foo").unwrap();
    assert!(foo.lock.is_some());
    assert!(!foo.spawn_record.as_ref().unwrap().run_id.is_empty());
    assert_eq!(queue.find("bar").unwrap().status, "pending");
    let key = queue.pending_dispatch.as_ref().unwrap().key.clone();
    let parked = foo.clone();
    dispatcher.dispatch(&mut queue, None).unwrap();
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert_eq!(disk.pending_dispatch.as_ref().unwrap().key, key);
    assert_eq!(disk.find("foo").unwrap(), &parked);
    assert!(disk.find("bar").unwrap().spawn_record.is_some());
}

#[test]
fn dispatch_publishes_stale_recovery_and_unlock_before_gate_reads() {
    struct Plan;
    impl WorkerRunner for Plan {
        fn run(&self, _: &QueueEntry, _: &mut Queue) -> WorkerOutcome {
            WorkerOutcome::Planned {
                plan: collect_plan(),
                payload: None,
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner spawns no container,
            // so no orphan stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }

    struct WatchingGate<'a>(&'a crate::api::ApiState);
    impl GateSource for WatchingGate<'_> {
        fn gate_input(
            &self,
            queue: &Queue,
            package: &str,
            entry: &QueueEntry,
        ) -> Result<GateInput, GateError> {
            let published = self.0.read_published().unwrap();
            assert!(published.snapshot.entries.iter().all(|e| e.lock.is_none()));
            assert!(
                published
                    .snapshot
                    .entries
                    .iter()
                    .all(|e| e.status == "pending")
            );
            allow_gate().gate_input(queue, package, entry)
        }

        fn build_results(&self, entry: &QueueEntry) -> Result<(BuildMatrix, String), GeectlError> {
            allow_gate().build_results(entry)
        }
    }

    let dir = observer_dir();
    queue_with_two(dir.path());
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    queue.set_status("foo", "in_progress", &live).unwrap();
    queue.lock_entry("foo", "crashed", 1000, &live).unwrap();
    queue.save(&live).unwrap();
    let state = crate::api::watch_test_cycle(queue, &path);
    let mut queue = state.queue.lock().unwrap();
    let report = Dispatcher::new(&Plan, &config(4, None), &live, false, &WatchingGate(&state))
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.planned, 2);
}

#[test]
fn dispatch_started_outcome_parks_the_entry_in_progress() {
    struct WatchingWorker<'a>(&'a crate::api::ApiState);
    impl WorkerRunner for WatchingWorker<'_> {
        fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
            let during = self.0.read_published().unwrap();
            assert!(during.cycle.in_progress);
            assert_eq!(during.snapshot.entries, queue.entries());
            let running = queue.find(&entry.package).unwrap();
            assert!(running.lock.is_some());
            assert!(running.spawn_record.is_none());
            OpencodeStartedWorker.run(entry, queue)
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            // Fake confirmer: this runner simulates a Started
            // outcome but spawns no container, so no orphan
            // stands — never shell host podman.
            true
        }

        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            // Spawns nothing: the intent names no backend.
            None
        }
    }
    // A Started outcome parks the entry in_progress with its
    // lock held and its spawn recorded: the agent runs the
    // steps asynchronously and the collect step finishes it.
    // The opencode record carries no handover file — the
    // container is the spawn.
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let state = crate::api::watch_test_cycle(queue, &path);
    let mut queue = state.queue.lock().unwrap();
    let worker = WatchingWorker(&state);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.parked, 2);
    assert_eq!(
        queue
            .outcomes
            .runs
            .iter()
            .filter(|r| r.package == "foo")
            .count(),
        1
    );
    assert_eq!(
        queue.outcomes.runs[0].id,
        queue
            .find("foo")
            .unwrap()
            .spawn_record
            .as_ref()
            .unwrap()
            .run_id
    );
    let foo = queue.find("foo").unwrap();
    assert_eq!(foo.status, "in_progress");
    assert!(foo.lock.is_some());
    let spawn = foo.spawn_record.as_ref().unwrap();
    assert_eq!(
        spawn.container_name.as_deref(),
        Some(format!("freshcrab-worker-{}", spawn.run_id).as_str())
    );
    assert_eq!(spawn.container_id.as_deref(), Some("container-1"));
    assert!(spawn.handover_path.is_none());
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "started")
    );
}

#[test]
fn dispatch_does_not_redispatch_a_parked_started_entry() {
    // Batch accounting: a parked Started
    // entry stays in_progress, so the next cycle's
    // pending-only batch skips it — no second spawn, no
    // second dispatch, lock and spawn record untouched.
    // The dispatch-start reset must not un-park it either:
    // it skips entries with a live spawn record.
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let worker = OpencodeStartedWorker;
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let first = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    assert_eq!(first.dispatched, 2);
    assert_eq!(first.parked, 2);
    let second = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    assert_eq!(second.dispatched, 0);
    assert_eq!(second.parked, 0);
    assert!(second.outcomes.is_empty());
    let foo = queue.find("foo").unwrap();
    assert_eq!(foo.status, "in_progress");
    assert!(foo.lock.is_some());
    assert!(!foo.spawn_record.as_ref().unwrap().run_id.is_empty());
}

#[test]
fn dispatch_with_observer_stops_when_the_day_allowance_is_spent() {
    // Pinned mid-month: on the last day the second unit
    // would stop on the month cap, not the day allowance.
    let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 15));
    let dir = observer_dir();
    queue_with_two(dir.path());
    // One unit fits in the day allowance, two do not: the
    // estimate is half the allowance plus one token. The caps
    // are wide on the month (1000 tokens), so the day binds.
    let observer = observer_in(dir.path(), 1_000, u64::MAX / 2, 0, 0);
    let allowance = observer.daily_allowance_tokens().unwrap();
    drop(observer);
    let estimate = allowance / 2 + 1;
    let mut observer = observer_in(dir.path(), 1_000, u64::MAX / 2, estimate, 0);
    let live = DryRun::new(false);
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    assert_eq!(observer.spent_today(), (estimate, estimate));
    // The second entry was never attempted: still pending.
    assert_eq!(queue.find("bar").unwrap().status, "pending");
}

#[test]
fn dispatch_with_observer_in_dry_run_records_spend_in_memory_only() {
    let dir = observer_dir();
    queue_with_two(dir.path());
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    let dry = DryRun::new(true);
    let path = dir.path().join("queue.json");
    let path_str = path.to_str().unwrap().to_string();
    let mut queue = Queue::open(&path_str).unwrap();
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, false, &gate);
    let report = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    assert_eq!(report.dispatched, 2);
    assert_eq!(report.planned, 2);
    // The spend is recorded in memory, but the dry-run guard
    // wrote nothing: a reload from disk sees zero spend.
    assert_eq!(observer.spent_today(), (60, 80));
    drop(observer);
    drop(queue);
    let settings = {
        let mut prices = std::collections::BTreeMap::new();
        prices.insert(
            "test-model".to_string(),
            crate::config::ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        crate::config::ObserverSettings {
            token_cap: Some(300_000),
            money_cap_micros: Some(3_000_000_000),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: "test-model".to_string(),
            action_unit_estimate_input_tokens: 20,
            action_unit_estimate_output_tokens: 10,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        }
    };
    let reloaded = Observer::load(&settings, &path_str, &DryRun::new(false)).unwrap();
    assert_eq!(reloaded.spent_today(), (0, 0));
}

#[test]
fn dispatch_failed_escalation_save_releases_reservation_and_lock() {
    // The queue lives in its own removable subdir; the
    // observer ledger stays in the writable temp dir, so only
    // the queue save can fail.
    let dir = observer_dir();
    let qdir = dir.path().join("q");
    fs::create_dir(&qdir).unwrap();
    let qpath = qdir.join("queue.json");
    let qpath_str = qpath.to_str().unwrap().to_string();
    let mut queue = Queue::open(&qpath_str).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 20, 10);
    let queue = Queue::open(&qpath_str).unwrap();
    let state = crate::api::watch_test_cycle(queue, &qpath);
    let mut queue = state.queue.lock().unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let inner = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    // Disk-full mid-run: the queue dir is removed while the
    // worker runs, so the dispatch intent persist lands and
    // the immediate save after the escalation recording
    // fails. A read-only dir does not fail the save for a
    // root runner, so the dir goes away instead.
    let worker = ObstructingWorker {
        inner,
        obstruct: Box::new(move |_queue| {
            fs::remove_dir_all(&qdir).unwrap();
        }),
    };
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let err = dispatcher
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap_err();
    assert!(
        format!("{err}").contains("cannot write"),
        "unexpected error: {err}"
    );
    // The failed save funnels through the shared cleanup, so the
    // reservation and the lock are released, not leaked: without
    // the fix the reservation stays held at (30, 40) — the 20/10
    // token estimate. The entry stays parked with its handoff
    // record in memory (the park succeeded in memory before the
    // save failed) with no filing recorded.
    assert_eq!(observer.reserved(), (0, 0));
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert_eq!(found.status, "pending");
    assert!(found.handoff.is_some());
    assert_eq!(
        state.read_published().unwrap().snapshot.entries,
        queue.entries()
    );
    assert!(found.pending_filing.is_none());
    assert_eq!(found.sr_id, None);
}

/// An executor that takes one second for `slow-a` and panics for
/// `slow-b`: the panic strands `slow-b`'s lock mid-batch, like a
/// crash, so the test can read the timestamp the lock carries.
struct SlowThenCrashExecutor;
impl UpdateExecutor for SlowThenCrashExecutor {
    fn execute(
        &self,
        plan: &UpdatePlan,
        _gateway: &dyn ObsGateway,
        _dry_run: &DryRun,
        _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        _handoff: Option<&HandoffRecord>,
        _handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        if plan.package == "slow-a" {
            std::thread::sleep(std::time::Duration::from_secs(1));
            Ok(Execution::Completed(
                CompletedSteps::all(),
                go_verdict(&QueueEntry::gate_tree_key(&gate_tree_files(&plan.package))),
                crate::worker::CompletedEvidence::clean(),
            ))
        } else {
            panic!("simulated crash mid-batch for {}", plan.package);
        }
    }

    fn stop_spawn(&self, _spawn: &crate::queue::SpawnRecord) -> bool {
        // Fake confirmer: this stub spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

#[test]
fn dispatch_late_lock_carries_a_fresh_timestamp() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("slow-a", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("slow-b", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "slow-a");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = SlowThenCrashExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // The batch takes a second before slow-b locks: slow-a's
    // worker run sleeps, then slow-b's worker panics, stranding
    // slow-b's lock like a crash mid-batch. The panic is caught
    // here (the test's point is the crash, not the unwind), so
    // the test keeps the queue and can read the stranded lock.
    let start = now_unix();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        dispatcher.dispatch(&mut queue, None)
    }))
    .is_err();
    assert!(panicked, "slow-b's worker did not panic");
    // slow-b locked after slow-a's one-second worker run: the lock
    // timestamp is fresh, not the batch-start clock — a batch-start
    // timestamp would read `start` (the lock was taken a second
    // after the batch started).
    let lock = queue.find("slow-b").unwrap().lock.clone().unwrap();
    let locked_at: u64 = lock.locked_at.parse().unwrap();
    assert!(
        locked_at > start,
        "late lock carries batch-start timestamp: locked_at={locked_at} start={start}"
    );
    // slow-a parked stuck before the crash; slow-b is still
    // pending with its stranded lock for the next run's reclaim.
    assert_eq!(queue.find("slow-a").unwrap().status, "pending");
    assert!(queue.find("slow-a").unwrap().handoff.is_some());
    assert!(queue.find("slow-a").unwrap().pending_filing.is_none());
    assert_eq!(queue.find("slow-b").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn skipped_package_keeps_ledger_records_for_escalated_entries() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            entry("bar", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    // Two slots: foo escalates, then bar's gate fails and skips
    // bar — the run completes.
    let cfg = config(2, Some(20));
    let gate = FakeGateSource {
        input: proceed_input("foo"),
        results: empty_results(),
        results_package: "foo".to_string(),
        fail_gate_for: Some("bar".to_string()),
        stop_for: None,
    };
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.filed, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(report.stuck, 1);
    // Foo's stuck decision and bar's skipped decision
    // are both in the ledger — in memory and on disk.
    let decisions = queue.decisions();
    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[0].package, "foo");
    assert_eq!(decisions[0].decision, "stuck");
    assert_eq!(decisions[0].landed_id, None);
    assert_eq!(decisions[1].package, "bar");
    assert_eq!(decisions[1].decision, "skipped");
    drop(queue);
    let queue = Queue::open(&path).unwrap();
    let decisions = queue.decisions();
    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[0].package, "foo");
    assert_eq!(decisions[0].decision, "stuck");
    assert_eq!(decisions[1].package, "bar");
    assert_eq!(decisions[1].decision, "skipped");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}
#[test]
fn route_handoff_parks_llm_record_within_cap_and_budget() {
    // Direct routing: an LLM record on its first attempt parks
    // with its context; the same unknown on its second attempt,
    // a spent time, token, or money remainder, and a human
    // record all escalate with the record attached.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in [
        "park",
        "capped",
        "no-time",
        "no-tokens",
        "no-money",
        "human",
    ] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let cfg = config(4, Some(20));
    let mut report = empty_report();
    let record = |kind: HandoffKind, attempt: u32, time: Option<u64>| {
        HandoffRecord::new(
            kind,
            "build",
            HandoffProgress::default(),
            vec!["tried the build".to_string()],
            "is this build failure mechanical?",
            "build log line 42",
            attempt,
            "worker",
            time,
        )
    };
    route_handoff(
        &mut queue,
        &cfg,
        &live,
        &crate::target::Target::Factory,
        "park",
        "",
        "is this build failure mechanical?",
        record(HandoffKind::Llm, 1, Some(3000)),
        &mut report,
        &mut true,
    )
    .unwrap();
    route_handoff(
        &mut queue,
        &cfg,
        &live,
        &crate::target::Target::Factory,
        "capped",
        "",
        "is this build failure mechanical?",
        record(HandoffKind::Llm, 2, Some(3000)),
        &mut report,
        &mut true,
    )
    .unwrap();
    route_handoff(
        &mut queue,
        &cfg,
        &live,
        &crate::target::Target::Factory,
        "no-time",
        "",
        "is this build failure mechanical?",
        record(HandoffKind::Llm, 1, Some(0)),
        &mut report,
        &mut true,
    )
    .unwrap();
    route_handoff(
        &mut queue,
        &cfg,
        &live,
        &crate::target::Target::Factory,
        "no-tokens",
        "",
        "is this build failure mechanical?",
        record(HandoffKind::Llm, 1, Some(3000)).with_tokens_remaining(Some(0)),
        &mut report,
        &mut true,
    )
    .unwrap();
    route_handoff(
        &mut queue,
        &cfg,
        &live,
        &crate::target::Target::Factory,
        "no-money",
        "",
        "is this build failure mechanical?",
        record(HandoffKind::Llm, 1, Some(3000))
            .with_tokens_remaining(Some(3000))
            .with_micros_remaining(Some(0)),
        &mut report,
        &mut true,
    )
    .unwrap();
    route_handoff(
        &mut queue,
        &cfg,
        &live,
        &crate::target::Target::Factory,
        "human",
        "",
        "is this build failure mechanical?",
        record(HandoffKind::Human, 1, Some(3000)),
        &mut report,
        &mut true,
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 5);
    assert_eq!(report.outcomes.len(), 6);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert!(
        report.outcomes[1..]
            .iter()
            .all(|o| o.outcome == "escalated")
    );
    let parked = queue.find("park").unwrap();
    assert_eq!(parked.status, "pending");
    assert!(parked.lock.is_none());
    assert_eq!(parked.handoff.as_ref().unwrap().attempt, 1);
    for package in ["capped", "no-time", "no-tokens", "no-money", "human"] {
        let found = queue.find(package).unwrap();
        assert_eq!(found.status, "escalated", "{package}");
        assert!(found.handoff.is_some(), "{package}");
        assert!(found.escalation_reason.is_some(), "{package}");
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A worker that always stops mid-item: the seam the LLM worker
/// reports through (`WorkerOutcome::Stuck`), which the live
/// worker never produces yet.
struct StuckWorker;

impl WorkerRunner for StuckWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        WorkerOutcome::Stuck {
            handoff: HandoffRecord::from_entry(
                entry,
                HandoffKind::Llm,
                "execute",
                Vec::new(),
                "is this failure mechanical?",
                "",
                None,
            ),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

#[test]
fn dispatch_by_forge_sums_match_the_totals() {
    // The per-forge map is a breakdown of the totals, not a
    // second count: its dispatched and skipped sums equal the
    // report totals, so the cycle log line and the status view
    // can never disagree with the pipeline line.
    let mut report = empty_report();
    report.count_dispatched("obs", "default");
    report.count_dispatched("obs", "other");
    report.count_dispatched("obs", "default");
    report.count_skipped("obs", "default");
    report.count_skipped("obs", "other");
    report.count_cap_stopped("obs", "default");
    assert_eq!(report.dispatched, 3);
    assert_eq!(report.skipped, 2);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|counts| counts.dispatched)
            .sum::<usize>(),
        report.dispatched,
        "per-forge dispatched sum must equal the dispatched total"
    );
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|counts| counts.skipped)
            .sum::<usize>(),
        report.skipped,
        "per-forge skipped sum must equal the skipped total"
    );
    assert_eq!(
        report
            .dispatch_by_forge
            .values()
            .map(|counts| counts.cap_stopped)
            .sum::<usize>(),
        report.cap_stopped,
        "per-forge cap-stopped sum must equal the cap-stopped total"
    );
    assert_eq!(
        report.dispatch_by_forge.len(),
        2,
        "one map entry per (forge, instance) pair"
    );
}

#[test]
fn dispatch_stuck_handoff_reads_the_lock_just_taken() {
    // The worker builds its handoff record from the entry it is
    // handed: that entry must carry the lock this dispatch just
    // took, so the record names the dispatcher and carries the
    // remainder of the item's reclaim window — not the pre-lock
    // clone, which names a bare worker and carries no remainder.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = StuckWorker;
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 1);
    let record = queue.find("foo").unwrap().handoff.as_ref().unwrap();
    assert_eq!(record.worker, "dispatcher");
    let remaining = record.time_remaining_secs.unwrap();
    assert!(
        (3500..=3600).contains(&remaining),
        "remainder {remaining} is not the fresh lock window"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A worker that hands back a filing ready to file: the seam
/// the testing-mode cap/mark tests drive the dispatcher through.
/// The verdict it carries is the filing's tree-bound OCR
/// verdict.
struct ReadyWorker {
    verdict: OcrVerdict,
}

impl WorkerRunner for ReadyWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        WorkerOutcome::ReadyToFile {
            plan: UpdatePlan {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                factory_version: entry.factory_version.clone(),
                upstream_version: entry.upstream_version.clone(),
                source: "repology".to_string(),
                devel_project: Some("devel:languages:python".to_string()),
                devel_package: Some(entry.package.clone()),
                branch_project: Some("home:alice:branches:devel:languages:python".to_string()),
                kind: UpdateKind::Routine,
                target: Target::Factory,
                changes_entry: "- Update to 2.0.".to_string(),
                description: "Update to 2.0.".to_string(),
                cves: Vec::new(),
                cve_regression_test: None,
                dispatch_run_id: None,
                mode: None,
                batch: None,
                sle_incident: None,
            },
            filing: Box::new(PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:alice:branches:devel:languages:python".to_string(),
                source_packages: vec![entry.package.clone()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "Update to 2.0.".to_string(),
                changes_entry: "- Update to 2.0.".to_string(),
                cves: Vec::new(),
                tree: "tree".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            }),
            ocr_verdict: Box::new(self.verdict.clone()),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

/// A worker that spends the cap slot while it runs: the
/// pre-check passed with a slot free, but the handoff reserve
/// then fails — the pre-check/entry drift the reserve-failure
/// path aborts on instead of panicking.
struct DriftWorker {
    inner: ReadyWorker,
    cap: Option<u32>,
}

impl WorkerRunner for DriftWorker {
    fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
        // Spend the slot the handoff would take: the drift
        // between the pre-check and the handoff.
        assert!(queue.reserve_sr_slot(self.cap, entry));
        self.inner.run(entry, queue)
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

/// A worker that hands back an SLE maintenance-obs filing
/// ready to file for a Leap 16.0 entry: the arm whose kind
/// is decided by SLE membership in the worker, after the
/// dispatcher's target-derived cap pre-check.
struct MaintenanceObsReadyWorker {
    verdict: OcrVerdict,
}

impl WorkerRunner for MaintenanceObsReadyWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        WorkerOutcome::ReadyToFile {
            plan: UpdatePlan {
                package: entry.package.clone(),
                instance: entry.instance.clone(),
                factory_version: entry.factory_version.clone(),
                upstream_version: entry.upstream_version.clone(),
                source: "repology".to_string(),
                devel_project: None,
                devel_package: None,
                branch_project: Some("home:scarabeus_iv:branches:OBS_Maintained:foo".to_string()),
                kind: UpdateKind::Security,
                target: Target::Leap {
                    version: "16.0".to_string(),
                },
                changes_entry: "- Update to 2.0.".to_string(),
                description: "Update foo to 2.0.".to_string(),
                cves: entry
                    .cves
                    .iter()
                    .map(|cve| geectl::obs::CveId::parse(cve).expect("fixture CVE parses"))
                    .collect(),
                cve_regression_test: None,
                dispatch_run_id: None,
                mode: None,
                batch: None,
                sle_incident: Some(crate::worker::SleIncidentPlan {
                    sle_project: "SUSE:SLE-15-SP6:GA".to_string(),
                    update_project: "SUSE:SLE-15-SP6:Update".to_string(),
                    source_project: "SUSE:SLE-15-SP6:Update".to_string(),
                    source_package: "foo".to_string(),
                    target_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                    target_package: "foo.SUSE_SLE-15-SP6_Update".to_string(),
                    proven_maintenance_target: "fixture:Maintenance".to_string(),
                }),
            },
            filing: Box::new(PendingFiling {
                kind: "maintenance-obs".to_string(),
                source_project: "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                source_packages: vec!["foo.SUSE_SLE-15-SP6_Update".to_string()],
                target_project: "fixture:Maintenance".to_string(),
                target_releaseproject: Some("SUSE:SLE-15-SP6:Update".to_string()),
                description: "Update foo to 2.0.".to_string(),
                changes_entry: "- Update to 2.0.".to_string(),
                cves: vec!["CVE-2026-12345".to_string()],
                tree: "tree".to_string(),
                identity: crate::queue::StampIdentity {
                    source_revs: [(
                        "foo.SUSE_SLE-15-SP6_Update".to_string(),
                        crate::test_support::TEST_SOURCE_SRCMD5.to_string(),
                    )]
                    .into_iter()
                    .collect(),
                    gitea_head_sha: None,
                },
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            }),
            ocr_verdict: Box::new(self.verdict.clone()),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

#[test]
fn dispatch_testing_ready_to_file_marks_and_keeps_cap() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    // Daily cap 1: a live filing would spend it.
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, true, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(1));
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    // The dispatcher marks the entry; the submitter counts the
    // hold, so the dispatcher holds nothing itself.
    assert_eq!(report.held, 0);
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    assert!(found.testing);
    queue.load().unwrap();
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Ready);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_failed_outcome_releases_reserved_cap_slot() {
    // A failed outcome recording after the handoff releases
    // the cap slot the handoff reserved: without the release
    // the daemon's shared Queue carries the reservation into
    // the next run and the daily cap shrinks by one per failed
    // handoff until restart. The save fails because the queue
    // directory is gone by dispatch time: a permission flip
    // would not fail it — root ignores read-only bits — but a
    // missing directory fails the tmp-file create for every
    // user, so the test pins the release as root too.
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-dispatch-save-fail").unwrap();
    let path = format!("{}/queue.json", dir.display());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // The queue directory goes away mid-run: the dispatch
    // intent persist lands, the outcome's save cannot
    // create its tmp file, so the dispatch errors after the
    // reserve. The lock file goes with the directory — the
    // open Queue holds its flock on the unlinked file.
    let mut queue = Queue::open(&path).unwrap();
    let worker = ObstructingWorker {
        inner: ReadyWorker {
            verdict: go_verdict("tree"),
        },
        obstruct: Box::new(move |_queue| {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(format!("{path}.lock"));
            let _ = fs::remove_file(format!("{path}.guard.lock"));
            // The directory is marked at creation (see
            // `test_tmp_fixture_dir`): drop the marker and
            // the lock first, or remove_dir refuses a
            // non-empty directory.
            crate::test_support::test_tmp_unmark_owned(std::path::Path::new(&dir));
            fs::remove_dir(&dir).unwrap();
        }),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let result = dispatcher.dispatch(&mut queue, None);
    assert!(result.is_err(), "the outcome save must fail: {result:?}");
    // The filing was recorded before the failed save, so the
    // reserve was reached — and the cleanup released it.
    assert!(queue.find("foo").unwrap().pending_filing.is_some());
    assert_eq!(queue.sr_slots_remaining(Some(1)), Some(1));
    drop(queue);
}

#[test]
fn dispatch_abort_still_meters_the_grader_spend() {
    // The grader spend already happened when the outcome
    // recording aborts the dispatch: metering drains per
    // entry, before the abort return, never only at the
    // batch end an abort never reaches.
    struct GraderSpendWorker {
        spent: std::cell::Cell<bool>,
    }
    impl WorkerRunner for GraderSpendWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            WorkerOutcome::Escalated {
                reason: "daemon grader NO-GO".to_string(),
                handoff: None,
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
        fn take_grader_spends(&self) -> Vec<crate::worker::GraderSpend> {
            if self.spent.replace(true) {
                Vec::new()
            } else {
                vec![crate::worker::GraderSpend {
                    package: "foo".to_string(),
                    model: "test-model".to_string(),
                    reservation: None,
                    spawned: true,
                }]
            }
        }
    }
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-dispatch-grader-meter").unwrap();
    let path = format!("{}/queue.json", dir.display());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let observer_dir = observer_dir();
    let mut observer = observer_in(observer_dir.path(), 300_000, 3_000_000_000, 20, 10);
    let mut queue = Queue::open(&path).unwrap();
    let worker = ObstructingWorker {
        inner: GraderSpendWorker {
            spent: std::cell::Cell::new(false),
        },
        obstruct: Box::new(move |_queue| {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(format!("{path}.lock"));
            let _ = fs::remove_file(format!("{path}.guard.lock"));
            crate::test_support::test_tmp_unmark_owned(std::path::Path::new(&dir));
            fs::remove_dir(&dir).unwrap();
        }),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let result = dispatcher.dispatch(&mut queue, Some(&mut observer));
    assert!(result.is_err(), "the outcome save must fail: {result:?}");
    // The reservation released on the abort; the grader
    // estimate (20 input / 10 output at the test price)
    // is the recorded spend.
    assert_eq!(observer.spent_today(), (30, 40));
    drop(queue);
}

#[test]
fn dispatch_abort_releases_the_grader_reservation_unspent() {
    // A real grader reservation taken before the worker runs
    // releases unspent when the outcome recording aborts the
    // dispatch: unused (cached reuse / other legs red) and
    // not-spawned (definite pre-launch failure) alike. The
    // headroom comes back whole and nothing charges.
    struct ReservedGraderWorker {
        not_spawned: bool,
        budget: std::cell::RefCell<crate::worker::GraderBudget>,
        seen: std::cell::RefCell<Option<crate::worker::GraderBudget>>,
        spends: std::cell::RefCell<Vec<crate::worker::GraderSpend>>,
    }
    impl WorkerRunner for ReservedGraderWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            let budget = self.budget.borrow().clone();
            *self.seen.borrow_mut() = Some(budget.clone());
            if self.not_spawned {
                // Consume the reservation like the real
                // worker: a definite pre-launch failure
                // queues the not-spawned spend and the
                // budget reads spent, so the unused drain
                // cannot release it a second time.
                let crate::worker::GraderBudget::Reserved(id) = budget else {
                    panic!("expected a grader reservation, got {budget:?}");
                };
                *self.budget.borrow_mut() = crate::worker::GraderBudget::Spent;
                self.spends.borrow_mut().push(crate::worker::GraderSpend {
                    package: "foo".to_string(),
                    model: "test-model".to_string(),
                    reservation: Some(id),
                    spawned: false,
                });
            }
            WorkerOutcome::Escalated {
                reason: "daemon grader did not spawn".to_string(),
                handoff: None,
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
        fn take_grader_spends(&self) -> Vec<crate::worker::GraderSpend> {
            std::mem::take(&mut *self.spends.borrow_mut())
        }
        fn grader_model(&self) -> Option<String> {
            Some("test-model".to_string())
        }
        fn set_grader_budget(&self, budget: crate::worker::GraderBudget) {
            *self.budget.borrow_mut() = budget;
        }
        fn take_grader_budget(&self) -> crate::worker::GraderBudget {
            std::mem::replace(
                &mut *self.budget.borrow_mut(),
                crate::worker::GraderBudget::Unchecked,
            )
        }
    }
    for not_spawned in [false, true] {
        let dir =
            crate::test_support::test_tmp_fixture_dir("freshcrab-dispatch-grader-release").unwrap();
        let path = format!("{}/queue.json", dir.display());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);
        let observer_dir = observer_dir();
        let mut observer = observer_in(observer_dir.path(), 300_000, 3_000_000_000, 20, 10);
        let mut queue = Queue::open(&path).unwrap();
        let worker = ObstructingWorker {
            inner: ReservedGraderWorker {
                not_spawned,
                budget: std::cell::RefCell::new(crate::worker::GraderBudget::Unchecked),
                seen: std::cell::RefCell::new(None),
                spends: std::cell::RefCell::new(Vec::new()),
            },
            obstruct: Box::new(move |_queue| {
                let _ = fs::remove_file(&path);
                let _ = fs::remove_file(format!("{path}.lock"));
                let _ = fs::remove_file(format!("{path}.guard.lock"));
                crate::test_support::test_tmp_unmark_owned(std::path::Path::new(&dir));
                fs::remove_dir(&dir).unwrap();
            }),
        };
        let cfg = config(4, Some(1));
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        let result = dispatcher.dispatch(&mut queue, Some(&mut observer));
        assert!(
            result.is_err(),
            "the outcome save must fail (not_spawned={not_spawned}): {result:?}"
        );
        assert!(
            matches!(
                worker.inner.seen.borrow().as_ref(),
                Some(crate::worker::GraderBudget::Reserved(_))
            ),
            "a real grader reservation was taken (not_spawned={not_spawned}): {:?}",
            worker.inner.seen.borrow()
        );
        assert_eq!(
            observer.reserved(),
            (0, 0),
            "reservation released on abort (not_spawned={not_spawned})"
        );
        assert_eq!(
            observer.spent_today(),
            (0, 0),
            "nothing charged on abort (not_spawned={not_spawned})"
        );
        // Headroom restored: a fresh grader check proceeds.
        let decision = observer
            .check_grader("test-model")
            .unwrap()
            .expect("nonzero estimate reserves");
        let crate::observer::BudgetDecision::Proceed(reservation) = decision else {
            panic!("headroom not restored (not_spawned={not_spawned}): {decision:?}");
        };
        assert!(observer.release(reservation.id));
        drop(queue);
    }
}

#[test]
fn dispatch_failed_outcome_rolls_back_the_spawn_record() {
    // A failed outcome recording after a landed spawn rolls
    // the in-memory spawn record back alongside the handover
    // file: the outcome save failed, so the
    // spawn record lives only in memory, and the cycle-end
    // rescue save would otherwise persist a parked entry
    // pointing at a deleted file — the next dispatch would
    // hit a record_spawn_for refusal while the new spawn
    // leaks. The lock stays held: the keep-together
    // rule is about never unlocking while a spawn persists,
    // and with the record rolled back there is no spawn to
    // orphan — the entry is stranded in_progress until the
    // next cycle's reset re-queues it. Mirrors
    // dispatch_failed_outcome_releases_reserved_cap_slot: the
    // save fails because the queue directory is gone by
    // dispatch time — but the handover file lives outside it,
    // so its removal is observable.
    let dir = crate::test_support::test_tmp_fixture_dir("freshcrab-dispatch-spawn-fail").unwrap();
    let handover_path = format!(
        "{}/freshcrab-handover-run-1-{}",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    fs::write(&handover_path, "{}").unwrap();
    let path = format!("{}/queue.json", dir.display());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    // The queue directory goes away mid-run: the dispatch
    // intent persist lands, the outcome's save cannot
    // create its tmp file, so the dispatch errors after the
    // spawn landed. The lock file goes with the directory —
    // the open Queue holds its flock on the unlinked file.
    let mut queue = Queue::open(&path).unwrap();
    let worker = ObstructingWorker {
        inner: StartedWorker {
            handover_path: handover_path.clone(),
        },
        obstruct: Box::new(move |_queue| {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_file(format!("{path}.lock"));
            let _ = fs::remove_file(format!("{path}.guard.lock"));
            crate::test_support::test_tmp_unmark_owned(std::path::Path::new(&dir));
            fs::remove_dir(&dir).unwrap();
        }),
    };
    let cfg = config(4, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let result = dispatcher.dispatch(&mut queue, None);
    assert!(result.is_err(), "the outcome save must fail: {result:?}");
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert_eq!(found.status, "pending");
    assert!(queue.pending_dispatch.is_none());
    assert!(queue.decisions().is_empty());
    assert!(
        found.spawn_record.is_none(),
        "a failed outcome save rolls back the in-memory spawn record"
    );
    assert!(
        !std::path::Path::new(&handover_path).exists(),
        "a failed outcome save revokes/removes the orphan handover file"
    );
    drop(queue);
}

#[test]
fn dispatch_failed_outcome_stops_the_orphan_container() {
    // A failed outcome save after a landed opencode spawn
    // stops the container: with the spawn record
    // rolled back, no parked entry tracks the detached
    // container, so it would run to completion uncollected.
    let dir = observer_dir();
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000, 100, 0);
    let store = dir.path().join("queue.json");
    let backup = store.with_extension("backup");
    let path = store.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    prepare_retry(&mut queue);
    let before = queue.find("foo").unwrap().clone();
    let killed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = RecordingOpencodeStartedWorker {
        killed: killed.clone(),
        obstruct_save: true,
    };
    let mut cfg = config(4, None);
    cfg.packages = vec!["foo".into()];
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let result = dispatcher.dispatch(&mut queue, Some(&mut observer));
    assert!(result.is_err(), "the outcome save must fail: {result:?}");
    assert_eq!(observer.reserved(), (0, 0));
    assert!(queue.pending_dispatch.is_none());
    fs::remove_dir(path).unwrap();
    fs::rename(&backup, path).unwrap();
    queue.save(&live).unwrap();
    drop(queue);
    let mut queue = Queue::open(path).unwrap();
    assert!(queue.pending_dispatch.is_none());
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    dispatcher.dispatch(&mut queue, None).unwrap();
    let found = queue.find("foo").unwrap();
    assert_eq!(found.cancellation, before.cancellation);
    assert_eq!(found.run_generation, before.run_generation);
    assert!(found.lock.is_none());
    assert_eq!(found.status, "pending");
    assert!(queue.decisions().is_empty());
    assert!(
        found.spawn_record.is_none(),
        "a failed outcome save rolls back the in-memory spawn record"
    );
    let killed = killed.borrow();
    assert_eq!(killed.len(), 2, "derived name + recorded id: {killed:?}");
    assert!(killed.iter().any(|item| item == "cid-1"), "{killed:?}");
    drop(killed);
    drop(queue);
}

#[test]
fn dispatch_spawn_only_residue_guard_resolves_the_spawn() {
    // Spawn-only residue: the guard resolves the standing
    // spawn run (stop + revoke) before any worker runs,
    // escalates, and clears the spawn only on confirmed
    // resolution.
    let path = tmp_path();
    let handover_path = format!(
        "{}/freshcrab-handover-run-2-{}",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    fs::write(&handover_path, "{}").unwrap();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-0", "/srv/handover/run-0.json", "/srv/work/run-0"),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = StartedWorker {
        handover_path: handover_path.clone(),
    };
    let cfg = config(4, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.dispatched, 0);
    assert!(
        report.outcomes[0].reason.contains("run-0"),
        "unexpected reason: {}",
        report.outcomes[0].reason
    );
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert_eq!(found.status, "escalated");
    assert!(
        found.spawn_record.is_none(),
        "confirmed resolution clears the spawn record"
    );
    let _ = fs::remove_file(&handover_path);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_spawn_only_residue_guard_stops_the_container() {
    // Spawn-only residue under an opencode worker: the
    // guard stops the standing spawn's full container
    // identity set — derived name, recorded id, and the
    // renamed recorded name — and clears the record on
    // confirmation.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-0", "cid-0", "renamed-0", "/srv/work/run-0"),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let killed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = RecordingOpencodeStartedWorker {
        killed: killed.clone(),
        obstruct_save: false,
    };
    let cfg = config(4, None);
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.dispatched, 0);
    let found = queue.find("foo").unwrap();
    assert!(found.lock.is_none());
    assert_eq!(found.status, "escalated");
    assert!(found.spawn_record.is_none());
    assert_eq!(
        *killed.borrow(),
        vec![
            "freshcrab-worker-run-0".to_string(),
            "cid-0".to_string(),
            "renamed-0".to_string()
        ],
        "guard dropped a recorded container identity"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_keeps_reservations_for_the_pipeline_reset() {
    // The reset moved out of `dispatch` into `run_pipeline_once`
    // (before collect): a run's reservations never outlive the
    // run because the pipeline resets them, and dispatch must
    // account for the slots collect reserved instead of
    // resetting them away. Dispatch on its own keeps a
    // reservation across calls — the second dispatch cap-stops
    // the same entry on the slot the first run reserved, until
    // the pipeline reset frees it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    // Daily cap 1: one live filing spends it.
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let first = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(first.outcomes[0].outcome, "pending-filing");
    // The deferred filing's slot is still reserved: the
    // reservation survived its run.
    assert_eq!(queue.sr_slots_remaining(Some(1)), Some(0));
    // Dispatch does not reset: the second call sees the
    // leftover slot and cap-stops the entry instead of
    // handing it over again.
    let second = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(second.cap_stopped, 1);
    assert_eq!(second.outcomes[0].outcome, "cap-stopped");
    // The pipeline reset frees the leftover slot, so the next
    // run hands the entry over again.
    queue.reset_sr_reservations();
    let third = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(third.cap_stopped, 0);
    assert_eq!(third.outcomes[0].outcome, "pending-filing");
    assert_eq!(third.outcomes[0].package, "foo");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn maintenance_obs_handoff_over_cap_records_and_submitter_cap_stops() {
    // The over-cap maintenance-obs handoff, end to end: a
    // Leap entry passes the target-derived cap pre-check
    // (its arm is decided in the worker), the worker hands
    // back an SLE incident filing, and the handoff reserve
    // legitimately fails — the filing records unreserved
    // instead of aborting the batch, and the submitter's
    // kind-aware cap gate cap-stops it with zero POSTs.
    // With room, the handoff spends exactly one slot: the
    // submitter releases that reservation before its cap
    // check, so the filing is judged (the membership read
    // runs) instead of cap-stopping on its own slot, still
    // POSTing nothing on the unjudged route.
    for cap_spent in [true, false] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(leap_entry("foo"), DedupChecks::none(), &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let cfg = config(4, Some(1));
        if cap_spent {
            // Another filing holds the one slot: the cap is
            // spent before foo's worker runs.
            assert!(queue.reserve_sr_slot(Some(1), &entry("bar", UpdateKind::Routine)));
            assert_eq!(queue.sr_slots_remaining(Some(1)), Some(0));
        } else {
            assert_eq!(queue.sr_slots_remaining(Some(1)), Some(1));
        }
        let worker = MaintenanceObsReadyWorker {
            verdict: go_verdict("tree"),
        };
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        let report = dispatcher
            .dispatch(&mut queue, None)
            .expect("over-cap maintenance-obs handoff records, never aborts");
        assert_eq!(report.outcomes.len(), 1, "cap_spent {cap_spent}");
        assert_eq!(
            report.outcomes[0].outcome, "pending-filing",
            "cap_spent {cap_spent}"
        );
        assert_eq!(report.cap_stopped, 0, "cap_spent {cap_spent}");
        let found = queue.find("foo").unwrap();
        assert_eq!(
            found
                .pending_filing
                .as_ref()
                .map(|filing| filing.kind.as_str()),
            Some("maintenance-obs"),
            "cap_spent {cap_spent}"
        );
        // Exactly one slot is spent either way — bar's when
        // the cap was already spent, foo's reservation when
        // it had room — so no second reservation fits.
        assert_eq!(queue.sr_slots_remaining(Some(1)), Some(0));
        assert!(!queue.reserve_sr_slot(Some(1), &entry("baz", UpdateKind::Routine)));

        // The submitter, armed to POST if it ever tried.
        let mut gateway = FakeObsGateway::new();
        gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
        gateway.file_maintenance_update = Ok(Some(Submitted {
            reference: PullRequestRef::Obs(1400002),
            superseded: Vec::new(),
            warnings: Vec::new(),
            validator_findings: Vec::new(),
            validator_skipped: Vec::new(),
            provenance: None,
            freshness: None,
        }));
        let submitter =
            crate::submitter::run_submitter(&mut queue, &gateway, &cfg, None, &live, false)
                .expect("submitter run");
        assert_eq!(submitter.direct_filed, 0, "cap_spent {cap_spent}");
        assert!(
            gateway.file_maintenance_update_calls().is_empty(),
            "cap_spent {cap_spent}: no maintenance POST"
        );
        assert!(
            gateway.file_submit_payloads.borrow().is_empty(),
            "cap_spent {cap_spent}: no submit POST"
        );
        assert_eq!(queue.srs_filed_today(), 0, "cap_spent {cap_spent}");
        if cap_spent {
            // Cap-stopped before any judging or POST: the
            // filing stands pending for the cap reset, and
            // bar's slot is untouched.
            assert_eq!(submitter.direct_cap_stopped, 1);
            assert_eq!(submitter.outcomes.len(), 1);
            assert_eq!(submitter.outcomes[0].outcome, "cap-stopped");
            assert_eq!(
                submitter.outcomes[0].reason,
                crate::queue::DAILY_SR_CAP_REASON
            );
            assert!(
                gateway.sle_membership_calls().is_empty(),
                "cap-stop precedes the SLE re-judgement"
            );
            let found = queue.find("foo").unwrap();
            assert_eq!(found.status, "pending");
            assert!(found.pending_filing.is_some());
            assert_eq!(queue.sr_slots_remaining(Some(1)), Some(0));
        } else {
            // With room the one reserved slot is foo's own:
            // the submitter releases it before the cap
            // check, so the filing reaches the SLE
            // re-judgement instead of cap-stopping on
            // itself, and the decision frees the slot.
            assert_eq!(submitter.direct_cap_stopped, 0);
            assert_eq!(
                gateway.sle_membership_calls(),
                vec![("openSUSE:Leap:16.0".to_string(), "foo".to_string())]
            );
            assert_eq!(queue.sr_slots_remaining(Some(1)), Some(1));
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn dispatch_failed_cap_reservation_errors_instead_of_panicking() {
    // The pre-check passed with a slot free, but the slot is
    // gone by the handoff (a pre-check/entry drift): the run
    // errors instead of panicking, the batch aborts, and the
    // entry is unlocked for the next run — the filing was never
    // recorded, so no handoff slot of its own is held.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = DriftWorker {
        inner: ReadyWorker {
            verdict: go_verdict("tree"),
        },
        cap: Some(1),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let result = dispatcher.dispatch(&mut queue, None);
    let err = result.expect_err("the failed reserve must error, not panic");
    assert!(
        err.to_string().contains("cap reservation failed"),
        "unexpected error: {err}"
    );
    // The entry stays pending with no lock and no filing: the
    // next run retries it once the drift is fixed. The
    // intent run was confirmed resolved before the arm, so
    // no phantom orphan record is restored beside the error.
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.lock.is_none());
    assert!(found.pending_filing.is_none());
    assert!(
        !found.has_dispatch_intent(),
        "a confirmed-resolved intent must not be restored"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

use crate::test_support::go_verdict;

fn dispatch_with_verdict(verdict: OcrVerdict) -> (DispatchReport, Queue, String) {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker { verdict };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    (report, queue, path)
}

#[test]
fn dispatch_ready_to_file_records_matching_go_verdict() {
    // The seam files tree "tree": a verdict on that tree binds.
    let (report, queue, path) = dispatch_with_verdict(go_verdict("tree"));
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    let verdict = found.ocr_verdict.as_ref().expect("verdict recorded");
    assert_eq!(verdict.kind(), OcrVerdictKind::Go);
    assert_eq!(verdict.tree(), "tree");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_ready_to_file_records_matching_no_go_verdict() {
    // The dispatcher binds the tree only: a NO-GO on the filing's
    // tree records beside it, and the submitter gates the grade.
    let verdict = OcrVerdict::no_go(
        "tree".to_string(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 10,
            evidence: "unresolved macro".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .expect("a Low builds a NO-GO");
    let (report, queue, path) = dispatch_with_verdict(verdict);
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    let verdict = found.ocr_verdict.as_ref().expect("verdict recorded");
    assert_eq!(verdict.kind(), OcrVerdictKind::NoGo);
    assert_eq!(verdict.findings().len(), 1);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_ready_to_file_mismatched_verdict_escalates() {
    let (report, queue, path) = dispatch_with_verdict(go_verdict("other"));
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Failed);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(report.outcomes[0].reason.contains("does not match"));
    // No cap spent and no filing recorded: the filing never
    // reached the submitter.
    assert_eq!(report.cap_remaining, Some(1));
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "escalated");
    assert!(found.pending_filing.is_none());
    assert!(found.ocr_verdict.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_ready_to_file_keeps_only_the_stamp_bound_daemon_verdict() {
    // The dispatcher decision itself: a daemon verdict whose
    // evidence digest matches the stored gate stamp records
    // daemon-proven with its evidence; the same verdict shape
    // with a mismatched digest records as the attested claim
    // it is, evidence stripped. Both record the filing.
    struct TreeWorker {
        inner: ReadyWorker,
        tree: String,
    }
    impl WorkerRunner for TreeWorker {
        fn run(&self, entry: &QueueEntry, queue: &mut Queue) -> WorkerOutcome {
            match self.inner.run(entry, queue) {
                WorkerOutcome::ReadyToFile {
                    plan,
                    mut filing,
                    ocr_verdict,
                } => {
                    filing.tree = self.tree.clone();
                    WorkerOutcome::ReadyToFile {
                        plan,
                        filing,
                        ocr_verdict,
                    }
                }
                other => other,
            }
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            None
        }
    }
    let mut stamped = entry("foo", UpdateKind::Routine);
    assert!(stamped.record_gate_green_stamped(
        std::collections::BTreeMap::from([
            ("foo.spec".to_string(), "a".repeat(32)),
            ("foo.changes".to_string(), "b".repeat(32)),
        ]),
        crate::provenance::EvidenceProvenance::Attested,
        crate::test_support::attested_gate_checks(),
    ));
    let tree = stamped.gate_stamp.as_ref().expect("stamp").tree.clone();
    assert!(
        stamped.record_gate_identity(&crate::queue::StampIdentity::obs(
            "foo",
            crate::test_support::TEST_SOURCE_SRCMD5,
        ))
    );
    assert!(
        stamped.record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested)
    );
    assert!(stamped.record_gate_review_stamped(
        &tree[..12],
        crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
        crate::provenance::EvidenceProvenance::Proven,
    ));
    let matching = crate::test_support::daemon_go_verdict(&stamped);
    assert!(matching.is_daemon_proven());
    let mut mismatched_evidence = matching.daemon_evidence().expect("daemon evidence").clone();
    mismatched_evidence.evidence_digest = "a".repeat(64);
    let mismatched = OcrVerdict::go(
        tree.clone(),
        "daemon-grader:test".to_string(),
        Some("test/model".to_string()),
        "2026-12-23T00:00:00Z".to_string(),
    )
    .expect("daemon verdict")
    .with_daemon_evidence(mismatched_evidence)
    .expect("bound daemon verdict");
    assert!(mismatched.is_daemon_proven());

    for (verdict, bound) in [(matching, true), (mismatched, false)] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        queue
            .add(stamped.clone(), DedupChecks::none(), &live)
            .unwrap();
        queue.save(&live).unwrap();
        drop(queue);
        let mut queue = Queue::open(&path).unwrap();
        let worker = TreeWorker {
            inner: ReadyWorker { verdict },
            tree: tree.clone(),
        };
        let cfg = config(4, Some(1));
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(report.outcomes[0].outcome, "pending-filing");
        let found = queue.find("foo").unwrap();
        assert_eq!(
            found
                .pending_filing
                .as_ref()
                .map(|filing| filing.tree.as_str()),
            Some(tree.as_str())
        );
        let recorded = found.ocr_verdict.as_ref().expect("verdict recorded");
        if bound {
            assert!(
                recorded.is_daemon_proven(),
                "stamp-bound verdict keeps its proof: {recorded:?}"
            );
            assert_eq!(
                recorded
                    .daemon_evidence()
                    .map(|evidence| evidence.evidence_digest.as_str()),
                Some(crate::test_support::TEST_GRADER_EVIDENCE_DIGEST)
            );
        } else {
            assert!(
                !recorded.is_daemon_proven(),
                "mismatched digest must not record proven: {recorded:?}"
            );
            assert_eq!(
                recorded.provenance(),
                crate::provenance::EvidenceProvenance::Attested
            );
            assert!(recorded.daemon_evidence().is_none());
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn dispatch_live_ready_to_file_spends_cap_and_leaves_unmarked() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    assert_eq!(report.held, 0);
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    assert!(!found.testing);
    assert!(found.spawn_record.is_none());
    queue.load().unwrap();
    let now = now_unix();
    let snapshot = crate::api::QueueSnapshot::from_queue_at(&queue, now);
    let day = now - now % 86_400;
    let stats = crate::api::activity_stats(
        &snapshot,
        day - 86_400,
        day + 86_400,
        now,
        Default::default(),
    );
    let json = serde_json::to_value(stats).unwrap();
    assert_eq!(json["cohort_total"], 1);
    assert_eq!(json["updater"]["ready"], 1);
    assert_eq!(json["updater"]["pending"], 0);
    assert_eq!(json["cohort_rows"][0]["state"], "ready");
    assert!(
        json["cohort_rows"][0]["id"]
            .as_str()
            .unwrap()
            .starts_with("inline:")
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn route_ready_to_file_reports_slot_only_when_taken() {
    // `slot_reserved` is the caller's cleanup signal: it reads
    // true only when a slot was actually taken, so cleanup
    // releases exactly that slot and no other. A capped run
    // with an SR-bound filing takes one; an unlimited cap
    // reserves nothing for an SR-bound filing, and a capped
    // run reserves nothing for a Gitea filing. Either negative
    // leg alone reporting a reservation would make cleanup
    // release a slot this handoff never took, and the positive
    // leg staying silent would leak the slot it did take.
    for (cap, kind, taken) in [
        (Some(1), "submit", true),
        (None, "submit", false),
        (Some(1), "maintenance-gitea", false),
    ] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        let foo = entry("foo", UpdateKind::Routine);
        queue.add(foo.clone(), DedupChecks::none(), &live).unwrap();
        queue.save(&live).unwrap();
        let worker = ReadyWorker {
            verdict: crate::test_support::go_verdict("tree"),
        };
        let WorkerOutcome::ReadyToFile {
            plan,
            mut filing,
            ocr_verdict,
        } = worker.run(&foo, &mut queue)
        else {
            panic!("ready worker must hand back a filing");
        };
        filing.kind = kind.to_string();
        let cfg = config(4, cap);
        let mut report = empty_report();
        let mut slot_reserved = !taken;
        let mut restore_dispatch_intent = true;
        let route = route_ready_to_file(
            &mut queue,
            &cfg,
            &live,
            false,
            false,
            &foo,
            plan,
            *filing,
            *ocr_verdict,
            &mut report,
            &mut slot_reserved,
            &mut restore_dispatch_intent,
        )
        .unwrap();
        assert!(matches!(route, ReadyToFileRoute::Filed));
        assert_eq!(
            slot_reserved, taken,
            "cap {cap:?} filing {kind} cleanup signal"
        );
        assert_eq!(queue.reserved_sr_slots(), usize::from(taken));
        assert!(!restore_dispatch_intent);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn dispatch_live_marked_entry_keeps_cap_for_its_held_filing() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // Marked in an earlier testing run: the submitter will hold
    // this filing, so the handoff must not spend the cap.
    queue.mark_testing_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(1));
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    assert!(found.testing);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_testing_runs_past_spent_cap() {
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("filed-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.mark_filed("filed-pkg", "1400001", &live).unwrap();
    assert_eq!(queue.srs_filed_today(), 1);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    // Daily cap 1, already spent by the filed entry: a live run
    // would skip foo, but a testing run files nothing, so the
    // worker must still run and hand the filing over to hold.
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, true, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    assert!(found.testing);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_testing_graduated_stops_past_spent_cap() {
    // Graduation falsifies "a testing filing is held,
    // never filed" — a graduated filing files live in a
    // testing run, so the spent cap stops it like any other
    // filing instead of letting the worker hand it over.
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("filed-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.mark_filed("filed-pkg", "1400001", &live).unwrap();
    assert_eq!(queue.srs_filed_today(), 1);
    let mut foo = entry("foo", UpdateKind::Routine);
    foo.testing_graduated = true;
    queue.add(foo, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    // Daily cap 1, already spent by the filed entry: a
    // graduated filing files live, so the cap stops it even
    // in a testing run.
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, true, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "cap-stopped");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_dry_testing_stops_past_spent_cap() {
    // Under dry-run the effective gate is DryRun and
    // testing has no effect, so toggling testing must not
    // change the dry-run preview: with the cap spent, the
    // entry is cap-stopped exactly as in a dry run without
    // testing. Only effective Testing (live + testing)
    // runs past the spent cap to hand over a held filing.
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("filed-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.mark_filed("filed-pkg", "1400001", &live).unwrap();
    assert_eq!(queue.srs_filed_today(), 1);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let dry = DryRun::new(true);
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &dry, true, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 0);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "cap-stopped");
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_live_skips_past_spent_cap() {
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("filed-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.mark_filed("filed-pkg", "1400001", &live).unwrap();
    assert_eq!(queue.srs_filed_today(), 1);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(report.skipped, 0);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "cap-stopped");
    assert_eq!(report.outcomes[0].reason, "daily SR cap reached");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_none());
    assert!(!found.testing);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_live_marked_entry_runs_past_spent_cap() {
    let _clock = crate::observer::PinnedToday::pin();
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("filed-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.mark_filed("filed-pkg", "1400001", &live).unwrap();
    assert_eq!(queue.srs_filed_today(), 1);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    // Marked in an earlier testing run: the submitter will hold
    // this filing, so the cap must not stop the worker — the
    // entry would otherwise count skipped here and held there.
    queue.mark_testing_for("foo", "", &live).unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = ReadyWorker {
        verdict: go_verdict("tree"),
    };
    // Daily cap 1, already spent by the filed entry: an
    // unmarked live run would skip foo, but a marked entry's
    // filing spends no cap, so the worker still runs and hands
    // the filing over to hold.
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.cap_remaining, Some(0));
    assert_eq!(report.skipped, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let found = queue.find("foo").unwrap();
    assert!(found.pending_filing.is_some());
    assert!(found.testing);
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A worker that stops mid-item on a fresh unknown every time:
/// each call reports a distinct unknown. The detector keys on
/// the package, so repeated runs against different packages
/// accumulate distinct packages.
struct DistinctUnknownWorker {
    calls: Mutex<usize>,
}

impl WorkerRunner for DistinctUnknownWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        let n = {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            *calls
        };
        WorkerOutcome::Stuck {
            handoff: HandoffRecord::from_entry(
                entry,
                HandoffKind::Llm,
                "execute",
                Vec::new(),
                &format!("unknown {n} needs judgment"),
                "",
                None,
            ),
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

#[test]
fn dispatch_routes_stuck_outcome_from_the_worker() {
    // The Stuck arm itself: a worker that stops mid-item parks
    // the entry with its record, the outcome is `stuck` with
    // the unknown as the reason, and the package is noted for
    // the outage detector.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = StuckWorker;
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert_eq!(report.outcomes[0].reason, "is this failure mechanical?");
    let found = queue.find("foo").unwrap();
    assert_eq!(found.status, "pending");
    assert!(found.lock.is_none());
    let record = found.handoff.as_ref().unwrap();
    assert_eq!(record.attempt, 1);
    assert_eq!(record.unknown, "is this failure mechanical?");
    assert_eq!(queue.llm_outage_packages().len(), 1);
    assert!(queue.llm_backend_outage().is_none());
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_declares_llm_backend_outage_across_runs_below_the_batch_threshold() {
    // Concurrency 1 dispatches one entry per run, so one run
    // can never see the threshold of 3 distinct packages — but
    // the packages accumulate across runs in the store, and
    // the third distinct package declares the outage. The queue
    // reopens between runs, so the accumulation survives a
    // save/load roundtrip; the scan cursor rotates, so each run
    // dispatches the next package.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["foo", "bar", "baz"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let worker = DistinctUnknownWorker {
        calls: Mutex::new(0),
    };
    let cfg = config(1, Some(20));
    let gate = allow_gate();
    for run in 1..=3usize {
        let mut queue = Queue::open(&path).unwrap();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(report.stuck, 1, "run {run}");
        if run < 3 {
            assert!(queue.llm_backend_outage().is_none(), "run {run}");
            assert_eq!(queue.llm_outage_packages().len(), run, "run {run}");
        } else {
            let outage = queue.llm_backend_outage().expect("outage declared");
            assert_eq!(outage.packages, 3);
            assert!(queue.llm_outage_packages().is_empty());
        }
        queue.save(&live).unwrap();
        drop(queue);
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_repeated_unknown_never_declares_an_outage() {
    // The same unknown failing again is one package, not
    // three: repeated runs against it never trip the detector.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let worker = StuckWorker;
    let cfg = config(1, Some(20));
    let gate = allow_gate();
    for _ in 0..3 {
        let mut queue = Queue::open(&path).unwrap();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        dispatcher.dispatch(&mut queue, None).unwrap();
        assert!(queue.llm_backend_outage().is_none());
        assert_eq!(queue.llm_outage_packages().len(), 1);
        queue.save(&live).unwrap();
        drop(queue);
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_three_distinct_unknowns_on_one_package_never_declares_an_outage() {
    // Three different unknowns on one package are three
    // per-item problems, the opposite signature: the detector
    // keys on packages, so one package never trips it.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    drop(queue);

    let worker = DistinctUnknownWorker {
        calls: Mutex::new(0),
    };
    let cfg = config(1, Some(20));
    let gate = allow_gate();
    for _ in 0..3 {
        let mut queue = Queue::open(&path).unwrap();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        dispatcher.dispatch(&mut queue, None).unwrap();
        assert!(queue.llm_backend_outage().is_none());
        assert_eq!(queue.llm_outage_packages().len(), 1);
        queue.save(&live).unwrap();
        drop(queue);
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_declares_llm_backend_outage_on_three_packages() {
    // Three packages with LLM handoffs in one run: the shared
    // backend is down, not the items — all three park with
    // their records, and one outage escalation names the
    // outage, never one per item.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["foo", "bar", "baz"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    pin_changelog(&mut gateway, "bar");
    pin_changelog(&mut gateway, "baz");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 3);
    assert_eq!(report.escalated, 0);
    let outage = queue.llm_backend_outage().expect("outage declared");
    assert_eq!(outage.packages, 3);
    let posted = client.posted();
    assert_eq!(
        posted
            .iter()
            .filter(|(_, body)| body.contains("LLM backend outage"))
            .count(),
        1,
        "posted was: {posted:?}"
    );
    for package in ["foo", "bar", "baz"] {
        let found = queue.find(package).unwrap();
        assert_eq!(found.status, "pending");
        assert!(found.handoff.is_some());
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_declares_llm_backend_outage_on_one_unknown_across_three_packages() {
    // A uniform backend failure reports the same unknown for
    // every item: one fingerprint across three packages still
    // trips the detector, because the key is the package.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for package in ["foo", "bar", "baz"] {
        queue
            .add(
                entry(package, UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let worker = StuckWorker;
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 3);
    let outage = queue.llm_backend_outage().expect("outage declared");
    assert_eq!(outage.packages, 3);
    assert!(queue.llm_outage_packages().is_empty());
    for package in ["foo", "bar", "baz"] {
        let found = queue.find(package).unwrap();
        assert_eq!(found.status, "pending");
        assert!(found.handoff.is_some());
    }
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_outage_threshold_comes_from_config() {
    // The trip threshold is the configured
    // `llm_outage_packages`, not a fixed 3: at 1 a single LLM
    // handoff declares the outage (and stops the batch at once),
    // at 5 three packages in one run do not.
    for (threshold, declares) in [(1usize, true), (5usize, false)] {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let live = DryRun::new(false);
        for package in ["foo", "bar", "baz"] {
            queue
                .add(
                    entry(package, UpdateKind::Routine),
                    DedupChecks::none(),
                    &live,
                )
                .unwrap();
        }
        queue.save(&live).unwrap();
        drop(queue);

        let mut queue = Queue::open(&path).unwrap();
        let worker = DistinctUnknownWorker {
            calls: Mutex::new(0),
        };
        let cfg = Config {
            llm_outage_packages: threshold,
            ..config(4, Some(20))
        };
        let gate = allow_gate();
        let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(
            report.stuck,
            if declares { 1 } else { 3 },
            "threshold {threshold}"
        );
        assert_eq!(
            queue.llm_backend_outage().is_some(),
            declares,
            "threshold {threshold}"
        );
        if declares {
            assert_eq!(queue.llm_backend_outage().unwrap().packages, 1);
        }
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
}

#[test]
fn dispatch_probe_clears_declared_outage() {
    // The backend is declared down; the probe entry completes
    // without routing a handoff (devel already has its
    // version), so the outage clears and dispatch resumes.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "bar",
                "1.8",
                "1.9",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.declare_llm_outage(now_iso(), 3, &live);
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    let gateway = gateway_for_foo("1.9", false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.dispatched, 1);
    assert_eq!(queue.find("bar").unwrap().status, "done");
    assert!(queue.llm_backend_outage().is_none());
    assert!(
        client
            .posted()
            .iter()
            .all(|(_, body)| !body.contains("LLM backend outage")),
        "no outage escalation fires on a clean probe"
    );
    assert_eq!(
        client
            .posted()
            .iter()
            .filter(|(_, body)| body.contains("LLM backend back"))
            .count(),
        1,
        "one recovery notification fires on a clean probe: {:?}",
        client.posted()
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_probe_with_handoff_keeps_declared_outage() {
    // The probe routes a handoff, so the outage stays declared
    // and no new notification fires: one escalation per
    // outage episode, never one per probe.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.declare_llm_outage(now_iso(), 3, &live);
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 1);
    assert!(queue.llm_backend_outage().is_some());
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    assert!(
        client
            .posted()
            .iter()
            .all(|(_, body)| !body.contains("LLM backend outage")),
        "a failing probe re-notifies nothing"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

/// A worker that escalates with no handoff record: the stop
/// the dispatcher handles without routing a record.
struct EscalatedWithoutHandoffWorker;

impl WorkerRunner for EscalatedWithoutHandoffWorker {
    fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        WorkerOutcome::Escalated {
            reason: "devel version check failed for foo: transport error".to_string(),
            handoff: None,
        }
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        // Fake confirmer: this runner spawns no container,
        // so no orphan stands — never shell host podman.
        true
    }

    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        // Spawns nothing: the intent names no backend.
        None
    }
}

#[test]
fn dispatch_probe_escalated_without_handoff_keeps_declared_outage() {
    // The probe escalates without a handoff record: it did
    // not complete cleanly, so the outage stays declared and
    // no recovery notification fires — an escalation keeps
    // it declared with or without a record.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.declare_llm_outage(now_iso(), 3, &live);
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    let worker = EscalatedWithoutHandoffWorker;
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.escalated, 1);
    assert!(queue.llm_backend_outage().is_some());
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    assert!(
        client
            .posted()
            .iter()
            .all(|(_, body)| !body.contains("LLM backend back")),
        "an escalated probe notifies no recovery: {:?}",
        client.posted()
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}

#[test]
fn dispatch_parked_by_outage_item_redrives_after_the_backend_returns() {
    // foo parks stuck while the backend is down; the next run's
    // probe (bar, which completes clean) clears the outage
    // mid-run, and foo re-drives with its record — escalating
    // through the normal cap, not as an outage escalation.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue
        .add(
            QueueEntry::new(
                "bar",
                "1.8",
                "1.9",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.declare_llm_outage(now_iso(), 3, &live);
    queue.save(&live).unwrap();
    drop(queue);

    let mut queue = Queue::open(&path).unwrap();
    let client = Arc::new(FakeHttpClient::new().with_post("https://discord.example/hook", ""));
    queue.set_notifier(Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    ));
    let mut gateway = gateway_for_foo("1.9", false);
    pin_changelog(&mut gateway, "foo");
    gateway.file_submit = Ok(Some(("1400001".to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &live);
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let dispatcher = Dispatcher::new(&worker, &cfg, &live, false, &gate);
    // First run: the probe is foo, which parks stuck on the
    // gate failure — the outage stays declared.
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert_eq!(report.stuck, 1);
    assert!(queue.llm_backend_outage().is_some());
    assert_eq!(queue.find("foo").unwrap().status, "pending");
    // Second run: the probe is bar, which completes clean — the
    // outage clears mid-run and foo re-drives, escalating on
    // its second attempt through the normal loop.
    let report = dispatcher.dispatch(&mut queue, None).unwrap();
    assert!(queue.llm_backend_outage().is_none());
    assert_eq!(queue.find("bar").unwrap().status, "done");
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    assert_eq!(report.escalated, 1);
    assert!(
        client
            .posted()
            .iter()
            .all(|(_, body)| !body.contains("LLM backend outage")),
        "the return re-escalates nothing about the outage"
    );
    let _ = fs::remove_file(&path);
    let _ = fs::remove_file(format!("{path}.lock"));
}
fn collect_router_setup() -> (Config, DryRun, Queue) {
    let cfg = config(4, Some(20));
    let live = DryRun::new(false);
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue
        .add(
            entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    (cfg, live, queue)
}

fn empty_report() -> DispatchReport {
    DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: Some(20),
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    }
}

fn collect_plan() -> UpdatePlan {
    // The shared Factory plan, with the description the
    // collect filing carries.
    let mut plan = factory_plan_with_instance("");
    plan.description = "- Update foo to version 2.0.".to_string();
    plan
}

fn collect_filing(tree: &str) -> PendingFiling {
    PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:scarabeus_iv".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "devel:languages:python".to_string(),
        target_releaseproject: None,
        description: "- Update foo to version 2.0.".to_string(),
        changes_entry: "- Update to version 2.0.".to_string(),
        cves: vec![],
        tree: tree.to_string(),
        identity: Default::default(),
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    }
}

fn collect_verdict(tree: &str) -> OcrVerdict {
    go_verdict_with_model(tree, Some("ocr-model"))
}

#[test]
fn collect_router_skips_an_already_handled_entry() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::Skipped {
                reason: "devel already has 2.0".to_string(),
            },
            &mut report,
        )
        .unwrap();
    assert_eq!(report.skipped, 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert_eq!(queue.find("foo").unwrap().status, "done");
}

#[test]
fn collect_router_escalates_no_devel_project() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::NoDevelProject,
            &mut report,
        )
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
}

#[test]
fn collect_router_escalates_not_maintained() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::NotMaintained {
                reason: "not maintained on leap-15.5".to_string(),
            },
            &mut report,
        )
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].reason, "not maintained on leap-15.5");
}

#[test]
fn held_run_is_ready_but_not_submitted() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, true),
    );
    let mut item = entry("foo", UpdateKind::Routine);
    item.spawn_record = Some(SpawnRecord::new("held", "c", "c", "work"));
    router
        .route(
            &mut queue,
            &None,
            &item,
            WorkerOutcome::ReadyToFile {
                plan: collect_plan(),
                filing: Box::new(collect_filing("tree")),
                ocr_verdict: Box::new(collect_verdict("tree")),
            },
            &mut empty_report(),
        )
        .unwrap();
    assert!(queue.find("foo").unwrap().testing);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Ready);
    assert!(queue.outcomes.obs_submits.is_empty());
}

#[test]
fn collect_router_routes_ready_to_file() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::ReadyToFile {
                plan: collect_plan(),
                filing: Box::new(collect_filing("tree-abc")),
                ocr_verdict: Box::new(collect_verdict("tree-abc")),
            },
            &mut report,
        )
        .unwrap();
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let foo = queue.find("foo").unwrap();
    assert!(foo.pending_filing.is_some());
    assert_eq!(foo.pending_filing.as_ref().unwrap().tree, "tree-abc");
}

#[test]
fn collect_router_escalates_verdict_tree_mismatch() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::ReadyToFile {
                plan: collect_plan(),
                filing: Box::new(collect_filing("tree-abc")),
                ocr_verdict: Box::new(collect_verdict("tree-other")),
            },
            &mut report,
        )
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes[0].outcome, "escalated");
    assert!(
        report.outcomes[0]
            .reason
            .contains("does not match filing tree")
    );
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
}

#[test]
fn collect_router_parks_a_stuck_handoff() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    let record = HandoffRecord::new(
        HandoffKind::Llm,
        "collect",
        HandoffProgress::default(),
        vec![],
        "the container exited before writing a completion file",
        "podman inspect: no such container",
        1,
        "worker",
        Some(3000),
    );
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::Stuck { handoff: record },
            &mut report,
        )
        .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.outcomes[0].outcome, "stuck");
    assert!(queue.find("foo").unwrap().handoff.is_some());
}

#[test]
fn collect_router_escalates_without_handoff() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    router
        .route(
            &mut queue,
            &None,
            &entry("foo", UpdateKind::Routine),
            WorkerOutcome::Escalated {
                reason: "devel version check failed".to_string(),
                handoff: None,
            },
            &mut report,
        )
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
}

#[test]
fn collect_router_rejects_auth_and_unexpected_outcomes() {
    let (cfg, live, mut queue) = collect_router_setup();
    let router = CollectRouter::new(
        &cfg,
        &live,
        crate::live_gate::LiveGate::resolve(&cfg, &live, false),
    );
    let mut report = empty_report();
    let entry = entry("foo", UpdateKind::Routine);
    assert!(
        router
            .route(
                &mut queue,
                &None,
                &entry,
                WorkerOutcome::AuthRejected {
                    reason: "unauthorized".to_string(),
                    forge: AuthForge::Obs,
                },
                &mut report,
            )
            .is_err()
    );
    assert!(
        router
            .route(
                &mut queue,
                &None,
                &entry,
                WorkerOutcome::Planned {
                    plan: collect_plan(),
                    payload: None,
                },
                &mut report,
            )
            .is_err()
    );
    assert!(
        router
            .route(
                &mut queue,
                &None,
                &entry,
                WorkerOutcome::Started {
                    spawn: SpawnRecord::new(
                        "run-1",
                        "container-1",
                        "freshcrab-worker-run-1",
                        "/srv/work/run-1",
                    ),
                },
                &mut report,
            )
            .is_err()
    );
    assert!(report.outcomes.is_empty());
}

struct RecordingRunner {
    stops: Mutex<Vec<SpawnRecord>>,
}
impl WorkerRunner for RecordingRunner {
    fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        panic!("orphan resolution never dispatches");
    }
    fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
        self.stops.lock().unwrap().push(spawn.clone());
        false
    }
    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        None
    }
}

fn orphan<'a>(
    instance: &'a str,
    extra_targets: &'a [String],
    extra_paths: &'a [String],
) -> OrphanRun<'a> {
    OrphanRun {
        target: &crate::target::Target::Factory,
        package: "foo",
        instance,
        run_id: "run-1",
        container_bearing: false,
        container_id: None,
        container_name: None,
        handover_path: None,
        extra_container_targets: extra_targets,
        extra_handover_paths: extra_paths,
    }
}

fn stop_targets(record: &SpawnRecord) -> Vec<String> {
    let mut targets: Vec<String> = record
        .container_id
        .iter()
        .chain(record.container_name.iter())
        .chain(record.extra_container_targets.iter())
        .cloned()
        .collect();
    targets.sort();
    targets
}

#[test]
fn orphan_container_leg_fires_on_any_single_identity() {
    // The container leg is a union: any one identity —
    // caller bearing, recorded id, recorded name, extra
    // target, same-run spawn record, same-run intent —
    // alone makes the run container-bearing, so an
    // unconfirmed stop keeps it unresolved. Empty id/name
    // alone are no identity and resolve by revoke alone.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let cfg = config(1, None);
    let gate = allow_gate();
    let runner = RecordingRunner {
        stops: Mutex::new(Vec::new()),
    };
    let dispatcher = Dispatcher::new(&runner, &cfg, &live, false, &gate);
    let extra = vec!["extra-container".to_string()];
    let no_extra: Vec<String> = Vec::new();

    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let plain = entry("foo", UpdateKind::Routine);
    let instance = plain.instance.clone();
    queue.add(plain, DedupChecks::none(), &live).unwrap();
    // No identity at all, and empty id/name: revoke alone.
    for (id, name) in [(None, None), (Some(""), Some(""))] {
        let mut run = orphan(&instance, &no_extra, &no_extra);
        run.container_id = id;
        run.container_name = name;
        assert!(
            dispatcher.resolve_orphan_run(&queue, run, "test"),
            "identity-free orphan must resolve by revoke alone"
        );
    }
    assert_eq!(runner.stops.lock().unwrap().len(), 0);
    // Each caller identity alone bears the container leg.
    let mut bearing = orphan(&instance, &no_extra, &no_extra);
    bearing.container_bearing = true;
    let mut by_id = orphan(&instance, &no_extra, &no_extra);
    by_id.container_id = Some("cid");
    let mut by_name = orphan(&instance, &no_extra, &no_extra);
    by_name.container_name = Some("cname");
    let extra_path = vec![
        dir.path()
            .join("extra-handover.json")
            .to_string_lossy()
            .into_owned(),
    ];
    let by_extra = orphan(&instance, &extra, &extra_path);
    for run in [bearing, by_id, by_name, by_extra] {
        assert!(
            !dispatcher.resolve_orphan_run(&queue, run, "test"),
            "unconfirmed stop must keep the orphan unresolved"
        );
    }
    assert_eq!(runner.stops.lock().unwrap().len(), 4);
    // The stop carries each supplied identity, not just a
    // count: dropping any assignment in resolve_orphan_run
    // loses the target here.
    {
        let stops = runner.stops.lock().unwrap();
        assert_eq!(stop_targets(&stops[0]), Vec::<String>::new());
        assert_eq!(stops[1].container_id.as_deref(), Some("cid"));
        assert_eq!(stops[2].container_name.as_deref(), Some("cname"));
        assert_eq!(stop_targets(&stops[3]), vec!["extra-container"]);
        assert_eq!(stops[3].extra_handover_paths, extra_path);
    }

    // Same-run spawn record alone bears it.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut spawned = entry("foo", UpdateKind::Routine);
    let instance = spawned.instance.clone();
    let mut spawn = SpawnRecord::new("run-1", "spawn-id", "spawn-name", "/srv/work/run-1");
    spawn.extra_container_targets = vec!["spawn-extra".to_string()];
    spawned.spawn_record = Some(spawn);
    queue.add(spawned, DedupChecks::none(), &live).unwrap();
    assert!(!dispatcher.resolve_orphan_run(
        &queue,
        orphan(&instance, &no_extra, &no_extra),
        "test"
    ));
    assert_eq!(runner.stops.lock().unwrap().len(), 5);
    assert_eq!(
        stop_targets(&runner.stops.lock().unwrap()[4]),
        vec!["spawn-extra", "spawn-id", "spawn-name"]
    );

    // Same-run intent alone bears it.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut intended = entry("foo", UpdateKind::Routine);
    let instance = intended.instance.clone();
    intended.dispatch_intent = Some(crate::queue::DispatchIntent {
        run_id: "run-1".to_string(),
        backend: crate::queue::IntentBackend::Unknown,
        recorded_at: "1".to_string(),
        container_id: Some("intent-id".to_string()),
        container_name: Some("intent-name".to_string()),
        handover_path: None,
        extra_container_targets: vec!["intent-extra".to_string()],
        extra_handover_paths: Vec::new(),
        revoked_at: None,
        mode: None,
    });
    queue.add(intended, DedupChecks::none(), &live).unwrap();
    assert!(!dispatcher.resolve_orphan_run(
        &queue,
        orphan(&instance, &no_extra, &no_extra),
        "test"
    ));
    assert_eq!(runner.stops.lock().unwrap().len(), 6);
    assert_eq!(
        stop_targets(&runner.stops.lock().unwrap()[5]),
        vec!["intent-extra", "intent-id", "intent-name"]
    );

    // Both same-run records bearing: the union stays
    // bearing, never toggles back off.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut both = entry("foo", UpdateKind::Routine);
    let instance = both.instance.clone();
    let mut spawn = SpawnRecord::new("run-1", "spawn-id", "spawn-name", "/srv/work/run-1");
    spawn.extra_container_targets = vec!["spawn-extra".to_string()];
    both.spawn_record = Some(spawn);
    both.dispatch_intent = Some(crate::queue::DispatchIntent {
        run_id: "run-1".to_string(),
        backend: crate::queue::IntentBackend::Unknown,
        recorded_at: "1".to_string(),
        container_id: Some("intent-id".to_string()),
        container_name: Some("intent-name".to_string()),
        handover_path: None,
        extra_container_targets: vec!["intent-extra".to_string()],
        extra_handover_paths: Vec::new(),
        revoked_at: None,
        mode: None,
    });
    queue.add(both, DedupChecks::none(), &live).unwrap();
    assert!(!dispatcher.resolve_orphan_run(
        &queue,
        orphan(&instance, &no_extra, &no_extra),
        "test"
    ));
    assert_eq!(runner.stops.lock().unwrap().len(), 7);
    // Distinct spawn/intent targets union whole in the stop.
    assert_eq!(
        stop_targets(&runner.stops.lock().unwrap()[6]),
        vec![
            "intent-extra",
            "intent-id",
            "intent-name",
            "spawn-extra",
            "spawn-id",
            "spawn-name"
        ]
    );

    // Bearing spawn beside a same-run NoSpawn intent with
    // no intent targets: the intent leg must not overwrite
    // the spawn's bearing flag.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut mixed = entry("foo", UpdateKind::Routine);
    let instance = mixed.instance.clone();
    mixed.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "spawn-id",
        "spawn-name",
        "/srv/work/run-1",
    ));
    mixed.dispatch_intent = Some(crate::queue::DispatchIntent {
        run_id: "run-1".to_string(),
        backend: crate::queue::IntentBackend::NoSpawn,
        recorded_at: "1".to_string(),
        container_id: None,
        container_name: None,
        handover_path: None,
        extra_container_targets: Vec::new(),
        extra_handover_paths: Vec::new(),
        revoked_at: None,
        mode: None,
    });
    queue.add(mixed, DedupChecks::none(), &live).unwrap();
    assert!(
        !dispatcher.resolve_orphan_run(&queue, orphan(&instance, &no_extra, &no_extra), "test"),
        "NoSpawn intent overwrote the bearing spawn leg"
    );
    assert_eq!(runner.stops.lock().unwrap().len(), 8);
    assert_eq!(
        stop_targets(&runner.stops.lock().unwrap()[7]),
        vec!["spawn-id", "spawn-name"]
    );
}

#[test]
fn orphan_extra_handover_paths_join_the_revoke_set() {
    // A non-empty extra path not already in the set is
    // revoked beside the derived path: an unrevokable
    // extra (a directory) keeps the run unresolved. An
    // empty extra is no path and is skipped, never
    // revoked as "".
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let cfg = config(1, None);
    let gate = allow_gate();
    let runner = RecordingRunner {
        stops: Mutex::new(Vec::new()),
    };
    let dispatcher = Dispatcher::new(&runner, &cfg, &live, false, &gate);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let plain = entry("foo", UpdateKind::Routine);
    let instance = plain.instance.clone();
    queue.add(plain, DedupChecks::none(), &live).unwrap();
    let no_extra: Vec<String> = Vec::new();
    let empty = vec![String::new()];
    assert!(dispatcher.resolve_orphan_run(&queue, orphan(&instance, &no_extra, &empty), "test"));
    let unrevokable = vec![dir.path().to_string_lossy().into_owned()];
    assert!(
        !dispatcher.resolve_orphan_run(&queue, orphan(&instance, &no_extra, &unrevokable), "test"),
        "an unrevokable extra handover path must keep the run unresolved"
    );
    assert_eq!(runner.stops.lock().unwrap().len(), 0);
}

#[test]
fn skip_preserves_filing_beside_synthetic_lock_action_intent() {
    // Synthetic in-memory lock leg alone: queue loading
    // migrates a persisted lock intent onto the entry
    // (next test), so this fixture pins only the lock
    // branch of the preserve rule, not the older-file
    // migration path.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let live = DryRun::new(false);
    let cfg = config(1, None);
    let gate = allow_gate();
    let runner = RecordingRunner {
        stops: Mutex::new(Vec::new()),
    };
    let dispatcher = Dispatcher::new(&runner, &cfg, &live, false, &gate);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = entry("foo", UpdateKind::Routine);
    held.pending_filing = Some(pending_filing("foo"));
    let mut lock = crate::queue::ItemLock::new("worker-1", 1);
    lock.action_intent = Some("filing".to_string());
    held.lock = Some(lock);
    queue.add(held, DedupChecks::none(), &live).unwrap();
    let entry = queue.find("foo").unwrap().clone();
    let mut report = empty_report();
    report.cap_remaining = None;
    dispatcher
        .skip_entry(
            &mut queue,
            &mut report,
            &entry,
            Skip {
                forge: ForgeKind::Obs.as_str(),
                instance: &entry.instance,
                outcome: "skipped",
                reason: "gate failed".to_string(),
                persist: false,
            },
        )
        .unwrap();
    assert!(
        queue.find("foo").unwrap().pending_filing.is_some(),
        "skip cleared filing beside a lock action intent"
    );
    assert_eq!(report.skipped, 1);
}

#[test]
fn skip_preserves_filing_after_legacy_lock_intent_migration() {
    // Persisted older-file path: loading migrates the
    // lock-carried intent onto the entry, and a skip then
    // preserves the pending filing beside the migrated
    // entry intent.
    let dir = observer_dir();
    let path = dir.path().join("queue.json");
    let text = r#"[{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"1000","updated_at":"1000","pending_filing":{"kind":"submit","source_project":"home:scarabeus_iv:branches:devel:languages:python","source_packages":["foo"],"target_project":"devel:languages:python","description":"Update foo to 2.0","changes_entry":"- Update to 2.0","tree":"0000000000000000000000000000000000000000000000000000000000000000"},"lock":{"locked_by":"worker-1","locked_at":"1000","last_progress_at":"1000","action_intent":"filing"}}]"#;
    fs::write(&path, text).unwrap();
    let live = DryRun::new(false);
    let cfg = config(1, None);
    let gate = allow_gate();
    let runner = RecordingRunner {
        stops: Mutex::new(Vec::new()),
    };
    let dispatcher = Dispatcher::new(&runner, &cfg, &live, false, &gate);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let entry = queue.find("foo").unwrap().clone();
    assert_eq!(entry.action_intent.as_deref(), Some("filing"));
    assert!(entry.lock.as_ref().unwrap().action_intent.is_none());
    assert!(entry.pending_filing.is_some());
    let mut report = empty_report();
    report.cap_remaining = None;
    dispatcher
        .skip_entry(
            &mut queue,
            &mut report,
            &entry,
            Skip {
                forge: ForgeKind::Obs.as_str(),
                instance: &entry.instance,
                outcome: "skipped",
                reason: "gate failed".to_string(),
                persist: false,
            },
        )
        .unwrap();
    assert!(
        queue.find("foo").unwrap().pending_filing.is_some(),
        "skip cleared filing beside a migrated lock action intent"
    );
    assert_eq!(report.skipped, 1);
}

/// Batch stub runner: records solo runs (must stay empty
/// while a batch dispatches) and answers member runs from
/// a per-package script.
struct BatchStubWorker {
    solo: Mutex<Vec<String>>,
    members: Mutex<Vec<String>>,
    fail: Mutex<std::collections::BTreeMap<String, String>>,
    skip: Mutex<std::collections::BTreeSet<String>>,
    fail_llm: Mutex<std::collections::BTreeSet<String>>,
    graph: Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
}

impl BatchStubWorker {
    fn new() -> Self {
        Self::with_members(3)
    }

    fn with_members(members: usize) -> Self {
        BatchStubWorker {
            solo: Mutex::new(Vec::new()),
            members: Mutex::new(Vec::new()),
            fail: Mutex::new(std::collections::BTreeMap::new()),
            skip: Mutex::new(std::collections::BTreeSet::new()),
            fail_llm: Mutex::new(std::collections::BTreeSet::new()),
            // A complete graph: every member present, no
            // dependencies — the only shape a safe split
            // may read.
            graph: Some(
                (0..members)
                    .map(|i| (format!("pkg{i}"), std::collections::BTreeSet::new()))
                    .collect(),
            ),
        }
    }
}

impl WorkerRunner for BatchStubWorker {
    fn run(&self, entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
        self.solo.lock().unwrap().push(entry.package.clone());
        WorkerOutcome::Skipped {
            reason: "solo stub".to_string(),
        }
    }
    fn run_batch_member(
        &self,
        entry: &QueueEntry,
        _queue: &mut Queue,
        batch: &crate::worker::BatchDrive,
    ) -> WorkerOutcome {
        self.members.lock().unwrap().push(entry.package.clone());
        if self.skip.lock().unwrap().contains(&entry.package) {
            return WorkerOutcome::Skipped {
                reason: "devel already has 24.12".to_string(),
            };
        }
        if let Some(reason) = self.fail.lock().unwrap().get(&entry.package) {
            let handoff = self
                .fail_llm
                .lock()
                .unwrap()
                .contains(&entry.package)
                .then(|| {
                    HandoffRecord::from_entry(
                        entry,
                        HandoffKind::Llm,
                        "plan",
                        Vec::new(),
                        reason,
                        "",
                        None,
                    )
                });
            return WorkerOutcome::Escalated {
                reason: reason.clone(),
                handoff,
            };
        }
        let tree = entry
            .gate_stamp
            .as_ref()
            .expect("batch member carries its gate stamp")
            .tree
            .clone();
        let mut plan = factory_plan_with_instance("");
        plan.package = entry.package.clone();
        plan.factory_version = entry.factory_version.clone();
        plan.upstream_version = entry.upstream_version.clone();
        plan.devel_project = Some("KDE:Gear".to_string());
        plan.devel_package = Some(entry.package.clone());
        plan.branch_project = Some(batch.branch_project.clone());
        WorkerOutcome::ReadyToFile {
            plan,
            filing: Box::new(PendingFiling {
                kind: "submit".to_string(),
                source_project: batch.branch_project.clone(),
                source_packages: vec![entry.package.clone()],
                target_project: "KDE:Gear".to_string(),
                target_releaseproject: None,
                description: format!("Update {} to 24.12", entry.package),
                changes_entry: "- Update to 24.12".to_string(),
                cves: Vec::new(),
                tree: tree.clone(),
                identity: crate::queue::StampIdentity::obs(
                    &entry.package,
                    crate::test_support::TEST_SOURCE_SRCMD5,
                ),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            }),
            ocr_verdict: Box::new(crate::test_support::daemon_go_verdict(entry)),
        }
    }
    fn batch_branch_project(
        &self,
        _batch: &crate::batch::BatchRecord,
        _branch_packages: &[String],
        _member: &QueueEntry,
    ) -> Result<Option<String>, WorkerOutcome> {
        Ok(Some("home:alice:branches:kde-gear-24.12".to_string()))
    }
    fn batch_dependency_graph(
        &self,
        _batch: &crate::batch::BatchRecord,
        _member: &QueueEntry,
    ) -> (
        Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
        Vec<String>,
    ) {
        (self.graph.clone(), Vec::new())
    }
    fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
        true
    }
    fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
        None
    }
}

fn batch_queue() -> (Queue, String) {
    batch_queue_size(3, 3)
}

fn batch_queue_size(members: usize, batch_min_size: u32) -> (Queue, String) {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let live = DryRun::new(false);
    for i in 0..members {
        let package = format!("pkg{i}");
        let mut entry = QueueEntry::new(
            &package,
            "24.08",
            "24.12",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green_stamped(
            gate_tree_files(&package),
            crate::provenance::EvidenceProvenance::Attested,
            crate::test_support::attested_gate_checks(),
        ));
        assert!(
            entry.record_gate_identity(&crate::queue::StampIdentity::obs(
                &package,
                crate::test_support::TEST_SOURCE_SRCMD5,
            ))
        );
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(
            entry
                .record_gate_build_stamped("obs", crate::provenance::EvidenceProvenance::Attested,)
        );
        assert!(entry.record_gate_review_stamped(
            &tree[..12],
            crate::test_support::TEST_GRADER_EVIDENCE_DIGEST,
            crate::provenance::EvidenceProvenance::Proven,
        ));
        queue.add(entry, DedupChecks::none(), &live).unwrap();
    }
    queue.regroup_batches(
        batch_min_size,
        &live,
        &std::collections::BTreeSet::new(),
        |_| crate::batch::DevelResolution::Resolved("KDE:Gear".into()),
    );
    assert_eq!(queue.batches().len(), 1, "one synthetic batch forms");
    queue.save(&live).unwrap();
    (queue, path)
}

#[test]
fn dispatch_batch_failure_routing_counters_and_budget() {
    let live = DryRun::new(false);
    // Transient within budget: the batch retries whole and
    // the stuck counter counts the one routed failure.
    let (mut queue, _path) = batch_queue();
    let batch_id = queue.batches()[0].id.clone();
    let cfg = config(4, Some(20));
    let mut report = empty_report();
    route_batch_failure(
        &mut queue,
        &cfg,
        &live,
        false,
        &batch_id,
        "pkg1",
        "network transport error",
        None,
        false,
        None,
        &mut report,
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes.len(), 3);
    assert!(queue.batches()[0].escalation_reason.is_none());

    // OCR NO-GO within budget: scoped re-run, stuck counts.
    let (mut queue, _path) = batch_queue();
    let batch_id = queue.batches()[0].id.clone();
    let mut report = empty_report();
    route_batch_failure(
        &mut queue,
        &cfg,
        &live,
        false,
        &batch_id,
        "pkg1",
        "OCR NO-GO on the member tree",
        None,
        false,
        None,
        &mut report,
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);

    // Either class with the attempt budget spent escalates
    // whole and counts one escalation.
    for reason in ["network transport error", "OCR NO-GO on the member tree"] {
        let (mut queue, _path) = batch_queue();
        let batch_id = queue.batches()[0].id.clone();
        let mut spent = config(4, Some(20));
        spent.handoff_max_respawns = 0;
        let mut report = empty_report();
        route_batch_failure(
            &mut queue,
            &spent,
            &live,
            false,
            &batch_id,
            "pkg1",
            reason,
            None,
            false,
            None,
            &mut report,
        )
        .unwrap();
        assert_eq!(report.escalated, 1, "{reason}");
        assert_eq!(report.stuck, 0, "{reason}");
        assert_eq!(queue.batches()[0].status, "escalated", "{reason}");
    }

    // Either retryable class under audit/human unknown
    // trust holds for a human with attempts remaining: the
    // escalation names the policy hold, not a spent budget.
    for reason in ["network transport error", "OCR NO-GO on the member tree"] {
        for mode in [
            crate::config::TrustMode::Audit,
            crate::config::TrustMode::Human,
        ] {
            let (mut queue, _path) = batch_queue();
            let batch_id = queue.batches()[0].id.clone();
            let mut held = config(4, Some(20));
            held.trust.unknown = mode;
            let mut report = empty_report();
            route_batch_failure(
                &mut queue,
                &held,
                &live,
                false,
                &batch_id,
                "pkg1",
                reason,
                None,
                false,
                None,
                &mut report,
            )
            .unwrap();
            assert_eq!(report.escalated, 1, "{reason} {mode:?}");
            assert_eq!(report.stuck, 0, "{reason} {mode:?}");
            let escalation = queue.batches()[0]
                .escalation_reason
                .clone()
                .expect("escalated");
            assert!(
                escalation.contains("trust.unknown is")
                    && escalation.contains("attempts remaining"),
                "{reason} {mode:?}: {escalation}"
            );
            assert!(
                !escalation.contains("budget is spent"),
                "{reason} {mode:?}: {escalation}"
            );
        }
    }

    // Deterministic with no readable graph holds whole and
    // counts one escalation.
    let (mut queue, _path) = batch_queue();
    let batch_id = queue.batches()[0].id.clone();
    let mut report = empty_report();
    route_batch_failure(
        &mut queue,
        &cfg,
        &live,
        false,
        &batch_id,
        "pkg1",
        "build failed: spec error",
        None,
        false,
        None,
        &mut report,
    )
    .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(queue.batches()[0].status, "escalated");
    assert_eq!(queue.batches()[0].members.len(), 3);
}

#[test]
fn dispatch_batch_split_continuation_outcomes() {
    let live = DryRun::new(false);
    let cfg = config(4, Some(20));
    // Already-landed member leaves; the unproven rest read
    // stuck, not silently dropped from the report.
    let (mut queue, _path) = batch_queue();
    let batch_id = queue.batches()[0].id.clone();
    let mut report = empty_report();
    route_batch_failure(
        &mut queue,
        &cfg,
        &live,
        false,
        &batch_id,
        "pkg1",
        "devel already has the new version",
        None,
        false,
        None,
        &mut report,
    )
    .unwrap();
    let stuck: Vec<&str> = report
        .outcomes
        .iter()
        .filter(|o| o.outcome == "stuck")
        .map(|o| o.package.as_str())
        .collect();
    assert_eq!(stuck, vec!["pkg0", "pkg2"]);

    // Deterministic safe split: same continuation rows for
    // the remaining members.
    let (mut queue, _path) = batch_queue();
    let batch_id = queue.batches()[0].id.clone();
    let graph: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        ["pkg0".to_string(), "pkg1".to_string(), "pkg2".to_string()]
            .into_iter()
            .map(|m| (m, std::collections::BTreeSet::new()))
            .collect();
    let mut report = empty_report();
    route_batch_failure(
        &mut queue,
        &cfg,
        &live,
        false,
        &batch_id,
        "pkg1",
        "build failed: spec error",
        None,
        false,
        Some(&graph),
        &mut report,
    )
    .unwrap();
    assert_eq!(report.escalated, 1);
    let stuck: Vec<&str> = report
        .outcomes
        .iter()
        .filter(|o| o.outcome == "stuck")
        .map(|o| o.package.as_str())
        .collect();
    assert_eq!(stuck, vec!["pkg0", "pkg2"]);
}

#[test]
fn dispatch_batch_finish_filing_escalation_and_testing_hold() {
    let live = DryRun::new(false);
    // A filing that cannot record escalates and counts.
    let (mut queue, _path) = batch_queue();
    let batch_id = queue.batches()[0].id.clone();
    let cfg = config(4, Some(20));
    let mut report = empty_report();
    finish_batch_filing(&mut queue, &cfg, &live, false, &batch_id, &mut report).unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(report.outcomes.len(), 3);
    assert!(report.outcomes.iter().all(|o| o.outcome == "escalated"));

    // A testing-held batch reserves no SR slot: with the cap
    // already spent, the filing still reads pending-filing,
    // whether testing comes from the caller or the batch.
    for (testing, batch_testing) in [(true, false), (false, true)] {
        let (mut queue, _path) = batch_queue();
        let worker = BatchStubWorker::new();
        let cfg = config(4, Some(1));
        let gate = allow_gate();
        // A batch-testing stamp comes from dispatching in
        // testing mode: members carry it into the filing.
        Dispatcher::new(&worker, &cfg, &live, true, &gate)
            .dispatch(&mut queue, None)
            .unwrap();
        let batch_id = queue.batches()[0].id.clone();
        // No SR slot is available at finish time: a testing
        // hold must not need one.
        let spent = config(4, Some(0));
        let mut report = empty_report();
        finish_batch_filing(&mut queue, &spent, &live, testing, &batch_id, &mut report).unwrap();
        assert!(
            report
                .outcomes
                .iter()
                .all(|o| o.outcome == "pending-filing"),
            "testing={testing} batch_testing={batch_testing}: {:?}",
            report.outcomes
        );
    }
}

#[test]
fn dispatch_batch_finish_filing_cap_stopped_without_testing() {
    // No testing hold and no SR slot: the filing waits
    // whole as cap-stopped, never pending-filing.
    let live = DryRun::new(false);
    let (mut queue, _path) = batch_queue();
    let worker = BatchStubWorker::new();
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    let batch_id = queue.batches()[0].id.clone();
    queue.release_sr_slot_batch(&batch_id);
    let spent = config(4, Some(0));
    let mut report = empty_report();
    finish_batch_filing(&mut queue, &spent, &live, false, &batch_id, &mut report).unwrap();
    assert!(
        report.outcomes.iter().all(|o| o.outcome == "cap-stopped"),
        "{:?}",
        report.outcomes
    );
}

#[test]
fn batch_dispatches_exclusively_and_files_one_pending_filing() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let worker = BatchStubWorker::new();
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert!(worker.solo.lock().unwrap().is_empty(), "no solo dispatch");
    assert_eq!(worker.members.lock().unwrap().len(), 3);
    assert_eq!(report.dispatched, 1, "one operation counts once");
    assert_eq!(report.outcomes.len(), 3);
    let batch = &queue.batches()[0];
    assert!(batch.pending_filing.is_some());
    assert_eq!(batch.member_filings.len(), 3);
    assert!(queue.entries().iter().all(|e| e.pending_filing.is_none()));
    assert!(
        queue
            .entries()
            .iter()
            .all(|e| e.attempts == 0 && e.lock.is_none())
    );
    // The one reserved cap slot is the batch's.
    assert!(queue.no_sr_slot_left(Some(1)));
}

/// Synthetic coordinated-release route: grouping, exclusive
/// testing dispatch, the held pending filing, stamp-bound
/// approval and the one multi-action submission all run
/// against fakes, so the route stays validated without a
/// live outdated set. The small leg lowers the minimum the
/// way a lab config does; the full-size leg uses the default
/// minimum and still holds its first run in testing.
#[test]
fn synthetic_batch_testing_route_files_one_request() {
    let default_min = crate::config::Config::default().batch_min_size;
    assert!(4 < default_min, "the small leg lowers the minimum");
    for (members, batch_min_size) in [(4, 4), (default_min as usize, default_min)] {
        let names: Vec<String> = (0..members).map(|i| format!("pkg{i}")).collect();
        let (mut queue, _path) = batch_queue_size(members, batch_min_size);
        let live = DryRun::new(false);
        let worker = BatchStubWorker::with_members(members);
        let mut cfg = config(4, Some(2));
        cfg.home_project = "home:alice".to_string();
        let gate = allow_gate();
        let dir = observer_dir();
        let mut prices = std::collections::BTreeMap::new();
        prices.insert(
            "test-model".to_string(),
            crate::config::ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        let settings = crate::config::ObserverSettings {
            token_cap: Some(300_000),
            money_cap_micros: Some(3_000_000_000),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: "test-model".to_string(),
            action_unit_estimate_input_tokens: 1000,
            action_unit_estimate_output_tokens: 500,
            batch_per_package_estimate_input_tokens: 100,
            batch_per_package_estimate_output_tokens: 50,
        };
        let ledger_queue = dir.path().join("queue.json");
        let mut observer =
            Observer::initialize(&settings, ledger_queue.to_str().unwrap(), &live).unwrap();
        assert_eq!(queue.sr_slots_remaining(Some(2)), Some(2));

        let report = Dispatcher::new(&worker, &cfg, &live, true, &gate)
            .dispatch(&mut queue, Some(&mut observer))
            .unwrap();
        assert!(worker.solo.lock().unwrap().is_empty(), "no solo dispatch");
        assert_eq!(
            *worker.members.lock().unwrap(),
            names,
            "members drive sequentially in one batch operation"
        );
        assert_eq!(report.dispatched, 1, "one operation counts once");
        assert_eq!(report.outcomes.len(), members);

        let batch = queue.batches()[0].clone();
        let branch = "home:alice:branches:kde-gear-24.12";
        assert_eq!(batch.branch_project.as_deref(), Some(branch));
        assert_eq!(batch.members, names);
        assert_eq!(batch.member_filings.len(), members);
        assert!(batch.testing, "the first run holds in testing");
        assert_eq!(batch.budget_charged, names);
        let scaled_input = 1000 + (members as u64 - 1) * 100;
        let scaled_output = 500 + (members as u64 - 1) * 50;
        let scaled = observer.batch_action_unit_estimate(members);
        assert_eq!(scaled.input, scaled_input);
        assert_eq!(scaled.output, scaled_output);
        assert_eq!(
            observer.spent_today(),
            (
                scaled_input + scaled_output,
                scaled_input + scaled_output * 2
            ),
            "the scaled observer reservation commits once"
        );
        let filing = batch.pending_filing.clone().expect("one pending filing");
        assert_eq!(filing.source_project, branch);
        assert_eq!(filing.target_project, "KDE:Gear");
        assert_eq!(filing.source_packages, names);
        assert_eq!(batch.batch_stamp.as_deref(), Some(filing.tree.as_str()));
        let verdict = batch.ocr_verdict.clone().expect("combined verdict");
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
        assert_eq!(verdict.tree(), filing.tree);
        for name in &names {
            assert!(
                verdict
                    .grader()
                    .contains(&format!("{name}:daemon-grader:test")),
                "combined verdict names {name}: {}",
                verdict.grader()
            );
            let member_filing = batch
                .member_filings
                .iter()
                .find(|f| &f.package == name)
                .expect("member filing");
            assert_eq!(member_filing.filing.source_project, branch);
            assert_eq!(member_filing.filing.source_packages, vec![name.clone()]);
            let entry = queue.find(name).unwrap();
            assert_eq!(entry.batch_id.as_deref(), Some(batch.id.as_str()));
            assert!(entry.pending_filing.is_none(), "no solo pending filing");
            assert_eq!(entry.attempts, 0);
            assert!(entry.lock.is_none());
            assert_eq!(
                entry.gate_stamp.as_ref().unwrap().tree,
                member_filing.filing.tree,
                "per-package stamp proves its filing tree"
            );
            let member_verdict = entry.ocr_verdict.as_ref().expect("member verdict");
            assert_eq!(member_verdict.kind(), OcrVerdictKind::Go);
            assert_eq!(member_verdict.tree(), member_filing.filing.tree);
        }
        assert_eq!(
            queue.sr_slots_remaining(Some(2)),
            Some(2),
            "a testing-held batch spends no daily-cap slot"
        );

        let mut gateway = FakeObsGateway::new();
        for name in &names {
            gateway
                .source_files_by_key
                .insert((branch.to_string(), name.clone()), gate_tree_files(name));
        }
        gateway
            .branch_subproject_packages_by_key
            .insert(branch.to_string(), Some(names.clone()));
        gateway.file_create_request = Ok(Some(("4242".to_string(), Vec::new())));
        gateway.acting_login = Some("alice".to_string());

        let held =
            crate::submitter::run_submitter(&mut queue, &gateway, &cfg, None, &live, true).unwrap();
        assert_eq!(held.direct_held, 1);
        assert_eq!(held.direct_filed, 0);
        assert!(gateway.file_create_request_payloads.borrow().is_empty());
        assert_eq!(queue.sr_slots_remaining(Some(2)), Some(2));
        assert!(
            queue.batch(&batch.id).unwrap().pending_filing.is_some(),
            "the held filing stands for the human decision"
        );

        queue
            .record_batch_decision(&batch.id, "approve-testing", "tester", &live)
            .unwrap();
        let filed =
            crate::submitter::run_submitter(&mut queue, &gateway, &cfg, None, &live, true).unwrap();
        assert_eq!(
            filed.direct_filed, 1,
            "one operation counts once: {:?}",
            filed.outcomes
        );
        assert_eq!(
            filed
                .outcomes
                .iter()
                .filter(|o| o.outcome == "filed")
                .count(),
            members
        );
        let payloads = gateway.file_create_request_payloads.borrow();
        assert_eq!(payloads.len(), 1, "one POST for the whole batch");
        let actions: Vec<String> = payloads[0].actions().iter().map(|a| a.describe()).collect();
        let expected: Vec<String> = names
            .iter()
            .map(|name| {
                format!(
                    "submit {branch}/{name} rev {} -> KDE:Gear/{name}",
                    crate::test_support::TEST_SOURCE_SRCMD5
                )
            })
            .collect();
        assert_eq!(actions, expected);
        drop(payloads);

        let batch = queue.batch(&batch.id).unwrap().clone();
        assert_eq!(batch.status, "done");
        assert_eq!(batch.sr_id.as_deref(), Some("4242"));
        let filed_at = batch.filed_at.clone().expect("filed_at");
        for name in &names {
            let entry = queue.find(name).unwrap();
            assert_eq!(entry.status, "done");
            assert_eq!(entry.sr_id.as_deref(), Some("4242"));
            assert_eq!(entry.filed_at.as_deref(), Some(filed_at.as_str()));
            assert!(entry.action_intent.is_none(), "members carry no intent");
        }
        assert_eq!(
            queue.sr_slots_remaining(Some(2)),
            Some(1),
            "the shared SR moves the daily cap by exactly one"
        );
    }
}

#[test]
fn batch_member_started_spawn_carries_the_dispatch_intent_run() {
    // The member worker plan derives its dispatch run id
    // from the entry the dispatcher hands it. That entry
    // must carry the intent recorded for this dispatch:
    // a stale clone mints a fresh run id in the handover
    // executor and the Started guard refuses the spawn as
    // untracked beside the durable intent, dissolving the
    // batch into solo dispatch.
    struct StartedBatchWorker;
    impl WorkerRunner for StartedBatchWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            WorkerOutcome::Skipped {
                reason: "solo stub".to_string(),
            }
        }
        fn run_batch_member(
            &self,
            entry: &QueueEntry,
            _queue: &mut Queue,
            _batch: &crate::worker::BatchDrive,
        ) -> WorkerOutcome {
            let run_id = entry
                .dispatch_intent
                .as_ref()
                .map(|intent| intent.run_id.clone())
                .unwrap_or_else(|| "minted-without-intent".to_string());
            WorkerOutcome::Started {
                spawn: SpawnRecord::new(
                    &run_id,
                    "cid-batch",
                    "freshcrab-worker-batch",
                    "/srv/work/batch",
                ),
            }
        }
        fn batch_branch_project(
            &self,
            _batch: &crate::batch::BatchRecord,
            _branch_packages: &[String],
            _member: &QueueEntry,
        ) -> Result<Option<String>, WorkerOutcome> {
            Ok(Some("home:alice:branches:kde-gear-24.12".to_string()))
        }
        fn batch_dependency_graph(
            &self,
            _batch: &crate::batch::BatchRecord,
            _member: &QueueEntry,
        ) -> (
            Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
            Vec<String>,
        ) {
            (
                Some(
                    ["pkg0", "pkg1", "pkg2"]
                        .iter()
                        .map(|m| (m.to_string(), std::collections::BTreeSet::new()))
                        .collect(),
                ),
                Vec::new(),
            )
        }
        fn stop_spawn(&self, _spawn: &SpawnRecord) -> bool {
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            Some(crate::config::AgentBackend::External)
        }
    }
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let worker = StartedBatchWorker;
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.parked, 1, "first member parked on its spawn");
    let started: Vec<_> = queue
        .entries()
        .iter()
        .filter(|e| e.spawn_record.is_some())
        .collect();
    assert_eq!(started.len(), 1);
    let entry = started[0];
    assert_ne!(
        entry.spawn_record.as_ref().unwrap().run_id,
        "minted-without-intent",
        "spawn run is the durable intent run, not a minted fallback"
    );
    assert_eq!(entry.status, "in_progress");
}

#[test]
fn batch_member_wrong_run_spawn_is_stopped_and_both_runs_resolved() {
    struct WrongRunBatchWorker {
        killed: std::rc::Rc<std::cell::RefCell<Vec<String>>>,
    }
    impl WorkerRunner for WrongRunBatchWorker {
        fn run(&self, _entry: &QueueEntry, _queue: &mut Queue) -> WorkerOutcome {
            WorkerOutcome::Skipped {
                reason: "solo stub".to_string(),
            }
        }
        fn run_batch_member(
            &self,
            _entry: &QueueEntry,
            _queue: &mut Queue,
            _batch: &crate::worker::BatchDrive,
        ) -> WorkerOutcome {
            WorkerOutcome::Started {
                spawn: SpawnRecord::new(
                    "someone-else",
                    "cid-9",
                    "freshcrab-worker-someone-else",
                    "/srv/work/someone-else",
                ),
            }
        }
        fn batch_branch_project(
            &self,
            _batch: &crate::batch::BatchRecord,
            _branch_packages: &[String],
            _member: &QueueEntry,
        ) -> Result<Option<String>, WorkerOutcome> {
            Ok(Some("home:alice:branches:kde-gear-24.12".to_string()))
        }
        fn batch_dependency_graph(
            &self,
            _batch: &crate::batch::BatchRecord,
            _member: &QueueEntry,
        ) -> (
            Option<std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
            Vec<String>,
        ) {
            (
                Some(
                    ["pkg0", "pkg1", "pkg2"]
                        .iter()
                        .map(|m| (m.to_string(), std::collections::BTreeSet::new()))
                        .collect(),
                ),
                Vec::new(),
            )
        }
        fn stop_spawn(&self, spawn: &SpawnRecord) -> bool {
            self.killed
                .borrow_mut()
                .extend(spawn.container_targets().unwrap_or_default());
            true
        }
        fn spawn_backend(&self) -> Option<crate::config::AgentBackend> {
            Some(crate::config::AgentBackend::Opencode)
        }
    }
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let killed = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let worker = WrongRunBatchWorker {
        killed: killed.clone(),
    };
    let cfg = config(4, Some(1));
    let gate = allow_gate();
    let err = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap_err();
    assert!(
        format!("{err}").contains("does not match the dispatch intent"),
        "unexpected error: {err}"
    );
    let killed = killed.borrow();
    assert!(
        killed.contains(&"cid-9".to_string()),
        "wrong-run spawn never stopped: {killed:?}"
    );
    assert!(killed.len() >= 3, "both runs stopped: {killed:?}");
    drop(killed);
    for entry in queue.entries() {
        assert!(
            !entry.has_dispatch_intent(),
            "{}: resolved runs leave no orphan record",
            entry.package
        );
        assert!(entry.spawn_record.is_none(), "{}", entry.package);
    }
}

#[test]
fn batch_dispatch_after_first_charged_split_out_charges_increments() {
    // The first-charged member committed the base estimate
    // before splitting out: the remaining members commit
    // only their increments, never the base a second time.
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let batch_id = queue.batches()[0].id.clone();
    queue.mark_batch_budget_charged(&batch_id, &["pkg0".to_string()], &live);
    assert!(!queue.split_batch_member(&batch_id, "pkg0", &live));
    queue.save(&live).unwrap();
    let dir = observer_dir();
    let mut prices = std::collections::BTreeMap::new();
    prices.insert(
        "test-model".to_string(),
        crate::config::ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    let settings = crate::config::ObserverSettings {
        token_cap: Some(300_000),
        money_cap_micros: Some(3_000_000_000),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: "test-model".to_string(),
        action_unit_estimate_input_tokens: 1000,
        action_unit_estimate_output_tokens: 500,
        batch_per_package_estimate_input_tokens: 100,
        batch_per_package_estimate_output_tokens: 50,
    };
    let ledger_queue = dir.path().join("queue.json");
    let mut observer =
        Observer::initialize(&settings, ledger_queue.to_str().unwrap(), &live).unwrap();
    let worker = BatchStubWorker::new();
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, Some(&mut observer))
        .unwrap();
    // Two increments of 100/50 commit: 300 tokens total,
    // not the base-plus-increment 1100/550.
    assert_eq!(observer.spent_today().0, 300);
    assert_eq!(
        queue.batches()[0].budget_charged,
        vec!["pkg0".to_string(), "pkg1".to_string(), "pkg2".to_string()]
    );
}

#[test]
fn batch_safe_split_escalates_only_the_blocking_member() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let worker = BatchStubWorker::new();
    worker
        .fail
        .lock()
        .unwrap()
        .insert("pkg1".to_string(), "build failed".to_string());
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    assert_eq!(queue.batches()[0].members, vec!["pkg0", "pkg2"]);
    // The next cycle drives the remaining member and the
    // rest file together.
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    let batch = &queue.batches()[0];
    assert!(batch.pending_filing.is_some(), "the rest file together");
    let split = queue.find("pkg1").unwrap();
    assert!(split.batch_id.is_none());
    assert_eq!(split.status, "escalated");
}

#[test]
fn batch_holds_all_when_a_dependent_stands() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let mut worker = BatchStubWorker::new();
    let mut graph: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
        ["pkg0", "pkg1", "pkg2"]
            .iter()
            .map(|m| (m.to_string(), std::collections::BTreeSet::new()))
            .collect();
    graph.insert(
        "pkg2".to_string(),
        ["pkg1".to_string()].into_iter().collect(),
    );
    worker.graph = Some(graph);
    worker
        .fail
        .lock()
        .unwrap()
        .insert("pkg1".to_string(), "build failed".to_string());
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(report.escalated, 1);
    let batch = &queue.batches()[0];
    assert_eq!(batch.status, "escalated");
    assert_eq!(batch.members.len(), 3, "nobody splits off");
    assert!(batch.pending_filing.is_none(), "partial never automatic");
    let reason = batch.escalation_reason.clone().unwrap();
    assert!(reason.contains("3 members"), "{reason}");
    assert!(reason.contains("blocked by pkg1"), "{reason}");
}

#[test]
fn batch_already_landed_member_leaves_done_rest_file() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let worker = BatchStubWorker::new();
    worker.skip.lock().unwrap().insert("pkg1".to_string());
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    let landed = queue.find("pkg1").unwrap();
    assert_eq!(landed.status, "done", "landed member done, not escalated");
    assert!(landed.batch_id.is_none());
    assert_eq!(
        queue.batches()[0].attempts,
        0,
        "an already-landed member is not a failure and burns no attempt"
    );
    // Next cycle the rest prove and file together.
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    let batch = &queue.batches()[0];
    assert_eq!(batch.members, vec!["pkg0", "pkg2"]);
    assert!(batch.pending_filing.is_some());
}

#[test]
fn batch_landed_member_then_transient_failure_keeps_retry_budget() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let worker = BatchStubWorker::new();
    worker.skip.lock().unwrap().insert("pkg0".to_string());
    worker
        .fail
        .lock()
        .unwrap()
        .insert("pkg1".to_string(), "network transport error".to_string());
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    // pkg0 already landed: leaves done, no attempt burned.
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert_eq!(queue.find("pkg0").unwrap().status, "done");
    assert_eq!(queue.batches()[0].attempts, 0);
    // pkg1 fails transiently: the one respawn budget is
    // still whole, so the batch retries instead of
    // escalating with zero retries.
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    let batch = &queue.batches()[0];
    assert_eq!(batch.attempts, 1);
    assert_eq!(batch.status, "pending", "transient retry stands");
    assert!(batch.escalation_reason.is_none());
    // The retry proves the rest and files together.
    worker.fail.lock().unwrap().clear();
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert!(queue.batches()[0].pending_filing.is_some());
}

#[test]
fn batch_deterministic_llm_handoff_splits_not_retries() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let worker = BatchStubWorker::new();
    worker
        .fail
        .lock()
        .unwrap()
        .insert("pkg1".to_string(), "build failed: spec error".to_string());
    worker.fail_llm.lock().unwrap().insert("pkg1".to_string());
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    // Split in the first cycle despite the LLM handoff:
    // classification reads the failure, not the kind.
    assert_eq!(queue.batches()[0].members, vec!["pkg0", "pkg2"]);
    assert_eq!(queue.find("pkg1").unwrap().status, "escalated");
    assert_eq!(queue.batches()[0].attempts, 1);
}

#[test]
fn batch_partial_approved_files_subset_without_driving_blocker() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    let batch_id = queue.batches()[0].id.clone();
    queue.set_batch_branch_project(&batch_id, "home:alice:branches:kde-gear-24.12", &live);
    for member in ["pkg0", "pkg1"] {
        let tree = queue
            .find(member)
            .unwrap()
            .gate_stamp
            .as_ref()
            .unwrap()
            .tree
            .clone();
        queue
            .record_ocr_verdict(
                member,
                "",
                OcrVerdict::go(tree.clone(), "grader".to_string(), None, "100".to_string())
                    .unwrap(),
                &tree,
                &live,
            )
            .unwrap();
        queue
            .record_batch_member_filing(
                &batch_id,
                member,
                PendingFiling {
                    kind: "submit".to_string(),
                    source_project: "home:alice:branches:kde-gear-24.12".to_string(),
                    source_packages: vec![member.to_string()],
                    target_project: "KDE:Gear".to_string(),
                    target_releaseproject: None,
                    description: format!("Update {member} to 24.12"),
                    changes_entry: "- Update to 24.12".to_string(),
                    cves: Vec::new(),
                    tree,
                    identity: crate::queue::StampIdentity::obs(
                        member,
                        crate::test_support::TEST_SOURCE_SRCMD5,
                    ),
                    gitea_owner: None,
                    gitea_repo: None,
                    gitea_head: None,
                    gitea_base: None,
                    gitea_title: None,
                    retry_after: None,
                    validator_refusal_rule: None,
                    validator_refusal_count: 0,
                },
                &live,
            )
            .unwrap();
    }
    queue.escalate_batch(&batch_id, "blocked", Some("pkg2"), None, &live);
    queue
        .record_batch_decision(&batch_id, "file-partial", "tom", &live)
        .unwrap();
    queue.save(&live).unwrap();
    let worker = BatchStubWorker::new();
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert!(
        worker.members.lock().unwrap().is_empty(),
        "the blocker is not re-driven past a partial approval"
    );
    let batch = &queue.batches()[0];
    let filing = batch.pending_filing.as_ref().expect("subset filing");
    assert_eq!(filing.source_packages, vec!["pkg0", "pkg1"]);
}

#[test]
fn batch_waits_whole_behind_security_work() {
    let (mut queue, _path) = batch_queue();
    let live = DryRun::new(false);
    queue
        .add(
            entry("sec-pkg", UpdateKind::Security).with_cves(vec!["CVE-2026-12345".to_string()]),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    let worker = BatchStubWorker::new();
    let cfg = config(4, Some(20));
    let gate = allow_gate();
    let _report = Dispatcher::new(&worker, &cfg, &live, false, &gate)
        .dispatch(&mut queue, None)
        .unwrap();
    assert!(
        worker.members.lock().unwrap().is_empty(),
        "security goes first, the batch waits whole"
    );
    assert!(queue.batches()[0].pending_filing.is_none());
}
