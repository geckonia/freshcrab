use super::*;
use crate::config::{AgentSettings, ModelPrice, ObserverSettings};
use crate::handover::{HandoverFile, HandoverHeartbeat};
use crate::obs_gateway::ObsGateway;
use crate::queue::EntryMembership;
use crate::queue::{
    HandoffDecision, HandoffProgress, ItemLock, PendingFiling, SpawnRecord, UpdateKind,
};
use crate::target::Target;
use crate::test_support::{
    FakeObsGateway, can_factory_foo_files, can_leap_16_gitea_foo_files, gateway_for_foo,
    gateway_for_leap_16_foo, tmp_queue,
};
use crate::worker::{
    CompletedSteps, Execution, MuseCompletion, OcrFinding, OcrGrade, OcrVerdict, UpdateExecutor,
    UpdatePlan,
};
use geectl::error::{ErrorKind, GeectlError};
use std::collections::{BTreeMap, BTreeSet, HashMap};
fn test_dir(tag: &str) -> std::path::PathBuf {
    crate::test_support::test_tmp_fixture_dir(&format!("freshcrab-collect-{tag}")).unwrap()
}

fn test_config() -> Config {
    Config {
        report_only: false,
        home_project: "home:scarabeus_iv".to_string(),
        agent: Some(AgentSettings {
            command: "opencode".to_string(),
            model: "anthropic/claude-opus-4-1".to_string(),
            container_image: "worker:latest".to_string(),
            workdir_root: "/tmp".to_string(),
            max_run_secs: 6 * 60 * 60,
            backend: AgentBackend::Opencode,
            agent: None,
            grader_prefix: None,
            muse_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
            external_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
            egress_allowlist: crate::worker_egress::parse_allowlist(&[
                "api.anthropic.com".to_string()
            ])
            .unwrap(),
        }),
        ..Config::default()
    }
}

#[test]
fn direct_forge_legs_after_an_auth_rejection_read_unknown() {
    // An auth rejection while classifying the first host
    // stops the remaining hosts: their legs read UNKNOWN in
    // the per-host map (and on the primary field), never
    // absent-and-therefore-Known, so a complete-poll
    // retirement cannot run over hosts never classified.
    let _ = crate::error::take_auth_rejection();
    let row = |host: &str| ReviewRow {
        handle: format!("github:{host}:geckonia/freshcrab#12"),
        author: "alice".to_string(),
        target: "geckonia/freshcrab".to_string(),
        reference: "github:geckonia/freshcrab#12".to_string(),
        status: "open".to_string(),
        asked_direct: vec!["octocat".to_string()],
        asked_teams: Vec::new(),
        assignees: Vec::new(),
    };
    let sources = vec!["a.example.com".to_string(), "b.example.com".to_string()];
    let polls = vec![
        (
            "a.example.com".to_string(),
            PolledForgeRows {
                rows: Ok(vec![row("a.example.com")]),
                truncated: false,
            },
        ),
        (
            "b.example.com".to_string(),
            PolledForgeRows {
                rows: Ok(vec![row("b.example.com")]),
                truncated: false,
            },
        ),
    ];
    let mut discovery = ReviewerDiscovery::default();
    let mut legs: BTreeMap<String, LegOutcome> = BTreeMap::new();
    let mut buckets: BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>> = BTreeMap::new();
    run_direct_forge_legs(
        ForgeKind::GitHub,
        "GitHub",
        &polls,
        &sources,
        &Some("b.example.com".to_string()),
        0,
        &QueuedPackageMembership::prepare(ForgeKind::GitHub, &BTreeSet::new()),
        &mut discovery,
        &mut legs,
        &mut buckets,
        |source: &String| source.as_str(),
        |_source: &String| Some("octocat".to_string()),
        |_source: &String, _user, _row, _leg_discovery| {
            crate::error::note_auth_rejection("rejected".to_string());
        },
    );
    let _ = crate::error::take_auth_rejection();
    assert_eq!(legs.len(), 2, "{legs:?}");
    assert!(
        matches!(legs.get("b.example.com"), Some(LegOutcome::Unknown(_))),
        "{legs:?}"
    );
    assert!(matches!(discovery.github_leg, LegOutcome::Unknown(_)));
    assert!(buckets.contains_key("b.example.com"));
}

#[test]
fn misordered_review_stages_record_no_stage() {
    // A misordered review config (request-changes on, comment
    // off) refuses every review stage before any work -- and
    // the refusal must record nothing: a timer created on the
    // readiness error would drop at scope end and log a
    // phantom near-zero sample for a stage that never ran.
    // The comment stage is off, so it records nothing either.
    use crate::http::FakeHttpClient;
    let dir = test_dir("misordered-review-stages");
    let mut queue = tmp_queue(&dir);
    let mut config = test_config();
    config.report_only = false;
    config.review_comment_stage = false;
    config.review_request_changes_stage = true;
    config.review_accept_stage = true;
    config.review_follow_up_stage = true;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new();
    let http = &fake as &dyn crate::http::HttpClient;
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = crate::test_support::dry();
    let watcher = Watcher::new(http, factory, None, &dry_run);
    let metrics = Metrics::new();
    let _ = run_pipeline_once(
        &geectl_http,
        http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        Some(&[]),
        "review-ruleset.json",
        &dry_run,
        &Testing::new(false),
        None,
        Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &[],
    );
    for stage in [
        STAGE_REVIEW_COMMENT,
        STAGE_REVIEW_REQUEST_CHANGES,
        STAGE_REVIEW_TRIVIAL,
        STAGE_REVIEW_FOLLOWUP,
        STAGE_RECONCILE,
    ] {
        assert!(
            metrics.stage(stage).is_none(),
            "{stage} recorded a sample for a stage that never ran"
        );
    }
}

#[test]
fn testing_suppresses_accept_and_follow_up_stages() {
    // Effective Testing (live + testing) suppresses ready
    // accept/follow-up stages: starting a grace and landing
    // a follow-up write are both steps toward landing, and
    // testing work must not land anything. Under dry-run
    // the effective gate is DryRun and testing has no
    // effect (`Testing::warn_if_dry_run`), so toggling
    // testing preserves both stage previews. The live
    // fixture carries no work: an empty queue, no
    // packages in scope, fake freshcrab HTTP/OBS, and the
    // absent ruleset file errors each review stage before
    // it acts, so the only observable is whether each
    // stage records its sample.
    use crate::http::FakeHttpClient;
    let run = |live: bool, testing: bool| {
        let dir = test_dir(&format!(
            "testing-stages-{}-{}",
            if live { "live" } else { "dry" },
            if testing { "testing" } else { "normal" }
        ));
        let mut queue = tmp_queue(&dir);
        let mut config = test_config();
        config.report_only = false;
        config.review_comment_stage = true;
        config.review_request_changes_stage = true;
        config.review_accept_stage = true;
        config.review_follow_up_stage = true;
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let fake = FakeHttpClient::new();
        let http = &fake as &dyn crate::http::HttpClient;
        let obs = crate::test_support::test_obs_client(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = if live {
            crate::test_support::live()
        } else {
            crate::test_support::dry()
        };
        let watcher = Watcher::new(http, factory, None, &dry_run);
        let metrics = Metrics::new();
        let _ = run_pipeline_once(
            &geectl_http,
            http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            Some(&[]),
            "review-ruleset.json",
            &dry_run,
            &Testing::new(testing),
            None,
            Sweep::OneShot,
            DownSet::default(),
            &metrics,
            &[],
        );
        metrics
    };
    // The live Testing hold suppresses both ready stages.
    let metrics = run(true, true);
    for stage in [STAGE_REVIEW_TRIVIAL, STAGE_REVIEW_FOLLOWUP] {
        assert!(
            metrics.stage(stage).is_none(),
            "{stage} recorded a sample under live testing"
        );
    }
    // Toggling testing under dry-run preserves both
    // stage previews: the effective gate stays DryRun.
    for testing in [false, true] {
        let metrics = run(false, testing);
        for stage in [STAGE_REVIEW_TRIVIAL, STAGE_REVIEW_FOLLOWUP] {
            assert!(
                metrics.stage(stage).is_some(),
                "{stage} recorded no dry-run preview with testing={testing}"
            );
        }
    }
    // The live control without testing records both stages.
    let metrics = run(true, false);
    for stage in [STAGE_REVIEW_TRIVIAL, STAGE_REVIEW_FOLLOWUP] {
        assert!(
            metrics.stage(stage).is_some(),
            "{stage} recorded no sample in the live control run"
        );
    }
}

#[test]
fn ruleset_stage_failure_degrades_the_classification_health() {
    // A later review stage dying on the ruleset load
    // degrades the published health even when classify
    // already recorded it healthy; a stage error that is
    // not a load failure leaves the health standing.
    let mut health = Some(crate::api_dto::ReviewClassificationHealthDto::ok(
        "review_ruleset.json",
        42,
    ));
    note_ruleset_stage_failure(
        &mut health,
        "review_ruleset.json",
        &ReviewQueueError::new("comment stage is not ready".to_string()),
    );
    assert!(!health.as_ref().unwrap().degraded());
    note_ruleset_stage_failure(
        &mut health,
        "review_ruleset.json",
        &ReviewQueueError::new("cannot read ruleset file review_ruleset.json: missing".to_string()),
    );
    let health = health.unwrap();
    assert!(health.degraded());
    assert!(
        health
            .error
            .as_deref()
            .unwrap()
            .contains("cannot read ruleset file"),
        "{health:?}"
    );
}

#[test]
fn scoped_report_only_returns_feed_without_review_stages() {
    use crate::http::FakeHttpClient;
    let dir = test_dir("scoped-report-only");
    let mut queue = tmp_queue(&dir);
    let mut config = test_config();
    config.report_only = true;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new();
    let http = &fake as &dyn crate::http::HttpClient;
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = crate::test_support::dry();
    let watcher = Watcher::new(http, factory, None, &dry_run);
    let metrics = Metrics::new();
    let report = run_pipeline_once(
        &geectl_http,
        http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        Some(&[]),
        "review-ruleset.json",
        &dry_run,
        &Testing::new(false),
        None,
        Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &[],
    )
    .unwrap();
    assert!(
        report.stdout_json.contains("\"entries\""),
        "{}",
        report.stdout_json
    );
    // The classification health rides the feed envelope
    // additively; a scoped pass classifies nothing, so
    // it reads null rather than absent.
    assert!(
        report
            .stdout_json
            .contains("\"review_classification\": null"),
        "{}",
        report.stdout_json
    );
    assert!(
        metrics.stage(STAGE_UPDATE_DISCOVERY).is_some(),
        "update discovery did not record its stage"
    );
    for stage in [
        STAGE_REVIEW_DISCOVERY,
        STAGE_REVIEWER_DISCOVERY,
        STAGE_REVIEW_SIGNALS,
        STAGE_DELTA_WATCH,
        STAGE_REVIEW_CLASSIFY,
    ] {
        assert!(
            metrics.stage(stage).is_none(),
            "{stage} ran on a scoped report-only pass"
        );
    }
}

#[test]
fn incoming_poll_runs_before_update_discovery_and_scoped_pass_skips_it() {
    // The incoming poll is the first stage of an unscoped
    // pass: its stage completes before update discovery
    // starts, so the owned queue populates without waiting
    // behind the maintained-scope crawl. A scoped pass is a
    // feed read and skips it entirely.
    use crate::http::FakeHttpClient;
    let run = |tag: &str, packages: Option<&[String]>| {
        let dir = test_dir(tag);
        let mut queue = tmp_queue(&dir);
        let mut config = test_config();
        config.report_only = true;
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let fake = FakeHttpClient::new();
        let http = &fake as &dyn crate::http::HttpClient;
        let obs = crate::test_support::test_obs_client(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = crate::test_support::dry();
        let watcher = Watcher::new(http, factory, None, &dry_run);
        let metrics = Metrics::new();
        let _ = run_pipeline_once(
            &geectl_http,
            http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            packages,
            "review-ruleset.json",
            &dry_run,
            &Testing::new(false),
            None,
            Sweep::OneShot,
            DownSet::default(),
            &metrics,
            &[],
        );
        metrics
    };
    let metrics = run("incoming-first-unscoped", None);
    let incoming = metrics
        .stage(STAGE_INCOMING_POLL)
        .expect("incoming poll ran on an unscoped pass");
    let discovery = metrics
        .stage(STAGE_UPDATE_DISCOVERY)
        .expect("update discovery ran on an unscoped pass");
    assert!(
        incoming.last_seq < discovery.last_seq,
        "incoming poll completed after update discovery: {} !< {}",
        incoming.last_seq,
        discovery.last_seq
    );
    let metrics = run("incoming-first-scoped", Some(&[]));
    assert!(
        metrics.stage(STAGE_INCOMING_POLL).is_none(),
        "incoming poll ran on a scoped pass"
    );
    assert!(
        metrics.stage(STAGE_UPDATE_DISCOVERY).is_some(),
        "update discovery did not run on a scoped pass"
    );
}

#[test]
fn incoming_auth_rejection_collects_pending_cancellation_without_discovery() {
    // The incoming poll runs before update discovery, so a
    // credential it rejects must reach discovery's auth stop
    // through `poll_or_reconcile`: the pending cancellation
    // collection still runs on a live one-shot run, and
    // discovery never starts (it would present the rejected
    // credential again). Exiting between the poll and
    // `poll_or_reconcile` leaves the cancellation pending.
    use crate::http::FakeHttpClient;
    let _ = crate::error::take_auth_rejection();
    let (dir, mut queue, dry, workdir, completion, verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "incoming-auth-cancel",
        "completed",
        false,
    );
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    assert!(queue.find("foo").unwrap().needs_cancel_collection());
    let mut config = test_config();
    config.report_only = false;
    config.forges = vec![crate::config::ForgeEntry {
        forge: "github".to_string(),
        instance: "github.com".to_string(),
    }];
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake =
        FakeHttpClient::new().with_status("https://api.github.com/user", 401, "bad credentials");
    let http = &fake as &dyn crate::http::HttpClient;
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(http, factory, None, &dry);
    let metrics = Metrics::new();
    let broker_state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    ));
    let err = run_pipeline_once_with_state_and_tokens(
        &geectl_http,
        http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        "review-ruleset.json",
        &dry,
        &Testing::new(false),
        None,
        Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &[],
        &broker_state,
        &mut None,
        &|_| Some("tok".to_string()),
    )
    .unwrap_err();
    assert!(crate::error::auth_rejection_reason(&err).is_some(), "{err}");
    assert!(
        metrics.stage(STAGE_INCOMING_POLL).is_some(),
        "incoming poll did not run"
    );
    assert!(
        metrics.stage(STAGE_COLLECT).is_some(),
        "cancellation collection did not run after the incoming auth rejection"
    );
    assert!(
        metrics.stage(STAGE_UPDATE_DISCOVERY).is_none(),
        "update discovery started after the incoming auth rejection"
    );
    assert!(queue.find("foo").unwrap().needs_cancel_collection());
    let _ = crate::error::take_auth_rejection();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn scoped_report_only_drain_holds_and_publishes_coverage() {
    // The scoped report-only return does both halves of the
    // LiveGate/coverage port: the drain holds a recorded
    // filing (persisted, so flip-back cannot file it
    // unreviewed) and the sweep coverage still publishes on
    // the report for the daemon banner. Taking either side
    // of the old conflict alone loses one half.
    use crate::http::FakeHttpClient;
    let dir = test_dir("scoped-drain-coverage");
    let mut queue = tmp_queue(&dir);
    let live = crate::test_support::live();
    let mut entry = leap_entry();
    entry.pending_filing = Some(PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:scarabeus_iv:branches:foo".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "devel:foo".to_string(),
        target_releaseproject: None,
        description: "Update foo to 2.0.".to_string(),
        changes_entry: "- Update to 2.0.\n".to_string(),
        cves: vec![],
        tree: "tree-foo".to_string(),
        identity: crate::queue::StampIdentity {
            source_revs: [(
                "foo".to_string(),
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
    });
    assert!(!entry.testing);
    queue.add(entry, DedupChecks::none(), &live).unwrap();
    queue.save(&live).unwrap();
    let mut config = test_config();
    config.report_only = true;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new();
    let http = &fake as &dyn crate::http::HttpClient;
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(http, factory, None, &live);
    let metrics = Metrics::new();
    let report = run_pipeline_once(
        &geectl_http,
        http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        Some(&[]),
        "review-ruleset.json",
        &live,
        &Testing::new(false),
        None,
        Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &[],
    )
    .unwrap();
    assert!(
        queue.find("foo").unwrap().testing,
        "the scoped drain held the recorded filing"
    );
    let disk = Queue::open_read(queue.path()).unwrap();
    assert!(
        disk.find("foo").unwrap().testing,
        "the drain hold persisted"
    );
    assert!(!report.save_failed, "healthy drain reads clean");
    let coverage = report
        .coverage
        .expect("scoped drain path publishes coverage");
    assert!(
        ["complete", "complete-except-deliberate", "partial"].contains(&coverage.verdict.as_str()),
        "coverage verdict published: {}",
        coverage.verdict
    );
    assert!(coverage.at > 0, "coverage carries its sweep time");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discovery_coverage_stage_publishes_at_discovery_boundary() {
    use crate::http::FakeHttpClient;
    let dir = test_dir("discovery-coverage-stage");
    let mut queue = tmp_queue(&dir);
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_hook = std::sync::Arc::clone(&seen);
    queue.on_progress = Some(Box::new(move |_queue, progress| {
        seen_hook.lock().unwrap().push(progress.clone());
    }));
    let mut config = test_config();
    config.report_only = true;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new();
    let http = &fake as &dyn crate::http::HttpClient;
    let live = crate::test_support::live();
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let watcher = Watcher::new(http, factory, None, &live);
    let metrics = Metrics::new();
    let report = run_pipeline_once(
        &geectl_http,
        http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        Some(&[]),
        "review-ruleset.json",
        &live,
        &Testing::new(false),
        None,
        Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &[],
    )
    .unwrap();
    let coverage = report.coverage.expect("report coverage");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|progress| progress.coverage.as_ref() == Some(&coverage)),
        "discovery coverage stage-published as reported: {seen:?}"
    );
    assert_eq!(queue.stage_coverage(), Some(&coverage));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scoped_report_only_drain_propagates_each_failure() {
    // Each scoped-drain failure must reach the feed's
    // save_failed: the drain save, a failed collect, and an
    // Ok collect report carrying a failed save. A healthy
    // drain reports clean.
    let config = Config {
        report_only: true,
        ..test_config()
    };
    // Drain save fails; the running spawn collects clean.
    let (dir, mut queue, dry, _workdir) = crashed_setup("scoped-drain-save");
    queue.save(&dry).unwrap();
    let path = dir.join("queue.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    assert!(scoped_report_only_drain(
        &mut queue, &mut None, &config, &dry, false, &worker, &inspector, None,
    ));
    assert!(
        queue.find("foo").unwrap().testing,
        "the drain held the spawn"
    );
    let _ = std::fs::remove_dir_all(dir);

    // Collect fails: the finished run routes, its save does
    // not land. The entry is already held, so the drain
    // itself saves nothing.
    let (dir, mut queue, dry, workdir, completion) = valid_setup("scoped-drain-collect-err");
    queue.mark_testing_for("foo", "", &dry).unwrap();
    write_completion(&workdir, &completion);
    queue.save(&dry).unwrap();
    let path = dir.join("queue.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    assert!(scoped_report_only_drain(
        &mut queue, &mut None, &config, &dry, false, &worker, &inspector, None,
    ));
    let _ = std::fs::remove_dir_all(dir);

    // Collect succeeds with a failed save: the parked
    // entry's heartbeat cannot persist.
    let dir = test_dir("scoped-drain-collect-save");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    entry.testing = true;
    let mut lock = ItemLock::new("worker", now);
    lock.locked_at = (now - 7200).to_string();
    lock.last_progress_at = (now - 3600).to_string();
    entry.lock = Some(lock);
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    queue.save(&dry).unwrap();
    let path = dir.join("queue.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.fail_inspect("podman inspect failed: boom");
    assert!(scoped_report_only_drain(
        &mut queue, &mut None, &config, &dry, false, &worker, &inspector, None,
    ));
    let _ = std::fs::remove_dir_all(dir);

    // Healthy: the drain holds and persists, nothing fails.
    let (dir, mut queue, dry, _workdir) = crashed_setup("scoped-drain-healthy");
    queue.save(&dry).unwrap();
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    assert!(!scoped_report_only_drain(
        &mut queue, &mut None, &config, &dry, false, &worker, &inspector, None,
    ));
    assert!(queue.find("foo").unwrap().testing);
    let disk = Queue::open_read(queue.path()).unwrap();
    assert!(disk.find("foo").unwrap().testing, "the hold persisted");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn fold_submitter_report_sums_and_takes_back_superseded_counts() {
    // Direct + forward counts sum into the dispatch totals,
    // and a direct outcome superseding a dispatcher row
    // takes back that row's count for every counted outcome
    // kind, zeroing its per-forge cap-stop entry away.
    let row = |package: &str, outcome: &str| crate::dispatcher::DispatchEntryOutcome {
        package: package.to_string(),
        forge: "obs".to_string(),
        instance: String::new(),
        outcome: outcome.to_string(),
        reason: String::new(),
        sr_id: None,
        forward: false,
    };
    let mut report = DispatchReport {
        dispatched: 0,
        filed: 1,
        planned: 1,
        skipped: 0,
        cap_stopped: 1,
        escalated: 1,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 1,
        cap_remaining: None,
        dispatch_by_forge: [(
            "obs/".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 0,
                skipped: 0,
                cap_stopped: 1,
            },
        )]
        .into_iter()
        .collect(),
        outcomes: vec![
            row("a", "filed"),
            row("b", "planned"),
            row("c", "cap-stopped"),
            row("d", "escalated"),
            row("e", "held"),
        ],
    };
    let outcome = |package: &str| crate::submitter::SubmitterEntryOutcome {
        package: package.to_string(),
        forge: "obs".to_string(),
        instance: String::new(),
        outcome: "skipped".to_string(),
        reason: "backoff".to_string(),
        sr_id: None,
        forward: false,
    };
    let submitter = crate::submitter::SubmitterReport {
        direct_filed: 2,
        forwards_filed: 3,
        direct_planned: 4,
        forwards_planned: 5,
        outcomes: vec![
            outcome("a"),
            outcome("b"),
            outcome("c"),
            outcome("d"),
            outcome("e"),
        ],
        ..Default::default()
    };
    super::stages::fold_submitter_report(&mut report, &submitter, Some(7));
    // 1 pre-counted + 2 direct + 3 forwards - 1 superseded.
    assert_eq!(report.filed, 5);
    // 1 pre-counted + 4 direct + 5 forwards - 1 superseded.
    assert_eq!(report.planned, 9);
    assert_eq!(report.cap_stopped, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.held, 0);
    assert!(
        !report.dispatch_by_forge.contains_key("obs/"),
        "zeroed per-forge entry removed: {:?}",
        report.dispatch_by_forge
    );
    assert_eq!(report.outcomes.len(), 5);
    assert!(report.outcomes.iter().all(|o| o.outcome == "skipped"));
    assert_eq!(report.cap_remaining, Some(7));
    // A cap-stop entry with a count remaining after the
    // take-back stays in the per-forge map.
    let mut report = DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 2,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: None,
        dispatch_by_forge: [(
            "obs/".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 0,
                skipped: 0,
                cap_stopped: 2,
            },
        )]
        .into_iter()
        .collect(),
        outcomes: vec![row("c", "cap-stopped")],
    };
    let submitter = crate::submitter::SubmitterReport {
        outcomes: vec![outcome("c")],
        ..Default::default()
    };
    super::stages::fold_submitter_report(&mut report, &submitter, None);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(
        report.dispatch_by_forge.get("obs/").map(|c| c.cap_stopped),
        Some(1)
    );
}

#[test]
fn fold_submitter_report_fallback_needs_single_unlegged_row() {
    // An outcome with no leg key supersedes only the
    // package's sole non-forward row; with two rows it
    // appends, and a legged outcome matching no row appends
    // instead of taking back another leg's row.
    let row = |forge: &str, instance: &str| crate::dispatcher::DispatchEntryOutcome {
        package: "foo".to_string(),
        forge: forge.to_string(),
        instance: instance.to_string(),
        outcome: "skipped".to_string(),
        reason: String::new(),
        sr_id: None,
        forward: false,
    };
    let blank_report = |outcomes| DispatchReport {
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
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes,
    };
    let outcome = |forge: &str, instance: &str| crate::submitter::SubmitterEntryOutcome {
        package: "foo".to_string(),
        forge: forge.to_string(),
        instance: instance.to_string(),
        outcome: "filed".to_string(),
        reason: String::new(),
        sr_id: None,
        forward: false,
    };
    // Two rows, unlegged outcome: appends.
    let mut report = blank_report(vec![row("obs", "a"), row("obs", "b")]);
    let submitter = crate::submitter::SubmitterReport {
        outcomes: vec![outcome("", "")],
        ..Default::default()
    };
    super::stages::fold_submitter_report(&mut report, &submitter, None);
    assert_eq!(report.outcomes.len(), 3);
    // One row, unlegged outcome: supersedes it.
    let mut report = blank_report(vec![row("obs", "a")]);
    super::stages::fold_submitter_report(&mut report, &submitter, None);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "filed");
    // Legged outcome matching no row: appends.
    let mut report = blank_report(vec![row("obs", "a")]);
    let submitter = crate::submitter::SubmitterReport {
        outcomes: vec![outcome("obs", "other")],
        ..Default::default()
    };
    super::stages::fold_submitter_report(&mut report, &submitter, None);
    assert_eq!(report.outcomes.len(), 2);
    // Forward row only, unlegged outcome: appends, never
    // supersedes the forward row.
    let mut forward_row = row("obs", "a");
    forward_row.forward = true;
    let mut report = blank_report(vec![forward_row]);
    let submitter = crate::submitter::SubmitterReport {
        outcomes: vec![outcome("", "")],
        ..Default::default()
    };
    super::stages::fold_submitter_report(&mut report, &submitter, None);
    assert_eq!(report.outcomes.len(), 2);
    assert!(report.outcomes[0].forward);
    // Forge-only legged outcome matching no row: appends.
    let mut report = blank_report(vec![row("obs", "a")]);
    let submitter = crate::submitter::SubmitterReport {
        outcomes: vec![outcome("gitea", "")],
        ..Default::default()
    };
    super::stages::fold_submitter_report(&mut report, &submitter, None);
    assert_eq!(report.outcomes.len(), 2);
}

#[test]
fn merge_collect_save_failed_carries_the_flag() {
    // The unscoped report-only return merges the collect
    // flag into the local one before the feed is created:
    // an Ok report with a failed save must not read clean,
    // and a clean or absent collect must not dirty it.
    let report = |save_failed| crate::dispatcher::DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let mut save_failed = false;
    merge_collect_save_failed(&mut save_failed, Some(&report(true)));
    assert!(save_failed);
    let mut save_failed = false;
    merge_collect_save_failed(&mut save_failed, Some(&report(false)));
    assert!(!save_failed);
    merge_collect_save_failed(&mut save_failed, None);
    assert!(!save_failed);
}

#[test]
fn note_ruleset_error_records_the_failure() {
    // A stage reporting its ruleset load failure as a string
    // still marks the published classification health failed,
    // naming the ruleset path and the error.
    let mut health = None;
    super::gate::note_ruleset_error(
        &mut health,
        "review_ruleset.json",
        "ruleset unreadable".to_string(),
    );
    let health = health.expect("failure recorded");
    assert!(health.degraded());
    assert_eq!(health.ruleset_path, "review_ruleset.json");
    assert_eq!(health.error.as_deref(), Some("ruleset unreadable"));
}

fn forward_record() -> ReviewRecord {
    let mut record = ReviewRecord::new(
        "obs:123",
        "default",
        "obs",
        "bump foo",
        "someone",
        Some(crate::review_queue::ReviewBinding {
            source_repository: "home:alice:branches:devel:foo/foo".to_string(),
            source_commit: Some("abc".to_string()),
            target_repository: "devel:foo/foo".to_string(),
            target_commit: Some("def".to_string()),
        }),
    );
    record.signal_snapshot = Some(
        serde_json::to_value(crate::review_queue::SignalSnapshot::unknown(vec![]))
            .expect("snapshot serializes"),
    );
    record.ruleset_version = Some("1".to_string());
    record
}

fn pending_filing_entry() -> QueueEntry {
    let mut entry = leap_entry();
    entry.pending_filing = Some(PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:scarabeus_iv:branches:foo".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "devel:foo".to_string(),
        target_releaseproject: None,
        description: "Update foo to 2.0.".to_string(),
        changes_entry: "- Update to 2.0.\n".to_string(),
        cves: vec![],
        tree: "tree-foo".to_string(),
        identity: crate::queue::StampIdentity {
            source_revs: [(
                "foo".to_string(),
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
    });
    entry
}

fn break_queue_save(dir: &std::path::Path) {
    let path = dir.join("queue.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
}

#[test]
fn scoped_report_only_drain_saves_only_when_it_holds() {
    // The drain save runs exactly when a hold landed: with
    // no holds a broken save path is never touched and the
    // drain reads clean; a forward-only hold still saves
    // (and reports the failure), so the hold cannot be lost
    // on reload.
    let config = Config {
        report_only: true,
        ..test_config()
    };
    let gateway = leap_gateway();
    let inspector = FakeInspector::new();

    let dir = test_dir("scoped-drain-no-holds");
    let mut queue = tmp_queue(&dir);
    let dry = crate::test_support::live();
    queue.save(&dry).unwrap();
    break_queue_save(&dir);
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    assert!(
        !scoped_report_only_drain(
            &mut queue, &mut None, &config, &dry, false, &worker, &inspector, None,
        ),
        "no holds, no save, no failure"
    );
    let _ = std::fs::remove_dir_all(dir);

    let dir = test_dir("scoped-drain-forward-hold");
    let mut queue = tmp_queue(&dir);
    let dry = crate::test_support::live();
    queue.reviews_mut().push(forward_record());
    queue.save(&dry).unwrap();
    break_queue_save(&dir);
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    assert!(
        scoped_report_only_drain(
            &mut queue, &mut None, &config, &dry, false, &worker, &inspector, None,
        ),
        "forward hold save failure reported"
    );
    assert!(queue.reviews()[0].testing_held);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn drain_in_flight_gate_and_save() {
    // The drain runs only live under a draining gate: dry-run
    // (even kill-switched) and live-without-brake return
    // clean holding nothing. Under report-only it holds and
    // saves exactly when a hold landed, direct or forward.
    use crate::http::FakeHttpClient;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&fake);
    let metrics = Metrics::new();

    let run = |tag: &str,
               config: &Config,
               dry: &DryRun,
               entry: Option<QueueEntry>,
               forward: bool,
               break_save: bool|
     -> (Result<bool, String>, Queue, std::path::PathBuf) {
        let dir = test_dir(tag);
        let mut queue = tmp_queue(&dir);
        if let Some(entry) = entry {
            queue.entries.push(entry);
        }
        if forward {
            queue.reviews_mut().push(forward_record());
        }
        queue.save(dry).unwrap();
        if break_save {
            break_queue_save(&dir);
        }
        let settings = ObserverSettings::default();
        let store = dir.join("queue.json");
        let mut observer = Observer::initialize(&settings, store.to_str().unwrap(), dry).unwrap();
        let result = drain_in_flight(
            &geectl_http,
            &obs,
            config,
            &mut queue,
            &mut observer,
            dry,
            false,
            &metrics,
        );
        (result, queue, dir)
    };

    // Dry-run under the kill switch: no drain, no hold.
    let config = Config {
        kill_switch: true,
        ..test_config()
    };
    let (result, queue, dir) = run(
        "drain-dry-kill",
        &config,
        &crate::test_support::dry(),
        Some(pending_filing_entry()),
        false,
        false,
    );
    assert!(result.unwrap());
    assert!(!queue.find("foo").unwrap().testing, "dry-run held nothing");
    let _ = std::fs::remove_dir_all(dir);

    // Live without a brake: no drain, no hold.
    let config = test_config();
    let (result, queue, dir) = run(
        "drain-live-no-brake",
        &config,
        &crate::test_support::live(),
        Some(pending_filing_entry()),
        false,
        false,
    );
    assert!(result.unwrap());
    assert!(!queue.find("foo").unwrap().testing, "live held nothing");
    let _ = std::fs::remove_dir_all(dir);

    // Report-only, no holds, broken save path: clean.
    let config = Config {
        report_only: true,
        ..test_config()
    };
    let (result, _queue, dir) = run(
        "drain-report-no-holds",
        &config,
        &crate::test_support::live(),
        None,
        false,
        true,
    );
    assert!(result.unwrap(), "no holds, no save");
    let _ = std::fs::remove_dir_all(dir);

    // Report-only, one direct hold, broken save: error.
    let (result, queue, dir) = run(
        "drain-report-direct",
        &config,
        &crate::test_support::live(),
        Some(pending_filing_entry()),
        false,
        true,
    );
    assert!(result.is_err(), "direct hold save failure surfaces");
    assert!(queue.find("foo").unwrap().testing);
    let _ = std::fs::remove_dir_all(dir);

    // Report-only, one forward hold, broken save: error.
    let (result, queue, dir) = run(
        "drain-report-forward",
        &config,
        &crate::test_support::live(),
        None,
        true,
        true,
    );
    assert!(result.is_err(), "forward hold save failure surfaces");
    assert!(queue.reviews()[0].testing_held);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn reconcile_cancellations_only_early_returns() {
    // Cancellation collection runs only on a live run with
    // work: a dry run holding cancellation work returns
    // clean collecting nothing, and a live run whose gate
    // flipped safe stands down the same way.
    use crate::http::FakeHttpClient;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&fake);
    let config = test_config();

    let dir = test_dir("reconcile-dry");
    let mut queue = tmp_queue(&dir);
    let dry = crate::test_support::dry();
    queue.pending_marks.push(crate::queue::PendingMark {
        path: dir.join("ack.json").to_str().unwrap().into(),
        run_id: "run-1".into(),
    });
    queue.save(&dry).unwrap();
    let settings = ObserverSettings::default();
    let store = dir.join("queue.json");
    let mut observer = Observer::initialize(&settings, store.to_str().unwrap(), &dry).unwrap();
    // A broken save path: the early return never touches
    // it, so clean here proves collection never ran.
    let _ = std::fs::remove_file(&store);
    std::fs::create_dir(&store).unwrap();
    let broker = crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::Live);
    let metrics = Metrics::new();
    let result = reconcile_cancellations_only(
        &geectl_http,
        &obs,
        &config,
        &mut queue,
        &mut observer,
        &dry,
        false,
        &metrics,
        crate::live_gate::LiveGate::Live,
        &broker,
    );
    assert!(result.unwrap());
    assert!(metrics.stage(STAGE_COLLECT).is_none(), "collect never ran");
    assert_eq!(queue.pending_marks.len(), 1, "nothing collected");
    let _ = std::fs::remove_dir_all(dir);

    // Live with work, but the published gate flipped safe:
    // the cancellation stands for the drain path.
    let dir = test_dir("reconcile-flipped");
    let mut queue = tmp_queue(&dir);
    let dry = crate::test_support::live();
    queue.pending_marks.push(crate::queue::PendingMark {
        path: dir.join("ack.json").to_str().unwrap().into(),
        run_id: "run-1".into(),
    });
    queue.save(&dry).unwrap();
    let store = dir.join("queue.json");
    let mut observer = Observer::initialize(&settings, store.to_str().unwrap(), &dry).unwrap();
    let broker = crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::KillSwitch);
    let result = reconcile_cancellations_only(
        &geectl_http,
        &obs,
        &config,
        &mut queue,
        &mut observer,
        &dry,
        false,
        &metrics,
        crate::live_gate::LiveGate::Live,
        &broker,
    );
    assert!(result.unwrap());
    assert!(metrics.stage(STAGE_COLLECT).is_none(), "collect never ran");
    assert_eq!(queue.pending_marks.len(), 1, "nothing collected");
    let _ = std::fs::remove_dir_all(dir);

    // Live with no cancellation work: clean without
    // touching the broken save path.
    let dir = test_dir("reconcile-no-work");
    let mut queue = tmp_queue(&dir);
    let dry = crate::test_support::live();
    queue.save(&dry).unwrap();
    let store = dir.join("queue.json");
    let mut observer = Observer::initialize(&settings, store.to_str().unwrap(), &dry).unwrap();
    break_queue_save(&dir);
    let broker = crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::Live);
    let metrics = Metrics::new();
    let result = reconcile_cancellations_only(
        &geectl_http,
        &obs,
        &config,
        &mut queue,
        &mut observer,
        &dry,
        false,
        &metrics,
        crate::live_gate::LiveGate::Live,
        &broker,
    );
    assert!(result.unwrap());
    assert!(metrics.stage(STAGE_COLLECT).is_none(), "collect never ran");
    let _ = std::fs::remove_dir_all(dir);

    // Live with work and no safe flip: collection runs and
    // the broken save surfaces instead of a clean return.
    let dir = test_dir("reconcile-collects");
    let mut queue = tmp_queue(&dir);
    let dry = crate::test_support::live();
    queue.pending_marks.push(crate::queue::PendingMark {
        path: dir.join("ack.json").to_str().unwrap().into(),
        run_id: "run-1".into(),
    });
    queue.save(&dry).unwrap();
    let store = dir.join("queue.json");
    let mut observer = Observer::initialize(&settings, store.to_str().unwrap(), &dry).unwrap();
    break_queue_save(&dir);
    let broker = crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::Live);
    let metrics = Metrics::new();
    let result = reconcile_cancellations_only(
        &geectl_http,
        &obs,
        &config,
        &mut queue,
        &mut observer,
        &dry,
        false,
        &metrics,
        crate::live_gate::LiveGate::Live,
        &broker,
    );
    assert_ne!(result, Ok(true), "collection ran: {result:?}");
    assert!(metrics.stage(STAGE_COLLECT).is_some(), "collect ran");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn unscoped_report_only_still_runs_review_stages() {
    // The complementary case: packages = None keeps the
    // full review pipeline before the feed return, so the
    // scoped fast path cannot widen by dropping its guard.
    use crate::http::FakeHttpClient;
    let dir = test_dir("unscoped-report-only");
    let mut queue = tmp_queue(&dir);
    let mut config = test_config();
    config.report_only = true;
    config.watch_all_packages = true;
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let fake = FakeHttpClient::new().with(
        "https://api.opensuse.org/source/openSUSE:Factory",
        "<directory></directory>",
    );
    let http = &fake as &dyn crate::http::HttpClient;
    let obs = crate::test_support::test_obs_client(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = crate::test_support::dry();
    let watcher = Watcher::new(http, factory, None, &dry_run);
    let metrics = Metrics::new();
    let report = run_pipeline_once(
        &geectl_http,
        http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        None,
        "review-ruleset.json",
        &dry_run,
        &Testing::new(false),
        None,
        Sweep::OneShot,
        DownSet::default(),
        &metrics,
        &[],
    )
    .unwrap();
    assert!(
        report.stdout_json.contains("\"entries\""),
        "{}",
        report.stdout_json
    );
    for stage in [
        STAGE_REVIEW_DISCOVERY,
        STAGE_REVIEWER_DISCOVERY,
        STAGE_REVIEW_SIGNALS,
        STAGE_DELTA_WATCH,
        STAGE_REVIEW_CLASSIFY,
    ] {
        assert!(
            metrics.stage(stage).is_some(),
            "{stage} did not run on an unscoped report-only pass"
        );
    }
}

#[test]
fn log_discovery_coverage_never_rederives_auth_from_warning_text() {
    // An unauthenticated 401 confirm/collector warning
    // carries the bare `http status: 401` text: logging
    // coverage must not re-derive a credential rejection
    // from it (the typed note at the presentation site
    // already decided; no credential was presented).
    let _ = crate::error::take_auth_rejection();
    let coverage = crate::watcher::WatchCoverage {
        checked: 1,
        scope_packages: 1,
        packages: vec![],
        notes: vec![],
        warnings: vec![
            "WARNING: upstream confirm failed for foo: http error: http status: 401 for https://api.github.com/repos/owner/foo/releases?per_page=100".to_string(),
            "WARNING: source anitya lost for foo: http error: http status: 401".to_string(),
        ],
        failed: vec![],
        verdict: crate::discovery::CoverageVerdict::Partial {
            lost: vec!["anitya".to_string()],
            undetermined: vec!["foo".to_string()],
        },
        csaf: Vec::new(),
        maintained_scope: Vec::new(),
        csaf_discovery: None,
    };
    super::log_discovery_coverage(&coverage);
    assert_eq!(crate::error::take_auth_rejection(), None);
}

#[test]
fn live_report_only_persists_late_decision_before_returning_feed() {
    use crate::outcomes::Filing;
    let dir = test_dir("report-outcomes");
    let mut queue = tmp_queue(&dir);
    let live = DryRun::new(false);
    queue.outcomes.submitted(
        "foo",
        "default",
        "7",
        now_unix() - 86_400,
        geectl::obs::OBS_API_BASE,
    );
    queue.save(&live).unwrap();
    let mut gateway = FakeObsGateway::new();
    gateway.show_request = Ok(geectl::obs::parse_request(
        r#"<request id="7" creator="alice">
          <action type="submit"><source project="home:alice" package="foo"/>
            <target project="devel:tools" package="foo"/></action>
          <state name="accepted" who="bob" when="2026-01-01T00:00:00"/>
          <description>Update foo</description></request>"#,
    )
    .unwrap());
    let feed = || {
        Some(crate::feed::FeedReport::report_only(
            Vec::new(),
            &crate::watcher::WatchCoverage {
                checked: 0,
                scope_packages: 0,
                packages: vec![],
                notes: vec![],
                warnings: vec![],
                failed: vec![],
                verdict: crate::discovery::CoverageVerdict::Complete,
                csaf: Vec::new(),
                maintained_scope: Vec::new(),
                csaf_discovery: None,
            },
            false,
        ))
    };
    let mut save_failed = false;
    let health = Some(crate::api_dto::ReviewClassificationHealthDto::failed(
        "review_ruleset.json",
        42,
        "cannot read ruleset file review_ruleset.json: missing".to_string(),
    ));
    finish_observation(
        &mut queue,
        &gateway,
        &DryRun::new(true),
        feed(),
        &mut save_failed,
        health.clone(),
    )
    .unwrap();
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Open);
    crate::error::note_auth_rejection("rejected credentials".into());
    assert!(
        finish_observation(
            &mut queue,
            &gateway,
            &live,
            feed(),
            &mut save_failed,
            health.clone()
        )
        .is_err()
    );
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Open);
    let report = finish_observation(
        &mut queue,
        &gateway,
        &live,
        feed(),
        &mut save_failed,
        health.clone(),
    )
    .unwrap()
    .unwrap();
    assert_eq!((report.dispatched, report.filed), (0, 0));
    assert!(!report.save_failed);
    queue.load().unwrap();
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Accepted);
    let path = dir.join("queue.json");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    queue.outcomes.obs_submits[0].state = Filing::Open;
    let failed = finish_observation(
        &mut queue,
        &gateway,
        &live,
        feed(),
        &mut save_failed,
        health.clone(),
    )
    .unwrap()
    .unwrap();
    assert!(failed.save_failed);
    let envelope: serde_json::Value = serde_json::from_str(&failed.stdout_json).unwrap();
    assert_eq!(envelope["save_failed"], true);
    assert_eq!(
        envelope["review_classification"]["error"],
        "cannot read ruleset file review_ruleset.json: missing"
    );
    assert!(failed.review_classification.unwrap().degraded());
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Accepted);
    queue.outcomes.obs_submits[0].state = Filing::Open;
    save_failed = false;
    assert!(
        finish_observation(
            &mut queue,
            &gateway,
            &live,
            None,
            &mut save_failed,
            health.clone()
        )
        .unwrap()
        .is_none()
    );
    assert!(save_failed);
    std::fs::remove_dir(&path).unwrap();
    queue.save(&live).unwrap();
    queue.load().unwrap();
    assert_eq!(queue.outcomes.obs_submits[0].state, Filing::Accepted);
    let _ = std::fs::remove_dir_all(&dir);
}

fn leap_entry() -> QueueEntry {
    // A Leap entry holds for testing review whatever run
    // files it; the fixture is graduated, so the filing
    // machinery under test files live.
    let mut entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Leap {
            version: "16.0".to_string(),
        },
        UpdateKind::Routine,
    );
    entry.testing_graduated = true;
    entry
}

/// A Factory entry for `foo`: the SR-bound target the daily
/// SR cap stops (a Gitea Leap filing spends no SR slot).
fn factory_entry() -> QueueEntry {
    QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    )
}

fn changelog_branch_changes_factory() -> String {
    "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to version 2.0.\n- Update foo from 1.9 to 2.0.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string()
}

fn factory_gateway() -> FakeObsGateway {
    let mut gateway = gateway_for_foo("1.9", false);
    can_factory_foo_files(
        &mut gateway,
        &changelog_spec("2.0"),
        &changelog_branch_changes_factory(),
        &changelog_spec("1.9"),
        &changelog_target_changes(),
    );
    gateway
}

fn test_verdict() -> OcrVerdict {
    OcrVerdict::go(
        "abc123".to_string(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .expect("grader names the OCR run")
}

use crate::test_support::factory_plan;

fn dispatch_agent(workdir_root: &std::path::Path) -> AgentSettings {
    AgentSettings {
        command: "fake-agent".to_string(),
        model: "anthropic/claude-opus-4-1".to_string(),
        container_image: "localhost/freshcrab-leaf10-absent:latest".to_string(),
        workdir_root: workdir_root.to_string_lossy().into_owned(),
        max_run_secs: 6 * 60 * 60,
        backend: AgentBackend::Opencode,
        agent: None,
        grader_prefix: None,
        muse_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
        external_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
        egress_allowlist: crate::worker_egress::parse_allowlist(&["api.anthropic.com".to_string()])
            .unwrap(),
    }
}

#[test]
fn handover_data_dir_resolves_relative_queue_parent() {
    // A relative queue with a directory component
    // (`data/queue.json`) resolves the data dir to absolute
    // once, before the executor derives paths and renders
    // the brief: a watcher in another working directory
    // must find the same files.
    let queue = Queue::open_read("data/queue.json").unwrap();
    let dir = handover_data_dir(&queue).unwrap();
    assert!(dir.is_absolute());
    assert_eq!(dir, std::env::current_dir().unwrap().join("data"));
    // Every path the executor derives — the handover dir
    // the workdir, completion, verdict and log paths and
    // the handover file live under — inherits the resolved
    // dir, so a watcher in another working directory
    // resolves the same files.
    let executor = HandoverExecutor::new(
        dir,
        None,
        AgentBackend::External,
        String::new(),
        String::new(),
    );
    assert!(executor.handover_dir().is_absolute());
}

#[test]
fn handover_data_dir_refuses_an_empty_queue_path() {
    // An empty queue path is refused, not resolved to the
    // working directory: the data dir is the handover root,
    // and an empty string must never become it.
    let queue = Queue::open_read("").unwrap();
    assert!(handover_data_dir(&queue).is_err());
}

#[test]
fn review_handover_dir_follows_the_store_namespace() {
    // A shadow store dispatches review handovers into
    // handover.dry-run; the live store into handover.
    let dir = test_dir("review-handover-namespace");
    let mut queue = tmp_queue(&dir);
    assert_eq!(review_handover_dir(&queue).unwrap(), dir.join("handover"));
    queue.save(&DryRun::new(false)).unwrap();
    std::fs::copy(dir.join("queue.json"), dir.join("queue.json.dry-run")).unwrap();
    drop(queue);
    let shadow = Queue::open(dir.join("queue.json.dry-run").to_str().unwrap()).unwrap();
    assert!(shadow.is_shadow());
    assert_eq!(
        review_handover_dir(&shadow).unwrap(),
        dir.join("handover.dry-run"),
        "shadow store must not dispatch into the live handover dir"
    );
    drop(shadow);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_without_agent_refuses_live() {
    // Live mode without an `agent:` section keeps refusing:
    // the dispatcher still drives the dry-run executor, so
    // an unexecuted plan escalates instead of filing.
    let dir = test_dir("m7-no-agent-live");
    let queue = tmp_queue(&dir);
    let config = Config {
        agent: None,
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("not configured"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_without_agent_plans_in_dry_run() {
    let dir = test_dir("m7-no-agent-dry-run");
    let queue = tmp_queue(&dir);
    let config = Config {
        agent: None,
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_with_agent_plans_spawn_in_dry_run() {
    // With an `agent:` section the dispatcher drives the live
    // executor: in dry-run it logs the would-spawn plan (and
    // names the configured workdir root) instead of the
    // dry-run executor's would-do steps.
    let dir = test_dir("leaf10-dry-run");
    let queue = tmp_queue(&dir);
    let config = Config {
        agent: Some(dispatch_agent(&dir)),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let plan_lines = dry.plan();
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains("would spawn the worker container for foo 1.9 -> 2.0")),
        "dry-run plan: {plan_lines:?}"
    );
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains(&dir.to_string_lossy().into_owned())),
        "dry-run plan names the workdir root: {plan_lines:?}"
    );
    // Only the queue files exist: no run workdir was created
    // (`Queue::open` also holds a `queue.json.lock`).
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            n != "queue.json"
                && n != "queue.json.lock"
                && !crate::test_support::is_test_tmp_ownership_entry(n)
        })
        .collect();
    assert!(leftovers.is_empty(), "unexpected files: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_with_agent_engages_spawn_in_live() {
    // With an opencode `agent:` section live mode engages the
    // live executor: the spawn path fails fast on the relative
    // workdir root before anything is written or spawned —
    // only the live executor emits that refusal, so the error
    // names it, never "not configured" and never podman. No
    // container runs and no podman is invoked.
    let dir = test_dir("leaf10-live");
    let queue = tmp_queue(&dir);
    let agent = AgentSettings {
        workdir_root: "leaf10-live-relative".to_string(),
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("workdir_root must be absolute"), "{err}");
    assert!(!err.contains("not configured"), "{err}");
    assert!(!err.contains("podman"), "{err}");
    // Only the queue files exist: no run workdir was created
    // (`Queue::open` also holds a `queue.json.lock`).
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            n != "queue.json"
                && n != "queue.json.lock"
                && !crate::test_support::is_test_tmp_ownership_entry(n)
        })
        .collect();
    assert!(leftovers.is_empty(), "unexpected files: {leftovers:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A queue with one live handover spawn whose handover file
/// is still `requested`, `age_secs` old: the backend's
/// claim-window signal. Returns the temp dir, the queue,
/// and the `now` the file's age is measured against.
fn stale_handover_setup(
    tag: &str,
    age_secs: u64,
    backend: AgentBackend,
) -> (std::path::PathBuf, Queue, u64) {
    let dir = test_dir(tag);
    let handover_dir = dir.join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let entry = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let now = now_unix();
    let handover_path = handover_dir.join("run-1.json");
    let spawn = match backend {
        AgentBackend::Muse => SpawnRecord::new_muse(
            "run-1",
            handover_path.to_str().unwrap(),
            dir.join("run-1").to_str().unwrap(),
        ),
        AgentBackend::External => SpawnRecord::new_external(
            "run-1",
            handover_path.to_str().unwrap(),
            dir.join("run-1").to_str().unwrap(),
        ),
        _ => unreachable!("handover backends only"),
    };
    queue
        .record_spawn_for("foo", "", spawn, &dry)
        .expect("record Muse spawn");
    let handover = HandoverFile {
        run_id: "run-1".to_string(),
        backend,
        package: "foo".to_string(),
        instance: "default".into(),
        factory_version: "1.9".to_string(),
        upstream_version: "2.0".to_string(),
        target: Target::Factory,
        kind: UpdateKind::Routine,
        brief_text: "brief".to_string(),
        plan: factory_plan(),
        handoff: None,
        handoff_decision: None,
        workdir: dir.join("run-1").to_str().unwrap().to_string(),
        worktree: None,
        completion_path: dir
            .join("run-1")
            .join("completion.json")
            .to_str()
            .unwrap()
            .to_string(),
        verdict_path: dir
            .join("run-1")
            .join("verdict.json")
            .to_str()
            .unwrap()
            .to_string(),
        log_path: dir
            .join("run-1")
            .join("agent-log.txt")
            .to_str()
            .unwrap()
            .to_string(),
        heartbeat: HandoverHeartbeat {
            package: "foo".to_string(),
            instance: String::new(),
        },
        max_run_secs: 6 * 60 * 60,
        observer_reservation: None,
        expected_grader: String::new(),
        config_path: String::new(),
        queue_path: String::new(),
        state: HANDOVER_STATE_REQUESTED.to_string(),
        created_at: crate::handover::rfc3339_from_unix(now - age_secs),
        revoked: None,
    };
    std::fs::write(&handover_path, serde_json::to_string(&handover).unwrap()).unwrap();
    (dir, queue, now)
}

/// A queue with one live Muse spawn whose handover file is
/// still `requested`, `age_secs` old: the Muse backend's
/// claim-window signal. Returns the temp dir, the queue,
/// and the `now` the file's age is measured against.
fn stale_muse_setup(tag: &str, age_secs: u64) -> (std::path::PathBuf, Queue, u64) {
    stale_handover_setup(tag, age_secs, AgentBackend::Muse)
}

#[test]
fn muse_backend_down_stale_unclaimed_handover() {
    // Exactly at the claim window: still `requested` past it
    // means the watcher never claimed it.
    let (dir, queue, now) = stale_muse_setup("m7-down-stale", MUSE_CLAIM_WINDOW_SECS);
    assert!(handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_fresh_handover() {
    // Just written: the watcher has had no chance to claim it
    // yet, so it is not a down signal.
    let (dir, queue, now) = stale_muse_setup("m7-down-fresh", 0);
    assert!(!handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_ignores_claimed_handover() {
    // Claimed: the recorded path is gone (the watcher renamed
    // it to `.claimed.json`) — a missing file is not a down
    // signal.
    let (dir, queue, now) = stale_muse_setup("m7-down-claimed", MUSE_CLAIM_WINDOW_SECS);
    std::fs::remove_file(dir.join("handover").join("run-1.json")).unwrap();
    assert!(!handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A valid `backend: muse` section: blank model and workdir,
/// container image set for the daemon spec-cleaner step.
fn muse_agent() -> AgentSettings {
    AgentSettings {
        command: "fake-agent".to_string(),
        model: String::new(),
        container_image: "localhost/freshcrab-worker:latest".to_string(),
        workdir_root: String::new(),
        max_run_secs: 6 * 60 * 60,
        backend: AgentBackend::Muse,
        agent: None,
        grader_prefix: None,
        muse_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
        external_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
        egress_allowlist: Vec::new(),
    }
}

#[test]
fn muse_backend_down_ignores_unreadable_handover() {
    // A handover file that exists but does not parse is not
    // outage evidence: the run itself is handled by the
    // reclaim/escalation paths.
    let (dir, queue, now) = stale_muse_setup("m7-down-unreadable", MUSE_CLAIM_WINDOW_SECS);
    std::fs::write(dir.join("handover").join("run-1.json"), "{not json").unwrap();
    assert!(!handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_ignores_unparsable_created_at() {
    // A `requested` handover with an unparsable `created_at`
    // carries no age, so it cannot prove the claim window
    // passed — not outage evidence.
    let (dir, queue, now) = stale_muse_setup("m7-down-bad-date", MUSE_CLAIM_WINDOW_SECS);
    let path = dir.join("handover").join("run-1.json");
    let text = std::fs::read_to_string(&path).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
    value["created_at"] = serde_json::Value::String("not-a-date".to_string());
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
    assert!(!handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_live_watcher_leaves_stale_handover_requested() {
    // A handover still `requested` past the
    // claim window, but the watcher touched its liveness
    // file this cycle — the watcher is alive and queuing
    // internally, so the backend is not down and the item
    // stays `requested` with no fallback.
    let (dir, queue, now) = stale_muse_setup("m7-down-live-watcher", MUSE_CLAIM_WINDOW_SECS);
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    assert!(!handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_shadow_queue_reads_shadow_liveness() {
    // The dry heartbeat touches `handover.dry-run`; a shadow
    // queue's backend check reads that signal, never the
    // live watcher's.
    let (dir, mut queue, now) = stale_muse_setup("m7-down-shadow-liveness", MUSE_CLAIM_WINDOW_SECS);
    queue.save(&DryRun::new(false)).unwrap();
    std::fs::copy(dir.join("queue.json"), dir.join("queue.json.dry-run")).unwrap();
    drop(queue);
    let shadow = Queue::open(dir.join("queue.json.dry-run").to_str().unwrap()).unwrap();
    assert!(shadow.is_shadow());
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch live liveness");
    assert!(
        handover_backend_down(
            &shadow,
            &DryRun::new(true),
            now,
            AgentBackend::Muse,
            MUSE_CLAIM_WINDOW_SECS
        ),
        "live liveness must not clear a shadow preview"
    );
    crate::handover::touch_watcher_liveness(&dir.join("handover.dry-run"), AgentBackend::Muse)
        .expect("touch shadow liveness");
    assert!(!handover_backend_down(
        &shadow,
        &DryRun::new(true),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    // Gate/namespace mismatch (live gate over the shadow
    // store): neither fork signal counts, age rule decides
    // — the stale handover reads as down despite both
    // liveness files being fresh.
    assert!(
        handover_backend_down(
            &shadow,
            &DryRun::new(false),
            now,
            AgentBackend::Muse,
            MUSE_CLAIM_WINDOW_SECS
        ),
        "mismatch must read neither fork liveness"
    );
    drop(shadow);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_stale_liveness_is_down_as_before() {
    // A liveness file older than the window is no signal:
    // the watcher stopped reporting, so the age rule decides
    // exactly as before the signal existed.
    let (dir, queue, now) = stale_muse_setup("m7-down-stale-liveness", MUSE_CLAIM_WINDOW_SECS);
    let handover_dir = dir.join("handover");
    crate::handover::touch_watcher_liveness(&handover_dir, AgentBackend::Muse)
        .expect("touch liveness");
    let stale = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(now - MUSE_CLAIM_WINDOW_SECS - 1);
    std::fs::File::open(handover_dir.join("muse.alive"))
        .unwrap()
        .set_modified(stale)
        .unwrap();
    assert!(handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn external_backend_down_ignores_muse_liveness() {
    // Liveness is per backend: a live Muse watcher says
    // nothing about the external watcher.
    let (dir, queue, now) = stale_handover_setup(
        "m7-down-other-backend",
        MUSE_CLAIM_WINDOW_SECS,
        AgentBackend::External,
    );
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    assert!(handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::External,
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_backend_down_custom_claim_window() {
    // The window is per-backend config, not the 20-minute
    // default: a handover 10 minutes old is down under a
    // 5-minute window and healthy under a 30-minute one.
    let (dir, queue, now) = stale_muse_setup("m7-down-custom-window", 10 * 60);
    assert!(handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        5 * 60
    ));
    assert!(!handover_backend_down(
        &queue,
        &DryRun::new(false),
        now,
        AgentBackend::Muse,
        30 * 60
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_engages_live() {
    // `backend: muse` now constructs the Muse executor: live
    // mode writes the handover file under the queue's data
    // dir and returns Started with a Muse spawn record.
    let dir = test_dir("m7-muse-live");
    let queue = tmp_queue(&dir);
    let config = Config {
        agent: Some(muse_agent()),
        path: dir.join("config.yaml").to_string_lossy().into_owned(),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let Execution::Started { spawn } = execution else {
        panic!("expected Started, got {execution:?}");
    };
    assert_eq!(spawn.backend, AgentBackend::Muse);
    let handover_dir = dir.join("handover");
    let files: Vec<_> = std::fs::read_dir(&handover_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
        .collect();
    assert_eq!(files.len(), 1, "one handover file: {files:?}");
    let handover = HandoverFile::read_from(&files[0].path()).expect("handover file reads");
    assert_eq!(handover.run_id, spawn.run_id);
    assert_eq!(handover.state, HANDOVER_STATE_REQUESTED);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_live_watcher_engages_live() {
    // A live watcher (fresh liveness) with a handover still
    // `requested` past the claim window: the item stays with
    // the Muse backend instead of falling back — the watcher
    // is queuing internally, not dead.
    let (dir, queue, now) = stale_muse_setup("m7-muse-live-watcher", MUSE_CLAIM_WINDOW_SECS);
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    let config = Config {
        agent: Some(muse_agent()),
        path: dir.join("config.yaml").to_string_lossy().into_owned(),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    let Execution::Started { spawn } = execution else {
        panic!("expected Started, got {execution:?}");
    };
    assert_eq!(spawn.backend, AgentBackend::Muse);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_deleted_cwd_refuses() {
    // A cwd lookup failure refuses this dispatch instead of
    // aborting the daemon: `data_dir()` errors, the error
    // propagates through `executor_for_dispatch`'s `Result`,
    // and `run_pipeline_once` returns it (the daemon logs it
    // and continues next cycle). cwd is process-global and
    // the test binary runs tests in parallel, so the
    // deleted-cwd half runs in a subprocess: this test
    // re-invokes itself with FRESHCRAB_TEST_DELETED_CWD set.
    // The child summary line must show exactly one passed test —
    // a filter miss would exit 0 with zero tests run.
    if std::env::var_os("FRESHCRAB_TEST_DELETED_CWD").is_none() {
        let exe = std::env::current_exe().expect("test binary path");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("pipeline::tests::executor_for_dispatch_muse_backend_deleted_cwd_refuses")
            .env("FRESHCRAB_TEST_DELETED_CWD", "1")
            .output()
            .expect("spawn test subprocess");
        assert!(
            output.status.success(),
            "subprocess exit: {}\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("test result: ok. 1 passed; 0 failed"),
            "subprocess must run exactly one test: {stdout}"
        );
        return;
    }
    // Child: build the queue with a bare filename while the
    // cwd exists, then delete the cwd — `data_dir()` must
    // read it and fail.
    let dir = test_dir("m7-deleted-cwd");
    std::env::set_current_dir(&dir).unwrap();
    let queue = Queue::open_read("queue.json").unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let config = Config {
        agent: Some(muse_agent()),
        ..Config::default()
    };
    let err = match executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix()) {
        Ok(_) => panic!("deleted cwd must refuse the dispatch"),
        Err(err) => err,
    };
    assert!(
        err.contains("cannot resolve queue data dir"),
        "refusal names the data dir: {err}"
    );
}

#[test]
fn executor_for_dispatch_muse_backend_plans_in_dry_run() {
    // Dry-run logs the would-hand-over plan — never the live
    // executor's "would spawn the worker container" note with
    // its empty workdir root.
    let dir = test_dir("m7-muse-dry-run");
    let queue = tmp_queue(&dir);
    let config = Config {
        agent: Some(muse_agent()),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let plan_lines = dry.plan();
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains("would hand foo 1.9 -> 2.0 to the Muse backend")),
        "dry-run plan: {plan_lines:?}"
    );
    assert!(
        !plan_lines
            .iter()
            .any(|l| l.contains("would spawn the worker container")),
        "dry-run plan must not carry the live executor note: {plan_lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_down_falls_back_to_opencode() {
    // Muse down (a handover still `requested` past the claim
    // window) with the opencode path configured: the run
    // falls back to the worker container instead of piling
    // another handover onto a dead backend.
    let (dir, queue, now) = stale_muse_setup("m7-muse-down-fallback", MUSE_CLAIM_WINDOW_SECS);
    let agent = AgentSettings {
        backend: AgentBackend::Muse,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let plan_lines = dry.plan();
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains("would spawn the worker container for foo 1.9 -> 2.0")),
        "dry-run plan: {plan_lines:?}"
    );
    assert!(
        !plan_lines
            .iter()
            .any(|l| l.contains("would hand foo 1.9 -> 2.0 to the Muse backend")),
        "dry-run plan must not carry the Muse handover note: {plan_lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_down_falls_back_to_opencode_unpriced() {
    // The Muse→opencode fallback runs unpriced rather than
    // refusing: under `muse` the model is never priced at
    // spawn (the spawner checks only non-blank fields; the
    // observer prices its own action-unit model). With Muse
    // down and the opencode path configured, live mode
    // engages the live executor — failing fast on the
    // relative workdir root, which only the live executor
    // emits — instead of refusing like no `agent:` section.
    let (dir, queue, now) = stale_muse_setup("m7-muse-down-unpriced", MUSE_CLAIM_WINDOW_SECS);
    let agent = AgentSettings {
        backend: AgentBackend::Muse,
        workdir_root: "m7-muse-down-unpriced-relative".to_string(),
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    assert!(
        !config
            .observer
            .model_prices
            .contains_key("anthropic/claude-opus-4-1"),
        "the fallback model is unpriced in this config"
    );
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("workdir_root must be absolute"), "{err}");
    assert!(!err.contains("the agent/CI step"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_down_without_opencode_refuses_live() {
    // Muse down with no opencode path configured (blank model,
    // image, workdir by design): live mode refuses like no
    // `agent:` section — the refusal is the dry-run
    // executor's, not a spawn into an unconfigured backend.
    let (dir, queue, now) = stale_muse_setup("m7-muse-down-refuses", MUSE_CLAIM_WINDOW_SECS);
    let config = Config {
        agent: Some(muse_agent()),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("the agent/CI step"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_muse_backend_down_and_opencode_down_refuses_live() {
    // Muse down and the opencode fallback itself down (a
    // declared outage): live mode refuses instead of
    // spawning opencode containers into a declared outage.
    let (dir, mut queue, now) = stale_muse_setup("m7-muse-down-outage", MUSE_CLAIM_WINDOW_SECS);
    queue.declare_llm_outage(now_iso(), 3, &DryRun::new(false));
    let agent = AgentSettings {
        backend: AgentBackend::Muse,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("the agent/CI step"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_external_backend_down_falls_back_to_opencode() {
    // External watcher down (a handover still `requested`
    // past the claim window) with the opencode path
    // configured: the run falls back to the worker container
    // instead of piling another handover onto a dead watcher.
    let (dir, queue, now) = stale_handover_setup(
        "m7-external-down-fallback",
        MUSE_CLAIM_WINDOW_SECS,
        AgentBackend::External,
    );
    let agent = AgentSettings {
        backend: AgentBackend::External,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let plan_lines = dry.plan();
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains("would spawn the worker container for foo 1.9 -> 2.0")),
        "dry-run plan: {plan_lines:?}"
    );
    assert!(
        !plan_lines
            .iter()
            .any(|l| l.contains("would hand foo 1.9 -> 2.0 to the external backend")),
        "dry-run plan must not carry the external handover note: {plan_lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_external_backend_down_without_opencode_refuses_live() {
    // External watcher down with no opencode path configured:
    // live mode refuses like no `agent:` section instead of
    // spawning into an unconfigured backend.
    let (dir, queue, now) = stale_handover_setup(
        "m7-external-down-refuses",
        MUSE_CLAIM_WINDOW_SECS,
        AgentBackend::External,
    );
    let agent = AgentSettings {
        backend: AgentBackend::External,
        ..muse_agent()
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("the agent/CI step"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_external_backend_down_and_opencode_down_refuses_live() {
    // External watcher down and the opencode fallback itself
    // down (a declared outage): live mode refuses instead of
    // spawning opencode containers into a declared outage.
    let (dir, mut queue, now) = stale_handover_setup(
        "m7-external-down-outage",
        MUSE_CLAIM_WINDOW_SECS,
        AgentBackend::External,
    );
    queue.declare_llm_outage(now_iso(), 3, &DryRun::new(false));
    let agent = AgentSettings {
        backend: AgentBackend::External,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("the agent/CI step"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_auto_backend_engages_opencode_live() {
    // `backend: auto` prefers the configured primary,
    // opencode, while it is healthy: live mode engages the
    // live executor, failing fast on the relative workdir
    // root before anything is written or spawned.
    let dir = test_dir("m7-auto-live");
    let queue = tmp_queue(&dir);
    let agent = AgentSettings {
        workdir_root: "m7-auto-live-relative".to_string(),
        backend: AgentBackend::Auto,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("workdir_root must be absolute"), "{err}");
    assert!(!err.contains("not configured"), "{err}");
    assert!(!err.contains("podman"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_auto_backend_plans_spawn_in_dry_run() {
    // `auto` plans the opencode spawn in dry-run — never the
    // Muse handover note — while the primary is healthy.
    let dir = test_dir("m7-auto-dry-run");
    let queue = tmp_queue(&dir);
    let agent = AgentSettings {
        backend: AgentBackend::Auto,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let plan_lines = dry.plan();
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains("would spawn the worker container for foo 1.9 -> 2.0")),
        "dry-run plan: {plan_lines:?}"
    );
    assert!(
        !plan_lines
            .iter()
            .any(|l| l.contains("would hand foo 1.9 -> 2.0 to the Muse backend")),
        "dry-run plan must not carry the Muse handover note: {plan_lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_auto_backend_outage_falls_back_to_muse() {
    // `auto` with a declared LLM outage (the opencode primary
    // down) falls back to the Muse backend.
    let dir = test_dir("m7-auto-outage");
    let mut queue = tmp_queue(&dir);
    queue.declare_llm_outage(now_iso(), 3, &DryRun::new(false));
    let agent = AgentSettings {
        backend: AgentBackend::Auto,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now_unix())
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(true);
    let execution = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap();
    assert_eq!(execution, Execution::Planned);
    let plan_lines = dry.plan();
    assert!(
        plan_lines
            .iter()
            .any(|l| l.contains("would hand foo 1.9 -> 2.0 to the Muse backend")),
        "dry-run plan: {plan_lines:?}"
    );
    assert!(
        !plan_lines
            .iter()
            .any(|l| l.contains("would spawn the worker container")),
        "dry-run plan must not carry the live executor note: {plan_lines:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn executor_for_dispatch_auto_backend_outage_and_muse_down_refuses_live() {
    // Both backends down (declared outage and a handover
    // still `requested` past the claim window): live mode
    // refuses instead of piling work onto either dead backend.
    let (dir, mut queue, now) = stale_muse_setup("m7-auto-both-down", MUSE_CLAIM_WINDOW_SECS);
    queue.declare_llm_outage(now_iso(), 3, &DryRun::new(false));
    let agent = AgentSettings {
        backend: AgentBackend::Auto,
        ..dispatch_agent(&dir)
    };
    let config = Config {
        agent: Some(agent),
        ..Config::default()
    };
    let executor = executor_for_dispatch(&config, &queue, &DryRun::new(false), now)
        .expect("dispatch resolves an executor");
    let plan = factory_plan();
    let gateway = FakeObsGateway::new();
    let dry = DryRun::new(false);
    let err = executor
        .execute(&plan, &gateway, &dry, &mut |_, _| Ok(()), None, None)
        .unwrap_err();
    assert!(err.contains("the agent/CI step"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

struct CompletedExecutor;

impl UpdateExecutor for CompletedExecutor {
    fn execute(
        &self,
        _plan: &UpdatePlan,
        _gateway: &dyn ObsGateway,
        _dry_run: &DryRun,
        _report: &mut dyn FnMut(&str, HandoffProgress) -> Result<(), String>,
        _handoff: Option<&HandoffRecord>,
        _handoff_decision: Option<&HandoffDecision>,
    ) -> Result<Execution, String> {
        Ok(Execution::Completed(
            CompletedSteps::all(),
            test_verdict(),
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

// The maintenance fixture, mirroring worker.rs's: the spec and
// changes files the gate reads, and the branch tree it stamps.
fn changelog_spec(version: &str) -> String {
    format!(
        "Name:           foo\nVersion:        {version}\nRelease:        0\nSummary:        Foo test package\nLicense:        MIT\nSource0:        foo-{version}.tar.gz\n\n%description\nFoo test package.\n\n%changelog\n"
    )
}

fn changelog_target_changes() -> String {
    "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string()
}

fn changelog_branch_changes_backport() -> String {
    "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Backport the upstream fix (Release bump, no version change).\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n".to_string()
}

fn can_leap_branch_files(gateway: &mut FakeObsGateway) {
    gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
    can_leap_16_gitea_foo_files(
        gateway,
        &changelog_spec("1.9"),
        &changelog_branch_changes_backport(),
        &changelog_spec("1.9"),
        &changelog_target_changes(),
    );
}

fn leap_gateway() -> FakeObsGateway {
    let mut gateway = gateway_for_leap_16_foo();
    can_leap_branch_files(&mut gateway);
    gateway
}

fn collect_completion(
    filing: PendingFiling,
    verdict: OcrVerdict,
    tree: String,
    branch_project: String,
) -> CompletionFile {
    CompletionFile {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: tree,
        identity: crate::queue::StampIdentity {
            source_revs: filing.identity.source_revs.clone(),
            gitea_head_sha: filing.identity.gitea_head_sha.clone(),
        }
        .into(),
        branch_project,
        pending_filing: Some(filing),
        verdict: Some(verdict),
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: Some(crate::test_support::clean_rpmcrab_metrics()),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    }
}

/// A fake inspector: canned states per container, the list of
/// containers it was asked to kill, and canned inspect/kill
/// failures for the leave-parked paths.
struct FakeInspector {
    states: std::cell::RefCell<HashMap<String, ContainerState>>,
    killed: std::cell::RefCell<Vec<String>>,
    forced: std::cell::RefCell<Vec<String>>,
    armed: std::cell::RefCell<Vec<String>>,
    arm_err: std::cell::RefCell<Option<String>>,
    inspect_err: std::cell::RefCell<Option<String>>,
    kill_err: std::cell::RefCell<Option<String>>,
}

impl FakeInspector {
    fn new() -> Self {
        FakeInspector {
            states: std::cell::RefCell::new(HashMap::new()),
            killed: std::cell::RefCell::new(Vec::new()),
            forced: std::cell::RefCell::new(Vec::new()),
            armed: std::cell::RefCell::new(Vec::new()),
            arm_err: std::cell::RefCell::new(None),
            inspect_err: std::cell::RefCell::new(None),
            kill_err: std::cell::RefCell::new(None),
        }
    }

    fn state(&self, container: &str, state: ContainerState) {
        self.states
            .borrow_mut()
            .insert(container.to_string(), state);
    }

    fn fail_inspect(&self, err: &str) {
        *self.inspect_err.borrow_mut() = Some(err.to_string());
    }

    fn fail_kill(&self, err: &str) {
        *self.kill_err.borrow_mut() = Some(err.to_string());
    }
}

impl ContainerInspector for FakeInspector {
    fn inspect(&self, container_id: &str) -> Result<ContainerState, String> {
        if let Some(err) = self.inspect_err.borrow().as_deref() {
            return Err(err.to_string());
        }
        Ok(self
            .states
            .borrow()
            .get(container_id)
            .copied()
            .unwrap_or(ContainerState::Gone))
    }

    fn kill(&self, container_id: &str) -> Result<(), String> {
        self.killed.borrow_mut().push(container_id.to_string());
        if let Some(err) = self.kill_err.borrow().as_deref() {
            return Err(err.to_string());
        }
        Ok(())
    }

    fn kill_force(&self, container_id: &str) -> Result<(), String> {
        self.forced.borrow_mut().push(container_id.to_string());
        self.kill(container_id)
    }

    fn arm_workdir_watchdog(
        &self,
        _workdir: &std::path::Path,
        container_id: &str,
        _container_name: &str,
    ) -> Result<bool, String> {
        if let Some(err) = self.arm_err.borrow().as_deref() {
            return Err(err.to_string());
        }
        self.armed.borrow_mut().push(container_id.to_string());
        Ok(true)
    }
}

fn write_completion(workdir: &std::path::Path, completion: &CompletionFile) {
    let text = serde_json::to_string_pretty(completion).unwrap();
    std::fs::write(workdir.join("completion.json"), text).unwrap();
}

/// A spawned entry with a fresh lock, no run needed: the crash
/// and still-running paths never call `Worker::collect`.
fn crashed_setup(tag: &str) -> (std::path::PathBuf, Queue, DryRun, std::path::PathBuf) {
    let dir = test_dir(tag);
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let mut entry = leap_entry();
    entry.lock = Some(ItemLock::new("worker", now_unix()));
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    (dir, queue, dry, workdir)
}

fn crash_worker<'a>(
    gateway: &'a FakeObsGateway,
    executor: &'a DryRunExecutor,
    dry: &'a DryRun,
) -> Worker<'a> {
    Worker::new(gateway, executor, "home:scarabeus_iv", dry)
}

/// The full round-trip: run the worker to a filing, then hand
/// the collect step the completion attesting exactly that
/// filing, on the gate tree it carries, with a GO on that
/// tree. Returns the queue, worker, workdir, and completion
/// (not yet written — the caller writes it, so the invalid
/// variants can tamper with it first).
fn valid_setup(
    tag: &str,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    CompletionFile,
) {
    valid_setup_with(tag, leap_entry(), leap_gateway())
}

fn valid_setup_factory(
    tag: &str,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    CompletionFile,
) {
    valid_setup_with(tag, factory_entry(), factory_gateway())
}

fn valid_setup_with(
    tag: &str,
    mut entry: QueueEntry,
    gateway: FakeObsGateway,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    CompletionFile,
) {
    let dir = test_dir(tag);
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // The spawn the dispatcher would have recorded for the
    // run: preset before `run()`, which must not drop it —
    // the collect step keys on it.
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    assert!(
        queue.find("foo").unwrap().spawn_record.is_some(),
        "run() dropped the preset spawn record"
    );
    (dir, queue, dry, workdir, completion)
}

#[test]
fn malformed_ack_does_not_block_an_unrelated_completion() {
    let (dir, mut queue, dry, workdir, completion) = valid_setup("unrelated-ack");
    let bad = dir.join("old.json");
    std::fs::write(&bad, b"{").unwrap();
    queue.pending_marks.push(crate::queue::PendingMark {
        path: bad.to_str().unwrap().into(),
        run_id: "old".into(),
    });
    queue.save(&dry).unwrap();
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let config = Config {
        report_only: false,
        ..test_config()
    };
    for expected in [1, 0] {
        let report = collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&config, &dry, false),
        )
        .unwrap();
        assert_eq!(
            report
                .outcomes
                .iter()
                .filter(|o| o.outcome == "pending-filing")
                .count(),
            expected
        );
        let disk = Queue::open_read(queue.path()).unwrap();
        assert_eq!(disk.pending_marks.len(), 1);
        assert!(disk.find("foo").unwrap().pending_filing.is_some());
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Recorded boundary payloads for the held-filing flow:
/// the worker completion identity, the forge branch the
/// filing names, and the OBS submit readback. Revalidation
/// is this CI test, not a local OBS/Gitea stack rebuild.
fn held_filing_payloads() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../tests/fixtures/flow/held-filing-boundaries.json"
    ))
    .expect("canned boundary payloads parse")
}

struct UnreadGateSource;

impl crate::dispatcher::GateSource for UnreadGateSource {
    fn gate_input(
        &self,
        _queue: &Queue,
        package: &str,
        _entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        panic!("held filing reached the dispatch gate for {package}")
    }

    fn build_results(
        &self,
        _entry: &QueueEntry,
    ) -> Result<(crate::waits::BuildMatrix, String), GeectlError> {
        panic!("held filing reached the build-results read")
    }
}

struct ProceedGateSource;

impl crate::dispatcher::GateSource for ProceedGateSource {
    fn gate_input(
        &self,
        _queue: &Queue,
        package: &str,
        _entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        Ok(GateInput {
            package: package.to_string(),
            devel_scmsync: Some(false),
            ..GateInput::default()
        })
    }

    fn build_results(
        &self,
        _entry: &QueueEntry,
    ) -> Result<(crate::waits::BuildMatrix, String), GeectlError> {
        Ok((
            crate::waits::BuildMatrix::new(
                "devel:languages:python",
                geectl::obs::BuildResults {
                    state: None,
                    results: Vec::new(),
                },
            ),
            "foo".to_string(),
        ))
    }
}

#[test]
fn flow_validation_collect_held_decide_file_readback() {
    // Whole operator flow over canned boundary payloads:
    // worker completion -> collect into the testing hold ->
    // same-cycle dispatch must not re-run the worker ->
    // decide approve -> submitter files -> OBS readback id
    // lands on the entry.
    let payloads = held_filing_payloads();
    // Testing hold and report-only drain hold alike: the
    // drain arm carries attested provenance beside the
    // held filing.
    for (tag, report_only) in [("flow-held-filing", false), ("flow-drain-held", true)] {
        let (dir, mut queue, dry, workdir, mut completion) = valid_setup_factory(tag);
        completion.run_id = payloads["worker_completion"]["run_id"]
            .as_str()
            .unwrap()
            .to_string();
        completion.package = payloads["worker_completion"]["package"]
            .as_str()
            .unwrap()
            .to_string();
        completion.model = Some(
            payloads["worker_completion"]["model"]
                .as_str()
                .unwrap()
                .to_string(),
        );
        completion.started_at = payloads["worker_completion"]["started_at"]
            .as_u64()
            .unwrap();
        completion.finished_at = payloads["worker_completion"]["finished_at"]
            .as_u64()
            .unwrap();
        let filing = completion.pending_filing.clone().expect("filing");
        assert_eq!(
            filing.source_project,
            payloads["forge_branch"]["source_project"].as_str().unwrap(),
            "forge branch payload names the filing source"
        );
        assert_eq!(
            filing.target_project,
            payloads["forge_branch"]["target_project"].as_str().unwrap()
        );
        write_completion(&workdir, &completion);

        let mut gateway = factory_gateway();
        gateway.file_submit = Ok(Some((
            payloads["obs_submit_readback"]["sr_id"]
                .as_str()
                .unwrap()
                .to_string(),
            Vec::new(),
        )));
        // Grader wiring mirrors production: it runs only on
        // a live/testing collect; a report-only drain
        // collect stamps deferred/attested evidence.
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry)
            .with_daemon_grader_enabled(!report_only);
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Exited { exit_code: 0 });
        let config = Config {
            report_only,
            ..test_config()
        };
        // Collect under the hold: the filing lands held.
        collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            !report_only,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&config, &dry, !report_only),
        )
        .unwrap();
        let held = queue.find("foo").unwrap();
        assert_eq!(held.status, "pending");
        assert!(held.testing && held.pending_filing.is_some(), "held filing");
        let held_filing = held.pending_filing.clone().expect("held filing");
        if report_only {
            // Drain collect deferred the grader: evidence
            // reads attested/inconsistent, never proven.
            assert_eq!(
                held.evidence_provenance(),
                crate::provenance::EvidenceProvenance::Unknown,
                "{tag}: deferred evidence must not read proven"
            );
            assert!(
                matches!(
                    held.ocr_verdict_proof(&held_filing),
                    crate::queue::VerdictProof::AttestedGo { .. }
                ),
                "{tag}: drain verdict is the attested claim"
            );
        } else {
            assert!(
                held.gate_stamp
                    .as_ref()
                    .is_some_and(|stamp| stamp.provenance_consistent()),
                "{tag}: testing collect stamps consistent provenance"
            );
            assert_eq!(
                held.ocr_verdict_proof(&held_filing),
                crate::queue::VerdictProof::CleanGo,
                "{tag}: daemon GO bound to the stamp"
            );
        }

        // Same cycle, the dispatcher must not redispatch the
        // held entry (the gate source panics if reached).
        let live_config = test_config();
        let dispatcher = crate::dispatcher::Dispatcher::new(
            &worker,
            &live_config,
            &dry,
            true,
            &UnreadGateSource,
        );
        let report = dispatcher.dispatch(&mut queue, None).unwrap();
        assert_eq!(report.dispatched, 0, "held filing redispatched");
        assert_eq!(queue.find("foo").unwrap().status, "pending");

        // Decide approve on the held tree, then the submitter
        // files it and the canned OBS readback lands.
        let fingerprint = queue
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("held filing fingerprint");
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .unwrap();
        if report_only {
            // Before the re-grade, the submitter holds the
            // approved deferred filing instead of stale-
            // clearing it and voiding the approval.
            let held_report = crate::submitter::run_submitter(
                &mut queue,
                &gateway,
                &live_config,
                None,
                &dry,
                true,
            )
            .expect("submitter hold run");
            assert_eq!(held_report.direct_held, 1, "{:?}", held_report.outcomes);
            assert!(
                held_report.outcomes[0]
                    .reason
                    .contains("awaiting grading re-run"),
                "{:?}",
                held_report.outcomes
            );
            let still = queue.find("foo").unwrap();
            assert!(still.pending_filing.is_some() && still.testing_review_approved());
            // Approved but deferred evidence re-dispatches
            // for the grading re-run instead of stale-
            // dropping at the submitter and forcing a
            // second decide.
            let regrade_worker =
                Worker::new(&gateway, &CompletedExecutor, "home:scarabeus_iv", &dry);
            let dispatcher = crate::dispatcher::Dispatcher::new(
                &regrade_worker,
                &live_config,
                &dry,
                true,
                &ProceedGateSource,
            );
            let report = dispatcher.dispatch(&mut queue, None).unwrap();
            assert_eq!(
                report.outcomes[0].outcome, "pending-filing",
                "{tag}: approved deferred filing re-grades: {:?}",
                report.outcomes
            );
            let regraded = queue.find("foo").unwrap();
            assert!(
                regraded.testing_review_approved(),
                "{tag}: approval stands on the re-graded tree"
            );
            let filing = regraded.pending_filing.clone().expect("re-graded filing");
            assert_eq!(
                regraded.ocr_verdict_proof(&filing),
                crate::queue::VerdictProof::CleanGo,
                "{tag}: re-grade binds a daemon GO"
            );
        }
        let submitter =
            crate::submitter::run_submitter(&mut queue, &gateway, &live_config, None, &dry, true)
                .expect("submitter run");
        assert_eq!(submitter.direct_filed, 1, "{:?}", submitter.outcomes);
        let filed = queue.find("foo").unwrap();
        assert_eq!(filed.status, "done");
        assert_eq!(
            filed.sr_id.as_deref(),
            payloads["obs_submit_readback"]["sr_id"].as_str(),
            "OBS readback id recorded"
        );
        assert!(filed.pending_filing.is_none());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn collect_exited_zero_valid_files() {
    let (dir, mut queue, dry, workdir, completion) = valid_setup("exited-zero");
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // A pending filing is not a filed request: the
    // submitter counts it when it files it, so the collect
    // report's filed stays 0 — like the dispatcher's.
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.pending_filing.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn park_broker_busy_heartbeats_stale_lock() {
    // The busy-broker park must heartbeat a stale lock so
    // reclaim does not clear the spawn beside the mutation
    // still landing; without the heartbeat the lock stays
    // stale and reclaimable.
    let dir = test_dir("park-broker-busy");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut foo = leap_entry();
    foo.lock = Some(ItemLock::new("worker", now - 100_000));
    assert!(foo.lock.as_ref().unwrap().is_stale(now));
    queue
        .add(foo.clone(), DedupChecks::none(), &dry)
        .expect("add foo");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    let mut report = DispatchReport {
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
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    super::stages::park_broker_busy(&mut queue, &foo, &mut report, now, &dry);
    assert!(!report.save_failed);
    let entry = queue
        .entries()
        .iter()
        .find(|e| e.package == "foo")
        .expect("foo entry");
    let lock = entry.lock.as_ref().expect("lock stands");
    assert!(
        !lock.is_stale(now),
        "park heartbeats the stale lock: {lock:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_busy_broker_defers_one_entry_and_routes_the_next() {
    // A broker operation still in flight past the
    // quiesce bound defers its entry: the spawn stands
    // and collect routes the second ready entry instead
    // of aborting the cycle on a collect error. The busy
    // entry is a failed handover run, so collect reaches
    // route_and_clear_spawn / take_spawn_for_route (the
    // container path parks on abandon before routing and
    // would not pin the deferral).
    let dir = test_dir("busy-broker");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let busy_run = "busy-collect-run-1";
    let handover_dir = dir.join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let handover_path = write_muse_handover(&handover_dir, busy_run);
    let mut handover = read_muse_handover(&handover_path);
    handover.state = HANDOVER_STATE_FAILED.to_string();
    std::fs::write(
        &handover_path,
        serde_json::to_string_pretty(&handover).unwrap(),
    )
    .unwrap();
    let mut foo = leap_entry();
    foo.lock = Some(ItemLock::new("worker", now_unix()));
    foo.spawn_record = Some(SpawnRecord::new_muse(
        busy_run,
        &handover_path.to_string_lossy(),
        workdir.to_str().unwrap(),
    ));
    queue.add(foo, DedupChecks::none(), &dry).expect("add foo");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    let bar_workdir = dir.join("run-2");
    std::fs::create_dir_all(&bar_workdir).unwrap();
    let mut bar = QueueEntry::new(
        "bar",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    bar.lock = Some(ItemLock::new("worker", now_unix()));
    bar.spawn_record = Some(SpawnRecord::new(
        "busy-collect-run-2",
        "c2",
        "c2",
        bar_workdir.to_str().unwrap(),
    ));
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue.set_status("bar", "in_progress", &dry).unwrap();
    // The broker socket path must fit sockaddr_un: a
    // ShortWorkdir, not a test tempdir under target/,
    // whose length follows the checkout path.
    let broker_tmp = crate::test_support::ShortWorkdir::new("busy-broker");
    let (handle, socket, token, started, release) =
        crate::worker_broker::serve_slow_test_broker(broker_tmp.path(), busy_run);
    let caller = std::thread::spawn(move || {
        crate::worker_broker::call_at(&socket, token, &crate::worker_broker::BrokerOp::Branch)
    });
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !started.load(std::sync::atomic::Ordering::SeqCst) {
        if caller.is_finished() {
            panic!("slow broker caller finished early: {:?}", caller.join());
        }
        assert!(
            std::time::Instant::now() < wait_deadline,
            "slow broker operation never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c2", ContainerState::Gone);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::Live,
    )
    .expect("busy broker must defer, not abort collect");
    assert!(
        queue.find("foo").unwrap().spawn_record.is_some(),
        "busy entry spawn stands"
    );
    assert!(
        queue.find("bar").unwrap().spawn_record.is_none(),
        "second ready entry routed: {report:?}"
    );
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(caller.join().unwrap().is_ok());
    assert!(crate::worker_broker::abandon(busy_run));
    handle.stop();
    let _ = workdir;
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_busy_broker_cancellation_defers_and_routes_the_next() {
    // A cancelling entry whose broker operation is still
    // in flight past the quiesce bound keeps its
    // cancellation retryable (phase and spawn standing,
    // status not terminal) and collect routes the second
    // ready entry instead of aborting on the busy broker.
    // Once the operation lands, the next collect cancels.
    let dir = test_dir("busy-cancel");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let busy_run = "busy-cancel-run-1";
    let mut foo = QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    foo.lock = Some(ItemLock::new("worker", now_unix()));
    foo.spawn_record = Some(SpawnRecord::new(
        busy_run,
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue.add(foo, DedupChecks::none(), &dry).expect("add foo");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    let bar_workdir = dir.join("run-2");
    std::fs::create_dir_all(&bar_workdir).unwrap();
    let mut bar = QueueEntry::new(
        "bar",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    bar.lock = Some(ItemLock::new("worker", now_unix()));
    bar.spawn_record = Some(SpawnRecord::new(
        "busy-cancel-run-2",
        "c2",
        "c2",
        bar_workdir.to_str().unwrap(),
    ));
    queue.add(bar, DedupChecks::none(), &dry).expect("add bar");
    queue.set_status("bar", "in_progress", &dry).unwrap();
    queue.save(&dry).unwrap();
    let body = queue
        .find("foo")
        .unwrap()
        .run_request(crate::queue::RunAction::Cancel)
        .unwrap();
    assert!(
        queue
            .request_run_action(crate::queue::RunAction::Cancel, &body, &dry)
            .unwrap()
    );
    let cancelling = queue.find("foo").unwrap().clone();
    queue
        .save_kill_progress(&cancelling, crate::queue::KillProgress::Accepted, &dry)
        .unwrap();
    let broker_tmp = crate::test_support::ShortWorkdir::new("busy-broker");
    let (handle, socket, token, started, release) =
        crate::worker_broker::serve_slow_test_broker(broker_tmp.path(), busy_run);
    let caller = std::thread::spawn(move || {
        crate::worker_broker::call_at(&socket, token, &crate::worker_broker::BrokerOp::Branch)
    });
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !started.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < wait_deadline,
            "slow broker operation never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let egress_tmp = crate::test_support::ShortWorkdir::new("busy-egress");
    let egress = crate::worker_egress::serve(
        egress_tmp.path(),
        busy_run,
        crate::worker_egress::parse_allowlist(&["api.example.com".to_string()]).unwrap(),
        "token".to_string(),
        std::time::Duration::from_secs(60),
    )
    .unwrap();
    crate::worker_egress::register(busy_run, &egress);
    assert!(crate::worker_egress::registered(busy_run));
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Gone);
    inspector.state("c2", ContainerState::Gone);
    collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::Live,
    )
    .expect("busy broker cancellation must defer, not abort collect");
    assert!(
        !crate::worker_egress::registered(busy_run),
        "egress not cut on busy-broker cancellation deferral"
    );
    let foo = queue.find("foo").unwrap();
    assert!(foo.cancelling(), "cancellation stays retryable: {foo:?}");
    assert!(foo.spawn_record.is_some(), "busy entry spawn stands");
    assert_eq!(foo.status, "in_progress");
    assert!(
        queue.find("bar").unwrap().spawn_record.is_none(),
        "second ready entry routed"
    );
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(caller.join().unwrap().is_ok());
    collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::Live,
    )
    .expect("retry collect");
    let foo = queue.find("foo").unwrap();
    assert_eq!(foo.status, "cancelled");
    assert!(foo.spawn_record.is_none());
    assert_eq!(
        foo.cancellation.as_ref().map(|c| c.phase),
        Some(crate::queue::CancelPhase::Cancelled)
    );
    assert!(crate::worker_broker::abandon(busy_run));
    handle.stop();
    egress.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_busy_broker_past_backstop_defers_without_escalating() {
    // The container stopped but a broker operation is
    // still in flight: the entry defers for the next
    // collect even past the run backstop or with an
    // invalid started_at. Escalating would take it out
    // of the collect filter, so the promised retry would
    // never happen and the unfinished spawn would keep
    // its concurrency slot. After quiescence it collects.
    for (tag, started_at) in [
        ("busy-park-invalid", "bogus".to_string()),
        ("busy-park-over", (now_unix() - 7 * 3600).to_string()),
    ] {
        let (dir, mut queue, dry, workdir, mut completion) = valid_setup(tag);
        completion.run_id = tag.to_string();
        write_completion(&workdir, &completion);
        let mut spawn = queue.find("foo").unwrap().spawn_record.clone().unwrap();
        spawn.started_at = started_at;
        // Unique run id: the broker registry is
        // process-global and parallel tests abandon
        // the fixture run-1.
        spawn.run_id = tag.to_string();
        queue.clear_spawn_for("foo", "", &dry).unwrap();
        queue.record_spawn_for("foo", "", spawn, &dry).unwrap();
        let broker_tmp = crate::test_support::ShortWorkdir::new("busy-broker");
        let (handle, socket, token, started, release) =
            crate::worker_broker::serve_slow_test_broker(broker_tmp.path(), tag);
        let caller = std::thread::spawn(move || {
            crate::worker_broker::call_at(&socket, token, &crate::worker_broker::BrokerOp::Branch)
        });
        let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(
                std::time::Instant::now() < wait_deadline,
                "{tag}: slow broker operation never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let egress_tmp = crate::test_support::ShortWorkdir::new("busy-egress");
        let egress = crate::worker_egress::serve(
            egress_tmp.path(),
            tag,
            crate::worker_egress::parse_allowlist(&["api.example.com".to_string()]).unwrap(),
            "token".to_string(),
            std::time::Duration::from_secs(60),
        )
        .unwrap();
        crate::worker_egress::register(tag, &egress);
        assert!(crate::worker_egress::registered(tag));
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Exited { exit_code: 0 });
        let config = Config {
            report_only: false,
            ..test_config()
        };
        let report = collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::Live,
        )
        .expect("busy broker collect");
        assert_eq!(report.escalated, 0, "{tag}: busy broker escalated");
        let stored = queue.find("foo").unwrap();
        assert_ne!(stored.status, "escalated", "{tag}");
        assert!(stored.escalation_reason.is_none(), "{tag}");
        assert!(stored.spawn_record.is_some(), "{tag}: spawn stands");
        assert!(
            stored.pending_filing.is_none(),
            "{tag}: routed beside busy broker"
        );
        assert!(
            !crate::worker_egress::registered(tag),
            "{tag}: egress not cut on busy-broker collect park"
        );
        release.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(caller.join().unwrap().is_ok());
        collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::Live,
        )
        .expect("collect after quiescence");
        let stored = queue.find("foo").unwrap();
        assert!(
            stored.spawn_record.is_none(),
            "{tag}: collected after quiescence"
        );
        assert!(stored.pending_filing.is_some(), "{tag}: filing recorded");
        assert!(crate::worker_broker::abandon(tag));
        handle.stop();
        egress.stop();
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn collect_busy_broker_preserves_nonzero_exit_crash() {
    // Nonzero exit beside a completion file, broker
    // quiescence failing: routing defers, and the crash
    // disposition persists on the spawn. The next collect
    // reads the container Gone — without the persisted
    // disposition it would route the completion the
    // crash should have rejected.
    let tag = "busy-crash-exit";
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup(tag);
    completion.run_id = tag.to_string();
    write_completion(&workdir, &completion);
    let mut spawn = queue.find("foo").unwrap().spawn_record.clone().unwrap();
    spawn.run_id = tag.to_string();
    queue.clear_spawn_for("foo", "", &dry).unwrap();
    queue.record_spawn_for("foo", "", spawn, &dry).unwrap();
    let broker_tmp = crate::test_support::ShortWorkdir::new("busy-broker");
    let (handle, socket, token, started, release) =
        crate::worker_broker::serve_slow_test_broker(broker_tmp.path(), tag);
    let caller = std::thread::spawn(move || {
        crate::worker_broker::call_at(&socket, token, &crate::worker_broker::BrokerOp::Branch)
    });
    let wait_deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !started.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < wait_deadline,
            "slow broker operation never started"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 3 });
    let config = Config {
        report_only: false,
        ..test_config()
    };
    collect_finished_runs(
        &mut queue,
        &mut None,
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::Live,
    )
    .expect("busy broker collect");
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some(), "spawn stands");
    assert!(stored.pending_filing.is_none(), "routed beside busy broker");
    assert_eq!(
        stored
            .spawn_record
            .as_ref()
            .unwrap()
            .crash_reason
            .as_deref(),
        Some("container exited with code 3"),
        "crash disposition not persisted"
    );
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(caller.join().unwrap().is_ok());
    inspector.state("c1", ContainerState::Gone);
    collect_finished_runs(
        &mut queue,
        &mut None,
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::Live,
    )
    .expect("collect after quiescence");
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.pending_filing.is_none(),
        "completion routed past the recorded crash"
    );
    assert!(
        stored.spawn_record.is_none()
            || stored.spawn_record.as_ref().unwrap().crash_reason.is_some(),
        "crash routing cleared the disposition without routing"
    );
    assert!(crate::worker_broker::abandon(tag));
    handle.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_parks_mixed_union_identity_instead_of_clearing_beside_it() {
    // Collect resolves exactly one identity — the handover
    // file or the recorded container — so a union carrying
    // identity beyond that one parks with both records
    // standing, like cancellation refusing a mixed pair:
    // routing would clear the record beside a container
    // never inspected/killed or a handover never revoked.
    // Muse spawn, completed, matching intent container.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("mixed-muse-container", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let mut intent = crate::queue::DispatchIntent::new("run-1", "1000");
    intent.container_id = Some("cid-extra".to_string());
    intent.container_name = Some("renamed-extra".to_string());
    queue.add_dispatch_intent_for(
        &crate::target::Target::Leap {
            version: "16.0".to_string(),
        },
        "foo",
        "",
        intent,
    );
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.spawn_record.is_some(),
        "mixed pair cleared by collect"
    );
    assert!(stored.has_dispatch_intent(), "matching intent dropped");
    assert!(stored.pending_filing.is_none(), "mixed pair filed");
    assert_eq!(report.escalated, 0, "fresh mixed pair parks, not escalates");
    assert!(inspector.killed.borrow().is_empty());
    let _ = std::fs::remove_dir_all(dir);
    // Muse spawn, completed, second recorded handover path
    // still requested: the second request is never revoked
    // or marked by collect, so the pair parks whole.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("mixed-muse-second-path", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let second = dir.join("handover").join("second.json");
    let mut second_file = read_muse_handover(&dir.join("handover").join("run-1.json"));
    second_file.state = "requested".to_string();
    std::fs::write(&second, serde_json::to_string(&second_file).unwrap()).unwrap();
    let mut intent = crate::queue::DispatchIntent::new("run-1", "1000");
    intent.handover_path = Some(second.to_string_lossy().to_string());
    queue.add_dispatch_intent_for(
        &crate::target::Target::Leap {
            version: "16.0".to_string(),
        },
        "foo",
        "",
        intent,
    );
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &FakeInspector::new(),
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some(), "second-path pair cleared");
    assert!(stored.has_dispatch_intent());
    assert!(stored.pending_filing.is_none(), "second-path pair filed");
    assert_eq!(report.escalated, 0);
    assert_eq!(
        read_muse_handover(&second).state,
        "requested",
        "second handover request was revoked/marked by collect"
    );
    assert_eq!(
        read_muse_handover(&dir.join("handover").join("run-1.json")).state,
        "completed",
        "primary handover marked collected beside the live second request"
    );
    let _ = std::fs::remove_dir_all(dir);
    // Opencode spawn, exited 0 with a valid completion,
    // matching intent handover path: collect inspects the
    // container alone and would clear beside the request.
    let (dir, mut queue, dry, workdir, completion) = valid_setup("mixed-opencode-handover");
    write_completion(&workdir, &completion);
    let mut intent = crate::queue::DispatchIntent::new("run-1", "1000");
    intent.handover_path = Some(
        dir.join("handover")
            .join("run-1.json")
            .to_string_lossy()
            .to_string(),
    );
    queue.add_dispatch_intent_for(
        &crate::target::Target::Leap {
            version: "16.0".to_string(),
        },
        "foo",
        "",
        intent,
    );
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.spawn_record.is_some(),
        "opencode+handover pair cleared"
    );
    assert!(stored.has_dispatch_intent());
    assert!(
        stored.pending_filing.is_none(),
        "opencode+handover pair filed"
    );
    let _ = std::fs::remove_dir_all(dir);
    // Opencode spawn carrying an extra container target
    // beside the inspected container.
    let (dir, mut queue, dry, workdir, completion) = valid_setup("mixed-opencode-extra");
    write_completion(&workdir, &completion);
    let mut intent = crate::queue::DispatchIntent::new("run-1", "1000");
    intent.extra_container_targets = vec!["cid-extra".to_string()];
    queue.add_dispatch_intent_for(
        &crate::target::Target::Leap {
            version: "16.0".to_string(),
        },
        "foo",
        "",
        intent,
    );
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    inspector.state("cid-extra", ContainerState::Running);
    collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some(), "extra-target spawn cleared");
    assert!(stored.pending_filing.is_none(), "extra-target spawn filed");
    assert!(
        inspector.killed.borrow().is_empty(),
        "collect killed beside the park: {:?}",
        inspector.killed.borrow()
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_cancelling_mixed_union_takes_cancellation_bounded_handling() {
    use crate::queue::CancelPhase;
    // A standing cancellation whose union turns mixed
    // (compaction unions a container-bearing intent beside
    // the handover spawn after the cancel was requested;
    // run_request now refuses to create this shape) routes
    // to cancellation handling, never the mixed park:
    // inspect cannot stop one identity beside the other,
    // so it answers Uncertain fresh and NeedsReview past
    // the bound — the park escalation refuses cancelling
    // entries and must not abort the whole collect.
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-mixed", 1000);
    request_cancel(&mut queue, &dry);
    let mut intent = crate::queue::DispatchIntent::new("run-1", "1000");
    intent.container_id = Some("cid-extra".to_string());
    intent.container_name = Some("renamed-extra".to_string());
    queue.add_dispatch_intent_for(
        &crate::target::Target::Leap {
            version: "16.0".to_string(),
        },
        "foo",
        "",
        intent,
    );
    // The cancelling mixed union may stand beside the
    // intent's container past a daemon restart: collect
    // re-arms the workdir watchdog beside every
    // container target the union may stand under, like
    // the non-cancelling mixed park, never only a
    // single resolved container identity.
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.escalated, 0);
    for target in ["cid-extra", "renamed-extra"] {
        assert!(
            inspector.armed.borrow().iter().any(|armed| armed == target),
            "cancelling mixed union left {target} without a re-armed watchdog: {:?}",
            inspector.armed.borrow()
        );
    }
    let stored = queue.find("foo").unwrap();
    assert_eq!(
        stored.cancellation.as_ref().unwrap().phase,
        CancelPhase::Uncertain,
        "fresh cancelling mixed union parks Uncertain"
    );
    assert!(stored.spawn_record.is_some() && stored.has_dispatch_intent());
    assert_eq!(read_muse_handover(&path).state, "requested");
    // Past max_run_secs (spawn start and cancel request
    // both outlive the backstop): NeedsReview, bounded,
    // and stable across cycles instead of aborting each.
    let overdue = now_unix() + 6 * 60 * 60 + 60;
    for _ in 0..2 {
        let report = muse_collect_at(&mut queue, &dry, &mut None, overdue);
        assert_eq!(report.escalated, 0);
        let stored = queue.find("foo").unwrap();
        assert_eq!(
            stored.cancellation.as_ref().unwrap().phase,
            CancelPhase::NeedsReview,
            "overdue cancelling mixed union needs review"
        );
        assert!(stored.spawn_record.is_some() && stored.has_dispatch_intent());
        assert_eq!(stored.status, "in_progress");
        assert_eq!(read_muse_handover(&path).state, "requested");
    }
    let _ = std::fs::remove_dir_all(dir);
    // Sibling shapes escalation also refuses, spawn still
    // standing (a hand-written or compacted store): a
    // cancelled phase and a generation-mismatched
    // cancellation. Past the bound neither aborts the
    // collect; both records stand for their own handling
    // (explicit retry, cancellation triage).
    for (tag, edit) in [
        ("cancel-mixed-cancelled", "cancelled"),
        ("cancel-mixed-generation", "generation"),
    ] {
        let (dir, mut queue, dry, _path) = muse_spawn_setup(tag, 1000);
        request_cancel(&mut queue, &dry);
        let mut intent = crate::queue::DispatchIntent::new("run-1", "1000");
        intent.container_id = Some("cid-extra".to_string());
        queue.add_dispatch_intent_for(
            &crate::target::Target::Leap {
                version: "16.0".to_string(),
            },
            "foo",
            "",
            intent,
        );
        queue.save(&dry).unwrap();
        let store = queue.path().to_owned();
        drop(queue);
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&store).unwrap()).unwrap();
        let cancellation = &mut value["entries"][0]["cancellation"];
        if edit == "cancelled" {
            cancellation["phase"] = serde_json::Value::String("cancelled".to_string());
        } else {
            let generation = cancellation["generation"].as_u64().unwrap();
            cancellation["generation"] = serde_json::Value::from(generation + 1);
        }
        std::fs::write(&store, serde_json::to_string(&value).unwrap()).unwrap();
        let mut queue = Queue::open(&store).unwrap();
        let report = muse_collect_at(&mut queue, &dry, &mut None, overdue);
        assert_eq!(report.escalated, 0, "{tag}");
        let stored = queue.find("foo").unwrap();
        assert!(
            stored.spawn_record.is_some() && stored.has_dispatch_intent(),
            "{tag}: records cleared beside the mixed union"
        );
        assert_eq!(stored.status, "in_progress", "{tag}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// Restamp the preset spawn with a dispatch mode, as the
/// dispatcher would have at spawn time.
fn restamp_spawn(queue: &mut Queue, dry: &DryRun, mode: crate::live_gate::LiveGate) {
    let mut spawn = queue.find("foo").unwrap().spawn_record.clone().unwrap();
    spawn.mode = Some(mode);
    queue.clear_spawn_for("foo", "", dry).unwrap();
    queue.record_spawn_for("foo", "", spawn, dry).unwrap();
}

#[test]
fn collect_testing_stamped_run_holds_after_flip_to_live() {
    // Adversarial: dispatched under testing, operator flips
    // testing off before collect. The stamp wins: the filing
    // lands held for human review, never live.
    let (dir, mut queue, dry, workdir, completion) = valid_setup("stamp-testing");
    restamp_spawn(&mut queue, &dry, crate::live_gate::LiveGate::Testing);
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let config = Config {
        report_only: false,
        ..test_config()
    };
    collect_finished_runs(
        &mut queue,
        &mut None,
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    )
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert!(stored.pending_filing.is_some());
    assert!(stored.testing, "testing stamp must hold after flip-off");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_live_stamped_run_drains_into_hold_under_report_only_and_kill() {
    // Adversarial: dispatched live, operator pulls
    // report-only / kill switch mid-flight. Collect drains
    // the finished run into the hold instead of leaving it
    // parked to file on the flip back.
    for (tag, config) in [
        (
            "drain-report",
            Config {
                report_only: true,
                ..test_config()
            },
        ),
        (
            "drain-kill",
            Config {
                report_only: false,
                kill_switch: true,
                ..test_config()
            },
        ),
    ] {
        let (dir, mut queue, dry, workdir, completion) = valid_setup(tag);
        restamp_spawn(&mut queue, &dry, crate::live_gate::LiveGate::Live);
        write_completion(&workdir, &completion);
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Exited { exit_code: 0 });
        collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&config, &dry, false),
        )
        .unwrap();
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_none(), "{tag}: drained, not parked");
        assert!(stored.pending_filing.is_some(), "{tag}");
        assert!(stored.testing, "{tag}: drained filing held for review");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn collect_report_only_sends_no_cancellation_signals_while_finished_work_drains() {
    // Report-only collect drains finished work into the hold,
    // but a requested cancellation is not acted on: the
    // running worker gets no kill/kill_force signal, matching
    // `reconcile_cancellations_only`, which skips report-only.
    let (dir, mut queue, dry, workdir, completion) = valid_setup("drain-cancel");
    write_completion(&workdir, &completion);
    let bar_workdir = dir.join("run-2");
    std::fs::create_dir_all(&bar_workdir).unwrap();
    let mut bar = QueueEntry::new(
        "bar",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    bar.lock = Some(ItemLock::new("worker", now_unix()));
    bar.spawn_record = Some(SpawnRecord::new(
        "run-2",
        "c2",
        "c2",
        bar_workdir.to_str().unwrap(),
    ));
    queue
        .add(bar, DedupChecks::none(), &dry)
        .expect("queue add");
    queue.set_status("bar", "in_progress", &dry).unwrap();
    let body = queue
        .find("bar")
        .unwrap()
        .run_request(crate::queue::RunAction::Cancel)
        .unwrap();
    queue.save(&dry).unwrap();
    assert!(
        queue
            .request_run_action(crate::queue::RunAction::Cancel, &body, &dry)
            .unwrap()
    );
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    inspector.state("c2", ContainerState::Running);
    let config = Config {
        report_only: true,
        ..test_config()
    };
    collect_finished_runs(
        &mut queue,
        &mut None,
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    )
    .unwrap();
    assert!(
        inspector.killed.borrow().is_empty(),
        "no cancellation signal in report-only: {:?}",
        inspector.killed.borrow()
    );
    assert!(inspector.forced.borrow().is_empty());
    let foo = queue.find("foo").unwrap();
    assert!(
        foo.pending_filing.is_some() && foo.testing,
        "finished work drained"
    );
    let bar = queue.find("bar").unwrap();
    assert!(
        bar.cancelling() && bar.spawn_record.is_some(),
        "the cancellation request stands unacted"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_drain_running_worker_parks_inside_backstop_and_escalates_past_it() {
    // Drain collect never kills a still-running worker, but
    // the park is bounded like every other collect park:
    // inside `max_run_secs` the stale lock heartbeats, past
    // it the entry escalates for triage with the spawn kept
    // instead of heartbeating forever.
    for (tag, offset, escalated) in [
        ("drain-running-park", 3600, false),
        ("drain-running-escalate", 7 * 3600, true),
    ] {
        let (dir, mut queue, dry, _workdir) = crashed_setup(tag);
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Running);
        let config = Config {
            report_only: true,
            ..test_config()
        };
        let now = now_unix() + offset;
        let report = collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &inspector,
            now,
            crate::live_gate::LiveGate::resolve(&config, &dry, false),
        )
        .unwrap();
        assert!(
            inspector.killed.borrow().is_empty() && inspector.forced.borrow().is_empty(),
            "{tag}: drain collect killed a running worker"
        );
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_some(), "{tag}: spawn kept");
        if escalated {
            assert_eq!(stored.status, "escalated", "{tag}");
            assert_eq!(report.escalated, 1, "{tag}");
        } else {
            assert_ne!(stored.status, "escalated", "{tag}");
            assert_eq!(report.escalated, 0, "{tag}");
            assert_eq!(
                stored.lock.as_ref().unwrap().last_progress_at,
                now.to_string(),
                "{tag}: park heartbeated the stale lock"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn collect_testing_flip_holds_ready_result_past_exhausted_cap() {
    // The cycle snapshot is live and the SR cap is
    // exhausted; the shared gate flips Live -> Testing
    // before collect. Collection judges the effective
    // gate, so the non-graduated result holds
    // instead of cap-stopping (or reserving a slot)
    // before the submitter sees the hold.
    let (dir, mut queue, dry, workdir, completion) = valid_setup_factory("collect-testing-flip");
    // Mark the entry testing-held and ungraduated so the
    // flip holds the result instead of releasing it live.
    queue.mark_drain_held_for("foo", "", &dry).unwrap();
    write_completion(&workdir, &completion);
    let gateway = factory_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let config = Config {
        report_only: false,
        kill_switch: false,
        daily_sr_cap: Some(0),
        ..test_config()
    };
    let broker_state = crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::Live);
    broker_state.tighten_gate(crate::live_gate::LiveGate::Testing);
    let binding = collect_binding(&config, crate::live_gate::LiveGate::Live, &broker_state);
    assert!(!binding.flipped_safe);
    assert_eq!(
        binding.gate,
        crate::live_gate::LiveGate::Testing,
        "the flip carries into collection"
    );
    assert!(!binding.config.kill_switch);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        binding.config.as_ref(),
        &dry,
        // Production shape: the cycle snapshot is live, so
        // testing is false; only the binding gate carries
        // the flip.
        false,
        &worker,
        &inspector,
        now_unix(),
        binding.gate,
    )
    .unwrap();
    assert_eq!(report.cap_stopped, 0, "held filing is never cap-stopped");
    let entry = queue.find("foo").unwrap();
    assert!(entry.spawn_record.is_none(), "result routed, not parked");
    assert!(
        entry.pending_filing.is_some() && entry.testing,
        "filing recorded under the testing hold"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_report_only_snapshot_under_dry_restriction_still_drains() {
    // A report-only cycle, then an API reload flips
    // dry-run on: the boundary gate resolves DryRun (dry
    // outranks report-only) and publishes it as the
    // restriction. Collection must keep the snapshot's
    // drain decision — DryRun does not drain, so judging
    // the most-restrictive gate alone would kill a
    // still-running worker under the brake.
    let (dir, mut queue, dry, _workdir) = crashed_setup("collect-report-dry");
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let config = Config {
        report_only: true,
        kill_switch: false,
        ..test_config()
    };
    let broker_state =
        crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::ReportOnly);
    broker_state.tighten_gate(crate::live_gate::LiveGate::DryRun);
    let binding = collect_binding(
        &config,
        crate::live_gate::LiveGate::ReportOnly,
        &broker_state,
    );
    assert!(!binding.flipped_safe);
    assert_eq!(binding.gate, crate::live_gate::LiveGate::ReportOnly);
    assert!(binding.gate.drains());
    collect_finished_runs(
        &mut queue,
        &mut None,
        binding.config.as_ref(),
        &dry,
        true,
        &worker,
        &inspector,
        now_unix() + 3600,
        binding.gate,
    )
    .unwrap();
    assert!(
        inspector.killed.borrow().is_empty() && inspector.forced.borrow().is_empty(),
        "drain collect killed a running worker"
    );
    assert!(
        queue.find("foo").unwrap().spawn_record.is_some(),
        "spawn kept parked"
    );
    // A kill restriction over the same snapshot still
    // tightens the binding gate to the kill switch.
    broker_state.tighten_gate(crate::live_gate::LiveGate::KillSwitch);
    let binding = collect_binding(
        &config,
        crate::live_gate::LiveGate::ReportOnly,
        &broker_state,
    );
    assert_eq!(binding.gate, crate::live_gate::LiveGate::KillSwitch);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_safe_flip_between_handover_and_collect_parks_running_worker() {
    // The cycle snapshot is live; the shared gate flips
    // to kill/report/dry after handover dispatch, before
    // collect. Collect judges the drain clone, so the
    // running worker parks instead of reaching
    // `kill_force` under the stale snapshot.
    for gate in [
        crate::live_gate::LiveGate::KillSwitch,
        crate::live_gate::LiveGate::ReportOnly,
        crate::live_gate::LiveGate::DryRun,
    ] {
        let (dir, mut queue, dry, _workdir) = crashed_setup("collect-flip");
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Running);
        let config = Config {
            report_only: false,
            kill_switch: false,
            ..test_config()
        };
        let broker_state = crate::worker_broker::BrokerState::new(crate::live_gate::LiveGate::Live);
        broker_state.tighten_gate(gate);
        let binding = collect_binding(&config, crate::live_gate::LiveGate::Live, &broker_state);
        assert!(binding.flipped_safe, "{gate:?}");
        let collect_config = &binding.config;
        assert!(collect_config.kill_switch, "{gate:?}");
        assert!(
            binding.gate.drains(),
            "{gate:?}: collect error handling judges the drain decision"
        );
        collect_finished_runs(
            &mut queue,
            &mut None,
            collect_config.as_ref(),
            &dry,
            true,
            &worker,
            &inspector,
            now_unix() + 3600,
            binding.gate,
        )
        .unwrap();
        assert!(
            inspector.killed.borrow().is_empty() && inspector.forced.borrow().is_empty(),
            "{gate:?}: flipped collect killed a running worker"
        );
        assert!(
            queue.find("foo").unwrap().spawn_record.is_some(),
            "{gate:?}: spawn kept parked"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
    // Review-stage readiness judges the acting clone: a
    // flipped stage is not ready, so no timer records.
    let config = Config {
        report_only: false,
        review_comment_stage: true,
        review_request_changes_stage: true,
        review_accept_stage: true,
        review_follow_up_stage: true,
        ..test_config()
    };
    for stage in [
        ReviewStage::Comment,
        ReviewStage::RequestChanges,
        ReviewStage::Accept,
        ReviewStage::FollowUp,
    ] {
        assert!(
            crate::review_queue::review_stage_ready(&config, stage).unwrap(),
            "{stage:?} ready live"
        );
        assert!(
            !crate::review_queue::review_stage_ready(
                acting_config(&config, true, &crate::worker_broker::BrokerState::default())
                    .as_ref(),
                stage
            )
            .unwrap(),
            "{stage:?} ready under the flip"
        );
    }
}

fn write_muse_completion(workdir: &std::path::Path, completion: &MuseCompletion) {
    let text = serde_json::to_string_pretty(completion).unwrap();
    std::fs::write(workdir.join("completion.json"), text).unwrap();
}

fn write_muse_verdict(workdir: &std::path::Path, verdict: &OcrVerdict) {
    let text = serde_json::to_string_pretty(verdict).unwrap();
    std::fs::write(workdir.join("verdict.json"), text).unwrap();
}

fn muse_go_verdict(tree: &str) -> OcrVerdict {
    OcrVerdict::go(
        tree.to_string(),
        "muse-ocr-delegate:run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .unwrap()
}

fn external_go_verdict(tree: &str) -> OcrVerdict {
    OcrVerdict::go(
        tree.to_string(),
        "skill-changes-review:run-1".to_string(),
        Some("review-model".to_string()),
        "2026-12-13T08:00:00Z".to_string(),
    )
    .unwrap()
}

/// The Muse round-trip: run the worker to a filing, then hand
/// the collect step a Muse spawn (handover file + Muse
/// completion + delegate verdict) attesting exactly that
/// filing, on the gate tree it carries. Returns the queue,
/// workdir, completion, and verdict (not yet written — the
/// caller writes them, so the invalid variants can tamper
/// with them first). The handover state and the lock
/// freshness are the caller's knobs.
fn muse_valid_setup(
    tag: &str,
    handover_state: &str,
    stale_lock: bool,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    MuseCompletion,
    OcrVerdict,
) {
    muse_valid_setup_for(AgentBackend::Muse, tag, handover_state, stale_lock)
}

fn muse_valid_setup_for(
    backend: AgentBackend,
    tag: &str,
    handover_state: &str,
    stale_lock: bool,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    MuseCompletion,
    OcrVerdict,
) {
    muse_valid_setup_with(
        backend,
        tag,
        handover_state,
        stale_lock,
        leap_entry(),
        leap_gateway(),
    )
}

fn muse_valid_setup_factory_for(
    backend: AgentBackend,
    tag: &str,
    handover_state: &str,
    stale_lock: bool,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    MuseCompletion,
    OcrVerdict,
) {
    muse_valid_setup_with(
        backend,
        tag,
        handover_state,
        stale_lock,
        factory_entry(),
        factory_gateway(),
    )
}

fn muse_valid_setup_with(
    backend: AgentBackend,
    tag: &str,
    handover_state: &str,
    stale_lock: bool,
    entry: QueueEntry,
    gateway: FakeObsGateway,
) -> (
    std::path::PathBuf,
    Queue,
    DryRun,
    std::path::PathBuf,
    MuseCompletion,
    OcrVerdict,
) {
    let dir = test_dir(tag);
    let handover_dir = dir.join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    // Mirror the production writer (HandoverExecutor::execute):
    // the run workdir lives under the handover dir, so the
    // completion file sits inside the handover dir the
    // completion check confines to.
    let workdir = handover_dir.join("work").join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // No spawn preset: run() never reads the spawn record,
    // and record_spawn_for refuses a second live spawn — the
    // Muse spawn is recorded after run() returns the filing.
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    let handover_path = handover_dir.join("run-1.json");
    let spawn = match backend {
        AgentBackend::External => SpawnRecord::new_external(
            "run-1",
            handover_path.to_str().unwrap(),
            workdir.to_str().unwrap(),
        ),
        _ => SpawnRecord::new_muse(
            "run-1",
            handover_path.to_str().unwrap(),
            workdir.to_str().unwrap(),
        ),
    };
    queue
        .record_spawn_for("foo", "", spawn, &dry)
        .expect("record handover spawn");
    let now = now_unix();
    let locked_at = if stale_lock { now - 3600 } else { now };
    queue
        .lock_entry("foo", "worker", locked_at, &dry)
        .expect("lock entry");
    // Collect reads only run_id + state from the handover;
    // the rest is a faithful fixture, not a second contract.
    let handover = HandoverFile {
        run_id: "run-1".to_string(),
        backend,
        package: "foo".to_string(),
        instance: "default".into(),
        factory_version: "1.9".to_string(),
        upstream_version: "2.0".to_string(),
        target: entry.target.clone(),
        kind: UpdateKind::Routine,
        brief_text: "brief".to_string(),
        plan: factory_plan(),
        handoff: None,
        handoff_decision: None,
        workdir: workdir.to_str().unwrap().to_string(),
        worktree: None,
        completion_path: workdir
            .join("completion.json")
            .to_str()
            .unwrap()
            .to_string(),
        verdict_path: workdir.join("verdict.json").to_str().unwrap().to_string(),
        log_path: workdir.join("agent-log.txt").to_str().unwrap().to_string(),
        heartbeat: HandoverHeartbeat {
            package: "foo".to_string(),
            instance: String::new(),
        },
        max_run_secs: 6 * 60 * 60,
        observer_reservation: None,
        expected_grader: if backend == AgentBackend::External {
            "skill-changes-review:run-1".to_string()
        } else {
            String::new()
        },
        config_path: String::new(),
        queue_path: String::new(),
        state: handover_state.to_string(),
        created_at: "2026-12-13T08:00:00Z".to_string(),
        revoked: None,
    };
    std::fs::write(&handover_path, serde_json::to_string(&handover).unwrap()).unwrap();
    let verdict = match backend {
        AgentBackend::External => external_go_verdict(&filing.tree),
        _ => muse_go_verdict(&filing.tree),
    };
    // An external completion carries the watcher's metered
    // usage; a Muse completion carries none.
    let (tokens_input, tokens_cache_read, tokens_cache_write, tokens_out, model) = match backend {
        AgentBackend::External => (
            Some(1_000_000),
            Some(2_000_000),
            Some(0),
            Some(500_000),
            Some("anthropic/claude-opus-4-1".to_string()),
        ),
        _ => (None, None, None, None, None),
    };
    let completion = MuseCompletion {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: filing.tree.clone(),
        identity: crate::queue::StampIdentity {
            source_revs: filing.identity.source_revs.clone(),
            gitea_head_sha: filing.identity.gitea_head_sha.clone(),
        }
        .into(),
        branch_project: filing.source_project.clone(),
        pending_filing: Some(*filing),
        verdict: None,
        tokens_input,
        tokens_cache_read,
        tokens_cache_write,
        tokens_out,
        started_at: 1000,
        finished_at: 2000,
        model,
        rpmcrab_metrics: Some(crate::test_support::clean_rpmcrab_metrics()),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    };
    (dir, queue, dry, workdir, completion, verdict)
}

/// Rewrite the handover file's `expected_grader` in place, for the
/// mismatched-run tests: the setup writes a faithful fixture, and
/// the mismatch is the tampered field, not the setup.
fn rewrite_handover_grader(dir: &std::path::Path, grader: &str) {
    let path = dir.join("handover").join("run-1.json");
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    value["expected_grader"] = serde_json::Value::String(grader.to_string());
    std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
}

fn request_cancel(queue: &mut Queue, dry: &DryRun) {
    use crate::queue::RunAction;
    queue.set_status("foo", "in_progress", dry).unwrap();
    let body = queue
        .find("foo")
        .unwrap()
        .run_request(RunAction::Cancel)
        .unwrap();
    queue.save(dry).unwrap();
    assert!(
        queue
            .request_run_action(RunAction::Cancel, &body, dry)
            .unwrap()
    );
    assert!(
        queue
            .request_run_action(RunAction::Cancel, &body, dry)
            .unwrap()
    );
}

#[test]
fn stale_cli_claim_cannot_remove_a_handover_after_ui_cancel() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-stale-cli", 1000);
    queue.save(&dry).unwrap();
    let mut cli = Queue::open_read(queue.path()).unwrap();
    assert!(
        cli.find("foo")
            .unwrap()
            .lock
            .as_ref()
            .unwrap()
            .reclaimable(now_unix())
    );
    request_cancel(&mut queue, &dry);
    assert!(
        cli.claim_entry_for("foo", "", "replacement", None, &dry)
            .is_err()
    );
    assert!(
        path.exists(),
        "stale takeover removed the pending cancellation's handover"
    );
    drop(cli);
    muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    assert!(!path.exists() && !path.with_extension("cancelled").exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn stale_cli_claim_commits_before_a_late_ui_cancel() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("claim-before-cancel", 1000);
    queue.save(&dry).unwrap();
    let cancel = crate::queue::RunAction::Cancel;
    let body = queue.find("foo").unwrap().run_request(cancel).unwrap();
    let mut cli = Queue::open_read(queue.path()).unwrap();
    cli.claim_entry_for("foo", "", "replacement", None, &dry)
        .unwrap();
    assert!(!path.exists());
    assert_eq!(
        cli.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    );
    assert!(!queue.request_run_action(cancel, &body, &dry).unwrap());
    let disk = Queue::open_read(queue.path()).unwrap();
    let stored = disk.find("foo").unwrap();
    assert!(stored.spawn_record.is_none() && !stored.cancelling());
    assert_eq!(stored.lock.as_ref().unwrap().locked_by, "replacement");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_of_queued_request_does_not_depend_on_watcher_age() {
    let (dir, mut queue, _, dry) = hour_old_requested_setup("cancel-live-watcher");
    let handover = dir.join("handover");
    crate::handover::touch_watcher_liveness(&handover, AgentBackend::Muse).unwrap();
    request_cancel(&mut queue, &dry);
    muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    assert!(!handover.join("run-1.cancelled").exists());
    assert!(crate::handover::watcher_liveness_fresh(
        &handover,
        AgentBackend::Muse,
        now_unix(),
        MUSE_CLAIM_WINDOW_SECS
    ));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_survives_restart_and_waits_for_watcher_exit() {
    use crate::queue::{CancelPhase, RunAction};
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-claimed", 1000);
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    let target = worktree.join("target");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(worktree.join("Cargo.toml"), "[package]").unwrap();
    let claimed = path.with_extension("claimed.json");
    std::fs::rename(&path, &claimed).unwrap();
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let requested = std::fs::read(&claimed).unwrap();
    crate::atomic::FAIL_DIR_SYNC.set(Some(claimed.clone()));
    muse_collect(&mut queue, &dry, &mut None);
    assert!(crate::atomic::FAIL_DIR_SYNC.take().is_none());
    assert_eq!(read_muse_handover(&claimed).state, "revoked");
    assert!(queue.find("foo").unwrap().cancelling());
    std::fs::write(&claimed, requested).unwrap();
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    let mut file = read_muse_handover(&claimed);
    assert_eq!(file.state, "revoked");
    reclaim_for_cycle(&mut queue, now_unix(), &dry, &FakeInspector::new(), &|_| {
        MUSE_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let entry = queue.find("foo").unwrap();
    assert!(entry.spawn_record.is_some() && entry.lock.is_some());
    assert!(entry.run_request(RunAction::Retry(1)).is_none());
    assert_eq!(
        entry.cancellation.as_ref().unwrap().phase,
        CancelPhase::Uncertain
    );
    assert!(target.is_dir());
    file.state = "failed".into();
    std::fs::write(&claimed, serde_json::to_string(&file).unwrap()).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "cancelled");
    assert!(entry.spawn_record.is_none() && entry.lock.is_none());
    assert!(!target.exists() && worktree.join("Cargo.toml").is_file());
    let retry = entry.run_request(RunAction::Retry(1)).unwrap();
    assert!(
        queue
            .request_run_action(RunAction::Retry(1), &retry, &dry)
            .unwrap()
    );
    assert!(
        !queue
            .request_run_action(RunAction::Retry(1), &retry, &dry)
            .unwrap()
    );
    assert_eq!(queue.pending().len(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_visible_rename_retires_receipt_after_restart() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-visible", 1000);
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let receipt = path.with_extension("cancelled");
    crate::atomic::FAIL_DIR_SYNC.set(Some(store.clone().into()));
    muse_collect(&mut queue, &dry, &mut None);
    assert!(receipt.exists());
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    assert!(queue.find("foo").unwrap().cancelled());
    for _ in 0..2 {
        crate::handover::FAIL_RECEIPT_SYNC.set(true);
        muse_collect(&mut queue, &dry, &mut None);
        assert!(!receipt.exists());
        assert_eq!(Queue::open_read(&store).unwrap().pending_receipts.len(), 1);
    }
    muse_collect(&mut queue, &dry, &mut None);
    assert!(
        Queue::open_read(&store)
            .unwrap()
            .pending_receipts
            .is_empty()
    );
    assert!(!receipt.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_late_sidecar_restores_request_for_attestation() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-late", 1000);
    request_cancel(&mut queue, &dry);
    let completion = read_muse_handover(&path).completion_path;
    std::fs::rename(&path, path.with_extension("cancelled")).unwrap();
    std::fs::write(&completion, b"{}").unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(queue.find("foo").unwrap().cancelling());
    assert!(path.exists());
    assert!(!path.with_extension("cancelled").exists());
    std::fs::remove_file(completion).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(queue.find("foo").unwrap().cancelled());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_already_collected_requires_reconciliation_without_refiling() {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("cancel-collected", "collected", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    muse_collect(&mut queue, &dry, &mut None);
    let disk = Queue::open_read(queue.path()).unwrap();
    let entry = disk.find("foo").unwrap();
    assert!(!entry.cancelling() && entry.spawn_record.is_none());
    assert!(entry.pending_filing.is_none());
    assert_eq!(entry.status, "escalated");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_keeps_receipt_when_queue_rename_is_not_durable() {
    use crate::atomic::FAIL_DIR_SYNC;
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-queue-sync", 1000);
    let metrics = Metrics::new();
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let previous = std::fs::read(&store).unwrap();
    let receipt = path.with_extension("cancelled");
    FAIL_DIR_SYNC.replace(Some(store.clone().into()));
    muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
    assert!(FAIL_DIR_SYNC.take().is_none());
    let visible = Queue::open_read(&store).unwrap();
    assert_eq!(visible.find("foo").unwrap().status, "cancelled");
    assert_eq!(queue.entries(), visible.entries());
    assert!(!path.exists() && receipt.is_file());

    // A crash can expose the previous directory entry despite a successful rename.
    drop(queue);
    std::fs::write(&store, previous).unwrap();
    let mut recovered = Queue::open(&store).unwrap();
    assert!(recovered.find("foo").unwrap().cancelling());
    muse_collect_with_metrics(&mut recovered, &dry, &mut None, &metrics);
    assert!(!receipt.exists());
    assert!(metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none());
    assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
    let disk = Queue::open_read(&store).unwrap();
    assert_eq!(disk.find("foo").unwrap().status, "cancelled");
    assert!(disk.find("foo").unwrap().spawn_record.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_retains_receipt_until_queue_save_succeeds() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-save-receipt", 1000);
    request_cancel(&mut queue, &dry);
    let receipt = path.with_extension("cancelled");
    let mut read_only = Queue::open_read(queue.path()).unwrap();
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let error = collect_finished_runs(
        &mut read_only,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &FakeInspector::new(),
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(error.contains("queue save failed"), "{error}");
    assert!(!path.exists() && receipt.is_file());
    muse_collect(&mut queue, &dry, &mut None);
    assert!(!receipt.exists());
    let disk = Queue::open_read(queue.path()).unwrap();
    assert_eq!(disk.find("foo").unwrap().status, "cancelled");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_requires_durable_receipt_on_removal_and_recovery() {
    use crate::handover::FAIL_RECEIPT_SYNC;
    use crate::queue::CancelPhase;

    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-sync", 1000);
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let receipt = path.with_extension("cancelled");
    for recovering in [false, true] {
        assert_eq!(receipt.exists(), recovering);
        FAIL_RECEIPT_SYNC.set(true);
        muse_collect(&mut queue, &dry, &mut None);
        assert!(!path.exists() && receipt.is_file());
        drop(queue);
        queue = Queue::open(&store).unwrap();
        let entry = queue.find("foo").unwrap();
        let cancel = entry.cancellation.as_ref().unwrap();
        assert_eq!(cancel.phase, CancelPhase::Uncertain);
        assert!(cancel.reconciled_at.is_none());
        assert!(entry.spawn_record.is_some() && entry.lock.is_some());
    }
    muse_collect(&mut queue, &dry, &mut None);
    drop(queue);
    let queue = Queue::open(&store).unwrap();
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "cancelled");
    assert!(entry.spawn_record.is_none() && entry.lock.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_restart_between_unclaimed_removal_and_queue_save() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-recover", 1000);
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let entry = queue.find("foo").unwrap().clone();
    let spawn = entry.spawn_record.as_ref().unwrap();
    assert_eq!(
        cancellation::inspect(
            &mut queue,
            &entry,
            spawn,
            &FakeInspector::new(),
            &dry,
            false,
            Some("default")
        )
        .unwrap(),
        crate::queue::CancelPhase::Cancelled
    );
    assert!(!path.exists());
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    let receipt = path.with_extension("cancelled");
    let bytes = std::fs::read(&receipt).unwrap();
    std::fs::remove_file(&receipt).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(queue.find("foo").unwrap().cancelling());
    let mut unrelated: HandoverFile = serde_json::from_slice(&bytes).unwrap();
    unrelated.run_id = "other".into();
    std::fs::write(&receipt, serde_json::to_vec(&unrelated).unwrap()).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(queue.find("foo").unwrap().cancelling());
    std::fs::write(&receipt, bytes).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "cancelled");
    assert!(entry.spawn_record.is_none() && entry.lock.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_unusable_sidecar_keeps_the_request_collectable() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-bad-sidecar", 1000);
    let completion = read_muse_handover(&path).completion_path;
    std::fs::create_dir(&completion).unwrap();
    request_cancel(&mut queue, &dry);
    muse_collect(&mut queue, &dry, &mut None);
    assert!(path.is_file() && queue.find("foo").unwrap().cancelling());
    std::fs::remove_dir(&completion).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    assert!(!path.with_extension("cancelled").exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_lone_sidecar_revokes_but_does_not_prove_exit() {
    let (dir, mut queue, dry, workdir, completion, _) =
        muse_valid_setup("cancel-sidecar", "requested", true);
    let claimed = dir.join("handover/run-1.claimed.json");
    std::fs::rename(dir.join("handover/run-1.json"), &claimed).unwrap();
    write_muse_completion(&workdir, &completion);
    request_cancel(&mut queue, &dry);
    muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(read_muse_handover(&claimed).state, "revoked");
    let overdue = now_unix()
        + crate::handover::ATTESTATION_WINDOW_SECS
        + test_config().agent.unwrap().max_run_secs
        + 1;
    muse_collect_at(&mut queue, &dry, &mut None, overdue);
    assert_eq!(
        queue
            .find("foo")
            .unwrap()
            .cancellation
            .as_ref()
            .unwrap()
            .phase,
        crate::queue::CancelPhase::NeedsReview
    );
    reclaim_for_cycle(&mut queue, now_unix(), &dry, &FakeInspector::new(), &|_| {
        MUSE_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let entry = queue.find("foo").unwrap();
    assert!(entry.cancelling() && entry.lock.is_some() && entry.spawn_record.is_some());
    assert!(entry.pending_filing.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_reports_conflicting_receipt_on_stderr() {
    let output = crate::test_support::run_child_test(
        "pipeline::tests::cancellation_retries_an_incomplete_receipt_restore",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "cancel: foo run run-1: handover revoke failed: conflicting cancellation receipt"
        ),
        "{stderr}"
    );
}

#[test]
fn cancellation_retries_an_incomplete_receipt_restore() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-restore", 1000);
    request_cancel(&mut queue, &dry);
    let receipt = path.with_extension("cancelled");
    std::fs::write(&receipt, b"unrelated").unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(queue.find("foo").unwrap().cancelling());
    assert_eq!(std::fs::read(&receipt).unwrap(), b"unrelated");
    std::fs::remove_file(&receipt).unwrap();
    std::fs::hard_link(&path, &receipt).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(!path.exists() && !receipt.exists());
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    let _ = std::fs::remove_dir_all(dir);
}

fn collect_cancel_at(queue: &mut Queue, dry: &DryRun, inspector: &FakeInspector, now: u64) {
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", dry);
    collect_finished_runs(
        queue,
        &mut None,
        &test_config(),
        dry,
        false,
        &worker,
        inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), dry, false),
    )
    .unwrap();
}

#[test]
fn cancellation_unsignalled_terminal_without_proof_uses_crash_routing() {
    for state in [
        ContainerState::Gone,
        ContainerState::Exited { exit_code: 0 },
    ] {
        for invalid in [false, true] {
            let (dir, mut queue, dry, workdir) = crashed_setup("cancel-exited");
            request_cancel(&mut queue, &dry);
            if invalid {
                std::fs::write(workdir.join("completion.json"), b"invalid").unwrap();
            }
            let inspector = FakeInspector::new();
            inspector.state("c1", state);
            collect_cancel_at(&mut queue, &dry, &inspector, now_unix());
            let entry = queue.find("foo").unwrap();
            assert_eq!(
                entry.cancellation.as_ref().unwrap().phase,
                crate::queue::CancelPhase::Failed
            );
            assert!(entry.spawn_record.is_none() && entry.handoff.is_some());
            assert!(entry.pending_filing.is_none() && inspector.killed.borrow().is_empty());
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn cancellation_dead_watcher_is_reported_once_and_remains_collectable() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-dead-watcher", 1000);
    let claimed = path.with_extension("claimed.json");
    std::fs::rename(path, &claimed).unwrap();
    request_cancel(&mut queue, &dry);
    let start = queue
        .find("foo")
        .unwrap()
        .cancellation
        .as_ref()
        .unwrap()
        .requested_at;
    let overdue = start + test_config().agent.unwrap().max_run_secs + 1;
    let inspector = FakeInspector::new();
    collect_cancel_at(&mut queue, &dry, &inspector, start);
    let first = queue.find("foo").unwrap().clone();
    // A no-op poll must not even attempt a queue save.
    let store = std::path::PathBuf::from(queue.path());
    let backup = store.with_extension("backup");
    std::fs::rename(&store, &backup).unwrap();
    std::fs::create_dir(&store).unwrap();
    collect_cancel_at(&mut queue, &dry, &inspector, start + 1);
    std::fs::remove_dir(&store).unwrap();
    std::fs::rename(backup, &store).unwrap();
    assert_eq!(queue.find("foo").unwrap(), &first);
    collect_cancel_at(&mut queue, &dry, &inspector, overdue);
    let parked = queue.find("foo").unwrap().clone();
    assert_eq!(
        parked.cancellation.as_ref().unwrap().phase,
        crate::queue::CancelPhase::NeedsReview
    );
    assert!(parked.cancelling() && parked.lock.is_some() && parked.spawn_record.is_some());
    assert!(
        parked
            .cancellation
            .as_ref()
            .unwrap()
            .reconciled_at
            .is_none()
    );
    collect_cancel_at(&mut queue, &dry, &inspector, overdue + 1);
    assert_eq!(queue.find("foo").unwrap(), &parked);
    let mut file = read_muse_handover(&claimed);
    file.state = "failed".into();
    std::fs::write(claimed, serde_json::to_vec(&file).unwrap()).unwrap();
    collect_cancel_at(&mut queue, &dry, &inspector, overdue + 2);
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_inspect_error_is_not_a_kill_attempt() {
    let (dir, mut queue, dry, _) = crashed_setup("cancel-inspect-error");
    request_cancel(&mut queue, &dry);
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let mut collect = |inspector: &FakeInspector| {
        collect_finished_runs(
            &mut queue,
            &mut None,
            &test_config(),
            &dry,
            false,
            &worker,
            inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap();
    };
    let offline = FakeInspector::new();
    offline.fail_inspect("unavailable");
    collect(&offline);
    let crashed = FakeInspector::new();
    crashed.state("c1", ContainerState::Exited { exit_code: 1 });
    collect(&crashed);
    assert_eq!(
        queue
            .find("foo")
            .unwrap()
            .cancellation
            .as_ref()
            .unwrap()
            .phase,
        crate::queue::CancelPhase::Failed
    );
    assert!(crashed.killed.borrow().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_removes_only_unclaimed_matching_handover() {
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-requested", 1000);
    request_cancel(&mut queue, &dry);
    let mut file = read_muse_handover(&path);
    file.run_id = "replacement".into();
    std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(path.exists() && queue.find("foo").unwrap().cancelling());
    file.run_id = "run-1".into();
    file.instance = "other".into();
    std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(path.exists() && queue.find("foo").unwrap().cancelling());
    file.instance = "default".into();
    file.heartbeat.instance = "other".into();
    std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(path.exists() && queue.find("foo").unwrap().cancelling());
    file.heartbeat.instance.clear();
    std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    assert!(!path.exists());
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancelled_handover_sidecars_cannot_override_watcher_failure() {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("cancel-failed-sidecars", "requested", false);
    let path = dir.join("handover/run-1.claimed.json");
    std::fs::rename(dir.join("handover/run-1.json"), &path).unwrap();
    request_cancel(&mut queue, &dry);
    let metrics = Metrics::new();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
    let mut file = read_muse_handover(&path);
    assert_eq!(file.state, "revoked");
    assert!(queue.find("foo").unwrap().cancelling());
    file.state = "failed".into();
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
    let entry = queue.find("foo").unwrap();
    assert!(entry.cancelled() && entry.pending_filing.is_none());
    assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_collects_watcher_completion_before_or_after_revoke_once() {
    for state in ["completed", "requested"] {
        let (dir, mut queue, dry, workdir, completion, verdict) =
            muse_valid_setup("cancel-finish", state, false);
        let metrics = Metrics::new();
        request_cancel(&mut queue, &dry);
        let path = dir.join("handover/run-1.claimed.json");
        std::fs::rename(dir.join("handover/run-1.json"), &path).unwrap();
        if state == "requested" {
            muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
            assert_eq!(read_muse_handover(&path).state, "revoked");
        }
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        let mut file = read_muse_handover(&path);
        file.state = "completed".into();
        file.instance = "other".into();
        std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
        muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
        assert!(queue.find("foo").unwrap().cancelling());
        assert!(metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none());
        assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
        file.instance = "default".into();
        std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
        muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
        let entry = queue.find("foo").unwrap();
        assert!(entry.spawn_record.is_none() && entry.pending_filing.is_some());
        assert_eq!(
            entry.cancellation.as_ref().unwrap().phase,
            crate::queue::CancelPhase::Completed
        );
        let store = queue.path().to_owned();
        drop(queue);
        let mut queue = Queue::open(&store).unwrap();
        assert!(
            muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics)
                .outcomes
                .is_empty()
        );
        assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
        assert_eq!(metrics.stage(STAGE_WORKER_RUN).unwrap().count, 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn dispatch_commit_failure_recovers_full_metered_spend() {
    for interruption in ["before", "after", "visible", "lost", "retired"] {
        interrupted_dispatch(interruption);
    }
}

#[test]
fn one_shot_defers_charged_completion_until_dispatch_recovery() {
    interrupted_dispatch("one-shot");
}

fn interrupted_dispatch(interruption: &str) {
    let (dir, fixture, dry, workdir, mut completion, verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "dispatch-interrupted",
        "completed",
        false,
    );
    let spawn = fixture.find("foo").unwrap().spawn_record.clone().unwrap();
    let store = dir.join("dispatched.json");
    let store = store.to_str().unwrap();
    let mut queue = Queue::open(store).unwrap();
    queue.add(leap_entry(), DedupChecks::none(), &dry).unwrap();
    queue.save(&dry).unwrap();
    let mut settings = ObserverSettings {
        action_unit_model: "original".into(),
        action_unit_estimate_input_tokens: 100,
        ..Default::default()
    };
    settings.model_prices.insert(
        "original".into(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 0,
        },
    );
    let mut observer = Observer::initialize(&settings, store, &dry).unwrap();
    let ledger = observer.path().to_owned();
    let backup = dir.join("before");
    std::fs::rename(&ledger, &backup).unwrap();
    std::fs::create_dir(&ledger).unwrap();
    let run_id = crate::dispatcher::tests::dispatch_spawn(&mut queue, &mut observer, spawn);
    completion.run_id = run_id.clone();
    let verdict = OcrVerdict::go(
        verdict.tree().to_string(),
        format!("skill-changes-review:{run_id}"),
        verdict.model().map(str::to_string),
        verdict.at().to_string(),
    )
    .unwrap();
    let parked = Queue::open_read(store).unwrap();
    assert!(parked.pending_dispatch.is_some());
    assert!(parked.find("foo").unwrap().spawn_record.is_some());
    std::fs::remove_dir(&ledger).unwrap();
    std::fs::rename(&backup, &ledger).unwrap();
    completion.tokens_input = Some(150);
    completion.tokens_cache_read = Some(0);
    completion.tokens_out = Some(0);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    if interruption == "one-shot" {
        let key = queue.pending_dispatch.as_ref().unwrap().key.clone();
        muse_collect(&mut queue, &dry, &mut None);
        drop(queue);
        queue = Queue::open(store).unwrap();
        assert_eq!(queue.pending_dispatch.as_ref().unwrap().key, key);
        // Spawn evidence unchanged apart from the finished
        // stamp the deferred park records.
        let mut expected = parked.find("foo").unwrap().spawn_record.clone();
        expected.as_mut().unwrap().finished = true;
        assert_eq!(queue.find("foo").unwrap().spawn_record, expected);
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
    } else {
        request_cancel(&mut queue, &dry);
    }
    drop(queue);
    let mut queue = Queue::open(store).unwrap();
    let pending = queue.pending_dispatch.clone().unwrap();
    let mut other_settings = settings.clone();
    other_settings.budget_file = dir.join("other.json").to_string_lossy().into_owned();
    let mut other = Observer::initialize(&other_settings, store, &dry).unwrap();
    let error =
        crate::dispatcher::finish_dispatch_charge(&mut queue, &mut other, &dry, None).unwrap_err();
    assert!(error.to_string().contains("original budget ledger"));
    assert_eq!(other.spent_in_current_month(), (0, 0));
    if !matches!(interruption, "before" | "one-shot") {
        let mut observer = Observer::load(&settings, store, &dry).unwrap();
        observer.commit_dispatch(&pending, &dry).unwrap();
        assert_eq!(observer.spent_in_current_month(), (100, 100));
        if matches!(interruption, "visible" | "lost" | "retired") {
            let before = std::fs::read(store).unwrap();
            crate::atomic::FAIL_DIR_SYNC.replace(Some(store.into()));
            let error = crate::dispatcher::acknowledge_dispatch(&mut queue, &mut observer, &dry)
                .unwrap_err();
            assert!(error.to_string().contains("acknowledgement directory sync"));
            assert!(crate::atomic::FAIL_DIR_SYNC.take().is_none());
            if interruption == "lost" {
                std::fs::write(store, before).unwrap();
            } else if interruption == "retired" {
                assert!(queue.save_with_durability(&dry, true).unwrap());
                observer.retire_charge(&pending.key, &dry).unwrap();
            }
        }
    }
    drop(queue);
    settings.action_unit_estimate_input_tokens = 200;
    settings.model_prices.clear();
    // The daemon grader model stays priced (config
    // requires it of a configured grader): the fresh
    // grade reserves and commits the 200-token estimate.
    settings.model_prices.insert(
        "test/model".into(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 0,
        },
    );
    for _ in 0..2 {
        let mut queue = Queue::open(store).unwrap();
        let mut observer = Observer::load(&settings, store, &dry).unwrap();
        muse_collect(&mut queue, &dry, &mut Some(&mut observer));
        // The metered 150 plus the daemon grader's
        // committed 200-token estimate, exactly once
        // across both collects.
        assert_eq!(
            observer.spent_in_current_month(),
            (350, 350),
            "{interruption}"
        );
        let rows = observer.snapshot().attribution_today;
        assert_eq!(
            rows.iter()
                .find(|row| row.step != "daemon-grader")
                .expect("worker attribution row")
                .input,
            150
        );
        assert_eq!(
            rows.iter()
                .find(|row| row.step == "daemon-grader")
                .expect("grader attribution row")
                .input,
            200
        );
        if interruption == "one-shot" {
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
        assert!(queue.pending_dispatch.is_none());
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ledger).unwrap()).unwrap();
        assert!(saved.get("pending_charges").is_none());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancelled_external_uses_dispatch_reservation_after_reload() {
    dispatch_pricing_replay(false);
}

#[test]
fn legacy_collection_requires_verifiable_dispatch_pricing_after_restart() {
    dispatch_pricing_replay(true);
}

fn dispatch_pricing_replay(legacy: bool) {
    let (dir, fixture, dry, workdir, mut completion, verdict) =
        muse_valid_setup_for(AgentBackend::External, "dispatch-price", "completed", false);
    let spawn = fixture.find("foo").unwrap().spawn_record.clone().unwrap();
    let store = dir.join("dispatched.json");
    let store = store.to_str().unwrap();
    let mut queue = Queue::open(store).unwrap();
    queue.add(leap_entry(), DedupChecks::none(), &dry).unwrap();
    queue.save(&dry).unwrap();
    let mut settings = ObserverSettings {
        action_unit_model: "original".into(),
        action_unit_estimate_input_tokens: 100,
        ..Default::default()
    };
    settings.model_prices.insert(
        "original".into(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 0,
        },
    );
    let mut observer = Observer::initialize(&settings, store, &dry).unwrap();
    let run_id = crate::dispatcher::tests::dispatch_spawn(&mut queue, &mut observer, spawn);
    completion.run_id = run_id.clone();
    let verdict = OcrVerdict::go(
        verdict.tree().to_string(),
        format!("skill-changes-review:{run_id}"),
        verdict.model().map(str::to_string),
        verdict.at().to_string(),
    )
    .unwrap();
    assert_eq!(observer.spent_in_current_month(), (100, 100));
    completion.tokens_input = Some(150);
    completion.tokens_cache_read = Some(0);
    completion.tokens_out = Some(0);
    completion.model = Some("original".into());
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    drop(queue);
    settings.action_unit_estimate_input_tokens = 200;
    settings.action_unit_model = "replacement".into();
    settings.model_prices.clear();
    settings.model_prices.insert(
        "replacement".into(),
        ModelPrice {
            input_per_million_micros: 3_000_000,
            output_per_million_micros: 0,
        },
    );
    settings.budget_file = dir.join("other.json").to_string_lossy().into_owned();
    {
        let mut queue = Queue::open(store).unwrap();
        let mut other = Observer::initialize(&settings, store, &dry).unwrap();
        muse_collect(&mut queue, &dry, &mut Some(&mut other));
        assert_eq!(other.spent_in_current_month(), (0, 0));
        assert!(queue.find("foo").unwrap().spawn_record.is_some());
        assert!(queue.pending_collection.is_none());
    }
    settings.budget_file.clear();
    {
        let mut queue = Queue::open(store).unwrap();
        let mut observer = Observer::load(&settings, store, &dry).unwrap();
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        crate::atomic::FAIL_DIR_SYNC.replace(Some(store.into()));
        let err = collect_finished_runs(
            &mut queue,
            &mut Some(&mut observer),
            &test_config(),
            &dry,
            false,
            &worker,
            &FakeInspector::new(),
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap_err();
        assert!(err.contains("sync failed"), "{err}");
        queue.save(&dry).unwrap();
        assert!(queue.pending_collection.is_some());
        assert_eq!(observer.spent_in_current_month(), (100, 100));
    }
    settings.action_unit_estimate_input_tokens = 0;
    if legacy {
        settings.model_prices.insert(
            "original".into(),
            ModelPrice {
                input_per_million_micros: 4_000_000,
                output_per_million_micros: 0,
            },
        );
        let mut queue = Queue::open(store).unwrap();
        let pending = queue.pending_collection.as_mut().unwrap();
        pending.pricing = None;
        let charge = pending.spawn.dispatch_charge.take().unwrap();
        queue.save(&dry).unwrap();
        drop(queue);
        let mut queue = Queue::open(store).unwrap();
        let mut observer = Observer::load(&settings, store, &dry).unwrap();
        assert!(
            finish_pending_collection(&mut queue, &mut Some(&mut observer), &dry, None)
                .unwrap_err()
                .contains("pricing")
        );
        assert_eq!(observer.spent_in_current_month(), (100, 100));
        queue
            .pending_collection
            .as_mut()
            .unwrap()
            .spawn
            .dispatch_charge = Some(charge);
        queue.save(&dry).unwrap();
    } else {
        settings.model_prices.clear();
    }
    for _ in 0..2 {
        let mut queue = Queue::open(store).unwrap();
        let mut observer = Observer::load(&settings, store, &dry).unwrap();
        muse_collect(&mut queue, &dry, &mut Some(&mut observer));
        assert_eq!(observer.spent_in_current_month(), (150, 150));
        assert_eq!(observer.snapshot().attribution_today[0].model, "original");
        assert_eq!(observer.snapshot().attribution_today[0].input, 150);
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn unpriced_dispatch_recovers_only_missing_rates_not_a_new_estimate() {
    let (dir, fixture, dry, workdir, mut completion, verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "dispatch-unpriced",
        "completed",
        false,
    );
    let spawn = fixture.find("foo").unwrap().spawn_record.clone().unwrap();
    let store = dir.join("dispatched.json");
    let store = store.to_str().unwrap();
    let mut queue = Queue::open(store).unwrap();
    queue.add(leap_entry(), DedupChecks::none(), &dry).unwrap();
    queue.save(&dry).unwrap();
    let mut settings = ObserverSettings {
        action_unit_model: "original".into(),
        ..Default::default()
    };
    settings.model_prices.clear();
    let mut observer = Observer::initialize(&settings, store, &dry).unwrap();
    let run_id = crate::dispatcher::tests::dispatch_spawn(&mut queue, &mut observer, spawn);
    completion.run_id = run_id.clone();
    let verdict = OcrVerdict::go(
        verdict.tree().to_string(),
        format!("skill-changes-review:{run_id}"),
        verdict.model().map(str::to_string),
        verdict.at().to_string(),
    )
    .unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    drop(queue);
    settings.action_unit_estimate_input_tokens = 1_000_000;
    settings.action_unit_model = "replacement".into();
    for model in ["replacement", "original"] {
        settings.model_prices.insert(
            model.into(),
            ModelPrice {
                input_per_million_micros: 1000,
                output_per_million_micros: 5000,
            },
        );
        let mut queue = Queue::open(store).unwrap();
        let mut observer = Observer::load(&settings, store, &dry).unwrap();
        muse_collect(&mut queue, &dry, &mut Some(&mut observer));
        if model == "replacement" {
            assert!(queue.find("foo").unwrap().spawn_record.is_some());
            assert_eq!(observer.spent_in_current_month(), (0, 0));
        } else {
            assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
            assert_eq!(observer.snapshot().attribution_today[0].model, "original");
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn external_escalation_settles_only_validated_usage() {
    for case in ["grader", "missing", "corrupt", "wrong-run"] {
        let metrics = Metrics::new();
        let (dir, mut queue, dry, workdir, mut completion, _) = muse_valid_setup_for(
            AgentBackend::External,
            "escalation-price",
            "completed",
            false,
        );
        if case == "wrong-run" {
            completion.run_id = "another".into();
        }
        completion.rpmcrab_metrics = Some(crate::api_dto::RpmcrabMetricsDto {
            checks_run: 12,
            ..Default::default()
        });
        write_muse_completion(&workdir, &completion);
        match case {
            "missing" => (),
            "corrupt" => std::fs::write(workdir.join("verdict.json"), "{").unwrap(),
            _ => write_muse_verdict(&workdir, &muse_go_verdict(&completion.gate_stamp_tree)),
        }
        request_cancel(&mut queue, &dry);
        let store = queue.path().to_owned();
        if case != "wrong-run" {
            muse_collect(&mut queue, &dry, &mut None);
            drop(queue);
            queue = Queue::open(&store).unwrap();
            assert!(queue.find("foo").unwrap().spawn_record.is_some());
        }
        let mut settings = ObserverSettings {
            action_unit_model: completion.model.unwrap(),
            ..Default::default()
        };
        settings.model_prices.insert(
            settings.action_unit_model.clone(),
            ModelPrice {
                input_per_million_micros: 1000,
                output_per_million_micros: 5000,
            },
        );
        for _ in 0..2 {
            let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
            muse_collect_with_metrics(&mut queue, &dry, &mut Some(&mut observer), &metrics);
            assert_eq!(metrics.rpmcrab_metrics(), None, "{case}");
            drop(queue);
            queue = Queue::open(&store).unwrap();
            let entry = queue.find("foo").unwrap();
            assert!(entry.pending_filing.is_none());
            if case != "wrong-run" {
                assert!(entry.handoff.is_some());
                assert!(entry.spawn_record.is_none());
                assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
                assert_eq!(observer.snapshot().attribution_today[0].input, 1_000_000);
            } else {
                assert_eq!(observer.spent_in_current_month(), (0, 0));
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn unpriced_cancel_waits_for_corrected_settings_without_blocking_collection() {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup_for(AgentBackend::External, "unpriced", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let spawn = queue.find("foo").unwrap().spawn_record.clone().unwrap();
    let path = spawn.handover_path.as_ref().unwrap();
    let evidence = std::fs::read(path).unwrap();
    let mut next = leap_entry();
    next.package = "next".into();
    next.spawn_record = Some(SpawnRecord::new(
        "next-run",
        "c3",
        "c3",
        dir.to_str().unwrap(),
    ));
    queue.add(next, DedupChecks::none(), &dry).unwrap();
    queue.set_status("next", "in_progress", &dry).unwrap();
    queue.save(&dry).unwrap();
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c3", ContainerState::Exited { exit_code: 1 });
    let mut settings = ObserverSettings::default();
    settings.model_prices.clear();
    for model in ["", "unpriced"] {
        settings.action_unit_model = model.into();
        let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
        collect_finished_runs(
            &mut queue,
            &mut Some(&mut observer),
            &test_config(),
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap();
        drop(queue);
        queue = Queue::open(&store).unwrap();
        assert!(queue.pending_collection.is_none());
        assert!(queue.find("next").unwrap().spawn_record.is_none());
        let mut expected = spawn.clone();
        expected.finished = true;
        assert_eq!(
            queue.find("foo").unwrap().spawn_record.as_ref(),
            Some(&expected)
        );
        assert!(queue.find("foo").unwrap().pending_filing.is_none());
        assert_eq!(std::fs::read(path).unwrap(), evidence);
        assert_eq!(observer.spent_in_current_month(), (0, 0));
    }
    settings.model_prices.insert(
        "unpriced".into(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    for _ in 0..2 {
        let mut observer = Observer::load(&settings, &store, &dry).unwrap();
        muse_collect(&mut queue, &dry, &mut Some(&mut observer));
        drop(queue);
        queue = Queue::open(&store).unwrap();
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
        assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn one_shot_leaves_metered_cancel_for_daemon() {
    let (dir, mut queue, dry, workdir, completion, verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "one-shot-cancel",
        "completed",
        false,
    );
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let spawn = queue.find("foo").unwrap().spawn_record.clone().unwrap();
    let path = spawn.handover_path.as_ref().unwrap();
    let before = std::fs::read(path).unwrap();
    muse_collect(&mut queue, &dry, &mut None);
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    let mut expected = spawn.clone();
    expected.finished = true;
    assert_eq!(
        queue.find("foo").unwrap().spawn_record.as_ref(),
        Some(&expected)
    );
    assert_eq!(std::fs::read(path).unwrap(), before);
    let mut settings = ObserverSettings {
        action_unit_model: completion.model.unwrap(),
        ..Default::default()
    };
    settings.model_prices.insert(
        settings.action_unit_model.clone(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
    for _ in 0..2 {
        muse_collect(&mut queue, &dry, &mut Some(&mut observer));
    }
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    assert!(queue.find("foo").unwrap().pending_filing.is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn metered_overflow_routes_and_replays_evidence_once() {
    for estimate in [0, 1] {
        let (dir, mut queue, dry, workdir, mut completion, verdict) = muse_valid_setup_for(
            AgentBackend::External,
            "overflow-replay",
            "completed",
            false,
        );
        completion.tokens_input = Some(0);
        completion.tokens_cache_read = Some(0);
        completion.tokens_cache_write = Some(0);
        completion.tokens_out = Some(u64::MAX / 2 + 1);
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        queue.save(&dry).unwrap();
        let store = queue.path().to_owned();
        let mut settings = metered_settings();
        settings.action_unit_estimate_output_tokens = estimate;
        settings
            .model_prices
            .get_mut(&settings.action_unit_model)
            .unwrap()
            .output_per_million_micros = 2_000_000;
        let mut observer = Observer::initialize(&settings, &store, &DryRun::new(true)).unwrap();
        assert!(observer.path().exists(), "shadow ledger persisted");
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let result = collect_finished_runs(
            &mut queue,
            &mut Some(&mut observer),
            &test_config(),
            &dry,
            false,
            &worker,
            &FakeInspector::new(),
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        );
        if estimate == 0 {
            assert!(result.unwrap_err().contains("overflows"));
        } else {
            result.unwrap();
        }
        drop(queue);
        let mut queue = Queue::open(&store).unwrap();
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
        assert_eq!(queue.pending_collection.is_some(), estimate == 0);
        for _ in 0..2 {
            let mut observer = Observer::load(&settings, &store, &dry).unwrap();
            let rows = observer.snapshot().attribution_today;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].overflow, Some(true));
            assert_eq!(rows[0].cost_micros, u64::MAX);
            assert_eq!(rows[0].output, u64::MAX / 2 + 1);
            assert_eq!(
                observer.spent_in_current_month(),
                if estimate == 0 {
                    (0, 0)
                } else {
                    (u64::MAX / 2, u64::MAX - 1)
                }
            );
            muse_collect(&mut queue, &dry, &mut Some(&mut observer));
            assert!(queue.pending_collection.is_none() && queue.retire_charge.is_none());
        }
        assert_eq!(
            read_muse_handover(&dir.join("handover/done/run-1.json")).state,
            "collected"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn unmetered_mark_retries_after_restart() {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("unmetered-mark", "completed", true);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let store = queue.path().to_owned();
    let handover = dir.join("handover/run-1.json");
    crate::atomic::FAIL_RENAME.set(Some(handover.clone()));
    assert!(muse_collect(&mut queue, &dry, &mut None).save_failed);
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    assert_eq!(queue.pending_marks.len(), 1);
    muse_collect(&mut queue, &dry, &mut None);
    assert!(!handover.exists());
    assert_eq!(
        read_muse_handover(&dir.join("handover/done/run-1.json")).state,
        "collected"
    );
    assert!(Queue::open_read(&store).unwrap().pending_marks.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn deferred_metered_spawn_survives_reclaim_until_settlement() {
    for mode in ["one-shot", "unpriced", "occupied"] {
        let (dir, mut queue, dry, workdir, mut completion) = valid_setup(mode);
        let now = now_unix();
        queue.set_status("foo", "in_progress", &dry).unwrap();
        queue
            .lock_entry("foo", "worker", now - 86400, &dry)
            .unwrap();
        completion.tokens_input = Some(100);
        completion.tokens_cache_read = Some(0);
        completion.tokens_cache_write = Some(0);
        completion.tokens_out = Some(50);
        completion.model = Some("anthropic/claude-opus-4-1".into());
        write_completion(&workdir, &completion);
        let store = queue.path().to_owned();
        let mut settings = metered_settings();
        if mode == "unpriced" {
            settings.model_prices.clear();
        }
        let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
        if mode == "occupied" {
            queue.retire_charge = Some(format!("{}:old", observer.ledger_fingerprint().unwrap()));
        }
        queue.save(&dry).unwrap();
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Exited { exit_code: 0 });
        let collect = |queue: &mut Queue, mut observer: Option<&mut Observer>| {
            collect_finished_runs(
                queue,
                &mut observer,
                &test_config(),
                &dry,
                false,
                &worker,
                &inspector,
                now,
                crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
            )
            .unwrap();
        };
        assert!(
            queue
                .find("foo")
                .unwrap()
                .lock
                .as_ref()
                .unwrap()
                .reclaimable(now)
        );
        collect(&mut queue, (mode == "unpriced").then_some(&mut observer));
        assert!(queue.find("foo").unwrap().spawn_record.is_some());
        assert!(
            queue
                .claim_entry_for("foo", "", "replacement", Some("run-2"), &dry)
                .is_err()
        );
        for at in [now, now + 86400] {
            if at != now {
                queue
                    .heartbeat_entry_for("foo", "", None, HandoffProgress::default(), at, &dry)
                    .unwrap();
                assert!(
                    queue
                        .find("foo")
                        .unwrap()
                        .lock
                        .as_ref()
                        .unwrap()
                        .content_silent_updater(at)
                );
            }
            let summary = reclaim_for_cycle(&mut queue, at, &dry, &inspector, &|_| 0).unwrap();
            assert_eq!(
                (summary.queue_requeued, summary.queue_content_silence),
                (0, 0),
                "{mode}"
            );
            drop(queue);
            queue = Queue::open(&store).unwrap();
            assert!(queue.find("foo").unwrap().spawn_record.is_some());
        }
        observer.update_settings(metered_settings());
        for _ in 0..2 {
            collect(&mut queue, Some(&mut observer));
            assert_eq!(observer.spent_in_current_month().0, 150);
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn collection_ack_failure_replays_metrics_once() {
    for failure in ["write", "visible", "lost"] {
        let (dir, mut queue, dry, workdir, mut completion, verdict) =
            muse_valid_setup_for(AgentBackend::External, "ack-metrics", "completed", false);
        let counters = crate::api_dto::RpmcrabMetricsDto {
            checks_run: 7,
            ..Default::default()
        };
        completion.rpmcrab_metrics = Some(counters.clone());
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        queue.save(&dry).unwrap();
        let store = queue.path().to_owned();
        let mut observer = Observer::initialize(&metered_settings(), &store, &dry).unwrap();
        let gateway = leap_gateway();
        let metrics = Metrics::new();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry)
            .with_metrics(&metrics);
        let collect = |q: &mut Queue, obs: &mut Observer| {
            collect_finished_runs(
                q,
                &mut Some(obs),
                &test_config(),
                &dry,
                false,
                &worker,
                &FakeInspector::new(),
                now_unix(),
                crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
            )
        };
        crate::atomic::FAIL_DIR_SYNC.set(Some(store.clone().into()));
        assert!(collect(&mut queue, &mut observer).is_err());
        let before = std::fs::read(&store).unwrap();
        if failure == "write" {
            crate::atomic::FAIL_RENAME.set(Some(store.clone().into()));
        } else {
            crate::atomic::FAIL_RENAME_SYNC.set(Some(store.clone().into()));
        }
        assert!(collect(&mut queue, &mut observer).is_err());
        assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
        if failure == "write" {
            assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
            assert!(queue.pending_collection.is_some());
            assert!(queue.pending_marks.is_empty() && queue.retire_charge.is_none());
        } else {
            assert_eq!(metrics.stage(STAGE_WORKER_RUN).unwrap().count, 1);
            assert_eq!(metrics.rpmcrab_metrics(), Some(counters.clone()));
        }
        if failure == "lost" {
            drop(queue);
            std::fs::write(&store, before).unwrap();
            queue = Queue::open(&store).unwrap();
            observer = Observer::load(&metered_settings(), &store, &dry).unwrap();
            let restarted = Metrics::new();
            let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry)
                .with_metrics(&restarted);
            collect_finished_runs(
                &mut queue,
                &mut Some(&mut observer),
                &test_config(),
                &dry,
                false,
                &worker,
                &FakeInspector::new(),
                now_unix(),
                crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
            )
            .unwrap();
            assert_eq!(restarted.stage(STAGE_WORKER_RUN).unwrap().count, 1);
        }
        for _ in 0..2 {
            collect(&mut queue, &mut observer).unwrap();
            assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
            assert_eq!(
                metrics.stage(STAGE_WORKER_RUN).map(|s| s.count),
                Some(1),
                "{failure}"
            );
            assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
            assert_eq!(metrics.rpmcrab_metrics(), Some(counters.clone()));
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn normal_metered_collection_replays_routing_and_ledger_ack_once() {
    for lost in [false, true] {
        let (dir, mut queue, dry, workdir, completion, verdict) =
            muse_valid_setup_for(AgentBackend::External, "normal-replay", "completed", false);
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        queue.save(&dry).unwrap();
        muse_collect(&mut queue, &dry, &mut None);
        assert!(queue.find("foo").unwrap().spawn_record.is_some());
        assert!(queue.pending_collection.is_none());
        let store = queue.path().to_owned();
        let before = std::fs::read(&store).unwrap();
        let handover = dir.join("handover/run-1.json");
        let settings = metered_settings();
        let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
        let gateway = leap_gateway();
        let metrics = Metrics::new();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry)
            .with_metrics(&metrics);
        let collect = |queue: &mut Queue, observer: &mut Observer| {
            collect_finished_runs(
                queue,
                &mut Some(observer),
                &test_config(),
                &dry,
                false,
                &worker,
                &FakeInspector::new(),
                now_unix(),
                crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
            )
        };
        crate::atomic::FAIL_DIR_SYNC.set(Some(store.clone().into()));
        let result = collect(&mut queue, &mut observer);
        assert_eq!(observer.spent_in_current_month(), (0, 0));
        assert!(result.unwrap_err().contains("sync failed"));
        assert_eq!(read_muse_handover(&handover).state, "completed");
        drop(queue);
        if lost {
            std::fs::write(&store, &before).unwrap();
        } else {
            let mut queue = Queue::open(&store).unwrap();
            assert!(queue.pending_collection.is_some());
            crate::atomic::FAIL_RENAME.set(Some(store.clone().into()));
            assert!(collect(&mut queue, &mut observer).is_err());
            assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
            assert_eq!(read_muse_handover(&handover).state, "completed");
        }
        let mut observer = Observer::load(&settings, &store, &dry).unwrap();
        for _ in 0..2 {
            let mut queue = Queue::open(&store).unwrap();
            collect(&mut queue, &mut observer).unwrap();
            assert!(queue.pending_collection.is_none() && queue.retire_charge.is_none());
            assert!(queue.find("foo").unwrap().pending_filing.is_some());
            assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
            assert_eq!(observer.snapshot().attribution_today[0].input, 1_000_000);
        }
        assert_eq!(metrics.stage(STAGE_WORKER_RUN).unwrap().count, 1);
        assert!(!handover.exists());
        assert_eq!(
            read_muse_handover(&dir.join("handover/done/run-1.json")).state,
            "collected"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn metered_settings() -> ObserverSettings {
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".into(),
        ..Default::default()
    };
    settings.model_prices.insert(
        settings.action_unit_model.clone(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    // The test grader model, priced like production
    // config requires of a configured grader.
    settings.model_prices.insert(
        "test/model".to_string(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    settings
}

#[test]
fn normal_metered_mark_retries_after_restart_without_charging_twice() {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup_for(AgentBackend::External, "normal-mark", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let store = queue.path().to_owned();
    let handover = dir.join("handover/run-1.json");
    let mut observer = Observer::initialize(&metered_settings(), &store, &dry).unwrap();
    crate::atomic::FAIL_DIR_SYNC.set(Some(handover.clone()));
    assert!(muse_collect(&mut queue, &dry, &mut Some(&mut observer)).save_failed);
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    assert_eq!(queue.pending_marks.len(), 1);
    assert_eq!(read_muse_handover(&handover).state, "collected");
    muse_collect(&mut queue, &dry, &mut Some(&mut observer));
    assert!(Queue::open_read(&store).unwrap().pending_marks.is_empty());
    assert!(!handover.exists());
    assert_eq!(
        read_muse_handover(&dir.join("handover/done/run-1.json")).state,
        "collected"
    );
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn pending_collection_rejects_a_changed_budget_file_until_restored() {
    for acknowledged in [false, true] {
        let (dir, mut queue, dry, workdir, completion, verdict) =
            muse_valid_setup_for(AgentBackend::External, "ledger-switch", "completed", false);
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        request_cancel(&mut queue, &dry);
        let store = queue.path().to_owned();
        let mut settings = ObserverSettings {
            action_unit_model: completion.model.clone().unwrap(),
            ..ObserverSettings::default()
        };
        settings.model_prices.insert(
            settings.action_unit_model.clone(),
            ModelPrice {
                input_per_million_micros: 1000,
                output_per_million_micros: 5000,
            },
        );
        let mut original = Observer::initialize(&settings, &store, &dry).unwrap();
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        crate::atomic::FAIL_DIR_SYNC.replace(Some(store.clone().into()));
        let err = collect_finished_runs(
            &mut queue,
            &mut Some(&mut original),
            &test_config(),
            &dry,
            false,
            &worker,
            &FakeInspector::new(),
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap_err();
        assert!(err.contains("sync failed"), "{err}");
        queue.save(&dry).unwrap();
        // Crash after the ledger commit, on either side of the queue acknowledgement.
        let pending = queue.pending_collection.as_ref().unwrap();
        original
            .record_attributed_once(
                &pending.package,
                &pending.step,
                pending.spawn.backend.as_str(),
                pending.pricing.as_ref().unwrap(),
                pending.tokens.unwrap(),
                &dry,
                Some(&pending.charge_key),
            )
            .unwrap();
        if acknowledged {
            queue.retire_charge = Some(queue.pending_collection.take().unwrap().charge_key);
            assert!(queue.save_with_durability(&dry, true).unwrap());
        }
        let original_bytes = std::fs::read(original.path()).unwrap();
        drop(queue);
        drop(original);
        let mut queue = Queue::open(&store).unwrap();
        let mut unrelated = leap_entry();
        unrelated.package = "other".into();
        unrelated.spawn_record = Some(SpawnRecord::new(
            "other-run",
            "other",
            "other",
            dir.to_str().unwrap(),
        ));
        queue.add(unrelated, DedupChecks::none(), &dry).unwrap();
        let metrics = Metrics::new();
        muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
        assert!(queue.find("other").unwrap().spawn_record.is_none());
        assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
        assert_eq!(queue.pending_collection.is_some(), !acknowledged);
        assert_eq!(queue.retire_charge.is_some(), acknowledged);
        settings.budget_file = dir.join("other.json").to_string_lossy().into_owned();
        let mut other = Observer::initialize(&settings, &store, &dry).unwrap();
        let clean = std::fs::read(other.path()).unwrap();
        let result = finish_pending_collection(&mut queue, &mut Some(&mut other), &dry, None);
        assert_eq!(other.spent_in_current_month(), (0, 0));
        assert!(result.unwrap_err().contains("ledger"));
        assert_eq!(std::fs::read(other.path()).unwrap(), clean);
        drop(queue);
        settings.budget_file.clear();
        let mut original = Observer::load(&settings, &store, &dry).unwrap();
        assert_eq!(std::fs::read(original.path()).unwrap(), original_bytes);
        let mut queue = Queue::open(&store).unwrap();
        assert_eq!(queue.retire_charge.is_some(), acknowledged);
        assert_eq!(queue.pending_collection.is_some(), !acknowledged);
        for _ in 0..2 {
            finish_pending_collection(&mut queue, &mut Some(&mut original), &dry, None).unwrap();
        }
        assert_eq!(original.spent_in_current_month(), (3_500_000, 5500));
        assert_eq!(original.snapshot().attribution_today[0].input, 1_000_000);
        let ledger: serde_json::Value =
            serde_json::from_slice(&std::fs::read(original.path()).unwrap()).unwrap();
        assert!(ledger.get("pending_charges").is_none());
        let disk = Queue::open_read(&store).unwrap();
        assert!(disk.pending_collection.is_none() && disk.retire_charge.is_none());
        assert!(disk.find("foo").unwrap().pending_filing.is_some());
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn cancellation_fallback_defers_forge_reads_until_normal_collection() {
    for auth_stop in [false, true] {
        let (dir, mut queue, dry, workdir, completion, verdict) =
            muse_valid_setup_for(AgentBackend::External, "local-only", "completed", false);
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        request_cancel(&mut queue, &dry);
        let store = queue.path().to_owned();
        let mut settings = ObserverSettings {
            action_unit_model: completion.model.unwrap(),
            ..Default::default()
        };
        settings.model_prices.insert(
            settings.action_unit_model.clone(),
            ModelPrice {
                input_per_million_micros: 1000,
                output_per_million_micros: 5000,
            },
        );
        let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
        let gateway = leap_gateway();
        let inspector = FakeInspector::new();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let config = Config {
            report_only: false,
            ..test_config()
        };
        let handover = dir.join("handover/run-1.json");
        let evidence = std::fs::read(&handover).unwrap();
        for _ in 0..2 {
            if auth_stop {
                let broker_state = crate::worker_broker::BrokerState::default();
                let err = poll_or_reconcile::<()>(
                    |_| {
                        crate::error::note_auth_rejection("rejected".into());
                        super::auth_stop(&mut None)?;
                        unreachable!()
                    },
                    &mut queue,
                    &mut Some(&mut observer),
                    &config,
                    &dry,
                    false,
                    &worker,
                    &inspector,
                    now_unix(),
                    &broker_state,
                )
                .unwrap_err();
                assert!(crate::error::auth_rejection_reason(&err).is_some());
                assert!(!crate::error::auth_rejection_noted());
            } else {
                // The breaker and budget gates both enter this local-only pass.
                collect_runs(
                    &mut queue,
                    &mut Some(&mut observer),
                    &config,
                    &dry,
                    false,
                    &worker,
                    &inspector,
                    now_unix(),
                    true,
                    crate::live_gate::LiveGate::resolve(&config, &dry, false),
                )
                .unwrap();
            }
            assert!(gateway.maintenance_pool_calls().is_empty());
            assert_eq!(std::fs::read(&handover).unwrap(), evidence);
            assert_eq!(observer.spent_in_current_month(), (0, 0));
            drop(queue);
            queue = Queue::open(&store).unwrap();
            assert!(queue.find("foo").unwrap().needs_cancel_collection());
        }
        for _ in 0..2 {
            collect_finished_runs(
                &mut queue,
                &mut Some(&mut observer),
                &config,
                &dry,
                false,
                &worker,
                &inspector,
                now_unix(),
                crate::live_gate::LiveGate::resolve(&config, &dry, false),
            )
            .unwrap();
        }
        assert!(!gateway.maintenance_pool_calls().is_empty());
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
        assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
        assert!(!handover.exists());
        assert_eq!(
            read_muse_handover(&dir.join("handover/done/run-1.json")).state,
            "collected"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn cancellation_discovery_failure_resumes_capped_completion_after_restart() {
    capped_fallback(None);
}

#[test]
fn cancellation_routing_sync_failure_recovers_visible_and_lost_rename() {
    capped_fallback(Some(true));
    capped_fallback(Some(false));
}

fn capped_fallback(landed: Option<bool>) {
    use crate::atomic::FAIL_DIR_SYNC;
    let (dir, mut queue, dry, workdir, mut completion, verdict) = muse_valid_setup_factory_for(
        AgentBackend::External,
        "cancel-capped-poll",
        "completed",
        false,
    );
    let reported = crate::api_dto::RpmcrabMetricsDto {
        checks_run: 7,
        packages_parsed: 1,
        specfiles_parsed: 1,
        ..Default::default()
    };
    completion.rpmcrab_metrics = Some(reported.clone());
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let mut other = factory_entry();
    other.package = "unrelated".into();
    other.spawn_record = Some(SpawnRecord::new("other", "c2", "c2", dir.to_str().unwrap()));
    queue.add(other, DedupChecks::none(), &dry).unwrap();
    let unrelated = queue.find("unrelated").unwrap().clone();
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let handover = queue
        .find("foo")
        .unwrap()
        .spawn_record
        .as_ref()
        .unwrap()
        .handover_path
        .clone()
        .unwrap();
    let failure = std::cell::Cell::new(None::<&str>);
    let mut settings = ObserverSettings {
        action_unit_model: completion.model.clone().unwrap(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        settings.action_unit_model.clone(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
    let gateway = factory_gateway();
    let inspector = FakeInspector::new();
    let metrics = Metrics::new();
    inspector.state("c2", ContainerState::Running);
    let poll =
        |queue: &mut Queue, observer: &mut Observer, dry: &DryRun, cap, paused, report_only| {
            let config = Config {
                daily_sr_cap: Some(cap),
                kill_switch: paused,
                report_only,
                ..test_config()
            };
            let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", dry)
                .with_metrics(&metrics);
            if cap > 0
                && dry.live()
                && !paused
                && !report_only
                && queue.find("foo").unwrap().needs_cancel_collection()
            {
                let _timer = metrics.timer(STAGE_COLLECT);
                let result = collect_finished_runs(
                    queue,
                    &mut Some(observer),
                    &config,
                    dry,
                    false,
                    &worker,
                    &inspector,
                    now_unix(),
                    crate::live_gate::LiveGate::resolve(&config, dry, false),
                );
                if let Some(reason) = failure.get() {
                    assert!(result.unwrap_err().contains(reason));
                } else {
                    result.unwrap();
                }
                return;
            }
            let broker_state = crate::worker_broker::BrokerState::default();
            let err = poll_or_reconcile::<()>(
                |_| Err::<(), String>(MAINTAINED_PACKAGES_LOOKUP_FAILED.into()),
                queue,
                &mut Some(observer),
                &config,
                dry,
                false,
                &worker,
                &inspector,
                now_unix(),
                &broker_state,
            )
            .unwrap_err();
            if let Some(reason) = failure.get() {
                assert!(
                    err.starts_with(MAINTAINED_PACKAGES_LOOKUP_FAILED) && err.contains(reason),
                    "{err}"
                );
            } else {
                assert_eq!(err, MAINTAINED_PACKAGES_LOOKUP_FAILED);
            }
            assert_eq!(queue.find("unrelated").unwrap(), &unrelated);
        };
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let config = Config {
        daily_sr_cap: Some(0),
        report_only: false,
        ..test_config()
    };
    let report = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    )
    .unwrap();
    assert_eq!(report.cap_stopped, 1);
    poll(&mut queue, &mut observer, &dry, 0, false, false);
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    let capped = queue.find("foo").unwrap();
    assert_eq!(
        capped.cancellation.as_ref().unwrap().phase,
        crate::queue::CancelPhase::Completed
    );
    assert!(capped.spawn_record.is_some() && capped.pending_filing.is_none());
    assert!(
        capped.spawn_record.as_ref().is_some_and(|s| s.finished),
        "cap-stopped ReadyToFile park is proven finished"
    );
    let mut replaced = capped.clone();
    replaced.run_generation += 1;
    assert!(!replaced.needs_cancel_collection());
    replaced = capped.clone();
    replaced.spawn_record.as_mut().unwrap().run_id = "different".into();
    assert!(!replaced.needs_cancel_collection());
    poll(&mut queue, &mut observer, &dry, 0, false, false);
    poll(&mut queue, &mut observer, &dry, 1, true, false);
    poll(&mut queue, &mut observer, &dry, 1, false, true);
    poll(
        &mut queue,
        &mut observer,
        &DryRun::new(true),
        1,
        false,
        false,
    );
    assert!(queue.find("foo").unwrap().spawn_record.is_some());
    assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
    assert!(metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none());
    assert_eq!(metrics.rpmcrab_metrics(), None);
    assert_eq!(observer.spent_in_current_month().0, 0);
    if let Some(landed) = landed {
        let before = std::fs::read(&store).unwrap();
        failure.set(Some("sync failed"));
        for attempt in 0..2 {
            FAIL_DIR_SYNC.replace(Some(store.clone().into()));
            poll(&mut queue, &mut observer, &dry, 1, false, false);
            assert!(FAIL_DIR_SYNC.take().is_none());
            assert_eq!(observer.spent_in_current_month().0, 0);
            assert_eq!(
                read_muse_handover(std::path::Path::new(&handover)).state,
                "completed"
            );
            assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
            assert!(metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none());
            assert_eq!(metrics.rpmcrab_metrics(), None);
            assert!(
                Queue::open_read(&store)
                    .unwrap()
                    .find("foo")
                    .unwrap()
                    .pending_filing
                    .is_some()
            );
            drop(queue);
            if !landed && attempt == 1 {
                std::fs::write(&store, &before).unwrap();
            }
            queue = Queue::open(&store).unwrap();
        }
        if landed {
            let mut legacy =
                serde_json::to_value(queue.pending_collection.as_ref().unwrap()).unwrap();
            legacy.as_object_mut().unwrap().remove("pricing").unwrap();
            legacy
                .as_object_mut()
                .unwrap()
                .remove("rpmcrab_metrics")
                .unwrap();
            let prior: crate::queue::PendingCollection = serde_json::from_value(legacy).unwrap();
            assert!(prior.pricing.is_none());
            assert!(prior.rpmcrab_metrics.is_none());
            settings.action_unit_model = "replacement".into();
            settings.action_unit_estimate_input_tokens = 2_000_000;
            settings.action_unit_estimate_output_tokens = 100_000;
            settings.model_prices.clear();
            settings.model_prices.insert(
                "replacement".into(),
                ModelPrice {
                    input_per_million_micros: 9000,
                    output_per_million_micros: 9000,
                },
            );
        }
        observer = Observer::load(&settings, &store, &dry).unwrap();
        if landed {
            // An unreadable acknowledgement must not block a later cancellation.
            let original = std::fs::read(&handover).unwrap();
            std::fs::write(&handover, b"{").unwrap();
            failure.set(None);
            poll(&mut queue, &mut observer, &dry, 1, false, false);
            assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
            let rows = observer.snapshot().attribution_today;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].model, completion.model.as_deref().unwrap());
            assert_eq!(rows[0].cost_micros, 5500);
            let mut next = leap_entry();
            next.package = "next".into();
            next.spawn_record = Some(SpawnRecord::new(
                "next-run",
                "c3",
                "c3",
                dir.to_str().unwrap(),
            ));
            queue.add(next, DedupChecks::none(), &dry).unwrap();
            queue.set_status("next", "in_progress", &dry).unwrap();
            queue
                .lock_entry("next", "worker", now_unix(), &dry)
                .unwrap();
            let cancel = crate::queue::RunAction::Cancel;
            let body = queue.find("next").unwrap().run_request(cancel).unwrap();
            queue.save(&dry).unwrap();
            queue.request_run_action(cancel, &body, &dry).unwrap();
            inspector.state("c3", ContainerState::Running);
            for _ in 0..2 {
                poll(&mut queue, &mut observer, &dry, 1, false, false);
            }
            assert_eq!(&*inspector.killed.borrow(), &["c3"]);
            drop(queue);
            std::fs::write(&handover, original).unwrap();
            queue = Queue::open(&store).unwrap();
            observer = Observer::load(&settings, &store, &dry).unwrap();
            for _ in 0..2 {
                assert_eq!(queue.pending_marks.len(), 1);
                FAIL_DIR_SYNC.replace(Some(handover.clone().into()));
                poll(&mut queue, &mut observer, &dry, 1, false, false);
                assert!(FAIL_DIR_SYNC.take().is_none());
                let live = std::path::Path::new(&handover);
                let archived = live.parent().unwrap().join("done/run-1.json");
                let standing = if live.exists() { live } else { &archived };
                assert_eq!(read_muse_handover(standing).state, "collected");
                drop(queue);
                queue = Queue::open(&store).unwrap();
                assert_eq!(queue.pending_marks.len(), 1);
            }
        }
        failure.set(None);
    }
    poll(&mut queue, &mut observer, &dry, 1, false, false);
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    let routed = queue.find("foo").unwrap().clone();
    assert!(routed.spawn_record.is_none() && routed.pending_filing.is_some());
    poll(&mut queue, &mut observer, &dry, 1, false, false);
    assert_eq!(queue.find("foo").unwrap(), &routed);
    assert_eq!(
        metrics.stage(STAGE_COLLECT).unwrap().count,
        match landed {
            Some(true) => 11,
            Some(false) => 5,
            None => 3,
        }
    );
    assert!(!std::path::Path::new(&handover).exists());
    assert_eq!(
        read_muse_handover(
            &std::path::Path::new(&handover)
                .parent()
                .unwrap()
                .join("done/run-1.json")
        )
        .state,
        "collected"
    );
    assert_eq!(metrics.stage(STAGE_WORKER_RUN).unwrap().count, 1);
    assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
    assert_eq!(metrics.rpmcrab_metrics(), Some(reported));
    assert_eq!(observer.spent_in_current_month().0, 3_500_000);
    assert!(queue.pending_collection.is_none());
    assert!(queue.pending_marks.is_empty());
    assert!(queue.retire_charge.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn noted_poll_rejection_stops_dedup_but_reconciles_live_cancellation() {
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = leap_gateway();
    let (dir, mut queue, live, path) = muse_spawn_setup("cancel-partial-auth", 1000);
    request_cancel(&mut queue, &live);
    let config = Config {
        report_only: false,
        ..test_config()
    };
    for dry in [DryRun::new(true), live] {
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        let watcher = Watcher::new(&http, FactoryClient::new(&obs), None, &dry);
        let broker_state = crate::worker_broker::BrokerState::default();
        let err = poll_or_reconcile(
            |queue| {
                crate::error::note_auth_rejection("rejected".into());
                discover_updates(
                    &obs,
                    &FactoryClient::new(&obs),
                    &watcher,
                    &config,
                    queue,
                    Some(&["other".into()]),
                    &dry,
                    Sweep::Scheduled,
                    None,
                    None,
                    &[],
                )
            },
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &FakeInspector::new(),
            now_unix(),
            &broker_state,
        )
        .unwrap_err();
        assert!(crate::error::auth_rejection_reason(&err).is_some());
        assert!(!crate::error::auth_rejection_noted());
        assert_eq!(path.exists(), !dry.live());
        assert_eq!(
            Queue::open_read(queue.path())
                .unwrap()
                .find("foo")
                .unwrap()
                .cancelled(),
            dry.live()
        );
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn poll_failure_after_safe_flip_skips_cancellation_collection() {
    // Discovery flips the shared gate to report-only and
    // then fails: the cancellation fallback rechecks the
    // gate and stands down instead of reaching
    // `cancellation::inspect` under the live snapshot
    // `poll_or_reconcile` computed before discovery.
    let gateway = leap_gateway();
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-poll-flip", 1000);
    request_cancel(&mut queue, &dry);
    let before = queue.find("foo").unwrap().clone();
    let config = Config {
        report_only: false,
        kill_switch: false,
        ..test_config()
    };
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let broker_state = std::sync::Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let flip = std::sync::Arc::clone(&broker_state);
    let err = poll_or_reconcile::<()>(
        |_| {
            flip.tighten_gate(crate::live_gate::LiveGate::ReportOnly);
            Err("discovery failed".to_string())
        },
        &mut queue,
        &mut None,
        &config,
        &dry,
        false,
        &worker,
        &FakeInspector::new(),
        now_unix(),
        &broker_state,
    )
    .unwrap_err();
    assert_eq!(err, "discovery failed");
    assert!(path.exists(), "handover not revoked under the brake");
    assert_eq!(queue.find("foo").unwrap(), &before);
    assert!(
        Queue::open_read(queue.path())
            .unwrap()
            .find("foo")
            .unwrap()
            .needs_cancel_collection(),
        "cancellation stands for the drain path"
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_survives_open_sr_auth_failure_after_successful_poll() {
    let http = super::discovery_tests::recovery_http(true);
    let obs = crate::test_support::test_obs_client(&http);
    let gateway = leap_gateway();
    let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-open-sr-auth", 1000);
    request_cancel(&mut queue, &dry);
    let before = queue.find("foo").unwrap().clone();
    let metrics = Metrics::new();
    let inspector = FakeInspector::new();
    let poll = |queue: &mut Queue, dry: &DryRun, kill_switch, report_only| {
        let config = Config {
            packages: vec!["bbb".into()],
            kill_switch,
            report_only,
            ..test_config()
        };
        let worker =
            Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", dry).with_metrics(&metrics);
        let watcher = Watcher::new(&http, FactoryClient::new(&obs), None, dry);
        let broker_state = crate::worker_broker::BrokerState::default();
        let err = poll_or_reconcile(
            |queue| {
                discover_updates(
                    &obs,
                    &FactoryClient::new(&obs),
                    &watcher,
                    &config,
                    queue,
                    None,
                    dry,
                    Sweep::Scheduled,
                    None,
                    None,
                    &[],
                )
            },
            queue,
            &mut None,
            &config,
            dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            &broker_state,
        )
        .expect_err("auth rejection must propagate");
        assert!(crate::error::auth_rejection_reason(&err).is_some(), "{err}");
        assert!(queue.find("bbb").is_none());
    };
    poll(&mut queue, &dry, true, false);
    poll(&mut queue, &dry, false, true);
    poll(&mut queue, &DryRun::new(true), false, false);
    assert_eq!(queue.find("foo").unwrap(), &before);
    assert!(path.exists() && metrics.stage(STAGE_COLLECT).is_none());
    poll(&mut queue, &dry, false, false);
    let disk = Queue::open_read(queue.path()).unwrap();
    assert_eq!(disk.find("foo").unwrap().status, "cancelled");
    assert!(!path.exists() && !path.with_extension("cancelled").exists());
    assert_eq!(metrics.stage(STAGE_COLLECT).unwrap().count, 1);
    assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
    assert!(metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_survives_repeated_discovery_failures_and_respects_pause() {
    use crate::queue::CancelPhase;
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let factory = FactoryClient::new(&obs);
    let gateway = leap_gateway();
    for broad in [false, true] {
        let (dir, mut queue, dry, path) = muse_spawn_setup("cancel-poll", 1000);
        let mut other = leap_entry();
        other.package = "unrelated".into();
        other.spawn_record = Some(SpawnRecord::new("other", "c2", "c2", dir.to_str().unwrap()));
        queue.add(other, DedupChecks::none(), &dry).unwrap();
        let unrelated = queue.find("unrelated").unwrap().clone();
        let claimed = path.with_extension("claimed.json");
        std::fs::rename(&path, &claimed).unwrap();
        request_cancel(&mut queue, &dry);
        let before = queue.find("foo").unwrap().clone();
        let start = before.cancellation.as_ref().unwrap().requested_at;
        let inspector = FakeInspector::new();
        let poll = |queue: &mut Queue, dry: &DryRun, paused, report_only, now| {
            let config = Config {
                watch_all_packages: broad,
                kill_switch: paused,
                report_only,
                ..test_config()
            };
            let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", dry);
            let watcher = Watcher::new(&http, FactoryClient::new(&obs), None, dry);
            let broker_state = crate::worker_broker::BrokerState::default();
            let err = poll_or_reconcile(
                |queue| {
                    discover_updates(
                        &obs,
                        &factory,
                        &watcher,
                        &config,
                        queue,
                        None,
                        dry,
                        Sweep::Scheduled,
                        None,
                        None,
                        &[],
                    )
                },
                queue,
                &mut None,
                &config,
                dry,
                false,
                &worker,
                &inspector,
                now,
                &broker_state,
            )
            .expect_err("discovery error must propagate");
            if broad {
                assert!(err.starts_with("cannot list Factory packages:"), "{err}");
            } else {
                assert_eq!(err, MAINTAINED_PACKAGES_LOOKUP_FAILED);
            }
        };
        poll(&mut queue, &dry, true, false, start);
        poll(&mut queue, &dry, false, true, start);
        poll(&mut queue, &DryRun::new(true), false, false, start);
        assert_eq!(queue.find("foo").unwrap(), &before);
        assert_eq!(read_muse_handover(&claimed).state, "requested");
        poll(&mut queue, &dry, false, false, start);
        assert_eq!(read_muse_handover(&claimed).state, "revoked");
        let overdue = start + test_config().agent.unwrap().max_run_secs + 1;
        poll(&mut queue, &dry, false, false, overdue);
        let parked = Queue::open_read(queue.path()).unwrap();
        let entry = parked.find("foo").unwrap();
        assert_eq!(
            entry.cancellation.as_ref().unwrap().phase,
            CancelPhase::NeedsReview
        );
        assert!(entry.spawn_record.is_some() && entry.lock.is_some());
        let mut file = read_muse_handover(&claimed);
        file.state = "failed".into();
        std::fs::write(&claimed, serde_json::to_vec(&file).unwrap()).unwrap();
        poll(&mut queue, &dry, false, false, overdue + 1);
        assert_eq!(
            Queue::open_read(queue.path())
                .unwrap()
                .find("foo")
                .unwrap()
                .status,
            "cancelled"
        );
        assert_eq!(queue.find("unrelated").unwrap(), &unrelated);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn cancellation_signal_requires_durable_kill_checkpoints() {
    use crate::atomic::FAIL_DIR_SYNC;
    use crate::queue::KillProgress;
    struct FailAfterKill<'a>(&'a FakeInspector, &'a str);
    impl ContainerInspector for FailAfterKill<'_> {
        fn inspect(&self, id: &str) -> Result<ContainerState, String> {
            self.0.inspect(id)
        }
        fn kill(&self, id: &str) -> Result<(), String> {
            self.0.kill(id)?;
            FAIL_DIR_SYNC.replace(Some(self.1.into()));
            Ok(())
        }
    }
    let (dir, mut queue, dry, _) = crashed_setup("cancel-checkpoint-sync");
    request_cancel(&mut queue, &dry);
    let store = queue.path().to_owned();
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let worker = FailAfterKill(&inspector, &store);
    for (kill, count) in [
        (KillProgress::Attempting, 0),
        (KillProgress::Attempting, 0),
        (KillProgress::Accepted, 1),
    ] {
        if count == 0 {
            FAIL_DIR_SYNC.replace(Some(store.clone().into()));
        }
        let entry = queue.find("foo").unwrap().clone();
        let result = cancellation::inspect(
            &mut queue,
            &entry,
            entry.spawn_record.as_ref().unwrap(),
            &worker,
            &dry,
            false,
            None,
        );
        assert_eq!(inspector.killed.borrow().len(), count);
        assert!(result.is_err() && FAIL_DIR_SYNC.take().is_none());
        let disk = Queue::open_read(&store).unwrap();
        assert_eq!(
            disk.find("foo")
                .unwrap()
                .cancellation
                .as_ref()
                .unwrap()
                .kill,
            kill
        );
        assert_eq!(queue.entries(), disk.entries());
        drop(queue);
        queue = Queue::open(&store).unwrap();
    }
    inspector.state("c1", ContainerState::Gone);
    FAIL_DIR_SYNC.replace(Some(store.clone().into()));
    let entry = queue.find("foo").unwrap().clone();
    assert!(
        cancellation::inspect(
            &mut queue,
            &entry,
            entry.spawn_record.as_ref().unwrap(),
            &worker,
            &dry,
            false,
            None
        )
        .is_err()
    );
    assert!(queue.find("foo").unwrap().cancelling());
    collect_cancel_at(&mut queue, &dry, &inspector, now_unix());
    assert_eq!(queue.find("foo").unwrap().status, "cancelled");
    assert_eq!(inspector.killed.borrow().len(), 1);
    let _ = std::fs::remove_dir_all(dir);
}

struct InterruptedKill<'a>(&'a FakeInspector, &'a str);
impl ContainerInspector for InterruptedKill<'_> {
    fn inspect(&self, id: &str) -> Result<ContainerState, String> {
        self.0.inspect(id)
    }
    fn kill(&self, id: &str) -> Result<(), String> {
        let mut disk = Queue::open_read(self.1).unwrap();
        assert_eq!(
            disk.find("foo")
                .unwrap()
                .cancellation
                .as_ref()
                .unwrap()
                .kill,
            crate::queue::KillProgress::Attempting
        );
        self.0.kill(id)?;
        // Invalidate the acknowledgement save after the signal.
        let dry = DryRun::new(false);
        disk.heartbeat_entry_for(
            "foo",
            "",
            None,
            HandoffProgress::default(),
            now_unix() + 60,
            &dry,
        )
        .unwrap();
        assert_eq!(
            disk.save_if_unmodified(&dry).unwrap(),
            crate::queue::GuardedSave::Written
        );
        Ok(())
    }
}
#[test]
fn cancellation_escalates_accepted_term_to_force_kill_when_overdue() {
    use crate::queue::CancelPhase;
    let (dir, mut queue, dry, _) = crashed_setup("cancel-force-kill");
    request_cancel(&mut queue, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let entry = queue.find("foo").unwrap().clone();
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert_eq!(inspector.killed.borrow().len(), 1);
    // Not overdue: no escalation yet.
    let entry = queue.find("foo").unwrap().clone();
    cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    assert_eq!(inspector.killed.borrow().len(), 1);
    // Overdue and still running after the accepted TERM: force.
    let entry = queue.find("foo").unwrap().clone();
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        true,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert_eq!(inspector.killed.borrow().len(), 2);
    // Still running after the accepted force kill: no repeat.
    let entry = queue.find("foo").unwrap().clone();
    cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        true,
        None,
    )
    .unwrap();
    assert_eq!(inspector.killed.borrow().len(), 2);
    inspector.state("c1", ContainerState::Exited { exit_code: 137 });
    let entry = queue.find("foo").unwrap().clone();
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        true,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Cancelled);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_inspect_refuses_each_guard_leg_alone() {
    use crate::queue::CancelPhase;
    let (dir, mut queue, dry, _workdir) = crashed_setup("cancel-guard-legs");
    request_cancel(&mut queue, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let entry = queue.find("foo").unwrap().clone();
    let spawn = entry.spawn_record.clone().unwrap();

    // Dry-run alone refuses: no kill is sent.
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        &spawn,
        &inspector,
        &DryRun::new(true),
        false,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert!(inspector.killed.borrow().is_empty());

    // No live cancel request alone refuses.
    let mut no_request = entry.clone();
    no_request.lock = None;
    let phase = cancellation::inspect(
        &mut queue,
        &no_request,
        &spawn,
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert!(inspector.killed.borrow().is_empty());

    // A spawn run id the cancellation does not name refuses.
    let mut other_spawn = spawn.clone();
    other_spawn.run_id = "run-2".to_string();
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        &other_spawn,
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert!(inspector.killed.borrow().is_empty());

    // A generation the cancellation does not name refuses.
    let mut other_generation = entry.clone();
    other_generation.run_generation += 1;
    let phase = cancellation::inspect(
        &mut queue,
        &other_generation,
        &spawn,
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert!(inspector.killed.borrow().is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_force_attempt_is_checkpointed_before_the_signal() {
    use crate::queue::{CancelPhase, KillProgress};
    let (dir, mut queue, dry, _workdir) = crashed_setup("cancel-force-checkpoint");
    request_cancel(&mut queue, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let entry = queue.find("foo").unwrap().clone();
    cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    // Overdue, and the force signal itself fails: the attempt
    // checkpoint stands, so a restart does not re-decide from
    // the accepted TERM alone.
    inspector.fail_kill("force refused");
    let entry = queue.find("foo").unwrap().clone();
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        true,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    assert_eq!(inspector.forced.borrow().len(), 1);
    assert_eq!(
        queue
            .find("foo")
            .unwrap()
            .cancellation
            .as_ref()
            .unwrap()
            .kill,
        KillProgress::ForceAttempting
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_invalid_completion_is_not_completed() {
    use crate::queue::{CancelPhase, KillProgress};
    let (dir, mut queue, dry, workdir) = crashed_setup("cancel-invalid-completion");
    request_cancel(&mut queue, &dry);
    let entry = queue.find("foo").unwrap().clone();
    queue
        .save_kill_progress(&entry, KillProgress::Accepted, &dry)
        .unwrap();
    // A parseable completion naming another run does not
    // attest this run, however cleanly the container died.
    let completion = CompletionFile {
        run_id: "run-2".to_string(),
        package: "foo".into(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "a".repeat(64),
        identity: Default::default(),
        branch_project: "home:me:branches:foo".into(),
        pending_filing: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec![],
        verdict: None,
    };
    write_completion(&workdir, &completion);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 137 });
    let entry = queue.find("foo").unwrap().clone();
    let phase = cancellation::inspect(
        &mut queue,
        &entry,
        entry.spawn_record.as_ref().unwrap(),
        &inspector,
        &dry,
        false,
        None,
    )
    .unwrap();
    assert_eq!(phase, CancelPhase::Uncertain);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_handover_match_and_receipt_retire_need_every_identity_leg() {
    let dir = test_dir("cancel-receipt-legs");
    let handover_dir = dir.join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let path = write_muse_handover(&handover_dir, "run-1");
    let handover = read_muse_handover(&path);

    // The entry instance must be the alias (or empty): a
    // different instance never matches, and the alias itself
    // does.
    let mut entry = leap_entry();
    entry.instance = "default".to_string();
    let spawn = SpawnRecord::new_muse("run-1", &path.to_string_lossy(), "/tmp/run-1");
    let mut matching = handover.clone();
    matching.heartbeat.instance = "default".to_string();
    assert!(cancellation::matches_handover(
        &entry, &spawn, "default", &matching
    ));
    entry.instance = "other".to_string();
    matching.heartbeat.instance = "other".to_string();
    assert!(!cancellation::matches_handover(
        &entry, &spawn, "default", &matching
    ));

    // Receipt retirement needs every identity leg: each
    // single-field mismatch leaves the receipt standing.
    let receipt_path = handover_dir.join("run-1.cancelled");
    let write_receipt = |file: &HandoverFile| {
        std::fs::write(&receipt_path, serde_json::to_string(file).unwrap()).unwrap();
    };
    let base = crate::queue::PendingReceipt {
        path: path.to_string_lossy().into_owned(),
        run_id: "run-1".to_string(),
        backend: AgentBackend::Muse,
        package: "foo".to_string(),
        instance: String::new(),
        alias: "default".to_string(),
    };
    let mismatches: Vec<crate::queue::PendingReceipt> = vec![
        crate::queue::PendingReceipt {
            backend: AgentBackend::Opencode,
            ..base.clone()
        },
        crate::queue::PendingReceipt {
            package: "bar".to_string(),
            ..base.clone()
        },
        crate::queue::PendingReceipt {
            alias: "other".to_string(),
            ..base.clone()
        },
        crate::queue::PendingReceipt {
            instance: "other".to_string(),
            ..base.clone()
        },
    ];
    for receipt in &mismatches {
        write_receipt(&handover);
        assert!(
            !cancellation::retire_receipt(receipt),
            "mismatched receipt retired: {receipt:?}"
        );
        assert!(receipt_path.exists());
    }
    // The heartbeat legs: a receipt whose package or instance
    // the heartbeat does not echo stands.
    let mut heartbeat_off = handover.clone();
    heartbeat_off.heartbeat.package = "bar".to_string();
    write_receipt(&heartbeat_off);
    assert!(!cancellation::retire_receipt(&base));
    assert!(receipt_path.exists());
    // Every leg matching retires it.
    write_receipt(&handover);
    assert!(cancellation::retire_receipt(&base));
    assert!(!receipt_path.exists());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn cancellation_restart_distinguishes_kill_attempt_from_acknowledgement() {
    use crate::queue::CancelPhase;
    for acknowledged in [false, true] {
        let (dir, mut queue, dry, _) = crashed_setup("cancel-kill-restart");
        request_cancel(&mut queue, &dry);
        let store = queue.path().to_owned();
        let entry = queue.find("foo").unwrap().clone();
        let inspector = FakeInspector::new();
        inspector.state("c1", ContainerState::Running);
        if acknowledged {
            let phase = cancellation::inspect(
                &mut queue,
                &entry,
                entry.spawn_record.as_ref().unwrap(),
                &inspector,
                &dry,
                false,
                None,
            )
            .unwrap();
            assert_eq!(phase, CancelPhase::Uncertain);
        } else {
            assert!(
                cancellation::inspect(
                    &mut queue,
                    &entry,
                    entry.spawn_record.as_ref().unwrap(),
                    &InterruptedKill(&inspector, &store),
                    &dry,
                    false,
                    None,
                )
                .is_err()
            );
        }
        drop(queue);
        let mut queue = Queue::open(&store).unwrap();
        for exit_code in [0, 143] {
            inspector.state("c1", ContainerState::Exited { exit_code });
            collect_cancel_at(&mut queue, &dry, &inspector, now_unix());
            let entry = queue.find("foo").unwrap();
            assert!(entry.cancelling() && entry.spawn_record.is_some() && entry.lock.is_some());
        }
        inspector.state("c1", ContainerState::Exited { exit_code: 137 });
        let gateway = leap_gateway();
        let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
        collect_finished_runs(
            &mut queue,
            &mut None,
            &test_config(),
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap();
        let entry = queue.find("foo").unwrap();
        assert_eq!(inspector.killed.borrow().len(), 1);
        assert_eq!(
            entry.cancellation.as_ref().unwrap().phase,
            if acknowledged {
                CancelPhase::Cancelled
            } else {
                CancelPhase::Uncertain
            }
        );
        assert_eq!(entry.spawn_record.is_some(), !acknowledged);
        assert_eq!(entry.lock.is_some(), !acknowledged);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn cancellation_kill_error_stays_on_one_line() {
    let output = crate::test_support::run_child_test(
        "pipeline::tests::cancellation_kill_failure_then_gone_is_ambiguous",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr
            .lines()
            .any(|l| l.contains("kill failed") && l.contains("second line")),
        "{stderr}"
    );
}

#[test]
fn cancellation_kill_failure_then_gone_is_ambiguous() {
    let (dir, mut queue, dry, _) = crashed_setup("cancel-kill");
    request_cancel(&mut queue, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    inspector.fail_kill("unavailable\r\nsecond line");
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let collect = |q: &mut Queue, mode: &DryRun| {
        collect_finished_runs(
            q,
            &mut None,
            &test_config(),
            mode,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), mode, false),
        )
        .unwrap();
    };
    collect(&mut queue, &DryRun::new(true));
    assert!(inspector.killed.borrow().is_empty());
    collect(&mut queue, &dry);
    reclaim_for_cycle(&mut queue, now_unix(), &dry, &inspector, &|_| {
        MUSE_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(inspector.killed.borrow().len(), 1);
    assert!(queue.find("foo").unwrap().cancelling());
    inspector.state("c1", ContainerState::Gone);
    collect(&mut queue, &dry);
    assert!(queue.find("foo").unwrap().cancelling());
    let overdue = now_unix() + test_config().agent.unwrap().max_run_secs + 1;
    collect_cancel_at(&mut queue, &dry, &inspector, overdue);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.spawn_record.is_none() && entry.lock.is_none());
    assert!(
        entry
            .run_request(crate::queue::RunAction::Retry(1))
            .is_none()
    );
    let _ = std::fs::remove_dir_all(dir);
}

pub(crate) fn completed_cancel_fixture() -> (std::path::PathBuf, Queue) {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("blocked-cycle", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    request_cancel(&mut queue, &dry);
    let entry = queue.find("foo").unwrap().clone();
    queue
        .reconcile_cancel(
            &entry,
            crate::queue::CancelPhase::Completed,
            now_unix(),
            &dry,
        )
        .unwrap();
    queue.save(&dry).unwrap();
    (dir, queue)
}

pub(crate) fn muse_collect(
    queue: &mut Queue,
    dry: &DryRun,
    observer: &mut Option<&mut Observer>,
) -> DispatchReport {
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", dry);
    let inspector = FakeInspector::new();
    collect_finished_runs(
        queue,
        observer,
        &test_config(),
        dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), dry, false),
    )
    .unwrap()
}

fn muse_collect_at(
    queue: &mut Queue,
    dry: &DryRun,
    observer: &mut Option<&mut Observer>,
    now: u64,
) -> DispatchReport {
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", dry);
    let inspector = FakeInspector::new();
    collect_finished_runs(
        queue,
        observer,
        &test_config(),
        dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), dry, false),
    )
    .unwrap()
}

fn muse_collect_with_metrics(
    queue: &mut Queue,
    dry: &DryRun,
    observer: &mut Option<&mut Observer>,
    metrics: &Metrics,
) -> DispatchReport {
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", dry).with_metrics(metrics);
    let inspector = FakeInspector::new();
    collect_finished_runs(
        queue,
        observer,
        &test_config(),
        dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), dry, false),
    )
    .unwrap()
}

#[test]
fn convert_handover_completion_matches_the_backend_explicitly() {
    // The metering conversion is per backend, not a
    // catch-all: Muse forces tokens and model null, external
    // keeps the metered values for the spend commit, and any
    // other backend fails closed instead of silently
    // inheriting the Muse conversion and dropping real
    // metering.
    let (dir, _queue, _dry, _workdir, completion, verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "convert-backend",
        "completed",
        false,
    );
    let metered = convert_handover_completion(&completion, verdict.clone(), AgentBackend::External)
        .expect("external converts");
    assert_eq!(metered.tokens_input, Some(1_000_000));
    assert_eq!(metered.model.as_deref(), Some("anthropic/claude-opus-4-1"));
    let muse = convert_handover_completion(&completion, verdict.clone(), AgentBackend::Muse)
        .expect("muse converts");
    assert_eq!(muse.tokens_input, None);
    assert_eq!(muse.tokens_cache_read, None);
    assert_eq!(muse.tokens_cache_write, None);
    assert_eq!(muse.tokens_out, None);
    assert_eq!(muse.model, None);
    assert!(
        convert_handover_completion(&completion, verdict.clone(), AgentBackend::Opencode).is_err()
    );
    assert!(convert_handover_completion(&completion, verdict, AgentBackend::Auto).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_stale_muse_run_names_the_muse_worker() {
    // A stale Muse run with no completion takes the crash
    // path with the Muse wording: the crash reason is the
    // handoff fingerprint, so the backend name in it is the
    // label that keeps a Muse retry distinct from an
    // external one. The helper's stale lock sits at the
    // reclaim boundary, so the crash escalates (its time
    // remainder is spent) instead of parking stuck — the
    // label is the assertion, like
    // `collect_muse_still_running_stale_crashes`.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup_for(AgentBackend::Muse, "stale-muse-worker", "requested", true);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    let handoff = stored
        .handoff
        .as_ref()
        .expect("escalated carries a handoff");
    assert_eq!(
        handoff.unknown,
        "Muse worker still running: stale (no progress for the worker limit)"
    );
    assert_eq!(handoff.attempt, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_stale_external_run_names_the_external_worker_and_repeats_with_the_same_fingerprint() {
    // A stale external run takes the crash path with its own
    // backend name, never the Muse wording — and the
    // fingerprint is the same on the next run, so the
    // per-fingerprint respawn cap can trip instead of
    // re-parking the entry stuck forever. The helper's stale
    // lock sits at the reclaim boundary (its crash would
    // escalate, time remainder spent), so the lock is
    // re-taken stale-but-in-window: no progress for the
    // worker limit, with time left in the item's hour.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "stale-external-worker",
        "requested",
        true,
    );
    queue.unlock_entry("foo", &dry).expect("unlock stale lock");
    queue
        .lock_entry("foo", "worker", now_unix() - 2000, &dry)
        .expect("lock entry stale but in-window");
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    let handoff = stored.handoff.as_ref().expect("stuck carries a handoff");
    assert_eq!(
        handoff.unknown,
        "external worker still running: stale (no progress for the worker limit)"
    );
    assert_eq!(handoff.attempt, 1);
    let fingerprint = handoff.fingerprint.clone();
    // A fresh run with the same stale shape repeats the
    // fingerprint: attempt 2, past the respawn cap of 1,
    // so the repeat escalates instead of parking stuck again.
    let handover_dir = dir.join("handover");
    let workdir2 = handover_dir.join("work").join("run-2");
    std::fs::create_dir_all(&workdir2).unwrap();
    let handover_path2 = handover_dir.join("run-2.json");
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(handover_dir.join("run-1.json")).unwrap())
            .unwrap();
    value["run_id"] = serde_json::Value::String("run-2".to_string());
    value["workdir"] = serde_json::Value::String(workdir2.to_str().unwrap().to_string());
    value["completion_path"] = serde_json::Value::String(
        workdir2
            .join("completion.json")
            .to_str()
            .unwrap()
            .to_string(),
    );
    value["verdict_path"] =
        serde_json::Value::String(workdir2.join("verdict.json").to_str().unwrap().to_string());
    value["log_path"] =
        serde_json::Value::String(workdir2.join("agent-log.txt").to_str().unwrap().to_string());
    std::fs::write(&handover_path2, serde_json::to_string(&value).unwrap()).unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_external(
                "run-2",
                handover_path2.to_str().unwrap(),
                workdir2.to_str().unwrap(),
            ),
            &dry,
        )
        .expect("record second handover spawn");
    queue
        .lock_entry("foo", "worker", now_unix() - 3600, &dry)
        .expect("lock entry stale again");
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    let second = stored.handoff.as_ref().unwrap();
    assert_eq!(second.fingerprint, fingerprint);
    assert_eq!(second.attempt, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_completed_valid_files() {
    struct InspectNext<'a> {
        state: &'a crate::api::ApiState,
        called: std::cell::Cell<bool>,
    }
    impl ContainerInspector for InspectNext<'_> {
        fn inspect(&self, container: &str) -> Result<ContainerState, String> {
            assert_eq!(container, "container-2");
            self.called.set(true);
            let during = self.state.read_published().unwrap();
            let first = during
                .snapshot
                .entries
                .iter()
                .find(|e| e.package == "foo")
                .unwrap();
            assert!(first.spawn_record.is_none());
            assert!(first.pending_filing.is_some());
            Err("second container unavailable".into())
        }

        fn kill(&self, _: &str) -> Result<(), String> {
            unreachable!()
        }
        fn arm_workdir_watchdog(
            &self,
            _workdir: &std::path::Path,
            _container_id: &str,
            _container_name: &str,
        ) -> Result<bool, String> {
            Ok(true)
        }
    }
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-valid", "completed", false);
    let mut second = leap_entry();
    second.package = "bar".into();
    queue.add(second, DedupChecks::none(), &dry).unwrap();
    queue
        .record_spawn_for(
            "bar",
            "",
            SpawnRecord::new("run-2", "container-2", "worker-2", "/unused"),
            &dry,
        )
        .unwrap();
    queue.lock_entry("bar", "worker", now_unix(), &dry).unwrap();
    let state = crate::api::watch_test_cycle(queue, &dir.join("queue.json"));
    let mut queue = state.queue.lock().unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let gateway = leap_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = InspectNext {
        state: &state,
        called: std::cell::Cell::new(false),
    };
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(inspector.called.get());
    assert!(queue.find("bar").unwrap().spawn_record.is_some());
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.pending_filing.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_external_completed_valid_files_and_keeps_metered_spend() {
    // The external round-trip: a handover spawn with the
    // configured grader, a completion carrying metered usage,
    // and a sidecar from that grader — collect files the
    // pending filing and commits the metered spend, like the
    // opencode path. If the conversion nulled the tokens,
    // the ledger would hold nothing.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup_for(AgentBackend::External, "external-valid", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let report = muse_collect(&mut queue, &dry, &mut Some(&mut observer));
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.pending_filing.is_some());
    // Ledger input folds cache reads and writes into the
    // input count: 1M uncached + 2M cached + 0 written.
    assert_eq!(observer.spent_in_current_month().0, 3_500_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_external_unbound_grader_escalates() {
    // The sidecar names the Muse delegate instead of the
    // configured review agent: the binding fails and the run
    // escalates without a verdict.
    let (dir, mut queue, dry, workdir, completion, _verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "external-unbound",
        "completed",
        false,
    );
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &muse_go_verdict(&completion.gate_stamp_tree));
    let mut observer = Observer::initialize(&metered_settings(), queue.path(), &dry).unwrap();
    let report = muse_collect(&mut queue, &dry, &mut Some(&mut observer));
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    // An Escalated outcome with a handoff routes through the
    // fix loop, like the NO-GO: stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "collect");
    assert_eq!(
        handoff.unknown,
        "verdict grader is not the expected grader for this run"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_completed_invalid_crashes() {
    let (dir, mut queue, dry, workdir, mut completion, verdict) =
        muse_valid_setup("muse-invalid", "completed", false);
    // Tamper with the run id: the completion no longer
    // belongs to this spawn.
    completion.run_id = "run-2".to_string();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert!(
        handoff.unknown.contains("completion file invalid"),
        "unexpected unknown: {}",
        handoff.unknown
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_no_go_escalates_with_ocr_review() {
    let (dir, mut queue, dry, workdir, completion, _) =
        muse_valid_setup("muse-nogo", "completed", false);
    // Swap the GO verdict for a NO-GO on the same tree: the
    // run finished and graded, but the verdict refuses it.
    let verdict = OcrVerdict::no_go(
        completion.gate_stamp_tree.clone(),
        "muse-ocr-delegate:run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 3,
            evidence: "the spec still says 1.9".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    // The NO-GO parks for the fix loop: the entry stays
    // pending with the verdict as its handoff unknown, and
    // the routing counts it as stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "ocr-review");
    assert_eq!(
        handoff.fingerprint,
        format!("ocr-review:{}", completion.gate_stamp_tree)
    );
    assert_eq!(handoff.unknown, completion.gate_stamp_tree);
    assert!(
        handoff.evidence.contains("foo.spec:3"),
        "unexpected evidence: {}",
        handoff.evidence
    );
    assert!(queue.llm_outage_packages().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_still_running_fresh_leaves_parked() {
    // No completion file yet (the absent read parks, it does
    // not escalate) and a fresh lock: the run is still
    // working.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("muse-fresh", "working", false);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_still_running_stale_crashes() {
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("muse-stale", "working", true);
    let report = muse_collect(&mut queue, &dry, &mut None);
    // A stale lock's time remainder is spent, so the crash
    // routes to escalate, not park: a re-spawn would have no
    // time left in its window (see route_handoff's rule).
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.handoff.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_unattested_sidecar_parks() {
    // Both files present, but the watcher has not marked the
    // pair complete: the sidecar is not trusted for filing
    // yet — it parks until the watcher attests.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-unattested", "working", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_mismatched_run_grader_escalates() {
    // The handover file names another run's delegate and the
    // sidecar is that delegate's verdict: the generic
    // comparison would have filed on it. The Muse binding is
    // the run-derived delegate, so the merge escalates.
    let (dir, mut queue, dry, workdir, completion, _) =
        muse_valid_setup("muse-mismatched-run", "completed", false);
    rewrite_handover_grader(&dir, "muse-ocr-delegate:other-run");
    let verdict = OcrVerdict::go(
        completion.gate_stamp_tree.clone(),
        "muse-ocr-delegate:other-run".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    // An Escalated outcome with a handoff routes through the
    // fix loop, like the NO-GO: stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "collect");
    assert_eq!(
        handoff.unknown,
        "verdict grader is not the OCR delegate for this run"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_external_mismatched_run_grader_escalates() {
    // The handover file names another run's grader and the
    // sidecar is that run's verdict: the generic comparison
    // would have filed on it. The file's grader must name
    // the dispatched run, so the merge escalates.
    let (dir, mut queue, dry, workdir, completion, _) = muse_valid_setup_for(
        AgentBackend::External,
        "external-mismatched-run",
        "completed",
        false,
    );
    rewrite_handover_grader(&dir, "skill-changes-review:other-run");
    let verdict = OcrVerdict::go(
        completion.gate_stamp_tree.clone(),
        "skill-changes-review:other-run".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let mut observer = Observer::initialize(&metered_settings(), queue.path(), &dry).unwrap();
    let report = muse_collect(&mut queue, &dry, &mut Some(&mut observer));
    // An Escalated outcome with a handoff routes through the
    // fix loop, like the NO-GO: stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "collect");
    assert_eq!(
        handoff.unknown,
        "handover file names a grader for another run"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_merge_escalation_without_completion_records_spawn_to_collect_once() {
    // Metered usage alone does not attest a worker-run duration.
    let (dir, mut queue, dry, workdir, completion, verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "external-no-grader-metrics",
        "completed",
        false,
    );
    rewrite_handover_grader(&dir, "");
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let metrics = Metrics::new();
    let mut observer = Observer::initialize(&metered_settings(), queue.path(), &dry).unwrap();
    let report = muse_collect_with_metrics(&mut queue, &dry, &mut Some(&mut observer), &metrics);
    // An Escalated outcome with a handoff routes through the
    // fix loop, like the NO-GO: stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "collect");
    assert_eq!(
        handoff.unknown,
        "handover file carries no expected grader for the external run"
    );
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a merge escalation has no completion to time"
    );
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the merge-escalation path");
    assert_eq!(dwell.count, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_unbound_grader_escalates() {
    let (dir, mut queue, dry, workdir, completion, _) =
        muse_valid_setup("muse-grader", "completed", false);
    let verdict = OcrVerdict::go(
        completion.gate_stamp_tree.clone(),
        "ocr-run-1".to_string(),
        None,
        "2026-12-13T08:00:00Z".to_string(),
    )
    .unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    // An Escalated outcome with a handoff routes through the
    // fix loop, like the NO-GO: stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "collect");
    assert_eq!(
        handoff.unknown,
        "verdict grader is not the OCR delegate for this run"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_failed_handover_crashes() {
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("muse-failed", "failed", false);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert!(
        handoff.unknown.contains("handover state is failed"),
        "unexpected unknown: {}",
        handoff.unknown
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_crash_records_spawn_to_collect_once_without_worker_run() {
    // The crash path clears the spawn without a completion:
    // the dwell still records once from the spawn record,
    // and no worker run records — there are no completion
    // timestamps to measure.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("muse-failed-metrics", "failed", false);
    let metrics = Metrics::new();
    let report = muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a crash has no completion to time"
    );
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the crash path");
    assert_eq!(dwell.count, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_revoked_leaves_parked() {
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("muse-revoked", "revoked", false);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_revoked_unattested_sidecar_parks() {
    // A revoked handover whose run finished anyway: the
    // completion is present but the watcher never marked the
    // pair `completed`, so the verdict sidecar is unattested
    // — even a perfectly formed delegate GO must not file.
    // The run parks without a heartbeat instead of
    // escalating: reclaim and content-silence escalation
    // leave only attested-finished runs for collect, so the
    // next reclaim cycle parks the entry with its spawn
    // record for the attestation to come — the entry is not
    // pinned forever, the collect path stays open.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-revoked-finished", "revoked", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    // The handover stays revoked: no collect mark, and the
    // verdict was never trusted.
    let handover = read_muse_handover(&dir.join("handover").join("run-1.json"));
    assert_eq!(handover.state, "revoked");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_revoked_unattested_completion_parks() {
    // Same disposition with no verdict sidecar at all: the
    // watcher never attested the pair either way, so the run
    // parks without a heartbeat instead of escalating for
    // triage — the next reclaim cycle parks it with its spawn
    // record for the attestation to come.
    let (dir, mut queue, dry, workdir, completion, _verdict) =
        muse_valid_setup("muse-revoked-finished-no-verdict", "revoked", false);
    write_muse_completion(&workdir, &completion);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_revoked_expired_sidecar_escalates() {
    // The collect half of the bounded window: a revoked run
    // whose completion sidecar sat unattested past the window
    // escalates for triage instead of parking forever — with
    // the handover file and the sidecar kept for the human,
    // only the spawn clears.
    let (dir, mut queue, dry, workdir, completion, _verdict) =
        muse_valid_setup("muse-revoked-expired-sidecar", "revoked", false);
    write_muse_completion(&workdir, &completion);
    let sidecar = workdir.join("completion.json");
    std::fs::File::open(&sidecar)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(now_unix() - 3700),
        ))
        .unwrap();
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "escalated");
    assert!(dir.join("handover").join("run-1.json").exists());
    assert!(sidecar.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_revoked_sidecar_refreshed_past_revoked_deadline_escalates() {
    // The collect path also
    // measured the attestation window from the sidecar's mtime
    // alone, so a refreshed sidecar kept a revoked run parked
    // past the first revocation deadline. The wait is capped
    // by the persisted first revocation time in both paths.
    let (dir, mut queue, dry, workdir, completion, _verdict) =
        muse_valid_setup("muse-revoked-refreshed", "revoked", false);
    write_muse_completion(&workdir, &completion);
    // First collect parks it and anchors the window at the revoke.
    let report = muse_collect_at(&mut queue, &dry, &mut None, 1000);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert_eq!(stored.revoked_at.as_deref(), Some("1000"));
    // Refresh the sidecar's mtime just before the second
    // collect: a fresh sidecar at 4601, but 3601s have passed
    // since the first revocation.
    let sidecar = workdir.join("completion.json");
    std::fs::File::open(&sidecar)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(now_unix()),
        ))
        .unwrap();
    let report = muse_collect_at(&mut queue, &dry, &mut None, 4601);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "escalated");
    assert!(dir.join("handover").join("run-1.json").exists());
    assert!(sidecar.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_null_tokens_estimate_stands() {
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-tokens", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let report = muse_collect(&mut queue, &dry, &mut Some(&mut observer));
    assert_eq!(report.filed, 0);
    // The Muse completion carries null tokens, so collect
    // records no metered actual: the dispatch estimate
    // stands, untouched.
    assert_eq!(observer.spent_in_current_month().0, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_completed_missing_completion_crashes() {
    // The watcher attested the pair complete but the
    // completion file is gone: fail closed on the crash path
    // instead of parking a run already attested as finished.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("muse-missing-completion", "completed", false);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(
        handoff.unknown,
        "handover state is completed but the completion file is missing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_malformed_sidecar_crashes_stable() {
    // A present but malformed sidecar fails the read and the
    // run takes the crash path — and the unknown it files
    // under is the stable class, not the run-specific read
    // error, so the per-fingerprint respawn cap can trip on
    // the next cycle instead of re-spawning forever.
    let (dir, mut queue, dry, workdir, completion, _verdict) =
        muse_valid_setup("muse-bad-sidecar", "completed", false);
    write_muse_completion(&workdir, &completion);
    std::fs::write(workdir.join("verdict.json"), "{\"bogus\": 1}").unwrap();
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.unknown, "verdict file unreadable");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_stale_lock_with_completion_collects() {
    // Completion presence is checked before freshness: a
    // stale lock does not crash a run whose completion and
    // attested verdict are already in hand.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-stale-valid", "completed", true);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 0);
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.pending_filing.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_collect_marks_handover_collected() {
    // The daemon's own collect mark: once the outcome was
    // routed, the handover file reads `collected` under
    // `done/`, so a later cycle never collects the run
    // twice and the claimed scan leaves it behind.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-mark-collected", "completed", true);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(!dir.join("handover").join("run-1.json").exists());
    let marked = read_muse_handover(&dir.join("handover").join("done").join("run-1.json"));
    assert_eq!(marked.state, HANDOVER_STATE_COLLECTED);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_clears_run_worktree_target() {
    // A collected Muse run's worktree build cache goes with
    // the spawn: the run id is never reused, so the worktree
    // is dead — but the sources stay for forensics, so only
    // `target/` is removed. Only the deletion itself is
    // Unix-gated — without a confined walk the cleanup skips
    // and the target stays, so the spawn-cleared and
    // sources-kept pins run on every platform.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-collect-clears-target", "completed", true);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    std::fs::create_dir_all(worktree.join("src")).unwrap();
    std::fs::write(worktree.join("Cargo.toml"), "[package]").unwrap();
    std::fs::write(worktree.join("src").join("lib.rs"), "").unwrap();
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    #[cfg(unix)]
    assert!(
        !worktree.join("target").exists(),
        "collect must remove the run worktree target dir"
    );
    #[cfg(not(unix))]
    assert!(
        worktree.join("target").exists(),
        "collect skips the run worktree target without a confined walk"
    );
    assert!(
        worktree.join("Cargo.toml").exists(),
        "collect must keep the run worktree sources"
    );
    assert!(worktree.join("src").join("lib.rs").exists());
    assert!(queue.pending_target_cleanups().is_empty());
    queue.load().unwrap();
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Ready);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_dry_run_keeps_run_worktree_target() {
    // A dry-run collect routes nothing for real, so the
    // worktree build cache stays: the cleanup is a live
    // write, like the collect mark.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-collect-keeps-target-dry", "completed", true);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target")).unwrap();
    dry.set_enabled(true);
    let _report = muse_collect(&mut queue, &dry, &mut None);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(
        worktree.join("target").exists(),
        "a dry-run collect must keep the run worktree target dir"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_dry_run_collect_leaves_handover_unmarked() {
    // A dry-run collect routes nothing for real, so the
    // handover file keeps its pre-collect state: the mark
    // is a live write, never a planned one.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-mark-dry-run", "completed", true);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    dry.set_enabled(true);
    let _report = muse_collect(&mut queue, &dry, &mut None);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    let unmarked = read_muse_handover(&dir.join("handover").join("run-1.json"));
    assert_eq!(unmarked.state, "completed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_missing_handover_parks_without_heartbeat() {
    // No handover file at all: the revoke removed it before a
    // restart saved the queue, so the entry still carries its
    // spawn. Collect parks it WITHOUT a heartbeat — a heartbeat
    // would defer reclaim forever — so reclaim clears the
    // spawn and requeues a fresh run.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-no-handover", "completed", true);
    let before = queue
        .find("foo")
        .unwrap()
        .lock
        .clone()
        .unwrap()
        .last_progress_at
        .clone();
    std::fs::remove_file(dir.join("handover").join("run-1.json")).unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    // No heartbeat landed: the lock's progress timestamp is
    // unchanged, so the stale lock stays reclaimable.
    assert_eq!(stored.lock.as_ref().unwrap().last_progress_at, before);
    // And reclaim now clears the spawn and requeues the entry
    // instead of the heartbeat pinning it in_progress forever.
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now_unix(), &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_claimed_handover_collects() {
    // The watcher claims by renaming the handover file to
    // `<run_id>.claimed.json`: the recorded path is gone,
    // and collect must read the live (claimed) path — a
    // run claimed by the watcher collects instead of
    // parking with a heartbeat forever.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-claimed", "completed", false);
    std::fs::rename(
        dir.join("handover").join("run-1.json"),
        dir.join("handover").join("run-1.claimed.json"),
    )
    .unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 0);
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.pending_filing.is_some());
    assert!(!dir.join("handover").join("run-1.claimed.json").exists());
    let marked = read_muse_handover(&dir.join("handover").join("done").join("run-1.json"));
    assert_eq!(marked.state, HANDOVER_STATE_COLLECTED);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn muse_handover_collector_integration_simulated_watcher_collect() {
    // Collector integration test, not end-to-end: the
    // fixture simulates the watcher output itself (claim
    // rename, completion with null tokens, verdict
    // sidecar, completed attestation), so no watcher logic
    // runs here. What is chained on one run is the daemon
    // collector over those simulated states: requested ->
    // claimed -> unattested park -> attested collect ->
    // pending, spawn/lock cleared, handover collected ->
    // second collect is a no-op. A live daemon run with
    // a real watcher is not covered here.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("m8-collector-integration", HANDOVER_STATE_REQUESTED, false);
    queue.set_status("foo", "in_progress", &dry).unwrap();
    assert!(completion.tokens_input.is_none() && completion.model.is_none());
    let requested = dir.join("handover").join("run-1.json");
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&requested, &claimed).unwrap();
    write_muse_completion(&workdir, &completion);
    // No verdict yet, unattested: collect parks, no filing.
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert!(report.outcomes.is_empty(), "{:?}", report.outcomes);
    assert!(queue.find("foo").unwrap().pending_filing.is_none());
    assert!(queue.find("foo").unwrap().spawn_record.is_some());
    write_muse_verdict(&workdir, &verdict);
    let mut handover = read_muse_handover(&claimed);
    handover.state = "completed".to_string();
    std::fs::write(&claimed, serde_json::to_string(&handover).unwrap()).unwrap();
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.outcomes.len(), 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "pending-filing");
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none() && stored.lock.is_none());
    let filing_before = stored.pending_filing.clone();
    assert!(filing_before.is_some());
    assert!(!claimed.exists());
    assert_eq!(
        read_muse_handover(&dir.join("handover").join("done").join("run-1.json")).state,
        HANDOVER_STATE_COLLECTED
    );
    // No-op recollect, sensitive to a repeated outcome or a
    // replaced filing: neither may appear.
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert!(report.outcomes.is_empty(), "{:?}", report.outcomes);
    assert_eq!(queue.find("foo").unwrap().pending_filing, filing_before);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_wrong_tree_verdict_refused() {
    let (dir, mut queue, dry, workdir, completion, _verdict) =
        muse_valid_setup("m8-wrong-tree", "completed", false);
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &muse_go_verdict("different-tree"));
    let report = muse_collect(&mut queue, &dry, &mut None);
    // The verdict grades a different tree than the
    // completion: the merge escalates with no verdict, and
    // an Escalated outcome with a handoff routes through
    // the fix loop, like the grader-mismatch cases — stuck,
    // not escalated, entry pending for the respawn.
    assert_eq!(report.filed, 0);
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.outcomes.len(), 1, "{:?}", report.outcomes);
    assert_eq!(report.outcomes[0].package, "foo");
    assert_eq!(report.outcomes[0].outcome, "stuck");
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "collect");
    assert_eq!(
        handoff.unknown,
        "verdict grades a different tree than the completion"
    );
    assert_eq!(handoff.attempt, 1);
    assert!(stored.pending_filing.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_completed_missing_sidecar_crashes() {
    // The watcher attested the pair complete but the verdict
    // sidecar is gone: deletion/corruption like the
    // missing-completion case — crash instead of parking a
    // finished run, whose park heartbeats and strands it.
    let (dir, mut queue, dry, workdir, completion, _verdict) =
        muse_valid_setup("muse-missing-sidecar", "completed", false);
    write_muse_completion(&workdir, &completion);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(
        handoff.unknown,
        "handover state is completed but the verdict sidecar is missing"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_handover_run_id_mismatch_crashes() {
    // The handover file names a different run than the spawn:
    // permanent corruption (per-run UUID paths; the watcher
    // never rewrites run_id), not a race to wait out — crash
    // with the stable unknown so the per-fingerprint
    // respawn cap can trip instead of parking forever.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-run-mismatch", "completed", false);
    let handover_path = dir.join("handover").join("run-1.json");
    let mut handover = read_muse_handover(&handover_path);
    handover.run_id = "run-2".to_string();
    std::fs::write(&handover_path, serde_json::to_string(&handover).unwrap()).unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.unknown, "handover run id mismatch");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_handover_malformed_crashes_stable() {
    // A present but malformed handover file is corruption,
    // not absence: the run takes the crash path under the
    // stable class, so the per-fingerprint respawn cap can
    // trip — only a file absent from both variants parks.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-bad-handover", "completed", false);
    std::fs::write(dir.join("handover").join("run-1.json"), "{bad json").unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.unknown, "handover file unreadable");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_muse_handover_nonregular_crashes() {
    // A handover path that is not a readable file (a
    // directory here; a permission-denied file in
    // production) is a read failure, not absence: it
    // crashes instead of parking on the silent NotFound
    // path.
    let (dir, mut queue, dry, workdir, completion, verdict) =
        muse_valid_setup("muse-dir-handover", "completed", false);
    std::fs::remove_file(dir.join("handover").join("run-1.json")).unwrap();
    std::fs::create_dir(dir.join("handover").join("run-1.json")).unwrap();
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.unknown, "handover file unreadable");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_gone_valid_files() {
    let (dir, mut queue, dry, workdir, completion) = valid_setup("gone");
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    // No state canned: the fake defaults to Gone, the `--rm`
    // case — the container is already gone when collect looks.
    let inspector = FakeInspector::new();
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // A pending filing is not a filed request: the
    // submitter counts it when it files it, so the collect
    // report's filed stays 0 — like the dispatcher's.
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.pending_filing.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_exited_zero_invalid_crashes() {
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("invalid");
    // Tamper with the run id: the completion no longer
    // belongs to this spawn.
    completion.run_id = "run-2".to_string();
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert!(
        handoff.unknown.contains("completion file invalid"),
        "unexpected unknown: {}",
        handoff.unknown
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_block_without_filing_retains_only_display_summary_for_this_run() {
    let (dir, queue, dry, workdir) = crashed_setup("block-no-filing");
    assert!(queue.find("foo").unwrap().gate_stamp.is_none());
    check_block_without_filing(dir, queue, dry, workdir);
}

#[test]
fn collect_block_on_moved_tree_displaces_previous_go_without_stamping() {
    collect_moved_tree_block("block-moved");
}

pub(crate) fn collect_moved_tree_block(tag: &str) -> QueueEntry {
    let (dir, mut queue, dry, workdir, completion) = valid_setup(tag);
    queue
        .record_ocr_verdict(
            "foo",
            "",
            completion.verdict.unwrap(),
            &completion.gate_stamp_tree,
            &dry,
        )
        .unwrap();
    assert_ne!(completion.gate_stamp_tree, "a".repeat(64));
    check_block_without_filing(dir, queue, dry, workdir)
}

fn check_block_without_filing(
    dir: std::path::PathBuf,
    mut queue: Queue,
    dry: DryRun,
    workdir: std::path::PathBuf,
) -> QueueEntry {
    let spawn = queue.find("foo").unwrap().spawn_record.clone().unwrap();
    let stamp = queue.find("foo").unwrap().gate_stamp.clone();
    let tree = "a".repeat(64);
    let completion = CompletionFile {
        run_id: spawn.run_id.clone(),
        package: "foo".into(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: tree.clone(),
        identity: Default::default(),
        branch_project: "home:me:branches:foo".into(),
        pending_filing: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec![],
        verdict: Some(
            OcrVerdict::no_go(
                tree,
                "ocr-run-1".into(),
                None,
                "now".into(),
                vec![OcrFinding {
                    file: "foo.spec".into(),
                    line: 3,
                    evidence: "private details".into(),
                    grade: OcrGrade::Low,
                }],
            )
            .unwrap(),
        ),
    };
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let metrics = Metrics::new();
    let worker =
        Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.gate_stamp, stamp);
    assert!(stored.ocr_verdict.is_none());
    assert!(stored.pending_filing.is_none());
    let summary = stored.blocked_ocr.as_ref().unwrap();
    assert_eq!(summary.verdict.tree(), completion.gate_stamp_tree);
    assert_eq!(summary.verdict.findings()[0].line, 3);
    assert!(
        !serde_json::to_string(stored)
            .unwrap()
            .contains("private details")
    );
    let expected = stored.clone();
    drop(queue);
    let mut queue = tmp_queue(&dir);
    assert_eq!(queue.find("foo").unwrap(), &expected);
    collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
    let run = metrics.stage(STAGE_WORKER_RUN).unwrap();
    assert_eq!(run.count, 1);
    assert_eq!(run.last_ms, 1_000_000);
    let mut reset = expected.clone();
    assert!(reset.drop_gate_stamp());
    assert!(reset.blocked_ocr.is_none());
    queue.record_spawn_for("foo", "", spawn, &dry).unwrap();
    assert!(queue.find("foo").unwrap().blocked_ocr.is_none());
    let _ = std::fs::remove_dir_all(dir);
    expected
}

#[test]
fn collect_no_go_verdict_parks_ocr_review_handoff() {
    let (dir, mut queue, dry, workdir, completion) = valid_setup("no-go");
    // Swap the GO verdict for a NO-GO on the same tree: the
    // run finished and graded, but the verdict refuses it.
    let verdict = OcrVerdict::no_go(
        completion.gate_stamp_tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
        vec![OcrFinding {
            file: "foo.spec".to_string(),
            line: 3,
            evidence: "the spec still says 1.9".to_string(),
            grade: OcrGrade::Low,
        }],
    )
    .unwrap();
    let mut completion = completion;
    completion.verdict = Some(verdict);
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // The NO-GO parks for the fix loop: the entry stays
    // pending with the verdict as its handoff unknown, and
    // the routing counts it as stuck, not escalated.
    assert_eq!(report.stuck, 1);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.status, "pending");
    let handoff = stored.handoff.as_ref().unwrap();
    assert_eq!(handoff.step, "ocr-review");
    assert_eq!(
        handoff.fingerprint,
        format!("ocr-review:{}", completion.gate_stamp_tree)
    );
    assert_eq!(handoff.unknown, completion.gate_stamp_tree);
    assert!(
        handoff.evidence.contains("foo.spec:3"),
        "unexpected evidence: {}",
        handoff.evidence
    );
    // A verdict refusal is not backend-failure evidence: the
    // grader ran, so the backend is up — the outage detector
    // sees nothing for it.
    assert!(queue.llm_outage_packages().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_exited_nonzero_crashes() {
    let (dir, mut queue, dry, _) = crashed_setup("exited-nonzero");
    collect_nonzero_exit(&mut queue, &dry);
    let _ = std::fs::remove_dir_all(&dir);
}

pub(crate) fn crash_after_review(mut entry: QueueEntry) -> (QueueEntry, Config) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let dry = DryRun::new(false);
    let config = test_config();
    let run = "affefeed-1234-4567-89ab-0123456789ab";
    let workdir = format!("{}/{run}", config.agent.as_ref().unwrap().workdir_root);
    entry.lock = Some(ItemLock::new("worker", now_unix()));
    queue.add(entry, DedupChecks::none(), &dry).unwrap();
    queue
        .record_spawn_for("foo", "", SpawnRecord::new(run, "c1", "c1", &workdir), &dry)
        .unwrap();
    collect_nonzero_exit(&mut queue, &dry);
    drop(queue);
    let stored = tmp_queue(dir.path()).find("foo").unwrap().clone();
    (stored, config)
}

fn collect_nonzero_exit(queue: &mut Queue, dry: &DryRun) {
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let metrics = Metrics::new();
    let worker = crash_worker(&gateway, &executor, dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 1 });
    let report = collect_finished_runs(
        queue,
        &mut None,
        &test_config(),
        dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(report.filed, 0);
    assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
    assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let handoff = stored.handoff.as_ref().unwrap();
    assert!(
        handoff.unknown.contains("exited with code 1"),
        "unexpected unknown: {}",
        handoff.unknown
    );
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Failed);
}

#[test]
fn collect_exited_nonzero_crash_records_spawn_to_collect_once() {
    // The opencode crash arm clears the spawn through the
    // same crash handoff: the dwell records once, and no
    // worker run records without a completion.
    let (dir, mut queue, dry, _workdir) = crashed_setup("exited-nonzero-metrics");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let metrics = Metrics::new();
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 1 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a crash has no completion to time"
    );
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the opencode crash path");
    assert_eq!(dwell.count, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_crash_dwell_ends_at_collection_not_pipeline_start() {
    // The dwell sample ends at collection, not at pipeline
    // start — the `now` read before discovery and delta
    // watch: a run spawned at 100, with pipeline start at
    // 110 and collection at 170, reports 70 s, not 10 s.
    // With the spawn backdated 70 s and the decision clock
    // passed in 60 s stale (pipeline start), the dwell must
    // read ~70 s, not the 10 s the stale clock would give.
    // The decision clock itself is untouched — the crash
    // still routes on it.
    let dir = test_dir("crash-dwell-collection-time");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let metrics = Metrics::new();
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 1 });
    let mut entry = leap_entry();
    entry.lock = Some(ItemLock::new("worker", now_unix()));
    let mut spawn = SpawnRecord::new("run-1", "c1", "c1", workdir.to_str().unwrap());
    spawn.started_at = (now_unix() - 70).to_string();
    entry.spawn_record = Some(spawn);
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix() - 60,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a crash has no completion to time"
    );
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the crash path");
    assert_eq!(dwell.count, 1);
    // 70 s from spawn to collection, plus at most the seconds
    // the test itself took between backdating the spawn and the
    // record: the stale 60 s pipeline-start clock would give
    // 10 s instead.
    assert!(
        (70_000..75_000).contains(&dwell.last_ms),
        "dwell must end at collection (~70 s), got {} ms",
        dwell.last_ms
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_rollback_preserves_worker_log_and_ocr() {
    check_collect_rollback(None, RollbackRetry::Skip);
    check_collect_rollback(None, RollbackRetry::Stuck);
    for state in ["requested", "failed"] {
        check_collect_rollback(Some(state), RollbackRetry::Skip);
    }
}

#[test]
fn cancelled_spawn_retains_final_obs_sample_until_replacement() {
    let _clock = crate::observer::PinnedToday::pin_at_instant(5000);
    let dir = test_dir("cancel-obs");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let mut entry = leap_entry();
    entry.lock = Some(ItemLock::new("worker", now_unix()));
    let mut spawn = SpawnRecord::new("run-1", "c1", "c1", dir.to_str().unwrap());
    spawn.started_at = "110".into();
    spawn.build_target = Some(
        serde_json::from_value(serde_json::json!({
            "instance":"default","project":"home:me","package":"foo","server":"a".repeat(64)
        }))
        .unwrap(),
    );
    entry.spawn_record = Some(spawn);
    std::fs::write(dir.join("obs-build.json"), serde_json::json!({
        "run_id":"run-1","instance":"default","project":"home:me","package":"foo",
        "revision":"a".repeat(32),"observed_at":120,
        "rows":[{"repository":"standard","arch":"x86_64","state":"failed","revision_bound":true}]
    }).to_string()).unwrap();
    queue.add(entry, DedupChecks::none(), &dry).unwrap();
    request_cancel(&mut queue, &dry);
    let entry = queue.find("foo").unwrap().clone();
    queue
        .reconcile_cancel(
            &entry,
            crate::queue::CancelPhase::Cancelled,
            now_unix(),
            &dry,
        )
        .unwrap();
    queue.save(&dry).unwrap();
    queue.load().unwrap();
    let stopped = queue.find("foo").unwrap();
    assert!(stopped.spawn_record.is_none());
    assert_eq!(stopped.obs_build.as_ref().unwrap().counts.failed, 1);
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(
        queue.outcomes.runs[0].state,
        crate::outcomes::Run::Cancelled
    );
    let action = crate::queue::RunAction::Retry(1);
    let request = stopped.run_request(action).unwrap();
    assert!(queue.request_run_action(action, &request, &dry).unwrap());
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-2", "c2", "c2", dir.to_str().unwrap()),
            &dry,
        )
        .unwrap();
    assert!(queue.find("foo").unwrap().obs_build.is_none());
    assert_eq!(queue.outcomes.runs.len(), 2);
    assert_eq!(
        queue.outcomes.runs[0].state,
        crate::outcomes::Run::Cancelled
    );
    assert_eq!(queue.outcomes.runs[1].state, crate::outcomes::Run::Pending);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn muse_retry_after_rollback_keeps_mutated_clear_on_save_failure() {
    for state in ["requested", "failed"] {
        check_collect_rollback(Some(state), RollbackRetry::SaveFailure);
    }
}

enum RollbackRetry {
    Skip,
    Stuck,
    SaveFailure,
}

fn check_collect_rollback(muse: Option<&str>, kind: RollbackRetry) {
    // The spawn clears before routing so the route's save
    // lands the routed + cleared state in one save — but a
    // routing failure before any mutation must roll it back,
    // or the entry strands cleared-but-unrouted (the
    // cycle-end save would persist it, and no later step
    // re-collects a spawnless entry). WorkerOutcome::Started
    // fails routing before any mutation, which is the
    // rollback case: a failure after mutation keeps the
    // cleared spawn instead (see
    // `collect_crash_route_save_failure_keeps_the_cleared_spawn`).
    let _clock = crate::observer::PinnedToday::pin_at_instant(5000);
    let dir = test_dir("route-clear-rollback");
    // Unique per invocation: the worker_log registry is
    // process-global and the tests sharing this helper run
    // in parallel, so a fixed run id races between them.
    static ROLLBACK_RUN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let run_id = format!(
        "route-rollback-run-{}-{}",
        std::process::id(),
        ROLLBACK_RUN.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    );
    let workdir = dir.join(&run_id);
    std::fs::create_dir_all(&workdir).unwrap();
    let target = crate::handover::muse_worktree_path(&dir, &run_id).join("target");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let config = test_config();
    let mut entry = leap_entry();
    entry.record_gate_green(std::collections::BTreeMap::from([(
        "foo.spec".into(),
        "a".repeat(32),
    )]));
    let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    entry.ocr_verdict =
        Some(OcrVerdict::go(tree.clone(), "grader".into(), None, "now".into()).unwrap());
    let (receiver, sender) = std::os::unix::net::UnixDatagram::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    assert!(crate::worker_log::register(
        &run_id,
        crate::worker_log::ReportSockets::test(receiver)
    ));
    let mut spawn = if let Some(state) = muse {
        std::fs::create_dir_all(&target).unwrap();
        let path = write_muse_handover(&dir.join("handover"), &run_id);
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["state"] = state.into();
        std::fs::write(&path, value.to_string()).unwrap();
        SpawnRecord::new_muse(&run_id, path.to_str().unwrap(), workdir.to_str().unwrap())
    } else {
        SpawnRecord::new(&run_id, "c1", "c1", workdir.to_str().unwrap())
    };
    spawn.started_at = "110".into();
    spawn.build_target = Some(
        serde_json::from_value(serde_json::json!({
            "instance":"default","project":"home:me","package":"foo","server":"a".repeat(64)
        }))
        .unwrap(),
    );
    entry.spawn_record = Some(spawn);
    // A persisted revocation timestamp: the rollback must
    // restore the spawn AND the original deadline - the
    // attestation window runs from this revoke, not from a
    // fresh one.
    entry.revoked_at = Some("4600".to_string());
    std::fs::write(workdir.join("obs-build.json"),serde_json::json!({
        "run_id":run_id,"instance":"default","project":"home:me","package":"foo",
        "revision":"a".repeat(32),"observed_at":120,
        "rows":[{"repository":"standard","arch":"x86_64","state":"failed","revision_bound":true}]
    }).to_string()).unwrap();
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.save(&dry).unwrap();
    let original = queue.find("foo").unwrap().clone();
    let mut entry = original.clone();
    let blocked = OcrVerdict::no_go(
        tree,
        "grader".into(),
        None,
        "now".into(),
        vec![OcrFinding {
            file: "foo.spec".into(),
            line: 42,
            evidence: "sample".into(),
            grade: OcrGrade::Low,
        }],
    )
    .unwrap();
    queue
        .remember_blocked_ocr(&entry, &blocked, blocked.tree(), &dry)
        .unwrap();
    assert!(queue.find("foo").unwrap().blocked_ocr.is_some());
    queue.outcomes.run(
        &entry.package,
        &entry.instance,
        entry.spawn_record.as_ref().unwrap(),
        crate::outcomes::Run::Pending,
    );
    // The collect snapshot can predate reconciliation of the revocation.
    entry.revoked_at = None;
    let router = CollectRouter::new(
        &config,
        &dry,
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    );
    let mut report = DispatchReport {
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
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let metrics = Metrics::new();
    let spawn = entry.spawn_record.clone().unwrap();
    // A valid completion rides along: the rollback must record
    // neither sample even when one is available — the next
    // cycle re-collects the run and records then.
    let completion = CompletionFile {
        run_id: spawn.run_id.clone(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv:branches:foo".to_string(),
        pending_filing: None,
        verdict: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: Some(crate::api_dto::RpmcrabMetricsDto {
            checks_run: 7,
            findings_error: 1,
            ..Default::default()
        }),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    };
    let err = route_and_clear_spawn(
        &mut queue,
        &router,
        &None,
        &entry,
        WorkerOutcome::Started { spawn },
        Some(&completion),
        &mut report,
        &dry,
        Some(&metrics),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("collect returned Started"),
        "unexpected error: {err}"
    );
    queue.save(&dry).unwrap();
    queue.load().unwrap();
    if let Some(state) = muse {
        assert!(target.exists(), "rollback lost the {state} run's target");
    }
    assert!(queue.pending_target_cleanups().is_empty());
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Pending);
    assert_eq!(metrics.rpmcrab_metrics(), None);
    let stored = queue.find("foo").unwrap();
    assert_eq!(
        stored.revoked_at.as_deref(),
        Some("4600"),
        "a failed route must roll the original revocation timestamp back too, or the attestation deadline restarts"
    );
    assert!(
        metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none(),
        "a rolled-back collect must not record the dwell — the next cycle re-collects the run and records then"
    );
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a rolled-back collect must not record the worker run — the next cycle re-collects the run and records then"
    );
    let finished = stored.obs_build.as_ref().unwrap();
    assert_eq!((finished.observed_at, finished.counts.failed), (120, 1));
    assert!(finished.rows[0].revision_bound);
    let finished = finished.clone();
    let mut expected = original;
    expected.obs_build = Some(finished.clone());
    assert_eq!(stored, &expected);
    let retry = stored.clone();
    assert!(
        crate::worker_log::samples()
            .iter()
            .any(|(id, s)| id == &run_id && !s.stopped && s.finished_for.is_none())
    );
    // The restored receiver must still accept reports until the definitive clear.
    sender.send(b"build").unwrap();
    if matches!(kind, RollbackRetry::Stuck) {
        let handoff = HandoffRecord::from_entry(
            &retry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "failed build",
            "obs-build.json",
            None,
        );
        assert!(
            route_collected_outcome(
                &mut queue,
                &router,
                &mut None,
                &retry,
                WorkerOutcome::Stuck { handoff },
                Some(&completion),
                None,
                false,
                &mut report,
                &config,
                &dry,
                crate::live_gate::LiveGate::resolve(&config, &dry, false),
                now_unix(),
                Some(&metrics),
            )
            .unwrap()
        );
        assert_eq!(metrics.stage(STAGE_WORKER_RUN).unwrap().count, 1);
        assert_eq!(metrics.rpmcrab_metrics(), completion.rpmcrab_metrics);
    } else {
        let fail_save = matches!(kind, RollbackRetry::SaveFailure);
        let backup = dir.join("before-route.json");
        if fail_save {
            std::fs::rename(queue.path(), &backup).unwrap();
            std::fs::create_dir(queue.path()).unwrap();
        }
        let result = route_and_clear_spawn(
            &mut queue,
            &router,
            &None,
            &retry,
            WorkerOutcome::Skipped {
                reason: "already updated".into(),
            },
            fail_save.then_some(&completion),
            &mut report,
            &dry,
            Some(&metrics),
        );
        if fail_save {
            result.unwrap_err();
            assert_eq!(metrics.rpmcrab_metrics(), completion.rpmcrab_metrics);
            assert_eq!(metrics.stage(STAGE_WORKER_RUN).unwrap().count, 1);
            std::fs::remove_dir(queue.path()).unwrap();
            std::fs::rename(backup, queue.path()).unwrap();
            queue.save(&dry).unwrap();
            queue.load().unwrap();
            let stored = queue.find("foo").unwrap();
            assert_eq!(stored.status, "done");
            assert!(stored.spawn_record.is_none());
            assert_eq!(
                queue.outcomes.runs[0].state,
                crate::outcomes::Run::Cancelled
            );
            assert_eq!(target.exists(), muse == Some("requested"));
            assert_eq!(
                queue.pending_target_cleanups().len(),
                usize::from(muse == Some("requested"))
            );
        } else {
            result.unwrap();
            // On success the caller records the completion after routing.
            assert_eq!(metrics.rpmcrab_metrics(), None);
            assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
        }
    }
    assert_eq!(metrics.stage(STAGE_SPAWN_TO_COLLECT).unwrap().count, 1);
    assert!(queue.find("foo").unwrap().revoked_at.is_none());
    let (_, sample) = crate::worker_log::samples()
        .into_iter()
        .find(|(id, _)| id == &run_id)
        .unwrap();
    assert!(sample.stopped);
    assert!(sample.finished_for.is_some());
    assert_eq!(sample.events.back().map(|e| e.step), Some("build"));
    crate::worker_log::abandon(&run_id);
    queue.load().unwrap();
    let cleared = queue.find("foo").unwrap();
    assert!(cleared.spawn_record.is_none() && cleared.revoked_at.is_none());
    assert_eq!(cleared.obs_build.as_ref(), Some(&finished));
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(
        queue.outcomes.runs[0].state,
        if matches!(kind, RollbackRetry::Stuck) {
            crate::outcomes::Run::Failed
        } else {
            crate::outcomes::Run::Cancelled
        }
    );
    queue
        .record_spawn_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            SpawnRecord::new("run-2", "c2", "c2", workdir.to_str().unwrap()),
            &dry,
        )
        .unwrap();
    let next = queue.find("foo").unwrap();
    assert!(next.obs_build.is_none());
    assert!(next.revoked_at.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_and_clear_spawn_rolls_back_on_routing_failure() {
    let (dir, mut queue, dry, _) = crashed_setup("route-clear-rollback");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue
        .revoked_sidecar_wait_elapsed_secs(
            &crate::target::Target::Leap {
                version: "16.0".to_string(),
            },
            "foo",
            "",
            "run-1",
            0,
            4600,
            &dry,
        )
        .unwrap();
    queue.save(&dry).unwrap();
    let entry = queue.find("foo").unwrap().clone();
    assert_eq!(entry.revoked_at.as_deref(), Some("4600"));
    let action = crate::queue::RunAction::Cancel;
    let body = entry.run_request(action).unwrap();
    for _ in 0..2 {
        abort_spawn_route(&mut queue, &entry, &dry);
        assert_eq!(
            queue.find("foo").unwrap().run_generation,
            entry.run_generation
        );
    }
    queue.save(&dry).unwrap();
    assert!(queue.request_run_action(action, &body, &dry).unwrap());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn route_rollback_preserves_reconciled_cancellation() {
    let (dir, mut queue, dry, _) = crashed_setup("route-cancel-rollback");
    request_cancel(&mut queue, &dry);
    let entry = queue.find("foo").unwrap().clone();
    queue
        .reconcile_cancel(
            &entry,
            crate::queue::CancelPhase::Completed,
            now_unix(),
            &dry,
        )
        .unwrap();
    let reconciled = queue.find("foo").unwrap().clone();
    abort_spawn_route(&mut queue, &entry, &dry);
    queue.save(&dry).unwrap();
    let disk = Queue::open_read(queue.path()).unwrap();
    let stored = disk.find("foo").unwrap();
    assert_eq!(stored.cancellation, reconciled.cancellation);
    assert_eq!(stored, &reconciled);
    let _ = std::fs::remove_dir_all(dir);
}

fn abort_spawn_route(queue: &mut Queue, entry: &QueueEntry, dry: &DryRun) {
    // The spawn clears before routing so the route's save
    // lands the routed + cleared state in one save — but a
    // routing failure before any mutation must roll it back,
    // or the entry strands cleared-but-unrouted (the
    // cycle-end save would persist it, and no later step
    // re-collects a spawnless entry). WorkerOutcome::Started
    // fails routing before any mutation, which is the
    // rollback case: a failure after mutation keeps the
    // cleared spawn instead (see
    // `collect_crash_route_save_failure_keeps_the_cleared_spawn`).
    let config = test_config();
    let router = CollectRouter::new(
        &config,
        dry,
        crate::live_gate::LiveGate::resolve(&config, dry, false),
    );
    let mut report = DispatchReport {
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
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let metrics = Metrics::new();
    let spawn = entry.spawn_record.clone().unwrap();
    // A valid completion rides along: the rollback must record
    // neither sample even when one is available — the next
    // cycle re-collects the run and records then.
    let completion = CompletionFile {
        run_id: spawn.run_id.clone(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv:branches:foo".to_string(),
        pending_filing: None,
        verdict: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: Some(crate::api_dto::RpmcrabMetricsDto {
            checks_run: 1,
            ..Default::default()
        }),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    };
    let err = route_and_clear_spawn(
        queue,
        &router,
        &None,
        entry,
        WorkerOutcome::Started { spawn },
        Some(&completion),
        &mut report,
        dry,
        Some(&metrics),
    )
    .unwrap_err();
    assert!(
        err.to_string().contains("collect returned Started"),
        "unexpected error: {err}"
    );
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.spawn_record.is_some(),
        "a failed route must roll the spawn record back"
    );
    assert_eq!(
        stored.revoked_at.as_deref(),
        entry.revoked_at.as_deref(),
        "a failed route must roll the original revocation timestamp back too, or the attestation deadline restarts"
    );
    assert!(
        metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none(),
        "a rolled-back collect must not record the dwell — the next cycle re-collects the run and records then"
    );
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a rolled-back collect must not record the worker run — the next cycle re-collects the run and records then"
    );
    assert_eq!(metrics.rpmcrab_metrics(), None);
}

#[test]
fn out_of_order_completion_records_no_worker_run() {
    // An out-of-order duration is skipped silently (only
    // the unrepresentable overflow logs). Pin the recording
    // side: no worker-run observation either way.
    let metrics = Metrics::new();
    let completion = CompletionFile {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv:branches:foo".to_string(),
        pending_filing: None,
        verdict: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 2000,
        finished_at: 1000,
        model: None,
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec![],
    };
    record_collected_run(Some(&metrics), &completion, &leap_entry(), 3000);
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "an out-of-order completion must record no worker-run observation"
    );
    // Zero-start is the other silent half of the sentence:
    // the guard's `started_at > 0` conjunct is load-bearing
    // (checked_sub does not backstop a zero start).
    let zero_start = CompletionFile {
        started_at: 0,
        finished_at: 1000,
        ..completion
    };
    record_collected_run(Some(&metrics), &zero_start, &leap_entry(), 3000);
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "a zero-start completion must record no worker-run observation"
    );
}

#[test]
fn collected_run_records_reported_rpmcrab_metrics() {
    // The aggregation wiring: a collected completion's
    // counters enter the retained sum, and a completion
    // reporting none leaves it absent (the dashboard serves
    // null until a run reports).
    let metrics = Metrics::new();
    let mut completion = CompletionFile {
        run_id: "run-1".to_string(),
        package: "foo".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv:branches:foo".to_string(),
        pending_filing: None,
        verdict: None,
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: None,
        rpmcrab_tool: None,
        log_tail: vec![],
    };
    record_collected_run(Some(&metrics), &completion, &leap_entry(), 3000);
    assert_eq!(metrics.rpmcrab_metrics(), None);
    let reported = crate::api_dto::RpmcrabMetricsDto {
        checks_run: 10,
        findings_error: 2,
        ..Default::default()
    };
    completion.rpmcrab_metrics = Some(reported.clone());
    record_collected_run(Some(&metrics), &completion, &leap_entry(), 3000);
    assert_eq!(metrics.rpmcrab_metrics(), Some(reported));
}

#[test]
fn collected_run_timing_distinguishes_silent_skip_from_overflow() {
    // The end-to-end test above pins only
    // the recording side - it cannot observe the silence, and
    // it cannot tell the ordering guard from the checked
    // arithmetic. Pin the decision itself: dropping the guard
    // would turn the out-of-order case into SkipWithLog (the
    // subtraction underflows) and the zero-start case into a
    // Record, so both guard conjuncts are load-bearing here.
    assert!(matches!(
        collected_run_timing(2000, 1000),
        CollectedRunTiming::SkipSilently
    ));
    assert!(matches!(
        collected_run_timing(0, 1000),
        CollectedRunTiming::SkipSilently
    ));
    assert!(matches!(
        collected_run_timing(1000, 2000),
        CollectedRunTiming::Record(1_000_000)
    ));
    assert!(matches!(
        collected_run_timing(1000, 1000),
        CollectedRunTiming::Record(0)
    ));
    // Far-future finish: the seconds fit but the ms product
    // does not, so this is the only logged skip.
    assert!(matches!(
        collected_run_timing(1, u64::MAX),
        CollectedRunTiming::SkipWithLog
    ));
}

#[test]
fn spawn_to_collect_timing_distinguishes_silent_skip_from_overflow() {
    // The end-to-end tests above pin only
    // the recording side - they cannot observe the silence, and
    // they cannot tell the ordering guard from the checked
    // arithmetic. Pin the decision itself: dropping the guard
    // would turn the out-of-order case into SkipWithLog (the
    // subtraction underflows), so the guard is load-bearing
    // here; the unparsable case pins a malformed start to the
    // silent arm, not the logged one.
    assert!(matches!(
        spawn_to_collect_timing("not-a-number", 2000),
        SpawnToCollectTiming::SkipSilently
    ));
    assert!(matches!(
        spawn_to_collect_timing("2000", 1000),
        SpawnToCollectTiming::SkipSilently
    ));
    assert!(matches!(
        spawn_to_collect_timing("1000", 2000),
        SpawnToCollectTiming::Record(1_000_000)
    ));
    assert!(matches!(
        spawn_to_collect_timing("1000", 1000),
        SpawnToCollectTiming::Record(0)
    ));
    // Far-future collection: the seconds fit but the ms product
    // does not, so this is the only logged skip.
    assert!(matches!(
        spawn_to_collect_timing("1", u64::MAX),
        SpawnToCollectTiming::SkipWithLog
    ));
}

#[test]
fn collect_crash_routed_entry_is_not_recollected() {
    // LOW 1, end to end: a crashed entry routes once (stuck,
    // attempt 1) with its spawn cleared in the same save — a
    // second collect over the reloaded queue must leave it
    // alone instead of rebuilding the crash handoff with
    // attempt+1 and escalating it to a human.
    let (dir, mut queue, dry, _workdir) = crashed_setup("crash-no-recollect");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 1 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    drop(queue);
    let mut reloaded = Queue::open(dir.join("queue.json").to_str().unwrap()).unwrap();
    let stored = reloaded.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.handoff.as_ref().unwrap().attempt, 1);
    let report = collect_finished_runs(
        &mut reloaded,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 0);
    let stored = reloaded.find("foo").unwrap();
    assert_eq!(stored.handoff.as_ref().unwrap().attempt, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn collect_crash_route_save_failure_keeps_the_cleared_spawn() {
    // Failure injection: the crash window is the routing
    // save itself failing. When it
    // fails, the entry is already routed in memory, so the
    // spawn must stay cleared: rolling it back would re-create
    // routed+spawned, and the rescue persist would hand the
    // next collect a duplicate decision with attempt+1. The
    // read-only queue dir fails the routing save (the atomic
    // write allocates its tmp file there).
    let (dir, mut queue, dry, _workdir) = crashed_setup("crash-save-fails");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let metrics = Metrics::new();
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 1 });
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    // A privileged container (root / DAC override) can still
    // write under a 0555 dir, so a successful probe skips only
    // this permission-dependent case instead of failing the suite.
    if crate::test_support::dir_is_writable(&dir) {
        eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        return;
    }
    let err = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(
        err.contains("crash routing failed"),
        "unexpected error: {err}"
    );
    // The routing mutated the entry before its save failed, so
    // the retained clear counts once — the run is collected,
    // never re-collected.
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the retained clear");
    assert_eq!(dwell.count, 1);
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    // The routing mutated the entry before its save failed,
    // so the spawn stays cleared — no rollback.
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.spawn_record.is_none(),
        "a post-mutation save failure must not roll the spawn back"
    );
    assert_eq!(stored.handoff.as_ref().unwrap().attempt, 1);
    // The rescue persist lands the routed + cleared entry,
    // and the next collect leaves it alone.
    queue.save(&dry).unwrap();
    drop(queue);
    let mut reloaded = Queue::open(dir.join("queue.json").to_str().unwrap()).unwrap();
    let stored = reloaded.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert_eq!(stored.handoff.as_ref().unwrap().attempt, 1);
    let report = collect_finished_runs(
        &mut reloaded,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 0);
    assert_eq!(report.escalated, 0);
    // The rescue persisted the routed + cleared entry, so the
    // second collect leaves it alone — and records nothing
    // more: the retained clear still counts exactly once.
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the retained clear");
    assert_eq!(dwell.count, 1);
    let stored = reloaded.find("foo").unwrap();
    assert_eq!(stored.handoff.as_ref().unwrap().attempt, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn collect_route_save_failure_defers_metered_samples_until_recovery() {
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("mutated-route-samples");
    completion.tokens_input = Some(1_000_000);
    completion.tokens_cache_read = Some(2_000_000);
    completion.tokens_cache_write = Some(0);
    completion.tokens_out = Some(500_000);
    completion.model = Some("anthropic/claude-opus-4-1".to_string());
    write_completion(&workdir, &completion);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let metrics = Metrics::new();
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    // A privileged container (root / DAC override) can still
    // write under a 0555 dir, so a successful probe skips only
    // this permission-dependent case instead of failing the suite.
    if crate::test_support::dir_is_writable(&dir) {
        eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        return;
    }
    let err = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(err.contains("routing failed"), "unexpected error: {err}");
    assert!(metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none());
    assert!(metrics.stage(STAGE_WORKER_RUN).is_none());
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    assert!(queue.pending_collection.is_some());
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    for _ in 0..2 {
        collect_finished_runs(
            &mut queue,
            &mut Some(&mut observer),
            &test_config(),
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap();
    }
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on the retained clear");
    assert_eq!(dwell.count, 1);
    let worker_run = metrics
        .stage(STAGE_WORKER_RUN)
        .expect("worker_run recorded on the retained clear");
    assert_eq!(worker_run.count, 1);
    // The completion fixed timestamps (2000 - 1000 seconds)
    // give exactly 1,000,000 ms.
    assert_eq!(worker_run.last_ms, 1_000_000);
    // The routing mutated the entry before its save failed, so
    // the spawn stays cleared — no rollback.
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.spawn_record.is_none(),
        "a post-mutation save failure must not roll the spawn back"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_running_fresh_leaves_parked() {
    let (dir, mut queue, dry, _workdir) = crashed_setup("running-fresh");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    assert_eq!(report.escalated, 0);
    assert!(inspector.killed.borrow().is_empty());
    // The parked-live container keeps its disk bound:
    // collect re-armed the workdir watchdog (the
    // daemon-restart repair; a no-op beside a standing
    // one in production).
    assert_eq!(inspector.armed.borrow().as_slice(), ["c1"]);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_running_watchdog_arm_failure_kills_and_crashes() {
    // A watchdog that cannot re-arm beside a live
    // container fails closed: collect force-kills it
    // and routes the crash, never parks it unbounded.
    let (dir, mut queue, dry, _workdir) = crashed_setup("running-arm-failure");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    *inspector.arm_err.borrow_mut() = Some("registry poisoned".to_string());
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(inspector.forced.borrow().as_slice(), ["c1"]);
    assert_eq!(report.escalated + report.stuck, 1, "{report:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_running_stale_kills_and_crashes() {
    let dir = test_dir("running-stale");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    // No progress for an hour: stale under the 30-minute
    // worker limit.
    entry.lock = Some(ItemLock::new("worker", now - 3600));
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // A stale lock's time remainder is spent, so the crash
    // routes to escalate, not park: a re-spawn would have no
    // time left in its window (see route_handoff's rule).
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    assert_eq!(inspector.killed.borrow().as_slice(), ["c1"]);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.handoff.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_running_over_backstop_kills_and_crashes() {
    let dir = test_dir("running-backstop");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    // Fresh lock, but the run started seven hours ago: over
    // the six-hour backstop.
    entry.lock = Some(ItemLock::new("worker", now));
    let mut spawn = SpawnRecord::new("run-1", "c1", "c1", workdir.to_str().unwrap());
    spawn.started_at = (now - 7 * 60 * 60).to_string();
    entry.spawn_record = Some(spawn);
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    assert_eq!(inspector.killed.borrow().as_slice(), ["c1"]);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A queue with one in_progress entry whose lock was taken at
/// `locked_at` and whose spawn record names container `c1`.
/// At now=4600 a lock taken at 1000 is reclaimable (held
/// 3600s, no progress for 3600s); a lock taken at 4600 is
/// fresh.
fn spawn_setup(tag: &str, locked_at: u64) -> (std::path::PathBuf, Queue, DryRun) {
    let dir = test_dir(tag);
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue
        .lock_entry("foo", "worker-1", locked_at, &dry)
        .unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-1", "c1", "c1", "/tmp/run-1"),
            &dry,
        )
        .unwrap();
    (dir, queue, dry)
}

#[test]
fn reclaim_kills_dispatch_intent_orphan_container_and_escalates() {
    // Crash after the spawn, before the outcome save: only
    // the dispatch intent stands, no spawn record. The kill
    // pass kills the derived container name and reclaim
    // escalates instead of requeuing beside the orphan.
    let dir = test_dir("reclaim-intent-orphan");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.lock_entry("foo", "dispatcher", 1000, &dry).unwrap();
    queue
        .record_dispatch_intent_for("foo", "", "orphan-run", 1000, &dry)
        .unwrap();
    let inspector = FakeInspector::new();
    inspector.state("freshcrab-worker-orphan-run", ContainerState::Running);
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(
        inspector.killed.borrow().as_slice(),
        ["freshcrab-worker-orphan-run"]
    );
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.lock.is_none());
    assert!(stored.dispatch_intent.is_none());
    assert!(
        stored
            .escalation_reason
            .as_deref()
            .unwrap_or_default()
            .contains("orphan-run"),
        "escalation names the orphan run: {:?}",
        stored.escalation_reason
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_kills_name_only_orphan_container_by_recorded_name() {
    // A name-only recorded container (no id, renamed away
    // from the derived name) carried by a dispatch intent:
    // the kill pass inspects/kills the recorded name beside
    // the derived name — confirming on the derived name
    // being gone would clear the record beside the live
    // recorded container.
    let dir = test_dir("reclaim-name-only-orphan");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.lock_entry("foo", "dispatcher", 1000, &dry).unwrap();
    let mut spawn = SpawnRecord::new("orphan-run", "cid-x", "renamed-orphan", "/srv/work/x");
    spawn.container_id = None;
    queue.add_dispatch_intent_for(
        &crate::target::Target::Leap {
            version: "16.0".to_string(),
        },
        "foo",
        "",
        crate::queue::DispatchIntent::from_spawn(&spawn),
    );
    let inspector = FakeInspector::new();
    inspector.state("renamed-orphan", ContainerState::Running);
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(
        inspector.killed.borrow().as_slice(),
        ["renamed-orphan"],
        "recorded name never killed"
    );
    assert_eq!(summary.queue_parked, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.dispatch_intent.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_kills_running_container_before_reclaiming() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-kill", 1000);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert_eq!(inspector.killed.borrow().as_slice(), ["c1"]);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    assert!(stored.lock.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A queue with one hour-old requested Muse handover whose
/// lock was taken an hour ago with no progress: reclaimable
/// by age alone, so the only thing that can save it from the
/// revoke is a fresh watcher liveness marker. Returns the temp
/// dir, the queue, the setup `now`, and the live dry run.
fn hour_old_requested_setup(tag: &str) -> (std::path::PathBuf, Queue, u64, DryRun) {
    let (dir, mut queue, now) = stale_handover_setup(tag, 3600, AgentBackend::Muse);
    let dry = DryRun::new(false);
    queue
        .lock_entry("foo", "worker-1", now - 3600, &dry)
        .unwrap();
    (dir, queue, now, dry)
}

#[test]
fn reclaim_failed_kill_defers_intent_only_orphan() {
    // Intent-only residue (no spawn record): the derived
    // container is running and the kill fails, so the
    // reclaim defers its clear — content-silence may still
    // escalate, but the intent record stands for the guard.
    let dir = test_dir("reclaim-intent-kill-defer");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
    let now = now_unix();
    queue
        .lock_entry("foo", "crashed-daemon", now - 3600, &dry)
        .unwrap();
    queue
        .record_dispatch_intent_for("foo", "", "orphan-run", now - 3600, &dry)
        .unwrap();
    let inspector = FakeInspector::new();
    inspector.state("freshcrab-worker-orphan-run", ContainerState::Running);
    inspector.fail_kill("podman kill failed: permission denied");
    reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert_eq!(
        stored.dispatch_intent.as_ref().map(|i| i.run_id.as_str()),
        Some("orphan-run"),
        "failed kill keeps the intent record"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_clear_abandons_intent_orphan_broker_and_log_failed_kill_keeps_both() {
    // A wrong-run/unconfirmed Started outcome registers the
    // broker and log receiver for the actual run and records
    // it as an intent-only orphan. Reclaim kills its
    // container and clears the confirmed record: the broker
    // and the log receiver must retire with the clear, or
    // the cleared run keeps authorizing OBS operations
    // until its deadline. A failed kill defers the reclaim,
    // so the record, the broker, and the receiver all stand.
    for (label, kill_fails) in [("kept", true), ("cleared", false)] {
        let dir = test_dir(&format!("reclaim-intent-broker-{label}"));
        let mut queue = tmp_queue(&dir);
        let dry = DryRun::new(false);
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry,
            )
            .unwrap();
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let run_id = format!("orphan-{label}-{}-{stamp}", std::process::id());
        let now = now_unix();
        queue
            .lock_entry("foo", "crashed-daemon", now - 3600, &dry)
            .unwrap();
        queue
            .record_dispatch_intent_for("foo", "", &run_id, now - 3600, &dry)
            .unwrap();
        let workdir = crate::test_support::ShortWorkdir::new(&format!("orphan-{label}"));
        let (handle, socket, token) =
            crate::worker_broker::serve_test_broker(workdir.path(), &run_id);
        assert!(crate::worker_log::listen(workdir.path(), &run_id));
        let call = || {
            crate::worker_broker::call_at(&socket, token, &crate::worker_broker::BrokerOp::Branch)
        };
        assert!(call().is_ok(), "{label}: broker serves before reclaim");
        let inspector = FakeInspector::new();
        inspector.state(
            &format!("freshcrab-worker-{run_id}"),
            ContainerState::Running,
        );
        if kill_fails {
            inspector.fail_kill("podman kill failed: permission denied");
        }
        reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap();
        let stored = queue.find("foo").unwrap();
        let logged = crate::worker_log::samples()
            .iter()
            .any(|(id, _)| id == &run_id);
        if kill_fails {
            assert_eq!(
                stored.dispatch_intent.as_ref().map(|i| i.run_id.as_str()),
                Some(run_id.as_str()),
                "failed kill keeps the intent record"
            );
            assert!(call().is_ok(), "failed kill keeps the broker");
            assert!(logged, "failed kill keeps the log receiver");
            crate::worker_broker::abandon(&run_id);
            crate::worker_log::abandon(&run_id);
        } else {
            assert!(
                stored.dispatch_intent.is_none(),
                "confirmed reclaim clears the intent record"
            );
            assert_eq!(stored.status, "escalated");
            assert!(
                call().is_err(),
                "confirmed reclaim clear abandons the orphan broker"
            );
            assert!(!logged, "confirmed reclaim clear abandons the log receiver");
        }
        handle.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn reclaim_preserves_live_unclaimed_request_with_a_fresh_marker() {
    // A live watcher protects the queued request, not just
    // backend selection: the handover is still `requested`,
    // the lock is an hour old and untouched, and the watcher
    // touched its marker just now — the watcher is full and
    // queuing internally, about to claim, so the full reclaim
    // cycle must leave the request alone.
    let (dir, mut queue, _, dry) = hour_old_requested_setup("reclaim-live-request");
    let now = now_unix();
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    assert_eq!(summary.queue_content_silence, 0);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Pending);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.lock.is_some());
    assert!(stored.spawn_record.is_some());
    let handover =
        crate::handover::HandoverFile::read_from(&dir.join("handover").join("run-1.json")).unwrap();
    assert_eq!(handover.state, HANDOVER_STATE_REQUESTED);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_revokes_requested_handover_with_a_stale_marker() {
    // Stale-marker control: the same hour-old requested run,
    // but the watcher has not touched its marker inside the
    // claim window — the watcher is dead or never adopted the
    // signal, so the reclaim revokes the handover and requeues
    // the entry as before.
    let (dir, mut queue, _, dry) = hour_old_requested_setup("reclaim-stale-marker");
    let now = now_unix();
    let handover_dir = dir.join("handover");
    crate::handover::touch_watcher_liveness(&handover_dir, AgentBackend::Muse)
        .expect("touch liveness");
    let stale = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(now - crate::config::DEFAULT_CLAIM_WINDOW_SECS - 1);
    std::fs::File::open(handover_dir.join("muse.alive"))
        .unwrap()
        .set_modified(stale)
        .unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert_eq!(
        queue.outcomes.runs[0].state,
        crate::outcomes::Run::Cancelled
    );
    assert_eq!(summary.queue_parked, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.lock.is_none());
    assert!(stored.spawn_record.is_none());
    assert!(!dir.join("handover").join("run-1.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_does_not_preserve_a_claimed_handover_with_a_fresh_marker() {
    // Claimed control: the same hour-old run with a fresh
    // marker, but the watcher already claimed the handover
    // (renamed to `.claimed.json`, so the recorded path is
    // gone) — a claimed request is not an unclaimed one, so
    // the reclaim revokes it instead of preserving it. The
    // revoke parks the entry for the bounded attestation
    // window first — a completion landing just after the
    // revoke probe must still reach collect — and requeues
    // past the window. Preservation would leave the
    // handover `requested` with its lock; the revoke is
    // the proof the run was not preserved.
    let (dir, mut queue, _, dry) = hour_old_requested_setup("reclaim-claimed");
    let now = now_unix();
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    std::fs::rename(
        dir.join("handover").join("run-1.json"),
        dir.join("handover").join("run-1.claimed.json"),
    )
    .unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.lock.is_some());
    assert!(stored.spawn_record.is_some());
    let revoked_at = now.to_string();
    assert_eq!(stored.revoked_at.as_deref(), Some(revoked_at.as_str()));
    let revoked = read_muse_handover(&dir.join("handover").join("run-1.claimed.json"));
    assert_eq!(revoked.state, "revoked");
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    // Past the window the entry requeues.
    let summary = reclaim_for_cycle(
        &mut queue,
        now + crate::handover::ATTESTATION_WINDOW_SECS + 1,
        &dry,
        &inspector,
        &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS,
    )
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.lock.is_none());
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

/// Collect-then-reclaim with a live, unclaimed request: the
/// stale lock and missing completion would crash the run in
/// collect, but the watcher is live and about to claim it, so
/// collect must park it like the fresh-lock case — and the
/// reclaim that follows must preserve it too. Fails before
/// the collect guard: collect escalates the run.
#[test]
fn collect_preserves_live_unclaimed_request_with_a_fresh_marker() {
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("collect-live-request", "requested", true);
    let now = now_unix();
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let handover =
        crate::handover::HandoverFile::read_from(&dir.join("handover").join("run-1.json")).unwrap();
    assert_eq!(handover.state, HANDOVER_STATE_REQUESTED);
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    assert_eq!(summary.queue_content_silence, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_preserves_live_unclaimed_external_request_with_a_fresh_marker() {
    // External mirror of the Muse guard above: the guard is
    // per backend, so a Muse-only suite leaves the external
    // path unproven — a live external watcher queuing
    // internally must park in collect and preserve in reclaim
    // exactly like a live Muse one.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) = muse_valid_setup_for(
        AgentBackend::External,
        "collect-live-external",
        "requested",
        true,
    );
    let now = now_unix();
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::External)
        .expect("touch liveness");
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.escalated, 0);
    assert_eq!(report.stuck, 0);
    assert_eq!(report.filed, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let handover =
        crate::handover::HandoverFile::read_from(&dir.join("handover").join("run-1.json")).unwrap();
    assert_eq!(handover.state, HANDOVER_STATE_REQUESTED);
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    assert_eq!(summary.queue_content_silence, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_crashes_request_with_a_stale_marker_then_reclaim_has_nothing() {
    // Stale-marker control: the same hour-old requested run,
    // but the watcher has not touched its marker inside the
    // claim window — collect crashes it as before, and the
    // reclaim that follows finds nothing reclaimable.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("collect-stale-marker", "requested", true);
    let now = now_unix();
    let handover_dir = dir.join("handover");
    crate::handover::touch_watcher_liveness(&handover_dir, AgentBackend::Muse)
        .expect("touch liveness");
    let stale = std::time::SystemTime::UNIX_EPOCH
        + std::time::Duration::from_secs(now - crate::config::DEFAULT_CLAIM_WINDOW_SECS - 1);
    std::fs::File::open(handover_dir.join("muse.alive"))
        .unwrap()
        .set_modified(stale)
        .unwrap();
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.handoff.is_some());
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_crashes_claimed_request_with_a_fresh_marker_then_reclaim_has_nothing() {
    // Claimed control: the same hour-old run with a fresh
    // marker, but the watcher already claimed the handover
    // (renamed to `.claimed.json`) — a claimed request is not
    // an unclaimed one, so collect crashes it as before and
    // the reclaim that follows finds nothing reclaimable.
    let (dir, mut queue, dry, _workdir, _completion, _verdict) =
        muse_valid_setup("collect-claimed", "requested", true);
    let now = now_unix();
    crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
        .expect("touch liveness");
    std::fs::rename(
        dir.join("handover").join("run-1.json"),
        dir.join("handover").join("run-1.claimed.json"),
    )
    .unwrap();
    let report = muse_collect(&mut queue, &dry, &mut None);
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_none());
    assert!(stored.handoff.is_some());
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_skips_kill_for_gone_container() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-gone", 1000);
    // No state canned: the fake defaults to Gone, the `--rm`
    // case — the container is already gone when reclaim looks.
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_defers_when_kill_fails() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-kill-fail", 1000);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    inspector.fail_kill("podman kill failed (exit status: 125): permission denied");
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(inspector.killed.borrow().as_slice(), ["c1"]);
    // The reclaim deferred (the heartbeat made the lock
    // fresh), and the content has been frozen for the reclaim
    // window, so the same pass escalates for human judgment —
    // with the spawn record kept, so triage sees the
    // container that could not be killed. The next cycle
    // retries the kill only after a human re-queues it.
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.lock.is_none());
    assert!(stored.spawn_record.is_some());
    assert_eq!(summary.queue_content_silence, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_reclaims_when_kill_reports_no_such_container() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-kill-raced", 1000);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    inspector.fail_kill("podman kill failed (exit status: 125): no such container");
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert_eq!(inspector.killed.borrow().as_slice(), ["c1"]);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_defers_when_kill_reports_no_such_file() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-kill-nosuchfile", 1000);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    inspector.fail_kill(
        "podman kill failed (exit status: 125): no such file or directory: /run/containers/storage",
    );
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(inspector.killed.borrow().as_slice(), ["c1"]);
    // A storage/config failure is not a raced `--rm` exit:
    // the container may still be live, so the reclaim
    // defers and the spawn record is kept for triage.
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_defers_when_inspect_fails() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-inspect-fail", 1000);
    let inspector = FakeInspector::new();
    inspector.fail_inspect("podman inspect failed: boom");
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert!(inspector.killed.borrow().is_empty());
    // Same deferral-then-escalation as the kill-failure case:
    // the reclaim deferred, the frozen content escalated.
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.spawn_record.is_some());
    assert_eq!(summary.queue_content_silence, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_kills_nothing_for_muse_spawn() {
    let dir = test_dir("reclaim-muse");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue.lock_entry("foo", "worker-1", 1000, &dry).unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", "/tmp/handover/run-1.json", "/tmp/run-1"),
            &dry,
        )
        .unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_handover_and_no_spawn_runs_need_no_podman() {
    // The kill pass inspects only container-bearing
    // runs: with inspect failing outright (podman
    // absent, the shipped image / handover-only daemon),
    // a muse spawn and a no-spawn dispatch-intent orphan
    // still reclaim — neither has a container to
    // confirm. A bearing run defers on the same failure
    // (covered by the orphan-kill tests above).
    let dir = test_dir("reclaim-no-podman");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue.lock_entry("foo", "worker-1", 1000, &dry).unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", "/tmp/handover/run-1.json", "/tmp/run-1"),
            &dry,
        )
        .unwrap();
    let inspector = FakeInspector::new();
    inspector.fail_inspect("cannot run podman inspect: No such file or directory");
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1, "muse spawn deferred on podman");
    assert!(inspector.killed.borrow().is_empty());
    let _ = std::fs::remove_dir_all(&dir);

    let dir = test_dir("reclaim-no-podman-intent");
    let mut queue = tmp_queue(&dir);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.lock_entry("foo", "dispatcher", 1000, &dry).unwrap();
    queue
        .record_dispatch_intent_with_backend_for("foo", "", "orphan-run", 1000, None, &dry)
        .unwrap();
    let inspector = FakeInspector::new();
    inspector.fail_inspect("cannot run podman inspect: No such file or directory");
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert!(
        stored.dispatch_intent.is_none(),
        "no-spawn intent orphan kept beside a podman failure"
    );
    assert_eq!(summary.queue_parked, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

fn write_muse_handover(handover_dir: &std::path::Path, run_id: &str) -> std::path::PathBuf {
    let workdir = handover_dir.join("work").join(run_id);
    std::fs::create_dir_all(&workdir).unwrap();
    let file = HandoverFile {
        run_id: run_id.to_string(),
        backend: AgentBackend::Muse,
        package: "foo".to_string(),
        instance: "default".into(),
        factory_version: "1.9".to_string(),
        upstream_version: "2.0".to_string(),
        target: Target::Factory,
        kind: UpdateKind::Routine,
        brief_text: "brief".to_string(),
        plan: factory_plan(),
        handoff: None,
        handoff_decision: None,
        workdir: workdir.to_string_lossy().into_owned(),
        worktree: None,
        completion_path: workdir
            .join("completion.json")
            .to_string_lossy()
            .into_owned(),
        verdict_path: workdir.join("verdict.json").to_string_lossy().into_owned(),
        log_path: workdir.join("agent-log.txt").to_string_lossy().into_owned(),
        heartbeat: HandoverHeartbeat {
            package: "foo".to_string(),
            instance: String::new(),
        },
        max_run_secs: 21_600,
        observer_reservation: None,
        expected_grader: String::new(),
        config_path: String::new(),
        queue_path: String::new(),
        state: "requested".to_string(),
        created_at: "2026-12-12T09:58:29Z".to_string(),
        revoked: None,
    };
    let path = handover_dir.join(format!("{run_id}.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    path
}

fn read_muse_handover(path: &std::path::Path) -> HandoverFile {
    let text = std::fs::read_to_string(path).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn muse_spawn_setup(
    tag: &str,
    locked_at: u64,
) -> (std::path::PathBuf, Queue, DryRun, std::path::PathBuf) {
    let dir = test_dir(tag);
    let handover_dir = dir.join("handover");
    std::fs::create_dir_all(&handover_dir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue
        .lock_entry("foo", "worker-1", locked_at, &dry)
        .unwrap();
    let handover_path = write_muse_handover(&handover_dir, "run-1");
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", &handover_path.to_string_lossy(), "/tmp/run-1"),
            &dry,
        )
        .unwrap();
    (dir, queue, dry, handover_path)
}

#[test]
fn reclaim_revokes_claimed_muse_handover() {
    let (dir, mut queue, dry, handover_path) = muse_spawn_setup("reclaim-muse-revoke", 1000);
    // The watcher claimed the file: the live file is the
    // claimed variant, the recorded path is gone (rename).
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&handover_path, &claimed).unwrap();
    let inspector = FakeInspector::new();
    // First reclaim parks: a completion landing just after the
    // revoke probe must still reach collect, so the spawn
    // survives for the bounded attestation window.
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    assert_eq!(stored.revoked_at.as_deref(), Some("4600"));
    // Past the window with no completion ever landing, the
    // second reclaim clears the spawn and requeues.
    let summary = reclaim_for_cycle(&mut queue, 8201, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    assert!(stored.revoked_at.is_none());
    let revoked = read_muse_handover(&claimed);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, "revoked");
    assert!(!handover_path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn matching_claim_keeps_reclaimed_spawn_collectible_after_reload() {
    let dir = test_dir("spawn-claim-race");
    let dry = DryRun::new(false);
    let mut queue = tmp_queue(&dir);
    let id = "spawn-claim-race";
    queue.add(leap_entry(), DedupChecks::none(), &dry).unwrap();
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue.lock_entry("foo", "worker", 1000, &dry).unwrap();
    let spawn = SpawnRecord::new(id, "c1", "c1", dir.to_str().unwrap());
    queue
        .record_spawn_for("foo", "", spawn.clone(), &dry)
        .unwrap();
    queue.save(&dry).unwrap();
    let mut cli = Queue::open_read(queue.path()).unwrap();
    let (receiver, sender) = std::os::unix::net::UnixDatagram::pair().unwrap();
    receiver.set_nonblocking(true).unwrap();
    assert!(crate::worker_log::register(
        id,
        crate::worker_log::ReportSockets::test(receiver)
    ));
    let report = queue
        .reclaim_stale(now_unix(), &dry, &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap();
    assert_eq!(report.requeued, 1);
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    cli.claim_entry_for("foo", "", "worker", Some(id), &dry)
        .unwrap();
    assert_eq!(
        cli.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    );
    queue.save(&dry).unwrap();
    queue.load().unwrap();
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "in_progress");
    assert_eq!(
        entry.lock.as_ref().unwrap().external_run.as_deref(),
        Some(id)
    );
    assert_eq!(entry.spawn_record.as_ref(), Some(&spawn));
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Pending);
    sender.send(b"build").unwrap();
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 1 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &crash_worker(&leap_gateway(), &DryRunExecutor, &dry),
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // The original lock's item window has expired.
    assert_eq!(report.escalated, 1);
    queue.load().unwrap();
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    assert_eq!(queue.outcomes.runs.len(), 1);
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Failed);
    assert!(sender.send(b"file").is_err());
    crate::worker_log::abandon(id);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn matching_claim_keeps_muse_target_until_definitive_clear() {
    let (dir, mut queue, dry, target) = competing_muse_claim("muse-claim-race");
    queue.save(&dry).unwrap();
    queue.load().unwrap();
    assert!(target.exists());
    assert!(queue.pending_target_cleanups().is_empty());
    assert!(queue.find("foo").unwrap().spawn_record.is_some());
    queue.clear_spawn_for("foo", "", &dry).unwrap();
    #[cfg(unix)]
    assert!(!target.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

fn competing_muse_claim(tag: &str) -> (std::path::PathBuf, Queue, DryRun, std::path::PathBuf) {
    let (dir, mut queue, dry, _) = muse_spawn_setup(tag, 1000);
    let target = crate::handover::muse_worktree_path(&dir, "run-1").join("target");
    std::fs::create_dir_all(&target).unwrap();
    queue.save(&dry).unwrap();
    let mut cli = Queue::open_read(queue.path()).unwrap();
    let report = queue
        .reclaim_stale(now_unix(), &dry, &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap();
    assert_eq!(report.requeued, 1);
    cli.claim_entry_for("foo", "", "worker-1", Some("run-1"), &dry)
        .unwrap();
    assert_eq!(
        cli.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    );
    (dir, queue, dry, target)
}

#[test]
fn superseded_muse_spawn_stays_cleared_and_releases_its_target() {
    for local in [true, false] {
        let (dir, mut queue, dry, target) = competing_muse_claim("muse-claim-lost");
        if local {
            queue
                .claim_entry_for("foo", "", "local", Some("new"), &dry)
                .unwrap();
            queue
                .record_spawn_for("foo", "", SpawnRecord::new("new", "c2", "c2", "work"), &dry)
                .unwrap();
        } else {
            let mut cli = Queue::open_read(queue.path()).unwrap();
            cli.set_status("foo", "blocked", &dry).unwrap();
            assert_eq!(
                cli.save_if_unmodified(&dry).unwrap(),
                crate::queue::GuardedSave::Written
            );
        }
        queue.save(&dry).unwrap();
        queue.load().unwrap();
        let entry = queue.find("foo").unwrap();
        if local {
            assert_eq!(entry.lock.as_ref().unwrap().locked_by, "local");
            assert_eq!(entry.spawn_record.as_ref().unwrap().run_id, "new");
        } else {
            assert_eq!(entry.status, "blocked");
            assert!(entry.spawn_record.is_none());
            assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Failed);
        }
        queue.sweep_pending_target_cleanups(&dry);
        #[cfg(unix)]
        assert!(!target.exists());
        assert!(queue.pending_target_cleanups().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn reclaim_keeps_claimed_newly_revoked_run_worktree_target() {
    // The lifecycle race: a stale takeover or
    // reclaim publishes `revoked` and clears the spawn in the
    // same cycle — but the file state proves only that the
    // daemon wrote the revoke, not that the watcher observed
    // it or the worker stopped. A claimed, newly revoked run
    // keeps its build cache: the spawn clears so the entry
    // re-queues, but the `target/` deletion defers until the
    // watcher reports the terminal stop. The keep pin runs on
    // every platform (on non-Unix the cleanup skips outright);
    // the pending-list pin proves the deferral itself.
    let (dir, mut queue, dry, handover_path) =
        muse_spawn_setup("reclaim-muse-revoked-keeps-target", 1000);
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&handover_path, &claimed).unwrap();
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    let inspector = FakeInspector::new();
    // First reclaim parks for the attestation window: the
    // spawn stays, so no cleanup is deferred yet.
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    assert!(queue.pending_target_cleanups().is_empty());
    // Past the window the spawn clears so the entry
    // re-queues, but the `target/` deletion still defers
    // until the watcher reports the terminal stop.
    let summary = reclaim_for_cycle(&mut queue, 8201, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let revoked = read_muse_handover(&claimed);
    assert_eq!(revoked.revoked.as_deref(), Some("reclaimed stale lock"));
    assert_eq!(revoked.state, "revoked");
    assert!(
        worktree.join("target").join("debug").join("foo").exists(),
        "a claimed, newly revoked run keeps its build cache until the watcher stops it"
    );
    assert_eq!(queue.pending_target_cleanups().len(), 1);
    assert_eq!(queue.pending_target_cleanups()[0].run_id, "run-1");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_sweeps_deferred_target_cleanup_after_watcher_failed() {
    // The deferred half of the lifecycle fix: once the watcher
    // observes the revoke, stops the worker and reports the
    // terminal stop (`failed`), the next reclaim cycle deletes
    // the deferred build cache — the stop acknowledgement the
    // first cycle could not wait for. Only the deletion
    // itself is Unix-gated — without a confined walk the
    // cleanup skips and the target stays, so the requeue,
    // parked and pending-list pins run on every platform.
    let (dir, mut queue, dry, handover_path) =
        muse_spawn_setup("reclaim-muse-sweep-deferred-target", 1000);
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&handover_path, &claimed).unwrap();
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    let inspector = FakeInspector::new();
    // First reclaim parks for the attestation window; past
    // the window the spawn clears, the entry requeues, and
    // the `target/` deletion defers to the sweep.
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    let summary = reclaim_for_cycle(&mut queue, 8201, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert!(
        worktree.join("target").join("debug").join("foo").exists(),
        "the newly revoked run keeps its build cache"
    );
    assert_eq!(queue.pending_target_cleanups().len(), 1);
    // The watcher stops the worker and reports the terminal
    // stop: the claimed file reads `failed`.
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&claimed).unwrap()).unwrap();
    value["state"] = serde_json::Value::String("failed".to_string());
    std::fs::write(&claimed, serde_json::to_string(&value).unwrap()).unwrap();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    #[cfg(unix)]
    assert!(
        !worktree.join("target").exists(),
        "the watcher-confirmed stop releases the deferred build cache"
    );
    #[cfg(not(unix))]
    assert!(
        worktree.join("target").exists(),
        "the sweep drops the deferred entry without a confined walk"
    );
    assert!(queue.pending_target_cleanups().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clear_spawn_for_keeps_target_for_a_requested_run() {
    // The funnel's terminality guard, direct: a run whose
    // handover still reads `requested` has not finished and
    // its worker may still be building — the spawn clears
    // but the cache stays, deferred to the reclaim sweep.
    let (dir, mut queue, dry, _handover_path) =
        muse_spawn_setup("clear-spawn-keeps-requested-target", 1000);
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    let cleared = queue.clear_spawn_for("foo", "", &dry).unwrap();
    assert!(cleared.is_some());
    queue.save(&dry).unwrap();
    queue.load().unwrap();
    assert_eq!(queue.outcomes.runs[0].state, crate::outcomes::Run::Unknown);
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    assert!(
        worktree.join("target").join("debug").join("foo").exists(),
        "clearing a requested run keeps its build cache"
    );
    assert_eq!(queue.pending_target_cleanups().len(), 1);
    assert_eq!(
        queue.pending_target_cleanups()[0].handover_path,
        dir.join("handover").join("run-1.json").to_str().unwrap()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clear_spawn_for_removes_target_for_a_failed_run() {
    // The funnel's terminality guard, direct: a run the
    // watcher already terminal-stopped (`failed`) has no live
    // build left to race, so the cache goes with the spawn
    // and nothing defers. Only the deletion itself is
    // Unix-gated — without a confined walk the cleanup skips
    // and the target stays, so the spawn-cleared and
    // no-deferral pins run on every platform.
    let (dir, mut queue, dry, handover_path) =
        muse_spawn_setup("clear-spawn-removes-failed-target", 1000);
    let mut value: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&handover_path).unwrap()).unwrap();
    value["state"] = serde_json::Value::String("failed".to_string());
    std::fs::write(&handover_path, serde_json::to_string(&value).unwrap()).unwrap();
    let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
    std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
    std::fs::write(
        worktree.join("target").join("debug").join("foo"),
        "build artifact",
    )
    .unwrap();
    let cleared = queue.clear_spawn_for("foo", "", &dry).unwrap();
    assert!(cleared.is_some());
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    #[cfg(unix)]
    assert!(
        !worktree.join("target").exists(),
        "clearing a watcher-stopped run removes its build cache"
    );
    #[cfg(not(unix))]
    assert!(
        worktree.join("target").exists(),
        "clearing a watcher-stopped run skips the target without a confined walk"
    );
    assert!(queue.pending_target_cleanups().is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_escalates_when_the_revoke_fails_permanently() {
    // A malformed handover file fails the revoke the same way
    // every cycle: the entry is escalated for triage instead
    // of pinned in_progress with its stale lock forever. The
    // malformed file stays for the human, and the spawn
    // record stands: revoke never resolved the run.
    let (dir, mut queue, dry, handover_path) = muse_spawn_setup("reclaim-muse-revoke-fails", 1000);
    std::fs::write(&handover_path, "{not json").unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.lock.is_none());
    assert_eq!(
        stored.spawn_record.as_ref().map(|s| s.run_id.as_str()),
        Some("run-1"),
        "permanent revoke failure keeps the spawn record"
    );
    assert!(
        stored
            .escalation_reason
            .as_deref()
            .unwrap()
            .contains("permanently unreadable"),
        "{:?}",
        stored.escalation_reason
    );
    assert!(handover_path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_removes_unclaimed_muse_handover() {
    // Preservation pin, not a revoke discriminator: the
    // unclaimed case removes the file; only the claimed case
    // revokes.
    let (dir, mut queue, dry, handover_path) = muse_spawn_setup("reclaim-muse-remove", 1000);
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert!(!handover_path.exists());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.spawn_record.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_revokes_escalated_muse_handover_with_intent_reason() {
    let (dir, mut queue, dry, handover_path) = muse_spawn_setup("reclaim-muse-intent", 1000);
    queue
        .record_action_intent_for("foo", "", "file", &dry)
        .unwrap();
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&handover_path, &claimed).unwrap();
    let inspector = FakeInspector::new();
    // First reclaim parks for the attestation window instead
    // of escalating on the intent at once.
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_parked, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    // Past the window the intent arm escalates as before.
    let summary = reclaim_for_cycle(&mut queue, 8201, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_parked, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.spawn_record.is_none());
    let revoked = read_muse_handover(&claimed);
    assert_eq!(
        revoked.revoked.as_deref(),
        Some("reclaimed with unreconciled action intent: file")
    );
    assert_eq!(revoked.state, "revoked");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_keeps_completed_muse_run_parked() {
    let (dir, mut queue, dry, handover_path) = muse_spawn_setup("reclaim-muse-done", 1000);
    // The worker finished and the watcher marked the pair
    // `completed`, so the next cycle collects it instead of
    // reclaiming the spawn and the handover away from under
    // it. The file lives at the claimed variant (Low 1):
    // the watcher claimed it by rename before the worker
    // finished. A completion sidecar alone would not park
    // it — only the watcher-attested state does.
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&handover_path, &claimed).unwrap();
    std::fs::write(
        dir.join("handover")
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    let mut finished = read_muse_handover(&claimed);
    finished.state = "completed".to_string();
    std::fs::write(&claimed, serde_json::to_string_pretty(&finished).unwrap()).unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    let untouched = read_muse_handover(&claimed);
    assert_eq!(untouched.revoked, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_does_not_escalate_finished_muse_run_for_content_silence() {
    // Low 2: collect heartbeats a parked Muse lock fresh each
    // cycle, so a finished run's content freezes while its
    // lock stays fresh — without the exemption the same pass
    // would escalate it for content silence and park it out
    // of collect's reach. The heartbeat below models that
    // collect pass; the run must stay parked, un-escalated.
    let (dir, mut queue, dry, handover_path) = muse_spawn_setup("reclaim-muse-silence", 1000);
    let claimed = dir.join("handover").join("run-1.claimed.json");
    std::fs::rename(&handover_path, &claimed).unwrap();
    std::fs::write(
        dir.join("handover")
            .join("work")
            .join("run-1")
            .join("completion.json"),
        "{}",
    )
    .unwrap();
    // The run is watcher-completed, not merely sidecarred:
    // only the attested state earns the exemption.
    let mut finished = read_muse_handover(&claimed);
    finished.state = "completed".to_string();
    std::fs::write(&claimed, serde_json::to_string_pretty(&finished).unwrap()).unwrap();
    queue
        .heartbeat_entry_for("foo", "", None, HandoffProgress::default(), 4600, &dry)
        .unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_content_silence, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    assert!(stored.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_content_silence_skips_outstanding_cancellation_and_continues() {
    use crate::queue::CancelPhase;

    for phase in [
        CancelPhase::Requested,
        CancelPhase::Uncertain,
        CancelPhase::NeedsReview,
        CancelPhase::Completed,
        CancelPhase::Failed,
        CancelPhase::Escalated,
    ] {
        let (dir, mut queue, dry, _) = muse_spawn_setup("cancel-frozen-progress", 1000);
        let mut other = leap_entry();
        other.package = "other".into();
        queue.add(other, DedupChecks::none(), &dry).unwrap();
        queue.set_status("other", "in_progress", &dry).unwrap();
        queue.lock_entry("other", "worker-2", 1000, &dry).unwrap();
        for package in ["foo", "other"] {
            queue
                .heartbeat_entry_for(
                    package,
                    "",
                    Some("validate".into()),
                    HandoffProgress::default(),
                    1000,
                    &dry,
                )
                .unwrap();
        }
        request_cancel(&mut queue, &dry);
        let requested = queue.find("foo").unwrap().clone();
        if phase != CancelPhase::Requested {
            queue
                .reconcile_cancel(&requested, phase, 4500, &dry)
                .unwrap();
        }
        for package in ["foo", "other"] {
            queue
                .heartbeat_entry_for(package, "", None, HandoffProgress::default(), 4600, &dry)
                .unwrap();
        }
        let before = queue.find("foo").unwrap().clone();
        assert!(before.spawn_record.is_some());
        assert!(before.lock.as_ref().unwrap().content_silent_updater(4600));
        let inspector = FakeInspector::new();
        let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
            crate::config::DEFAULT_CLAIM_WINDOW_SECS
        })
        .unwrap_or_else(|e| panic!("{phase:?}: {e}"));
        assert_eq!(summary.queue_content_silence, 1);
        assert!(inspector.killed.borrow().is_empty());
        assert_eq!(queue.find("foo").unwrap(), &before);
        let disk = Queue::open_read(queue.path()).unwrap();
        assert_eq!(disk.find("foo").unwrap(), &before);
        assert_eq!(disk.find("other").unwrap().status, "escalated");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[test]
fn reclaim_escalates_unfinished_muse_run_for_content_silence() {
    // Control for the exemption above: an unfinished run with
    // the same fresh lock and frozen content still escalates
    // — the exemption is completion-specific, not a blanket
    // Muse pass.
    let (dir, mut queue, dry, _handover_path) = muse_spawn_setup("reclaim-muse-silence-live", 1000);
    queue
        .heartbeat_entry_for("foo", "", None, HandoffProgress::default(), 4600, &dry)
        .unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_content_silence, 1);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_kills_nothing_for_fresh_spawn() {
    let (dir, mut queue, dry) = spawn_setup("reclaim-fresh", 4600);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_kills_nothing_without_spawn() {
    let dir = test_dir("reclaim-no-spawn");
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    queue
        .add(leap_entry(), DedupChecks::none(), &dry)
        .expect("queue add");
    queue.set_status("foo", "in_progress", &dry).unwrap();
    queue.lock_entry("foo", "worker-1", 1000, &dry).unwrap();
    let inspector = FakeInspector::new();
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reclaim_kill_is_dry_run_gated() {
    let (dir, mut queue, _live) = spawn_setup("reclaim-dry", 1000);
    let dry = DryRun::new(true);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    let summary = reclaim_for_cycle(&mut queue, 4600, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    assert!(inspector.killed.borrow().is_empty());
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "in_progress");
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn interrupted_kill_preserves_validated_completion_across_restart() {
    kill_completion_race(true);
}

#[test]
fn acknowledged_kill_preserves_validated_completion_across_restart() {
    kill_completion_race(false);
}

fn kill_completion_race(interrupted: bool) {
    use crate::queue::CancelPhase;
    struct Race<'a> {
        done: std::cell::Cell<bool>,
        terminal: ContainerState,
        workdir: &'a std::path::Path,
        completion: &'a CompletionFile,
    }
    impl ContainerInspector for Race<'_> {
        fn inspect(&self, _: &str) -> Result<ContainerState, String> {
            Ok(if self.done.get() {
                self.terminal
            } else {
                ContainerState::Running
            })
        }
        fn kill(&self, _: &str) -> Result<(), String> {
            assert!(!self.done.replace(true));
            write_completion(self.workdir, self.completion);
            Ok(())
        }
        fn arm_workdir_watchdog(
            &self,
            _workdir: &std::path::Path,
            _container_id: &str,
            _container_name: &str,
        ) -> Result<bool, String> {
            Ok(true)
        }
    }
    for terminal in [
        ContainerState::Exited { exit_code: 137 },
        ContainerState::Gone,
    ] {
        for case in ["valid", "no-filing", "wrong-run"] {
            let (dir, mut queue, dry, workdir, mut completion) = valid_setup("kill-completion");
            queue.lock_entry("foo", "worker", now_unix(), &dry).unwrap();
            request_cancel(&mut queue, &dry);
            completion.tokens_input = Some(1_000_000);
            completion.tokens_cache_read = Some(0);
            completion.tokens_cache_write = Some(0);
            completion.tokens_out = Some(50);
            completion.model = Some("test-model".into());
            if case == "no-filing" {
                completion.pending_filing = None;
            }
            if case == "wrong-run" {
                completion.run_id = "other".into();
            }
            let inspector = Race {
                done: false.into(),
                terminal,
                workdir: &workdir,
                completion: &completion,
            };
            let mut settings = ObserverSettings {
                action_unit_model: "test-model".into(),
                ..Default::default()
            };
            settings.model_prices.insert(
                "test-model".into(),
                ModelPrice {
                    input_per_million_micros: 1000,
                    output_per_million_micros: 5000,
                },
            );
            let store = queue.path().to_owned();
            let mut observer = Observer::initialize(&settings, &store, &dry).unwrap();
            let gateway = leap_gateway();
            let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
            let config = Config {
                report_only: false,
                ..test_config()
            };
            if interrupted {
                let fake = FakeInspector::new();
                fake.state("c1", ContainerState::Running);
                let entry = queue.find("foo").unwrap().clone();
                assert!(
                    cancellation::inspect(
                        &mut queue,
                        &entry,
                        entry.spawn_record.as_ref().unwrap(),
                        &InterruptedKill(&fake, &store),
                        &dry,
                        false,
                        None
                    )
                    .is_err()
                );
                assert_eq!(fake.killed.borrow().len(), 1);
                write_completion(&workdir, &completion);
                inspector.done.set(true);
                drop(queue);
                queue = Queue::open(&store).unwrap();
                assert_eq!(
                    queue
                        .find("foo")
                        .unwrap()
                        .cancellation
                        .as_ref()
                        .unwrap()
                        .kill,
                    crate::queue::KillProgress::Attempting
                );
            }
            collect_runs(
                &mut queue,
                &mut Some(&mut observer),
                &config,
                &dry,
                false,
                &worker,
                &inspector,
                now_unix(),
                true,
                crate::live_gate::LiveGate::resolve(&config, &dry, false),
            )
            .unwrap();
            drop(queue);
            let mut queue = Queue::open(&store).unwrap();
            let entry = queue.find("foo").unwrap();
            assert_eq!(
                entry.cancellation.as_ref().unwrap().phase,
                if case == "wrong-run" {
                    CancelPhase::Uncertain
                } else {
                    CancelPhase::Completed
                }
            );
            assert!(entry.spawn_record.is_some());
            for _ in 0..2 {
                collect_finished_runs(
                    &mut queue,
                    &mut Some(&mut observer),
                    &config,
                    &dry,
                    false,
                    &worker,
                    &inspector,
                    now_unix(),
                    crate::live_gate::LiveGate::resolve(&config, &dry, false),
                )
                .unwrap();
                drop(queue);
                queue = Queue::open(&store).unwrap();
                observer = Observer::load(&settings, &store, &dry).unwrap();
            }
            let entry = queue.find("foo").unwrap();
            assert_eq!(entry.pending_filing.is_some(), case == "valid");
            assert_eq!(entry.spawn_record.is_some(), case == "wrong-run");
            assert_eq!(
                observer.spent_in_current_month(),
                if case == "wrong-run" {
                    (0, 0)
                } else {
                    (1_000_050, 1000)
                }
            );
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

#[test]
fn cancellation_racing_container_completion_collects_spend_once() {
    struct RacingInspector {
        done: std::cell::Cell<bool>,
        workdir: std::path::PathBuf,
        completion: CompletionFile,
    }
    impl ContainerInspector for RacingInspector {
        fn inspect(&self, id: &str) -> Result<ContainerState, String> {
            assert_eq!(id, "c1");
            Ok(if self.done.get() {
                ContainerState::Gone
            } else {
                ContainerState::Running
            })
        }
        fn kill(&self, _: &str) -> Result<(), String> {
            write_completion(&self.workdir, &self.completion);
            self.done.set(true);
            Err("no such container".into())
        }
        fn arm_workdir_watchdog(
            &self,
            _workdir: &std::path::Path,
            _container_id: &str,
            _container_name: &str,
        ) -> Result<bool, String> {
            Ok(true)
        }
    }
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup_factory("cancel-spend");
    let before_downtime = now_unix() - 7200;
    queue
        .lock_entry("foo", "worker", before_downtime, &dry)
        .unwrap();
    request_cancel(&mut queue, &dry);
    completion.tokens_input = Some(100);
    completion.tokens_cache_read = Some(0);
    completion.tokens_cache_write = Some(0);
    completion.tokens_out = Some(50);
    completion.model = Some("anthropic/claude-opus-4-1".into());
    let mut settings = ObserverSettings {
        action_unit_model: completion.model.clone().unwrap(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        settings.action_unit_model.clone(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue.path(), &dry).unwrap();
    let inspector = RacingInspector {
        done: std::cell::Cell::new(false),
        workdir,
        completion,
    };
    let gateway = factory_gateway();
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let mut config = test_config();
    config.report_only = false;
    config.daily_sr_cap = Some(0);
    collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        before_downtime,
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    )
    .unwrap();
    assert_eq!(observer.spent_in_current_month().0, 0);
    let mut other = factory_entry();
    other.package = "stale".into();
    queue.add(other, DedupChecks::none(), &dry).unwrap();
    queue.set_status("stale", "in_progress", &dry).unwrap();
    queue
        .lock_entry("stale", "worker", now_unix(), &dry)
        .unwrap();
    queue.save(&dry).unwrap();
    let store = queue.path().to_owned();
    drop(queue);
    let mut queue = Queue::open(&store).unwrap();
    let later = now_unix() + 86400;
    let capped = queue.find("foo").unwrap().clone();
    assert_eq!(
        capped.cancellation.as_ref().unwrap().phase,
        crate::queue::CancelPhase::Completed
    );
    assert!(capped.spawn_record.is_some());
    assert!(capped.lock.as_ref().unwrap().reclaimable(now_unix()));
    assert!(
        queue
            .claim_entry_for("foo", "", "replacement", Some("run-2"), &dry)
            .is_err()
    );
    assert_eq!(queue.find("foo").unwrap(), &capped);
    assert!(queue.reclaimable_spawns(later).is_empty());
    let summary = crate::daemon::reclaim_at_startup(&mut queue, later, &dry, &|_| 0).unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert_eq!(queue.find("stale").unwrap().status, "pending");
    assert_eq!(queue.find("foo").unwrap(), &capped);
    assert!(!queue.pending().iter().any(|e| e.package == "foo"));
    queue
        .heartbeat_entry_for(
            "foo",
            "",
            Some("validate".into()),
            HandoffProgress::default(),
            later,
            &dry,
        )
        .unwrap();
    let silent = later + 3600;
    queue
        .heartbeat_entry_for("foo", "", None, HandoffProgress::default(), silent, &dry)
        .unwrap();
    let frozen = queue.find("foo").unwrap().clone();
    assert!(frozen.lock.as_ref().unwrap().content_silent_updater(silent));
    let summary = crate::daemon::reclaim_at_startup(&mut queue, silent, &dry, &|_| 0).unwrap();
    assert_eq!(summary.queue_content_silence, 0);
    assert_eq!(queue.find("foo").unwrap(), &frozen);
    for _ in 0..2 {
        collect_finished_runs(
            &mut queue,
            &mut Some(&mut observer),
            &test_config(),
            &dry,
            false,
            &worker,
            &inspector,
            silent,
            crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
        )
        .unwrap();
    }
    assert_eq!(observer.spent_in_current_month().0, 150);
    assert!(queue.find("foo").unwrap().pending_filing.is_some());
    let disk = Queue::open_read(&store).unwrap();
    let runs: Vec<_> = disk
        .outcomes
        .runs
        .iter()
        .filter(|r| r.package == "foo")
        .collect();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].state, crate::outcomes::Run::Ready);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn collect_valid_completion_commits_metered_spend() {
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("spend");
    completion.tokens_input = Some(1_000_000);
    completion.tokens_cache_read = Some(2_000_000);
    completion.tokens_cache_write = Some(0);
    completion.tokens_out = Some(500_000);
    completion.model = Some("anthropic/claude-opus-4-1".to_string());
    write_completion(&workdir, &completion);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // A pending filing is not a filed request: the
    // submitter counts it when it files it, so the collect
    // report's filed stays 0 — like the dispatcher's.
    assert_eq!(report.filed, 0);
    // Ledger input folds cache reads and writes into the
    // input count: 1M uncached + 2M cached + 0 written.
    assert_eq!(observer.spent_in_current_month().0, 3_500_000);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_routing_failure_does_not_recollect_or_double_record_spend() {
    // A routing failure on a later entry
    // must not re-collect the entry an earlier entry already
    // routed — its spend would be recorded twice, and its
    // outcome routed twice. The proof is a second collect
    // over the reloaded queue: the first entry stays collected
    // (no spawn on disk) and the ledger holds exactly one
    // overshoot.
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("abort-spend");
    completion.tokens_input = Some(1_000_000);
    completion.tokens_cache_read = Some(2_000_000);
    completion.tokens_cache_write = Some(0);
    completion.tokens_out = Some(500_000);
    completion.model = Some("anthropic/claude-opus-4-1".to_string());
    write_completion(&workdir, &completion);
    // A second, Factory entry whose devel lookup fails auth:
    // its collect returns AuthRejected, which aborts the loop
    // after the first entry routed.
    let workdir2 = dir.join("run-2");
    std::fs::create_dir_all(&workdir2).unwrap();
    let mut bar = QueueEntry::new(
        "bar",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    bar.spawn_record = Some(SpawnRecord::new(
        "run-2",
        "c2",
        "c2",
        workdir2.to_str().unwrap(),
    ));
    queue
        .add(bar, DedupChecks::none(), &dry)
        .expect("queue add");
    let verdict2 = OcrVerdict::go(
        "tree-bar".to_string(),
        "ocr-run-2".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let completion2 = CompletionFile {
        run_id: "run-2".to_string(),
        package: "bar".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree-bar".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv:branches:bar".to_string(),
        pending_filing: Some(PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:bar".to_string(),
            source_packages: vec!["bar".to_string()],
            target_project: "devel:foo".to_string(),
            target_releaseproject: None,
            description: "Update bar to 2.0.".to_string(),
            changes_entry: "- Update to 2.0.\n".to_string(),
            cves: vec![],
            tree: "tree-bar".to_string(),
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
        verdict: Some(verdict2),
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: Some(crate::test_support::clean_rpmcrab_metrics()),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    };
    write_completion(&workdir2, &completion2);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let mut gateway = leap_gateway();
    gateway.devel_project = Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected"));
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    inspector.state("c2", ContainerState::Exited { exit_code: 0 });
    let err = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(err.contains("routing failed"), "unexpected error: {err}");
    // The first entry routed, cleared, and saved before the
    // abort: the reloaded queue holds it collected, pending
    // for the submitter (High 5), with its spend recorded once.
    // The queue holds an exclusive file lock, so the live
    // queue drops before the reload opens the same file.
    drop(queue);
    let mut reloaded = Queue::open(queue_path.to_str().unwrap()).unwrap();
    let foo = reloaded.find("foo").unwrap();
    assert!(foo.spawn_record.is_none());
    assert!(foo.pending_filing.is_some());
    assert_eq!(foo.status, "pending");
    let bar = reloaded.find("bar").unwrap();
    assert!(bar.spawn_record.is_some());
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    // A second collect over the reloaded queue re-collects
    // only the aborted entry — and aborts on it again — while
    // the first entry's spend stays recorded exactly once.
    let err = collect_finished_runs(
        &mut reloaded,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(err.contains("routing failed"), "unexpected error: {err}");
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Observer settings pricing the test grader model at a
/// 100-input / 50-output action-unit estimate (200 micros
/// at the test price), optionally token-capped.
fn grader_observer_settings(token_cap: Option<u64>) -> ObserverSettings {
    let mut settings = ObserverSettings {
        token_cap,
        action_unit_model: "test/model".to_string(),
        action_unit_estimate_input_tokens: 100,
        action_unit_estimate_output_tokens: 50,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "test/model".to_string(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    settings
}

#[test]
fn collect_exhausted_grader_budget_never_launches_the_grader() {
    // Collect reserves the grader estimate before a fresh
    // grade, like dispatch: an exhausted budget denies the
    // fresh grader, the spawner never runs, and nothing
    // spends or stays reserved. The claim change forces a
    // fresh grade (the recorded verdict no longer binds
    // the evidence), so reuse cannot mask the denial.
    struct CountingGrader {
        calls: std::cell::Cell<usize>,
    }
    impl crate::grader::DaemonGrader for CountingGrader {
        fn grade(
            &self,
            _request: &crate::grader::GraderRequest<'_>,
        ) -> crate::grader::GradeOutcome {
            self.calls.set(self.calls.get() + 1);
            crate::grader::GradeOutcome::not_spawned("counting grader must not run".to_string())
        }
        fn model(&self) -> Option<&str> {
            Some("test/model")
        }
    }
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("grader-budget");
    completion
        .pending_filing
        .as_mut()
        .expect("filing")
        .description = "Update foo to 2.0, revised claim.".to_string();
    write_completion(&workdir, &completion);
    let queue_path = dir.join("queue.json");
    let settings = grader_observer_settings(Some(10));
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let gateway = leap_gateway();
    let grader = CountingGrader {
        calls: std::cell::Cell::new(0),
    };
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry)
        .with_daemon_grader(&grader);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(
        grader.calls.get(),
        0,
        "exhausted budget launched the grader"
    );
    assert_eq!(observer.spent_in_current_month(), (0, 0));
    assert_eq!(observer.reserved(), (0, 0));
    assert_eq!(report.filed, 0);
    assert!(
        queue.find("foo").unwrap().pending_filing.is_none(),
        "denied grader still filed"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_pre_spawn_grader_failure_releases_the_reservation() {
    // A fresh grader that fails before spawning (staging,
    // spawn failure) releases its reservation unspent:
    // no estimate lands and no hold leaks.
    struct PreSpawnGrader {
        calls: std::cell::Cell<usize>,
    }
    impl crate::grader::DaemonGrader for PreSpawnGrader {
        fn grade(
            &self,
            _request: &crate::grader::GraderRequest<'_>,
        ) -> crate::grader::GradeOutcome {
            self.calls.set(self.calls.get() + 1);
            crate::grader::GradeOutcome::not_spawned(
                "daemon grader container cannot start: podman run failed".to_string(),
            )
        }
        fn model(&self) -> Option<&str> {
            Some("test/model")
        }
    }
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("grader-prespawn");
    completion
        .pending_filing
        .as_mut()
        .expect("filing")
        .description = "Update foo to 2.0, revised claim.".to_string();
    write_completion(&workdir, &completion);
    let queue_path = dir.join("queue.json");
    let settings = grader_observer_settings(None);
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let gateway = leap_gateway();
    let grader = PreSpawnGrader {
        calls: std::cell::Cell::new(0),
    };
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry)
        .with_daemon_grader(&grader);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(grader.calls.get(), 1, "fresh grader attempted");
    assert_eq!(
        observer.spent_in_current_month(),
        (0, 0),
        "pre-spawn failure charged the estimate"
    );
    assert_eq!(observer.reserved(), (0, 0), "reservation leaked");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_routing_failure_records_exactly_one_grader_estimate() {
    // Grading starts (a spawned run) but a later entry's
    // routing aborts the collect: the per-entry drain
    // commits exactly one grader estimate despite the
    // early exit, and a second collect records no second
    // estimate for the collected entry.
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("grader-abort");
    completion
        .pending_filing
        .as_mut()
        .expect("filing")
        .description = "Update foo to 2.0, revised claim.".to_string();
    write_completion(&workdir, &completion);
    // A second, Factory entry whose devel lookup fails
    // auth: its collect aborts the loop after the first
    // entry graded and routed (the routing-failure shape).
    let workdir2 = dir.join("run-2");
    std::fs::create_dir_all(&workdir2).unwrap();
    let mut bar = QueueEntry::new(
        "bar",
        "1.9",
        "2.0",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    bar.spawn_record = Some(SpawnRecord::new(
        "run-2",
        "c2",
        "c2",
        workdir2.to_str().unwrap(),
    ));
    queue
        .add(bar, DedupChecks::none(), &dry)
        .expect("queue add");
    let verdict2 = OcrVerdict::go(
        "tree-bar".to_string(),
        "ocr-run-2".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let completion2 = CompletionFile {
        run_id: "run-2".to_string(),
        package: "bar".to_string(),
        steps: CompletedSteps::all(),
        gate_stamp_tree: "tree-bar".to_string(),
        identity: Default::default(),
        branch_project: "home:scarabeus_iv:branches:bar".to_string(),
        pending_filing: Some(PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:scarabeus_iv:branches:bar".to_string(),
            source_packages: vec!["bar".to_string()],
            target_project: "devel:foo".to_string(),
            target_releaseproject: None,
            description: "Update bar to 2.0.".to_string(),
            changes_entry: "- Update to 2.0.\n".to_string(),
            cves: vec![],
            tree: "tree-bar".to_string(),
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
        verdict: Some(verdict2),
        tokens_input: None,
        tokens_cache_read: None,
        tokens_cache_write: None,
        tokens_out: None,
        started_at: 1000,
        finished_at: 2000,
        model: None,
        rpmcrab_metrics: Some(crate::test_support::clean_rpmcrab_metrics()),
        rpmcrab_tool: Some("rpmcrab 0.4.7".to_string()),
        log_tail: vec![],
    };
    write_completion(&workdir2, &completion2);
    let queue_path = dir.join("queue.json");
    let settings = grader_observer_settings(None);
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let mut gateway = leap_gateway();
    gateway.devel_project = Err(GeectlError::new(ErrorKind::AuthFailed, "auth rejected"));
    let worker = Worker::new(&gateway, &DryRunExecutor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    inspector.state("c2", ContainerState::Exited { exit_code: 0 });
    let err = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(err.contains("routing failed"), "unexpected error: {err}");
    // Exactly one estimate: 100 input + 50 output tokens,
    // 200 micros at the test price; no reservation held.
    assert_eq!(observer.spent_in_current_month(), (150, 200));
    assert_eq!(observer.reserved(), (0, 0));
    // A second collect re-collects only the aborted entry
    // and records no second grader estimate.
    drop(queue);
    let mut reloaded = Queue::open(queue_path.to_str().unwrap()).unwrap();
    let err = collect_finished_runs(
        &mut reloaded,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap_err();
    assert!(err.contains("routing failed"), "unexpected error: {err}");
    assert_eq!(observer.spent_in_current_month(), (150, 200));
    assert_eq!(observer.reserved(), (0, 0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_ready_to_file_sets_status_pending() {
    // High 5: collect records the filing for an entry parked
    // in_progress, and the submitter files only pending
    // entries — the status must flip, or the filing strands a
    // cycle with a reserved cap slot.
    let (dir, mut queue, dry, workdir, completion) = valid_setup("pending-status");
    write_completion(&workdir, &completion);
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.pending_filing.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_cap_exhausted_cap_stops_second_filing() {
    // High 9: an exhausted cap cap-stops the entry instead of
    // aborting the whole collect — the entry stays parked with
    // its spawn for the next cycle, and its spend is never
    // recorded (both completions carry tokens, only one
    // overshoot lands in the ledger).
    //
    // The first entry is built like valid_setup but with a
    // non-empty instance: a second entry for the same package
    // needs a distinct non-empty instance, or add() treats
    // the empty instance as a wildcard and skips it as
    // already in flight.
    let dir = test_dir("cap-stop");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let mut gateway = factory_gateway();
    // The entries are tagged "first"/"second": the worker
    // resolves each through its own gateway view, so the
    // gateway carries a view per tag (a fresh helper has the
    // same canned answers as the root).
    gateway
        .by_instance
        .insert("first".to_string(), factory_gateway());
    gateway
        .by_instance
        .insert("second".to_string(), factory_gateway());
    let executor = CompletedExecutor;
    let run_worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = factory_entry();
    entry.instance = "first".to_string();
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = run_worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let mut completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    completion.tokens_input = Some(1_000_000);
    completion.tokens_cache_read = Some(2_000_000);
    completion.tokens_cache_write = Some(0);
    completion.tokens_out = Some(500_000);
    completion.model = Some("anthropic/claude-opus-4-1".to_string());
    write_completion(&workdir, &completion);
    // The listener binds in this workdir, and the worktree
    // fixture path is already over the macOS sockaddr_un limit,
    // so use a short workdir and the listener can bind there.
    let workdir2 = crate::test_support::ShortWorkdir::new("cap-run-2");
    let workdir2 = workdir2.path();
    let mut second = factory_entry();
    second.instance = "second".to_string();
    second.status = "in_progress".to_string();
    second.lock = Some(ItemLock::new("worker", now_unix()));
    assert!(crate::worker_log::listen(workdir2, "cap-held-run"));
    second.spawn_record = Some(SpawnRecord::new(
        "cap-held-run",
        "c2",
        "c2",
        workdir2.to_str().unwrap(),
    ));
    queue
        .add(second, DedupChecks::none(), &dry)
        .expect("queue add");
    let mut completion2 = completion.clone();
    completion2.run_id = "cap-held-run".to_string();
    write_completion(workdir2, &completion2);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let mut config = test_config();
    config.report_only = false;
    config.daily_sr_cap = Some(1);
    let mut gateway = factory_gateway();
    // The entries are tagged "first"/"second": the worker
    // resolves each through its own gateway view, so the
    // gateway carries a view per tag (a fresh helper has the
    // same canned answers as the root).
    gateway
        .by_instance
        .insert("first".to_string(), factory_gateway());
    gateway
        .by_instance
        .insert("second".to_string(), factory_gateway());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    inspector.state("c2", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    )
    .unwrap();
    assert_eq!(report.cap_stopped, 1);
    assert!(
        crate::worker_log::samples()
            .iter()
            .any(|(id, s)| id == "cap-held-run" && s.stopped && s.finished_for.is_none())
    );
    crate::worker_log::abandon("cap-held-run");
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "cap-stopped")
    );
    let stored: Vec<&QueueEntry> = queue
        .entries()
        .iter()
        .filter(|e| e.package == "foo")
        .collect();
    assert_eq!(stored.len(), 2);
    let parked = stored
        .iter()
        .find(|e| e.instance == "second")
        .expect("second instance");
    assert!(parked.spawn_record.is_some());
    assert!(parked.pending_filing.is_none());
    assert_eq!(parked.status, "in_progress");
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Two proven-finished ReadyToFile entries (instances
/// "first"/"second", containers c1/c2) with completions
/// written, ready to collect. The first completion carries
/// metered tokens when `first_tokens` — with no observer
/// that defers its settlement instead of cap-stopping.
fn two_finished_entries(tag: &str, first_tokens: bool) -> (std::path::PathBuf, Queue, DryRun) {
    let dir = test_dir(tag);
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let mut gateway = factory_gateway();
    gateway
        .by_instance
        .insert("first".to_string(), factory_gateway());
    gateway
        .by_instance
        .insert("second".to_string(), factory_gateway());
    let executor = CompletedExecutor;
    let run_worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let mut entry = factory_entry();
    entry.instance = "first".to_string();
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry.clone(), DedupChecks::none(), &dry)
        .expect("queue add");
    let run_outcome = run_worker.run(&entry, &mut queue);
    let WorkerOutcome::ReadyToFile { filing, .. } = run_outcome else {
        panic!("expected run() to reach ReadyToFile, got {run_outcome:?}");
    };
    let verdict = OcrVerdict::go(
        filing.tree.clone(),
        "ocr-run-1".to_string(),
        Some("ocr-model".to_string()),
        "2026-12-09T17:30:00Z".to_string(),
    )
    .unwrap();
    let mut completion = collect_completion(
        (*filing).clone(),
        verdict,
        filing.tree.clone(),
        filing.source_project.clone(),
    );
    if first_tokens {
        completion.tokens_input = Some(100);
        completion.tokens_cache_read = Some(0);
        completion.tokens_cache_write = Some(0);
        completion.tokens_out = Some(50);
        completion.model = Some("anthropic/claude-opus-4-1".to_string());
    }
    write_completion(&workdir, &completion);
    let workdir2 = dir.join("run-2");
    std::fs::create_dir_all(&workdir2).unwrap();
    let mut second = factory_entry();
    second.instance = "second".to_string();
    second.status = "in_progress".to_string();
    second.lock = Some(ItemLock::new("worker", now_unix()));
    second.spawn_record = Some(SpawnRecord::new(
        "run-2",
        "c2",
        "c2",
        workdir2.to_str().unwrap(),
    ));
    queue
        .add(second, DedupChecks::none(), &dry)
        .expect("queue add");
    let mut completion2 = completion.clone();
    completion2.run_id = "run-2".to_string();
    completion2.tokens_input = None;
    completion2.tokens_cache_read = None;
    completion2.tokens_cache_write = None;
    completion2.tokens_out = None;
    completion2.model = None;
    write_completion(&workdir2, &completion2);
    queue.save(&dry).unwrap();
    (dir, queue, dry)
}

fn collect_two_finished(queue: &mut Queue, dry: &DryRun) -> Result<DispatchReport, String> {
    let mut gateway = factory_gateway();
    gateway
        .by_instance
        .insert("first".to_string(), factory_gateway());
    gateway
        .by_instance
        .insert("second".to_string(), factory_gateway());
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    inspector.state("c2", ContainerState::Exited { exit_code: 0 });
    let mut config = test_config();
    config.daily_sr_cap = Some(0);
    collect_finished_runs(
        queue,
        &mut None,
        &config,
        dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&config, dry, false),
    )
}

#[test]
fn collect_cap_stop_save_failure_stays_local_to_the_entry() {
    // The finished stamp's save fails for the first
    // cap-stopped entry: collection must not abort before
    // its heartbeat and outcome save, stranding the finished
    // entry behind it. The failure rides `save_failed`, both
    // entries cap-stop, and the later saves persist both
    // finished stamps.
    let (dir, mut queue, dry) = two_finished_entries("cap-save-fail", false);
    crate::atomic::FAIL_RENAME.set(Some(queue.path().into()));
    let report = collect_two_finished(&mut queue, &dry).unwrap();
    assert!(crate::atomic::FAIL_RENAME.take().is_none());
    assert!(report.save_failed, "failed stamp save is reported");
    assert_eq!(report.cap_stopped, 2);
    assert_eq!(
        report
            .outcomes
            .iter()
            .filter(|o| o.outcome == "cap-stopped")
            .count(),
        2
    );
    let disk = Queue::open_read(queue.path()).unwrap();
    for instance in ["first", "second"] {
        let stored = disk
            .entries()
            .iter()
            .find(|e| e.instance == instance)
            .expect("stored entry");
        assert!(stored.pending_filing.is_none());
        assert!(
            stored.spawn_record.as_ref().is_some_and(|s| s.finished),
            "{instance} cap park is proven finished on disk"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_deferred_settlement_save_failure_stays_local_to_the_entry() {
    // Same park-stamp class as the cap stop: deferring the
    // first entry's settlement stamps finished in memory
    // before saving, and a failed save must not abort
    // collection before the finished entry behind it.
    let (dir, mut queue, dry) = two_finished_entries("defer-save-fail", true);
    crate::atomic::FAIL_RENAME.set(Some(queue.path().into()));
    let report = collect_two_finished(&mut queue, &dry).unwrap();
    assert!(crate::atomic::FAIL_RENAME.take().is_none());
    assert!(report.save_failed, "failed deferral save is reported");
    assert_eq!(report.cap_stopped, 1, "second entry still collects");
    let disk = Queue::open_read(queue.path()).unwrap();
    let first = disk
        .entries()
        .iter()
        .find(|e| e.instance == "first")
        .expect("first entry");
    assert!(
        first
            .spawn_record
            .as_ref()
            .is_some_and(|s| s.finished && s.settlement_deferred),
        "deferred park is proven finished on disk"
    );
    let second = disk
        .entries()
        .iter()
        .find(|e| e.instance == "second")
        .expect("second entry");
    assert!(
        second.spawn_record.as_ref().is_some_and(|s| s.finished),
        "second cap park is proven finished on disk"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_records_one_worker_run_across_capped_cycles() {
    // Two capped cycles and one release count one execution
    // once: the run timings record when the spawn clears, not
    // on every collect attempt — the cap-stopped cycles
    // re-collect the same run, and recording there would
    // count it three times.
    let (dir, mut queue, dry, workdir, completion, verdict) = muse_valid_setup_factory_for(
        AgentBackend::Muse,
        "metrics-once-per-run",
        "completed",
        false,
    );
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let metrics = Metrics::new();
    let gateway = factory_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    let mut config = test_config();
    config.report_only = false;
    config.daily_sr_cap = Some(0);
    for _ in 0..2 {
        let report = collect_finished_runs(
            &mut queue,
            &mut None,
            &config,
            &dry,
            false,
            &worker,
            &inspector,
            now_unix(),
            crate::live_gate::LiveGate::resolve(&config, &dry, false),
        )
        .unwrap();
        assert_eq!(report.cap_stopped, 1);
        assert!(
            metrics.stage(STAGE_WORKER_RUN).is_none(),
            "capped collect must not record the run"
        );
        assert!(
            metrics.stage(STAGE_SPAWN_TO_COLLECT).is_none(),
            "capped collect must not record the dwell"
        );
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_some());
    }
    // Release: the cap lifts, the run routes, the timings
    // record once — the completion's fixed timestamps
    // (2000 - 1000 seconds) give exactly 1,000,000 ms.
    config.daily_sr_cap = None;
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &config,
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&config, &dry, false),
    )
    .unwrap();
    assert_eq!(report.cap_stopped, 0);
    let worker_run = metrics
        .stage(STAGE_WORKER_RUN)
        .expect("worker_run recorded on release");
    assert_eq!(worker_run.count, 1);
    assert_eq!(worker_run.last_ms, 1_000_000);
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded on release");
    assert_eq!(dwell.count, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_skips_an_overflowing_worker_run_and_still_files() {
    // A completion whose run spans near the whole u64 range
    // passes validation (nonzero, ordered) but its
    // seconds-to-ms product overflows: the stage records
    // nothing instead of wrapping, and the filing stands —
    // the dwell still records from the spawn record.
    let (dir, mut queue, dry, workdir, mut completion, verdict) = muse_valid_setup_for(
        AgentBackend::Muse,
        "metrics-overflow-run",
        "completed",
        false,
    );
    completion.started_at = 1;
    completion.finished_at = u64::MAX;
    write_muse_completion(&workdir, &completion);
    write_muse_verdict(&workdir, &verdict);
    let metrics = Metrics::new();
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
    let inspector = FakeInspector::new();
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    assert!(
        metrics.stage(STAGE_WORKER_RUN).is_none(),
        "an overflowing worker run must not record"
    );
    let dwell = metrics
        .stage(STAGE_SPAWN_TO_COLLECT)
        .expect("spawn_to_collect recorded");
    assert_eq!(dwell.count, 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_escalated_spawn_is_not_recollected() {
    // High 8: an escalated entry keeps its spawn record until
    // human triage — collect must not re-collect it and flip
    // it back to pending.
    let dir = test_dir("escalated-spawn");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let mut entry = leap_entry();
    entry.status = "escalated".to_string();
    entry.lock = Some(ItemLock::new("worker", now_unix()));
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(report.outcomes.is_empty());
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert_eq!(stored.status, "escalated");
    assert!(stored.handoff.is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stable_crash_unknown_strips_run_specific_detail() {
    // High 7: the completion-file reasons embed the run id
    // and the workdir path; the class is the fingerprint
    // input, so it must not carry them.
    assert_eq!(
        stable_crash_unknown(
            "completion file unreadable: cannot read completion file /tmp/work/run-abc123/completion.json: No such file or directory (os error 2)"
        ),
        "completion file unreadable"
    );
    assert_eq!(
        stable_crash_unknown(
            "completion file invalid: completion run id run-2 does not match spawn run id run-1"
        ),
        "completion file invalid"
    );
    assert_eq!(
        stable_crash_unknown(
            "verdict file unreadable: cannot parse verdict file /tmp/work/run-abc123/verdict.json: unknown field `bogus` at line 1 column 8"
        ),
        "verdict file unreadable"
    );
    assert_eq!(
        stable_crash_unknown(
            "handover run id mismatch: handover names run-2 but the spawn is run-1"
        ),
        "handover run id mismatch"
    );
    assert_eq!(
        stable_crash_unknown(
            "handover file unreadable: cannot parse handover file /tmp/work/run-1.json: expected value at line 1 column 2"
        ),
        "handover file unreadable"
    );
    assert_eq!(
        stable_crash_unknown("handover state is completed but the verdict sidecar is missing"),
        "handover state is completed but the verdict sidecar is missing"
    );
    assert_eq!(
        stable_crash_unknown(
            "handover state is completed but the verdict sidecar is missing: /tmp/work/run-1"
        ),
        "handover state is completed but the verdict sidecar is missing"
    );
    assert_eq!(
        stable_crash_unknown("container exited with code 137"),
        "container exited with code 137"
    );
    assert_eq!(
        stable_crash_unknown("container still running: stale and over max_run_secs"),
        "container still running: stale and over max_run_secs"
    );
    // The handover stale reasons carry their own backend
    // name and pass through unchanged: a Muse retry and an
    // external retry are distinct fingerprints, and neither
    // drifts across cycles.
    assert_eq!(
        stable_crash_unknown("Muse worker still running: stale (no progress for the worker limit)"),
        "Muse worker still running: stale (no progress for the worker limit)"
    );
    assert_eq!(
        stable_crash_unknown(
            "external worker still running: stale (no progress for the worker limit)"
        ),
        "external worker still running: stale (no progress for the worker limit)"
    );
    // The other handover crash reasons are fixed phrases
    // and pass through: the failed state and the
    // completed-but-missing-completion case.
    assert_eq!(
        stable_crash_unknown(
            "handover state is failed: the watcher reported a terminal stop without a completion file"
        ),
        "handover state is failed: the watcher reported a terminal stop without a completion file"
    );
    assert_eq!(
        stable_crash_unknown("handover state is completed but the completion file is missing"),
        "handover state is completed but the completion file is missing"
    );
}

#[test]
fn collect_bad_completion_repeats_with_the_same_fingerprint() {
    // High 7, end to end: a persistently unreadable completion
    // is the same unknown on every cycle, so the
    // per-fingerprint respawn cap can trip — the run id and
    // workdir change between the two runs, the fingerprint
    // must not.
    let (dir, mut queue, dry, _workdir) = crashed_setup("bad-completion-repeat");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Gone);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.stuck, 1);
    let first = queue.find("foo").unwrap().handoff.as_ref().unwrap();
    assert_eq!(first.unknown, "completion file unreadable");
    assert_eq!(first.attempt, 1);
    let fingerprint = first.fingerprint.clone();
    // The next dispatch re-spawns the entry for a fresh run id
    // and workdir; the completion is unreadable again.
    let workdir2 = dir.join("run-2");
    std::fs::create_dir_all(&workdir2).unwrap();
    queue
        .record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-2", "c2", "c2", workdir2.to_str().unwrap()),
            &dry,
        )
        .unwrap();
    inspector.state("c2", ContainerState::Gone);
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    // The same unknown again is attempt 2, past the
    // respawn cap of 1 — so the repeat escalates instead of
    // parking stuck again. A fresh fingerprint per cycle
    // would have reset the attempt to 1 and parked it.
    assert_eq!(report.escalated, 1);
    assert_eq!(report.stuck, 0);
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "escalated");
    let second = stored.handoff.as_ref().unwrap();
    assert_eq!(second.fingerprint, fingerprint);
    assert_eq!(second.attempt, 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_inspect_error_heartbeats_the_parked_entry() {
    // High 4: an inspect error leaves the entry parked with a
    // stale lock — collect heartbeats it (and persists the
    // heartbeat) so reclaim does not clear the spawn and
    // requeue the entry while the container may still mutate
    // the branch.
    let dir = test_dir("inspect-error-heartbeat");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    let mut lock = ItemLock::new("worker", now);
    lock.locked_at = (now - 7200).to_string();
    lock.last_progress_at = (now - 3600).to_string();
    entry.lock = Some(lock);
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.fail_inspect("podman inspect failed: boom");
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(report.outcomes.is_empty());
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert_eq!(
        stored.lock.as_ref().unwrap().last_progress_at,
        now.to_string()
    );
    drop(queue);
    let mut reloaded = Queue::open(dir.join("queue.json").to_str().unwrap()).unwrap();
    assert_eq!(
        reloaded
            .find("foo")
            .unwrap()
            .lock
            .as_ref()
            .unwrap()
            .last_progress_at,
        now.to_string()
    );
    // The heartbeat must exempt the entry from reclaim, not
    // just persist a timestamp: a future reclaim change that
    // ignored last_progress_at must fail here.
    let summary = reclaim_for_cycle(&mut reloaded, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    let kept = reloaded.find("foo").unwrap();
    assert!(kept.spawn_record.is_some());
    assert!(kept.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_start_and_still_running_why_keep_invalid_distinct() {
    let now = 1_000_000;
    let at = |started: &str| {
        let mut spawn = SpawnRecord::new("run-1", "c1", "c1", "/srv/work/run-1");
        spawn.started_at = started.to_string();
        spawn_start(&spawn, now, 3600)
    };
    assert!(at(&(now - 60).to_string()) == SpawnStart::Fresh);
    // Exactly at the backstop is still fresh: only past it
    // is over.
    assert!(at(&(now - 3600).to_string()) == SpawnStart::Fresh);
    assert!(at(&(now - 3601).to_string()) == SpawnStart::OverBackstop);
    assert!(at(&(now - 7200).to_string()) == SpawnStart::OverBackstop);
    for invalid in ["bogus", "0", &(now + 60).to_string()] {
        assert!(at(invalid) == SpawnStart::Invalid, "{invalid}");
    }
    assert_eq!(
        still_running_why(true, SpawnStart::Invalid),
        "stale and invalid or unknown started_at"
    );
    assert_eq!(
        still_running_why(false, SpawnStart::Invalid),
        "invalid or unknown started_at"
    );
    assert_eq!(
        still_running_why(true, SpawnStart::OverBackstop),
        "stale and over max_run_secs"
    );
    assert_eq!(
        still_running_why(false, SpawnStart::OverBackstop),
        "over max_run_secs"
    );
}

#[test]
fn cap_tail_names_kind_and_total_caps() {
    let budget = ActionBudget::for_tests();
    assert_eq!(
        cap_tail(&budget, ReviewActionKind::Comment),
        "(comment cap 15/run, 60/day; total cap 25/run, 100/day)"
    );
    assert_eq!(
        cap_tail(&budget, ReviewActionKind::RequestChanges),
        "(request-changes cap 10/run, 40/day; total cap 25/run, 100/day)"
    );
}

#[test]
fn cancellation_work_reads_pending_marks_and_receipts_alone() {
    let dir = test_dir("cancellation-work");
    let mut queue = tmp_queue(&dir);
    assert!(!cancellation_work(&queue));
    queue.pending_marks.push(crate::queue::PendingMark {
        path: "mark".to_string(),
        run_id: "run-1".to_string(),
    });
    assert!(cancellation_work(&queue));
    queue.pending_marks.clear();
    queue.pending_receipts.push(crate::queue::PendingReceipt {
        path: "receipt".to_string(),
        run_id: "run-1".to_string(),
        backend: AgentBackend::Opencode,
        package: "foo".to_string(),
        instance: "obs".to_string(),
        alias: "obs".to_string(),
    });
    assert!(cancellation_work(&queue));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_park_past_backstop_escalates_instead_of_heartbeating() {
    // A park that cannot prove the run stopped heartbeats
    // only inside the run backstop: past max_run_secs the
    // entry escalates for triage (spawn kept as evidence)
    // instead of heartbeating forever. Every park reason
    // shares the bound: inspect error, no container, and a
    // backend with no collector.
    let dir = test_dir("park-past-backstop");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let past = now - 7 * 60 * 60;
    let mut spawns = Vec::new();
    let mut inspect_spawn = SpawnRecord::new("run-1", "c1", "c1", workdir.to_str().unwrap());
    inspect_spawn.started_at = past.to_string();
    spawns.push(("foo", inspect_spawn));
    let mut no_container = SpawnRecord::new("run-2", "c2", "c2", workdir.to_str().unwrap());
    no_container.container_id = None;
    no_container.container_name = None;
    no_container.started_at = past.to_string();
    spawns.push(("bar", no_container));
    let mut no_collector = SpawnRecord::new("run-3", "c3", "c3", workdir.to_str().unwrap());
    no_collector.backend = AgentBackend::Auto;
    no_collector.started_at = past.to_string();
    spawns.push(("baz", no_collector));
    let mut invalid = SpawnRecord::new("run-4", "c4", "c4", workdir.to_str().unwrap());
    invalid.started_at = "bogus".to_string();
    spawns.push(("qux", invalid));
    let mut zero = SpawnRecord::new("run-5", "c5", "c5", workdir.to_str().unwrap());
    zero.started_at = "0".to_string();
    spawns.push(("quux", zero));
    let mut future = SpawnRecord::new("run-6", "c6", "c6", workdir.to_str().unwrap());
    future.started_at = (now + 3600).to_string();
    spawns.push(("corge", future));
    for (package, spawn) in spawns {
        let mut entry = leap_entry();
        entry.package = package.to_string();
        let mut lock = ItemLock::new("worker", now);
        lock.locked_at = (now - 7200).to_string();
        lock.last_progress_at = (now - 3600).to_string();
        entry.lock = Some(lock);
        entry.spawn_record = Some(spawn);
        queue
            .add(entry, DedupChecks::none(), &dry)
            .expect("queue add");
    }
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.fail_inspect("podman inspect failed: boom");
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert_eq!(report.escalated, 6);
    for package in ["foo", "bar", "baz", "qux", "quux", "corge"] {
        let stored = queue.find(package).unwrap();
        assert_eq!(stored.status, "escalated", "{package}");
        assert!(
            stored.spawn_record.is_some(),
            "{package} keeps spawn evidence"
        );
        assert!(stored.lock.is_none(), "{package}");
        let reason = stored.escalation_reason.as_deref().unwrap_or("");
        if ["qux", "quux", "corge"].contains(&package) {
            // Invalid/zero start: reported as invalid, never
            // as a measured max_run_secs overrun.
            assert!(
                reason.contains("invalid or unknown started_at")
                    && !reason.contains("past max_run_secs"),
                "{package}: {reason}"
            );
        } else {
            assert!(reason.contains("max_run_secs"), "{package}: {reason}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn collect_heartbeat_save_failure_sets_save_failed() {
    // Medium 1: a heartbeat whose save never lands must ride
    // the report's save_failed to the cycle-end rescue save —
    // the flush shortcut would report clean and the next
    // reload would drop the heartbeat reclaim depends on. The
    // failure is the read-only queue dir (the atomic write
    // allocates its tmp file there); the collect itself
    // continues past the entry instead of aborting.
    let dir = test_dir("heartbeat-save-fails");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    let mut lock = ItemLock::new("worker", now);
    lock.locked_at = (now - 7200).to_string();
    lock.last_progress_at = (now - 3600).to_string();
    entry.lock = Some(lock);
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.fail_inspect("podman inspect failed: boom");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    // A privileged container (root / DAC override) can still
    // write under a 0555 dir, so a successful probe skips only
    // this permission-dependent case instead of failing the suite.
    if crate::test_support::dir_is_writable(&dir) {
        eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        return;
    }
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(
        report.save_failed,
        "a failed heartbeat save must set save_failed"
    );
    assert!(report.outcomes.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn collect_kill_failure_save_failure_sets_save_failed() {
    // The kill-failure tail shares the parked tail with the
    // inspect-error path: a heartbeat whose save never lands
    // must ride the report's save_failed, or the flush
    // shortcut would report clean and the next reload would
    // drop the heartbeat the reclaim protection depends on.
    let dir = test_dir("kill-failure-save-fails");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    let mut lock = ItemLock::new("worker", now);
    lock.locked_at = (now - 7200).to_string();
    lock.last_progress_at = (now - 3600).to_string();
    entry.lock = Some(lock);
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    inspector.fail_kill("podman kill failed: boom");
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    // A privileged container (root / DAC override) can still
    // write under a 0555 dir, so a successful probe skips only
    // this permission-dependent case instead of failing the suite.
    if crate::test_support::dir_is_writable(&dir) {
        eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        return;
    }
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(
        report.save_failed,
        "a failed heartbeat save on the kill-failure path must set save_failed"
    );
    assert!(report.outcomes.is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
#[cfg(unix)]
fn collect_muse_missing_handover_needs_no_save() {
    // The missing-handover tail parks WITHOUT a heartbeat, so
    // it writes nothing: a read-only queue dir leaves the
    // entry parked with its spawn and does NOT set
    // save_failed — there is no heartbeat whose save could
    // fail. The other park paths still heartbeat, and a
    // failed heartbeat save there still rides save_failed.
    let dir = test_dir("non-opencode-save-fails");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    let mut lock = ItemLock::new("worker", now);
    lock.locked_at = (now - 7200).to_string();
    lock.last_progress_at = (now - 3600).to_string();
    entry.lock = Some(lock);
    entry.spawn_record = Some(SpawnRecord::new_muse(
        "run-1",
        "/tmp/handover.json",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o555)).unwrap();
    }
    // A privileged runner (root / DAC override) can still
    // write under a 0555 dir, so a successful probe skips
    // only this permission-dependent case instead of passing
    // vacuously: without the trap, a wrongly-attempted save
    // would succeed silently.
    if crate::test_support::dir_is_writable(&dir) {
        eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(
        !report.save_failed,
        "no heartbeat was attempted on the missing-handover path, so no save could fail"
    );
    assert!(report.outcomes.is_empty());
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_kill_failure_heartbeats_the_parked_entry() {
    // High 4, the kill arm: a stale running container whose
    // kill fails keeps its stale lock — same heartbeat, same
    // persistence, so reclaim does not requeue it mid-run.
    let dir = test_dir("kill-failure-heartbeat");
    let workdir = dir.join("run-1");
    std::fs::create_dir_all(&workdir).unwrap();
    let mut queue = tmp_queue(&dir);
    let dry = DryRun::new(false);
    let now = now_unix();
    let mut entry = leap_entry();
    let mut lock = ItemLock::new("worker", now);
    lock.locked_at = (now - 7200).to_string();
    lock.last_progress_at = (now - 3600).to_string();
    entry.lock = Some(lock);
    entry.spawn_record = Some(SpawnRecord::new(
        "run-1",
        "c1",
        "c1",
        workdir.to_str().unwrap(),
    ));
    queue
        .add(entry, DedupChecks::none(), &dry)
        .expect("queue add");
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = crash_worker(&gateway, &executor, &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Running);
    inspector.fail_kill("podman kill failed: boom");
    let report = collect_finished_runs(
        &mut queue,
        &mut None,
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now,
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(report.outcomes.is_empty());
    let stored = queue.find("foo").unwrap();
    assert!(stored.spawn_record.is_some());
    assert_eq!(
        stored.lock.as_ref().unwrap().last_progress_at,
        now.to_string()
    );
    drop(queue);
    let mut reloaded = Queue::open(dir.join("queue.json").to_str().unwrap()).unwrap();
    assert_eq!(
        reloaded
            .find("foo")
            .unwrap()
            .lock
            .as_ref()
            .unwrap()
            .last_progress_at,
        now.to_string()
    );
    // The heartbeat must exempt the entry from reclaim, not
    // just persist a timestamp: a future reclaim change that
    // ignored last_progress_at must fail here.
    let summary = reclaim_for_cycle(&mut reloaded, now, &dry, &inspector, &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 0);
    let kept = reloaded.find("foo").unwrap();
    assert!(kept.spawn_record.is_some());
    assert!(kept.lock.is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_metered_spend_priced_at_estimate_model() {
    // Medium 3: the overshoot is priced at the model the
    // estimate was committed at, never the agent-reported
    // model — a completion naming an unpriced model still
    // records its overshoot, at the estimate model's price.
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("estimate-model-price");
    completion.tokens_input = Some(1_000_000);
    completion.tokens_cache_read = Some(2_000_000);
    completion.tokens_cache_write = Some(0);
    completion.tokens_out = Some(500_000);
    completion.model = Some("agent-cheap-model".to_string());
    write_completion(&workdir, &completion);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    // 3M input tokens at 1000 micros/M + 500k output at 5000
    // micros/M, at the estimate model's price.
    assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn collect_huge_token_sums_saturate_without_panic() {
    // Medium 1: agent-controlled token counts near u64::MAX
    // must saturate, never wrap (or panic in debug) — and the
    // filing still routes, because accounting never blocks a
    // filing.
    let (dir, mut queue, dry, workdir, mut completion) = valid_setup("huge-tokens");
    completion.tokens_input = Some(u64::MAX);
    completion.tokens_cache_read = Some(1);
    completion.tokens_cache_write = Some(1);
    completion.tokens_out = Some(0);
    completion.model = Some("anthropic/claude-opus-4-1".to_string());
    write_completion(&workdir, &completion);
    let queue_path = dir.join("queue.json");
    let mut settings = ObserverSettings {
        action_unit_model: "anthropic/claude-opus-4-1".to_string(),
        ..ObserverSettings::default()
    };
    settings.model_prices.insert(
        "anthropic/claude-opus-4-1".to_string(),
        ModelPrice {
            input_per_million_micros: 1000,
            output_per_million_micros: 5000,
        },
    );
    let mut observer = Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
    let gateway = leap_gateway();
    let executor = DryRunExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
    let inspector = FakeInspector::new();
    inspector.state("c1", ContainerState::Exited { exit_code: 0 });
    let report = collect_finished_runs(
        &mut queue,
        &mut Some(&mut observer),
        &test_config(),
        &dry,
        false,
        &worker,
        &inspector,
        now_unix(),
        crate::live_gate::LiveGate::resolve(&test_config(), &dry, false),
    )
    .unwrap();
    assert!(
        report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing")
    );
    // The saturated input sum (u64::MAX) is what the ledger
    // holds: (MAX * 1000 + 0) / 1M micros, u128 math.
    assert_eq!(
        observer.spent_in_current_month(),
        (u64::MAX, 18_446_744_073_709_551)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fold_collect_report_merges_dispatch_by_forge() {
    // Low 1: the fold dropped the per-forge counts — the map
    // sums must equal the folded totals, like the submitter's
    // fold.
    let mut report = DispatchReport {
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
        cap_remaining: None,
        dispatch_by_forge: BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let collect = DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 3,
        cap_stopped: 1,
        escalated: 0,
        save_failed: false,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: None,
        dispatch_by_forge: BTreeMap::from([
            (
                "obs/".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 0,
                    skipped: 2,
                    cap_stopped: 1,
                },
            ),
            (
                "obs/other".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 0,
                    skipped: 1,
                    cap_stopped: 0,
                },
            ),
        ]),
        outcomes: Vec::new(),
    };
    fold_collect_report(&mut report, collect);
    assert_eq!(report.skipped, 3);
    assert_eq!(report.cap_stopped, 1);
    assert_eq!(report.dispatch_by_forge["obs/"].skipped, 2);
    assert_eq!(report.dispatch_by_forge["obs/"].cap_stopped, 1);
    assert_eq!(report.dispatch_by_forge["obs/other"].skipped, 1);
    assert_eq!(report.dispatch_by_forge["obs/other"].cap_stopped, 0);
}

#[test]
fn fold_collect_report_merges_save_failed() {
    // Medium 1: the fold must carry the collect's save_failed
    // into the dispatch report, or the cycle-end rescue path
    // never sees a heartbeat or cap-stop save failure.
    let mut report = DispatchReport {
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
        cap_remaining: None,
        dispatch_by_forge: BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let collect = DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 1,
        escalated: 0,
        save_failed: true,
        review_classification: None,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: None,
        dispatch_by_forge: BTreeMap::new(),
        outcomes: Vec::new(),
    };
    fold_collect_report(&mut report, collect);
    assert!(report.save_failed);
    assert_eq!(report.cap_stopped, 1);
}

#[test]
fn fold_collect_report_adds_every_count_and_appends_outcomes() {
    let outcome = |package: &str| DispatchEntryOutcome {
        package: package.to_string(),
        forge: "obs".to_string(),
        instance: String::new(),
        outcome: "stuck".to_string(),
        reason: String::new(),
        sr_id: None,
        forward: false,
    };
    let mut report = DispatchReport {
        dispatched: 2,
        filed: 3,
        planned: 5,
        skipped: 7,
        cap_stopped: 11,
        escalated: 13,
        save_failed: true,
        review_classification: None,
        stuck: 17,
        parked: 19,
        held: 23,
        cap_remaining: Some(29),
        dispatch_by_forge: BTreeMap::from([(
            "obs/".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 2,
                skipped: 3,
                cap_stopped: 5,
            },
        )]),
        outcomes: vec![outcome("before")],
    };
    let collect = DispatchReport {
        dispatched: 31,
        filed: 37,
        planned: 41,
        skipped: 43,
        cap_stopped: 47,
        escalated: 53,
        save_failed: true,
        review_classification: None,
        stuck: 59,
        parked: 61,
        held: 67,
        cap_remaining: Some(71),
        dispatch_by_forge: BTreeMap::from([
            (
                "obs/".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 31,
                    skipped: 37,
                    cap_stopped: 41,
                },
            ),
            (
                "obs/other".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 43,
                    skipped: 47,
                    cap_stopped: 53,
                },
            ),
        ]),
        outcomes: vec![outcome("after")],
    };

    fold_collect_report(&mut report, collect);

    assert_eq!(report.dispatched, 33);
    assert_eq!(report.filed, 40);
    assert_eq!(report.planned, 46);
    assert_eq!(report.skipped, 50);
    assert_eq!(report.cap_stopped, 58);
    assert_eq!(report.escalated, 66);
    assert!(report.save_failed);
    assert_eq!(report.stuck, 76);
    assert_eq!(report.parked, 80);
    assert_eq!(report.held, 90);
    assert_eq!(report.cap_remaining, Some(29));
    assert_eq!(report.dispatch_by_forge["obs/"].dispatched, 33);
    assert_eq!(report.dispatch_by_forge["obs/"].skipped, 40);
    assert_eq!(report.dispatch_by_forge["obs/"].cap_stopped, 46);
    assert_eq!(report.dispatch_by_forge["obs/other"].dispatched, 43);
    assert_eq!(report.dispatch_by_forge["obs/other"].skipped, 47);
    assert_eq!(report.dispatch_by_forge["obs/other"].cap_stopped, 53);
    assert_eq!(
        report
            .outcomes
            .iter()
            .map(|outcome| outcome.package.as_str())
            .collect::<Vec<_>>(),
        ["before", "after"]
    );
}

#[test]
fn poll_maintained_scope_cli_exception_does_not_admit_unrelated_work() {
    let config = Config::default();
    assert_eq!(
        poll_maintained_login(&config, Some(&["foo".to_string()]), Some("alice")).unwrap(),
        None
    );
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let factory = crate::factory::FactoryClient::new(&obs);
    let scope = resolve_poll_maintained_packages_for_obs(
        &factory,
        &obs,
        None,
        None,
        &config,
        Some(&["foo".to_string()]),
    )
    .unwrap()
    .maintained;
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = Queue::open(dir.path().join("queue").to_str().unwrap()).unwrap();
    for package in ["bar", "foo"] {
        let entry = QueueEntry::new(
            package,
            "1",
            "2",
            "fixture",
            &crate::target::Target::Factory,
            crate::queue::UpdateKind::Routine,
        );
        queue
            .add(
                entry,
                crate::queue::DedupChecks::none(),
                &DryRun::new(false),
            )
            .unwrap();
    }
    let pending = queue.pending_in_scope(
        &config,
        0,
        1,
        EntryMembership::Explicit(scope.as_ref().unwrap()),
    );
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].package, "foo");
    assert_eq!(queue.find("bar").unwrap().status, "pending");
}

#[test]
fn cli_scope_narrows_explicit_and_watch_all_passes_even_when_empty() {
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let factory = crate::factory::FactoryClient::new(&obs);
    for config in [
        Config {
            packages: vec!["foo".into(), "bar".into()],
            ..Default::default()
        },
        Config {
            watch_all_packages: true,
            ..Default::default()
        },
    ] {
        for requested in [vec!["foo".to_string()], vec![]] {
            let scope = resolve_poll_maintained_packages_for_obs(
                &factory,
                &obs,
                None,
                None,
                &config,
                Some(&requested),
            )
            .unwrap()
            .maintained;
            assert_eq!(
                poll_in_scope(&["foo", "bar"], &config, scope.as_ref()),
                requested
            );
        }
    }
}

#[test]
fn poll_maintained_scope_configured_list_needs_no_lookup() {
    let config = Config {
        packages: vec!["foo".to_string()],
        ..Config::default()
    };
    assert_eq!(
        poll_maintained_login(&config, None, Some("alice")).unwrap(),
        None
    );
}

#[test]
fn poll_maintained_scope_broad_flag_needs_no_lookup() {
    let config = Config {
        watch_all_packages: true,
        ..Config::default()
    };
    assert_eq!(
        poll_maintained_login(&config, None, Some("alice")).unwrap(),
        None
    );
}

#[test]
fn poll_maintained_scope_leap_only_needs_no_lookup() {
    // No Factory target: the Factory maintainer scope bounds
    // nothing, so the pass resolves no login for it — a
    // missing login does not fail a Leap-only pass either.
    // The Leap sweep is bounded by the maintained Leap set
    // in the watcher instead.
    let leap_only = Config {
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        ..Config::default()
    };
    assert_eq!(
        poll_maintained_login(&leap_only, None, Some("alice")).unwrap(),
        None
    );
    assert_eq!(poll_maintained_login(&leap_only, None, None).unwrap(), None);
    // Factory beside Leap still resolves the maintainer
    // scope for the Factory poll.
    let factory_and_leap = Config {
        targets: vec![
            Target::Factory,
            Target::Leap {
                version: "16.0".to_string(),
            },
        ],
        ..Config::default()
    };
    assert_eq!(
        poll_maintained_login(&factory_and_leap, None, Some("alice")).unwrap(),
        Some("alice".to_string())
    );
    // An empty target list is a hand-built config reading as
    // Factory alone (see `Config::target`), so it resolves
    // the same way.
    let empty_targets = Config {
        targets: Vec::new(),
        ..Config::default()
    };
    assert_eq!(
        poll_maintained_login(&empty_targets, None, Some("alice")).unwrap(),
        Some("alice".to_string())
    );
}

#[test]
fn poll_maintained_scope_leap_only_spends_no_factory_reads() {
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let factory = crate::factory::FactoryClient::new(&obs);
    let config = Config {
        targets: vec![Target::Leap {
            version: "16.0".to_string(),
        }],
        ..Config::default()
    };
    let scope = resolve_poll_maintained_packages_for_obs(&factory, &obs, None, None, &config, None)
        .unwrap();
    assert_eq!(scope.maintained, None);
    assert!(scope.git_failures.is_empty());
    assert_eq!(scope.factory_packages, None);
    assert!(http.gets().is_empty() && http.authed_gets().is_empty());
}

#[test]
fn poll_maintained_scope_resolves_once_for_the_default() {
    let config = Config::default();
    assert_eq!(
        poll_maintained_login(&config, None, Some("alice")).unwrap(),
        Some("alice".to_string())
    );
    // A padded login resolves trimmed: the scope never
    // queries with the padding.
    assert_eq!(
        poll_maintained_login(&config, None, Some("  alice  ")).unwrap(),
        Some("alice".to_string())
    );
}

#[test]
fn auth_stop_stops_next_stage_and_drains_note() {
    let _ = crate::error::take_auth_rejection();
    let mut local: Option<String> = None;
    assert!(auth_stop(&mut local).is_ok());
    // A noted rejection stops the next stage, marker-shaped.
    crate::error::note_auth_rejection("obs rejected".to_string());
    let err = auth_stop(&mut local).unwrap_err();
    assert_eq!(err, "authentication rejected: obs rejected");
    assert_eq!(local.as_deref(), Some("obs rejected"));
    assert!(!crate::error::auth_rejection_noted());
    // Local rejection also stops, and drains a stale note.
    crate::error::note_auth_rejection("stale".to_string());
    assert!(auth_stop(&mut local).is_err());
    assert!(!crate::error::auth_rejection_noted());
}

#[test]
fn poll_maintained_scope_missing_login_fails_closed() {
    let config = Config::default();
    let err = poll_maintained_login(&config, None, None).unwrap_err();
    assert!(err.contains("missing OBS login"), "{err}");
    assert!(err.contains("SSH-only"), "{err}");
    assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
    assert!(err.contains("watch_all_packages"), "{err}");
    let err = poll_maintained_login(&config, None, Some("   ")).unwrap_err();
    assert!(err.contains("missing OBS login"), "{err}");
}

#[test]
fn poll_maintained_scope_rejects_an_invalid_login_without_leaking_it() {
    let config = Config::default();
    for bad in ["foo/bar", "foo:bar"] {
        let err = poll_maintained_login(&config, None, Some(bad)).unwrap_err();
        assert_eq!(
            err,
            "invalid GEECTL_OBS_USERNAME: expected a valid OBS username"
        );
        assert!(!err.contains(bad), "error leaks the invalid login");
    }
}

#[test]
fn poll_maintained_scope_for_obs_maps_a_failed_lookup_to_the_static_failure() {
    let http = crate::http::FakeHttpClient::new();
    let obs = crate::test_support::test_obs_client(&http);
    let factory = crate::factory::FactoryClient::new(&obs);
    let config = Config::default();
    let err = resolve_poll_maintained_packages_for_obs(&factory, &obs, None, None, &config, None)
        .unwrap_err();
    assert_eq!(err, MAINTAINED_PACKAGES_LOOKUP_FAILED);
}

#[test]
fn poll_maintained_scope_for_obs_returns_git_failures_and_the_factory_list() {
    // The maintained scope is OBS ∪ git, and the Factory
    // list the scope fetched rides along so the candidate
    // build does not fetch it twice. A failed git read
    // records a partial failure instead of failing the pass.
    // `test_obs_client` carries Signature username "test".
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=test",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory><entry name=\"bar\"/></directory>",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "bar devel:bar\n",
        )
        .with(
            "https://api.opensuse.org/source/devel:bar/_meta",
            "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://src.opensuse.org/devel:bar/bar</scmsync></project>",
        )
        .with_status(
            "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
            500,
            "boom",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let factory = crate::factory::FactoryClient::new(&obs);
    let gitea = geectl::gitea::GiteaClient::with_base(
        &http,
        "https://src.opensuse.org",
        geectl::auth::Credentials::Bearer {
            token: "test-token".into(),
        },
    )
    .unwrap();
    let config = Config::default();
    let scope =
        resolve_poll_maintained_packages_for_obs(&factory, &obs, Some(&gitea), None, &config, None)
            .unwrap();
    assert!(scope.maintained.unwrap().is_empty());
    assert_eq!(scope.git_failures.len(), 1);
    assert_eq!(scope.git_failures[0].project, "devel:bar");
    assert_eq!(scope.factory_packages, Some(vec!["bar".to_string()]));
}

#[test]
fn poll_maintained_scope_for_obs_names_a_client_build_error_not_a_missing_token() {
    // A configured token whose client failed to build is a
    // configuration error: the leg-level failure names the
    // build error instead of reading as "no Gitea token
    // configured".
    let http = crate::http::FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/group?login=test",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0",
            "<collection matches=\"0\"></collection>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory><entry name=\"bar\"/></directory>",
        );
    let obs = crate::test_support::test_obs_client(&http);
    let factory = crate::factory::FactoryClient::new(&obs);
    let config = Config::default();
    let scope = resolve_poll_maintained_packages_for_obs(
        &factory,
        &obs,
        None,
        Some("cannot build the Gitea client: bad base URL"),
        &config,
        None,
    )
    .unwrap();
    assert!(scope.maintained.unwrap().is_empty());
    assert_eq!(scope.git_failures.len(), 1);
    assert_eq!(
        scope.git_failures[0].project,
        "git maintainership (no Gitea client)"
    );
    assert!(
        scope.git_failures[0]
            .error
            .contains("cannot build the Gitea client"),
        "failure must name the build error: {}",
        scope.git_failures[0].error
    );
    assert!(
        !scope.git_failures[0]
            .error
            .contains("no Gitea token configured"),
        "a build error must not read as a missing token: {}",
        scope.git_failures[0].error
    );
}

#[test]
fn poll_in_scope_applies_exclusions_and_the_maintained_set() {
    let config = Config {
        exclusions: vec!["gcc".to_string()],
        ..Config::default()
    };
    let candidates = ["foo", "bar", "gcc", "qux"];
    let maintained: BTreeSet<String> =
        BTreeSet::from(["foo".to_string(), "bar".to_string(), "gcc".to_string()]);
    // Maintained but excluded stays out: the exclusions win.
    assert_eq!(
        poll_in_scope(&candidates, &config, Some(&maintained)),
        vec!["foo", "bar"]
    );
    // No maintained set: the configured scope alone.
    assert_eq!(
        poll_in_scope(&candidates, &config, None),
        vec!["foo", "bar", "qux"]
    );
    // A maintained set that names nothing admits nothing.
    assert_eq!(
        poll_in_scope(&candidates, &config, Some(&BTreeSet::new())),
        Vec::<&str>::new()
    );
}

#[test]
fn spawn_container_targets_unions_extras_without_empties_or_duplicates() {
    use super::stages::spawn_container_targets;
    // A mixed identity (extra target beyond the id/name pair)
    // arms the whole union: derived name, recorded id and
    // name, then each extra exactly once. An empty extra
    // names nothing and a repeat of a standing target adds
    // nothing.
    let mut spawn = SpawnRecord::new("opencode-123456-42-0", "cid-a", "name-a", "/tmp/work-a");
    spawn.extra_container_targets = vec![
        String::new(),
        "cid-a".to_string(),
        "freshcrab-worker-opencode-123456-42-0".to_string(),
        "cid-b".to_string(),
        "cid-b".to_string(),
    ];
    assert_eq!(
        spawn_container_targets(&spawn),
        vec![
            "freshcrab-worker-opencode-123456-42-0".to_string(),
            "cid-a".to_string(),
            "name-a".to_string(),
            "cid-b".to_string(),
        ]
    );
}

#[test]
fn crash_outcome_names_the_run_only_for_its_own_workdir() {
    use super::stages::crash_outcome;
    // The crash-log run id is the spawn's only when the
    // crashed workdir is that spawn's workdir; a crash in
    // another workdir names no run.
    let mut entry = factory_entry();
    entry.spawn_record = Some(SpawnRecord::new(
        "opencode-123456-42-0",
        "cid-a",
        "name-a",
        "/tmp/work-a",
    ));
    let WorkerOutcome::Stuck { handoff } = crash_outcome(&entry, "/tmp/work-a", "boom") else {
        panic!("a crash routes stuck");
    };
    assert_eq!(
        handoff.crash_log_run_id.as_deref(),
        Some("opencode-123456-42-0")
    );
    let WorkerOutcome::Stuck { handoff } = crash_outcome(&entry, "/tmp/work-b", "boom") else {
        panic!("a crash routes stuck");
    };
    assert_eq!(handoff.crash_log_run_id, None);
}

#[test]
fn reviewer_discovery_carry_forward_skips_production_and_terminal_only() {
    // A previous instance removed from the config carries
    // forward as UNKNOWN only while a non-terminal record
    // names it — and never for the production or synthetic
    // filing alias, whose fresh leg already covers them.
    use crate::http::FakeHttpClient;
    use crate::queue::{ReviewerDiscoveryInstance, ReviewerDiscoveryRecord};
    let run = |tag: &str, previous_alias: &str, reviews: Vec<ReviewRecord>| -> Vec<String> {
        let dir = test_dir(tag);
        let mut queue = tmp_queue(&dir);
        let dry = crate::test_support::live();
        queue.record_reviewer_discovery(
            ReviewerDiscoveryRecord {
                recorded_at: "2026-12-30T00:00:00Z".to_string(),
                instances: vec![ReviewerDiscoveryInstance {
                    alias: previous_alias.to_string(),
                    ..Default::default()
                }],
                unresolved_devel_packages: Vec::new(),
            },
            &dry,
        );
        queue.reviews_mut().extend(reviews);
        queue.save(&dry).unwrap();
        let fake = FakeHttpClient::new();
        let run = run_reviewer_discovery_with(
            &fake,
            &[],
            &[],
            &mut queue,
            &dry,
            crate::review_queue::InstanceScan::default(),
            "https://obs.example.com",
            &[],
        );
        let aliases = run
            .fresh
            .expect("fresh record")
            .instances
            .iter()
            .map(|instance| instance.alias.clone())
            .collect();
        let _ = std::fs::remove_dir_all(dir);
        aliases
    };
    let record = |reference: &str, instance: &str, status: &str| {
        let mut record = ReviewRecord::new(reference, instance, "obs", "bump", "someone", None);
        record.status = status.to_string();
        record
    };
    // Production never carries, even with live records and a
    // non-production filing URL (synthetic alias `default`).
    assert_eq!(
        run(
            "carry-production",
            "production",
            vec![record("obs:1", "production", "open")],
        ),
        vec!["default".to_string()],
    );
    // A removed instance whose only record is terminal does
    // not carry, even beside another instance's live record.
    assert_eq!(
        run(
            "carry-terminal",
            "old",
            vec![
                record("obs:2", "old", "terminal"),
                record("obs:3", "other", "open"),
            ],
        ),
        vec!["default".to_string()],
    );
    // A removed instance with a live record carries as
    // UNKNOWN beside the synthetic filing leg.
    assert_eq!(
        run("carry-live", "old", vec![record("obs:4", "old", "open")],),
        vec!["old".to_string(), "default".to_string()],
    );
}
