use super::*;
use crate::http::FakeHttpClient;
use crate::obs_gateway::ObsGateway;
use crate::queue::EntryMembership;
use crate::queue::HandoffDecision;
use crate::review_queue::{ReviewBinding, ReviewRecord};
use crate::worker::{CompletedSteps, Execution, UpdatePlan};
use geectl::auth::Credentials;
use std::collections::BTreeMap;

fn tmp_path() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-pipeline-delta-{}-{:?}-{n}-{nanos}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}

#[test]
fn key_skipped_matches_keyed_and_bare_handles() {
    let skipped = vec!["default::obs:123".to_string()];
    assert!(key_skipped("default::obs:123", &skipped));
    // A bare previous key matches by reference half: it may
    // belong to the skipped instance, so it is kept.
    assert!(key_skipped("obs:123", &skipped));
    // A keyed handle for another instance does not match.
    assert!(!key_skipped("other::obs:123", &skipped));
    // A different reference does not match.
    assert!(!key_skipped("default::obs:124", &skipped));
    assert!(!key_skipped("obs:124", &skipped));
    assert!(!key_skipped("default::obs:123", &[]));
}

#[test]
fn github_scope_repositories_keeps_malformed_entries() {
    // A malformed entry (no slash) names no package, so the
    // scope keeps it — it cannot be proven out of scope;
    // an out-of-scope repo is the only thing dropped here.
    let packages: std::collections::BTreeSet<String> = ["queued".to_string(), "other".to_string()]
        .into_iter()
        .collect();
    let repos = vec![
        "owner/queued".to_string(),
        "owner/unqueued".to_string(),
        "malformed".to_string(),
        "owner/other".to_string(),
    ];
    assert_eq!(
        github_scope_repositories(&repos, &packages),
        vec![
            "owner/queued".to_string(),
            "malformed".to_string(),
            "owner/other".to_string(),
        ]
    );
}

#[test]
fn github_scope_repositories_folds_github_case() {
    // A configured repo spelled in another case is the
    // queued package: discovery folds GitHub package case,
    // so the hoisted poll scope must keep the repo or its
    // rows never reach the folding leg. Mixed scope (one
    // exact, one case-variant) must not silently drop the
    // variant.
    let packages: std::collections::BTreeSet<String> = ["freshcrab".to_string(), "bar".to_string()]
        .into_iter()
        .collect();
    let repos = vec![
        "Geckonia/Freshcrab".to_string(),
        "geckonia/bar".to_string(),
        "geckonia/other".to_string(),
    ];
    assert_eq!(
        github_scope_repositories(&repos, &packages),
        vec!["Geckonia/Freshcrab".to_string(), "geckonia/bar".to_string(),]
    );
}

#[test]
fn scoped_discovery_budgets_stay_bounded() {
    // The bound derives from the queued set size, never
    // uncapped: a busy instance's search returns every open
    // row, so the row cap and the detail budget must both
    // follow from the set — ten rows per name (at least the
    // unscoped 50), detail budget eight times the row cap.
    assert_eq!(scoped_discovery_budgets(0), (50, 400));
    assert_eq!(scoped_discovery_budgets(1), (50, 400));
    assert_eq!(scoped_discovery_budgets(3), (50, 400));
    assert_eq!(scoped_discovery_budgets(10), (100, 800));
    assert_eq!(scoped_discovery_budgets(100), (1000, 8000));
}

#[test]
fn baseline_key_rejects_separator_in_parts() {
    // A "::" in either half would misparse in
    // `baseline_instance` / `baseline_display` and attribute
    // the entry to the wrong instance — so the key is refused,
    // never miskeyed and never panicked on: stored data is
    // untrusted input, and the caller skips-and-warns the
    // record instead.
    assert!(baseline_key("foo::bar", "obs:1").is_none());
    assert!(baseline_key("default", "obs::1").is_none());
    assert_eq!(
        baseline_key("default", "obs:1").as_deref(),
        Some("default::obs:1")
    );
}

#[test]
fn delta_watch_skips_a_record_whose_parts_contain_the_separator() {
    // A stale stored record with `::` in its instance (a queue
    // file from before enumeration rejected such aliases, or a
    // hand edit) must not crash the daemon loop: the record is
    // skipped with a warning, the healthy records still refresh,
    // and its bare old baseline entry carries forward at the
    // save instead of reading as RESOLVE.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:1",
        "foo::bar",
        "obs",
        "stale record",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: "openSUSE:Factory/foo".to_string(),
            ..Default::default()
        }),
    ));
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:2",
        "default",
        "obs",
        "healthy record",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: "openSUSE:Factory/foo".to_string(),
            ..Default::default()
        }),
    ));
    let mut outgoing = BTreeMap::new();
    outgoing.insert("obs:1".to_string(), "open".to_string());
    outgoing.insert("default::obs:2".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing,
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let identities = InstanceIdentities::new();
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    // The healthy record still refreshes, and the bad record's
    // bare old entry carries forward instead of resolving away.
    assert!(baseline.outgoing.contains_key("default::obs:2"));
    assert!(baseline.outgoing.contains_key("obs:1"));
}

#[test]
fn delta_watch_keeps_prs_baseline_without_a_gitea_identity() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.reviews_mut().push(ReviewRecord::new(
        "gitea:devel/foo#1",
        "api",
        "gitea",
        "contributor fix",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: "devel:foo/foo".to_string(),
            ..Default::default()
        }),
    ));
    let mut prs = BTreeMap::new();
    prs.insert("gitea:devel/foo#1".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    // Reviewer discovery skipped instance "api": no acting
    // identity on either arm, so the map holds (None, None).
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (None, None));
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    // The kept baseline is verbatim: the legacy bare key is
    // still there, and the prs leg was skipped, not emptied.
    assert!(baseline.prs.contains_key("gitea:devel/foo#1"));
}

/// A queue holding one open Gitea review record for `alice`,
/// with no submission baseline yet.
fn gitea_record_queue() -> (String, Queue) {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(ReviewRecord::new(
        "gitea:devel/foo#1",
        "api",
        "gitea",
        "contributor fix",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: "devel:foo/foo".to_string(),
            ..Default::default()
        }),
    ));
    (path, queue)
}

#[test]
fn delta_watch_first_run_with_failed_gitea_refresh_defers_only_that_leg() {
    let (_path, mut queue) = gitea_record_queue();
    let dry_run = DryRun::new(false);
    // Reviewer discovery resolved the acting identity, but the
    // Gitea refresh leg failed: the pull-request leg is unknown,
    // never empty — the first run establishes the baseline
    // with that leg deferred, not refused entirely.
    let mut identities = InstanceIdentities::new();
    identities.insert(
        "api".to_string(),
        (Some("scarabeusiv".to_string()), Some("alice".to_string())),
    );
    let instance_obs = std::collections::HashMap::new();
    let mut failed_gitea = std::collections::HashSet::new();
    failed_gitea.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &failed_gitea,
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.prs.is_empty());
    assert!(baseline.deferred_prs.contains("api"));
    // The next successful run adopts the pre-existing PR
    // silently: it is in the baseline, not logged as NEW, and
    // the instance leaves the deferred set.
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.prs.contains_key("api::gitea:devel/foo#1"));
    assert!(baseline.deferred_prs.is_empty());
}

#[test]
fn delta_watch_first_run_without_a_gitea_identity_defers_only_that_leg() {
    let (_path, mut queue) = gitea_record_queue();
    let dry_run = DryRun::new(false);
    // Reviewer discovery skipped instance "api": no acting
    // identity on either arm, so the pull-request leg is
    // unknown, never empty — the first run establishes the
    // baseline with that leg deferred.
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (None, None));
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.prs.is_empty());
    assert!(baseline.deferred_prs.contains("api"));
    // The next run, with the identity resolved, adopts the
    // pre-existing PR silently into the baseline.
    identities.insert(
        "api".to_string(),
        (Some("scarabeusiv".to_string()), Some("alice".to_string())),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.prs.contains_key("api::gitea:devel/foo#1"));
    assert!(baseline.deferred_prs.is_empty());
}

/// A queue holding one open OBS review record for `alice`,
/// with no submission baseline yet.
fn obs_record_queue() -> (String, Queue) {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:42",
        "api",
        "obs",
        "update foo",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: "openSUSE:Factory/foo".to_string(),
            ..Default::default()
        }),
    ));
    queue.reviews_mut().last_mut().unwrap().status = "open".to_string();
    (path, queue)
}

#[test]
fn delta_watch_first_run_with_failed_obs_refresh_defers_only_that_leg() {
    let (_path, mut queue) = obs_record_queue();
    let dry_run = DryRun::new(false);
    // The OBS refresh leg failed for "api": the outgoing leg
    // is unknown, never empty — the first run establishes the
    // baseline with that leg deferred, not refused entirely.
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &failed_obs,
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.outgoing.is_empty());
    assert!(baseline.deferred_obs.contains("api"));
    // The next successful run adopts the pre-existing SR
    // silently: it is in the baseline, not logged as NEW, and
    // the instance leaves the deferred set.
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert_eq!(
        baseline.outgoing.get("api::obs:42").map(String::as_str),
        Some("open")
    );
    assert!(baseline.deferred_obs.is_empty());
}

#[test]
fn delta_watch_failed_obs_refresh_keeps_only_that_instances_entries() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    for (instance, status) in [("api", "open"), ("other", "triaged")] {
        queue.reviews_mut().push(ReviewRecord::new(
            "obs:42",
            instance,
            "obs",
            "update foo",
            "alice",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                target_repository: "openSUSE:Factory/foo".to_string(),
                ..Default::default()
            }),
        ));
        queue.reviews_mut().last_mut().unwrap().status = status.to_string();
    }
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The "api" request moves on while the "other" refresh
    // fails: only the failed instance's entries carry forward.
    queue.reviews_mut().first_mut().unwrap().status = "accepted".to_string();
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("other".to_string());
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &failed_obs,
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert_eq!(
        baseline.outgoing.get("api::obs:42").map(String::as_str),
        Some("accepted")
    );
    assert_eq!(
        baseline.outgoing.get("other::obs:42").map(String::as_str),
        Some("triaged")
    );
    // A leg that fails after establishment never re-enters
    // the deferred sets: its old entries carry forward.
    assert!(baseline.deferred_obs.is_empty());
}

/// The same `obs:<id>` on two instances is two records, and
/// the baseline must hold both: keying by the reference alone
/// collapses them into one row and the second instance's state
/// is lost.
#[test]
fn delta_watch_baseline_keys_same_reference_per_instance() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    for (instance, status) in [("api", "open"), ("other", "triaged")] {
        queue.reviews_mut().push(ReviewRecord::new(
            "obs:42",
            instance,
            "obs",
            "update foo",
            "alice",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                target_repository: "openSUSE:Factory/foo".to_string(),
                ..Default::default()
            }),
        ));
        queue.reviews_mut().last_mut().unwrap().status = status.to_string();
    }
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert_eq!(baseline.outgoing.len(), 2);
    assert_eq!(
        baseline.outgoing.get("api::obs:42").map(String::as_str),
        Some("open")
    );
    assert_eq!(
        baseline.outgoing.get("other::obs:42").map(String::as_str),
        Some("triaged")
    );
}

/// A resolved outgoing SR's final state is read on the
/// instance it lives on: the same number on two instances is
/// two requests, and the single-client read reports the wrong
/// server's outcome for the second.
#[test]
fn delta_watch_resolves_final_states_per_instance() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    let mut outgoing = BTreeMap::new();
    outgoing.insert("api::obs:42".to_string(), "open".to_string());
    outgoing.insert("other::obs:42".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing,
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let http_api: &'static FakeHttpClient = Box::leak(Box::new(
        FakeHttpClient::new().with(
            "https://api.opensuse.org/request/42?withhistory=1",
            "<request id=\"42\" creator=\"alice\"><action type=\"submit\"><source package=\"foo\" project=\"home:alice\" /><target package=\"foo\" project=\"openSUSE:Factory\" /></action><state name=\"accepted\" when=\"2010-12-27T01:36:29\" who=\"bob\" /></request>",
        ),
    ));
    let http_other: &'static FakeHttpClient = Box::leak(Box::new(
        FakeHttpClient::new().with(
            "https://api.example.org/request/42?withhistory=1",
            "<request id=\"42\" creator=\"alice\"><action type=\"submit\"><source package=\"foo\" project=\"home:alice\" /><target package=\"foo\" project=\"openSUSE:Factory\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\" /></request>",
        ),
    ));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http_api,
        "https://api.opensuse.org",
        creds.clone(),
    )
    .unwrap();
    let obs_other = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http_other,
        "https://api.example.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    instance_obs.insert(
        "other".to_string(),
        ("https://api.example.org".to_string(), obs_other),
    );
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http_api.authed_gets(),
        vec!["https://api.opensuse.org/request/42?withhistory=1".to_string()]
    );
    assert_eq!(
        http_other.authed_gets(),
        vec!["https://api.example.org/request/42?withhistory=1".to_string()]
    );
}

/// Set up a queue whose foo entry was filed as SR 1400001
/// and refreshed to pending (the live poll order), with an
/// incoming baseline handle for that SR, and a fake OBS
/// instance serving `xml` for the request read. Runs the
/// delta watch and returns the queue, its path, and the fake
/// client for assertions.
fn incoming_decline_queue(xml: &str) -> (Queue, String, &'static FakeHttpClient) {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut incoming = BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming,
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    (queue, path, http)
}

/// A decline on another OBS instance must not touch the
/// entry filed here: the same numeric SR id on two
/// instances is two filings.
#[test]
fn delta_watch_ignores_decline_from_another_instance() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // Filed on the "api" instance as SR 1400001, then
    // refreshed to pending (the live poll order).
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline holds the same number as an incoming
    // resolve on the "other" instance only.
    let mut incoming = BTreeMap::new();
    incoming.insert("other::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming,
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http_other: &'static FakeHttpClient = Box::leak(Box::new(
        FakeHttpClient::new().with("https://api.example.org/request/1400001?withhistory=1", xml),
    ));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_other = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http_other,
        "https://api.example.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "other".to_string(),
        ("https://api.example.org".to_string(), obs_other),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("other".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The decline was read on "other" — and correctly
    // attributed to no entry filed there.
    assert_eq!(
        http_other.authed_gets(),
        vec!["https://api.example.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// Both instances resolving the same numeric id in one
/// run: the decline on the filing instance records and
/// escalates; the same id on the other instance is a
/// different filing and touches nothing.
#[test]
fn delta_watch_resolves_same_id_on_both_instances_in_one_run() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut incoming = BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    incoming.insert("other::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming,
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http_api: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let http_other: &'static FakeHttpClient = Box::leak(Box::new(
        FakeHttpClient::new().with("https://api.example.org/request/1400001?withhistory=1", xml),
    ));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http_api,
        "https://api.opensuse.org",
        creds.clone(),
    )
    .unwrap();
    let obs_other = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http_other,
        "https://api.example.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    instance_obs.insert(
        "other".to_string(),
        ("https://api.example.org".to_string(), obs_other),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    identities.insert("other".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // Both declines were observed, but only the filing
    // instance's records: the entry escalates once.
    assert_eq!(
        http_api.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    assert_eq!(
        http_other.authed_gets(),
        vec!["https://api.example.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.declined_filing.as_ref().unwrap().sr_id, "1400001");
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_watch_records_declined_own_devel_filing() {
    // The acceptance flow end to end: a filed devel SR is
    // declined, the delta watch reads the incoming resolve's
    // final state, and the pending entry is escalated with
    // the decline recorded — so the dispatcher does not
    // re-file the same version this cycle, and the next poll
    // parks it on the escalation.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let (queue, path, http) = incoming_decline_queue(xml);
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(declined.comment, "please fix the spec");
    assert_eq!(declined.upstream_version, "2.0");
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A fast decline still bypasses the final-state read:
/// The filing lands after the delta watch took
/// the baseline, and the SR is declined before the next poll,
/// so it never appears in any open listing. The filing itself
/// tracks the handle in the baseline, so the next poll reads
/// the final state and escalates once — and a second poll reads
/// nothing more.
#[test]
fn delta_watch_escalates_fast_decline_without_open_listing() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline is established before the filing lands:
    // the live cycle's delta watch runs before the submitter.
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The filing tracked its own handle, though no review
    // record for the SR exists (it never appeared open).
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The next poll read the final state exactly once and
    // escalated the entry on the decline.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(declined.comment, "please fix the spec");
    assert_eq!(declined.upstream_version, "2.0");
    // A second poll reads nothing more: the decline was
    // recorded once and the handle resolved away.
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A declined tracked SR with no resolved acting login:
/// No login in
/// `review_queue::acting_login`, so the creator check cannot
/// run — but the queue's own filing evidence attributes the
/// decline, and it is recorded on the first poll. A later poll
/// with the identity recovered reads nothing more and records
/// nothing twice.
#[test]
fn delta_watch_records_declined_tracked_filing_without_identity_and_recovers() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline is established before the filing lands:
    // the live cycle's delta watch runs before the submitter.
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The filing tracked its own handle, though no review
    // record for the SR exists (it never appeared open).
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    // The identities map carries no acting login for this
    // instance, whatever the client credential names.
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (None, None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The decline was recorded on the filed evidence despite
    // the missing login, and the entry escalated once.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(declined.comment, "please fix the spec");
    assert_eq!(declined.upstream_version, "2.0");
    assert!(
        !queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // Identity recovered on a later poll (Basic credentials
    // now resolve a login): the handle already resolved, so
    // the second poll reads nothing more and the decline
    // stays recorded exactly once.
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert_eq!(
        entry
            .events
            .iter()
            .filter(|event| event.event == "escalated")
            .count(),
        1
    );
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A foreign decline with no resolved acting login records
/// nothing: without a
/// login the creator check cannot run, and with no filed
/// evidence the decline is not ours to park — the handle
/// resolves away instead of accumulating as an unresolved
/// foreign decline.
#[test]
fn delta_watch_ignores_foreign_decline_without_identity() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // Filed on the "api" instance as SR 1400001, then
    // refreshed to pending (the live poll order).
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline holds a different SR on the same instance
    // only — a foreign decline of it, with no filed evidence.
    let mut incoming = BTreeMap::new();
    incoming.insert("api::obs:1400002".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming,
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let xml = "<request id=\"1400002\" creator=\"mallory\"><action type=\"submit\"><source package=\"foo\" project=\"home:mallory\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>not yours</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400002?withhistory=1",
        xml,
    )));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (None, None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The foreign decline was read once and recorded nowhere.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400002?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    // A second poll reads nothing more: the handle resolved
    // away instead of accumulating as unresolved.
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400002?withhistory=1".to_string()]
    );
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A declined tracked SR whose entry is in progress:
/// `record_declined_filing` matches only
/// done/pending/blocked entries, so the decline is unrecordable
/// while a worker holds the entry — but the handle must not
/// resolve away, or the worker's completion re-files the same
/// version blind. The handle is retained (and the filing
/// deferred) until the entry settles, and the next poll records
/// the decline once.
#[test]
fn delta_watch_retains_declined_tracked_filing_while_entry_in_progress() {
    late_decline(false);
}

#[test]
fn late_decline_blocks_cancelled_retry() {
    late_decline(true);
}

fn late_decline(cancel: bool) {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline is established before the filing lands:
    // the live cycle's delta watch runs before the submitter.
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The filing tracked its own handle, though no review
    // record for the SR exists (it never appeared open).
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The entry is dispatched to a worker before the decline
    // is observed: the SR is declined mid-run.
    queue
        .transition_to_working_for(
            "foo",
            "",
            "worker",
            None,
            crate::queue::now_unix(),
            &dry_run,
        )
        .unwrap();
    assert_eq!(queue.find("foo").unwrap().status, "in_progress");
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    // Bearer credentials: the identities map below carries the
    // acting login explicitly, so the client auth is irrelevant
    // here; the fake records Bearer reads as plain GETs.
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // One final-state read, but nothing recorded: the entry is
    // busy. The handle is retained and the filing deferred,
    // so the worker's completion cannot re-file it blind.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "in_progress");
    assert_eq!(entry.declined_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.filing_unresolved("api", "1400001"));
    let retry = crate::queue::RunAction::Retry(1);
    if cancel {
        use crate::queue::{CancelPhase, RunAction, SpawnRecord};
        queue
            .record_spawn_for(
                "foo",
                "",
                SpawnRecord::new("run", "id", "name", "."),
                &dry_run,
            )
            .unwrap();
        queue.save(&dry_run).unwrap();
        let body = queue
            .find("foo")
            .unwrap()
            .run_request(RunAction::Cancel)
            .unwrap();
        assert!(
            queue
                .request_run_action(RunAction::Cancel, &body, &dry_run)
                .unwrap()
        );
        let entry = queue.find("foo").unwrap().clone();
        queue
            .reconcile_cancel(&entry, CancelPhase::Cancelled, now_unix(), &dry_run)
            .unwrap();
        queue.save(&dry_run).unwrap();
        assert!(!queue.request_run_action(retry, &body, &dry_run).unwrap());
    } else {
        queue
            .set_status_for("foo", "", "pending", &dry_run)
            .unwrap();
    }
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec![
            "https://api.opensuse.org/request/1400001?withhistory=1".to_string(),
            "https://api.opensuse.org/request/1400001?withhistory=1".to_string(),
        ]
    );
    let entry = queue.find("foo").unwrap();
    if cancel {
        assert_eq!(entry.status, "cancelled");
        assert!(entry.run_request(retry).is_none());
        assert_eq!(entry.declined_filing.as_ref().unwrap().sr_id, "1400001");
        assert!(
            !queue
                .submission_baseline()
                .unwrap()
                .incoming
                .contains_key("api::obs:1400001")
        );
        queue.save(&dry_run).unwrap();
        assert!(
            Queue::open_read(&path)
                .unwrap()
                .find("foo")
                .unwrap()
                .run_request(retry)
                .is_none()
        );
        let _ = std::fs::remove_file(&path);
        return;
    }
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(
        entry
            .events
            .iter()
            .filter(|event| event.event == "escalated")
            .count(),
        1
    );
    assert!(
        !queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A declined tracked SR whose entry is already escalated:
/// the entry has settled terminally,
/// so the decline can never record — retaining its handle
/// would re-read it once per poll forever. The handle resolves
/// away instead: the entry is parked, the human owns it, and
/// an unpark deliberately overrides the decline.
#[test]
fn delta_watch_resolves_declined_tracked_filing_for_escalated_entry() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline is established before the filing lands:
    // the live cycle's delta watch runs before the submitter.
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The filing tracked its own handle, though no review
    // record for the SR exists (it never appeared open).
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The entry escalates for another reason before the
    // decline is observed; the filed evidence survives it.
    queue
        .escalate_for("foo", "", "blocked: needs a human", &dry_run)
        .unwrap();
    assert_eq!(queue.find("foo").unwrap().status, "escalated");
    assert!(
        queue
            .find("foo")
            .unwrap()
            .filed_filing
            .as_ref()
            .is_some_and(|f| f.sr_id == "1400001")
    );
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    // Bearer credentials: the identities map below carries the
    // acting login explicitly; the fake records Bearer reads
    // as plain GETs.
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // One final-state read; the decline records nowhere and
    // the handle resolves away — no wasted re-read per poll.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert_eq!(entry.declined_filing, None);
    assert!(
        !queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    assert!(
        !queue
            .submission_baseline()
            .unwrap()
            .filing_unresolved("api", "1400001")
    );
    // A second poll reads nothing more.
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A filing recorded while its instance is in deferred_obs
/// is skipped on the first healthy poll:
/// The baseline rebuild drops it and clears the
/// deferral without a detail read, so the decline is never
/// recorded and the same version files again. An explicitly
/// tracked filing is not an unknown pre-baseline request:
/// its absence from the healthy listing resolves it through
/// the final-state read, escalating once.
#[test]
fn delta_watch_deferred_tracked_filing_resolves_decline_on_first_healthy_poll() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The first refresh fails: the baseline is established
    // with the OBS leg deferred for "api".
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.deferred_obs.contains("api"));
    // File while deferred: the filing tracks its own handle.
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The SR was declined before the next poll: the healthy
    // listing is empty, so only the detail read can see it.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The healthy poll read the final state exactly once and
    // escalated the entry on the decline; the deferral cleared
    // with the read, not without it.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.deferred_obs.is_empty());
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(declined.comment, "please fix the spec");
    assert_eq!(declined.upstream_version, "2.0");
    // A second poll reads nothing more: the decline was
    // recorded once and the handle resolved away.
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// The other half of the distinction:
/// An unknown pre-baseline request for a
/// deferred instance earns no final-state read on the first
/// healthy poll — it drops silently, as before — while the
/// explicitly tracked filing beside it resolves.
#[test]
fn delta_watch_deferred_unknown_request_drops_silently_while_tracked_filing_resolves() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline holds a tracked handle and an unknown one
    // for the deferred instance; the unknown one names no
    // filing of ours.
    let mut incoming = BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    incoming.insert("api::obs:1400009".to_string(), "open".to_string());
    let mut deferred_obs = std::collections::BTreeSet::new();
    deferred_obs.insert("api".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming,
            prs: BTreeMap::new(),
            deferred_obs,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending before the
    // delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // Only the tracked SR was read; the unknown handle
    // dropped silently with no read.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let baseline = queue.submission_baseline().expect("baseline established");
    assert!(baseline.deferred_obs.is_empty());
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(!baseline.incoming.contains_key("api::obs:1400009"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// The tracked handle must not fabricate a resolve while the
/// SR is still open: the next poll's open listing upserts the
/// record, the states match, and no final-state read happens.
#[test]
fn delta_watch_does_not_read_final_state_for_still_open_filed_sr() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The intervening open listing: the SR is still open, so
    // discovery upserts its record.
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:1400001",
        "api",
        "obs",
        "foo 2.0",
        "freshcrab",
        Some(ReviewBinding {
            source_repository: "home:freshcrab/foo".to_string(),
            target_repository: "devel:foo/foo".to_string(),
            ..Default::default()
        }),
    ));
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new()));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let identities = InstanceIdentities::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // No final-state read: the SR is still open, so there is
    // nothing to resolve — and the handle stays tracked.
    assert_eq!(http.authed_gets(), Vec::<String>::new());
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "done");
    assert_eq!(entry.declined_filing, None);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A slow-declined maintenance SR still gets its final-state
/// read: it was listed open, so the baseline adopted it, and
/// the record went terminal with its binding kept — the
/// aggregate branch must not `continue` before the read, or
/// the decline is never recorded and the entry re-files the
/// same version blind. The read is silent (the aggregated
/// line is the only log line); the decline records and the
/// entry escalates like any other incoming resolve.
#[test]
fn delta_watch_reads_final_state_for_slow_declined_maintenance_sr() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // Listed open, then declined: the record went terminal
    // with its maintenance binding kept.
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:1400001",
        "api",
        "obs",
        "foo 2.0",
        "freshcrab",
        Some(ReviewBinding {
            source_repository: "home:freshcrab/foo".to_string(),
            target_repository: "openSUSE:Maintenance:1234/foo".to_string(),
            ..Default::default()
        }),
    ));
    queue.reviews_mut()[0].status = "terminal".to_string();
    let mut incoming = BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming,
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"openSUSE:Maintenance:1234\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let creds = Credentials::Signature {
        username: "freshcrab".to_string(),
        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
    };
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        creds,
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The final state was read despite the aggregation, and
    // the decline recorded and escalated the entry.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(declined.comment, "please fix the spec");
    assert_eq!(declined.upstream_version, "2.0");
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A transient OBS read failure must not lose the decline:
/// the unresolved incoming handle is retained and retried,
/// and the matching filing is deferred until the retry
/// resolves it — then the decline escalates exactly once
/// and the version is never re-filed.
#[test]
fn delta_watch_retries_failed_final_state_read_then_escalates_once() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut incoming = std::collections::BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming,
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the listing drops the SR but the detail read
    // fails (transient 500) — the decline is not lost.
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with_status(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        500,
        "",
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    // Run 2: the retry reads the decline — exactly one
    // escalation, and the handle resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A still-open detail is not a resolution:
/// The listing omits the SR while its detail reports
/// Review, so the handle is retained and the filing
/// deferred; the next poll reads the decline and escalates
/// exactly once.
#[test]
fn delta_watch_retries_still_open_final_state_read_then_escalates_once() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut incoming = std::collections::BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming,
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the listing drops the SR but the detail reports
    // Review — the SR is still awaiting a decision, so the
    // disappearance is a listing gap, not a resolution.
    let xml_review = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"carol\" /></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml_review,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    // The read happened exactly once — and the Review detail
    // retained the handle instead of resolving it away.
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    // Run 2: the retry reads the decline — exactly one
    // escalation, and the handle resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A failed OBS refresh for the filing's instance leaves a
/// tracked filing unresolved: the diff skips the handle and
/// the save retains it, but neither the carry-forward nor
/// the failed reads see it — with an empty unresolved set
/// the dispatcher and the submitter would re-file the same
/// version blind. The failed arm marks the tracked handle
/// unresolved, so the pending filing submits nothing; the
/// next healthy poll reads the decline and escalates exactly
/// once.
/// Drive a real submission attempt against the entry's pending
/// filing and assert the submitter defers it: asserting only
/// `filing_unresolved` would pin the predicate, not the gated
/// behaviour. The skip precedes the stamp re-check, so the
/// filing's tree is never consulted and no gate stamp is
/// needed; the gateway hook proves no submission attempt
/// reaches the server.
fn assert_submitter_defers_unresolved_filing(queue: &mut Queue, dry_run: &DryRun) {
    queue
        .record_pending_filing(
            "foo",
            crate::queue::PendingFiling {
                kind: "submit".to_string(),
                source_project: "home:alice:branches:devel:languages:python".to_string(),
                source_packages: vec!["foo".to_string()],
                target_project: "devel:languages:python".to_string(),
                target_releaseproject: None,
                description: "Update foo to 2.0".to_string(),
                changes_entry: "- Update to 2.0".to_string(),
                cves: Vec::new(),
                tree: "unresolved-test-tree".to_string(),
                identity: Default::default(),
                gitea_owner: None,
                gitea_repo: None,
                gitea_head: None,
                gitea_base: None,
                gitea_title: None,
                retry_after: None,
                validator_refusal_rule: None,
                validator_refusal_count: 0,
            },
            dry_run,
        )
        .expect("record pending filing");
    let mut gateway = crate::test_support::FakeObsGateway::new();
    // A canned filing, armed: if the submitter attempted the
    // filing it would land as 1400002 — the asserts below prove
    // it never does.
    gateway.file_submit = Ok(Some(("1400002".to_string(), Vec::new())));
    let attempted = std::rc::Rc::new(std::cell::Cell::new(false));
    let flag = attempted.clone();
    gateway.file_submit_hook =
        std::cell::RefCell::new(Some(std::rc::Rc::new(move || flag.set(true))));
    let config = Config {
        daily_sr_cap: Some(10),
        report_only: false,
        ..Config::default()
    };
    let report = crate::submitter::run_submitter(queue, &gateway, &config, None, dry_run, false)
        .expect("submitter run");
    assert_eq!(report.direct_filed, 0);
    assert_eq!(report.direct_skipped, 1);
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].outcome, "skipped");
    assert!(report.outcomes[0].reason.contains("unresolved"));
    assert!(
        !attempted.get(),
        "no submission attempt may reach the gateway while the prior filing is unresolved"
    );
    let stored = queue.find("foo").unwrap();
    assert_eq!(stored.status, "pending");
    assert!(stored.pending_filing.is_some());
    assert_eq!(stored.sr_id, None);
}

#[test]
fn delta_watch_failed_obs_refresh_marks_tracked_filing_unresolved_then_escalates_once() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // The baseline the filing tracked: the incoming handle is
    // present, the unresolved set empty — the exact gap.
    let mut incoming = std::collections::BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming,
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the OBS refresh fails for the filing's instance.
    // No final-state read can run; the handle is retained,
    // and the failed arm marks it unresolved — the submitter
    // defers the pending filing for real below (the
    // dispatcher half is covered by
    // `dispatch_skips_entry_with_unresolved_prior_filing`).
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &identities,
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    assert!(baseline.filing_unresolved("api", "1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    // The pending filing really submits nothing: drive the
    // submitter and assert the deferral, not just the predicate.
    assert_submitter_defers_unresolved_filing(&mut queue, &dry_run);
    // Run 2: the healthy retry reads the decline — exactly
    // one escalation, and the handle resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A binding-less tracked filing is unresolved on a failed
/// arm too:
/// the record never gained a binding — discover skips the
/// item when its target read fails instead of upserting
/// binding-less over a bound one — so its open status is
/// stale, not a healthy listing's. The failed refresh must
/// mark it unresolved like any other tracked handle; the
/// next healthy poll refills the binding and reads the
/// decline, escalating exactly once.
#[test]
fn delta_watch_failed_obs_refresh_marks_binding_less_tracked_filing_unresolved() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut incoming = std::collections::BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming,
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    // The filing's review record never gained a binding: its
    // target read failed, so discover skipped the item and
    // the record sits stale-open in the store.
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:1400001",
        "api",
        "obs",
        "update foo",
        "freshcrab",
        None,
    ));
    queue.reviews_mut().last_mut().unwrap().status = "open".to_string();
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the OBS refresh fails for the filing's instance.
    // The binding-less record is skipped, the handle is
    // retained, and the failed arm marks it unresolved.
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &identities,
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    assert!(baseline.filing_unresolved("api", "1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    // The pending filing really submits nothing: drive the
    // submitter and assert the deferral, not just the predicate.
    assert_submitter_defers_unresolved_filing(&mut queue, &dry_run);
    // Run 2: the healthy retry — the declined SR left the
    // open listing, so its record is gone and the final-state
    // read records the decline exactly once.
    queue.reviews_mut().clear();
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A filing made while its instance is deferred is tracked
/// from filing time:
/// The baseline is established with the instance
/// deferred, the same cycle's dispatch files the SR, and
/// `mark_filed_for` records the handle — so a second failed
/// refresh still marks it unresolved, and the next healthy
/// poll reads the decline and escalates once. A tracked
/// filing on a deferred instance is not an untracked one.
#[test]
fn delta_watch_deferred_filing_marks_unresolved_on_second_failed_refresh_then_escalates_once() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // Run 0: the first refresh fails — the baseline is
    // established with the OBS leg deferred for "api".
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.deferred_obs.contains("api"));
    assert!(baseline.unresolved_obs.is_empty());
    // File while deferred: the filing tracks its own handle.
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the refresh fails again — the handle is retained
    // and the failed arm marks it unresolved.
    run_delta_watch(
        &mut queue,
        &identities,
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    assert!(baseline.filing_unresolved("api", "1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    // The pending filing really submits nothing: drive the
    // submitter and assert the deferral, not just the predicate.
    assert_submitter_defers_unresolved_filing(&mut queue, &dry_run);
    // Run 2: the healthy retry reads the decline — exactly
    // one escalation, and the handle resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A filing that lands before any delta watch run still tracks
/// its handle: `mark_filed_for`
/// establishes a minimal baseline holding just the handle, so
/// a fast decline is observed through the final-state read
/// instead of re-filing once blind — and a failed refresh
/// defers the pending filing until the outcome is read.
#[test]
fn delta_watch_filing_without_baseline_tracks_handle_then_escalates_once() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    assert_eq!(queue.submission_baseline(), None);
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The filing established the baseline with its handle —
    // no delta watch had run yet.
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001")
    );
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the OBS refresh fails for the filing's instance.
    // The handle is retained and the failed arm marks it
    // unresolved — and the submitter defers the pending
    // filing for real.
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &identities,
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    assert!(baseline.filing_unresolved("api", "1400001"));
    assert_submitter_defers_unresolved_filing(&mut queue, &dry_run);
    // Run 2: the healthy retry reads the decline — exactly
    // one escalation, and the handle resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A gate source that lets everything through: the re-file
/// test drives the dispatcher for its skip and routing
/// decisions, not for the gate itself — the gate is covered
/// by the dispatcher's own tests.
struct AllowGate;

impl GateSource for AllowGate {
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
        entry: &QueueEntry,
    ) -> Result<(crate::waits::BuildMatrix, String), GeectlError> {
        // An empty matrix: the wait judge reads NoAnswer and
        // the dispatcher proceeds.
        Ok((
            crate::waits::BuildMatrix::new(
                "",
                BuildResults {
                    state: None,
                    results: Vec::new(),
                },
            ),
            entry.package.clone(),
        ))
    }
}

/// The branch tree the gate stamps read (mirrors the
/// dispatcher's own fixture): the md5s of the 2.0 branch bytes
/// `pin_changelog` pins, never empty-file hashes — the changelog
/// gate verifies the validated bytes against the stamped hashes
/// (`snapshot_mismatch`), so an empty hash reads as a moved
/// branch and the gate never proves.
fn gate_tree_files(package: &str) -> std::collections::BTreeMap<String, String> {
    std::collections::BTreeMap::from([
        (
            format!("{package}.spec"),
            crate::worker::obs_content_md5(&changelog_spec(package, "2.0")),
        ),
        (
            format!("{package}.changes"),
            crate::worker::obs_content_md5(&changelog_branch_changes()),
        ),
        (
            format!("{package}-2.0.tar.gz"),
            crate::worker::obs_content_md5("tarball"),
        ),
    ])
}

use crate::test_support::go_verdict;

/// An executor that reports the update as completed: the
/// worker runs live to a filing without a real agent backend.
/// Mirrors the dispatcher's own `CompletedExecutor` — the
/// verdict tree is the gate tree the worker stamps for this
/// plan's branch listing, so the dispatcher binds the verdict
/// to the filing's tree instead of escalating.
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
        Ok(Execution::Completed(
            CompletedSteps::all(),
            go_verdict(&QueueEntry::gate_tree_key(&gate_tree_files(&plan.package))),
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

/// A spec that passes geectl's changelog validation, at the
/// given version: the shape the `gates` fixtures use.
fn changelog_spec(package: &str, version: &str) -> String {
    format!(
        "Name:           {package}\nVersion:        {version}\nRelease:        0\nSummary:        {package} test package\nLicense:        MIT\nSource0:        {package}-{version}.tar.gz\n\n%description\n{package} test package.\n\n%changelog\n"
    )
}

/// A `.changes` file with one entry for the target version.
fn changelog_target_changes() -> String {
    "-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        .to_string()
}

/// A `.changes` file with one new entry for 2.0 on top of the
/// target's entry. The new entry is the plan's generated entry
/// verbatim (see `changes_entry_for`): the gate's
/// changes-guard and changes-entry checks compare the branch
/// entry against the plan entry semantically, so a detail line
/// the plan entry lacks leaves both unproven — the branch
/// entry carries the plan's own second line, which is the
/// detail the changelog validation needs.
fn changelog_branch_changes() -> String {
    "-------------------------------------------------------------------\nSun Dec  6 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to version 2.0.\n- Update foo from 1.9 to 2.0.\n\n-------------------------------------------------------------------\nTue Dec  1 12:00:00 UTC 2026 - Tomas Chvatal <tomas.chvatal@gmail.com>\n\n- Update to 1.9.\n"
        .to_string()
}

/// Pin the changelog content the worker's gate recording reads
/// for a live dispatch of `package`: the branch snapshot (2.0)
/// and the devel snapshot (1.9), plus the branch tree.
/// The branch files live under the plan's per-submission branch
/// project, never the home project itself (see
/// `Worker::resolve_branch_project`).
fn pin_changelog(
    gateway: &mut crate::test_support::FakeObsGateway,
    branch_project: &str,
    package: &str,
) {
    gateway.source_files = Ok(gate_tree_files(package));
    gateway.source_file_by_key.insert(
        (
            branch_project.to_string(),
            package.to_string(),
            format!("{package}.spec"),
        ),
        changelog_spec(package, "2.0"),
    );
    gateway.source_file_by_key.insert(
        (
            branch_project.to_string(),
            package.to_string(),
            format!("{package}.changes"),
        ),
        changelog_branch_changes(),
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
    // The devel base listing, keyed apart from the branch
    // listing: the grader verifies the target snapshot
    // against it.
    gateway.source_files_by_key.insert(
        ("devel:languages:python".to_string(), package.to_string()),
        std::collections::BTreeMap::from([
            (
                format!("{package}.spec"),
                crate::worker::obs_content_md5(&changelog_spec(package, "1.9")),
            ),
            (
                format!("{package}.changes"),
                crate::worker::obs_content_md5(&changelog_target_changes()),
            ),
            (
                format!("{package}-1.9.tar.gz"),
                crate::worker::obs_content_md5("tarball"),
            ),
        ]),
    );
}

fn dispatch_config() -> Config {
    Config {
        concurrency: 4,
        daily_sr_cap: Some(20),
        report_only: false,
        ..Config::default()
    }
}

#[test]
fn scoped_dispatch_routes_a_verified_renamed_obs_fix() {
    let http = crate::http::FakeHttpClient::new()
        .with("https://api.opensuse.org/group?login=test", "<directory/>")
        .with("https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0",
            r#"<collection matches="1"><package project="openSUSE:Factory" name="foo"/></collection>"#)
        .with("https://api.opensuse.org/source/openSUSE:Factory", r#"<directory><entry name="foo"/></directory>"#)
        .with("https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            r#"<package project="openSUSE:Factory" name="foo"><person userid="test" role="maintainer"/><devel project="devel:tools" package="bar"/></package>"#)
        .with_status("https://api.opensuse.org/source/openSUSE:Factory/bar/_meta", 404, "absent")
        .with("https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages", "foo devel:tools\n")
        .with("https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27devel%3Atools%27%20and%20devel%2F%40package%3D%27bar%27",
            r#"<collection matches="1"><package project="openSUSE:Factory" name="foo"/></collection>"#);
    let obs = crate::test_support::test_obs_client(&http);
    let factory = FactoryClient::new(&obs);
    let gateway = crate::obs_gateway::GeectlObsGateway::new(&obs)
        .with_obs_url(geectl::obs::OBS_API_BASE.into());
    let cfg = dispatch_config();
    let live = DryRun::new(false);
    let executor = crate::test_support::FakeConfirmerExecutor(DryRunExecutor);
    let worker = Worker::new(&gateway, &executor, "home:test", &live);
    let cli = ["foo".to_string()];
    for packages in [None, Some(cli.as_slice())] {
        let membership =
            resolve_poll_maintained_packages_for_obs(&factory, &obs, None, None, &cfg, packages)
                .unwrap()
                .maintained
                .unwrap();
        assert_eq!(membership, BTreeSet::from(["foo".to_string()]));
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut queue = crate::test_support::tmp_queue(dir.path());
        crate::review_queue::route_obs_fix(&mut queue, "bar");
        let entry = queue.find_for("bar", "default").unwrap();
        assert_eq!(entry.kind, crate::queue::UpdateKind::Hotfix);
        assert_eq!(
            queue.reviews()[0].routed_fix_target(entry),
            Some("devel:tools/bar")
        );
        let report = Dispatcher::new(&worker, &cfg, &live, false, &AllowGate)
            .with_membership(EntryMembership::Maintained(&membership), &gateway)
            .dispatch(&mut queue, None)
            .unwrap();
        assert_eq!(report.stuck, 1, "{report:?}");
        assert_eq!(report.outcomes[0].package, "bar");
    }
}

/// Drive one filing through the dispatcher and the submitter
/// end-to-end: the dispatcher runs its real skip, gate and cap
/// decisions and hands the worker's filing to the submitter,
/// which files it through the fake gateway and records it
/// under the filing alias it ran under. `filing_alias` is
/// `None` for the unresolvable-alias cycle (the submitter
/// records no instance) and `Some("api")` once the alias
/// resolves.
fn file_via_dispatcher_and_submitter(
    queue: &mut Queue,
    filing_alias: Option<&str>,
    sr_id: &str,
    dry_run: &DryRun,
) {
    let mut gateway = crate::test_support::gateway_for_foo("1.9", false);
    // The plan's per-submission branch project for the foo 2.0
    // entry: `{home}:branches:{package}-{version}`.
    pin_changelog(&mut gateway, "home:scarabeus_iv:branches:foo-2.0", "foo");
    // A canned filing, armed: the submitter files this id.
    gateway.file_submit = Ok(Some((sr_id.to_string(), Vec::new())));
    let executor = CompletedExecutor;
    let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", dry_run);
    let cfg = dispatch_config();
    let gate = AllowGate;
    let dispatcher = Dispatcher::new(&worker, &cfg, dry_run, false, &gate)
        .with_filing_alias(filing_alias.map(str::to_string));
    let report = dispatcher.dispatch(queue, None).expect("dispatch runs");
    assert_eq!(report.dispatched, 1, "the filing dispatches: {report:?}");
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(
        report.outcomes[0].outcome, "pending-filing",
        "the worker hands the filing over: {:?}",
        report.outcomes[0]
    );
    assert!(
        queue.find("foo").unwrap().pending_filing.is_some(),
        "the dispatcher records the pending filing"
    );
    let submitter_report =
        crate::submitter::run_submitter(queue, &gateway, &cfg, filing_alias, dry_run, false)
            .expect("submitter runs");
    assert_eq!(
        submitter_report.direct_filed, 1,
        "the submitter files once: {submitter_report:?}"
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "done");
    assert_eq!(entry.sr_id.as_deref(), Some(sr_id));
}

/// A filing whose alias cannot be resolved records no baseline
/// handle — and that is the bound, not the gap:
/// No instance names the filing, so no handle can
/// name it. Recording `"::obs:..."` would strand the entry:
/// no client can ever read its outcome, so the filing would
/// defer forever instead of re-filing once. The cost is
/// exactly one redundant re-file: the next cycle files again,
/// and once the alias resolves the re-file is tracked — a
/// failed refresh then defers it, so no third filing follows.
/// The re-file itself is the dispatcher/submitter's normal
/// path when nothing defers it (both skip only on an
/// unresolved handle — see
/// `dispatch_skips_entry_with_unresolved_prior_filing` and
/// `submitter_defers_filing_with_unresolved_prior_filing`);
/// this test drives that path end-to-end instead of
/// simulating it with a direct `mark_filed_for`.
#[test]
fn delta_watch_unresolvable_alias_filing_refiles_once_then_tracks() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    assert_eq!(queue.submission_baseline(), None);
    // The filing alias is unresolvable: the dispatcher files
    // the entry and the submitter records the filing with no
    // instance — no handle is recorded and no baseline is
    // established, because there is no instance to track the
    // filing under.
    file_via_dispatcher_and_submitter(&mut queue, None, "1400001", &dry_run);
    assert_eq!(queue.submission_baseline(), None);
    // The poll refreshes the done entry to pending; nothing
    // defers the re-file, so the next cycle files again — the
    // one redundant re-file. Once the alias resolves, the
    // re-file is tracked: it establishes the baseline with
    // its handle, like any first filing on a named instance.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    file_via_dispatcher_and_submitter(&mut queue, Some("api"), "1400002", &dry_run);
    assert!(
        queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400002")
    );
    // The poll refreshes the done entry to pending again.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // The refresh fails for the filing's instance: the handle
    // is retained and the failed arm marks it unresolved.
    let mut failed_obs = std::collections::HashSet::new();
    failed_obs.insert("api".to_string());
    run_delta_watch(
        &mut queue,
        &identities,
        &failed_obs,
        &std::collections::HashSet::new(),
        &std::collections::HashMap::new(),
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400002"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400002"));
    assert!(baseline.filing_unresolved("api", "1400002"));
    // No third filing: the submitter defers the pending filing
    // for real while the re-file's outcome is unresolved.
    assert_submitter_defers_unresolved_filing(&mut queue, &dry_run);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// The still-open retention covers the outgoing leg too:
/// a forward to Factory whose
/// detail reports Review keeps its handle and defers the
/// filing; the next poll reads the decline and the handle
/// resolves away without recording a devel decline.
#[test]
fn delta_watch_retains_still_open_outgoing_final_state_read() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut outgoing = std::collections::BTreeMap::new();
    outgoing.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing,
            incoming: std::collections::BTreeMap::new(),
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the listing drops the SR but the detail reports
    // Review — still awaiting a decision, so the handle is
    // retained like the incoming leg.
    let xml_review = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"openSUSE:Factory\" /></action><state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"carol\" /></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml_review,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.outgoing.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    // Run 2: the retry reads the decline — the handle
    // resolves away; an outgoing decline records nothing
    // on the entry (no devel filing to park).
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"openSUSE:Factory\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.outgoing.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// A maintenance SR whose detail is still open is retained
/// like any other incoming resolve:
/// The listing omits it while its detail reports
/// Review, so the handle stays tracked and the filing
/// deferred; the next poll reads the decline and escalates
/// exactly once. The aggregate "closed" line must not count
/// it before the outcome is read — that is log-only and is
/// verified by inspecting the run output, not asserted here.
#[test]
fn delta_watch_retains_still_open_maintenance_final_state_read() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    // Listed open, then terminal: the record went terminal
    // with its maintenance binding kept, so the listing
    // omits the SR while the baseline still holds it.
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:1400001",
        "api",
        "obs",
        "foo 2.0",
        "freshcrab",
        Some(ReviewBinding {
            source_repository: "home:freshcrab/foo".to_string(),
            target_repository: "openSUSE:Maintenance:1234/foo".to_string(),
            ..Default::default()
        }),
    ));
    queue.reviews_mut()[0].status = "terminal".to_string();
    let mut incoming = std::collections::BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming,
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: the listing drops the SR but the detail reports
    // Review — the maintenance handle is retained, not
    // counted closed.
    let xml_review = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"openSUSE:Maintenance:1234\" /></action><state name=\"review\" when=\"2010-12-27T01:36:29\" who=\"carol\" /></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml_review,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    // Run 2: the retry reads the decline — exactly one
    // escalation, and the handle resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"openSUSE:Maintenance:1234\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert_eq!(
        http.authed_gets(),
        vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// No OBS client for the instance is a failed read, not a
/// resolve: the handle is retained and retried, and the
/// decline escalates exactly once when the client returns.
#[test]
fn delta_watch_retries_final_state_read_without_client_then_escalates_once() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    queue
        .mark_filed_for("foo", "", "1400001", "api", "foo", &dry_run)
        .unwrap();
    // The poll refreshes the done entry to pending (clearing
    // the SR id) before the delta watch runs in the cycle.
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &crate::target::Target::Factory,
                crate::queue::UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &dry_run,
        )
        .unwrap();
    let mut incoming = std::collections::BTreeMap::new();
    incoming.insert("api::obs:1400001".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: std::collections::BTreeMap::new(),
            incoming,
            prs: std::collections::BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let mut identities = InstanceIdentities::new();
    identities.insert("api".to_string(), (Some("freshcrab".to_string()), None));
    // Run 1: no OBS client for the instance — the read never
    // happens, but the disappearance is not resolved away.
    let instance_obs: std::collections::HashMap<
        String,
        (String, crate::credential_policy::SshObsClient<'_>),
    > = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.contains("api::obs:1400001"));
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    // Run 2: the client returns and the retry reads the
    // decline — exactly one escalation, and the handle
    // resolves away.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
        "https://api.opensuse.org/request/1400001?withhistory=1",
        xml,
    )));
    let obs_api = crate::credential_policy::SshObsClient::with_base_and_credentials(
        http,
        "https://api.opensuse.org",
        Credentials::Signature {
            username: "freshcrab".to_string(),
            key: geectl::auth::SignatureKey::File("id_ed25519".into()),
        },
    )
    .unwrap();
    let mut instance_obs = std::collections::HashMap::new();
    instance_obs.insert(
        "api".to_string(),
        ("https://api.opensuse.org".to_string(), obs_api),
    );
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    let declined = entry.declined_filing.as_ref().unwrap();
    assert_eq!(declined.sr_id, "1400001");
    assert_eq!(declined.decliner, "carol");
    assert_eq!(entry.sr_id, None);
    assert_eq!(entry.pending_filing, None);
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.incoming.contains_key("api::obs:1400001"));
    assert!(baseline.unresolved_obs.is_empty());
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_watch_ignores_foreign_decline() {
    // A foreign decline creates nothing: the request was
    // filed by someone else, so the entry stays pending with
    // no decline recorded.
    let xml = "<request id=\"1400001\" creator=\"mallory\"><action type=\"submit\"><source package=\"foo\" project=\"home:mallory\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let (queue, path, _http) = incoming_decline_queue(xml);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_watch_ignores_accepted_incoming_resolve() {
    // An accepted devel SR is not a decline: nothing is
    // recorded and the entry stays pending.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"accepted\" when=\"2010-12-27T01:36:29\" who=\"bob\" /></request>";
    let (queue, path, _http) = incoming_decline_queue(xml);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn delta_watch_ignores_declined_forward() {
    // A declined forward (Factory target) is not a devel
    // filing: the forward path owns its MINE-DECLINED
    // handling, so nothing is recorded on the queue entry.
    let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"devel:foo\" /><target package=\"foo\" project=\"openSUSE:Factory\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
    let (queue, path, _http) = incoming_decline_queue(xml);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(entry.declined_filing, None);
    drop(queue);
    let _ = std::fs::remove_file(&path);
}

/// One bad Gitea instance keeps only its own pull-request
/// entries: the healthy instance's leg still refreshes and
/// resolves, instead of the whole prs leg freezing.
#[test]
fn delta_watch_one_bad_gitea_instance_keeps_only_its_prs_entries() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    for (instance, reference) in [("api", "gitea:devel/foo#1"), ("other", "gitea:devel/foo#2")] {
        queue.reviews_mut().push(ReviewRecord::new(
            reference,
            instance,
            "gitea",
            "contributor fix",
            "alice",
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                target_repository: "devel:foo/foo".to_string(),
                ..Default::default()
            }),
        ));
    }
    let mut prs = BTreeMap::new();
    prs.insert("api::gitea:devel/foo#1".to_string(), "open".to_string());
    prs.insert("other::gitea:devel/foo#2".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    // The healthy instance's PR resolves (its record went
    // terminal); the failed instance's stays.
    queue.reviews_mut()[0].status = "terminal".to_string();
    let mut identities = InstanceIdentities::new();
    identities.insert(
        "api".to_string(),
        (Some("scarabeusiv".to_string()), Some("alice".to_string())),
    );
    identities.insert(
        "other".to_string(),
        (Some("mallory".to_string()), Some("alice".to_string())),
    );
    let mut failed_gitea = std::collections::HashSet::new();
    failed_gitea.insert("other".to_string());
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &failed_gitea,
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert!(!baseline.prs.contains_key("api::gitea:devel/foo#1"));
    assert_eq!(
        baseline
            .prs
            .get("other::gitea:devel/foo#2")
            .map(String::as_str),
        Some("open")
    );
}

/// An open record without a binding keeps its baseline entry:
/// the run could not classify it, so it must not resolve away.
#[test]
fn delta_watch_no_binding_record_keeps_its_baseline_entry() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.reviews_mut().push(ReviewRecord::new(
        "obs:42",
        "api",
        "obs",
        "update foo",
        "alice",
        None,
    ));
    let mut outgoing = BTreeMap::new();
    outgoing.insert("api::obs:42".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing,
            incoming: BTreeMap::new(),
            prs: BTreeMap::new(),
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &InstanceIdentities::new(),
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert_eq!(
        baseline.outgoing.get("api::obs:42").map(String::as_str),
        Some("open")
    );
}

/// A dry run never prints the live baseline log: establishing
/// the baseline is a would-do, recorded on the dry-run plan.
#[test]
fn delta_watch_dry_run_notes_the_baseline_instead_of_logging_it() {
    let (_path, mut queue) = gitea_record_queue();
    let dry_run = DryRun::new(true);
    let mut identities = InstanceIdentities::new();
    identities.insert(
        "api".to_string(),
        (Some("scarabeusiv".to_string()), Some("alice".to_string())),
    );
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert!(queue.submission_baseline().is_none());
    assert!(
        dry_run
            .plan()
            .iter()
            .any(|line| line.contains("would establish delta-watch baseline")),
        "plan was: {:?}",
        dry_run.plan()
    );
}

/// The bare-key migration helpers: a legacy baseline stores
/// bare keys, and matching them to the keyed handles keeps
/// the run from logging NEW + RESOLVE.
#[test]
fn baseline_helpers_match_bare_previous_keys() {
    let mut previous = BTreeMap::new();
    previous.insert("obs:42".to_string(), "open".to_string());
    assert_eq!(
        baseline_previous(&previous, "api::obs:42").map(String::as_str),
        Some("open")
    );
    assert_eq!(
        baseline_previous(&previous, "other::obs:42").map(String::as_str),
        Some("open")
    );
    assert!(baseline_previous(&previous, "api::obs:43").is_none());
    // A legacy bare Gitea key under another case is the
    // same record: it matches the keyed handle folded,
    // never logs NEW once.
    let mut previous = BTreeMap::new();
    previous.insert("gitea:openSUSE/Foo#1".to_string(), "open".to_string());
    assert_eq!(
        baseline_previous(&previous, "api::gitea:opensuse/foo#1").map(String::as_str),
        Some("open")
    );
    assert!(baseline_previous(&previous, "api::gitea:opensuse/bar#1").is_none());
    let mut current = BTreeMap::new();
    current.insert("api::obs:42".to_string(), "open".to_string());
    assert!(baseline_still_present(&current, "obs:42"));
    assert!(baseline_still_present(&current, "api::obs:42"));
    assert!(!baseline_still_present(&current, "obs:43"));
}

#[test]
fn baseline_display_shows_the_reference_half() {
    // The display half is the reference: a keyed baseline key
    // never displays its instance prefix, and a legacy bare
    // key displays as-is.
    assert_eq!(baseline_display("api::obs:42"), "obs:42");
    assert_eq!(
        baseline_display("api::gitea:devel/foo#1"),
        "gitea:devel/foo#1"
    );
    assert_eq!(baseline_display("obs:42"), "obs:42");
}

#[test]
fn bare_key_unknown_and_deferred_only_when_an_instance_is() {
    // A bare key may belong to any instance, so it reads
    // unknown/deferred exactly when some instance is — with
    // no failed/deferred instance it is known and adopted
    // normally, never kept or skipped forever. A keyed key
    // answers for its own instance only.
    let none: std::collections::HashSet<String> = std::collections::HashSet::new();
    let failed: std::collections::HashSet<String> = ["api".to_string()].into_iter().collect();
    assert!(!obs_key_unknown("obs:42", &none));
    assert!(obs_key_unknown("obs:42", &failed));
    assert!(obs_key_unknown("api::obs:42", &failed));
    assert!(!obs_key_unknown("other::obs:42", &failed));
    let no_deferred: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let deferred: std::collections::BTreeSet<String> = ["api".to_string()].into_iter().collect();
    assert!(!key_deferred("obs:42", &no_deferred));
    assert!(key_deferred("obs:42", &deferred));
    assert!(key_deferred("api::obs:42", &deferred));
    assert!(!key_deferred("other::obs:42", &deferred));
}

#[test]
fn maintenance_index_matches_exact_and_bare_reference_only() {
    // The exact key answers first; a bare previous key
    // matches any instance's true maintenance reference; a
    // keyed key for another instance never borrows it.
    let map: std::collections::HashMap<String, bool> = [
        ("api::obs:42".to_string(), true),
        ("api::obs:43".to_string(), false),
    ]
    .into_iter()
    .collect();
    let index = MaintenanceIndex::prepare(&map);
    assert!(index.is_maintenance("api::obs:42"));
    assert!(!index.is_maintenance("api::obs:43"));
    assert!(!index.is_maintenance("other::obs:42"));
    assert!(index.is_maintenance("obs:42"));
    assert!(!index.is_maintenance("obs:43"));
    assert!(!index.is_maintenance("obs:44"));
}

/// A bare-key old baseline migrates to keyed entries in the new
/// baseline: the pre-existing PR is not NEW, and its bare key
/// does not RESOLVE.
#[test]
fn delta_watch_bare_key_baseline_migrates_to_keyed_entries() {
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.reviews_mut().push(ReviewRecord::new(
        "gitea:devel/foo#1",
        "api",
        "gitea",
        "contributor fix",
        "alice",
        Some(ReviewBinding {
            source_repository: "home:alice/foo".to_string(),
            target_repository: "devel:foo/foo".to_string(),
            ..Default::default()
        }),
    ));
    let mut prs = BTreeMap::new();
    prs.insert("gitea:devel/foo#1".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    let mut identities = InstanceIdentities::new();
    identities.insert(
        "api".to_string(),
        (Some("scarabeusiv".to_string()), Some("alice".to_string())),
    );
    let instance_obs = std::collections::HashMap::new();
    run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    let baseline = queue.submission_baseline().unwrap();
    assert_eq!(
        baseline
            .prs
            .get("api::gitea:devel/foo#1")
            .map(String::as_str),
        Some("open")
    );
    assert!(!baseline.prs.contains_key("gitea:devel/foo#1"));
}

#[test]
fn delta_watch_save_failure_is_reported_and_the_baseline_survives_a_rescue_save() {
    // A failed baseline save leaves the baseline in memory
    // only: the return flags it to the cycle-end save, so the
    // flush shortcut cannot drop it on the next cycle's
    // reload. Break the save by turning the queue path into
    // a directory, as the daemon rescue tests do.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    queue.save(&dry_run).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let identities = InstanceIdentities::new();
    let instance_obs = std::collections::HashMap::new();
    let save_failed = run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert!(save_failed, "failed baseline save is reported");
    assert!(
        queue.submission_baseline().is_some(),
        "baseline stays in memory after the failed save"
    );
    // The path heals: the next run saves cleanly and the
    // reload keeps the baseline — the rescue save the flag
    // forces lands the mutation instead of dropping it.
    std::fs::remove_dir(&path).unwrap();
    let save_failed_after_heal = run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert!(
        !save_failed_after_heal,
        "healed-path baseline save succeeds"
    );
    queue.load().unwrap();
    assert!(
        queue.submission_baseline().is_some(),
        "rescue save lands the baseline for the next cycle"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn delta_watch_end_of_run_save_failure_is_reported_and_the_mutation_survives_a_rescue_save() {
    // The end-of-run save pins the same way as the baseline
    // establishment: a failed save is reported, the mutation
    // stays in memory, and the healed run's rescue save lands
    // it for the next cycle. Break the save by turning the
    // queue path into a directory, as the daemon rescue tests
    // do.
    let path = tmp_path();
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(false);
    // Establish the baseline first, so the watch takes the
    // diff path to the end-of-run save instead of the
    // establishment save.
    let mut prs = BTreeMap::new();
    prs.insert("api::gitea:devel/foo#1".to_string(), "open".to_string());
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: BTreeMap::new(),
            incoming: BTreeMap::new(),
            prs,
            updated_at: "2026-12-02T00:00:00Z".to_string(),
            ..Default::default()
        },
        &dry_run,
    );
    queue.save(&dry_run).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let identities = InstanceIdentities::new();
    let instance_obs = std::collections::HashMap::new();
    let save_failed = run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert!(save_failed, "failed end-of-run save is reported");
    // No records this run: the stored entry resolves away,
    // so the in-memory baseline drops it — the mutation the
    // file lacks.
    let baseline = queue.submission_baseline().unwrap();
    assert!(
        !baseline.prs.contains_key("api::gitea:devel/foo#1"),
        "resolved entry drops from the in-memory baseline after the failed save"
    );
    // The path heals: the next run saves cleanly and the
    // reload keeps the mutation — the rescue save the flag
    // forces lands it instead of dropping it.
    std::fs::remove_dir(&path).unwrap();
    let save_failed_after_heal = run_delta_watch(
        &mut queue,
        &identities,
        &std::collections::HashSet::new(),
        &std::collections::HashSet::new(),
        &instance_obs,
        &dry_run,
    );
    assert!(
        !save_failed_after_heal,
        "healed-path end-of-run save succeeds"
    );
    queue.load().unwrap();
    let baseline = queue.submission_baseline().unwrap();
    assert!(
        !baseline.prs.contains_key("api::gitea:devel/foo#1"),
        "rescue save lands the resolved baseline for the next cycle"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}
