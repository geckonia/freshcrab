mod ocr;
mod worker_controls;

use super::*;
use crate::dispatcher::ForgeDispatchCounts;
use crate::observer::TokenAttribution;
use crate::queue::{
    DedupChecks, HandoffKind, HandoffProgress, HandoffRecord, ItemLock, PendingFiling,
};
use crate::review_queue::ReviewAction;
use crate::target::Target;
use std::collections::BTreeMap;

/// Route one request in tests through the daemon API route.
#[allow(clippy::too_many_arguments)]
fn route_dispatch(
    request: &HttpRequest,
    dashboard: &DashboardSnapshot,
    panel: &BudgetPanel,
    config: &Config,
    scan_cache: &mut ScanCache,
    config_path: &str,
    queue: &Mutex<Queue>,
    queue_path: &str,
    published: &ArcSwap<PublishedState>,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    route_api(
        request,
        dashboard,
        panel,
        config,
        None,
        scan_cache,
        config_path,
        queue,
        queue_path,
        published,
        dry_run_override,
        None,
        remote,
        None,
        &crate::worker_broker::BrokerState::default(),
        &SharedModeBoundary::default(),
    )
}

fn test_entry(package: &str, kind: UpdateKind) -> QueueEntry {
    QueueEntry::new(package, "1.0", "1.1", "test", &Target::Factory, kind)
}

fn test_record(reference: &str, instance: &str) -> ReviewRecord {
    ReviewRecord::new(reference, instance, "gitea", "Some title", "alice", None)
}

fn test_filing() -> PendingFiling {
    PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:alice".to_string(),
        source_packages: vec!["delta".to_string()],
        target_project: "openSUSE:Factory".to_string(),
        target_releaseproject: None,
        description: "test filing".to_string(),
        changes_entry: "- test".to_string(),
        cves: Vec::new(),
        tree: "abc123".to_string(),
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
fn obs_build_absence_is_explicit_null_on_both_read_apis() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let api = |path: &str| {
        let response = route_test(&get(path), &snapshot, &config);
        assert_eq!(response.status, 200);
        serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
    };
    let list = api("/api/queue");
    let rows = list["rows"].as_array().unwrap();
    assert!(!rows.is_empty());
    for row in rows {
        assert_eq!(row.get("obs_build"), Some(&serde_json::Value::Null));
    }
    for path in [
        "/api/item?kind=updater&package=alpha",
        "/api/item?kind=review&ref=obs:1",
    ] {
        assert_eq!(api(path).get("obs_build"), Some(&serde_json::Value::Null));
    }
}

#[test]
fn obs_build_current_spawn_controls_attribution_and_public_links() {
    let mut entry = test_entry("foo", UpdateKind::Routine);
    entry.obs_build = Some(serde_json::from_value(serde_json::json!({
        "run_id":"run","instance":"default","project":"branch","package":"renamed",
        "revision":"a".repeat(32),"observed_at":120,"checked_at":120,"submitted_at":110,
        "rows":[],"omitted":1,"incomplete":false,"url":"https://build.opensuse.org/package/show/branch/renamed",
        "counts":{"failed":1,"running":0,"pending":0,"unknown":0,"succeeded":0}
    })).unwrap());
    // No spawn record binds this observation to a public
    // target, so its stored URL is not a public link.
    assert!(builds::package_url(&entry).is_none());
    let mut snapshot = canned_snapshot();
    snapshot.reviews.clear();
    snapshot.entries = (0..=PAGE_SIZE)
        .rev()
        .map(|n| {
            let mut item = entry.clone();
            item.package = format!("pkg-{n:03}");
            item.obs_build.as_mut().unwrap().run_id = item.package.clone();
            item
        })
        .collect();
    let config = canned_config();
    let rows = filtered_sorted_rows_at(&snapshot, &config, &ListQuery::default(), 120);
    assert!(rows.iter().all(|row| row.obs_build.is_none()));
    let response = route_test(&get("/api/queue?page=2"), &snapshot, &config);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["shown"], 1);
    let row = &json["rows"][0];
    assert_eq!(row["obs_build"]["run_id"], row["handle"]);
    assert!(row.get("entry_index").is_none());
    let mut spawn = crate::queue::SpawnRecord::new("run", "cid", "worker", "unused");
    let target = serde_json::json!({"instance":"default","project":"branch","package":"renamed","server":"a".repeat(64)});
    spawn.build_target = Some(serde_json::from_value(target.clone()).unwrap());
    entry.spawn_record = Some(spawn.clone());
    assert!(builds::summary(&entry, 120).is_some());
    assert!(builds::package_url(&entry).is_none());
    let future = builds::summary(&entry, 119).unwrap();
    assert_eq!(future.age_secs, 0);
    assert!(future.stale);
    assert!(future.incomplete);
    for key in ["run_id", "instance", "project", "package", "missing"] {
        let mut bad = spawn.clone();
        match key {
            "run_id" => bad.run_id = "other".into(),
            "missing" => bad.build_target = None,
            _ => {
                let mut t = target.clone();
                t[key] = "other".into();
                bad.build_target = Some(serde_json::from_value(t).unwrap());
            }
        }
        entry.spawn_record = Some(bad);
        assert!(builds::summary(&entry, 120).is_none(), "{key}");
    }
}

#[test]
fn obs_build_readers_share_escaped_snapshot_without_worker_access() {
    use crate::worker::{OcrFinding, OcrGrade, OcrVerdict};

    let mut snapshot = canned_snapshot();
    snapshot.snapshot_at = now_unix() - 600;
    let config = canned_config();
    let entry = &mut snapshot.entries[0];
    entry.status = "in_progress".into();
    entry.lock = Some(crate::queue::ItemLock::new("worker", snapshot.snapshot_at));
    entry.pending_filing = None;
    entry.ocr_verdict = Some(
        OcrVerdict::no_go(
            "a".repeat(64),
            "grader".into(),
            None,
            "now".into(),
            vec![OcrFinding {
                file: "foo.spec".into(),
                line: 42,
                grade: OcrGrade::Low,
                evidence: "unbound finding text".into(),
            }],
        )
        .unwrap(),
    );
    entry.obs_build = Some(
        serde_json::from_value(serde_json::json!({
            "run_id":"run", "instance":"default", "project":"home:me:branch",
            "package":"renamed", "revision":"abcd", "observed_at":snapshot.snapshot_at-90,
            "rows":[{"repository":"<script>","arch":"x86_64","state":"failed"}],
            "omitted":2, "incomplete":true, "url":"javascript:alert(1)",
            "counts":{"failed":1,"running":2,"succeeded":0,"unknown":0,"pending":0},
            "checked_at":snapshot.snapshot_at,"submitted_at":1
        }))
        .unwrap(),
    );
    let item = format!("item?kind=updater&package={}", entry.package);
    for _ in 0..20 {
        let json: serde_json::Value = serde_json::from_str(
            &route_test(&get(&format!("/api/{item}")), &snapshot, &config).body,
        )
        .unwrap();
        assert_eq!(json["snapshot_at"], snapshot.snapshot_at);
        assert!(json["obs_build"]["age_secs"].as_u64().unwrap() >= 690);
        assert_eq!(json["obs_build"]["revision"], "abcd");
        assert_eq!(json["ocr"]["findings"][0]["line"], 42);
        assert!(!json.to_string().contains("unbound finding text"));
        assert_eq!(json["obs_build"]["unbound_progress"], true);
        assert_eq!(json["obs_build"]["counts"]["failed"], 1);
        assert_eq!(
            json["item"]["obs_build"]["rows"][0]["repository"],
            "<script>"
        );
    }
    let b = snapshot.entries[0].obs_build.as_mut().unwrap();
    b.incomplete = false;
    b.counts.failed = 0;
    let observed_at = b.observed_at;
    assert!(
        !builds::summary(&snapshot.entries[0], observed_at + 300)
            .unwrap()
            .stale
    );
    assert!(
        builds::summary(&snapshot.entries[0], observed_at + 301)
            .unwrap()
            .stale
    );
    let api = |path: &str| -> serde_json::Value {
        serde_json::from_str(&route_test(&get(path), &snapshot, &config).body).unwrap()
    };
    let list = api("/api/queue");
    let row = list["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["obs_build"].is_object())
        .unwrap();
    let detail = api(&format!("/api/{item}"));
    for view in [row, &detail] {
        for field in ["run_id", "instance", "project", "package"] {
            assert_eq!(view["obs_build"][field], detail["item"]["obs_build"][field]);
        }
        assert_eq!(view["obs_build"]["revision"], "abcd");
        assert_eq!(view["obs_build"]["observed_at"], observed_at);
        assert_eq!(view["obs_build"]["stale"], true);
        assert!(view["obs_build"]["age_secs"].as_u64().unwrap() >= 690);
    }
    for (view, build) in [(&list, &row["obs_build"]), (&detail, &detail["obs_build"])] {
        assert_eq!(
            view["served_at"].as_u64().unwrap() - observed_at,
            build["age_secs"]
        );
    }
    for view in [list, detail, api("/api/item?kind=review&ref=obs:1")] {
        assert_eq!(view["snapshot_at"], snapshot.snapshot_at);
        assert!(view["served_at"].is_u64());
    }
    let b = snapshot.entries[0].obs_build.as_mut().unwrap();
    b.counts = Default::default();
    b.rows.clear();
    b.revision = "a".repeat(32);
    b.url = Some("https://build.opensuse.org/package/show/other/renamed".into());
    assert!(builds::package_url(&snapshot.entries[0]).is_none());
    let summary = builds::summary(&snapshot.entries[0], observed_at).unwrap();
    assert!(summary.incomplete);
    assert!(summary.stale);
}

/// A canned snapshot covering every queue, every filter axis,
/// and every store-read section. Updated-ats are small fixed
/// epoch strings, so the default sort is deterministic.
fn canned_snapshot() -> QueueSnapshot {
    let mut alpha = test_entry("alpha", UpdateKind::Routine);
    alpha.updated_at = "300".to_string();
    let mut beta = test_entry("beta", UpdateKind::Security);
    beta.updated_at = "100".to_string();
    let mut gamma = test_entry("gamma", UpdateKind::Hotfix);
    gamma.pending_filing = Some(test_filing());
    gamma.updated_at = "200".to_string();
    let mut delta = test_entry("delta", UpdateKind::Routine);
    delta.testing = true;
    delta.pending_filing = Some(test_filing());
    delta.updated_at = "400".to_string();
    let mut epsilon = test_entry("epsilon", UpdateKind::Routine);
    epsilon.status = "escalated".to_string();
    epsilon.escalation_reason = Some("content silence".to_string());
    epsilon.updated_at = "500".to_string();
    let mut zeta = test_entry("zeta", UpdateKind::Routine);
    zeta.updated_at = "600".to_string();

    let mut one = test_record("obs:1", "default");
    one.updated_at = "150".to_string();
    let mut two = test_record("obs:2", "default");
    two.hotfix = true;
    two.status = "escalated".to_string();
    two.escalation_reason = Some("needs a human".to_string());
    two.updated_at = "250".to_string();
    let mut three = test_record("obs:3", "default");
    three.forward_verdict = Some("DUE".to_string());
    three.updated_at = "350".to_string();
    let mut four = test_record("obs:4", "default");
    // Self-filed, so the lapsed cooldown counts as expired:
    // the needs-human and expired-render tests pin that state.
    four.self_filed = true;
    four.cooldown_until = Some((now_unix() - 60).to_string());
    four.updated_at = "450".to_string();
    let mut five = test_record("obs:5", "default");
    five.lock = Some(ItemLock::new("worker-1", now_unix()));
    five.updated_at = "550".to_string();
    let mut six = test_record("obs:6", "gone");
    six.status = "terminal".to_string();
    six.updated_at = "650".to_string();
    let mut seven = test_record("obs:7", "gone");
    seven.updated_at = "700".to_string();
    let mut eight = test_record("obs:8", "default");
    eight.reference = "obs:123".to_string();
    eight.updated_at = "800".to_string();
    let mut nine = test_entry("theta", UpdateKind::Routine);
    nine.sr_id = Some("456".to_string());
    nine.updated_at = "900".to_string();

    QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![alpha, beta, gamma, delta, epsilon, zeta, nine],
        reviews: vec![one, two, three, four, five, six, seven, eight],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: Some(LastCycleDispatch {
            at: "1700000000".to_string(),
            by_forge: BTreeMap::from([(
                "obs/default".to_string(),
                ForgeDispatchCounts {
                    dispatched: 2,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            cap_stopped: 0,
        }),
        hygiene_watched: HashSet::from(["zeta".to_string()]),
        hygiene: Default::default(),
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        snapshot_at: 1_700_000_000,
    }
}

fn canned_config() -> Config {
    Config::default()
}

fn handles(rows: &[QueueRow]) -> Vec<&str> {
    rows.iter().map(|row| row.handle.as_str()).collect()
}

fn get(path: &str) -> HttpRequest {
    let (path, query) = match path.split_once('?') {
        Some((path, query)) => (path, query),
        None => (path, ""),
    };
    HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "GET".to_string(),
        path: path.to_string(),
        query: parse_query(query),
        body: Vec::new(),
        content_type: None,
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

/// Build a priority-mutation request in tests: a POST to
/// `/api/priority` with a JSON body (Content-Type:
/// `application/json`).
fn post_priority(body: &str) -> HttpRequest {
    HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "POST".to_string(),
        path: "/api/priority".to_string(),
        query: Vec::new(),
        body: body.as_bytes().to_vec(),
        content_type: Some("application/json".to_string()),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

/// Build a priority-mutation request with an explicit
/// `Content-Type` (None = the header is absent).
fn post_priority_content_type(body: &str, content_type: Option<&str>) -> HttpRequest {
    HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "POST".to_string(),
        path: "/api/priority".to_string(),
        query: Vec::new(),
        body: body.as_bytes().to_vec(),
        content_type: content_type.map(str::to_string),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

/// Route a priority mutation in tests, with an explicit
/// config file and peer address: the production route with
/// the mutation's inputs made explicit.
/// The live queue mirrors the snapshot: the steady state, in
/// which the published snapshot is the queue copy the last
/// cycle-end publish took.
fn route_priority_test(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    config: &Config,
    config_path: &str,
    remote: Option<SocketAddr>,
) -> Response {
    route_priority_test_with_live(
        request,
        snapshot,
        &snapshot.entries,
        &snapshot.reviews,
        config,
        config_path,
        remote,
    )
}

/// Route a priority mutation in tests against an explicit
/// live queue: the entries and records the live queue holds,
/// which may differ from the snapshot — a handle added this
/// cycle, or decided away — so the lookup's source is pinned.
#[allow(clippy::too_many_arguments)]
fn route_priority_test_with_live(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    live_entries: &[QueueEntry],
    live_records: &[ReviewRecord],
    config: &Config,
    config_path: &str,
    remote: Option<SocketAddr>,
) -> Response {
    let (queue, dir) = live_queue_for(live_entries, live_records);
    let response = route_priority_on_queue(request, snapshot, &queue, config, config_path, remote);
    drop(queue);
    drop(dir);
    response
}

/// A live queue holding the given entries and records, on a
/// temp store: the queue a priority test routes against.
fn live_queue_for(
    entries: &[QueueEntry],
    records: &[ReviewRecord],
) -> (Mutex<Queue>, crate::test_support::TestTempDir) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let dry_run = DryRun::new(false);
    for entry in entries {
        queue
            .add(entry.clone(), DedupChecks::none(), &dry_run)
            .unwrap();
    }
    queue.reviews_mut().extend(records.iter().cloned());
    (Mutex::new(queue), dir)
}

/// Route a priority mutation in tests against a caller-held
/// live queue: the production route with the mutation's
/// inputs made explicit, so a test can hold the queue lock
/// across the route and pin the snapshot fallback.
fn route_priority_on_queue(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    queue: &Mutex<Queue>,
    config: &Config,
    config_path: &str,
    remote: Option<SocketAddr>,
) -> Response {
    let dashboard = dashboard_for(snapshot, &canned_budget());
    let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
    let published = ArcSwap::from_pointee(PublishedState::default());
    route_dispatch(
        request,
        &dashboard,
        &panel,
        config,
        &mut ScanCache::default(),
        config_path,
        queue,
        "",
        &published,
        None,
        remote,
    )
}

fn loopback_addr() -> SocketAddr {
    "127.0.0.1:54321".parse().unwrap()
}

fn remote_addr() -> SocketAddr {
    "192.0.2.1:54321".parse().unwrap()
}

/// A priority mutation through the route, over a temp config
/// file: the response plus the file's text after the call.
fn post_priority_on_temp_config(
    body: &str,
    initial: &str,
    remote: Option<SocketAddr>,
) -> (Response, String, crate::test_support::TestTempDir) {
    let snapshot = canned_snapshot();
    post_priority_on_temp_config_with_live(
        body,
        initial,
        &snapshot,
        &snapshot.entries,
        &snapshot.reviews,
        remote,
    )
}

/// A priority mutation through the route, over a temp config
/// file, against an explicit live queue: the response plus
/// the file's text after the call. The snapshot and the live
/// queue may differ, so the lookup's source is pinned.
fn post_priority_on_temp_config_with_live(
    body: &str,
    initial: &str,
    snapshot: &QueueSnapshot,
    live_entries: &[QueueEntry],
    live_records: &[ReviewRecord],
    remote: Option<SocketAddr>,
) -> (Response, String, crate::test_support::TestTempDir) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, initial).unwrap();
    let response = route_priority_test_with_live(
        &post_priority(body),
        snapshot,
        live_entries,
        live_records,
        &canned_config(),
        path.to_str().unwrap(),
        remote,
    );
    let text = std::fs::read_to_string(&path).unwrap();
    (response, text, dir)
}

/// Route one request in tests, with a fresh scan cache: the
/// production route takes the cache the server thread owns.
fn route_test(request: &HttpRequest, snapshot: &QueueSnapshot, config: &Config) -> Response {
    route_test_with_budget(request, snapshot, &canned_budget(), config)
}

/// The exact key set of one JSON object body: the golden
/// shape the browser JS reads. DTO deserialization alone
/// tolerates extra fields, so the contract tests pin the
/// keys too — a handler field rename, drop, or addition
/// fails here instead of in the browser.
fn assert_exact_keys(value: &serde_json::Value, expected: &[&str]) {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap_or_else(|| panic!("not an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    assert_eq!(keys, expected, "body was: {value}");
}

#[test]
fn mutation_response_bodies_deserialize_into_their_dtos() {
    use crate::api_dto::{DecideResponse, ErrorDto, PriorityResponse, ReviewDecideResponse};
    // Priority, known and unknown handle (the warning leg).
    let (response, _text, _dir) = post_priority_on_temp_config(
        r#"{"handle":"alpha","priority":"security"}"#,
        "",
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let dto: PriorityResponse = serde_json::from_str(&response.body).unwrap();
    assert_eq!(dto.handle, "alpha");
    assert_eq!(dto.priority, "security");
    assert_eq!(dto.effective, "security");
    assert_eq!(dto.next_cycle_within_secs, 600);
    assert_eq!(dto.warning, None);
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &["handle", "priority", "effective", "next_cycle_within_secs"],
    );
    let (response, _text, _dir) = post_priority_on_temp_config(
        r#"{"handle":"not-queued","priority":"hotfix"}"#,
        "",
        Some(loopback_addr()),
    );
    let dto: PriorityResponse = serde_json::from_str(&response.body).unwrap();
    assert_eq!(
        dto.warning.as_deref(),
        Some("no current item matches this handle")
    );
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &[
            "handle",
            "priority",
            "effective",
            "next_cycle_within_secs",
            "warning",
        ],
    );

    // Decide, fingerprint-bound: the fingerprint echoes back.
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let dto: DecideResponse = serde_json::from_str(&response.body).unwrap();
    assert_eq!(dto.package, "esc-pkg");
    assert_eq!(dto.fingerprint.as_deref(), Some("build:why?"));
    assert_eq!(dto.decision_revision, None);
    assert_eq!(dto.outcome, "unparked");
    assert!(dto.recorded && !dto.dry_run);
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &[
            "package",
            "fingerprint",
            "decision",
            "decided_by",
            "outcome",
            "recorded",
            "dry_run",
            "next_cycle_within_secs",
        ],
    );

    // Decide, revision-bound: the revision echoes, the raw
    // fingerprint never does.
    let (queue, _dir, _path) = decide_test_queue();
    let revision = decision_revision_of(queue.lock().unwrap().find("esc-pkg").unwrap()).unwrap();
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let dto: DecideResponse = serde_json::from_str(&response.body).unwrap();
    assert_eq!(dto.decision_revision.as_deref(), Some(revision.as_str()));
    assert_eq!(dto.fingerprint, None);
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &[
            "package",
            "decision_revision",
            "decision",
            "decided_by",
            "outcome",
            "recorded",
            "dry_run",
            "next_cycle_within_secs",
        ],
    );

    // Review-decide: a namespace mismatch is 409, then live
    // records on the same record.
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &queue,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let dto: ReviewDecideResponse = serde_json::from_str(&response.body).unwrap();
    assert_eq!(dto.instance, "default");
    assert_eq!(dto.reference, "obs:9");
    assert_eq!(dto.decision, "approved");
    assert_eq!(dto.outcome, "recorded");
    assert!(dto.recorded);
    assert!(!dto.dry_run);
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &[
            "instance",
            "reference",
            "decision",
            "outcome",
            "recorded",
            "dry_run",
            "next_cycle_within_secs",
        ],
    );

    // The error body every /api/* refusal serves.
    let response = route_decide_test(
        &post_decide("/api/decide", "{}"),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
    let dto: ErrorDto = serde_json::from_str(&response.body).unwrap();
    assert_eq!(dto.error, "bad request");
    assert_exact_keys(&serde_json::from_str(&response.body).unwrap(), &["error"]);
}

#[test]
fn queue_response_body_deserializes_into_its_dto() {
    use crate::api_dto::QueueResponseDto;
    let snapshot = canned_snapshot();
    let response = route_test(&get("/api/queue"), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    let dto: QueueResponseDto = serde_json::from_str(&response.body).unwrap();
    // The fields dashboard.html validates and renders.
    assert_eq!(dto.shown, dto.rows.len());
    assert!(dto.total >= dto.shown);
    assert!(dto.page >= 1);
    let alpha = dto.rows.iter().find(|row| row.handle == "alpha").unwrap();
    assert_eq!(alpha.title, "alpha");
    assert_eq!(alpha.queue, "updater");
    assert!(!alpha.is_record);
    assert_eq!(alpha.priority, crate::config::Priority::Routine);
    assert!(alpha.obs_build.is_none());
    let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_exact_keys(
        &value,
        &[
            "snapshot_at",
            "served_at",
            "total",
            "shown",
            "page",
            "rows",
            "cycle",
            "poll",
        ],
    );
    assert_exact_keys(
        &value["cycle"],
        &["in_progress", "started_at", "finished_at"],
    );
    assert_exact_keys(
        &value["rows"][0],
        &[
            "handle",
            "title",
            "author",
            "instance",
            "queue",
            "is_record",
            "state",
            "phase",
            "stale",
            "ask",
            "kind",
            "priority",
            "priority_overridden",
            "updated_at",
            "cooldown_expired",
            "lock_holder",
            "lock_step",
            "cooldown_remaining_secs",
            "grace_remaining_secs",
            "obs_build",
            "external_url",
            "row_id",
        ],
    );

    // A present OBS summary keeps its nested shape.
    let mut entry = test_entry("foo", UpdateKind::Routine);
    entry.obs_build = Some(
        serde_json::from_value(serde_json::json!({
            "run_id":"foo","instance":"default","project":"branch","package":"foo",
            "revision":"a".repeat(32),"observed_at":120,"checked_at":120,"submitted_at":110,
            "rows":[],"omitted":1,"incomplete":false,
            "counts":{"failed":1,"running":0,"pending":0,"unknown":0,"succeeded":0}
        }))
        .unwrap(),
    );
    let mut snapshot = canned_snapshot();
    snapshot.reviews.clear();
    snapshot.entries = vec![entry];
    let response = route_test(&get("/api/queue"), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    let dto: QueueResponseDto = serde_json::from_str(&response.body).unwrap();
    let summary = dto.rows[0].obs_build.as_ref().unwrap();
    assert_eq!(summary.run_id, "foo");
    assert_eq!(summary.counts.failed, 1);
    let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_exact_keys(
        &value["rows"][0]["obs_build"],
        &[
            "run_id",
            "instance",
            "project",
            "package",
            "unbound_progress",
            "revision",
            "observed_at",
            "counts",
            "age_secs",
            "stale",
            "incomplete",
            "omitted",
        ],
    );
    assert_exact_keys(
        &value["rows"][0]["obs_build"]["counts"],
        &["pending", "running", "succeeded", "failed", "unknown"],
    );
}

#[test]
fn item_response_bodies_deserialize_into_their_dto() {
    use crate::api_dto::ItemResponseDto;
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(
        &get("/api/item?kind=updater&package=alpha"),
        &snapshot,
        &config,
    );
    assert_eq!(response.status, 200);
    let dto: ItemResponseDto = serde_json::from_str(&response.body).unwrap();
    let ItemResponseDto::Updater(crate::api_dto::ItemUpdaterResponseDto {
        kind,
        item,
        obs_build,
        ..
    }) = dto
    else {
        panic!("updater arm expected: {}", response.body);
    };
    assert_eq!(kind.as_str(), "updater");
    assert_eq!(item.package, "alpha");
    assert!(obs_build.is_none());
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &[
            "snapshot_at",
            "served_at",
            "obs_build",
            "kind",
            "item",
            "ocr",
            "comparison",
        ],
    );
    let response = route_test(&get("/api/item?kind=review&ref=obs:1"), &snapshot, &config);
    assert_eq!(response.status, 200);
    let dto: ItemResponseDto = serde_json::from_str(&response.body).unwrap();
    let ItemResponseDto::Review(crate::api_dto::ItemReviewResponseDto {
        kind,
        item,
        obs_build,
        ..
    }) = dto
    else {
        panic!("review arm expected: {}", response.body);
    };
    assert_eq!(kind.as_str(), "review");
    assert_eq!(item.reference, "obs:1");
    assert!(obs_build.is_none());
    assert_exact_keys(
        &serde_json::from_str(&response.body).unwrap(),
        &["snapshot_at", "served_at", "obs_build", "kind", "item"],
    );
    // Incoming is the same item lookup, not a parallel API:
    // key names it precisely, ref names it too, a missing
    // name is a 400.
    let mut snapshot = canned_snapshot();
    snapshot.incoming = vec![crate::review_queue::IncomingEscalation {
        key: "k1".to_string(),
        instance: "default".to_string(),
        instance_url: "https://api.opensuse.org".to_string(),
        kind: "comment".to_string(),
        request_id: Some(7),
        reference: "obs:7".to_string(),
        title: "fix".to_string(),
        author: "reviewer".to_string(),
        summary: "commented".to_string(),
        proposed_action: "Reply.".to_string(),
        first_seen_unix: 100,
        external_url: None,
        notified: false,
        evidence: vec!["OCR NO-GO on tree abc: SECRET finding excerpt".to_string()],
    }];
    for path in [
        "/api/item?kind=incoming&key=k1",
        "/api/item?kind=incoming&ref=obs:7",
    ] {
        let response = route_test(&get(path), &snapshot, &config);
        assert_eq!(response.status, 200, "{path}: {}", response.body);
        let dto: ItemResponseDto = serde_json::from_str(&response.body).unwrap();
        let ItemResponseDto::Incoming(crate::api_dto::ItemIncomingResponseDto {
            kind,
            item,
            obs_build,
            ..
        }) = dto
        else {
            panic!("incoming arm expected: {}", response.body);
        };
        assert_eq!(kind.as_str(), "incoming");
        assert_eq!(item.key, "k1");
        assert!(obs_build.is_none());
        // Evidence crosses scrubbed, exactly as /api/state
        // serves it: the NO-GO excerpt never crosses.
        assert!(!response.body.contains("SECRET"), "{}", response.body);
        assert_exact_keys(
            &serde_json::from_str(&response.body).unwrap(),
            &["snapshot_at", "served_at", "obs_build", "kind", "item"],
        );
    }
    let response = route_test(&get("/api/item?kind=incoming"), &snapshot, &config);
    assert_eq!(response.status, 400);
}

#[test]
fn activity_response_body_deserializes_into_its_dto() {
    let snapshot = canned_snapshot();
    let response = route_test(&get("/api/activity?range=7"), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    let dto: crate::api_dto::ActivityStats = serde_json::from_str(&response.body).unwrap();
    assert_eq!(dto.days, 7);
    assert_eq!(dto.per_day.len(), 7);
}

#[test]
fn budget_response_body_deserializes_into_its_dto() {
    use crate::api_dto::BudgetResponseDto;
    let snapshot = canned_snapshot();
    let response = route_test(&get("/api/budget"), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    let dto: BudgetResponseDto = serde_json::from_str(&response.body).unwrap();
    assert_eq!(
        serde_json::to_value(dto.package_coverage.unattributed_estimates).unwrap(),
        serde_json::Value::Null
    );
    assert!(serde_json::from_str::<AlwaysNull>("null").is_ok());
    assert!(serde_json::from_str::<AlwaysNull>("{}").is_err());
    assert!(serde_json::from_str::<AlwaysNull>("0").is_err());
    assert_eq!(dto.month, "2026-12");
    assert_eq!(dto.spent_month.tokens, 1_000);
    assert_eq!(dto.spent_month.micros, 2_000_000);
    assert_eq!(dto.month_caps.tokens, Some(100_000));
    assert_eq!(dto.pacing.days_remaining, 20);
    assert_eq!(dto.review_action_caps.len(), 4);
    let value: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_exact_keys(
        &value,
        &[
            "snapshot_at",
            "queue_snapshot_at",
            "month",
            "spent_month",
            "month_caps",
            "spent_today",
            "attribution_today",
            "attribution_month",
            "package_totals",
            "package_coverage",
            "daily_allowances",
            "pacing",
            "reserved",
            "review_action_caps",
            "review_action_total",
            "daily_sr_cap",
            "last_cycle",
            "warning",
            "config_warning",
        ],
    );
    assert_exact_keys(&value["spent_month"], &["tokens", "micros"]);
    assert_exact_keys(
        &value["pacing"],
        &["remaining_tokens", "remaining_micros", "days_remaining"],
    );
    assert_exact_keys(&value["package_totals"], &["today", "month"]);
    assert_exact_keys(
        &value["package_coverage"],
        &["scope", "unattributed_estimates", "today", "month"],
    );
    assert_exact_keys(
        &value["package_coverage"]["today"],
        &[
            "status",
            "has_overflow",
            "has_unknown",
            "page",
            "page_size",
            "rows_paged",
            "packages",
            "overflow_packages",
            "unknown_packages",
            "rows",
        ],
    );
    assert_exact_keys(
        &value["review_action_caps"][0],
        &["kind", "used", "day_cap", "cap_reached"],
    );
    assert_exact_keys(
        &value["review_action_total"],
        &["used", "day_cap", "cap_reached"],
    );
    assert_exact_keys(
        &value["daily_sr_cap"],
        &["filed_today", "cap", "cap_reached"],
    );

    // An attribution row on a paged read carries the overflow
    // flag the unpaged shape omits.
    let mut panel = canned_panel(&snapshot, &canned_config());
    panel.snapshot.attribution_today.push(TokenAttribution {
        package: "alpha".to_string(),
        step: "validate".to_string(),
        model: "model-a".to_string(),
        backend: "opencode".to_string(),
        input: 100,
        output: 200,
        cache_read: 300,
        cache_write: 400,
        cost_micros: 1_234,
        overflow: Some(true),
        overflow_unknown: false,
    });
    panel.snapshot.attribution_today.push(TokenAttribution {
        package: "beta".to_string(),
        step: "validate".to_string(),
        model: "model-a".to_string(),
        backend: "opencode".to_string(),
        input: 10,
        output: 20,
        cache_read: 30,
        cache_write: 40,
        cost_micros: 123,
        overflow: Some(false),
        overflow_unknown: false,
    });
    let body = serde_json::to_string(&budget_response(&panel, &parse_query("page=1"))).unwrap();
    let dto: BudgetResponseDto = serde_json::from_str(&body).unwrap();
    assert_eq!(dto.attribution_today.len(), 2);
    assert!(dto.attribution_today[0].overflow);
    assert!(!dto.attribution_today[0].overflow_unknown);
    // The overflow package leaves the exact totals and
    // names itself in the coverage metadata instead.
    assert_eq!(dto.package_coverage.today.overflow_packages, ["alpha"]);
    assert_eq!(dto.package_totals.today[0].package, "beta");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_exact_keys(
        &value["attribution_today"][0],
        &[
            "package",
            "step",
            "model",
            "backend",
            "input",
            "output",
            "cache_read",
            "cache_write",
            "cost_micros",
            "overflow",
        ],
    );
    assert_exact_keys(
        &value["package_totals"]["today"][0],
        &[
            "package",
            "input",
            "output",
            "cache_read",
            "cache_write",
            "cost_micros",
        ],
    );

    // A present last-cycle dispatch keeps its nested shape.
    panel.last_cycle = Some(LastCycleDispatch {
        at: "1700000300".to_string(),
        by_forge: BTreeMap::from([(
            "obs/default".to_string(),
            ForgeDispatchCounts {
                dispatched: 3,
                skipped: 1,
                cap_stopped: 2,
            },
        )]),
        cap_stopped: 2,
    });
    let body = serde_json::to_string(&budget_response(&panel, &[])).unwrap();
    let dto: BudgetResponseDto = serde_json::from_str(&body).unwrap();
    assert_eq!(dto.last_cycle.as_ref().unwrap().cap_stopped, 2);
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_exact_keys(&value["last_cycle"], &["at", "by_forge", "cap_stopped"]);
    assert_exact_keys(
        &value["last_cycle"]["by_forge"]["obs/default"],
        &["dispatched", "skipped", "cap_stopped"],
    );
}

#[test]
fn update_check_route_requires_post_and_a_verified_peer() {
    let mut request = get("/api/update-check");
    let snapshot = canned_snapshot();
    let config = canned_config();
    // route_test has no verified peer: the topology
    // refusal outranks the method advice, as on scope.
    assert_eq!(route_test(&request, &snapshot, &config).status, 403);
    request.method = "POST".into();
    request.content_type = Some("application/json".into());
    request.update_check_v1 = true;
    assert_eq!(route_test(&request, &snapshot, &config).status, 403);
}

#[test]
fn metrics_route_serves_the_published_shape_and_rejects_non_get() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut dashboard = dashboard_for(&snapshot, &canned_budget());
    dashboard.efficiency_metrics = EfficiencyMetricsDto {
        cycle: 3,
        started_unix: 1_700_000_000,
        cycle_started_unix: 1_700_000_100,
        stages: BTreeMap::from([(
            "collect".to_string(),
            crate::api_dto::StageStatsDto {
                count: 2,
                total_ms: 30,
                avg_ms: 15,
                max_ms: 20,
                min_ms: 10,
                last_ms: 20,
                last_unix: 1_700_000_100,
                cycle_max_ms: 20,
            },
        )]),
    };
    let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    let route = |request: &HttpRequest| {
        route_dispatch(
            request,
            &dashboard,
            &panel,
            &config,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            path.to_str().unwrap(),
            &published,
            None,
            None,
        )
    };
    let response = route(&get("/api/metrics"));
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["cycle"], 3);
    assert_eq!(body["started_unix"], 1_700_000_000);
    assert_eq!(body["stages"]["collect"]["count"], 2);
    assert_eq!(body["stages"]["collect"]["avg_ms"], 15);
    assert_eq!(body["stages"]["collect"]["cycle_max_ms"], 20);
    let mut post = get("/api/metrics");
    post.method = "POST".into();
    assert_eq!(route(&post).status, 405);
}

#[test]
fn metrics_before_first_publication_is_live_after_is_published() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let (queue, _dir, path) = decide_test_queue();
    let observer = test_observer(path.to_str().unwrap());
    // Nothing published yet: the startup seed has not run.
    let state = Arc::new(ApiState {
        queue: Arc::new(queue),
        observer: Arc::clone(&observer),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: "config.yaml".to_string(),
        queue_path: path.to_str().unwrap().to_string(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    assert!(state.read_published().is_none());
    state.metrics.begin_cycle();
    state
        .metrics
        .record_observation(crate::metrics::STAGE_COLLECT, 5, now_unix());
    let mut fallback = FallbackCache::default();
    let mut config = live_config();
    let mut config_cache = ConfigCache::default();
    let mut scan_cache = ScanCache::default();
    let mut request = || -> serde_json::Value {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client
            .write_all(b"GET /api/metrics HTTP/1.1\r\n\r\n")
            .unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();
        handle_connection(
            &mut server_stream,
            &state,
            &mut fallback,
            &mut config,
            &mut config_cache,
            &mut scan_cache,
        );
        drop(server_stream);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"));
        serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap()
    };
    // Before the first publication the fallback take serves
    // a live snapshot: the collect observation is already
    // counted, with no publish in between, and a second
    // request after another observation counts it too —
    // per-request freshness, not a cached fallback value.
    let body = request();
    assert_eq!(body["stages"]["collect"]["count"], 1);
    state
        .metrics
        .record_observation(crate::metrics::STAGE_COLLECT, 6, now_unix());
    let body = request();
    assert_eq!(body["stages"]["collect"]["count"], 2);
    // After the first publication the published snapshot is
    // served as of that publish: a later observation lags
    // until the next publish.
    {
        let queue = state.queue.lock().unwrap();
        let observer = observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
    }
    state
        .metrics
        .record_observation(crate::metrics::STAGE_COLLECT, 7, now_unix());
    let body = request();
    assert_eq!(body["stages"]["collect"]["count"], 2);
    {
        let queue = state.queue.lock().unwrap();
        let observer = observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
    }
    let body = request();
    assert_eq!(body["stages"]["collect"]["count"], 3);
}

#[test]
fn connection_records_api_request_stage_that_never_wins_slowest_step() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let (state, _dir, _path) = decide_test_state();
    state.metrics.begin_cycle();
    state
        .metrics
        .record_observation(crate::metrics::STAGE_COLLECT, 5, now_unix());
    state
        .metrics
        .record_observation(crate::metrics::STAGE_API_REQUEST, 999_999, now_unix());
    {
        let queue = state.queue.lock().unwrap();
        let observer = state.observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
    }
    let request = |raw: &[u8]| -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client.write_all(raw).unwrap();
        let (mut server_stream, _) = listener.accept().unwrap();
        let mut config = live_config();
        handle_connection(
            &mut server_stream,
            &state,
            &mut FallbackCache::default(),
            &mut config,
            &mut ConfigCache::default(),
            &mut ScanCache::default(),
        );
        drop(server_stream);
        let mut response = String::new();
        client.read_to_string(&mut response).unwrap();
        response
    };
    let response = request(b"GET /api/metrics HTTP/1.1\r\n\r\n");
    assert!(response.starts_with("HTTP/1.1 200"));
    // Published-state lag is the design: the body carries
    // the api_request count as of the last publish (1), not
    // including this request.
    let body: serde_json::Value =
        serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["stages"]["api_request"]["count"], 1);
    let response = request(b"POST /api/metrics HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    assert!(response.starts_with("HTTP/1.1 405"));
    // Early returns record on the same boundary as the
    // normal route: the state method refusal and the log
    // route both count, with the socket write outside the
    // timer for every path.
    let response = request(b"POST /api/state HTTP/1.1\r\nContent-Length: 0\r\n\r\n");
    assert!(response.starts_with("HTTP/1.1 405"));
    let _ = request(b"GET /api/item/log HTTP/1.1\r\n\r\n");
    // Every request recorded the quiet stage on top of the
    // seeded observation, and it never wins slowest-step
    // despite dwarfing the genuine step.
    let snapshot = state.metrics.snapshot();
    assert_eq!(snapshot.stages[crate::metrics::STAGE_API_REQUEST].count, 5);
    assert_eq!(
        snapshot.slowest_step(),
        Some((crate::metrics::STAGE_COLLECT.to_string(), 5))
    );
}

pub(crate) fn get_for_test(path: &str, snapshot: &QueueSnapshot) -> String {
    route_test(&get(path), snapshot, &canned_config()).body
}

fn route_test_with_budget(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    budget: &BudgetTake,
    config: &Config,
) -> Response {
    let dashboard = dashboard_for(snapshot, budget);
    let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    let response = route_dispatch(
        request,
        &dashboard,
        &panel,
        config,
        &mut ScanCache::default(),
        "config.yaml",
        &queue,
        path.to_str().unwrap(),
        &published,
        None,
        None,
    );
    drop(queue);
    drop(dir);
    response
}

/// A canned budget take for the handler tests: a fixed
/// snapshot with both caps set, so the panel tests pin
/// rendered values without a ledger on disk.
fn canned_budget() -> BudgetTake {
    BudgetTake {
        snapshot: BudgetSnapshot {
            month: "2026-12".to_string(),
            spent_month: (1_000, 2_000_000),
            month_caps: (Some(100_000), Some(50_000_000)),
            spent_today: (100, 200_000),
            daily_allowances: (Some(5_000), Some(2_500_000)),
            reserved: (0, 0),
            pacing: (Some(99_000), Some(48_000_000), 20),
            attribution_today: Vec::new(),
            attribution_month: Vec::new(),
        },
        degraded: None,
        at: 1_700_000_000,
    }
}

/// One dashboard take from a snapshot and a budget take, for
/// the panel tests: the production pair is built in
/// `handle_connection` from the same two takes.
fn dashboard_for(snapshot: &QueueSnapshot, budget: &BudgetTake) -> DashboardSnapshot {
    DashboardSnapshot {
        snapshot: Arc::new(snapshot.clone()),
        budget: Arc::new(budget.clone()),
        cycle: CycleStatus::default(),
        poll: None,
        coverage: None,
        review_classification: None,
        releaser_audit: None,
        tool_metrics: ToolMetricsDto::default(),
        efficiency_metrics: EfficiencyMetricsDto::default(),
    }
}

fn canned_panel(snapshot: &QueueSnapshot, config: &Config) -> BudgetPanel {
    BudgetPanel::from_snapshots(&dashboard_for(snapshot, &canned_budget()), config, None)
}

#[test]
fn budget_panel_counts_action_usage_on_the_budget_day() {
    let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 16));
    let now = now_unix();
    let mut record = test_record("obs:9", "default");
    record.action_history.push(ReviewAction {
        action: "comment".to_string(),
        id: "c0".to_string(),
        at: (now - 13 * 3600).to_string(),
        fingerprint: "fp-c0".to_string(),
    });
    let mut snapshot = canned_snapshot();
    snapshot.reviews = vec![record];
    snapshot.snapshot_at = now;
    let mut budget = canned_budget();
    budget.at = now - 12 * 3600 - 1800;
    let panel =
        BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &canned_config(), None);
    assert_eq!(panel.caps[0].used, 1);
    assert_eq!(panel.total_used, 1);
    budget.at = now;
    let panel =
        BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &canned_config(), None);
    assert_eq!(panel.caps[0].used, 0);
    assert_eq!(panel.total_used, 0);
}

#[test]
fn take_cached_serves_the_cached_take_while_the_lock_is_held() {
    // The shared take/cache discipline, pinned once for both
    // takes: no cached take yet and the lock held means
    // nothing (not a block); a fresh take caches; while the
    // lock is held the cached take is served, the same Arc.
    let mutex = Mutex::new(1u32);
    let mut cached: Option<Arc<String>> = None;
    let guard = mutex.lock().unwrap();
    assert!(take_cached(&mutex, &mut cached, |v| v.to_string()).is_none());
    drop(guard);
    let taken = take_cached(&mutex, &mut cached, |v| v.to_string()).unwrap();
    assert_eq!(&*taken, "1");
    let _guard = mutex.lock().unwrap();
    let served = take_cached(&mutex, &mut cached, |v| v.to_string()).unwrap();
    assert!(Arc::ptr_eq(&taken, &served));
}

#[test]
fn take_cached_takes_from_a_poisoned_mutex() {
    // The poisoned arm of the shared discipline: a poisoned
    // mutex still takes from the inner value and caches it.
    let mutex = std::sync::Arc::new(Mutex::new(2u32));
    let poisoned = std::sync::Arc::clone(&mutex);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned.lock().unwrap();
        panic!("poison the mutex for the test");
    })
    .join();
    let mut cached: Option<Arc<String>> = None;
    let taken = take_cached(&mutex, &mut cached, |v| v.to_string()).unwrap();
    assert_eq!(&*taken, "2");
    assert!(cached.is_some());
}

#[test]
fn json_error_body_escapes_the_message() {
    // The shared error-body home, pinned on a hostile
    // message: a quote and a backslash in the message must
    // round-trip through JSON, never break the shape — every
    // error constructor owns that now.
    let body = Response::json_error_body("bad \"quoted\" \\ request");
    let value: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(value["error"], "bad \"quoted\" \\ request");
}

#[test]
fn json_error_constructors_share_the_body() {
    // Every named error builds its JSON body through the one
    // helper: the bodies parse, carry the message, and the
    // success constructor answers pretty JSON.
    for (error, message) in [
        (Response::bad_request(true), "bad request"),
        (Response::ambiguous_item(true), "ambiguous item"),
        (Response::not_found(true), "no such item"),
        (Response::not_found_route(true), "no such route"),
        (
            Response::method_not_allowed(true),
            "method not allowed, use GET",
        ),
        (
            Response::method_not_allowed_post(true),
            "method not allowed, use POST",
        ),
        (
            Response::unsupported_media_type(true),
            "unsupported media type, use application/json",
        ),
        (Response::forbidden(true), "forbidden"),
        (Response::internal_error(true), "internal error"),
        (Response::payload_too_large(true), "request too large"),
        (
            Response::service_unavailable(true, "no queue snapshot yet"),
            "no queue snapshot yet",
        ),
    ] {
        assert_eq!(error.content_type, "application/json");
        let value: serde_json::Value = serde_json::from_str(error.body.trim()).unwrap();
        assert_eq!(value["error"], message);
    }
    let ok = Response::json(&serde_json::json!({"a": 1}));
    assert_eq!(ok.content_type, "application/json");
    assert_eq!(ok.body, "{\n  \"a\": 1\n}");
}

#[test]
fn method_not_allowed_allow_and_head_render() {
    // One constructor owns status, body and Allow; HEAD
    // rendering strips the body and keeps the GET
    // Content-Length, on 405s and reads alike.
    let response = Response::method_not_allowed_with(
        true,
        "GET, HEAD, POST",
        "method not allowed, use GET or POST",
    );
    assert_eq!(response.allow, Some("GET, HEAD, POST"));
    let rendered = response.render();
    assert_eq!(rendered.matches("Allow:").count(), 1, "{rendered}");
    assert!(rendered.contains("Allow: GET, HEAD, POST\r\n"));
    let head = response.render_head_only(true);
    assert!(head.ends_with("\r\n\r\n"), "{head:?}");
    assert!(
        head.contains(&format!("Content-Length: {}", response.body.len())),
        "{head}"
    );
    assert_eq!(Response::method_not_allowed(true).allow, Some("GET, HEAD"));
    assert_eq!(Response::method_not_allowed_post(true).allow, Some("POST"));
}

#[test]
fn audit_log_limiter_bounds_unauthenticated_lines() {
    let mut limiter = AuditLogLimiter::default();
    let now = Instant::now();
    for _ in 0..AUDIT_LOG_PER_MINUTE {
        assert_eq!(limiter.admit(now), (true, 0));
    }
    assert_eq!(limiter.admit(now), (false, 0));
    assert_eq!(limiter.admit(now), (false, 0));
    // The next window prints again and reports the
    // suppressed count once.
    let later = now + Duration::from_secs(61);
    assert_eq!(limiter.admit(later), (true, 2));
    assert_eq!(limiter.admit(later), (true, 0));
}

#[test]
fn route_table_classification_is_complete() {
    // Every route in the table classifies, and the
    // derived sets include each by construction:
    // Origin-null reads are exactly page/API reads
    // (/api/item/log included), mutations and
    // loopback-only routes never read as Origin-null.
    let all: Vec<&str> = PAGE_READ_ROUTES
        .iter()
        .chain(API_READ_ROUTES)
        .chain(GENERIC_MUTATION_ROUTES)
        .chain(LOOPBACK_ONLY_READ_ROUTES)
        .chain(AUTH_ROUTES)
        .copied()
        .chain(LOOPBACK_ONLY_MUTATION_ROUTES.iter().copied())
        .chain([run_controls::CANCEL, run_controls::RETRY])
        .collect();
    for path in &all {
        let class = route_class(path).unwrap_or_else(|| panic!("unclassified {path}"));
        assert_eq!(
            origin_null_read_path(path),
            matches!(class, RouteClass::PageRead | RouteClass::ApiRead),
            "{path}"
        );
        assert_eq!(
            is_mutation_path(path),
            matches!(
                class,
                RouteClass::Mutation | RouteClass::LoopbackOnlyMutation
            ),
            "{path}"
        );
        assert_eq!(
            is_loopback_only_route(path),
            matches!(
                class,
                RouteClass::LoopbackOnlyRead | RouteClass::LoopbackOnlyMutation
            ),
            "{path}"
        );
    }
    assert!(origin_null_read_path("/api/item/log"));
    assert_eq!(route_class("/nope"), None);
    // Every loopback-only mutation and the scope read
    // carries a protocol header from the one table;
    // no other route does.
    for path in &all {
        let needs_protocol =
            route_class(path) == Some(RouteClass::LoopbackOnlyMutation) || *path == "/api/scope";
        assert_eq!(
            protocol_header_for_route(path).is_some(),
            needs_protocol,
            "{path}"
        );
    }
}

#[test]
fn method_prefix_survives_fragmented_head() {
    struct Fragmented<'a> {
        chunks: std::collections::VecDeque<&'a [u8]>,
    }
    impl Read for Fragmented<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let Some(chunk) = self.chunks.pop_front() else {
                return Ok(0);
            };
            let n = chunk.len().min(buf.len());
            buf[..n].copy_from_slice(&chunk[..n]);
            if n < chunk.len() {
                self.chunks.push_front(&chunk[n..]);
            }
            Ok(n)
        }
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut reader = Fragmented {
        chunks: [b"HE".as_slice(), b"AD /api/state HTTP/1.1\r\n".as_slice()]
            .into_iter()
            .collect(),
    };
    let prefix = read_method_prefix_from(&mut reader, deadline);
    assert!(prefix.head_only);
    assert_eq!(prefix.bytes, b"HEAD ");
    let mut reader = Fragmented {
        chunks: [b"GET / HTTP/1.1\r\n".as_slice()].into_iter().collect(),
    };
    assert!(!read_method_prefix_from(&mut reader, deadline).head_only);
    // Bare HEAD (no target): the parse refusal still
    // strips the body, however the line ends.
    for bare in [
        b"HEAD\r\n".as_slice(),
        b"HEAD\n".as_slice(),
        b"HEAD\r".as_slice(),
        b"HEAD".as_slice(),
        b"HEAD\t".as_slice(),
    ] {
        let mut reader = Fragmented {
            chunks: [bare].into_iter().collect(),
        };
        assert!(
            read_method_prefix_from(&mut reader, deadline).head_only,
            "{bare:?}"
        );
    }
    let mut reader = Fragmented {
        chunks: [b"HE".as_slice(), b"AD".as_slice()].into_iter().collect(),
    };
    assert!(read_method_prefix_from(&mut reader, deadline).head_only);
    for other in [b"GET\r\n".as_slice(), b"HEADX\r\n".as_slice()] {
        let mut reader = Fragmented {
            chunks: [other].into_iter().collect(),
        };
        assert!(
            !read_method_prefix_from(&mut reader, deadline).head_only,
            "{other:?}"
        );
    }
}

#[test]
fn forwarded_identity_matrix_covers_the_list() {
    for header in FORWARDED_IDENTITY_HEADERS {
        assert!(is_forwarded_identity_header(header), "{header}");
        assert!(
            is_forwarded_identity_header(&header.to_ascii_uppercase()),
            "{header}"
        );
    }
    for variant in [
        "x-vercel-forwarded-for",
        "cf-connecting-ipv6",
        "fly-client-ip",
        "x-custom-forwarded-thing",
        // Separator-less / renamed vendor shapes.
        "x-remoteip",
        "x-realip",
        "x-azure-socketip",
        "x-remote-host",
        "x-remote-user",
        "x-forward-for",
        "x-via",
        "x-original-ip",
        // Token variants of the same identity shapes.
        "x-bluecoat-via",
        "x-client-address",
        "x-client-host",
        "x-originating-host",
        "source-ip",
        "real-user",
        "x-cf-visitor",
        // Identity-noun and vendor shapes.
        "x-auth-request-user",
        "x-auth-request-email",
        "cf-access-authenticated-user-email",
        "cf-ray",
        "x-goog-authenticated-user-email",
        "x-goog-authenticated-user-id",
        "x-amzn-oidc-identity",
        "tailscale-user-login",
        "x-user-ip",
        "x-origin-ip",
        "x-true-ip",
        "x-peer-ip",
        "x-actual-ip",
        "x-external-ip",
        "end-user-ip",
        // Auth-proxy identity shapes.
        "x-authentik-username",
        "x-authentik-uid",
        "x-authentik-jwt",
        "x-pomerium-jwt-assertion",
        "x-pomerium-claim-sub",
        "shib-session-id",
        "shib-authentication-instant",
        "x-ms-token-aad-id-token",
        "x-username",
        "username",
        "x-login",
        "x-account-id",
        "x-principal-id",
        "x-subject",
        "x-uid",
        "x-groups",
        "x-roles",
        "x-tenant-id",
        "x-sso-username",
        "x-jwt-assertion",
        "x-access-token",
        "x-iap-jwt-assertion",
        "x-vercel-proxied-for",
        "x-proxied-for",
        "cloudfront-viewer-country",
        "x-group",
        "x-role",
        "x-sub",
        "x-display-name",
        "x-org-id",
        "x-session-id",
        "x-permissions",
        "x-scopes",
        "x-saml-attributes",
        "x-oauth-token",
        "x-vouch-token",
        "mellon-name-id",
        "x-spiffe-id",
        "x-cert-serial",
        "x-ssl-issuer",
        "x-serverless-authorization",
        "eppn",
        "affiliation",
        "entitlement",
        "mail",
        "displayname",
        "x-ipaddr",
        "x-addr",
        "givenname",
        "x-fullname",
        "nameid",
        "persistent-id",
        "x-id-token",
        "x-bearer-token",
        "x-authorization",
        "x-employee-id",
        "x-member-of",
        "x-company-id",
        "x-team-id",
        "x-department",
        "x-privileges",
        "x-authorities",
        "orgid",
        "x-clusterip",
        "cfipcountry",
        "x-geoip-country",
        "x-country-code",
        "x-vercel-id",
        "x-nf-geo",
        "x-azure-fdid",
        "x-ms-token-facebook-id-token",
        "x-akamai-edgescape",
        "akamai-origin-hop",
        "x-origin-host",
        "x-istio-attributes",
        "xfcc",
        "xmail",
        "xemail",
        "xuser",
        "xauth",
        "xsource",
        "xconnecting",
        "xip",
        "xcf",
        // Unknown headers void: no enumeration can name
        // every vendor identity shape.
        "x-whatever-identity",
        "x-custom-header",
        "x-request-id",
    ] {
        assert!(is_forwarded_identity_header(variant), "{variant}");
    }
    // Every listed header and every variant above also
    // voids with its separators dropped, underscored,
    // or dotted.
    for header in FORWARDED_IDENTITY_HEADERS.iter().copied().chain([
        "x-remoteip",
        "x-bluecoat-via",
        "x-auth-request-user",
        "cf-ray",
        "tailscale-user-login",
        "x-authentik-username",
        "x-login",
        "x-account-id",
        "x-uid",
        "x-groups",
        "x-roles",
        "x-sso-id",
        "x-jwt",
        "x-claim-sub",
        "x-ms-token-aad-id-token",
        "x-proxied-for",
        "x-session-id",
        "x-oauth-token",
    ]) {
        for variant in [
            header.replace('-', ""),
            header.replace('-', "_"),
            header.replace('-', "."),
        ] {
            assert!(is_forwarded_identity_header(&variant), "{variant}");
        }
    }
    for plain in [
        "host",
        "origin",
        "content-type",
        "accept",
        "user-agent",
        "access-control-request-method",
        "access-control-request-headers",
        "sec-fetch-site",
        "sec-fetch-user",
        "sec-fetch-mode",
        "sec-fetch-dest",
        "authorization",
        "x-csrf-token",
        "x-freshcrab-scope",
        "freshcrab-worker-control",
        "freshcrab-update-check",
        // Known-safe browser / client / protocol set.
        "accept-language",
        "accept-encoding",
        "connection",
        "cache-control",
        "upgrade-insecure-requests",
        "referer",
        "cookie",
        "content-type",
        "content-length",
        "sec-ch-ua",
        "sec-ch-ua-mobile",
        "sec-ch-ua-platform",
        "x-requested-with",
        // htmx request headers: first-party fragment
        // requests, not proxy identity. Voiding loopback
        // attestation on these 401s every live fragment
        // for the passwordless loopback operator.
        "hx-request",
        "hx-trigger",
        "hx-trigger-name",
        "hx-target",
        "hx-current-url",
        "hx-boosted",
        "hx-history-restore-request",
        "hx-prompt",
        "priority",
        "if-none-match",
        "if-modified-since",
        "accept-charset",
        "pragma",
        "dnt",
        "sec-gpc",
        "te",
        "expect",
        "date",
        "range",
    ] {
        assert!(!is_forwarded_identity_header(plain), "{plain}");
    }
}

#[test]
fn api_handlers_log_through_the_bounded_audit_log() {
    // Grep gate: handler refusals and panic lines must
    // not bypass the audit rate bound with a direct
    // eprintln. Startup and accept lines are the
    // allowlist (accept is rate-limited separately).
    for (name, source) in [
        ("api.rs", include_str!("../api.rs")),
        ("server.rs", include_str!("server.rs")),
        ("routes.rs", include_str!("routes.rs")),
        ("dto.rs", include_str!("dto.rs")),
        ("run_controls.rs", include_str!("run_controls.rs")),
        ("scope.rs", include_str!("scope.rs")),
        ("update_check.rs", include_str!("update_check.rs")),
    ] {
        for (index, line) in source.lines().enumerate() {
            if line.contains("eprintln!(")
                && !line.contains("contains(")
                && !line.contains("audit log suppressed")
                && !line.contains("eprintln!(\"{line}\")")
            {
                let context: String = source
                    .lines()
                    .skip(index)
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" ");
                assert!(
                    context.contains("listening")
                        || context.contains("accept failed")
                        || context.contains("WARNING"),
                    "{name}:{} bypasses audit_log: {line}",
                    index + 1
                );
            }
        }
    }
}

#[test]
fn audit_lines_name_the_peer_or_defer_as_detail() {
    // Grep gate for the audit-slot rule: a handler audit
    // line either names the peer itself or is recorded
    // as deferred detail for the final peer/status
    // outcome line. A detail-only audit line consumes
    // the per-request slot and suppresses that outcome
    // line, losing peer and status.
    let needles = [
        ["audit", "log("].join("_"),
        ["audit", "log", "success("].join("_"),
        ["audit", "log", "outcome("].join("_"),
    ];
    for (name, source) in [
        ("api.rs", include_str!("../api.rs")),
        ("server.rs", include_str!("server.rs")),
        ("routes.rs", include_str!("routes.rs")),
        ("dto.rs", include_str!("dto.rs")),
        ("run_controls.rs", include_str!("run_controls.rs")),
        ("scope.rs", include_str!("scope.rs")),
        ("update_check.rs", include_str!("update_check.rs")),
    ] {
        let lines: Vec<&str> = source.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            // The shared final-outcome helper prints the
            // caller-built peer/status line; the callers
            // are the sites this gate checks.
            if line.contains("fn ")
                || line.contains("contains(")
                || line.trim() == "audit_log_outcome(line, status);"
            {
                continue;
            }
            if needles.iter().any(|needle| line.contains(needle.as_str())) {
                let context = lines[index..(index + 9).min(lines.len())].join(" ");
                assert!(
                    context.contains("remote")
                        || context.contains("peer")
                        || context.contains("auth_audit_line"),
                    "{name}:{} audit line names no peer and is not deferred detail: {line}",
                    index + 1
                );
            }
        }
    }
}

#[test]
fn mutation_failure_audits_once_with_peer_status_and_detail() {
    let output = crate::test_support::run_child_test("api::tests::mutation_failure_audit_child");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for (path, status, detail) in [
        ("/api/priority", ": 500;", "priority update failed"),
        ("/api/decide", ": 500;", "decide for esc-pkg save failed"),
        ("/api/review-decide", ": 400;", "review-decide failed"),
    ] {
        let lines: Vec<_> = stderr.lines().filter(|l| l.contains(detail)).collect();
        assert_eq!(lines.len(), 1, "{detail}: {stderr}");
        assert!(
            lines[0].contains(path)
                && lines[0].contains("from 127.0.0.1:54321")
                && lines[0].contains(status),
            "{}",
            lines[0]
        );
    }
}

#[test]
fn mutation_failure_audit_child() {
    // Priority store failure: the config file is missing.
    let dir = crate::test_support::test_tempdir().unwrap();
    let missing = dir.path().join("missing.yaml");
    audit_request_reset();
    let response = route_priority_test(
        &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
        &canned_snapshot(),
        &canned_config(),
        missing.to_str().unwrap(),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 500);
    audit_final_outcome(
        format!(
            "freshcrab-api: /api/priority from {}: {}",
            loopback_addr(),
            response.status
        ),
        response.status,
    );
    audit_request_end();
    // Decide save failure: the queue store path is a
    // directory. Review-decide failure: an invalid
    // decision word the recorder refuses (live mode: a dry
    // call on this live store is a namespace mismatch).
    let (queue, _dir, queue_path) = decide_test_queue();
    std::fs::remove_file(&queue_path).unwrap();
    std::fs::create_dir(&queue_path).unwrap();
    for (path, body, dry_run_override, status) in [
        (
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            None,
            500,
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"bogus"}"#,
            None,
            400,
        ),
    ] {
        audit_request_reset();
        let response = route_decide_test(
            &post_decide(path, body),
            &queue,
            &live_config(),
            dry_run_override,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, status, "{path}: {}", response.body);
        audit_final_outcome(
            format!(
                "freshcrab-api: {path} from {}: {}",
                loopback_addr(),
                response.status
            ),
            response.status,
        );
        audit_request_end();
    }
}

#[test]
fn audit_final_outcome_success_draws_on_the_success_budget() {
    let output =
        crate::test_support::run_child_test("api::tests::audit_final_outcome_success_child");
    let stderr = String::from_utf8_lossy(&output.stderr);
    let lines: Vec<_> = stderr
        .lines()
        .filter(|line| line.contains("audit success outcome"))
        .collect();
    assert_eq!(lines.len(), 1, "{stderr}");
    assert!(lines[0].contains(": 200; deferred detail"), "{}", lines[0]);
}

#[test]
fn audit_final_outcome_success_child() {
    // Exhaust the refusal budget first: a success-status
    // final outcome carrying deferred detail draws on
    // the success budget, so a refusal flood cannot
    // suppress it.
    for _ in 0..AUDIT_LOG_PER_MINUTE {
        audit_log("freshcrab-api: refusal filler peer=unknown".to_string());
    }
    audit_request_reset();
    audit_detail("deferred detail".to_string());
    audit_final_outcome(
        "freshcrab-api: audit success outcome from 127.0.0.1:54321: 200".to_string(),
        200,
    );
    audit_request_end();
}

#[test]
fn budget_take_expires_reservations_at_the_publication_instant() {
    use crate::observer::{BudgetDecision, PinnedToday, RESERVATION_TTL_SECS};

    let _clock = PinnedToday::pin_at((2026, 12, 16));
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut settings = canned_config().observer;
    settings.action_unit_model = "test-model".into();
    settings.action_unit_estimate_input_tokens = 100;
    settings.action_unit_estimate_output_tokens = 50;
    settings.model_prices.insert(
        "test-model".into(),
        crate::config::ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    let mut observer = Observer::initialize(
        &settings,
        path.to_str().unwrap(),
        &crate::dry_run::DryRun::new(true),
    )
    .unwrap();
    let BudgetDecision::Proceed(hold) = observer.check_action_unit().unwrap() else {
        panic!("expected a reservation");
    };
    let expiry = hold.created_secs + RESERVATION_TTL_SECS;
    let before = take_budget_at(&observer, expiry - 1);
    let at = take_budget_at(&observer, expiry);
    assert_eq!(before.snapshot.reserved, (150, 200));
    assert_eq!(at.snapshot.reserved, (0, 0));
}

/// An observer for the socket smoke tests: dry-run, so the
/// ledger is in-memory only and no budget file is written
/// next to the temp queue.
fn test_observer(queue_path: &str) -> Arc<Mutex<Observer>> {
    let settings = crate::config::ObserverSettings {
        token_cap: None,
        money_cap_micros: None,
        model_prices: std::collections::BTreeMap::new(),
        budget_file: String::new(),
        action_unit_model: String::new(),
        action_unit_estimate_input_tokens: 0,
        action_unit_estimate_output_tokens: 0,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    };
    Arc::new(Mutex::new(
        Observer::initialize(&settings, queue_path, &crate::dry_run::DryRun::new(true)).unwrap(),
    ))
}

#[test]
fn queue_classification_pins() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
    let by_handle = |handle: &str| {
        rows.iter()
            .find(|row| row.handle == handle)
            .unwrap_or_else(|| panic!("no row for {handle}"))
    };
    assert_eq!(by_handle("alpha").queue, "updater");
    assert_eq!(by_handle("beta").queue, "updater");
    // A hotfix entry is hotfix even with a pending filing.
    assert_eq!(by_handle("gamma").queue, "hotfix");
    // A testing entry with a pending filing is submitter.
    assert_eq!(by_handle("delta").queue, "submitter");
    assert_eq!(by_handle("epsilon").queue, "updater");
    assert_eq!(by_handle("zeta").queue, "cleanup");
    assert_eq!(by_handle("obs:1").queue, "reviewer");
    assert_eq!(by_handle("obs:2").queue, "hotfix");
    // A forward verdict of DUE is submitter.
    assert_eq!(by_handle("obs:3").queue, "submitter");
    assert_eq!(by_handle("obs:4").queue, "reviewer");
}

#[test]
fn default_sort_is_priority_then_oldest() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    // The terminal obs:6 record is archive, not queue:
    // it never lists in the default surface.
    let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
    assert_eq!(
        handles(&rows),
        vec![
            "beta", "gamma", "obs:2", "obs:1", "alpha", "obs:3", "delta", "obs:4", "epsilon",
            "obs:5", "zeta", "obs:7", "obs:123", "theta",
        ]
    );
}

#[test]
fn queue_state_kind_instance_and_text_filters() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let query = ListQuery {
        queue: Some("hotfix".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["gamma", "obs:2"]
    );
    let query = ListQuery {
        state: Some("escalated".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:2", "epsilon"]
    );
    let query = ListQuery {
        kind: Some("security".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["beta"]
    );
    let query = ListQuery {
        instance: Some("gone".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:7"],
        "the terminal obs:6 stays out of the default surface"
    );
    let query = ListQuery {
        state: Some("terminal".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:6"],
        "terminal rows list only when explicitly asked"
    );
    let query = ListQuery {
        text: Some("ALPHA".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["alpha"]
    );
    let query = ListQuery {
        text: Some("alice".to_string()),
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)).len(),
        7,
        "every non-terminal record is authored by alice"
    );
}

#[test]
fn dedupe_by_reference_keeps_richest_within_the_filtered_set() {
    // One row per reference under its richest kind, and
    // dedupe runs after the status filter: a filtered
    // view keeps the row that matched it.
    let mut snapshot = canned_snapshot();
    let escalation = |key: &str, instance: &str, kind: &str, reference: &str| {
        crate::review_queue::IncomingEscalation {
            key: key.to_string(),
            instance: instance.to_string(),
            instance_url: format!("https://{instance}"),
            kind: kind.to_string(),
            request_id: None,
            reference: reference.to_string(),
            title: "t".to_string(),
            author: "bob".to_string(),
            summary: "s".to_string(),
            proposed_action: "a".to_string(),
            first_seen_unix: 100,
            external_url: None,
            notified: true,
            evidence: Vec::new(),
        }
    };
    snapshot.incoming = vec![
        // Same GitHub item as org-queue and review ask.
        escalation(
            "k-org",
            "github.com",
            "github-org-queue",
            "github:bob/widgets#7",
        ),
        escalation(
            "k-review",
            "github.com",
            "github-review-requested",
            "github:bob/widgets#7",
        ),
        // Same SR as the escalated obs:2 record.
        escalation("k-obs2", "default", "review-requested", "obs:2"),
        // Same SR as the terminal obs:6 record.
        escalation("k-obs6", "gone", "comment", "obs:6"),
        // Same SR as the locked obs:5 record.
        escalation("k-obs5", "default", "github-changes-requested", "obs:5"),
        // An accept/decline row beside a comment row.
        escalation("k-obs7-comment", "gone", "comment", "obs:7"),
        escalation("k-obs7-incoming", "gone", "incoming", "obs:7"),
    ];
    let config = canned_config();
    let rows_for = |query: &ListQuery, handle: &str| {
        filtered_sorted_rows(&snapshot, &config, query)
            .into_iter()
            .filter(|row| row.handle == handle)
            .collect::<Vec<_>>()
    };
    // Richest kind stands for the GitHub item.
    let rows = rows_for(&ListQuery::default(), "github:bob/widgets#7");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].kind, "github-review-requested");
    // The escalated record outranks the review ask.
    let rows = rows_for(&ListQuery::default(), "obs:2");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].is_record, "{rows:?}");
    // Default surface: the comment finding stands, the
    // terminal record is archive.
    let rows = rows_for(&ListQuery::default(), "obs:6");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].kind, "comment");
    // state=terminal: the terminal record lists, not
    // hidden behind the richer comment row.
    let query = ListQuery {
        state: Some("terminal".to_string()),
        ..ListQuery::default()
    };
    let rows = rows_for(&query, "obs:6");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].is_record, "{rows:?}");
    assert_eq!(rows[0].state, "terminal");
    // Default surface: the changes-requested finding
    // outranks the plain locked record.
    let rows = rows_for(&ListQuery::default(), "obs:5");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].kind, "github-changes-requested");
    // In-progress: the locked record is the matching
    // row and survives dedupe.
    let query = ListQuery {
        in_progress: true,
        ..ListQuery::default()
    };
    let rows = rows_for(&query, "obs:5");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert!(rows[0].is_record, "{rows:?}");
    assert!(rows[0].lock_holder.is_some(), "{rows:?}");
    // The accept/decline decision outranks the comment
    // on the same SR (and the plain reviewer record).
    let rows = rows_for(&ListQuery::default(), "obs:7");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].kind, "incoming");
}

#[test]
fn needs_human_preset_keeps_blocked_escalated_and_cooldown_expired() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let query = ListQuery {
        needs_human: true,
        ..ListQuery::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:2", "obs:4", "epsilon"]
    );
}

#[test]
fn pending_action_intent_alone_does_not_put_a_record_in_the_submitter_queue() {
    // The only production writer of the intent is the reviewer
    // follow-up path: an intent-bearing record is still the
    // reviewer's, not the submitter's.
    let mut intent = test_record("obs:intent", "default");
    intent.pending_action_intent = Some("comment".to_string());
    assert_eq!(queue_of_record(&intent), "reviewer");
    let mut due = test_record("obs:due", "default");
    due.forward_verdict = Some("DUE".to_string());
    assert_eq!(queue_of_record(&due), "submitter");
    let mut both = test_record("obs:both", "default");
    both.forward_verdict = Some("DUE".to_string());
    both.pending_action_intent = Some("comment".to_string());
    assert_eq!(queue_of_record(&both), "submitter");
    let mut hotfix = test_record("obs:hotfix", "default");
    hotfix.hotfix = true;
    hotfix.forward_verdict = Some("DUE".to_string());
    assert_eq!(queue_of_record(&hotfix), "hotfix");
}

#[test]
fn priority_override_wins_and_marks_the_row() {
    let snapshot = canned_snapshot();
    let mut config = canned_config();
    config
        .priority_overrides
        .push(crate::config::PriorityOverride {
            handle: "alpha".to_string(),
            priority: Priority::Security,
        });
    let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
    let alpha = rows.iter().find(|row| row.handle == "alpha").unwrap();
    assert_eq!(alpha.priority, Priority::Security);
    assert!(alpha.priority_overridden);
    assert_eq!(
        handles(&rows)[..2],
        ["beta", "alpha"],
        "the override joins beta at the security rank, oldest first"
    );
    let beta = rows.iter().find(|row| row.handle == "beta").unwrap();
    assert!(!beta.priority_overridden);
}

#[test]
fn pagination_discloses_the_cut_at_100_rows() {
    let mut snapshot = canned_snapshot();
    for i in 0..150 {
        let mut entry = test_entry(&format!("pkg-{i:03}"), UpdateKind::Routine);
        entry.updated_at = format!("{}", 1_000 + i);
        snapshot.entries.push(entry);
    }
    let config = canned_config();
    let rows = filtered_sorted_rows(&snapshot, &config, &ListQuery::default());
    assert_eq!(rows.len(), 164);
    let (page_one, _) = paginate(rows.clone(), 1);
    assert_eq!(page_one.len(), 100);
    let (page_two, _) = paginate(rows, 2);
    assert_eq!(page_two.len(), 64);
}

#[test]
fn row_ages_come_from_the_passed_now() {
    // Rows carry no pre-formatted age: the HTML loop
    // derives it from `updated_at` and its one captured
    // instant for visible rows only, and the JSON never
    // carries it. A large fixture under a selective filter
    // proves the filtered rows and their derived ages are
    // unchanged by the deferral.
    let entries: Vec<_> = (0..250)
        .map(|i| {
            let mut entry = test_entry(&format!("pkg-{i}"), UpdateKind::Routine);
            entry.updated_at = "1000".to_string();
            entry
        })
        .collect();
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries,
        reviews: vec![],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: 1_700_000_000,
    };
    let config = canned_config();
    let query = ListQuery {
        text: Some("pkg-249".to_string()),
        ..ListQuery::default()
    };
    let rows = filtered_sorted_rows_at(&snapshot, &config, &query, 1059);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].handle, "pkg-249");
    assert_eq!(age_text(&rows[0].updated_at, 1059), "59s ago");
    assert_eq!(age_text(&rows[0].updated_at, 1061), "1m ago");
    let json = serde_json::to_value(QueueRowDto::from(rows.into_iter().next().unwrap())).unwrap();
    assert!(json.get("age").is_none(), "row JSON: {json}");
    assert_eq!(json["updated_at"], "1000");
}

#[test]
fn budget_panel_counts_reserved_slots_toward_the_sr_cap() {
    // Reservations spend the cap like filings: nine filed plus
    // one reserved reaches a cap of ten, while nine filed alone
    // does not — ignoring reservations would show a cap-stopped
    // run with the cap unreached.
    let mut snapshot = canned_snapshot();
    snapshot.srs_filed_today = 9;
    let config = Config {
        daily_sr_cap: Some(10),
        ..Config::default()
    };
    snapshot.reserved_sr_slots = 0;
    assert!(!canned_panel(&snapshot, &config).daily_sr_cap_reached);
    snapshot.reserved_sr_slots = 1;
    assert!(canned_panel(&snapshot, &config).daily_sr_cap_reached);
}

#[test]
fn api_budget_refuses_a_post() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut post = get("/api/budget");
    post.method = "POST".to_string();
    let response = route_test(&post, &snapshot, &config);
    assert_eq!(response.status, 405);
}

#[test]
fn worker_log_retains_only_public_steps_after_container_removal() {
    use crate::worker_log;
    let snapshot = canned_snapshot();
    // ShortWorkdir: the worker-log socket address must fit
    // sockaddr_un however long the checkout path is.
    let dir = crate::test_support::ShortWorkdir::new("log");
    let id = "test-worker-log-retention";
    assert!(worker_log::listen(dir.path(), id));
    for step in [
        "branch",
        "bump",
        "<script>private-secret",
        "build",
        "validate",
    ] {
        worker_log::send(dir.path(), Some(step));
    }
    // Force a failed send even when the background reader keeps up.
    std::fs::remove_file(dir.path().join(".steps")).unwrap();
    worker_log::send(dir.path(), Some("file"));
    drop(dir);
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.package == "alpha")
        .unwrap();
    worker_log::finish(entry, id);
    let config = canned_config();
    for path in ["/api/item", "/api/item/log"] {
        let response = route_test(
            &get(&format!("{path}?kind=updater&package=alpha&run_id={id}")),
            &snapshot,
            &config,
        );
        assert_eq!(response.status, 200);
        assert!(!response.body.contains("private-secret"));
        if path == "/api/item/log" {
            let page: serde_json::Value = serde_json::from_str(&response.body).unwrap();
            assert_eq!(page["terminal"], true);
            assert_eq!(page["gap"], true);
            assert_eq!(page["events"][3]["step"], "validate");
            assert_eq!(page["next"], 4);
            let caught_up = route_test(
                &get(&format!(
                    "{path}?kind=updater&package=alpha&run_id={id}&after=4"
                )),
                &snapshot,
                &config,
            );
            let page: serde_json::Value = serde_json::from_str(&caught_up.body).unwrap();
            assert_eq!(page["gap"], true);
            assert_eq!(page["events"], serde_json::json!([]));
            assert_eq!(page["next"], 4);
        }
    }
    worker_log::abandon(id);
}

#[test]
fn worker_log_labels_unsupported_backends() {
    let mut snapshot = canned_snapshot();
    let entry = snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "alpha")
        .unwrap();
    entry.lock = Some(crate::queue::ItemLock::new("worker", 123));
    let config = canned_config();
    // No spawn yet: the initial page is the no-page
    // fallback (the UI renders the lock heartbeat line).
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.package == "alpha")
        .unwrap();
    assert!(item_log::initial_page(entry).is_none());
    let mut spawn = crate::queue::SpawnRecord::new("muse-run", "id", "name", "/missing");
    spawn.backend = crate::config::AgentBackend::Muse;
    snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "alpha")
        .unwrap()
        .spawn_record = Some(spawn);
    let response = route_test(
        &get("/api/item/log?kind=updater&package=alpha&run_id=muse-run"),
        &snapshot,
        &config,
    );
    let page: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(page["source"], "heartbeat only");
    assert_eq!(page["heartbeat"], 123);
    assert_eq!(page["events"], serde_json::json!([]));
}

#[test]
fn worker_log_follows_one_run_and_drains_terminal_pages() {
    use crate::queue::SpawnRecord;
    use crate::worker_log::{Event, Sample};
    let mut snapshot = canned_snapshot();
    let config = canned_config();
    let log = |s: &QueueSnapshot, suffix: &str| {
        route_test(
            &get(&format!(
                "/api/item/log?kind=updater&package=alpha&run_id=run-a{suffix}"
            )),
            s,
            &config,
        )
    };
    let body = |s: &QueueSnapshot, suffix: &str| {
        let response = log(s, suffix);
        assert_eq!(response.status, 200);
        // The polling body is the DTO, not a private shape:
        // it must deserialize into WorkerLogPageDto.
        let dto: crate::api_dto::WorkerLogPageDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(dto.run_id, "run-a");
        serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
    };
    let entry = snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "alpha")
        .unwrap();
    entry.spawn_record = Some(SpawnRecord::new(
        "run-a",
        "private-id",
        "container",
        "/removed",
    ));
    entry.instance.clear();
    let restart = body(&snapshot, "&after=12");
    assert_eq!(restart["gap"], true);
    assert_eq!(restart["next"], 12);
    assert_eq!(restart["terminal"], false);
    crate::worker_log::stopped("run-a");
    let exited = body(&snapshot, "&after=12");
    assert_eq!(exited["terminal"], true);
    assert_eq!(exited["gap"], true);
    crate::worker_log::abandon("run-a");
    let sample = Sample {
        events: (5..=260)
            .map(|seq| Event {
                seq,
                time: seq,
                step: "build",
                severity: "info",
                message: "Worker reported step",
            })
            .collect(),
        last: 260,
        ..Sample::default()
    };
    crate::worker_log::publish_test("run-a", sample);
    let first = body(&snapshot, "&limit=9999");
    assert_exact_keys(
        &first,
        &[
            "run_id",
            "source",
            "events",
            "next",
            "gap",
            "terminal",
            "more",
            "heartbeat",
        ],
    );
    assert_exact_keys(
        &first["events"][0],
        &["seq", "time", "step", "severity", "message"],
    );
    assert_eq!(first["events"].as_array().unwrap().len(), 200);
    assert_eq!(first["gap"], true);
    assert_eq!(first["next"], 204);
    assert_eq!(first["more"], true);
    assert!(!first.to_string().contains("private-id"));
    assert_eq!(body(&snapshot, "&after=999")["gap"], true);
    for suffix in ["&limit=0", "&after=-1", "&after=1&after=2", "&run_id=run-b"] {
        assert_eq!(log(&snapshot, suffix).status, 400);
    }
    let entry = snapshot
        .entries
        .iter()
        .find(|e| e.package == "alpha")
        .unwrap();
    let initial = item_log::initial_page(entry).unwrap();
    assert_eq!(initial.next, 204);
    assert_eq!(initial.events.len(), 200);
    let entry = snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "alpha")
        .unwrap();
    entry.spawn_record = None;
    crate::worker_log::finish(entry, "run-a");
    let last = body(&snapshot, "&after=204");
    assert_eq!(last["terminal"], true);
    assert_eq!(last["events"][0]["seq"], 205);
    assert_eq!(last["gap"], false);
    assert_eq!(last["next"], 260);
    assert_eq!(
        body(&snapshot, "&after=260")["events"],
        serde_json::json!([])
    );
    snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "alpha")
        .unwrap()
        .spawn_record = Some(SpawnRecord::new("run-b", "id", "new", "/gone"));
    assert_eq!(body(&snapshot, "&after=204"), last);
    assert_eq!(
        route_test(
            &get("/api/item/log?kind=updater&package=alpha&run_id=missing"),
            &snapshot,
            &config
        )
        .status,
        409
    );
    let mut other = test_entry("alpha", UpdateKind::Routine);
    other.instance = "other".into();
    snapshot.entries.push(other);
    assert_eq!(body(&snapshot, "&instance=&after=204"), last);
    assert_eq!(log(&snapshot, "&instance=other").status, 409);
    crate::worker_log::abandon("run-a");
    assert_eq!(
        route_test(&get("/api/queue"), &snapshot, &config).status,
        200
    );
}

#[test]
fn comparison_cache_evicts_without_changing_the_gate() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue");
    let mut entries = Vec::new();
    for i in 0..18 {
        let mut item = test_entry(&format!("pkg{i}"), UpdateKind::Routine);
        item.instance = "obs".into();
        item.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
        let mut filing = test_filing();
        filing.tree = item.gate_stamp.as_ref().unwrap().tree.clone();
        item.pending_filing = Some(filing);
        let record = crate::filing_diff::fixture(&item, "+".repeat(64 * 1024));
        entries.push(item);
        crate::filing_diff::publish(&mut entries, record);
    }
    assert!(crate::filing_diff::cache_update(
        &mut entries,
        std::iter::empty(),
        false
    ));
    assert!(crate::filing_diff::store(
        path.to_str().unwrap(),
        "",
        &mut entries
    ));
    assert!(
        dir.path()
            .join("queue.comparisons")
            .metadata()
            .unwrap()
            .len()
            <= 1024 * 1024
    );
    assert!(entries.last().unwrap().comparison.is_some());
    assert!(
        entries
            .iter()
            .any(|e| e.comparison.is_none() && e.comparison_id.is_some())
    );
    for entry in &entries {
        assert_eq!(
            entry.pending_filing.as_ref().unwrap().tree,
            entry.gate_stamp.as_ref().unwrap().tree
        );
    }
}

#[test]
fn stale_guarded_save_preserves_a_sidecar_only_repair() {
    check_sidecar_repair("a", "b");
    check_sidecar_repair("b", "a");
}

fn check_sidecar_repair(remove: &str, keep: &str) {
    let dry = crate::dry_run::DryRun::new(false);
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let cache = dir.path().join("queue.json.comparisons");
    let backup = dir.path().join("only-a");
    let open = || Queue::open_read(path.to_str().unwrap()).unwrap();
    let mut writer = Queue::open(path.to_str().unwrap()).unwrap();
    for package in ["a", "b"] {
        let mut item = test_entry(package, UpdateKind::Routine);
        item.record_gate_green(BTreeMap::from([(
            format!("{package}.spec"),
            "a".repeat(32),
        )]));
        let mut filing = test_filing();
        filing.source_packages = vec![package.into()];
        filing.tree = item.gate_stamp.as_ref().unwrap().tree.clone();
        item.pending_filing = Some(filing.clone());
        let record = crate::filing_diff::fixture(&item, format!("+edit {package}\n"));
        writer
            .add(item, crate::queue::DedupChecks::none(), &dry)
            .unwrap();
        writer.staged_comparison = Some(record);
        writer
            .record_pending_filing_for(package, "", filing, &dry)
            .unwrap();
        if package == "b" {
            std::fs::rename(&cache, &backup).unwrap();
            std::fs::create_dir(&cache).unwrap();
        }
        writer.save(&dry).unwrap();
    }
    std::fs::remove_dir(&cache).unwrap();
    std::fs::rename(backup, &cache).unwrap();
    // Simulate an older writer with no durable retry copy.
    let _ = std::fs::remove_file(dir.path().join("queue.json.comparisons.pending"));
    let mut stale = open();
    let mut merging = open();
    assert!(stale.find("a").unwrap().comparison.is_some());
    assert!(stale.find("b").unwrap().comparison.is_none());
    let before = std::fs::read(&path).unwrap();
    writer.save(&dry).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(open().find("b").unwrap().comparison.is_some());
    merging.merge_disk_changes().unwrap();
    assert!(merging.find("b").unwrap().comparison.is_some());
    assert!(stale.clear_pending_filing(remove, &dry));
    assert!(matches!(
        stale.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    ));
    let restarted = open();
    assert!(restarted.find(remove).unwrap().comparison_id.is_none());
    assert!(restarted.find(keep).unwrap().comparison.is_some());
    assert!(stale.find(keep).unwrap().comparison.is_some());
    assert!(
        !std::fs::read_to_string(cache)
            .unwrap()
            .contains(&format!("+edit {remove}"))
    );
}

#[test]
fn staged_comparison_survives_another_instances_filing() {
    let dry = crate::dry_run::DryRun::new(false);
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = Queue::open(dir.path().join("queue").to_str().unwrap()).unwrap();
    let mut entry = test_entry("delta", UpdateKind::Routine);
    entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
    let mut filing = test_filing();
    filing.tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    for instance in ["other", "obs"] {
        entry.instance = instance.into();
        queue
            .add(entry.clone(), crate::queue::DedupChecks::none(), &dry)
            .unwrap();
    }
    entry.pending_filing = Some(filing.clone());
    let record = crate::filing_diff::fixture(&entry, "+obs only".into());
    queue.staged_comparison = Some(record.clone());
    queue
        .record_pending_filing_for("delta", "other", filing.clone(), &dry)
        .unwrap();
    assert!(
        queue
            .find_for("delta", "other")
            .unwrap()
            .comparison_id
            .is_none()
    );
    queue
        .record_pending_filing_for("delta", "obs", filing, &dry)
        .unwrap();
    assert_eq!(
        queue
            .find_for("delta", "obs")
            .unwrap()
            .comparison
            .as_deref(),
        Some(&record)
    );
    assert!(queue.staged_comparison.is_none());
}

#[test]
fn failed_queue_publication_preserves_committed_pending_evidence() {
    let dry = crate::dry_run::DryRun::new(false);
    for guarded in [false, true] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let cache = dir.path().join("queue.json.comparisons");
        let pending = dir.path().join("queue.json.comparisons.pending");
        let open = || Queue::open(path.to_str().unwrap()).unwrap();
        let save = |q: &mut Queue| {
            if guarded {
                q.save_if_unmodified(&dry).map(|result| {
                    assert!(matches!(result, crate::queue::GuardedSave::Written));
                })
            } else {
                q.save(&dry)
            }
        };
        let mut queue = open();
        let mut entry = test_entry("delta", UpdateKind::Routine);
        entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
        let mut filing = test_filing();
        filing.tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        entry.pending_filing = Some(filing.clone());
        let a = crate::filing_diff::fixture(&entry, "+committed A".into());
        let b = crate::filing_diff::fixture(&entry, "+replacement B".into());
        let replace = |q: &mut Queue, record: &crate::filing_diff::Record| {
            q.staged_comparison = Some(record.clone());
            q.record_pending_filing_for("delta", "", filing.clone(), &dry)
                .unwrap();
        };
        queue
            .add(entry, crate::queue::DedupChecks::none(), &dry)
            .unwrap();
        queue.save(&dry).unwrap();
        std::fs::create_dir(&cache).unwrap();
        replace(&mut queue, &a);
        save(&mut queue).unwrap();
        let committed = std::fs::read(&path).unwrap();
        for remove in [false, true, false] {
            if remove {
                assert!(queue.clear_pending_filing("delta", &dry));
            } else {
                replace(&mut queue, &b);
            }
            crate::atomic::FAIL_RENAME.set(Some(path.clone()));
            assert!(save(&mut queue).is_err());
            assert!(crate::atomic::FAIL_RENAME.take().is_none());
            assert_eq!(std::fs::read(&path).unwrap(), committed);
            let recovery = std::fs::read_to_string(&pending).unwrap();
            assert_eq!(recovery.matches("committed A").count(), 1);
            assert_eq!(
                recovery.matches("replacement B").count(),
                usize::from(!remove)
            );
            drop(queue);
            queue = open();
            assert_eq!(queue.find("delta").unwrap().comparison.as_deref(), Some(&a));
        }
        replace(&mut queue, &b);
        save(&mut queue).unwrap();
        drop(queue);
        queue = open();
        assert_eq!(queue.find("delta").unwrap().comparison.as_deref(), Some(&b));
        assert!(queue.clear_pending_filing("delta", &dry));
        crate::atomic::FAIL_RENAME.set(Some(path.clone()));
        assert!(save(&mut queue).is_err());
        drop(queue);
        queue = open();
        assert_eq!(queue.find("delta").unwrap().comparison.as_deref(), Some(&b));
        assert!(
            !std::fs::read_to_string(&pending)
                .unwrap()
                .contains("committed A")
        );
        std::fs::remove_dir(&cache).unwrap();
        save(&mut queue).unwrap();
        drop(queue);
        assert!(!pending.exists());
        assert!(
            !std::fs::read_to_string(cache)
                .unwrap()
                .contains("committed A")
        );
        assert_eq!(
            open().find("delta").unwrap().comparison.as_deref(),
            Some(&b)
        );
    }
}

#[test]
fn failed_comparison_write_retries_on_unchanged_queue() {
    let dry = crate::dry_run::DryRun::new(false);
    for guarded in [false, true] {
        for reload in ["same", "reload", "restart"] {
            let dir = crate::test_support::test_tempdir().unwrap();
            let path = dir.path().join("queue.json");
            let cache = dir.path().join("queue.json.comparisons");
            let pending = dir.path().join("queue.json.comparisons.pending");
            let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
            let mut entry = test_entry("delta", UpdateKind::Routine);
            entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))]));
            let mut filing = test_filing();
            filing.tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
            entry.pending_filing = Some(filing.clone());
            let record = crate::filing_diff::fixture(&entry, "+retry evidence\n".into());
            queue
                .add(entry, crate::queue::DedupChecks::none(), &dry)
                .unwrap();
            queue.save(&dry).unwrap();
            queue.staged_comparison = Some(record);
            queue
                .record_pending_filing_for("delta", "", filing, &dry)
                .unwrap();
            let save = |queue: &mut Queue| {
                if guarded {
                    assert!(matches!(
                        queue.save_if_unmodified(&dry).unwrap(),
                        crate::queue::GuardedSave::Written
                    ));
                } else {
                    queue.save(&dry).unwrap();
                }
            };
            // A directory blocks just the sidecar rename, even when running as root.
            std::fs::create_dir(&cache).unwrap();
            save(&mut queue);
            let bytes = std::fs::read(&path).unwrap();
            assert!(pending.is_file());
            std::fs::remove_dir(&cache).unwrap();
            if reload == "restart" {
                drop(queue);
                queue = Queue::open(path.to_str().unwrap()).unwrap();
                assert!(queue.find("delta").unwrap().comparison.is_some());
            } else if reload == "reload" {
                queue.load().unwrap();
            }
            save(&mut queue);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
            assert!(!pending.exists());
            assert!(
                std::fs::read_to_string(&cache)
                    .unwrap()
                    .contains("+retry evidence")
            );
            let restored = Queue::open_read(path.to_str().unwrap()).unwrap();
            assert!(
                restored.find("delta").unwrap().comparison.is_some(),
                "guarded={guarded} reload={reload}"
            );
            queue.clear_pending_filing("delta", &dry);
            let old = std::fs::read(&cache).unwrap();
            std::fs::remove_file(&cache).unwrap();
            std::fs::create_dir(&cache).unwrap();
            save(&mut queue);
            std::fs::remove_dir(&cache).unwrap();
            if reload == "restart" {
                std::fs::write(&cache, old).unwrap();
                // Legacy interrupted removals have no pending marker.
                if !guarded {
                    std::fs::remove_file(&pending).unwrap();
                }
                drop(queue);
                queue = Queue::open(path.to_str().unwrap()).unwrap();
            }
            save(&mut queue);
            assert_eq!(std::fs::read_to_string(&cache).unwrap(), "[]");
            assert!(!pending.exists());
        }
    }
}

#[test]
fn comparison_survives_noop_and_same_tree_gate_runs_only() {
    let mut item = test_entry("delta", UpdateKind::Routine);
    let files = BTreeMap::from([
        ("delta.spec".into(), "a".repeat(32)),
        ("delta.changes".into(), "b".repeat(32)),
    ]);
    assert!(item.record_gate_green(files.clone()));
    let mut filing = test_filing();
    filing.tree = QueueEntry::gate_tree_key(&files);
    item.pending_filing = Some(filing);
    let record = crate::filing_diff::fixture(&item, "+edit\n".into());
    crate::filing_diff::publish(std::slice::from_mut(&mut item), record);
    let id = item.comparison_id.clone().unwrap();
    assert!(!item.record_gate_green(BTreeMap::new()));
    assert_eq!(item.comparison_id.as_ref(), Some(&id));
    assert!(item.record_gate_green(files.clone()));
    assert_eq!(item.comparison_id.as_ref(), Some(&id));
    assert!(item.comparison.is_some());
    for name in ["delta.spec", "delta.changes"] {
        let mut changed = item.clone();
        let mut next = files.clone();
        next.insert(name.into(), "c".repeat(32));
        assert!(changed.record_gate_green(next));
        assert!(changed.comparison_id.is_none() && changed.comparison.is_none());
    }
}

#[test]
fn comparison_is_snapshot_only_escaped_and_bound_after_restart() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let queue_path = path.to_str().unwrap();
    let config = canned_config();
    let mut snapshot = canned_snapshot();
    let entry = snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "delta")
        .unwrap();
    entry.instance = "obs".into();
    assert!(entry.record_gate_green(BTreeMap::from([("delta.spec".into(), "a".repeat(32))])));
    entry.pending_filing.as_mut().unwrap().tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
    let record = crate::filing_diff::fixture(entry, "+<script>unsafe&</script>\n".into());
    let old = serde_json::to_string(&[&entry]).unwrap();
    assert!(!old.contains("comparison"));
    std::fs::write(&path, old).unwrap();
    let mut queue = Queue::open(queue_path).unwrap();
    queue.staged_comparison = Some(record);
    let dry = crate::dry_run::DryRun::new(false);
    queue
        .record_pending_filing_for("delta", "obs", entry.pending_filing.clone().unwrap(), &dry)
        .unwrap();
    queue.save(&dry).unwrap();
    let id = queue
        .find_for("delta", "obs")
        .unwrap()
        .comparison_id
        .clone()
        .unwrap();
    queue
        .lock_entry_for("delta", "obs", "submitter", now_unix(), &dry)
        .unwrap();
    queue.save(&dry).unwrap();
    let locked = queue.find_for("delta", "obs").unwrap();
    assert_eq!(locked.attempts, entry.attempts + 1);
    assert_eq!(locked.comparison_id.as_ref(), Some(&id));
    let mut retry = locked.pending_filing.clone().unwrap();
    retry.retry_after = Some((now_unix() + 300).to_string());
    queue
        .record_pending_filing_for("delta", "obs", retry, &dry)
        .unwrap();
    queue.save(&dry).unwrap();
    drop(queue);
    assert!(!std::fs::read_to_string(&path).unwrap().contains("unsafe"));
    let load = || Queue::open_read(queue_path).unwrap().entries().to_vec();
    snapshot.entries = load();
    #[cfg(unix)]
    {
        let cache = format!("{queue_path}.comparisons");
        let original = dir.path().join("original");
        std::fs::rename(&cache, &original).unwrap();
        std::os::unix::fs::symlink(&original, &cache).unwrap();
        assert!(load()[0].comparison.is_none());
        std::fs::remove_file(&cache).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&cache)
                .status()
                .unwrap()
                .success()
        );
        assert!(load()[0].comparison.is_none());
    }
    std::fs::remove_file(format!("{queue_path}.comparisons")).unwrap();
    let api = get("/api/item?kind=updater&package=delta&instance=obs");
    for _ in 0..2 {
        let body = route_test(&api, &snapshot, &config).body;
        let json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(json["comparison"]["patch"], "+<script>unsafe&</script>\n");
        assert!(!json["item"].to_string().contains("unsafe"));
        let page = crate::filing_diff::view(&snapshot.entries[0]).html(escape_html);
        assert!(page.contains("+&lt;script&gt;unsafe&amp;&lt;/script&gt;"));
        assert!(!page.contains("<script>unsafe"));
    }
    let original = snapshot.entries[0].clone();
    for change in 0..12 {
        let mut item = original.clone();
        match change {
            0 => item.pending_filing.as_mut().unwrap().tree = "new".into(),
            1 => item.gate_stamp.as_mut().unwrap().files.clear(),
            2 => item.upstream_version = "2".into(),
            3 => item.pending_filing.as_mut().unwrap().source_project = "replacement".into(),
            4 => item.comparison_id = Some("different baseline".into()),
            5 => item.factory_version = "different".into(),
            6 => item.gate_stamp.as_mut().unwrap().tree = "different".into(),
            7 => item.pending_filing.as_mut().unwrap().kind = "maintenance".into(),
            8 => item.pending_filing.as_mut().unwrap().target_project = "other".into(),
            9 => item
                .pending_filing
                .as_mut()
                .unwrap()
                .source_packages
                .clear(),
            10 => item.instance = "other".into(),
            _ => item.package = "other".into(),
        }
        assert!(matches!(
            crate::filing_diff::view(&item),
            crate::filing_diff::View::Missing { .. }
        ));
        if change >= 10 {
            continue;
        }
        snapshot.entries[0] = item;
        assert!(!route_test(&api, &snapshot, &config).body.contains("unsafe"));
        assert!(
            !crate::filing_diff::view(&snapshot.entries[0])
                .html(escape_html)
                .contains("unsafe")
        );
    }
    snapshot.entries = load();
    assert!(
        route_test(&api, &snapshot, &config)
            .body
            .contains("missing or evicted")
    );
}

/// Build a decide-mutation request in tests: a POST to the
/// given path with a JSON body and the `Content-Type:
/// application/json` header set.
fn post_decide(path: &str, body: &str) -> HttpRequest {
    HttpRequest {
        update_check_v1: false,
        worker_protocol: is_worker_control(path),
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "POST".to_string(),
        path: path.to_string(),
        query: Vec::new(),
        body: body.as_bytes().to_vec(),
        content_type: Some("application/json".to_string()),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

/// Build a decide-mutation request with an explicit
/// `Content-Type` (None = the header is absent).
fn post_decide_content_type(path: &str, body: &str, content_type: Option<&str>) -> HttpRequest {
    HttpRequest {
        update_check_v1: false,
        worker_protocol: is_worker_control(path),
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "POST".to_string(),
        path: path.to_string(),
        query: Vec::new(),
        body: body.as_bytes().to_vec(),
        content_type: content_type.map(str::to_string),
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    }
}

/// Route a decide mutation in tests: the production route
/// over the test queue, with the dry-run override and peer
/// address made explicit — the snapshot is canned (the decide
/// handlers read post-act state from the live queue, not the
/// snapshot).
fn route_decide_test(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    let queue_path = queue
        .try_lock()
        .map(|locked| locked.path().to_string())
        .unwrap_or_default();
    route_decide_test_on_path(
        request,
        queue,
        &queue_path,
        config,
        dry_run_override,
        remote,
    )
}

/// [`route_decide_test`] with the queue path named, for the
/// held-lock tests where the path cannot be read off the
/// locked queue.
fn route_decide_test_on_path(
    request: &HttpRequest,
    queue: &Mutex<Queue>,
    queue_path: &str,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    let snapshot = canned_snapshot();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
    let published = ArcSwap::from_pointee(PublishedState::default());
    route_dispatch(
        request,
        &dashboard,
        &panel,
        config,
        &mut ScanCache::default(),
        "config.yaml",
        queue,
        queue_path,
        &published,
        dry_run_override,
        remote,
    )
}

/// A live queue for the decide tests, with one of each
/// decidable shape: an escalated entry (`esc-pkg`, handoff
/// fingerprint `build:why?`), a pending testing-held entry
/// (`test-pkg`, filing tree `abc123`), a graduation-eligible
/// entry (`grad-pkg`, streak 1), and a review record (`obs:9`
/// on `default`) — plus the temp dir that owns the queue
/// file, so the tests can re-read it and prove the decision
/// persisted.
fn decide_test_queue() -> (
    Mutex<Queue>,
    crate::test_support::TestTempDir,
    std::path::PathBuf,
) {
    decide_test_queue_in(false)
}

fn decide_test_queue_shadow() -> (
    Mutex<Queue>,
    crate::test_support::TestTempDir,
    std::path::PathBuf,
) {
    decide_test_queue_in(true)
}

fn decide_test_queue_in(
    shadow: bool,
) -> (
    Mutex<Queue>,
    crate::test_support::TestTempDir,
    std::path::PathBuf,
) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join(if shadow {
        "queue.json.dry-run"
    } else {
        "queue.json"
    });
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let dry_run = DryRun::new(shadow);
    let mut esc = test_entry("esc-pkg", UpdateKind::Routine);
    esc.status = "escalated".to_string();
    esc.escalation_reason = Some("content silence".to_string());
    esc.handoff = Some(HandoffRecord::new(
        HandoffKind::Human,
        "build",
        HandoffProgress::default(),
        vec![],
        "why?",
        "",
        1,
        "worker-1",
        None,
    ));
    queue.add(esc, DedupChecks::none(), &dry_run).unwrap();
    let mut held = test_entry("test-pkg", UpdateKind::Routine);
    held.testing = true;
    held.pending_filing = Some(test_filing());
    queue.add(held, DedupChecks::none(), &dry_run).unwrap();
    let mut grad = test_entry("grad-pkg", UpdateKind::Routine);
    grad.testing = true;
    grad.testing_graduation_streak = 1;
    queue.add(grad, DedupChecks::none(), &dry_run).unwrap();
    queue.reviews_mut().push(test_record("obs:9", "default"));
    queue.save(&dry_run).unwrap();
    (Mutex::new(queue), dir, path)
}

/// A config with dry-run off, for the live decide tests:
/// `Config::default()` is dry-run (live mutations need
/// `--live`), so the canned config would turn every live
/// test into a shadow record. The dry-run tests pass the
/// override instead.
fn live_config() -> Config {
    let mut config = canned_config();
    config.dry_run = false;
    config
}

#[test]
fn worker_controls_check_live_identity_mode_and_contention() {
    use crate::queue::{RunAction, SpawnRecord};
    let (queue, _dir, path) = decide_test_queue();
    let dry = DryRun::new(false);
    let mut config = live_config();
    config.report_only = false;
    let body = {
        let mut q = queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        let entry = q.find("active").unwrap();
        assert!(
            entry_view(entry, &config, true, &queue, &canned_snapshot())
                .worker_control
                .is_some()
        );
        assert!(
            entry_view(entry, &config, false, &queue, &canned_snapshot())
                .worker_control
                .is_none()
        );
        serde_json::to_string(&entry.run_request(RunAction::Cancel).unwrap()).unwrap()
    };
    let url = "/api/item/cancel";
    let post = post_decide(url, &body);
    let call = |request: &HttpRequest, cfg: &Config, dry| {
        audit_request_reset();
        let status = route_decide_test(request, &queue, cfg, dry, Some(loopback_addr())).status;
        audit_request_end();
        status
    };
    assert_eq!(call(&get(url), &config, None), 405);
    assert_eq!(call(&post, &config, Some(true)), 503);
    config.kill_switch = true;
    assert_eq!(call(&post, &config, None), 503);
    config.kill_switch = false;
    assert_eq!(
        route_decide_test(&post, &queue, &config, None, None).status,
        403
    );
    assert_eq!(
        call(&post_decide_content_type(url, &body, None), &config, None),
        415
    );
    assert_eq!(
        call(
            &post_decide(url, &body.replace("run-1", "old")),
            &config,
            None
        ),
        409
    );
    assert_eq!(
        call(
            &post_decide(url, &body.replace('{', "{\"extra\":1,")),
            &config,
            None
        ),
        400
    );
    assert_eq!(
        call(
            &post_decide(url, &body.replace("run-1", "run-1\\nforged")),
            &config,
            None
        ),
        400
    );
    {
        // During a cycle the cancel lands on the coordinated
        // disk queue; the live entry adopts it on the next
        // daemon save, and a repeat click stays idempotent.
        let held = queue.lock().unwrap();
        assert_eq!(
            route_decide_test_on_path(
                &post,
                &queue,
                path.to_str().unwrap(),
                &config,
                None,
                Some(loopback_addr()),
            )
            .status,
            200
        );
        assert!(!held.find("active").unwrap().cancelling());
        let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
        assert!(disk.find("active").unwrap().cancelling());
    }
    assert_eq!(call(&post, &config, None), 200);
    assert_eq!(call(&post, &config, None), 200);
    assert_eq!(
        call(&post_decide("/api/item/retry", &body), &config, None),
        409
    );
    let saved = Queue::open_read(path.to_str().unwrap()).unwrap();
    let entry = saved.find("active").unwrap();
    assert!(entry.cancelling() && entry.spawn_record.is_some());
    assert!(
        entry_view(entry, &config, true, &queue, &canned_snapshot())
            .worker_control
            .is_none()
    );
}

#[test]
fn cancel_retries_when_a_writer_lands_mid_attempt() {
    // A writer landing between the disk load and the run
    // CAS is a lost race, not a stale binding: the handler
    // reloads, re-validates the run binding, and records
    // instead of answering 409 for a click that still binds.
    use crate::queue::{RunAction, SpawnRecord};
    let (queue, _dir, path) = decide_test_queue();
    let dry = DryRun::new(false);
    let mut config = live_config();
    config.report_only = false;
    let body = {
        let mut q = queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    let _held = queue.lock().unwrap();
    Queue::race_next_run_save();
    let response = route_decide_test_on_path(
        &post_decide("/api/item/cancel", &body),
        &queue,
        path.to_str().unwrap(),
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(disk.find("active").unwrap().cancelling());
}

#[test]
fn mutation_origins_share_the_same_loopback_authorities() {
    for path in [
        run_controls::CANCEL,
        run_controls::RETRY,
        update_check::PATH,
    ] {
        for (host, allowed) in [
            ("localhost", true),
            ("[::1]", true),
            ("127.0.0.2:8080", true),
            ("127.0.0.2", true),
            ("::1", false),
            ("example.org", false),
        ] {
            let wire =
                format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nOrigin: http://{host}\r\n\r\n");
            assert_eq!(
                parse_request_ui(wire.as_bytes()).is_ok(),
                allowed,
                "{path} {host}"
            );
        }
    }
}

#[test]
fn origin_host_comparison_normalizes_case_and_default_port() {
    // Local-origin shapes (mutation, scope read/post):
    // host and scheme case and an explicit default port
    // on either side name the same origin.
    for head in [
        "POST /api/decide HTTP/1.1\r\nHost: LOCALHOST:8765\r\nOrigin: http://localhost:8765\r\n\r\n",
        "POST /api/decide HTTP/1.1\r\nHost: localhost:80\r\nOrigin: http://localhost\r\n\r\n",
        "POST /api/decide HTTP/1.1\r\nHost: localhost\r\nOrigin: HTTP://LOCALHOST:80\r\n\r\n",
        "GET /api/scope HTTP/1.1\r\nHost: LOCALHOST:80\r\nOrigin: http://localhost\r\n\r\n",
        "POST /api/scope/preview HTTP/1.1\r\nHost: localhost\r\nOrigin: http://LOCALHOST:80\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_ok(),
            "{head}"
        );
    }
    // Browser-auth same-origin shape (login POST, reads):
    // https default port too, either side.
    for head in [
        "POST /login HTTP/1.1\r\nHost: Example.COM:443\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: HTTPS://EXAMPLE.com:443\r\nX-Forwarded-Proto: https\r\n\r\n",
        "POST /logout HTTP/1.1\r\nHost: example.com:80\r\nOrigin: http://EXAMPLE.COM\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: EXAMPLE.com\r\nOrigin: https://example.com:443\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, None, &[]).is_ok(),
            "{head}"
        );
    }
    // Token mutation from a non-loopback browser: the
    // same normalization on its http origin check.
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    let head = "POST /api/decide HTTP/1.1\r\nHost: EXAMPLE.com:80\r\nOrigin: http://example.com\r\nSec-Fetch-Site: same-origin\r\n\r\n";
    assert!(
        parse_head(head.as_bytes(), RequestBoundary::Daemon, remote, &[]).is_ok(),
        "{head}"
    );
    // Normalization widens nothing else: a default port
    // for the other scheme, a non-default port present
    // on one side only, or a different host still refuse.
    for head in [
        "POST /login HTTP/1.1\r\nHost: example.com:443\r\nOrigin: http://example.com\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com:80\r\nOrigin: https://example.com\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com:8443\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com:8443\r\nOrigin: https://example.com\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com:443\r\nOrigin: https://other.example\r\n\r\n",
        "POST /api/decide HTTP/1.1\r\nHost: localhost:443\r\nOrigin: http://localhost\r\n\r\n",
        "POST /api/decide HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:8765\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, None, &[]).is_err(),
            "{head}"
        );
    }
}

#[test]
fn loopback_ui_accepts_localhost_and_loopback_origin_aliases() {
    let peer: Option<SocketAddr> = Some("10.88.0.242:12345".parse().unwrap());
    let peers = ["10.88.0.242".parse().unwrap()];
    for head in [
        "GET /api/queue HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
        "GET /api/queue HTTP/1.1\r\nHost: localhost:8080\r\nOrigin: http://127.0.0.1:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
        "POST /api/decide HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://[::1]:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
        "GET /api/queue HTTP/1.1\r\nHost: [::1]:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
    ] {
        assert!(
            parse_head(
                head.as_bytes(),
                RequestBoundary::UiBrowserAuth,
                peer,
                &peers
            )
            .is_ok(),
            "{head}"
        );
    }
    for head in [
        "GET /api/queue HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:9999\r\nSec-Fetch-Site: same-site\r\n\r\n",
        "GET /api/queue HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://evil.example:8080\r\nSec-Fetch-Site: cross-site\r\n\r\n",
        "GET /api/queue HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://evil.example:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
    ] {
        assert!(
            parse_head(
                head.as_bytes(),
                RequestBoundary::UiBrowserAuth,
                peer,
                &peers
            )
            .is_err(),
            "{head}"
        );
    }
    // The daemon boundary never attests loopback_trusted,
    // so its mutation gate reaches the alias through
    // local_origin; https and a cross-site header refuse.
    let daemon_head = "POST /api/decide HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n";
    assert!(
        parse_head(
            daemon_head.as_bytes(),
            RequestBoundary::Daemon,
            peer,
            &peers
        )
        .is_ok(),
        "{daemon_head}"
    );
    assert!(super::server::local_origin(
        Some("127.0.0.1:8080"),
        Some("http://localhost:8080"),
        Some("same-site")
    ));
    assert!(!super::server::local_origin(
        Some("127.0.0.1:8080"),
        Some("https://localhost:8080"),
        Some("same-site")
    ));
    assert!(!super::server::local_origin(
        Some("127.0.0.1:8080"),
        Some("http://localhost:8080"),
        Some("cross-site")
    ));
    assert!(super::server::local_host(Some("[::1]:8080")));
    assert!(!super::server::local_host(Some("[::1]:99999")));
    assert!(!super::server::local_host(Some("[::1]junk")));
    // Scope reads and the cached-Basic ambient gate take
    // the same alias allowance, not only queue/decide.
    let scope_head = "GET /api/scope HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n";
    assert!(
        parse_head(scope_head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_ok(),
        "{scope_head}"
    );
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    let basic_head = "GET /api/queue HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\nAuthorization: Basic eA==\r\n\r\n";
    assert!(
        parse_head(
            basic_head.as_bytes(),
            RequestBoundary::UiBrowserAuth,
            remote,
            &[]
        )
        .is_ok(),
        "{basic_head}"
    );
    // Sign-in and logout take no alias exception: a
    // non-attested same-site alias POST refuses there even
    // though the ambient-Authorization gate above passes
    // the same shape on a read.
    for head in [
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
        "POST /login/basic HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
        "POST /logout HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://localhost:8080\r\nSec-Fetch-Site: same-site\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, remote, &[]).is_err(),
            "{head}"
        );
    }
    // Default-port normalization in the alias comparison:
    // a Host naming localhost with no port matches an
    // Origin naming the loopback address on port 80, and
    // a non-default Host port does not.
    assert!(super::server::local_alias_origin(
        Some("localhost"),
        "http://127.0.0.1:80"
    ));
    assert!(super::server::local_origin(
        Some("localhost"),
        Some("http://127.0.0.1:80"),
        Some("same-site")
    ));
    assert!(!super::server::local_origin(
        Some("localhost:8080"),
        Some("http://127.0.0.1:80"),
        Some("same-site")
    ));
    let default_port_head = "GET /api/queue HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:80\r\nSec-Fetch-Site: same-site\r\n\r\n";
    assert!(
        parse_head(
            default_port_head.as_bytes(),
            RequestBoundary::UiBrowserAuth,
            None,
            &[]
        )
        .is_ok(),
        "{default_port_head}"
    );
}

#[test]
fn origin_scheme_is_pinned_to_the_forwarded_proto() {
    // The browser check pins one scheme: the first
    // X-Forwarded-Proto value when a proxy attests it,
    // plain http for a direct request (the UI listener
    // terminates no TLS). The other scheme for the same
    // authority refuses on every browser-auth route, so
    // a plain-HTTP page on the dashboard host cannot ride
    // a TLS deployment (or the reverse), whichever origin
    // branch the route takes.
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    for head in [
        // TLS proxy shape: https Origin, attested https.
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: HTTPS\r\n\r\n",
        // First value wins, as for the Secure cookie flag.
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: https, http\r\n\r\n",
        // Direct plain HTTP, with and without attestation.
        "POST /login HTTP/1.1\r\nHost: example.com:8080\r\nOrigin: http://example.com:8080\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com:8080\r\nOrigin: http://example.com:8080\r\nX-Forwarded-Proto: http\r\n\r\n",
        // Headerless clients carry no Origin to pin; the
        // credential check still decides.
        "POST /login HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nX-Forwarded-Proto: bogus\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, remote, &[]).is_ok(),
            "{head}"
        );
    }
    for head in [
        // Downgrade: http Origin under a TLS attestation,
        // on the auth, mutation, read and Authorization
        // branches alike.
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
        "POST /api/decide HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nSec-Fetch-Site: same-origin\r\nX-Forwarded-Proto: https\r\n\r\n",
        "GET /unknown HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic eA==\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: https\r\n\r\n",
        // The loopback-Host branch is pinned too.
        "POST /api/scope/preview HTTP/1.1\r\nHost: localhost:8765\r\nOrigin: http://localhost:8765\r\nX-Forwarded-Proto: https\r\n\r\n",
        // Upgrade claim: https Origin with no attestation
        // (a proxy that does not overwrite the header is
        // not a TLS deployment this gate can see), or an
        // http attestation.
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: http\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: https, http\r\n\r\n",
        // A malformed attestation pins no scheme: any
        // Origin refuses.
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: http://example.com\r\nX-Forwarded-Proto: bogus\r\n\r\n",
        "POST /login HTTP/1.1\r\nHost: example.com\r\nOrigin: https://example.com\r\nX-Forwarded-Proto: \r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::UiBrowserAuth, remote, &[]).is_err(),
            "{head}"
        );
    }
}

#[test]
fn all_mutations_and_browser_reads_refuse_rebound_origins() {
    for path in [
        "/api/priority",
        "/api/decide",
        "/api/review-decide",
        "/api/prepared-action",
    ] {
        for headers in [
            "Host: evil.example\r\nOrigin: http://evil.example",
            "Host: localhost:8765\r\nOrigin: https://other.example",
            "Host: localhost:8765\r\nSec-Fetch-Site: cross-site",
            "Host: localhost:8765\r\nHost: localhost:8765",
            "Host: localhost:8765\r\nOrigin: http://localhost:8765\r\nOrigin: http://localhost:8765",
        ] {
            let wire = format!("POST {path} HTTP/1.1\r\n{headers}\r\n\r\n");
            assert!(parse_request(wire.as_bytes()).is_err(), "{path} {headers}");
        }
        for headers in [
            "Host: localhost:8765\r\nOrigin: http://localhost:8765",
            "Host: daemon:8081",
        ] {
            let wire = format!("POST {path} HTTP/1.1\r\n{headers}\r\n\r\n");
            assert!(parse_request(wire.as_bytes()).is_ok(), "{path} {headers}");
        }
    }
    for path in ["/api/state", "/api/entry-view?package=foo", "/"] {
        for headers in [
            "Host: evil.example\r\nOrigin: http://evil.example\r\nSec-Fetch-Site: same-origin",
            "Host: evil.example\r\nSec-Fetch-Site: none",
            "Host: localhost:8765\r\nOrigin: https://other.example",
            "Host: localhost:8765\r\nSec-Fetch-Site: cross-site",
        ] {
            let wire = format!("GET {path} HTTP/1.1\r\n{headers}\r\n\r\n");
            assert!(parse_request(wire.as_bytes()).is_err(), "{path} {headers}");
        }
        for headers in [
            "Host: localhost:8765\r\nOrigin: http://localhost:8765\r\nSec-Fetch-Site: same-origin",
            "Host: localhost:8765\r\nSec-Fetch-Site: none",
            "Host: daemon:8081",
        ] {
            let wire = format!("GET {path} HTTP/1.1\r\n{headers}\r\n\r\n");
            assert!(parse_request(wire.as_bytes()).is_ok(), "{path} {headers}");
        }
    }
}

#[test]
fn browser_read_gate_keeps_lan_reads_and_refuses_unknown_peer_origins() {
    let wire = "GET /api/state HTTP/1.1\r\nHost: 192.168.1.5:8080\r\nOrigin: http://192.168.1.5:8080\r\nSec-Fetch-Site: same-origin\r\n\r\n";
    let lan: Option<SocketAddr> = Some("192.168.1.9:12345".parse().unwrap());
    assert!(
        read_request(
            &mut wire.as_bytes(),
            Instant::now() + Duration::from_secs(60),
            lan,
        )
        .is_ok()
    );
    assert!(
        read_request(
            &mut wire.as_bytes(),
            Instant::now() + Duration::from_secs(60),
            None,
        )
        .is_err()
    );
}

#[test]
fn parser_does_not_audit_worker_control_parse_refusals() {
    let output = crate::test_support::run_child_test(
        "api::tests::worker_controls_refuse_cross_origin_browser_posts",
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    for action in ["cancel", "retry"] {
        assert_eq!(
            stderr
                .matches(&format!(
                    "freshcrab-ui: refused mutation /api/item/{action}"
                ))
                .count(),
            0,
            "{stderr}"
        );
    }
    assert!(!stderr.contains("other.example") && !stderr.contains("?x=1"));
}

#[test]
fn worker_controls_refuse_cross_origin_browser_posts() {
    for action in ["cancel", "retry"] {
        let request = |headers: &str| {
            parse_request_ui(
                format!(
            "POST /api/item/{action}?x=1 HTTP/1.1\r\nHost: localhost:8765\r\n{headers}\r\n\r\n"
        )
                .as_bytes(),
            )
        };
        assert!(request("Origin: http://localhost:8765").is_ok());
        assert!(request("Origin: https://other.example").is_err());
        // Origin: null from a loopback caller parses;
        // the handler CSRF gate decides the mutation.
        assert!(request("Origin: null").is_ok());
        assert!(request("Sec-Fetch-Site: cross-site").is_err());
        assert!(request("hOsT: localhost:8765").is_err());
        assert!(request("Sec-Fetch-Site: same-origin\r\nsEc-FeTch-Site: same-origin").is_err());
        assert!(request("Origin : https://other.example").is_err());
        assert!(request("\nOrigin: https://other.example").is_err());
        assert!(request("Origin: http://localhost:8765\r\nOrigin: http://localhost:8765").is_err());
    }
}

#[test]
fn decide_unparks_escalated_entry_and_persists() {
    let (queue, _dir, path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["package"], "esc-pkg");
    assert_eq!(body["outcome"], "unparked");
    assert_eq!(body["recorded"], true);
    assert_eq!(body["dry_run"], false);
    // In memory the entry is pending again with the decision
    // recorded; on disk the same, re-read from the file.
    let locked = lock_queue(&queue);
    let entry = locked.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff_decision.is_some());
    drop(locked);
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    let entry = reread.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff_decision.is_some());
}

#[test]
fn decide_recorded_decision_shows_on_the_item_page() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    // The item page is store-read: re-snapshot from the live
    // queue and render the entry — the recorded decision is
    // in the full-record dump.
    let locked = lock_queue(&queue);
    let snapshot = QueueSnapshot::from_queue_at(&locked, now_unix());
    let entry = locked.find("esc-pkg").unwrap();
    let _ = &snapshot;
    let page = Response::pretty_json(&served_entry(entry, &live_config()));
    assert!(page.contains("retry"), "page was: {page}");
    assert!(page.contains("build:why?"), "page was: {page}");
}

#[test]
fn decide_approves_testing_review() {
    let (queue, _dir, _path) = decide_test_queue();
    let fingerprint = {
        let locked = lock_queue(&queue);
        locked
            .find("test-pkg")
            .unwrap()
            .testing_review_fingerprint()
            .unwrap()
    };
    let body_text = serde_json::json!({
        "package": "test-pkg",
        "fingerprint": fingerprint,
        "decision": "approve",
        "decided_by": "tom",
    })
    .to_string();
    let response = route_decide_test(
        &post_decide("/api/decide", &body_text),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "testing-review-approved");
    let locked = lock_queue(&queue);
    assert!(locked.find("test-pkg").unwrap().testing_review_approved());
}

#[test]
fn decide_omitted_instance_reports_testing_review_on_resolved_instance() {
    // An omitted-instance decide landing on a non-default
    // instance's testing-held entry reports
    // `testing-review-approved`: the outcome label reads
    // the entry the selector resolved to, not the default
    // instance's entry.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut held = test_entry("test-pkg", UpdateKind::Routine);
    held.instance = "other".to_string();
    held.testing = true;
    held.pending_filing = Some(test_filing());
    queue
        .add(held, DedupChecks::none(), &DryRun::new(false))
        .unwrap();
    queue.save(&DryRun::new(false)).unwrap();
    let queue = Mutex::new(queue);
    let fingerprint = {
        let locked = lock_queue(&queue);
        locked
            .find_for("test-pkg", "other")
            .unwrap()
            .testing_review_fingerprint()
            .unwrap()
    };
    let body_text = serde_json::json!({
        "package": "test-pkg",
        "fingerprint": fingerprint,
        "decision": "approve",
        "decided_by": "tom",
    })
    .to_string();
    let response = route_decide_test(
        &post_decide("/api/decide", &body_text),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "testing-review-approved");
    let locked = lock_queue(&queue);
    assert!(
        locked
            .find_for("test-pkg", "other")
            .unwrap()
            .testing_review_approved()
    );
}

/// A review record whose forward the submitter held in a
/// testing run: the snapshot gives it a forward fingerprint
/// to decide on, and the binding gives it the forward package
/// (`foo`) the decision lookup scopes by.
fn held_forward_record() -> ReviewRecord {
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
    record.testing_held = true;
    record
}

#[test]
fn decide_approves_held_forward() {
    // The `forward-approved` outcome: a decision for a held
    // forward on a review record — no queue entry for the
    // package — records on the record and reports
    // `forward-approved`. The explicit empty instance
    // selects the default review record.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue.reviews_mut().push(held_forward_record());
    // An entry for the same package already carries a
    // recorded testing approval: the outcome must name the
    // forward this decide recorded on, not that post-state.
    let mut entry = test_entry("foo", UpdateKind::Routine);
    entry.testing = true;
    entry.pending_filing = Some(test_filing());
    let entry_fingerprint = entry.testing_review_fingerprint().unwrap();
    entry.handoff_decision = Some(HandoffDecision::new(
        &entry_fingerprint,
        "approve",
        "tom",
        None,
        None,
    ));
    assert!(entry.testing_review_approved());
    let dry_run = DryRun::new(false);
    queue.add(entry, DedupChecks::none(), &dry_run).unwrap();
    queue.save(&dry_run).unwrap();
    let queue = Mutex::new(queue);
    let fingerprint = {
        let locked = lock_queue(&queue);
        locked.reviews()[0]
            .testing_review_fingerprint()
            .expect("held with a snapshot")
    };
    let body_text = serde_json::json!({
        "package": "foo",
        "instance": "",
        "fingerprint": fingerprint,
        "decision": "approve",
        "decided_by": "tom",
    })
    .to_string();
    let response = route_decide_test(
        &post_decide("/api/decide", &body_text),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "forward-approved");
    let locked = lock_queue(&queue);
    assert!(locked.reviews()[0].testing_review_approved());
}

#[test]
fn decide_refuses_a_terminal_held_forward() {
    // A terminal record retains its testing hold, but the
    // submitter files no terminal forward: the decide must
    // not report `forward-approved` for it. With no queue
    // entry for the package there is nothing to decide on,
    // so the answer is the same 404 as a missing package
    // and nothing records.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut record = held_forward_record();
    let fingerprint = record
        .testing_review_fingerprint()
        .expect("held with a snapshot");
    record.status = "terminal".to_string();
    queue.reviews_mut().push(record);
    let dry_run = DryRun::new(false);
    queue.save(&dry_run).unwrap();
    let queue = Mutex::new(queue);
    let body_text = serde_json::json!({
        "package": "foo",
        "instance": "",
        "fingerprint": fingerprint,
        "decision": "approve",
        "decided_by": "tom",
    })
    .to_string();
    let response = route_decide_test(
        &post_decide("/api/decide", &body_text),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 404);
    let locked = lock_queue(&queue);
    assert!(locked.reviews()[0].testing_review_decision.is_none());
    assert!(!locked.reviews()[0].testing_review_approved());
}

#[test]
fn operator_queue_is_live_when_free_and_disk_when_held() {
    let (queue, _dir, path) = decide_test_queue();
    let config = live_config();
    assert!(matches!(
        operator_queue(&queue, path.to_str().unwrap(), &config, &DryRun::new(false)),
        Ok(locked) if locked.is_live()
    ));
    let _held = queue.lock().unwrap();
    let Ok(disk) = operator_queue(&queue, path.to_str().unwrap(), &config, &DryRun::new(false))
    else {
        panic!("disk queue opens while the lock is held");
    };
    assert!(!disk.is_live());
    assert!(disk.find("esc-pkg").is_some());
}

#[test]
fn decide_lands_on_disk_when_queue_locked() {
    // A decide POST while the daemon holds the queue lock
    // for a cycle records through the coordinated disk path
    // instead of refusing for the cycle's whole length: the
    // response records, the disk queue carries the decision,
    // the published snapshot overlays it for read-back, and
    // the daemon's next save merges it into the live queue.
    let (state, _dir, path) = decide_test_state();
    let held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(disk.find("esc-pkg").unwrap().handoff_decision.is_some());
    assert!(held.find("esc-pkg").unwrap().handoff_decision.is_none());
    let published = state.read_published().unwrap();
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .unwrap();
    assert!(entry.handoff_decision.is_some());
    drop(held);
    let mut locked = state.queue.lock().unwrap();
    locked.save(&DryRun::new(false)).unwrap();
    assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
}

#[test]
fn decide_overlay_keeps_snapshot_cycle_progress() {
    // The published snapshot carries this cycle's in-memory
    // progress for the entry; the disk decide overlays only
    // the fields the act changed, never the whole stale disk
    // row over the snapshot row.
    let (state, _dir, _path) = decide_test_state();
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        entry.upstream_version = "9.9-cycle".to_string();
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let published = state.read_published().unwrap();
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .unwrap();
    assert!(entry.handoff_decision.is_some());
    assert_eq!(entry.upstream_version, "9.9-cycle");
}

#[test]
fn review_decide_dry_run_does_not_overlay_snapshot() {
    // A dry-run review decide against a live daemon during a
    // cycle is a namespace mismatch: it records nothing and
    // the snapshot record keeps its cycle progress instead of
    // being replaced by the unmutated disk record.
    let (state, _dir, _path) = decide_test_state();
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let record = snapshot
            .reviews
            .iter_mut()
            .find(|record| record.reference == "obs:9")
            .unwrap();
        record.human_decision = Some("cycle-progress".to_string());
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &state,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    assert!(
        response.body.contains("namespace mismatch"),
        "{}",
        response.body
    );
    let published = state.read_published().unwrap();
    let record = published
        .snapshot
        .reviews
        .iter()
        .find(|record| record.reference == "obs:9")
        .unwrap();
    assert_eq!(record.human_decision.as_deref(), Some("cycle-progress"));
}

#[test]
fn decide_dry_run_lands_on_shadow_disk_when_queue_locked() {
    // A dry-run decide while a shadow cycle holds the lock
    // records through the coordinated disk path into the
    // shadow fork: outcome labelled `-shadow`, the live
    // sibling never created, and the published snapshot
    // overlays the decision for read-back.
    let (queue, _dir, shadow_path) = decide_test_queue_shadow();
    let live_path = shadow_path.with_file_name("queue.json");
    let state = seed_state(queue, &live_path);
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "recorded-shadow");
    assert_eq!(body["recorded"], true);
    assert!(!live_path.exists(), "live store must not be created");
    let shadow = Queue::open_read(shadow_path.to_str().unwrap()).unwrap();
    assert!(shadow.find("esc-pkg").unwrap().handoff_decision.is_some());
    let published = state.read_published().unwrap();
    assert!(published.snapshot.shadow);
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .unwrap();
    assert!(entry.handoff_decision.is_some());
}

#[test]
fn review_decide_lands_on_disk_when_queue_locked() {
    let (state, _dir, path) = decide_test_state();
    let held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert_eq!(
        disk.find_review("default", "obs:9")
            .unwrap()
            .human_decision
            .as_deref(),
        Some("approved")
    );
    assert!(
        held.find_review("default", "obs:9")
            .unwrap()
            .human_decision
            .is_none()
    );
    let published = state.read_published().unwrap();
    let record = published
        .snapshot
        .reviews
        .iter()
        .find(|record| record.reference == "obs:9")
        .unwrap();
    assert_eq!(record.human_decision.as_deref(), Some("approved"));
    drop(held);
    let mut locked = state.queue.lock().unwrap();
    locked.save(&DryRun::new(false)).unwrap();
    assert_eq!(
        locked
            .find_review("default", "obs:9")
            .unwrap()
            .human_decision
            .as_deref(),
        Some("approved")
    );
}

#[test]
fn decide_revision_stale_when_snapshot_question_moved() {
    // The published snapshot is the viewed state: the cycle
    // re-escalated the entry in memory (same fingerprint, new
    // revision) and published it, while the disk row still
    // carries the viewed revision. A decide presenting the
    // viewed revision must refuse stale instead of landing on
    // disk and merging onto the new question.
    let (state, _dir, path) = decide_test_state();
    let viewed =
        decision_revision_of(state.queue.lock().unwrap().find("esc-pkg").unwrap()).unwrap();
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        entry.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let _held = state.queue.lock().unwrap();
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"","decision_revision":"{viewed}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_published_test(
        &post_decide("/api/decide", &body),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(disk.find("esc-pkg").unwrap().handoff_decision.is_none());
    assert_eq!(disk.find("esc-pkg").unwrap().status, "escalated");
}

#[test]
fn review_decide_revision_stale_when_snapshot_question_moved() {
    // The review-record half: the snapshot record
    // re-escalated with a fresh revision while disk still
    // carries the viewed one; the viewed revision refuses.
    let (state, _dir, path) = decide_test_state();
    let viewed = {
        let mut locked = state.queue.lock().unwrap();
        let mut records = ReviewQueue::new(&mut locked);
        assert!(records.escalate("default", "obs:9", "first reason", Some("ship it?"), "fp-1",));
        records.save(&DryRun::new(false)).unwrap();
        let revision =
            review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap();
        refresh_published_snapshot(&state.published, &locked);
        revision
    };
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let record = snapshot
            .reviews
            .iter_mut()
            .find(|record| record.reference == "obs:9")
            .unwrap();
        record.escalation_revision = Some("e".repeat(64));
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let _held = state.queue.lock().unwrap();
    let body = format!(
        r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{viewed}"}}"#
    );
    let response = route_decide_published_test(
        &post_decide("/api/review-decide", &body),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    let record = disk.find_review("default", "obs:9").unwrap();
    assert_eq!(record.status, "escalated");
    assert!(record.human_decision.is_none());
}

#[test]
fn disk_decide_does_not_merge_onto_replaced_question() {
    // Merge backstop: the decide lands on disk for the
    // viewed question, then the cycle re-escalates the same
    // fingerprint with a new revision in memory before the
    // daemon save. The field merge must not adopt the
    // decision or the unpark onto the new question, and the
    // retained overlay must not read it back over the new
    // question at publish.
    let (state, _dir, _path) = decide_test_state();
    state.mark_cycle_started(now_unix());
    state.watch_cycle(&mut state.queue.lock().unwrap(), false);
    let mut held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    // The cycle replaces the question in memory: same
    // fingerprint, fresh revision, still escalated.
    let viewed_revision = decision_revision_of(held.find("esc-pkg").unwrap()).unwrap();
    held.escalate_for("esc-pkg", "", "a different reason", &DryRun::new(false))
        .unwrap();
    assert_ne!(
        decision_revision_of(held.find("esc-pkg").unwrap()).unwrap(),
        viewed_revision
    );
    held.report_progress();
    let published = state.read_published().unwrap();
    let slot = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .unwrap();
    assert!(
        slot.handoff_decision.is_none(),
        "overlay read the decision back over the replaced question"
    );
    assert_eq!(slot.status, "escalated");
    held.save(&DryRun::new(false)).unwrap();
    let entry = held.find("esc-pkg").unwrap();
    assert!(entry.handoff_decision.is_none());
    assert_eq!(entry.status, "escalated");
    assert_ne!(
        entry.handoff.as_ref().unwrap().decision_revision,
        viewed_revision
    );
}

#[test]
fn disk_review_decide_does_not_merge_onto_replaced_question() {
    // The record half of the merge backstop: a disk-landed
    // terminal decision must not adopt onto a record the
    // cycle re-escalated with a fresh revision.
    let (state, _dir, _path) = decide_test_state();
    {
        let mut locked = state.queue.lock().unwrap();
        let mut records = ReviewQueue::new(&mut locked);
        assert!(records.escalate("default", "obs:9", "first reason", Some("ship it?"), "fp-1",));
        records.save(&DryRun::new(false)).unwrap();
        refresh_published_snapshot(&state.published, &locked);
    }
    let mut held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    {
        let mut records = ReviewQueue::new(&mut held);
        assert!(records.escalate(
            "default",
            "obs:9",
            "a different reason",
            Some("drop it?"),
            "fp-2",
        ));
        records.write_back();
    }
    held.save(&DryRun::new(false)).unwrap();
    let record = held.find_review("default", "obs:9").unwrap();
    assert_eq!(record.status, "escalated");
    assert!(record.human_decision.is_none());
}

#[test]
fn disk_cancel_does_not_merge_onto_replaced_run() {
    // The run-control sibling: a disk-landed cancel for run-1
    // must not adopt onto the entry after the cycle recorded
    // a replacement spawn (new run, bumped generation).
    use crate::queue::{RunAction, SpawnRecord};
    let (state, _dir, _path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    let mut config = live_config();
    config.report_only = false;
    let mut held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/cancel", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    // The cycle finishes run-1 and records run-2 in memory.
    held.clear_spawn_for("active", "", &dry).unwrap();
    held.record_spawn_for(
        "active",
        "",
        SpawnRecord::new("run-2", "c2", "worker", "."),
        &dry,
    )
    .unwrap();
    held.save(&dry).unwrap();
    let entry = held.find("active").unwrap();
    assert!(!entry.cancelling(), "cancel for run-1 adopted onto run-2");
    assert_eq!(entry.spawn_record.as_ref().unwrap().run_id, "run-2");
}

#[test]
fn cancel_stale_when_snapshot_run_moved() {
    // Handler half for run controls: the snapshot already
    // shows the replacement run, so a cancel click bound to
    // the old run refuses instead of landing on disk.
    use crate::queue::{RunAction, SpawnRecord};
    let (state, _dir, path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "active")
            .unwrap();
        entry.spawn_record = Some(SpawnRecord::new("run-2", "c2", "worker", "."));
        entry.run_generation += 1;
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let mut config = live_config();
    config.report_only = false;
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/cancel", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(!disk.find("active").unwrap().cancelling());
}

#[test]
fn retry_refuses_when_snapshot_shows_in_flight_sibling() {
    // The cycle created a pending sibling for the work item
    // in memory and published it; the disk queue still shows
    // only the cancelled entry, so the disk retry check
    // cannot see the sibling. The handler must refuse from
    // the snapshot instead of recording a duplicate
    // in-flight row.
    use crate::queue::{CancelPhase, RunAction, SpawnRecord};
    let (state, _dir, path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        let cancel = q
            .find("active")
            .unwrap()
            .run_request(RunAction::Cancel)
            .unwrap();
        assert!(
            q.request_run_action(RunAction::Cancel, &cancel, &dry)
                .unwrap()
        );
        let active = q.find("active").unwrap().clone();
        q.reconcile_cancel(&active, CancelPhase::Cancelled, now_unix(), &dry)
            .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Retry(1))
                .unwrap(),
        )
        .unwrap()
    };
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let mut sibling = snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "active")
            .unwrap()
            .clone();
        sibling.instance = "other".to_string();
        sibling.status = "pending".to_string();
        sibling.cancellation = None;
        snapshot.entries.push(sibling);
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let mut config = live_config();
    config.report_only = false;
    config.watch_all_packages = true;
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/retry", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert_eq!(disk.find("active").unwrap().status, "cancelled");
}

#[test]
fn retry_success_requeues_cancelled_entry_and_persists() {
    // The item-retry success path end to end through the
    // API route: a cancelled entry with a reconciled
    // cancellation retries to pending on disk, with the
    // cancellation marked retried. The refusal shapes are
    // pinned beside this; the success shape was not.
    use crate::queue::{CancelPhase, RunAction, SpawnRecord};
    let (state, _dir, path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        let cancel = q
            .find("active")
            .unwrap()
            .run_request(RunAction::Cancel)
            .unwrap();
        assert!(
            q.request_run_action(RunAction::Cancel, &cancel, &dry)
                .unwrap()
        );
        let active = q.find("active").unwrap().clone();
        q.reconcile_cancel(&active, CancelPhase::Cancelled, now_unix(), &dry)
            .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Retry(1))
                .unwrap(),
        )
        .unwrap()
    };
    let mut config = live_config();
    config.report_only = false;
    config.watch_all_packages = true;
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/retry", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    let entry = disk.find("active").unwrap();
    assert_eq!(entry.status, "pending");
    assert_eq!(
        entry.cancellation.as_ref().map(|c| c.phase),
        Some(CancelPhase::Retried)
    );
}

#[test]
fn overlay_drops_on_replacement_and_bounds_absent_retention() {
    // A replacement entry (same package+instance, new
    // created_at, new question) supersedes a retained
    // overlay: the stale decided row must not read back
    // beside it on any rebuild. A genuinely absent row
    // (created on disk during the cycle) reads back at
    // first but retention is bounded, so a pruned row
    // cannot pin a phantom forever. The record half
    // bounds the same way.
    let (state, _dir, _path) = decide_test_state();
    let before = state.queue.lock().unwrap().find("esc-pkg").unwrap().clone();
    let mut after = before.clone();
    after.status = "pending".to_string();
    after.handoff_decision = Some(HandoffDecision::new(
        "build:why?",
        "retry",
        "tom",
        None,
        None,
    ));
    let mut overlay = PendingOverlay::Entry {
        before: Box::new(before.clone()),
        after: Box::new(after),
        absent_rebuilds: 0,
    };
    let mut replacement = before.clone();
    replacement.created_at = "9999999999".to_string();
    replacement.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
    for rebuild in 1..=2 {
        let mut snapshot = canned_snapshot();
        snapshot.entries = vec![replacement.clone()];
        assert!(
            !overlay.apply(&mut snapshot),
            "replacement rebuild {rebuild} retained the stale overlay"
        );
        assert_eq!(
            snapshot.entries.len(),
            1,
            "phantom row on rebuild {rebuild}"
        );
        assert!(snapshot.entries[0].handoff_decision.is_none());
    }
    // Absent slot: retained at first, dropped within a bound.
    let mut retained = true;
    for _ in 0..64 {
        let mut snapshot = canned_snapshot();
        snapshot.entries = Vec::new();
        retained = overlay.apply(&mut snapshot);
        if !retained {
            assert!(snapshot.entries.is_empty(), "dropped overlay still pushed");
            break;
        }
        assert_eq!(snapshot.entries.len(), 1);
    }
    assert!(!retained, "absent entry overlay retained forever");

    let record_before = state
        .queue
        .lock()
        .unwrap()
        .find_review("default", "obs:9")
        .unwrap()
        .clone();
    let mut record_after = record_before.clone();
    record_after.status = "terminal".to_string();
    record_after.human_decision = Some("approved".to_string());
    let mut record_overlay = PendingOverlay::Record {
        before: Box::new(record_before),
        after: Box::new(record_after),
        absent_rebuilds: 0,
    };
    let mut retained = true;
    for _ in 0..64 {
        let mut snapshot = canned_snapshot();
        snapshot.reviews = Vec::new();
        retained = record_overlay.apply(&mut snapshot);
        if !retained {
            assert!(snapshot.reviews.is_empty(), "dropped overlay still pushed");
            break;
        }
        assert_eq!(snapshot.reviews.len(), 1);
    }
    assert!(!retained, "absent record overlay retained forever");

    // Checks half: an act-added check the merge pruned
    // must not push back forever either.
    let check = crate::queue::checks::Check {
        id: 7,
        instance: String::new(),
        package: "esc-pkg".to_string(),
        requested_at: 1,
        completed_at: None,
        outcome: crate::queue::checks::Outcome::Pending,
    };
    let mut checks_overlay = PendingOverlay::Checks {
        before: Vec::new(),
        after: vec![check],
        absent_rebuilds: 0,
    };
    let mut retained = true;
    for _ in 0..64 {
        let mut snapshot = canned_snapshot();
        snapshot.update_checks = Vec::new();
        retained = checks_overlay.apply(&mut snapshot);
        if !retained {
            assert!(snapshot.update_checks.is_empty());
            break;
        }
        assert_eq!(snapshot.update_checks.len(), 1);
    }
    assert!(!retained, "absent checks overlay retained forever");
}

#[test]
fn retry_overlay_drops_beside_snapshot_in_flight_sibling() {
    // A retry overlay landed before the cycle created the
    // sibling: once a rebuild shows the in-flight sibling,
    // the overlay must not read the retried row back as a
    // second in-flight row.
    use crate::queue::{CancelPhase, Cancellation};
    let mut before = test_entry("active", UpdateKind::Routine);
    before.status = "cancelled".to_string();
    before.cancellation = Some(Cancellation {
        run_id: "run-1".to_string(),
        generation: 0,
        phase: CancelPhase::Cancelled,
        requested_at: 1,
        reconciled_at: Some(2),
        updated_at: 2,
        kill: Default::default(),
    });
    let mut after = before.clone();
    after.status = "pending".to_string();
    after.cancellation.as_mut().unwrap().phase = CancelPhase::Retried;
    let mut overlay = PendingOverlay::Entry {
        before: Box::new(before.clone()),
        after: Box::new(after),
        absent_rebuilds: 0,
    };
    let mut sibling = before.clone();
    sibling.instance = "other".to_string();
    sibling.status = "pending".to_string();
    sibling.cancellation = None;
    let mut snapshot = canned_snapshot();
    snapshot.entries = vec![before, sibling];
    assert!(!overlay.apply(&mut snapshot));
    assert_eq!(snapshot.entries[0].status, "cancelled");
}

#[test]
fn decide_revision_stale_when_snapshot_question_restamped_and_moved() {
    // The cycle restamped the entry instance ("" -> "default")
    // and re-escalated it in memory, publishing both; the disk
    // row still carries the viewed revision under the empty
    // instance. The snapshot check identifies the row by
    // work-item match when no exact-instance row stands, so
    // the viewed revision refuses instead of landing on disk
    // and being suppressed at the merge.
    let (state, _dir, path) = decide_test_state();
    let viewed =
        decision_revision_of(state.queue.lock().unwrap().find("esc-pkg").unwrap()).unwrap();
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        entry.instance = "default".to_string();
        entry.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let _held = state.queue.lock().unwrap();
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"","decision_revision":"{viewed}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_published_test(
        &post_decide("/api/decide", &body),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(disk.find("esc-pkg").unwrap().handoff_decision.is_none());
    assert_eq!(disk.find("esc-pkg").unwrap().status, "escalated");
}

#[test]
fn cancel_stale_when_snapshot_run_restamped_and_moved() {
    // The run-control half: the snapshot shows the entry
    // restamped to "default" on the replacement run while the
    // disk row still carries the viewed run under the empty
    // instance. The cancel click bound to the viewed run
    // refuses instead of recording an act the merge would
    // suppress.
    use crate::queue::{RunAction, SpawnRecord};
    let (state, _dir, path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "active")
            .unwrap();
        entry.instance = "default".to_string();
        entry.spawn_record = Some(SpawnRecord::new("run-2", "c2", "worker", "."));
        entry.run_generation += 1;
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let mut config = live_config();
    config.report_only = false;
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/cancel", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(!disk.find("active").unwrap().cancelling());
}

#[test]
fn cancel_not_refused_by_sibling_instance_snapshot_row() {
    // A snapshot row for a different non-empty instance is a
    // sibling work item, not this entry restamped: its moved
    // run does not refuse a cancel that still binds the disk
    // row for the named instance.
    use crate::queue::{RunAction, SpawnRecord};
    let (state, _dir, path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        let mut entry = test_entry("active", UpdateKind::Routine);
        entry.instance = "github:example".to_string();
        q.add(entry, DedupChecks::none(), &dry).unwrap();
        q.set_status_for("active", "github:example", "in_progress", &dry)
            .unwrap();
        q.lock_entry_for("active", "github:example", "worker", now_unix(), &dry)
            .unwrap();
        q.record_spawn_for(
            "active",
            "github:example",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find_for("active", "github:example")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    state.published.rcu(|current| {
        let mut next = (**current).clone();
        let mut snapshot = (**next.snapshot.as_ref().unwrap()).clone();
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == "active")
            .unwrap();
        entry.instance = "gitlab:example".to_string();
        entry.spawn_record = Some(SpawnRecord::new("run-2", "c2", "worker", "."));
        entry.run_generation += 1;
        next.snapshot = Some(Arc::new(snapshot));
        Arc::new(next)
    });
    let mut config = live_config();
    config.report_only = false;
    let _held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/cancel", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(
        disk.find_for("active", "github:example")
            .unwrap()
            .cancelling()
    );
}

#[test]
fn overlay_drops_on_restamped_replacement() {
    // The replacement row carries the restamped instance
    // ("default") and a new created_at: the retained overlay
    // for the empty-instance row drops instead of pushing the
    // stale decided row beside its replacement. A genuinely
    // absent row beside a different non-empty instance still
    // reads back.
    let (state, _dir, _path) = decide_test_state();
    let before = state.queue.lock().unwrap().find("esc-pkg").unwrap().clone();
    let mut after = before.clone();
    after.status = "pending".to_string();
    after.handoff_decision = Some(HandoffDecision::new(
        "build:why?",
        "retry",
        "tom",
        None,
        None,
    ));
    let mut overlay = PendingOverlay::Entry {
        before: Box::new(before.clone()),
        after: Box::new(after.clone()),
        absent_rebuilds: 0,
    };
    let mut replacement = before.clone();
    replacement.instance = "default".to_string();
    replacement.created_at = "9999999999".to_string();
    replacement.handoff.as_mut().unwrap().decision_revision = "f".repeat(64);
    let mut snapshot = canned_snapshot();
    snapshot.entries = vec![replacement];
    assert!(
        !overlay.apply(&mut snapshot),
        "restamped replacement retained the stale overlay"
    );
    assert_eq!(snapshot.entries.len(), 1, "phantom row beside replacement");
    assert!(snapshot.entries[0].handoff_decision.is_none());

    let mut absent_after = after;
    absent_after.instance = "github:example".to_string();
    let mut absent_overlay = PendingOverlay::Entry {
        before: Box::new(before.clone()),
        after: Box::new(absent_after),
        absent_rebuilds: 0,
    };
    let mut sibling = before;
    sibling.instance = "gitlab:example".to_string();
    sibling.created_at = "9999999999".to_string();
    let mut snapshot = canned_snapshot();
    snapshot.entries = vec![sibling];
    assert!(
        absent_overlay.apply(&mut snapshot),
        "absent row beside a sibling instance dropped instead of reading back"
    );
    assert_eq!(snapshot.entries.len(), 2);
}

#[test]
fn disk_overlay_survives_progress_and_publish_until_merge() {
    // A disk-landed decide/review-decide during a cycle
    // overlays the published snapshot for read-back; the
    // stage-boundary progress publish and the cycle-end
    // publish rebuild the snapshot from the live queue,
    // which has not merged the disk write yet, and must not
    // erase the recorded decisions. The daemon save merges
    // them and the read-back stands.
    let (state, _dir, _path) = decide_test_state();
    state.mark_cycle_started(now_unix());
    state.watch_cycle(&mut state.queue.lock().unwrap(), false);
    let held = state.queue.lock().unwrap();
    for request in [
        post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
    ] {
        let response = route_decide_published_test(
            &request,
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "{}", response.body);
    }
    let assert_recorded = |stage: &str| {
        let published = state.read_published().unwrap();
        let entry = published
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "esc-pkg")
            .unwrap();
        assert!(
            entry.handoff_decision.is_some(),
            "decide overlay erased at {stage}"
        );
        let record = published
            .snapshot
            .reviews
            .iter()
            .find(|record| record.reference == "obs:9")
            .unwrap();
        assert_eq!(
            record.human_decision.as_deref(),
            Some("approved"),
            "review-decide overlay erased at {stage}"
        );
    };
    assert_recorded("overlay");
    held.report_progress();
    assert_recorded("stage-boundary progress publish");
    let observer = state.observer.lock().unwrap();
    state.publish(
        &held,
        &observer,
        None,
        CycleStatus {
            in_progress: false,
            started_at: None,
            finished_at: Some(now_unix()),
        },
        state.load_releaser_audit(held.is_shadow()),
    );
    drop(observer);
    assert_recorded("cycle-end publish");
    assert!(held.find("esc-pkg").unwrap().handoff_decision.is_none());
    drop(held);
    let mut locked = state.queue.lock().unwrap();
    locked.save(&DryRun::new(false)).unwrap();
    assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
    drop(locked);
    assert_recorded("daemon merge save");
}

#[test]
fn run_action_rows_diff_is_act_only_after_a_concurrent_writer() {
    // A writer lands a field change between the operator
    // load and the run CAS: the before row captured after
    // the merge already carries the writer's field, so
    // the overlay diff is the cancel alone and cannot
    // overwrite cycle progress with the writer's field.
    use crate::queue::{RunAction, SpawnRecord};
    let (queue, _dir, path) = decide_test_queue();
    let dry = DryRun::new(false);
    let body = {
        let mut q = queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        q.find("active")
            .unwrap()
            .run_request(RunAction::Cancel)
            .unwrap()
    };
    let mut operator = Queue::open_read(path.to_str().unwrap()).unwrap();
    let mut writer = Queue::open_read(path.to_str().unwrap()).unwrap();
    writer
        .heartbeat_entry_for(
            "active",
            "",
            Some("build".to_string()),
            HandoffProgress::default(),
            now_unix(),
            &dry,
        )
        .unwrap();
    assert_eq!(
        writer.save_if_unmodified(&dry).unwrap(),
        crate::queue::GuardedSave::Written
    );
    let (before, after) = operator
        .request_run_action_rows(RunAction::Cancel, &body, &dry)
        .unwrap()
        .expect("cancel lands");
    let before = before
        .entries
        .iter()
        .find(|entry| entry.package == "active")
        .unwrap();
    let after = after
        .entries
        .iter()
        .find(|entry| entry.package == "active")
        .unwrap();
    assert_eq!(before.lock.as_ref().unwrap().step.as_deref(), Some("build"));
    assert_eq!(after.lock.as_ref().unwrap().step.as_deref(), Some("build"));
    assert!(!before.cancelling());
    assert!(after.cancelling());
}

#[test]
fn cancel_overlay_survives_progress_publish() {
    // The cancel half of the overlay-survives-progress
    // rule: a disk-landed cancel during a cycle stays
    // read back across the stage-boundary publish.
    use crate::queue::{RunAction, SpawnRecord};
    let (state, _dir, _path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    let mut config = live_config();
    config.report_only = false;
    state.mark_cycle_started(now_unix());
    state.watch_cycle(&mut state.queue.lock().unwrap(), false);
    let held = state.queue.lock().unwrap();
    let response = route_decide_published_test(
        &post_decide("/api/item/cancel", &body),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let cancelling = |stage: &str| {
        assert!(
            state
                .read_published()
                .unwrap()
                .snapshot
                .entries
                .iter()
                .find(|entry| entry.package == "active")
                .unwrap()
                .cancelling(),
            "cancel overlay erased at {stage}"
        );
    };
    cancelling("overlay");
    held.report_progress();
    cancelling("stage-boundary progress publish");
}

#[test]
fn repeat_disk_cancel_keeps_the_overlay_across_progress() {
    // A repeat cancel click during the same cycle is
    // idempotent on disk and must not prune or replace
    // the retained overlay: read-back still shows the
    // cancel after the progress publish.
    use crate::queue::{RunAction, SpawnRecord};
    let (state, _dir, _path) = decide_test_state();
    let dry = DryRun::new(false);
    let body = {
        let mut q = state.queue.lock().unwrap();
        q.add(
            test_entry("active", UpdateKind::Routine),
            DedupChecks::none(),
            &dry,
        )
        .unwrap();
        q.set_status("active", "in_progress", &dry).unwrap();
        q.lock_entry("active", "worker", now_unix(), &dry).unwrap();
        q.record_spawn_for(
            "active",
            "",
            SpawnRecord::new("run-1", "c1", "worker", "."),
            &dry,
        )
        .unwrap();
        q.save(&dry).unwrap();
        refresh_published_snapshot(&state.published, &q);
        serde_json::to_string(
            &q.find("active")
                .unwrap()
                .run_request(RunAction::Cancel)
                .unwrap(),
        )
        .unwrap()
    };
    let mut config = live_config();
    config.report_only = false;
    state.mark_cycle_started(now_unix());
    state.watch_cycle(&mut state.queue.lock().unwrap(), false);
    let held = state.queue.lock().unwrap();
    for click in 1..=2 {
        let response = route_decide_published_test(
            &post_decide("/api/item/cancel", &body),
            &state,
            &config,
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 200, "click {click}: {}", response.body);
    }
    held.report_progress();
    assert!(
        state
            .read_published()
            .unwrap()
            .snapshot
            .entries
            .iter()
            .find(|entry| entry.package == "active")
            .unwrap()
            .cancelling(),
        "cancel overlay erased by progress publish after repeat click"
    );
}

#[test]
fn live_mutation_flushes_only_its_own_notifications() {
    // A landed live act flushes its recorded events only:
    // the daemon's pending event stays pending and its due
    // retry stays queued, exactly like the disk path's
    // fresh sink. A refused act discards only its own
    // events, never the daemon's pending set.
    use crate::http::FakeHttpClient;
    use crate::notify::NotifyEvent;
    let (queue, _dir, path) = decide_test_queue();
    let client = Arc::new(FakeHttpClient::new());
    let notifier = Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        None,
        client.clone(),
    );
    let entries: Vec<QueueEntry> = queue.lock().unwrap().entries().to_vec();
    let entry = |package: &str| {
        entries
            .iter()
            .find(|entry| entry.package == package)
            .unwrap()
            .clone()
    };
    // One due retry and one daemon pending event.
    notifier.notify(&NotifyEvent::blocked_package(&entry("esc-pkg"), "retry"));
    notifier.flush(&DryRun::new(false));
    notifier.make_retries_due();
    notifier.notify(&NotifyEvent::blocked_package(&entry("grad-pkg"), "daemon"));
    assert_eq!(notifier.pending_len(), 1);
    queue.lock().unwrap().set_notifier(notifier.clone());
    let published = ArcSwap::from_pointee(PublishedState::default());
    let config = live_config();
    let posted = client.posted().len();
    let act_entry = entry("test-pkg");
    let Ok(((), disk)) = coordinated_mutation(
        &queue,
        path.to_str().unwrap(),
        &published,
        &config,
        &DryRun::new(false),
        "test act",
        |locked| {
            locked
                .notifier()
                .notify(&NotifyEvent::blocked_package(&act_entry, "act"));
            Ok(((), true))
        },
    ) else {
        panic!("live act lands");
    };
    assert!(disk.is_none());
    assert_eq!(
        client.posted().len(),
        posted + 1,
        "only the act event posts inline"
    );
    assert_eq!(notifier.pending_len(), 1, "daemon pending untouched");
    // A refused act discards only its own event.
    let refused_entry = entry("test-pkg");
    let refused = coordinated_mutation(
        &queue,
        path.to_str().unwrap(),
        &published,
        &config,
        &DryRun::new(false),
        "test act",
        |locked| {
            locked
                .notifier()
                .notify(&NotifyEvent::blocked_package(&refused_entry, "refused"));
            Err::<((), bool), Response>(Response::bad_request(true))
        },
    );
    assert!(refused.is_err());
    assert_eq!(client.posted().len(), posted + 1);
    assert_eq!(notifier.pending_len(), 1, "daemon pending survives refusal");
    // The daemon flush still sends retry and pending.
    notifier.flush(&DryRun::new(false));
    assert_eq!(client.posted().len(), posted + 3);
    assert_eq!(notifier.pending_len(), 0);
}

#[test]
fn operator_queue_disk_notifier_carries_the_configured_ui_base() {
    let (queue, _dir, path) = decide_test_queue();
    let _held = queue.lock().unwrap();
    let mut config = live_config();
    config.ui_base_url = Some("https://freshcrab.lab.example".to_string());
    config.trust.notify = crate::config::TrustMode::Human;
    let Ok(disk) = operator_queue(&queue, path.to_str().unwrap(), &config, &DryRun::new(false))
    else {
        panic!("disk queue opens while the lock is held");
    };
    assert_eq!(
        disk.notifier().ui_base_url().as_deref(),
        Some("https://freshcrab.lab.example")
    );
    assert_eq!(
        disk.notifier().trust_mode(),
        crate::config::TrustMode::Human,
        "the disk fork notifier carries the config notify trust"
    );
    assert_eq!(disk.trust().notify, crate::config::TrustMode::Human);
}

#[test]
fn decide_graduates_eligible_package() {
    let (queue, _dir, path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"grad-pkg","fingerprint":"testing-graduation:grad-pkg","decision":"approve","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "graduated");
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(reread.find("grad-pkg").unwrap().testing_graduated);
}

#[test]
fn decide_fingerprint_mismatch_is_400() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:something-else","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
    // Nothing moved: the entry is still escalated.
    let locked = lock_queue(&queue);
    assert_eq!(locked.find("esc-pkg").unwrap().status, "escalated");
}

#[test]
fn decide_unknown_package_is_404() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"nope","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 404);
}

#[test]
fn decide_hotfix_only_package_is_400_not_404() {
    // The decidable pre-check is package-wide, not `find`
    // (empty-instance only): a package with only a Hotfix
    // entry — non-empty instance — must reach the recorder's
    // 400, not the pre-check's 404.
    let (queue, _dir, _path) = decide_test_queue();
    {
        let mut locked = lock_queue(&queue);
        let dry_run = DryRun::new(false);
        let mut hotfix = test_entry("hotfix-pkg", UpdateKind::Hotfix);
        hotfix.instance = "obs:9".to_string();
        locked.add(hotfix, DedupChecks::none(), &dry_run).unwrap();
    }
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"hotfix-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
}

#[test]
fn decide_split_approval_evidence_is_400() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom","review_event_id":"42"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
    let locked = lock_queue(&queue);
    assert_eq!(locked.find("esc-pkg").unwrap().status, "escalated");
}

#[test]
fn decide_namespace_mismatch_is_409_and_writes_nothing() {
    let (queue, _dir, path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    // Unchanged in memory and on disk.
    let locked = lock_queue(&queue);
    let entry = locked.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
    drop(locked);
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    let entry = reread.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
}

#[test]
fn decide_config_dry_run_records_into_shadow() {
    // The canned config is dry-run and no override is given,
    // so the effective dry-run comes from the config: on the
    // shadow store the decision records into the preview.
    let (queue, _dir, path) = decide_test_queue_shadow();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &canned_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "recorded-shadow");
    assert_eq!(body["recorded"], true);
    assert_eq!(body["dry_run"], true);
    let locked = lock_queue(&queue);
    assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
    drop(locked);
    // The live sibling was never created.
    assert!(!path.with_file_name("queue.json").exists());
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(reread.find("esc-pkg").unwrap().handoff_decision.is_some());
}

#[test]
fn decide_dry_run_graduation_records_into_shadow() {
    let (queue, _dir, _path) = decide_test_queue_shadow();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"grad-pkg","fingerprint":"testing-graduation:grad-pkg","decision":"approve","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "graduated-shadow");
    assert_eq!(body["recorded"], true);
    let locked = lock_queue(&queue);
    assert!(locked.find("grad-pkg").unwrap().testing_graduated);
}

#[test]
fn review_decide_by_revision_rejects_a_replaced_question() {
    let (queue, _dir, _path) = decide_test_queue();
    let viewed_revision = {
        let mut locked = queue.lock().unwrap();
        let mut records = ReviewQueue::new(&mut locked);
        assert!(records.escalate("default", "obs:9", "first reason", Some("ship it?"), "fp-1",));
        records.save(&DryRun::new(false)).unwrap();
        review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap()
    };
    // The record re-escalates with a changed reason before
    // the viewed form submits: a fresh opaque revision is
    // minted, voiding the viewed one.
    {
        let mut locked = queue.lock().unwrap();
        let mut records = ReviewQueue::new(&mut locked);
        assert!(records.escalate(
            "default",
            "obs:9",
            "a different reason",
            Some("drop it?"),
            "fp-2",
        ));
        records.save(&DryRun::new(false)).unwrap();
        assert_ne!(
            review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap(),
            viewed_revision
        );
    }
    let body = format!(
        r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{viewed_revision}"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/review-decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(parsed["error"], "stale decision");
    assert_eq!(parsed["kind"], "stale_decision");
    let locked = queue.lock().unwrap();
    let record = locked.find_review("default", "obs:9").unwrap();
    assert_eq!(record.status, "escalated");
    assert!(record.human_decision.is_none());
}

#[test]
fn presented_fingerprint_hash_is_400_never_an_unbound_decide() {
    // `fingerprint_hash` is not a binding either decide
    // endpoint honors: a body presenting it must refuse,
    // never drop it and record the decision unbound (the
    // review form) or under a different binding than the
    // one presented (the updater form). Presence refuses
    // whatever the value — empty, null, mistyped, or beside
    // a valid current binding. An empty presented revision
    // refuses the same way: presented-but-empty is not the
    // absent-revision direct decide.
    let (queue, _dir, _path) = decide_test_queue();
    let revision = {
        let mut locked = queue.lock().unwrap();
        let mut records = ReviewQueue::new(&mut locked);
        assert!(records.escalate(
            "default",
            "obs:9",
            "needs a human",
            Some("ship it?"),
            "fp-1",
        ));
        records.save(&DryRun::new(false)).unwrap();
        review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap()
    };
    let updater_revision = {
        let locked = queue.lock().unwrap();
        decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
    };
    for (path, body) in [
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":"abc"}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":""}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":null}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","fingerprint_hash":123}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            format!(
                r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{revision}","fingerprint_hash":"abc"}}"#
            ),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":""}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"   "}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":null}"#
                .to_string(),
        ),
        (
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","fingerprint_hash":"abc","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
        (
            "/api/decide",
            format!(
                r#"{{"package":"esc-pkg","instance":"","decision_revision":"{updater_revision}","fingerprint_hash":"abc","decision":"retry","decided_by":"tom"}}"#
            ),
        ),
        (
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint_hash":"abc","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
        (
            "/api/decide",
            r#"{"package":"esc-pkg","instance":"","decision_revision":"","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
    ] {
        let response = route_decide_test(
            &post_decide(path, &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400, "{path} {body}: {}", response.body);
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed["error"], "bad request", "{path} {body}");
    }
    let locked = queue.lock().unwrap();
    let entry = locked.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
    let record = locked.find_review("default", "obs:9").unwrap();
    assert_eq!(record.status, "escalated");
    assert!(record.human_decision.is_none());
}

#[test]
fn decide_bodies_reject_unknown_and_duplicate_fields() {
    // Strict struct parsing, like scope/update-check/
    // worker-control: an unknown field refuses instead of
    // dropping (an unknown binding name beside a valid
    // binding must not record under a different binding
    // than the one presented, and alone must not record
    // unbound), and a duplicate key refuses instead of
    // last-wins. A present-but-null optional stays
    // malformed — never the absent field — and the wire
    // shape is an object, never a positional array.
    let (queue, _dir, _path) = decide_test_queue();
    let revision = {
        let mut locked = queue.lock().unwrap();
        let mut records = ReviewQueue::new(&mut locked);
        assert!(records.escalate(
            "default",
            "obs:9",
            "needs a human",
            Some("ship it?"),
            "fp-1",
        ));
        records.save(&DryRun::new(false)).unwrap();
        review_decision_revision(locked.find_review("default", "obs:9").unwrap()).unwrap()
    };
    let updater_revision = {
        let locked = queue.lock().unwrap();
        decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
    };
    for (path, body) in [
        // Unknown binding names beside a valid binding.
        (
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","revision":"abc","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
        (
            "/api/decide",
            format!(
                r#"{{"package":"esc-pkg","instance":"","decision_revision":"{updater_revision}","fingerprintHash":"abc","decision":"retry","decided_by":"tom"}}"#
            ),
        ),
        (
            "/api/decide",
            r#"{"package":"esc-pkg","binding":"build:why?","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            format!(
                r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{revision}","revision":"abc"}}"#
            ),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","revision":"abc"}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved","bogus":1}"#
                .to_string(),
        ),
        // Duplicate keys: decision, instance, revision.
        (
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"decline","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
        (
            "/api/decide",
            format!(
                r#"{{"package":"esc-pkg","instance":"","instance":"","decision_revision":"{updater_revision}","decision":"retry","decided_by":"tom"}}"#
            ),
        ),
        (
            "/api/decide",
            format!(
                r#"{{"package":"esc-pkg","instance":"","decision_revision":"{updater_revision}","decision_revision":"{updater_revision}","decision":"retry","decided_by":"tom"}}"#
            ),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"declined","decision":"approved"}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            r#"{"instance":"other","instance":"default","reference":"obs:9","decision":"approved"}"#
                .to_string(),
        ),
        (
            "/api/review-decide",
            format!(
                r#"{{"instance":"default","reference":"obs:9","decision":"approved","decision_revision":"{revision}","decision_revision":"{revision}"}}"#
            ),
        ),
        // Present-but-null optionals are malformed, never
        // absent: a null fingerprint beside a revision, a
        // null instance, and null evidence must not parse
        // as the field simply not being presented.
        (
            "/api/decide",
            format!(
                r#"{{"package":"esc-pkg","instance":"","fingerprint":null,"decision_revision":"{updater_revision}","decision":"retry","decided_by":"tom"}}"#
            ),
        ),
        (
            "/api/decide",
            r#"{"package":"esc-pkg","instance":null,"fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#
                .to_string(),
        ),
        (
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom","review_event_id":null,"snapshot_hash":null}"#
                .to_string(),
        ),
        // Positional arrays are not the wire shape.
        (
            "/api/decide",
            r#"["esc-pkg","","build:why?",null,"retry","tom",null,null]"#.to_string(),
        ),
        (
            "/api/review-decide",
            r#"["default","obs:9","approved",null]"#.to_string(),
        ),
    ] {
        let response = route_decide_test(
            &post_decide(path, &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, 400, "{path} {body}: {}", response.body);
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed["error"], "bad request", "{path} {body}");
    }
    let locked = queue.lock().unwrap();
    let entry = locked.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
    let record = locked.find_review("default", "obs:9").unwrap();
    assert_eq!(record.status, "escalated");
    assert!(record.human_decision.is_none());
}

#[test]
fn decide_by_revision_never_routes_to_graduation() {
    // An escalated handoff whose step and unknown spell the
    // graduation fingerprint: the revision form answers the
    // viewed handoff, never the graduation question.
    let (queue, _dir, _path) = decide_test_queue();
    let revision = {
        let mut locked = queue.lock().unwrap();
        let mut entry = test_entry("collide-pkg", UpdateKind::Routine);
        entry.instance = "grad".to_string();
        entry.status = "escalated".to_string();
        entry.testing = true;
        entry.testing_graduation_streak = 9;
        entry.handoff = Some(HandoffRecord::new(
            HandoffKind::Human,
            "testing-graduation",
            HandoffProgress::default(),
            vec![],
            "collide-pkg",
            "",
            1,
            "worker-1",
            None,
        ));
        locked
            .add(entry, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
        decision_revision_of(locked.find_for("collide-pkg", "grad").unwrap()).unwrap()
    };
    let body = format!(
        r#"{{"package":"collide-pkg","instance":"grad","decision_revision":"{revision}","decision":"approve","decided_by":"tom"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(parsed["outcome"], "unparked");
    let locked = queue.lock().unwrap();
    let entry = locked.find_for("collide-pkg", "grad").unwrap();
    assert_eq!(entry.status, "pending");
    assert!(!entry.testing_graduated);
    assert!(entry.handoff_decision.is_some());
}

#[test]
fn review_decide_approves_record_and_persists() {
    let (queue, _dir, path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "recorded");
    assert_eq!(body["recorded"], true);
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    let record = reread.find_review("default", "obs:9").unwrap();
    assert_eq!(record.status, "terminal");
    assert_eq!(record.human_decision.as_deref(), Some("approved"));
}

/// Route a decide mutation against a seeded ApiState: the
/// production route over the state's live queue and published
/// slot, with the dashboard read back from the publication
/// like `handle_connection` reads it — so the test proves
/// what a GET after the POST would serve.
fn route_decide_published_test(
    request: &HttpRequest,
    state: &ApiState,
    config: &Config,
    dry_run_override: Option<bool>,
    remote: Option<SocketAddr>,
) -> Response {
    let dashboard = state
        .read_published()
        .map(|published| DashboardSnapshot {
            snapshot: published.snapshot,
            budget: published.budget,
            cycle: published.cycle,
            poll: published.poll,
            coverage: published.coverage,
            review_classification: published.review_classification,
            releaser_audit: published.releaser_audit,
            tool_metrics: published.tool_metrics,
            efficiency_metrics: published.efficiency_metrics,
        })
        .unwrap_or_else(|| dashboard_for(&canned_snapshot(), &canned_budget()));
    let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
    route_dispatch(
        request,
        &dashboard,
        &panel,
        config,
        &mut ScanCache::default(),
        "config.yaml",
        &state.queue,
        &state.queue_path,
        &state.published,
        dry_run_override,
        remote,
    )
}

/// A ApiState around the decide-test queue, seeded from the
/// live queue and observer like the daemon seeds at startup:
/// the publication the decide-refresh tests read back.
fn decide_test_state() -> (
    Arc<ApiState>,
    crate::test_support::TestTempDir,
    std::path::PathBuf,
) {
    let (queue, dir, path) = decide_test_queue();
    (seed_state(queue, &path), dir, path)
}

fn seed_state(queue: Mutex<Queue>, path: &std::path::Path) -> Arc<ApiState> {
    let observer = test_observer(path.to_str().unwrap());
    let state = Arc::new(ApiState {
        queue: Arc::new(queue),
        observer,
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: "config.yaml".to_string(),
        queue_path: path.to_str().unwrap().to_string(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = state.observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    state
}

#[test]
fn publish_serves_the_releaser_audit_trail_beside_the_queue() {
    let (queue, dir, path) = decide_test_queue();
    let audit_path = dir.path().join("releaser-audit.jsonl");
    crate::releaser::judge_and_record(
        &audit_path,
        1_700_000_000,
        crate::releaser::ReleaserMode::DryRun,
        crate::releaser::ReleaserDecision::Accept {
            request: "123".to_string(),
        },
        vec![crate::releaser::GateVerdict {
            gate: "installcheck".to_string(),
            verdict: crate::releaser::GateVerdictKind::Pass,
            detail: "clean".to_string(),
        }],
    )
    .unwrap();
    let state = seed_state(queue, &path);
    let audit = state
        .read_published()
        .unwrap()
        .releaser_audit
        .expect("publish names the audit trail");
    assert_eq!(audit.total, 1);
    assert_eq!(audit.records.len(), 1);
    assert_eq!(audit.error, None);
    // A torn trail republishes as the unreadable
    // marker, never as the empty history it is not.
    std::fs::write(&audit_path, "{torn\n").unwrap();
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = state.observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    let audit = state.read_published().unwrap().releaser_audit.unwrap();
    assert_eq!(
        audit.error.as_deref(),
        Some("releaser audit trail unreadable")
    );
    assert!(audit.records.is_empty());
}

#[test]
fn publish_serves_shadow_audit_and_none_for_empty_queue_path() {
    let record = |path: &std::path::Path, request: &str| {
        crate::releaser::judge_and_record(
            path,
            1_700_000_000,
            crate::releaser::ReleaserMode::DryRun,
            crate::releaser::ReleaserDecision::Accept {
                request: request.to_string(),
            },
            vec![crate::releaser::GateVerdict {
                gate: "installcheck".to_string(),
                verdict: crate::releaser::GateVerdictKind::Pass,
                detail: "clean".to_string(),
            }],
        )
        .unwrap();
    };
    // A shadow queue serves the shadow trail, never the
    // live trail beside it.
    let (queue, dir, path) = decide_test_queue_shadow();
    record(&dir.path().join("releaser-audit.jsonl"), "live-only");
    record(
        &dir.path().join("releaser-audit.jsonl.dry-run"),
        "shadow-only",
    );
    let state = seed_state(queue, &path);
    let audit = state
        .read_published()
        .unwrap()
        .releaser_audit
        .expect("shadow publish names the audit trail");
    assert_eq!(audit.total, 1);
    match &audit.records[0].decision {
        crate::releaser::ReleaserDecision::Accept { request } => {
            assert_eq!(request, "shadow-only");
        }
        other => panic!("shadow trail served, got {other:?}"),
    }
    // An empty queue path publishes none: a relative
    // audit path would read whatever the working
    // directory holds, and a stale named publication
    // must not stand.
    let (queue, dir, path) = decide_test_queue();
    record(&dir.path().join("releaser-audit.jsonl"), "named");
    let mut state = seed_state(queue, &path);
    assert!(state.read_published().unwrap().releaser_audit.is_some());
    Arc::get_mut(&mut state)
        .expect("seeded state is unshared")
        .queue_path
        .clear();
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = state.observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    assert_eq!(state.read_published().unwrap().releaser_audit, None);
}

pub(crate) fn watch_test_cycle(queue: Queue, path: &std::path::Path) -> Arc<ApiState> {
    let state = seed_state(Mutex::new(queue), path);
    state.mark_cycle_started(now_unix());
    state.watch_cycle(&mut state.queue.lock().unwrap(), false);
    state
}

#[test]
fn failed_decisions_cannot_leak_through_worker_progress() {
    for request in [
        post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
    ] {
        let (state, _dir, path) = decide_test_state();
        let before = state.read_published().unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let result = route_decide_published_test(
            &request,
            &state,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(result.status, 500);
        state.mark_cycle_started(now_unix());
        let mut queue = state.queue.lock().unwrap();
        state.watch_cycle(&mut queue, false);
        queue.report_progress();
        let during = state.read_published().unwrap();
        assert_eq!(during.snapshot.entries, before.snapshot.entries);
        assert_eq!(during.snapshot.reviews, before.snapshot.reviews);
    }
}

#[test]
fn unpublished_queue_without_reload_does_not_publish_progress() {
    let (state, _dir, _) = decide_test_state();
    let mut queue = state.queue.lock().unwrap();
    let before = state.read_published().unwrap();
    queue
        .lock_entry("grad-pkg", "worker", 123, &DryRun::new(false))
        .unwrap();
    assert_ne!(before.snapshot.entries, queue.entries());
    state.watch_cycle(&mut queue, false);
    queue.report_progress();
    let after = state.read_published().unwrap();
    assert_eq!(after.snapshot.entries, before.snapshot.entries);
    assert_eq!(after.snapshot.reviews, before.snapshot.reviews);
}

#[test]
fn successful_reload_restores_progress_after_unpublished_changes() {
    let (state, _dir, _) = decide_test_state();
    let mut queue = state.queue.lock().unwrap();
    let live = DryRun::new(false);
    queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
    queue.save(&live).unwrap();
    queue.unlock_entry("grad-pkg", &live).unwrap();
    queue.load().unwrap();
    state.mark_cycle_started(123);
    state.watch_cycle(&mut queue, true);
    assert_eq!(
        state.read_published().unwrap().snapshot.entries,
        queue.entries()
    );
    queue.unlock_entry("grad-pkg", &live).unwrap();
    queue.save(&live).unwrap();
    assert_eq!(
        state.read_published().unwrap().snapshot.entries,
        queue.entries()
    );
}

#[test]
fn worker_progress_preserves_cycle_budget_and_poll() {
    let (state, _dir, _path) = decide_test_state();
    let mut queue = state.queue.lock().unwrap();
    let observer = state.observer.lock().unwrap();
    state.publish(
        &queue,
        &observer,
        Some(PollAttempt::succeeded(
            1_700_000_000,
            crate::daemon::PollSummary {
                items: 7,
                ..Default::default()
            },
        )),
        CycleStatus::default(),
        state.load_releaser_audit(queue.is_shadow()),
    );
    let before = state.read_published().unwrap();
    state.mark_cycle_started(123);
    state.watch_cycle(&mut queue, false);
    let live = DryRun::new(false);
    queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
    queue
        .heartbeat_entry_for(
            "grad-pkg",
            "",
            Some("build".into()),
            HandoffProgress::default(),
            124,
            &live,
        )
        .unwrap();
    let during = state.read_published().unwrap();
    assert!(during.cycle.in_progress);
    assert_eq!(during.cycle.started_at, Some(123));
    assert!(Arc::ptr_eq(&before.budget, &during.budget));
    assert_eq!(during.poll.unwrap().last_success.unwrap().counters.items, 7);
    let entry = during
        .snapshot
        .entries
        .iter()
        .find(|e| e.package == "grad-pkg")
        .unwrap();
    assert_eq!(entry.lock.as_ref().unwrap().step.as_deref(), Some("build"));
}

#[test]
fn stage_progress_publishes_entries_poll_and_coverage_together() {
    let (state, _dir, _path) = decide_test_state();
    let mut queue = state.queue.lock().unwrap();
    let observer = state.observer.lock().unwrap();
    state.publish(
        &queue,
        &observer,
        Some(PollAttempt::succeeded(
            1_700_000_000,
            crate::daemon::PollSummary {
                items: 7,
                ..Default::default()
            },
        )),
        CycleStatus::default(),
        state.load_releaser_audit(queue.is_shadow()),
    );
    drop(observer);
    state.mark_cycle_started(123);
    state.watch_cycle(&mut queue, false);
    let live = DryRun::new(false);
    queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
    let coverage = crate::api_dto::CoverageHealthDto {
        verdict: "partial".to_string(),
        checked: 3,
        lost: vec!["repology".to_string()],
        at: 1_700_000_100,
        ..Default::default()
    };
    queue.report_stage_progress(crate::queue::StageProgress {
        poll: Some(
            PollAttempt::succeeded(
                1_700_000_100,
                crate::daemon::PollSummary {
                    items: 9,
                    ..Default::default()
                },
            )
            .record(),
        ),
        coverage: Some(coverage.clone()),
    });
    let during = state.read_published().unwrap();
    assert!(during.cycle.in_progress);
    assert_eq!(during.cycle.started_at, Some(123));
    let poll = during.poll.expect("stage poll published");
    assert_eq!(poll.latest.at, 1_700_000_100);
    assert_eq!(poll.last_success.unwrap().counters.items, 9);
    assert_eq!(during.coverage, Some(coverage));
    let entry = during
        .snapshot
        .entries
        .iter()
        .find(|e| e.package == "grad-pkg")
        .unwrap();
    assert!(entry.lock.is_some(), "stage entries published");
}

#[test]
fn unpublished_queue_without_reload_does_not_publish_stage_progress() {
    let (state, _dir, _) = decide_test_state();
    let mut queue = state.queue.lock().unwrap();
    let before = state.read_published().unwrap();
    queue
        .lock_entry("grad-pkg", "worker", 123, &DryRun::new(false))
        .unwrap();
    state.watch_cycle(&mut queue, false);
    queue.report_stage_progress(crate::queue::StageProgress {
        poll: Some(
            PollAttempt::Skipped {
                at: 1_700_000_100,
                reason: "auth circuit breaker open",
            }
            .record(),
        ),
        coverage: Some(crate::api_dto::CoverageHealthDto::failed_sweep(
            1_700_000_100,
            "sweep failed".to_string(),
        )),
    });
    let after = state.read_published().unwrap();
    assert_eq!(after.snapshot.entries, before.snapshot.entries);
    assert_eq!(after.poll, before.poll);
    assert_eq!(after.coverage, before.coverage);
}

/// The row for one handle in a `GET /api/queue` body: the
/// readback assertion reads the decided state off the
/// served rows, not the live queue.
fn queue_row_for<'a>(body: &'a serde_json::Value, handle: &str) -> &'a serde_json::Value {
    body["rows"]
        .as_array()
        .expect("rows array")
        .iter()
        .find(|row| row["handle"] == handle)
        .unwrap_or_else(|| panic!("no row for {handle}"))
}

/// A `GET /api/queue` body over the published state, at
/// the given path (query included).
fn get_queue_body(state: &ApiState, path: &str) -> serde_json::Value {
    let get = route_decide_published_test(
        &get(path),
        state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(get.status, 200);
    serde_json::from_str(&get.body).unwrap()
}

#[test]
fn failed_decision_stays_out_of_later_saves_and_publications() {
    let handoff = post_decide(
        "/api/decide",
        r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
    );
    let review = post_decide(
        "/api/review-decide",
        r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
    );
    for (failed, succeeded, handoff_won) in [(&handoff, &review, false), (&review, &handoff, true)]
    {
        let (state, _dir, path) = decide_test_state();
        let before = state.read_published().unwrap();
        // A dirty cycle may have work that isn't on disk or published yet.
        state
            .queue
            .lock()
            .unwrap()
            .add(
                test_entry("unsaved", UpdateKind::Routine),
                DedupChecks::none(),
                &DryRun::new(false),
            )
            .unwrap();
        let post = |request| {
            route_decide_published_test(
                request,
                &state,
                &live_config(),
                None,
                Some(loopback_addr()),
            )
            .status
        };
        let backup = path.with_extension("backup");
        std::fs::rename(&path, &backup).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(post(failed), 500);
        std::fs::remove_dir(&path).unwrap();
        std::fs::rename(backup, &path).unwrap();
        assert_eq!(post(succeeded), 200);

        let check = || {
            let published = state.read_published().unwrap();
            let entries = &published.snapshot.entries;
            assert!(entries.iter().any(|e| e.package == "unsaved"));
            let entry = entries.iter().find(|e| e.package == "esc-pkg").unwrap();
            if handoff_won {
                assert_eq!(entry.status, "pending");
                assert!(entry.handoff_decision.is_some());
                assert_eq!(published.snapshot.reviews, before.snapshot.reviews);
            } else {
                assert_eq!(
                    entry,
                    before
                        .snapshot
                        .entries
                        .iter()
                        .find(|e| e.package == "esc-pkg")
                        .unwrap()
                );
                assert_eq!(
                    published.snapshot.reviews[0].human_decision.as_deref(),
                    Some("approved")
                );
            }
        };
        check();
        let mut queue = state.queue.lock().unwrap();
        queue.load().unwrap();
        queue.save(&DryRun::new(false)).unwrap();
        state.publish(
            &queue,
            &state.observer.lock().unwrap(),
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
        check();
    }
}

#[test]
fn decide_refreshes_the_published_queue() {
    // A live decision refreshes the publication: the next
    // GET reads the decision back from the published snapshot,
    // not the pre-decision one the daemon published at the
    // last cycle end.
    let (state, _dir, _path) = decide_test_state();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let published = state.read_published().expect("published state");
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .expect("esc-pkg in the published snapshot");
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff_decision.is_some());
    // And a GET over the refreshed publication serves it.
    let get = route_decide_published_test(
        &HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "GET".to_string(),
            path: "/api/queue".to_string(),
            query: Vec::new(),
            body: Vec::new(),
            content_type: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        },
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(get.status, 200);
    let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
    assert_eq!(queue_row_for(&body, "esc-pkg")["state"], "pending");
}

#[test]
fn review_decide_refreshes_the_published_queue() {
    // The same refresh on the review-decide endpoint: the
    // recorded decision is in the publication the next GET
    // serves, not only in the live queue.
    let (state, _dir, _path) = decide_test_state();
    let response = route_decide_published_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let published = state.read_published().expect("published state");
    let record = published
        .snapshot
        .reviews
        .iter()
        .find(|record| record.instance == "default" && record.reference == "obs:9")
        .expect("obs:9 in the published snapshot");
    assert_eq!(record.status, "terminal");
    assert_eq!(record.human_decision.as_deref(), Some("approved"));
    // And a GET over the refreshed publication serves it.
    let get = route_decide_published_test(
        &HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "GET".to_string(),
            path: "/api/queue".to_string(),
            query: Vec::new(),
            body: Vec::new(),
            content_type: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        },
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(get.status, 200);
    let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
    // The decided record is terminal, so it leaves the
    // default queue surface and lists only under the
    // explicit terminal state.
    assert!(
        body["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["handle"] != "obs:9"),
        "terminal obs:9 in the default queue: {body}"
    );
    let terminal = get_queue_body(&state, "/api/queue?state=terminal");
    assert_eq!(queue_row_for(&terminal, "obs:9")["state"], "terminal");
}

/// A cycle publisher coordinated by handshake: it marks the
/// cycle started, waits for the test's decision to land, then
/// publishes once at cycle end. The publisher holds no lock
/// while the test decides — the decision's save acquires the
/// queue — and the publish is ordered strictly after the
/// refresh, so the readback proves the cycle-end publish did
/// not regress the refreshed snapshot. Every ordering is a
/// channel send/receive, never a sleep or a retry: the cycle
/// starts before the decision, and the publish lands after
/// it, by construction.
struct CoordinatedCycle {
    started: std::sync::mpsc::Receiver<()>,
    recorded: std::sync::mpsc::Sender<()>,
    published: std::sync::mpsc::Receiver<()>,
    handle: std::thread::JoinHandle<()>,
}

impl CoordinatedCycle {
    fn start(state: &Arc<ApiState>) -> Self {
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (recorded_tx, recorded_rx) = std::sync::mpsc::channel();
        let (published_tx, published_rx) = std::sync::mpsc::channel();
        let state = Arc::clone(state);
        let handle = std::thread::spawn(move || {
            state.mark_cycle_started(1_700_000_000);
            started_tx
                .send(())
                .expect("test waits for the cycle to start");
            recorded_rx.recv().expect("test records its decision");
            let queue = lock_queue(&state.queue);
            let observer = lock_observer(&state.observer);
            state.publish(
                &queue,
                &observer,
                Some(PollAttempt::succeeded(
                    1_700_000_001,
                    crate::daemon::PollSummary::default(),
                )),
                CycleStatus {
                    in_progress: false,
                    started_at: Some(1_700_000_000),
                    finished_at: Some(1_700_000_001),
                },
                state.load_releaser_audit(queue.is_shadow()),
            );
            published_tx
                .send(())
                .expect("test waits for the cycle-end publish");
        });
        CoordinatedCycle {
            started: started_rx,
            recorded: recorded_tx,
            published: published_rx,
            handle,
        }
    }

    /// Block until the publisher marked the cycle started:
    /// from here the decision runs while a cycle is in
    /// progress — the contention is established, not raced.
    fn wait_started(&self) {
        self.started
            .recv()
            .expect("publisher marked the cycle started");
    }

    /// Tell the publisher the decision landed: it publishes
    /// once at cycle end.
    fn decision_recorded(&self) {
        self.recorded
            .send(())
            .expect("publisher waits for the decision");
    }

    /// Block until the cycle-end publish landed, then join
    /// the publisher thread: a publisher panic fails the
    /// test here, never a silent pass.
    fn wait_published(self) {
        self.published
            .recv()
            .expect("publisher published at cycle end");
        self.handle.join().expect("publisher thread");
    }
}

#[test]
fn first_get_serves_seeded_state_under_publication_contention() {
    // The first GET during a publication serves the seeded
    // state, not a 503: the read loads the latest publication
    // lock-free, so a publish in flight cannot make it miss.
    // The contention is established by holding the live locks
    // — the queue and observer locks the daemon holds for the
    // whole of a cycle — across the GET, not by racing a
    // publisher thread: no storm can start late (no overlap)
    // or hold the locks through every attempt. (Before the
    // fix, the try_lock miss fell through to the per-request
    // take, which the cycle's queue lock also refused — 503
    // on the very first request.)
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    let (state, _dir, _path) = decide_test_state();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let server_stream = listener.accept().unwrap().0;
    client
        .write_all(b"GET /api/queue HTTP/1.1\r\n\r\n")
        .unwrap();
    // Both live locks held across the GET, like a cycle in
    // flight: the GET is handled only after the locks are
    // held, so the 200 proves the seeded publication serves
    // under contention. The handler runs on a worker and
    // the wait for it is bounded while the guards are still
    // held: a blocking-lock regression fails this test
    // instead of hanging it.
    let queue_held = state.queue.lock().unwrap();
    let observer_held = state.observer.lock().unwrap();
    let worker_state = Arc::clone(&state);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let mut stream = server_stream;
        let mut config = live_config();
        handle_connection(
            &mut stream,
            &worker_state,
            &mut FallbackCache::default(),
            &mut config,
            &mut ConfigCache::default(),
            &mut ScanCache::default(),
        );
        drop(stream);
        let _ = done_tx.send(());
    });
    let finished = done_rx.recv_timeout(Duration::from_secs(10));
    drop(queue_held);
    drop(observer_held);
    worker.join().expect("seeded GET worker");
    assert!(
        finished.is_ok(),
        "seeded GET blocked on a live lock instead of serving the publication"
    );
    let mut response = String::new();
    client.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200"),);
    assert!(response.contains("esc-pkg"));
}

#[test]
fn decide_readback_survives_publication_contention() {
    // A live decision read back under publication contention:
    // the cycle-state update and the decision refresh are
    // coordinated by handshake — the cycle starts, the
    // decision lands while it is in progress (its save
    // acquires the queue, which the publisher does not hold),
    // then the cycle-end publish lands — and the readback
    // after each step carries the decision. The decide runs
    // exactly once: no retry lottery, and no later publish
    // regresses the snapshot to the pre-decision one.
    let (state, _dir, _path) = decide_test_state();
    let cycle = CoordinatedCycle::start(&state);
    cycle.wait_started();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    // The refresh landed while the cycle was in progress: the
    // publication carries the decision, and still shows the
    // cycle started — the update really preceded the decide.
    let published = state.read_published().expect("published state");
    assert!(published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(1_700_000_000));
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .expect("esc-pkg in the published snapshot");
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff_decision.is_some());
    cycle.decision_recorded();
    cycle.wait_published();
    // And the cycle-end publish did not regress it: the
    // publication still carries the decision, now with the
    // cycle finished.
    let published = state.read_published().expect("published state");
    assert!(!published.cycle.in_progress);
    assert_eq!(published.cycle.finished_at, Some(1_700_000_001));
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .expect("esc-pkg in the published snapshot");
    assert_eq!(entry.status, "pending");
    assert!(entry.handoff_decision.is_some());
    let get = route_decide_published_test(
        &HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "GET".to_string(),
            path: "/api/queue".to_string(),
            query: Vec::new(),
            body: Vec::new(),
            content_type: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        },
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(get.status, 200);
    let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
    assert_eq!(queue_row_for(&body, "esc-pkg")["state"], "pending");
}

#[test]
fn review_decide_readback_survives_publication_contention() {
    // The same readback on the review-decide endpoint: the
    // recorded decision is in every publication the cycle
    // serves, not only in the live queue — the cycle-state
    // update, the refresh and the cycle-end publish in the
    // same handshake order as the decide endpoint above.
    let (state, _dir, _path) = decide_test_state();
    let cycle = CoordinatedCycle::start(&state);
    cycle.wait_started();
    let response = route_decide_published_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    // The refresh landed while the cycle was in progress.
    let published = state.read_published().expect("published state");
    assert!(published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(1_700_000_000));
    let record = published
        .snapshot
        .reviews
        .iter()
        .find(|record| record.instance == "default" && record.reference == "obs:9")
        .expect("obs:9 in the published snapshot");
    assert_eq!(record.status, "terminal");
    assert_eq!(record.human_decision.as_deref(), Some("approved"));
    cycle.decision_recorded();
    cycle.wait_published();
    // And the cycle-end publish did not regress it.
    let published = state.read_published().expect("published state");
    assert!(!published.cycle.in_progress);
    assert_eq!(published.cycle.finished_at, Some(1_700_000_001));
    let record = published
        .snapshot
        .reviews
        .iter()
        .find(|record| record.instance == "default" && record.reference == "obs:9")
        .expect("obs:9 in the published snapshot");
    assert_eq!(record.status, "terminal");
    assert_eq!(record.human_decision.as_deref(), Some("approved"));
    let get = route_decide_published_test(
        &HttpRequest {
            update_check_v1: false,
            worker_protocol: false,
            authorization: None,
            cookie: None,
            csrf_token: None,
            forwarded_proto: None,
            method: "GET".to_string(),
            path: "/api/queue".to_string(),
            query: Vec::new(),
            body: Vec::new(),
            content_type: None,
            loopback_trusted: false,
            forwarded_present: false,
            origin_null: false,
        },
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(get.status, 200);
    let body: serde_json::Value = serde_json::from_str(&get.body).unwrap();
    // The decided record is terminal, so it leaves the
    // default queue surface and lists only under the
    // explicit terminal state.
    assert!(
        body["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["handle"] != "obs:9"),
        "terminal obs:9 in the default queue: {body}"
    );
    let terminal = get_queue_body(&state, "/api/queue?state=terminal");
    assert_eq!(queue_row_for(&terminal, "obs:9")["state"], "terminal");
}

#[test]
fn competing_cycle_start_and_queue_refresh_preserve_both() {
    // A cycle-start marker and a queue refresh racing on
    // the publication: neither RCU update may clobber the
    // other. The refresh carries a queue change the seeded
    // snapshot does not have, so a lost refresh is visible;
    // a lost marker leaves the cycle not in progress.
    let (state, _dir, _path) = decide_test_state();
    {
        let mut queue = state.queue.lock().unwrap();
        queue
            .add(
                test_entry("race-pkg", UpdateKind::Routine),
                DedupChecks::none(),
                &DryRun::new(false),
            )
            .unwrap();
    }
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let mut workers = Vec::new();
    for marker in [true, false] {
        let state = Arc::clone(&state);
        let barrier = Arc::clone(&barrier);
        let done_tx = done_tx.clone();
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            if marker {
                state.mark_cycle_started(1_700_000_000);
            } else {
                let queue = state.queue.lock().unwrap();
                refresh_published_snapshot(&state.published, &queue);
            }
            let _ = done_tx.send(());
        }));
    }
    drop(done_tx);
    barrier.wait();
    for _ in 0..2 {
        done_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("competing publication update finished");
    }
    for worker in workers {
        worker.join().expect("publication worker");
    }
    let published = state.read_published().expect("published state");
    assert!(published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(1_700_000_000));
    assert!(
        published
            .snapshot
            .entries
            .iter()
            .any(|entry| entry.package == "race-pkg"),
        "queue refresh was clobbered by the cycle marker"
    );
}

#[test]
fn snapshot_stamp_and_filed_sr_day_come_from_one_instant() {
    // The snapshot's filed-SR count and its stamp derive
    // from one captured timestamp: with the clock pinned to
    // noon, a filing made at that instant counts for the
    // snapshot's day, and the stamp falls on the same day.
    // The midnight straddle — the clock advancing between
    // two reads inside from_queue_at — is closed by
    // construction (one `now` binding); this pins the
    // boundary consistency it guarantees, so the budget
    // panel's two day-derivations (the SR count and the
    // review-action usage off snapshot_at) can never
    // disagree.
    let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 16));
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            test_entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &DryRun::new(false),
        )
        .unwrap();
    queue
        .mark_filed("foo", "1400001", &DryRun::new(false))
        .unwrap();
    let snapshot = QueueSnapshot::from_queue_at(&queue, now_unix());
    assert_eq!(snapshot.srs_filed_today, 1);
    assert_eq!(
        day_of_epoch(snapshot.snapshot_at),
        day_of_epoch(crate::observer::pinned_now().expect("clock pinned"))
    );
}

#[test]
fn publish_stamps_both_halves_from_one_instant() {
    // The publication's two halves share one captured
    // instant: with the clock pinned a second before
    // midnight UTC and the epoch ticking two seconds per
    // `now_unix` read, a publish that re-read the epoch for
    // either half would stamp it on the next day. The spend
    // and the filed-SR count are distinguishable across the
    // boundary — both belong to the pinned day and read as
    // zero on the next — so a second epoch read anywhere in
    // the publish is caught, not just a stamp mismatch.
    let _clock = crate::observer::PinnedToday::pin_at_instant(1_797_465_599);
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    queue
        .add(
            test_entry("foo", UpdateKind::Routine),
            DedupChecks::none(),
            &live,
        )
        .unwrap();
    queue.mark_filed("foo", "1400001", &live).unwrap();
    let mut settings = canned_config().observer;
    settings.model_prices.insert(
        "test-model".into(),
        crate::config::ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    let mut observer =
        Observer::initialize(&settings, path.to_str().unwrap(), &DryRun::new(true)).unwrap();
    observer
        .record_spend(
            crate::observer::BudgetClient::Obs,
            "test-model",
            crate::observer::TokenUsage {
                input: 10,
                output: 5,
            },
            &DryRun::new(true),
        )
        .unwrap();
    let state = ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: Arc::new(Mutex::new(observer)),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: "config.yaml".to_string(),
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    };
    let _tick = crate::observer::PinnedEpochTick::arm(2);
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = state.observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    let published = state.read_published().expect("published state");
    assert_eq!(published.snapshot.snapshot_at, 1_797_465_599);
    assert_eq!(published.budget.at, 1_797_465_599);
    assert_eq!(published.snapshot.srs_filed_today, 1);
    assert_eq!(published.budget.snapshot.spent_today, (15, 20));
}

#[test]
fn midnight_fallback_keeps_the_last_pair_until_both_halves_advance() {
    let (state, _dir, _path) = decide_test_state();
    let mut cache = FallbackCache::default();
    let before = 1_797_465_599;
    let after = before + 1;
    cache.take(&state, before).unwrap();
    let observer = state.observer.lock().unwrap();
    let old = cache.take(&state, after).unwrap();
    assert_eq!((old.snapshot.snapshot_at, old.budget.at), (before, before));
    drop(observer);
    let _queue = state.queue.lock().unwrap();
    let fresh = cache.take(&state, after).unwrap();
    assert_eq!(
        (fresh.snapshot.snapshot_at, fresh.budget.at),
        (after, after)
    );
}

#[test]
fn cold_fallback_recovers_under_alternating_locks() {
    let (state, _dir, _path) = decide_test_state();
    let mut cache = FallbackCache::default();
    let now = 1_797_465_600;
    let observer = state.observer.lock().unwrap();
    assert!(cache.take(&state, now).is_err());
    drop(observer);
    let _queue = state.queue.lock().unwrap();
    let fresh = cache.take(&state, now + 1).unwrap();
    assert_eq!(
        (fresh.snapshot.snapshot_at, fresh.budget.at),
        (now, now + 1)
    );
}

#[test]
fn midnight_decision_advances_queue_time_but_keeps_budget_day() {
    let _before = crate::observer::PinnedToday::pin_at_instant(1_797_465_599);
    let (state, _dir, _path) = decide_test_state();
    {
        let mut queue = state.queue.lock().unwrap();
        let live = DryRun::new(false);
        queue
            .add(
                test_entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue.mark_filed("foo", "1400001", &live).unwrap();
        state.publish(
            &queue,
            &state.observer.lock().unwrap(),
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
    }
    let _after = crate::observer::PinnedToday::pin_at_instant(1_797_465_630);
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let published = state.read_published().expect("published state");
    assert!(
        published
            .snapshot
            .entries
            .iter()
            .any(|e| e.package == "esc-pkg" && e.handoff_decision.is_some())
    );
    assert_eq!(published.budget.at, 1_797_465_599);
    assert_eq!(published.snapshot.srs_filed_today, 1);
    assert_eq!(published.snapshot.snapshot_at, 1_797_465_630);
}

#[test]
fn decide_namespace_mismatch_does_not_refresh_the_published_queue() {
    // A mismatched decision records nothing, so the
    // publication must keep the pre-decision state.
    let (state, _dir, _path) = decide_test_state();
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let published = state.read_published().expect("published state");
    let entry = published
        .snapshot
        .entries
        .iter()
        .find(|entry| entry.package == "esc-pkg")
        .expect("esc-pkg in the published snapshot");
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
}

#[test]
fn review_decide_invalid_decision_is_400() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"maybe"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
    let locked = lock_queue(&queue);
    let record = locked.find_review("default", "obs:9").unwrap();
    assert_ne!(record.status, "terminal");
    assert!(record.human_decision.is_none());
}

#[test]
fn review_decide_namespace_mismatch_is_409_before_validation() {
    // The mismatch refusal precedes decision validation: an
    // overlong decision is refused whole, never logged.
    let (queue, _dir, _path) = decide_test_queue();
    let decision = format!("x{}", "y\n".repeat(30000));
    let body = format!(
        r#"{{"instance":"default","reference":"obs:9","decision":{}}}"#,
        serde_json::to_string(&decision).unwrap()
    );
    let response = route_decide_test(
        &post_decide("/api/review-decide", &body),
        &queue,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let locked = lock_queue(&queue);
    let record = locked.find_review("default", "obs:9").unwrap();
    assert_ne!(record.status, "terminal");
    assert!(record.human_decision.is_none());
}

#[test]
fn review_decide_unknown_record_is_404() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:404","decision":"approved"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 404);
}

#[test]
fn review_decide_namespace_mismatch_writes_nothing() {
    let (queue, _dir, path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &queue,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    // The record is untouched in memory and on disk.
    let locked = lock_queue(&queue);
    let record = locked.find_review("default", "obs:9").unwrap();
    assert_ne!(record.status, "terminal");
    assert!(record.human_decision.is_none());
    drop(locked);
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    let record = reread.find_review("default", "obs:9").unwrap();
    assert_ne!(record.status, "terminal");
    assert!(record.human_decision.is_none());
}

#[test]
fn review_decide_dry_run_records_into_shadow() {
    let (queue, _dir, path) = decide_test_queue_shadow();
    let response = route_decide_test(
        &post_decide(
            "/api/review-decide",
            r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#,
        ),
        &queue,
        &live_config(),
        Some(true),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["outcome"], "recorded-shadow");
    assert_eq!(body["recorded"], true);
    assert_eq!(body["dry_run"], true);
    assert!(!path.with_file_name("queue.json").exists());
    let reread = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert!(
        reread
            .find_review("default", "obs:9")
            .unwrap()
            .human_decision
            .is_some()
    );
}

#[test]
fn run_control_on_shadow_store_is_namespace_mismatch_409() {
    // Effective live (live config, no override) against a
    // shadow store: config flipped without restart.
    let (queue, _dir, _path) = decide_test_queue_shadow();
    let mut config = live_config();
    config.report_only = false;
    let response = route_decide_test(
        &post_decide(
            "/api/item/cancel",
            r#"{"instance":"","package":"esc-pkg","expected_run_id":"run-1","expected_generation":1}"#,
        ),
        &queue,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    assert!(
        response.body.contains("namespace mismatch"),
        "{}",
        response.body
    );
}

#[test]
fn review_decide_auth_refuses_a_remote_client() {
    // The third mutation handler has the same rule: with no
    // token configured, a bearer header from a remote peer
    // is refused like any other non-loopback request. The
    // header arrives through the real parser, so the test
    // pins the whole path, not just the rule fn.
    let (queue, _dir, _path) = decide_test_queue();
    let body = r#"{"instance":"default","reference":"obs:9","decision":"approved"}"#;
    let raw = format!(
        "POST /api/review-decide HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let request = parse_request(raw.as_bytes()).unwrap();
    let response = route_decide_test(&request, &queue, &live_config(), None, Some(remote_addr()));
    assert_eq!(response.status, 403);
}

#[test]
fn decide_auth_refuses_a_remote_client_even_with_a_token() {
    // No token is configured in this harness: a bearer
    // header from a remote peer grants nothing on its own
    // and is refused like any other non-loopback request.
    // The header arrives through the real parser, so the
    // test pins the whole path, not just the rule fn. The
    // configured-token path is pinned by
    // mutation_auth_loopback_or_token.
    let (queue, _dir, _path) = decide_test_queue();
    let body =
        r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#;
    let raw = format!(
        "POST /api/decide HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let request = parse_request(raw.as_bytes()).unwrap();
    let response = route_decide_test(&request, &queue, &live_config(), None, Some(remote_addr()));
    assert_eq!(response.status, 403);
}

#[test]
fn decide_auth_refuses_a_remote_client() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &queue,
        &live_config(),
        None,
        Some(remote_addr()),
    );
    assert_eq!(response.status, 403);
}

#[test]
fn decide_remote_with_configured_token_records_wrong_token_refused() {
    let token = "0123456789abcdef0123456789abcdef";
    let (queue, _dir, path) = decide_test_queue();
    let queue_path = path.to_str().unwrap();
    let published = ArcSwap::from_pointee(PublishedState::default());
    let body =
        r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#;
    // Wrong token: refused, nothing recorded.
    let mut request = post_decide("/api/decide", body);
    request.authorization = Some("Bearer wrong".to_string());
    let response = handle_decide(
        &request,
        &queue,
        queue_path,
        &published,
        &live_config(),
        None,
        Some(remote_addr()),
        Some(token),
    );
    assert_eq!(response.status, 403);
    // The same wrong token arriving over a loopback peer —
    // the UI proxying a remote browser from the same host —
    // is refused too, as is any token when none is
    // configured: loopback never launders a presented
    // header.
    let response = handle_decide(
        &request,
        &queue,
        queue_path,
        &published,
        &live_config(),
        None,
        Some(loopback_addr()),
        Some(token),
    );
    assert_eq!(response.status, 403);
    let response = handle_decide(
        &request,
        &queue,
        queue_path,
        &published,
        &live_config(),
        None,
        Some(loopback_addr()),
        None,
    );
    assert_eq!(response.status, 403);
    // Correct token from a remote peer: records like loopback.
    request.authorization = Some(format!("Bearer {token}"));
    let response = handle_decide(
        &request,
        &queue,
        queue_path,
        &published,
        &live_config(),
        None,
        Some(remote_addr()),
        Some(token),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let locked = queue.lock().unwrap();
    let entry = locked.find("esc-pkg").unwrap();
    assert!(entry.handoff_decision.is_some(), "{entry:?}");
}

#[test]
fn decide_by_decision_revision_binds_the_current_handoff() {
    let (queue, _dir, _path) = decide_test_queue();
    let revision = {
        let locked = queue.lock().unwrap();
        decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
    };
    // The entry view carries the binding, never the raw
    // fingerprint; a non-escalated entry carries none.
    {
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        let view = entry_view(entry, &live_config(), false, &queue, &canned_snapshot());
        let decision = view.decision.as_ref().expect("escalated binding");
        assert_eq!(decision.decision_revision, revision);
        let json = serde_json::to_string(&view).unwrap();
        assert!(!json.contains("build:why?"), "{json}");
        let mut pending = entry.clone();
        pending.status = "pending".to_string();
        assert!(
            entry_view(&pending, &live_config(), false, &queue, &canned_snapshot())
                .decision
                .is_none()
        );
    }
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    assert!(
        !response.body.contains("build:why?"),
        "revision-bound response must not echo the raw fingerprint: {}",
        response.body
    );
    assert!(response.body.contains(&revision), "{}", response.body);
    let locked = queue.lock().unwrap();
    assert!(locked.find("esc-pkg").unwrap().handoff_decision.is_some());
}

#[test]
fn decision_revision_is_opaque_not_a_digest_of_the_question() {
    // Two identical questions carry different revisions:
    // the revision is a random token minted with the
    // record, never a deterministic digest a reader could
    // recompute from guessed fingerprint, evidence or
    // tried fields the served record withholds. A legacy
    // record with no revision exposes no binding.
    let make = || {
        HandoffRecord::new(
            HandoffKind::Human,
            "build",
            HandoffProgress::default(),
            vec!["tried the thing".to_string()],
            "why?",
            "withheld evidence",
            1,
            "worker-1",
            None,
        )
        .with_options(vec!["ship it".to_string()])
    };
    let (first, second) = (make(), make());
    assert_eq!(first.fingerprint, second.fingerprint);
    assert_eq!(first.evidence, second.evidence);
    assert_ne!(first.decision_revision, second.decision_revision);
    assert_eq!(first.decision_revision.len(), 64);
    let mut entry = test_entry("esc-pkg", UpdateKind::Routine);
    entry.status = "escalated".to_string();
    entry.handoff = Some(first);
    assert!(decision_revision_of(&entry).is_some());
    entry.handoff.as_mut().unwrap().decision_revision.clear();
    assert!(decision_revision_of(&entry).is_none());
    assert!(!decision_binding_matches("", &entry));
    // A redacted handoff (OCR NO-GO evidence withheld in
    // the served record) still binds by its revision, and
    // the revision is no digest of the withheld fields a
    // reader could recompute from a guess.
    let mut redacted = test_entry("esc-pkg", UpdateKind::Routine);
    redacted.status = "escalated".to_string();
    let mut handoff = make();
    handoff.evidence = "OCR NO-GO: withheld finding".to_string();
    let revision = handoff.decision_revision.clone();
    redacted.handoff = Some(handoff);
    let served = served_entry(&redacted, &live_config());
    assert_eq!(served.handoff.as_ref().unwrap().evidence, "[withheld]");
    assert_eq!(decision_revision_of(&redacted).unwrap(), revision);
    use sha2::{Digest as _, Sha256};
    for guess in [
        "build:why?",
        "OCR NO-GO: withheld finding",
        "tried the thing",
    ] {
        let digest = Sha256::digest(guess.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        assert_ne!(revision, digest);
    }
}

#[test]
fn decide_by_decision_revision_rejects_a_replaced_question() {
    // Replacing the handoff — same step and unknown,
    // changed options and escalation reason — mints a new
    // opaque revision and voids the viewed one.
    let (queue, _dir, _path) = decide_test_queue();
    let viewed_revision = {
        let locked = queue.lock().unwrap();
        let entry = locked.find("esc-pkg").unwrap();
        entry_view(entry, &live_config(), false, &queue, &canned_snapshot())
            .decision
            .expect("escalated binding")
            .decision_revision
    };
    {
        // Replacement: same step and unknown, changed
        // options and reason.
        let mut locked = queue.lock().unwrap();
        let replacement = HandoffRecord::new(
            HandoffKind::Human,
            "build",
            HandoffProgress::default(),
            vec![],
            "why?",
            "",
            2,
            "worker-2",
            None,
        )
        .with_options(vec!["ship it".to_string(), "drop it".to_string()]);
        locked
            .escalate_with_handoff_for(
                "esc-pkg",
                "",
                "a different reason",
                Some(replacement),
                &DryRun::new(false),
            )
            .unwrap();
    }
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"","decision_revision":"{viewed_revision}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(parsed["error"], "stale decision");
    assert_eq!(parsed["kind"], "stale_decision");
    let locked = queue.lock().unwrap();
    let entry = locked.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
}

#[test]
fn decide_by_wrong_or_ambiguous_decision_revision_refuses() {
    let (queue, _dir, _path) = decide_test_queue();
    let wrong = "0".repeat(64);
    let revision = {
        let locked = queue.lock().unwrap();
        decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
    };
    for (body, status) in [
        // A revision that binds nothing current is stale.
        (
            format!(
                r#"{{"package":"esc-pkg","instance":"","decision_revision":"{wrong}","decision":"retry","decided_by":"tom"}}"#
            ),
            409,
        ),
        // Hash without the viewed instance: unbound, refused.
        (
            format!(
                r#"{{"package":"esc-pkg","decision_revision":"{}","decision":"retry","decided_by":"tom"}}"#,
                revision
            ),
            400,
        ),
        // Both bindings: ambiguous, never resolved by picking one.
        (
            format!(
                r#"{{"package":"esc-pkg","fingerprint":"build:why?","decision_revision":"{}","decision":"retry","decided_by":"tom"}}"#,
                revision
            ),
            400,
        ),
        // Neither binding.
        (
            r#"{"package":"esc-pkg","decision":"retry","decided_by":"tom"}"#.to_string(),
            400,
        ),
    ] {
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, status, "{body}: {}", response.body);
    }
    let locked = queue.lock().unwrap();
    let entry = locked.find("esc-pkg").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(entry.handoff_decision.is_none());
}

#[test]
fn decide_missing_entry_status_differs_by_binding() {
    // Missing entry: a direct fingerprint decide is 404
    // (nothing to decide on); a revision-bound decide is 409
    // stale (the viewed question no longer resolves). A
    // direct fingerprint mismatch on an existing entry is a
    // plain 400 refusal, not stale.
    let (queue, _dir, _path) = decide_test_queue();
    let revision = {
        let locked = queue.lock().unwrap();
        decision_revision_of(locked.find("esc-pkg").unwrap()).unwrap()
    };
    for (body, status, error) in [
        (
            r#"{"package":"missing","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#
                .to_string(),
            404,
            "no such item",
        ),
        (
            format!(
                r#"{{"package":"missing","instance":"","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
            ),
            409,
            "stale decision",
        ),
        (
            format!(
                r#"{{"package":"esc-pkg","instance":"other","decision_revision":"{revision}","decision":"retry","decided_by":"tom"}}"#
            ),
            409,
            "stale decision",
        ),
        (
            r#"{"package":"esc-pkg","fingerprint":"build:other?","decision":"retry","decided_by":"tom"}"#
                .to_string(),
            400,
            "bad request",
        ),
    ] {
        let response = route_decide_test(
            &post_decide("/api/decide", &body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        );
        assert_eq!(response.status, status, "{body}: {}", response.body);
        let parsed: serde_json::Value = serde_json::from_str(&response.body).unwrap();
        assert_eq!(parsed["error"], error, "{body}");
        if error == "stale decision" {
            assert_eq!(parsed["kind"], "stale_decision", "{body}");
        } else {
            assert!(parsed.get("kind").is_none(), "{body}: {parsed}");
        }
    }
}

#[test]
fn decide_by_revision_binds_the_named_instance_and_refuses_hotfix() {
    // One package on three instances, each escalated on
    // the identical fingerprint; the third is Hotfix.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    for (instance, kind) in [
        ("one", UpdateKind::Routine),
        ("other", UpdateKind::Routine),
        ("hot", UpdateKind::Hotfix),
    ] {
        let mut entry = test_entry("esc-pkg", kind);
        entry.instance = instance.to_string();
        entry.status = "escalated".to_string();
        entry.handoff = Some(HandoffRecord::new(
            HandoffKind::Human,
            "build",
            HandoffProgress::default(),
            vec![],
            "why?",
            "",
            1,
            "worker-1",
            None,
        ));
        queue
            .add(entry, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
    }
    queue.save(&DryRun::new(false)).unwrap();
    let queue = Mutex::new(queue);
    // No decision binding is exposed for a Hotfix entry.
    {
        let locked = queue.lock().unwrap();
        let hotfix = locked.find_for("esc-pkg", "hot").unwrap().clone();
        drop(locked);
        assert!(
            entry_view(&hotfix, &live_config(), false, &queue, &canned_snapshot())
                .decision
                .is_none()
        );
    }
    let (hot_revision, other_revision) = {
        let locked = queue.lock().unwrap();
        (
            decision_revision_of(locked.find_for("esc-pkg", "hot").unwrap()).unwrap(),
            decision_revision_of(locked.find_for("esc-pkg", "other").unwrap()).unwrap(),
        )
    };
    assert_ne!(hot_revision, other_revision);
    // The Hotfix instance's revision decide is refused and
    // records nothing.
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"hot","decision_revision":"{hot_revision}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 409, "{}", response.body);
    // Naming the second instance unparks that entry only,
    // never the first package match.
    let body = format!(
        r#"{{"package":"esc-pkg","instance":"other","decision_revision":"{other_revision}","decision":"retry","decided_by":"tom"}}"#
    );
    let response = route_decide_test(
        &post_decide("/api/decide", &body),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    let locked = queue.lock().unwrap();
    let first = locked.find_for("esc-pkg", "one").unwrap();
    assert_eq!(first.status, "escalated");
    assert!(first.handoff_decision.is_none());
    let other = locked.find_for("esc-pkg", "other").unwrap();
    assert_eq!(other.status, "pending");
    assert!(other.handoff_decision.is_some());
}

#[test]
fn decide_wrong_method_is_405() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &get("/api/decide"),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 405);
    let response = route_decide_test(
        &get("/api/review-decide"),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 405);
}

#[test]
fn decide_wrong_content_type_is_415() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide_content_type(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
            Some("text/plain"),
        ),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 415);
}

#[test]
fn decide_malformed_json_is_400() {
    let (queue, _dir, _path) = decide_test_queue();
    let response = route_decide_test(
        &post_decide("/api/decide", "{not json"),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
    let response = route_decide_test(
        &post_decide("/api/review-decide", "{not json"),
        &queue,
        &live_config(),
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 400);
}

#[test]
fn mutation_auth_loopback_or_token() {
    let token = "0123456789abcdef0123456789abcdef";
    let header = format!("Bearer {token}");
    // Loopback without a presented header is authorized
    // with or without a configured token.
    assert_eq!(
        mutation_authorized(Some(loopback_addr()), None, None),
        Some(MutationAuth::Loopback)
    );
    assert_eq!(
        mutation_authorized(Some(loopback_addr()), None, Some(token)),
        Some(MutationAuth::Loopback)
    );
    // A presented header must validate even on loopback:
    // the UI forwards a remote browser's header over its
    // loopback hop, so a wrong token — or any token when
    // none is configured — is refused, never laundered.
    assert_eq!(
        mutation_authorized(Some(loopback_addr()), Some(&header), Some(token)),
        Some(MutationAuth::Token)
    );
    for (authorization, configured) in [
        (Some("Bearer wrong"), Some(token)),
        (Some(header.as_str()), None),
        (Some("Bearer anything"), None),
        (Some("Basic abc"), Some(token)),
        (Some(""), None),
    ] {
        assert_eq!(
            mutation_authorized(Some(loopback_addr()), authorization, configured),
            None,
            "{authorization:?} / {configured:?}"
        );
    }
    // Non-loopback needs the configured token, exactly.
    assert_eq!(
        mutation_authorized(Some(remote_addr()), Some(&header), Some(token)),
        Some(MutationAuth::Token)
    );
    assert_eq!(
        mutation_authorized(None, Some(&header), Some(token)),
        Some(MutationAuth::Token)
    );
    for (authorization, configured) in [
        (None, Some(token)),
        (Some("Bearer wrong"), Some(token)),
        (Some(header.as_str()), None),
        (Some(token), Some(token)),
        (Some("Bearer"), Some(token)),
        (Some("Basic abc"), Some(token)),
    ] {
        assert_eq!(
            mutation_authorized(Some(remote_addr()), authorization, configured),
            None,
            "{authorization:?} / {configured:?}"
        );
    }
    // Configured-token validation fails closed.
    assert!(valid_mutation_token(token));
    assert!(!valid_mutation_token("short"));
    // ASCII printable only: a browser header value is a
    // ByteString, so a non-ASCII token could never be
    // presented through the form.
    assert!(!valid_mutation_token(&"\u{e9}".repeat(32)));
    assert!(bearer_token(Some(&format!("Bearer {}", "\u{e9}".repeat(32)))).is_none());
    assert!(valid_mutation_token(&"a".repeat(512)));
    assert!(!valid_mutation_token(&"a".repeat(513)));
    assert!(!valid_mutation_token("0123456789abcdef 0123456789abcdef"));
    assert_eq!(mutation_token_from(None, None).unwrap(), None);
    assert_eq!(
        mutation_token_from(Some(token), None).unwrap().as_deref(),
        Some(token)
    );
    assert!(mutation_token_from(Some("short"), None).is_err());
    assert!(mutation_token_from(Some(token), Some("/tmp/token")).is_err());
    assert!(mutation_token_from(None, Some("/nonexistent/token")).is_err());
    // API reads judge by the same gate: a bridge neighbour
    // without the token reads nothing.
    assert!(read_authorized(Some(loopback_addr()), None, Some(token)));
    assert!(read_authorized(
        Some(remote_addr()),
        Some(&header),
        Some(token)
    ));
    assert!(!read_authorized(Some(remote_addr()), None, Some(token)));
    assert!(!read_authorized(Some(remote_addr()), None, None));
    assert!(!read_authorized(
        Some(remote_addr()),
        Some("Bearer <redacted>"),
        Some(token)
    ));
}

#[test]
fn parser_origin_gate_admits_remote_same_origin_mutation_only() {
    // A non-loopback browser on the UI's own origin parses
    // (the bearer check still decides); the same origin
    // from a loopback peer is a DNS-rebound site and is
    // refused, as is a cross-origin remote post.
    let raw = b"POST /api/decide?token=secret-token-value HTTP/1.1\r\nHost: 192.168.1.50:8080\r\nOrigin: http://192.168.1.50:8080\r\nSec-Fetch-Site: same-origin\r\nAuthorization: Bearer x\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let mut reader: &[u8] = raw;
    assert!(
        read_request(
            &mut reader,
            Instant::now() + Duration::from_secs(60),
            Some(remote_addr()),
        )
        .is_ok()
    );
    let mut reader: &[u8] = raw;
    assert!(
        read_request(
            &mut reader,
            Instant::now() + Duration::from_secs(60),
            Some(loopback_addr()),
        )
        .is_err()
    );
    let raw = b"POST /api/decide HTTP/1.1\r\nHost: 192.168.1.50:8080\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
    let mut reader: &[u8] = raw;
    assert!(
        read_request(
            &mut reader,
            Instant::now() + Duration::from_secs(60),
            Some(remote_addr()),
        )
        .is_err()
    );
}

#[test]
fn parser_captures_the_authorization_header() {
    // The bearer header is captured for the mutation auth
    // rule; a duplicate is ambiguous and malformed, never
    // resolved by picking one.
    let request = parse_request(
        b"POST /api/priority HTTP/1.1\r\nAuthorization: Bearer abc\r\nContent-Length: 2\r\n\r\n{}",
    )
    .unwrap();
    assert_eq!(request.authorization.as_deref(), Some("Bearer abc"));
    assert!(
        parse_request(
            b"POST /api/priority HTTP/1.1\r\nAuthorization: Bearer abc\r\nAuthorization: Bearer def\r\nContent-Length: 2\r\n\r\n{}",
        )
        .is_err()
    );
}

#[test]
fn loopback_only_mutation_paths_are_the_token_exclusions() {
    for path in [
        "/api/update-check",
        "/api/item/cancel",
        "/api/item/retry",
        "/api/scope/preview",
        "/api/scope/apply",
    ] {
        assert!(is_loopback_only_mutation_path(path), "{path}");
        assert!(is_mutation_path(path), "{path}");
    }
    for path in [
        "/api/priority",
        "/api/decide",
        "/api/review-decide",
        "/api/scope",
    ] {
        assert!(!is_loopback_only_mutation_path(path), "{path}");
    }
    // The route set adds the scope page and scope read
    // to the mutations; nothing else is loopback-only.
    for path in [
        "/scope",
        "/api/scope",
        "/api/scope/preview",
        "/api/scope/apply",
        "/api/update-check",
        "/api/item/cancel",
        "/api/item/retry",
    ] {
        assert!(is_loopback_only_route(path), "{path}");
    }
    for path in ["/", "/api/priority", "/api/decide", "/api/review-decide"] {
        assert!(!is_loopback_only_route(path), "{path}");
    }
}

#[test]
fn http_request_debug_redacts_the_authorization_header() {
    let request = parse_request(
        b"POST /api/decide HTTP/1.1\r\nAuthorization: Bearer synthetic-debug-token-12345\r\nContent-Length: 2\r\n\r\n{}",
    )
    .unwrap();
    let debug = format!("{request:?}");
    assert!(!debug.contains("synthetic-debug-token-12345"), "{debug}");
    assert!(!debug.contains("Bearer"), "{debug}");
    assert!(debug.contains("<redacted>"), "{debug}");
}

#[test]
fn priority_round_trip_stores_through_the_shared_fn() {
    let (response, text, _dir) = post_priority_on_temp_config(
        r#"{"handle":"alpha","priority":"security"}"#,
        "",
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["handle"], "alpha");
    assert_eq!(body["priority"], "security");
    assert_eq!(body["effective"], "security");
    assert_eq!(body["next_cycle_within_secs"], 600);
    assert!(body.get("warning").is_none(), "body was: {body}");
    // The file carries the override, and a fresh load reads
    // it back at the stored priority: the handler stores
    // through the same `set_priority_override` the CLI uses.
    assert!(text.contains("priority_overrides:"), "config was: {text}");
    assert!(text.contains("alpha:security"), "config was: {text}");
    assert_eq!(
        crate::config::load_config_text(&text)
            .unwrap()
            .priority_override("alpha"),
        Some(crate::config::Priority::Security)
    );
}

#[test]
fn priority_round_trip_on_a_record_handle() {
    // obs:2 is a hotfix record by default, so the override
    // demotes it to routine.
    let (response, text, _dir) = post_priority_on_temp_config(
        r#"{"handle":"obs:2","priority":"routine"}"#,
        "",
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["handle"], "obs:2");
    assert_eq!(body["effective"], "routine");
    assert!(text.contains("obs:2:routine"), "config was: {text}");
}

#[test]
fn priority_read_back_refusal_leaves_the_file_untouched() {
    // The existing entry names an invalid priority word, so
    // the upsert result would not validate: the shared fn
    // refuses, the handler answers 500, and the file is
    // byte-identical.
    let initial = "priority_overrides:\n  - vim:urgent\n";
    let (response, text, _dir) = post_priority_on_temp_config(
        r#"{"handle":"kernel","priority":"hotfix"}"#,
        initial,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 500);
    assert_eq!(text, initial);
}

#[test]
fn priority_missing_config_file_is_500() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("missing.yaml");
    let response = route_priority_test(
        &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
        &canned_snapshot(),
        &canned_config(),
        path.to_str().unwrap(),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 500);
    assert!(!path.exists());
}

#[test]
fn priority_unknown_handle_warns_but_stores() {
    let (response, text, _dir) = post_priority_on_temp_config(
        r#"{"handle":"not-queued","priority":"hotfix"}"#,
        "",
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["warning"], "no current item matches this handle");
    assert!(text.contains("not-queued:hotfix"), "config was: {text}");
}

#[test]
fn priority_live_queue_handle_added_this_cycle_is_known() {
    // A handle added by the current cycle is in the live
    // queue but not yet in the published snapshot: the
    // lookup reads the live queue, so the mutation knows the
    // handle and warns about nothing.
    let snapshot = canned_snapshot();
    let mut live_entries = snapshot.entries.clone();
    live_entries.push(test_entry("new-pkg", UpdateKind::Routine));
    let (response, text, _dir) = post_priority_on_temp_config_with_live(
        r#"{"handle":"new-pkg","priority":"hotfix"}"#,
        "",
        &snapshot,
        &live_entries,
        &snapshot.reviews,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert!(body.get("warning").is_none(), "body was: {body}");
    assert!(text.contains("new-pkg:hotfix"), "config was: {text}");
}

#[test]
fn priority_handle_decided_away_this_cycle_warns() {
    // A handle decided away this cycle is in the published
    // snapshot but no longer in the live queue: the lookup
    // reads the live queue, so the mutation warns that no
    // current item matches — and still stores the override.
    let snapshot = canned_snapshot();
    let live_entries: Vec<QueueEntry> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.package != "alpha")
        .cloned()
        .collect();
    let (response, text, _dir) = post_priority_on_temp_config_with_live(
        r#"{"handle":"alpha","priority":"security"}"#,
        "",
        &snapshot,
        &live_entries,
        &snapshot.reviews,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(body["warning"], "no current item matches this handle");
    assert!(text.contains("alpha:security"), "config was: {text}");
}

#[test]
fn priority_snapshot_fallback_when_cycle_holds_the_lock() {
    // While a cycle holds the queue lock the live queue
    // cannot be read, so the lookup falls back to the
    // published snapshot: a handle the snapshot knows reads
    // as known, with no warning.
    let snapshot = canned_snapshot();
    let (queue, _dir) = live_queue_for(&snapshot.entries, &snapshot.reviews);
    let config_dir = crate::test_support::test_tempdir().unwrap();
    let config_path = config_dir.path().join("config.yaml");
    std::fs::write(&config_path, "").unwrap();
    let _held = queue.lock().unwrap();
    let response = route_priority_on_queue(
        &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
        &snapshot,
        &queue,
        &canned_config(),
        config_path.to_str().unwrap(),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    let body: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert!(body.get("warning").is_none(), "body was: {body}");
}

#[test]
fn priority_remote_client_is_refused() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "").unwrap();
    let path_str = path.to_str().unwrap();
    // No header: 403.
    let response = route_priority_test(
        &post_priority(r#"{"handle":"alpha","priority":"security"}"#),
        &canned_snapshot(),
        &canned_config(),
        path_str,
        Some(remote_addr()),
    );
    assert_eq!(response.status, 403);
    // A bearer header does not open it: no token is
    // configured in this harness.
    // The header arrives through the real parser, so the test
    // pins the whole path, not just the rule fn.
    let body = r#"{"handle":"alpha","priority":"security"}"#;
    let raw = format!(
        "POST /api/priority HTTP/1.1\r\nAuthorization: Bearer <redacted>\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let request = parse_request(raw.as_bytes()).unwrap();
    let response = route_priority_test(
        &request,
        &canned_snapshot(),
        &canned_config(),
        path_str,
        Some(remote_addr()),
    );
    assert_eq!(response.status, 403);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
}

#[test]
fn priority_text_plain_content_type_is_415_and_stores_nothing() {
    // The CSRF case: a cross-origin text/plain POST carries a
    // well-formed JSON body, but the content type is not JSON.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "").unwrap();
    let response = route_priority_test(
        &post_priority_content_type(
            r#"{"handle":"alpha","priority":"security"}"#,
            Some("text/plain"),
        ),
        &canned_snapshot(),
        &canned_config(),
        path.to_str().unwrap(),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 415);
    assert_eq!(
        response.body,
        "{\"error\":\"unsupported media type, use application/json\"}\n"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
}

#[test]
fn priority_missing_content_type_is_415() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "").unwrap();
    let response = route_priority_test(
        &post_priority_content_type(r#"{"handle":"alpha","priority":"security"}"#, None),
        &canned_snapshot(),
        &canned_config(),
        path.to_str().unwrap(),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 415);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
}

#[test]
fn priority_json_content_type_with_parameters_is_accepted() {
    // Parameters (and case) do not change the media type.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "").unwrap();
    let response = route_priority_test(
        &post_priority_content_type(
            r#"{"handle":"alpha","priority":"security"}"#,
            Some("Application/JSON; charset=utf-8"),
        ),
        &canned_snapshot(),
        &canned_config(),
        path.to_str().unwrap(),
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    assert!(
        std::fs::read_to_string(&path)
            .unwrap()
            .contains("alpha:security"),
        "config was not stored"
    );
}

#[test]
fn json_content_type_names_json_only() {
    assert!(is_json_content_type(Some("application/json")));
    assert!(is_json_content_type(Some(
        "Application/JSON; charset=utf-8"
    )));
    assert!(is_json_content_type(Some("  application/json  ")));
    assert!(!is_json_content_type(None));
    assert!(!is_json_content_type(Some("text/plain")));
    assert!(!is_json_content_type(Some("application/json-patch+json")));
    assert!(!is_json_content_type(Some("")));
}

#[test]
fn priority_malformed_bodies_are_400() {
    for body in [
        "{not json",
        "{}",
        r#"{"handle":"alpha"}"#,
        r#"{"priority":"security"}"#,
        r#"{"handle":"alpha","priority":"urgent"}"#,
        r#"{"handle":"my pkg","priority":"security"}"#,
        r#"{"handle":"","priority":"security"}"#,
        r#"{"handle":42,"priority":"security"}"#,
        // Unknown fields refuse, never drop: a presented
        // field this endpoint does not honor must not be
        // silently ignored beside a valid body.
        r#"{"handle":"alpha","priority":"security","bogus":1}"#,
        r#"{"handle":"alpha","priority":"security","fingerprint_hash":"abc"}"#,
        // Duplicate keys refuse, never last-wins.
        r#"{"handle":"alpha","priority":"routine","priority":"security"}"#,
        r#"{"handle":"beta","handle":"alpha","priority":"security"}"#,
        // The wire shape is an object, never a positional
        // array struct deserialization would accept.
        r#"["alpha","security"]"#,
    ] {
        let (response, _text, _dir) = post_priority_on_temp_config(body, "", Some(loopback_addr()));
        assert_eq!(response.status, 400, "body was: {body}");
    }
}

#[test]
fn queue_rows_carry_board_phase_stale_and_ask() {
    // The board fields on the row: a working entry reads its
    // lock step as the phase, a stale lock marks stale, an
    // escalated entry reads waiting-user with the ask, and a
    // review record carries none of them. Staleness reads the
    // current time, not the snapshot stamp, so lock times are
    // relative to wall time here.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let now = now_unix();
    let mut working = test_entry("working", UpdateKind::Routine);
    working.status = "in_progress".to_string();
    working.lock = Some(ItemLock::new("worker-1", now));
    let row = entry_row(
        &working,
        &snapshot,
        &config.prepare_priority_overrides(),
        now,
    );
    assert_eq!(row.phase, "updating");
    assert!(!row.stale);
    assert_eq!(row.ask, None);
    let mut stale = test_entry("stale", UpdateKind::Routine);
    stale.status = "in_progress".to_string();
    stale.lock = Some(ItemLock::new("worker-1", now - 3600));
    let row = entry_row(&stale, &snapshot, &config.prepare_priority_overrides(), now);
    assert_eq!(row.phase, "updating");
    assert!(row.stale);
    let mut waiting = test_entry("waiting", UpdateKind::Routine);
    waiting.status = "escalated".to_string();
    waiting.handoff = Some(
        HandoffRecord::new(
            HandoffKind::Human,
            "updating",
            HandoffProgress::default(),
            Vec::new(),
            "which path?",
            "no devel project",
            1,
            "worker-1",
            None,
        )
        .with_options(vec!["drop it".to_string(), "ship it".to_string()]),
    );
    let row = entry_row(
        &waiting,
        &snapshot,
        &config.prepare_priority_overrides(),
        now,
    );
    assert_eq!(row.phase, "waiting-user");
    assert!(!row.stale);
    assert_eq!(row.ask.as_deref(), Some("which path?"));
    // A pending entry carrying a handoff (fix-work routing)
    // shows no ask: the question belongs to waiting-user only.
    let mut routing = test_entry("routing", UpdateKind::Routine);
    routing.handoff = Some(
        HandoffRecord::new(
            HandoffKind::Human,
            "fixing",
            HandoffProgress::default(),
            Vec::new(),
            "which fix?",
            "fix-work routing",
            1,
            "worker-1",
            None,
        )
        .with_options(vec!["drop it".to_string(), "ship it".to_string()]),
    );
    let row = entry_row(
        &routing,
        &snapshot,
        &config.prepare_priority_overrides(),
        now,
    );
    assert_eq!(row.phase, "queued");
    assert_eq!(row.ask, None);
    // Skipped work is off the board: a done entry without an
    // SR projects as no phase, never queued.
    let mut skipped = test_entry("skipped", UpdateKind::Routine);
    skipped.status = "done".to_string();
    let row = entry_row(
        &skipped,
        &snapshot,
        &config.prepare_priority_overrides(),
        now,
    );
    assert_eq!(row.phase, "");
    assert_eq!(row.state, "done");
    let record = test_record("obs:9", "default");
    let row = record_row(&record, &config.prepare_priority_overrides(), now_unix());
    assert_eq!(row.phase, "");
    assert!(!row.stale);
    assert_eq!(row.ask, None);
}

fn spend_row(package: &str, cost_micros: u64) -> TokenAttribution {
    TokenAttribution {
        package: package.into(),
        step: "build".to_string(),
        model: "test-model".to_string(),
        backend: "opencode".to_string(),
        input: 100,
        output: 50,
        cache_read: 20,
        cache_write: 5,
        cost_micros,
        overflow: Some(false),
        overflow_unknown: false,
    }
}

#[test]
fn api_budget_preserves_complete_attribution_until_paging_is_requested() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    budget.snapshot.attribution_today = (0..26)
        .map(|i| spend_row(&format!("pkg{i:02}"), i))
        .collect();
    budget.snapshot.attribution_month = budget.snapshot.attribution_today.clone();
    budget
        .snapshot
        .attribution_month
        .push(spend_row("yesterday", 99));
    let fetch = |url: &str| {
        let response = route_test_with_budget(&get(url), &snapshot, &budget, &config);
        assert_eq!(response.status, 200);
        serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
    };
    let default = fetch("/api/budget");
    let first = fetch("/api/budget?page=1");
    let second = fetch("/api/budget?page=2");
    for (period, rows) in [
        ("today", &budget.snapshot.attribution_today),
        ("month", &budget.snapshot.attribution_month),
    ] {
        let key = format!("attribution_{period}");
        assert_eq!(default["package_coverage"][period]["rows_paged"], false);
        assert_eq!(first["package_coverage"][period]["rows_paged"], true);
        let golden: Vec<_> = rows
            .iter()
            .map(|row| {
                serde_json::json!({
                    "package": row.package, "step": "build", "model": "test-model",
                    "backend": "opencode", "input": 100, "output": 50,
                    "cache_read": 20, "cache_write": 5, "cost_micros": row.cost_micros,
                })
            })
            .collect();
        assert_eq!(default[&key], serde_json::json!(golden));
        assert_eq!(first[&key], serde_json::json!(&golden[..25]));
        assert_eq!(second[&key], serde_json::json!(&golden[25..]));
        assert_eq!(
            default["package_totals"][period],
            first["package_totals"][period]
        );
        assert_eq!(second["package_coverage"][period]["rows"], rows.len());
    }
}

#[test]
fn spend_pages_count_full_filtered_totals_before_slicing() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    for index in 0..26 {
        budget
            .snapshot
            .attribution_month
            .push(spend_row(&format!("pkg{index:02}"), 1));
        let mut row = spend_row("foo", 1);
        row.step = format!("step{index:02}");
        budget.snapshot.attribution_month.push(row);
    }
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let page = parse_query("period=month&page=2");
    let json = serde_json::to_value(budget_response(&panel, &page)).unwrap();
    assert_eq!(json["package_totals"]["month"].as_array().unwrap().len(), 2);
    assert_eq!(json["package_totals"]["month"][0]["package"], "pkg24");
    let html = spend::render(&panel, &page);
    assert!(html.contains("pkg24"));
    assert!(!html.contains("pkg23"));
    // Both spend navs (period and pagination) get the flex
    // layout and link spacing, and numeric cells align
    // right on the cells themselves: the theme sheet sets
    // th/td text-align, so table inheritance cannot do it.
    assert!(html.contains("<nav aria-label=\"Spend pages\">"));
    // The shared head meta (data-URI favicon beside the
    // theme-color pair) and skip link every full page
    // carries, exactly once each.
    assert!(html.contains(&super::theme::page_head_meta()));
    assert_eq!(html.matches("theme-color").count(), 2);
    assert_eq!(html.matches(super::theme::SKIP_LINK).count(), 1);
    assert!(html.contains(r#"<main id="main" tabindex="-1">"#));
    for rule in [
        "nav[aria-label=\"Spend period\"], nav[aria-label=\"Spend pages\"]",
        "nav[aria-label=\"Spend period\"] a, nav[aria-label=\"Spend pages\"] a",
        "th, td { text-align: right;",
    ] {
        assert!(
            super::theme::rule_present(&html, rule),
            "spend sheet must carry {rule}"
        );
    }
    let detail = parse_query("package=foo&page=2");
    let json = serde_json::to_value(budget_response(&panel, &detail)).unwrap();
    assert_eq!(json["package_totals"]["month"][0]["cost_micros"], 26);
    assert_eq!(json["attribution_month"].as_array().unwrap().len(), 1);
    let html = spend::render(&panel, &detail);
    assert!(html.contains("$0.000026"));
    assert!(html.contains("step25"));
    assert!(!html.contains("step24"));
    let past = parse_query("package=foo&page=3");
    let json = serde_json::to_value(budget_response(&panel, &past)).unwrap();
    assert_eq!(json["package_coverage"]["month"]["rows"], 26);
    assert_eq!(json["attribution_month"], serde_json::json!([]));
    assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
    let html = spend::render(&panel, &past);
    assert!(html.contains("Page unavailable"));
    assert!(!html.contains("$0.000026"));
    assert!(
        spend::render(&panel, &parse_query(&format!("page={}", usize::MAX))).contains("First Page")
    );
}

#[test]
fn ambiguous_historical_attribution_is_unknown_without_changing_legacy_json() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    let legacy = serde_json::json!({
        "package":"old", "step":"build", "model":"test-model", "backend":"z",
        "input":u64::MAX, "cache_read":1, "cache_write":0, "output":0, "cost_micros":u64::MAX
    });
    budget.snapshot.attribution_month = vec![
        serde_json::from_value(legacy.clone()).unwrap(),
        spend_row("exact", u64::MAX),
    ];
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let all = serde_json::to_value(budget_response(&panel, &[])).unwrap();
    assert_eq!(all["attribution_month"][0], legacy);
    assert_eq!(all["package_coverage"]["month"]["status"], "unknown");
    assert_eq!(
        all["package_coverage"]["month"]["unknown_packages"],
        serde_json::json!(["old"])
    );
    assert_eq!(all["package_totals"]["month"].as_array().unwrap().len(), 1);
    assert_eq!(all["package_totals"]["month"][0]["package"], "exact");
    let filter = parse_query("package=old");
    let json = serde_json::to_value(budget_response(&panel, &filter)).unwrap();
    assert_eq!(json["attribution_month"][0]["overflow_unknown"], true);
    assert!(json["attribution_month"][0].get("overflow").is_none());
    assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
    let html = spend::render(&panel, &filter);
    assert!(html.contains("<td>Unknown (legacy data)</td>"));
    assert!(!html.contains("$18446744073709.551615"));
    assert!(html.contains("accuracy unknown"));
    assert!(!html.contains("Arithmetic overflow"));
}

#[test]
fn spend_overflow_preserves_distinct_counts_and_filtered_evidence() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    let mut clamped = spend_row("foo", u64::MAX);
    clamped.overflow = Some(true);
    budget.snapshot.attribution_month = vec![clamped, spend_row("bar", 1)];
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let all = serde_json::to_value(budget_response(&panel, &[])).unwrap();
    assert_eq!(all["package_coverage"]["month"]["packages"], 2);
    assert_eq!(all["package_coverage"]["month"]["status"], "overflow");
    assert_eq!(
        all["attribution_month"][0],
        serde_json::json!({
            "package": "foo", "step": "build", "model": "test-model",
            "backend": "opencode", "input": 100, "output": 50,
            "cache_read": 20, "cache_write": 5, "cost_micros": u64::MAX,
        })
    );
    assert_eq!(all["package_totals"]["month"][0]["package"], "bar");
    assert_eq!(
        all["package_coverage"]["month"]["overflow_packages"],
        serde_json::json!(["foo"])
    );
    let html = spend::render(&panel, &[]);
    assert!(html.contains("package=foo\""));
    assert!(html.contains("package=bar\""));
    assert!(html.contains("$0.000001"));
    let filter = parse_query("package=foo");
    let json = serde_json::to_value(budget_response(&panel, &filter)).unwrap();
    assert_eq!(json["attribution_month"][0]["overflow"], true);
    assert_eq!(json["package_coverage"]["month"]["status"], "overflow");
    assert_eq!(json["package_coverage"]["month"]["packages"], 1);
    assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
    let detail = spend::render(&panel, &filter);
    assert!(detail.contains("overflow; values clamped"));
    assert!(detail.contains("<td>Unavailable (overflow)</td>"));
    assert!(!detail.contains("$18446744073709.551615"));
    let other = serde_json::to_value(budget_response(&panel, &parse_query("package=bar"))).unwrap();
    assert_eq!(other["package_totals"]["month"][0]["cost_micros"], 1);

    for i in 0..24 {
        budget
            .snapshot
            .attribution_month
            .push(spend_row(&format!("pkg{i}"), 1));
    }
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    assert!(!spend::render(&panel, &[]).contains("package=foo\""));
    let page = parse_query("page=2");
    assert!(spend::render(&panel, &page).contains("package=foo\""));
    assert_eq!(
        serde_json::to_value(budget_response(&panel, &page)).unwrap()["package_coverage"]["month"]
            ["overflow_packages"],
        serde_json::json!(["foo"])
    );
}

#[test]
fn spend_preserves_both_signals_when_month_merges_the_same_key_in_either_order() {
    let _clock = crate::observer::PinnedToday::pin_at((2026, 1, 6));
    let snapshot = canned_snapshot();
    let config = canned_config();
    let legacy = serde_json::json!({
        "package":"mixed", "step":"build", "model":"test-model", "backend":"z",
        "input":u64::MAX, "output":0, "cache_read":0, "cache_write":0, "cost_micros":1
    });
    let mut clamped = legacy.clone();
    clamped["input"] = 0.into();
    clamped["output"] = u64::MAX.into();
    clamped["overflow"] = true.into();
    for (monday, tuesday) in [(&legacy, &clamped), (&clamped, &legacy)] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let ledger = serde_json::json!({
            "version": crate::observer::BUDGET_LEDGER_VERSION,
            "month": "2026-01",
            "days": {
                "2026-01-05": {"attribution": [monday]},
                "2026-01-06": {"attribution": [tuesday]},
            },
            "carries": {}
        });
        std::fs::write(dir.path().join("budget.json"), ledger.to_string()).unwrap();
        let observer = test_observer(dir.path().join("queue.json").to_str().unwrap());
        let mut budget = canned_budget();
        budget.snapshot = observer.lock().unwrap().snapshot();
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let query = parse_query("period=month&package=mixed");
        let json = serde_json::to_value(budget_response(&panel, &query)).unwrap();
        let coverage = &json["package_coverage"]["month"];
        assert_eq!(coverage["rows"], 1);
        assert_eq!(coverage["packages"], 1);
        assert_eq!(coverage["has_overflow"], true);
        assert_eq!(coverage["has_unknown"], true);
        assert_eq!(coverage["overflow_packages"], serde_json::json!(["mixed"]));
        assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        assert_eq!(json["attribution_month"][0]["overflow"], true);
        assert_eq!(json["attribution_month"][0]["overflow_unknown"], true);
        assert_eq!(json["attribution_month"][0]["cost_micros"], 2);
        let plain = serde_json::to_value(budget_response(&panel, &[])).unwrap();
        assert_eq!(plain["attribution_month"][0].as_object().unwrap().len(), 9);
        let html = spend::render(&panel, &query);
        assert!(html.contains("Arithmetic overflow"));
        assert!(html.contains("Some historical rows"));
        assert!(html.contains("overflow; values clamped; legacy data; accuracy unknown"));
        assert!(!html.contains("$0.000002"));
    }
}

#[test]
fn spend_preserves_legacy_warning_when_the_same_package_overflows() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    let mut legacy = spend_row("mixed", u64::MAX);
    legacy.overflow = None;
    let mut clamped = spend_row("mixed", 0);
    clamped.step = "test".into();
    clamped.overflow = Some(true);
    let mut exact = spend_row("mixed", 1);
    exact.step = "review".into();
    budget.snapshot.attribution_today = vec![legacy.clone(), clamped];
    budget.snapshot.attribution_month = vec![exact, legacy];
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    for period in ["today", "month"] {
        let query = parse_query(&format!("period={period}&package=mixed"));
        let json = serde_json::to_value(budget_response(&panel, &query)).unwrap();
        let coverage = &json["package_coverage"][period];
        assert_eq!(coverage["packages"], 1);
        assert_eq!(coverage["has_overflow"], true);
        assert_eq!(coverage["has_unknown"], true);
        assert_eq!(coverage["overflow_packages"], serde_json::json!(["mixed"]));
        assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
        let html = spend::render(&panel, &query);
        assert!(html.contains("Arithmetic overflow"));
        assert!(html.contains("Some historical rows"));
    }
}

#[test]
fn spend_reports_both_inexact_conditions_before_pagination() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    let rows = &mut budget.snapshot.attribution_month;
    rows.extend((0..25).map(|i| spend_row(&format!("pkg{i}"), 1)));
    let mut overflow = spend_row("overflow", u64::MAX);
    overflow.overflow = Some(true);
    let mut unknown = spend_row("legacy", u64::MAX);
    unknown.overflow = None;
    rows.extend([overflow, unknown]);
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
    let coverage = &json["package_coverage"]["month"];
    assert_eq!(coverage["has_overflow"], true);
    assert_eq!(coverage["has_unknown"], true);
    assert_eq!(coverage["overflow_packages"], serde_json::json!([]));
    assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
    let html = spend::render(&panel, &[]);
    assert!(html.contains("Arithmetic overflow"));
    assert!(html.contains("Some historical rows"));
    for package in ["legacy", "overflow"] {
        let query = parse_query(&format!("package={package}&page=2"));
        let json = serde_json::to_value(budget_response(&panel, &query)).unwrap();
        let coverage = &json["package_coverage"]["month"];
        assert_eq!(coverage["overflow_packages"], serde_json::json!([]));
        assert_eq!(coverage["unknown_packages"], serde_json::json!([]));
        let html = spend::render(&panel, &query);
        assert!(html.contains("Page unavailable"));
        assert!(!html.contains("<table>"));
    }
}

#[test]
fn spend_overflow_and_empty_new_month_are_not_zero() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    budget.snapshot.attribution_month = vec![spend_row("foo", u64::MAX), spend_row("foo", 1)];
    for status in ["overflow", "unavailable"] {
        let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
        let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
        assert_eq!(json["package_coverage"]["month"]["status"], status);
        assert_eq!(
            json["package_coverage"]["month"]["packages"],
            usize::from(status == "overflow")
        );
        assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
        let html = spend::render(&panel, &[]);
        assert!(html.contains(status));
        assert!(html.contains(&budget.snapshot.month));
        budget.snapshot.month = "2027-01".into();
        budget.snapshot.attribution_month.clear();
    }
}

#[test]
fn spend_routes_use_the_published_budget_while_the_cycle_holds_both_locks() {
    let (state, _dir, _path) = decide_test_state();
    let mut budget = canned_budget();
    budget.snapshot.attribution_month = (0..6)
        .map(|index| spend_row(&format!("published{index}"), 321))
        .collect();
    let mut published = (**state.published.load()).clone();
    published.budget = Some(Arc::new(budget));
    state.published.store(Arc::new(published));
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    let _queue = state.queue.lock().unwrap();
    let _observer = state.observer.lock().unwrap();
    let api = http_get(port, "/api/budget?package=published0");
    let json: serde_json::Value =
        serde_json::from_str(api.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(json["snapshot_at"], 1_700_000_000);
    assert_eq!(json["package_totals"]["month"][0]["cost_micros"], 321);
}

#[test]
fn api_errors_are_json() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(&get("/api/item"), &snapshot, &config);
    assert_eq!(response.status, 400);
    assert_eq!(response.content_type, "application/json");
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["error"], "bad request");
    let response = Response::service_unavailable(
        true,
        "no queue snapshot yet, try again after the first cycle",
    );
    assert_eq!(response.status, 503);
    assert_eq!(response.content_type, "application/json");
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(
        json["error"],
        "no queue snapshot yet, try again after the first cycle"
    );
    let response = Response::service_unavailable(true, "retry \"later\" \\ after\nthe next cycle");
    assert_eq!(response.status, 503);
    assert_eq!(response.content_type, "application/json");
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["error"], "retry \"later\" \\ after\nthe next cycle");
    // Pin the raw bytes, not just the parsed round-trip: the
    // escape must survive byte-for-byte in the body.
    assert_eq!(
        response.body,
        "{\"error\":\"retry \\\"later\\\" \\\\ after\\nthe next cycle\"}\n"
    );
    let response = Response::service_unavailable(
        false,
        "no queue snapshot yet, try again after the first cycle",
    );
    assert_eq!(response.status, 503);
    assert_eq!(response.content_type, "text/plain; charset=utf-8");
    let response = Response::payload_too_large(true);
    assert_eq!(response.status, 413);
    assert_eq!(response.content_type, "application/json");
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["error"], "request too large");
    let response = Response::payload_too_large(false);
    assert_eq!(response.status, 413);
    assert_eq!(response.content_type, "text/plain; charset=utf-8");
    assert_eq!(response.body, "request too large\n");
}

/// The published state round-trips: publish seeds a snapshot
/// and budget take, marks the cycle finished with the poll
/// summary, and a later `mark_cycle_started` flips it to in
/// progress while keeping the finished stamp.
#[test]
fn published_state_round_trips() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let observer = test_observer(path.to_str().unwrap());
    let state = ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: Arc::clone(&observer),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: "config.yaml".to_string(),
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    };
    assert!(state.read_published().is_none());
    let poll = PollAttempt::succeeded(
        1_700_000_300,
        crate::daemon::PollSummary {
            items: 7,
            polled_forges: 1,
            skipped_out_of_scope: 7,
            ..Default::default()
        },
    );
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            Some(poll),
            CycleStatus {
                in_progress: false,
                started_at: Some(1_700_000_000),
                finished_at: Some(1_700_000_300),
            },
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    let published = state.read_published().expect("published state");
    assert!(!published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(1_700_000_000));
    assert_eq!(published.cycle.finished_at, Some(1_700_000_300));
    let poll = published.poll.as_ref().unwrap();
    assert_eq!(
        poll.latest.outcome,
        crate::daemon::PollLatestOutcome::Succeeded
    );
    assert_eq!(poll.latest.at, 1_700_000_300);
    assert_eq!(poll.last_success.as_ref().unwrap().counters.items, 7);
    assert_eq!(
        poll.last_success
            .as_ref()
            .unwrap()
            .counters
            .skipped_out_of_scope,
        7
    );
    state.mark_cycle_started(1_700_000_600);
    let published = state.read_published().expect("published state");
    assert!(published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(1_700_000_600));
    assert_eq!(published.cycle.finished_at, Some(1_700_000_300));
    // A cycle with no poll attempt keeps the last state.
    let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
    state.publish(
        &state.queue.lock().unwrap(),
        &observer.lock().unwrap(),
        None,
        CycleStatus {
            in_progress: false,
            started_at: Some(1_700_000_900),
            finished_at: Some(1_700_001_200),
        },
        releaser_audit,
    );
    let published = state.read_published().expect("published state");
    assert_eq!(
        published
            .poll
            .as_ref()
            .unwrap()
            .last_success
            .as_ref()
            .unwrap()
            .counters
            .items,
        7
    );
    assert_eq!(published.cycle.finished_at, Some(1_700_001_200));
    // A failed attempt replaces the latest outcome and
    // retains the last success with its original time; a
    // skipped attempt then does the same, and a recovery
    // replaces both.
    for attempt in [
        PollAttempt::Failed {
            at: 1_700_001_500,
            reason: "forge poll failed",
        },
        PollAttempt::Skipped {
            at: 1_700_001_800,
            reason: "kill switch on",
        },
    ] {
        let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
        state.publish(
            &state.queue.lock().unwrap(),
            &observer.lock().unwrap(),
            Some(attempt),
            CycleStatus::default(),
            releaser_audit,
        );
        let published = state.read_published().expect("published state");
        let poll = published.poll.as_ref().unwrap();
        assert_ne!(
            poll.latest.outcome,
            crate::daemon::PollLatestOutcome::Succeeded
        );
        assert!(poll.latest.reason.is_some());
        let success = poll.last_success.as_ref().unwrap();
        assert_eq!(success.at, 1_700_000_300);
        assert_eq!(success.counters.items, 7);
    }
    let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
    state.publish(
        &state.queue.lock().unwrap(),
        &observer.lock().unwrap(),
        Some(PollAttempt::succeeded(
            1_700_002_100,
            crate::daemon::PollSummary {
                items: 9,
                ..Default::default()
            },
        )),
        CycleStatus::default(),
        releaser_audit,
    );
    let published = state.read_published().expect("published state");
    let poll = published.poll.as_ref().unwrap();
    assert_eq!(
        poll.latest.outcome,
        crate::daemon::PollLatestOutcome::Succeeded
    );
    assert_eq!(poll.latest.at, 1_700_002_100);
    assert_eq!(poll.last_success.as_ref().unwrap().at, 1_700_002_100);
    assert_eq!(poll.last_success.as_ref().unwrap().counters.items, 9);
}

/// Publish fills the tool metrics: the retained rpmcrab sum
/// as recorded, and geectl's counters as of the publish.
/// The counters are process-wide and monotonic, so each
/// published count sits between the baseline plus the
/// increments recorded here and a later snapshot.
#[test]
fn publish_fills_tool_metrics() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let observer = test_observer(path.to_str().unwrap());
    let state = ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: Arc::clone(&observer),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: "config.yaml".to_string(),
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    };
    let reported = crate::api_dto::RpmcrabMetricsDto {
        checks_run: 10,
        findings_error: 2,
        ..Default::default()
    };
    state.metrics.record_rpmcrab(&reported);
    let baseline = geectl::metrics::snapshot();
    geectl::metrics::global().record_http_request(true);
    geectl::metrics::global().record_http_error();
    geectl::metrics::global().record_cache_hit();
    geectl::metrics::global().record_cache_miss();
    let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
    state.publish(
        &state.queue.lock().unwrap(),
        &observer.lock().unwrap(),
        None,
        CycleStatus::default(),
        releaser_audit,
    );
    let published = state.read_published().expect("published state");
    assert_eq!(published.tool_metrics.rpmcrab, Some(reported));
    let snapshot = geectl::metrics::snapshot();
    let geectl = published.tool_metrics.geectl;
    assert!(geectl.http_requests >= baseline.http_requests.saturating_add(1));
    assert!(geectl.http_retries >= baseline.http_retries.saturating_add(1));
    assert!(geectl.http_errors >= baseline.http_errors.saturating_add(1));
    assert!(geectl.cache_hits >= baseline.cache_hits.saturating_add(1));
    assert!(geectl.cache_misses >= baseline.cache_misses.saturating_add(1));
    assert!(geectl.http_requests <= snapshot.http_requests);
    assert!(geectl.http_retries <= snapshot.http_retries);
    assert!(geectl.http_errors <= snapshot.http_errors);
    assert!(geectl.cache_hits <= snapshot.cache_hits);
    assert!(geectl.cache_misses <= snapshot.cache_misses);
    // The efficiency half publishes the stage store as-is.
    state.metrics.begin_cycle();
    state
        .metrics
        .record_observation(crate::metrics::STAGE_POLL, 250, 1_700_000_000);
    let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
    state.publish(
        &state.queue.lock().unwrap(),
        &observer.lock().unwrap(),
        None,
        CycleStatus::default(),
        releaser_audit,
    );
    let published = state.read_published().expect("published state");
    assert_eq!(published.efficiency_metrics.cycle, 1);
    let poll = &published.efficiency_metrics.stages[crate::metrics::STAGE_POLL];
    assert_eq!(poll.count, 1);
    assert_eq!(poll.total_ms, 250);
    assert_eq!(poll.avg_ms, 250);
    assert_eq!(poll.last_unix, 1_700_000_000);
}

/// One HTTP GET over a fresh connection, read to close: the
/// socket tests' request/response round-trip, shared by the
/// tests that need two reads in a row.
fn http_get(port: u16, target: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn server_serves_the_seeded_state_while_publishing() {
    // The publish race, pinned: the read loads the latest
    // publication lock-free, so a GET that lands while a
    // publish swaps the slot in — queue and observer locks
    // both held, like a cycle in flight — still serves the
    // seeded dashboard instead of 503ing. There is no slot
    // lock to hold and no kept publication to seed first:
    // even the first GET under contention serves the seeded
    // state, and the per-request fallback (which the held
    // locks refuse) is never reached.
    let path = crate::test_support::test_tmp_root().join(format!(
        "freshcrab-webui-publish-race-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            test_entry("seed-pkg", UpdateKind::Routine),
            DedupChecks::none(),
            &crate::dry_run::DryRun::new(false),
        )
        .unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = state.observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    // Both GETs land with the cycle's locks held: the first
    // proves the first GET serves the seeded state under
    // contention, the second that a later GET does too.
    let _queue_held = state.queue.lock().unwrap();
    let _observer_held = state.observer.lock().unwrap();
    let first = http_get(port, "/api/queue");
    assert!(
        first.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&first)
    );
    assert!(
        first.contains("seed-pkg"),
        "got: {}",
        sanitize_for_log(&first)
    );
    let second = http_get(port, "/api/state");
    assert!(
        second.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&second)
    );
    assert!(
        second.contains("seed-pkg"),
        "got: {}",
        sanitize_for_log(&second)
    );
    drop(_queue_held);
    drop(_observer_held);
    drop(state);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
}

/// A seeded
/// published state serves 200 with the daemon state as-is
/// even while a cycle holds the queue lock — no request ever
/// needs to land between cycles.
#[test]
fn server_serves_published_snapshot_while_queue_locked() {
    let path = crate::test_support::test_tmp_root().join(format!(
        "freshcrab-webui-published-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let observer = test_observer(path.to_str().unwrap());
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: Arc::clone(&observer),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    {
        let queue_guard = state.queue.lock().unwrap();
        let observer_guard = observer.lock().unwrap();
        state.publish(
            &queue_guard,
            &observer_guard,
            Some(PollAttempt::succeeded(
                1_700_000_000,
                crate::daemon::PollSummary {
                    items: 7,
                    polled_forges: 1,
                    skipped_wrong_response: 1,
                    skipped_out_of_scope: 7,
                    ..Default::default()
                },
            )),
            CycleStatus {
                in_progress: true,
                started_at: Some(1_700_000_000),
                finished_at: None,
            },
            state.load_releaser_audit(queue_guard.is_shadow()),
        );
    }
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    let http_get = |raw: &str| -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    };
    // Hold the queue lock for the whole request, like a cycle
    // does: the published state must serve anyway.
    let _held = state.queue.lock().unwrap();
    let response = http_get("GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );

    let api = http_get("GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(
        api.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&api)
    );
    let body = api.split("\r\n\r\n").nth(1).expect("api body");
    let json: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(json["cycle"]["in_progress"], true);
    assert_eq!(json["poll"]["latest"]["outcome"], "succeeded");
    assert_eq!(json["poll"]["latest"]["at"], 1_700_000_000);
    assert_eq!(json["poll"]["last_success"]["at"], 1_700_000_000);
    assert_eq!(json["poll"]["last_success"]["items"], 7);
    assert_eq!(json["poll"]["last_success"]["skipped_wrong_response"], 1);
    assert_eq!(json["poll"]["last_success"]["skipped_out_of_scope"], 7);
}

/// The defensive path stays: a ApiState that was never seeded
/// still 503s when a cycle holds the queue lock.
#[test]
fn server_still_503s_when_nothing_published_and_queue_locked() {
    let path = crate::test_support::test_tmp_root().join(format!(
        "freshcrab-webui-nopublish-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    let _held = state.queue.lock().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 503 Service Unavailable\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("no queue snapshot yet"),
        "got: {}",
        sanitize_for_log(&response)
    );
}

#[test]
fn parser_accepts_a_get_and_a_post_with_body() {
    let request =
        parse_request(b"GET /api/queue?queue=hotfix HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/api/queue");
    assert_eq!(
        request.query,
        vec![("queue".to_string(), "hotfix".to_string())]
    );
    assert!(request.body.is_empty());
    let request = parse_request(b"POST /item HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello").unwrap();
    assert_eq!(request.method, "POST");
    assert_eq!(request.body, b"hello");
}

#[test]
fn parser_refuses_malformed_oversized_and_short_requests() {
    assert_eq!(
        parse_request(b"GET / HTTP/9.9\r\n\r\n"),
        Err(ParseError::Malformed(Some("/".to_string())))
    );
    assert_eq!(
        parse_request(b"GET  HTTP/1.1\r\n\r\n"),
        Err(ParseError::Malformed(Some(String::new())))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nBadHeader\r\n\r\n"),
        Err(ParseError::Malformed(Some("/".to_string())))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"),
        Err(ParseError::Malformed(Some("/".to_string())))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nContent-Length: 65537\r\n\r\n"),
        Err(ParseError::Oversized(Some("/".to_string())))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhel"),
        Err(ParseError::Incomplete(Some("/".into())))
    );
    assert_eq!(
        parse_request(b"GET / HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
        Err(ParseError::Malformed(Some("/".to_string())))
    );
    // Control bytes and non-token names are malformed, never
    // forwarded: the UI proxy sends the method, target, and
    // Content-Type to the daemon verbatim.
    for raw in [
        &b"GE\x00T / HTTP/1.1\r\n\r\n"[..],
        b"GET http://example.test/ HTTP/1.1\r\n\r\n",
        b"GET /\x0c HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nBad Header: x\r\n\r\n",
        b"POST /api/decide HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\x0cInjected: x\r\n\r\n{}",
        b"GET / HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
    ] {
        assert!(
            matches!(parse_request(raw), Err(ParseError::Malformed(_))),
            "raw: {raw:?}"
        );
    }
}

#[test]
fn parse_errors_carry_the_request_target() {
    assert_eq!(
        parse_request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 70000\r\n\r\n"),
        Err(ParseError::Oversized(Some("/api/queue".to_string())))
    );
    assert_eq!(
        parse_request(
            b"GET /api/queue HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx"
        ),
        Err(ParseError::Malformed(Some("/api/queue".to_string())))
    );
    assert_eq!(
        parse_request(b"GET /api/queue HTTP/1.1\r\nContent-Length: notanumber\r\n\r\n"),
        Err(ParseError::Malformed(Some("/api/queue".to_string())))
    );
}

#[test]
fn query_decoding_turns_plus_into_a_space() {
    assert_eq!(
        parse_query("q=hello+world&kind="),
        vec![
            ("q".to_string(), "hello world".to_string()),
            ("kind".to_string(), String::new()),
        ]
    );
    assert_eq!(
        parse_query("q=a%2Bb"),
        vec![("q".to_string(), "a+b".to_string())]
    );
    assert_eq!(
        parse_query("bare"),
        vec![("bare".to_string(), String::new())]
    );
}

/// A reader that yields one byte per read, pinning the
/// incremental head/body logic in `read_request`.
struct OneByteReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Read for OneByteReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.bytes.len() || buf.is_empty() {
            return Ok(0);
        }
        buf[0] = self.bytes[self.pos];
        self.pos += 1;
        Ok(1)
    }
}

#[test]
fn parse_request_captures_content_type_and_refuses_a_duplicate() {
    let request = parse_request(
        b"POST /api/priority HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n{}",
    )
    .unwrap();
    assert_eq!(request.content_type.as_deref(), Some("application/json"));
    assert!(parse_request(
        b"POST /api/priority HTTP/1.1\r\nContent-Length: 2\r\nContent-Type: text/plain\r\nContent-Type: application/json\r\n\r\n{}",
    )
    .is_err());
}

#[test]
fn scope_reads_and_posts_require_a_local_host() {
    // DNS rebinding: a loopback peer with an evil Host and
    // no Origin must not read scope or reach the scope page.
    for head in [
        "GET /api/scope HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        "GET /api/scope HTTP/1.1\r\n\r\n",
        "GET /scope HTTP/1.1\r\nHost: evil.example\r\n\r\n",
        "POST /api/scope/preview HTTP/1.1\r\nHost: evil.example\r\nContent-Length: 0\r\n\r\n",
        "GET /api/scope HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_err(),
            "{head}"
        );
    }
    for head in [
        "GET /api/scope HTTP/1.1\r\nHost: localhost:8080\r\n\r\n",
        "GET /api/scope HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nOrigin: http://127.0.0.1:8080\r\n\r\n",
        "GET /scope HTTP/1.1\r\nHost: [::1]:8080\r\nSec-Fetch-Site: none\r\n\r\n",
    ] {
        assert!(
            parse_head(head.as_bytes(), RequestBoundary::Daemon, None, &[]).is_ok(),
            "{head}"
        );
    }
}

#[test]
fn read_request_reads_a_head_and_body_one_byte_at_a_time() {
    let raw = b"GET /?q=a+b HTTP/1.1\r\nContent-Length: 3\r\n\r\nxyz";
    let mut reader = OneByteReader { bytes: raw, pos: 0 };
    let request =
        read_request(&mut reader, Instant::now() + Duration::from_secs(60), None).unwrap();
    assert_eq!(request.path, "/");
    assert_eq!(request.query, vec![("q".to_string(), "a b".to_string())]);
    assert_eq!(request.body, b"xyz");
}

#[test]
fn completed_head_limit_counts_the_terminator_but_not_the_body() {
    let mut raw =
        b"POST /api/scope/apply?opaque=secret HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nX-Pad: "
            .to_vec();
    raw.resize(MAX_REQUEST_BYTES - 4, b'a');
    raw.extend_from_slice(b"\r\n\r\ndata");
    for split in [0, 7, MAX_REQUEST_BYTES - 2] {
        let mut reader = raw[..split].chain(&raw[split..]);
        let request =
            read_request(&mut reader, Instant::now() + Duration::from_secs(5), None).unwrap();
        assert_eq!(request.body, b"data");
    }
    raw.insert(MAX_REQUEST_BYTES - 4, b'a');
    for split in [0, 7, MAX_REQUEST_BYTES - 2] {
        let mut reader = raw[..split].chain(&raw[split..]);
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
            Err(ParseError::Oversized(Some("/api/scope/apply".into())))
        );
    }
}

#[test]
fn invalid_header_encoding_preserves_only_a_valid_scope_post_line() {
    for (line, target) in [
        (
            &b"POST /api/scope/preview?opaque=secret HTTP/1.1"[..],
            Some("/api/scope/preview"),
        ),
        (b"POST /api/scope/preview?opaque=\xff HTTP/1.1", None),
        (b"POST /api/scope/preview HTTP/9.9", None),
        (b"POST /api/other HTTP/1.1", None),
    ] {
        let mut reader = line.chain(&b"\r\nX-Bad: \xff\r\n\r\n"[..]);
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
            Err(ParseError::Malformed(target.map(String::from)))
        );
    }
}

#[test]
fn read_request_refuses_an_oversized_head() {
    let mut raw = b"GET / HTTP/1.1\r\n".to_vec();
    raw.extend(std::iter::repeat_n(b'a', MAX_REQUEST_BYTES));
    let mut reader = raw.as_slice();
    assert_eq!(
        read_request(&mut reader, Instant::now() + Duration::from_secs(60), None),
        Err(ParseError::Oversized(None))
    );
}

#[test]
fn read_request_stops_at_the_deadline() {
    // A trickling client must not hold the accept loop past
    // the read deadline: with the deadline already past, a
    // well-formed request still in the reader is refused.
    let raw = b"GET / HTTP/1.1\r\n\r\n";
    let mut reader = raw.as_slice();
    assert_eq!(
        read_request(&mut reader, Instant::now() - Duration::from_secs(1), None),
        Err(ParseError::Incomplete(None))
    );
}

#[test]
fn read_request_times_out_a_stalled_client_at_the_deadline() {
    // The Slowloris pin: a client that connects, sends a
    // partial head, then stalls must not hold the read past
    // the deadline — each read is bounded by the time left
    // until it, not by the full socket timeout.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // Mirror serve(): the socket carries the full
        // CONNECTION_TIMEOUT_SECS read timeout; the deadline
        // reader tightens each read to the time left.
        stream
            .set_read_timeout(Some(Duration::from_secs(CONNECTION_TIMEOUT_SECS)))
            .unwrap();
        let deadline = Instant::now() + Duration::from_millis(200);
        let started = Instant::now();
        let result = read_request(
            &mut DeadlineReader {
                inner: &mut stream,
                deadline,
            },
            deadline,
            None,
        );
        (result, started.elapsed())
    });
    let mut client = TcpStream::connect(addr).unwrap();
    client.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    // Stall: hold the connection open, send nothing more.
    let (result, elapsed) = server.join().unwrap();
    assert_eq!(result, Err(ParseError::Incomplete(None)));
    assert!(
        elapsed < Duration::from_secs(5),
        "stalled client held the read for {elapsed:?}"
    );
}

/// A reader that fails its first read with the given kind,
/// then serves the bytes after it: for pinning the read-error
/// mapping without a socket.
struct FailOnceReader {
    kind: std::io::ErrorKind,
    failed: bool,
    inner: std::io::Cursor<Vec<u8>>,
}

impl FailOnceReader {
    fn new(kind: std::io::ErrorKind, bytes: &[u8]) -> Self {
        Self {
            kind,
            failed: false,
            inner: std::io::Cursor::new(bytes.to_vec()),
        }
    }
}

impl Read for FailOnceReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.failed {
            self.failed = true;
            return Err(std::io::Error::new(self.kind, "injected"));
        }
        self.inner.read(buf)
    }
}

#[test]
fn stalled_scope_headers_retain_only_a_complete_request_line() {
    for (line, target) in [
        (
            "POST /api/scope/apply?opaque=secret HTTP/1.1\r\nX-Partial: secret",
            Some("/api/scope/apply"),
        ),
        ("POST /api/scope/apply HTTP/1.1", None),
    ] {
        let mut reader = line
            .as_bytes()
            .chain(FailOnceReader::new(std::io::ErrorKind::TimedOut, b""));
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
            Err(ParseError::Incomplete(target.map(String::from)))
        );
    }
}

#[test]
fn stalled_scope_body_keeps_the_target_for_the_rejecting_listener() {
    for kind in [std::io::ErrorKind::TimedOut, std::io::ErrorKind::WouldBlock] {
        let head =
            b"POST /api/scope/apply?opaque=secret HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\n\r\n{";
        let mut reader = head.as_slice().chain(FailOnceReader::new(kind, b""));
        assert_eq!(
            read_request(&mut reader, Instant::now() + Duration::from_secs(5), None),
            Err(ParseError::Incomplete(Some(
                "/api/scope/apply?opaque=secret".into()
            )))
        );
    }
}

#[test]
fn read_request_maps_a_timed_out_read_to_incomplete() {
    let mut reader = FailOnceReader::new(std::io::ErrorKind::TimedOut, b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(
        read_request(&mut reader, Instant::now() + Duration::from_secs(60), None),
        Err(ParseError::Incomplete(None))
    );
}

#[test]
fn read_request_maps_a_would_block_read_to_incomplete() {
    let mut reader = FailOnceReader::new(std::io::ErrorKind::WouldBlock, b"GET / HTTP/1.1\r\n\r\n");
    assert_eq!(
        read_request(&mut reader, Instant::now() + Duration::from_secs(60), None),
        Err(ParseError::Incomplete(None))
    );
}

#[test]
fn read_request_retries_an_interrupted_read() {
    let mut reader =
        FailOnceReader::new(std::io::ErrorKind::Interrupted, b"GET / HTTP/1.1\r\n\r\n");
    let request = read_request(&mut reader, Instant::now() + Duration::from_secs(60), None)
        .expect("an interrupted read is retried");
    assert_eq!(request.method, "GET");
    assert_eq!(request.path, "/");
}

#[test]
fn deadline_reader_reports_timed_out_once_the_deadline_is_past() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = DeadlineReader {
            inner: &mut stream,
            deadline: Instant::now() - Duration::from_secs(1),
        };
        let mut buf = [0u8; 8];
        reader.read(&mut buf)
    });
    let _client = TcpStream::connect(addr).unwrap();
    let err = server.join().unwrap().unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
}

#[test]
fn accept_failures_log_at_most_once_a_second() {
    assert!(accept_log_due(None));
    assert!(!accept_log_due(Some(Instant::now())));
    assert!(accept_log_due(Some(
        Instant::now() - Duration::from_secs(2)
    )));
}

#[test]
fn snapshot_for_at_serves_fresh_cached_or_nothing() {
    let path = crate::test_support::test_tmp_root()
        .join(format!("freshcrab-webui-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let shared = Arc::new(Mutex::new(queue));
    let mut cached: Option<Arc<QueueSnapshot>> = None;
    // Fresh: a snapshot is taken.
    let fresh = snapshot_for_at(&shared, &mut cached, now_unix()).unwrap();
    assert!(fresh.entries.is_empty());
    // Locked, no cache: nothing to serve.
    let guard = shared.lock().unwrap();
    let mut empty: Option<Arc<QueueSnapshot>> = None;
    assert!(snapshot_for_at(&shared, &mut empty, now_unix()).is_none());
    // Locked, with a cache: the last snapshot serves.
    assert!(snapshot_for_at(&shared, &mut cached, now_unix()).is_some());
    drop(guard);
    // A poisoned mutex recovers instead of failing.
    let poisoned = Arc::clone(&shared);
    let handle = std::thread::spawn(move || {
        let _guard = poisoned.lock().unwrap();
        panic!("test poison");
    });
    assert!(handle.join().is_err());
    assert!(snapshot_for_at(&shared, &mut cached, now_unix()).is_some());
    drop(shared);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
}

/// An ephemeral loopback port for the socket tests: bind :0
/// and read the port back. The probe listener is dropped
/// before the server re-binds, so another process can steal
/// the port in between (TOCTOU) — `spawn_api_on_free_port`
/// retries on AddrInUse instead of failing the test.
fn ephemeral_port(bind: &str) -> u16 {
    let ip: IpAddr = bind.parse().unwrap();
    let listener = TcpListener::bind(SocketAddr::new(ip, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

/// Spawn the dashboard on a free loopback port, retrying
/// when the probed port is stolen before the bind.
fn spawn_api_on_free_port(state: Arc<ApiState>, bind: &str) -> (JoinHandle<()>, u16) {
    for _ in 0..16 {
        let port = ephemeral_port(bind);
        // The initial config is the startup-loaded one, as
        // in production. The mode boundary is the state's:
        // production seeds it from the startup config in
        // the daemon, fixtures seed it explicitly or take
        // the default safe boundary.
        let initial = load_config(&state.config_path).unwrap_or_default();
        match spawn_api_server(Arc::clone(&state), bind, port, initial) {
            Ok(handle) => return (handle, port),
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("spawn_api_server failed: {e}"),
        }
    }
    panic!("could not bind a free loopback port after 16 attempts");
}

#[test]
fn log_backpressure_does_not_hold_the_next_dashboard_request() {
    fn fill(stream: &mut TcpStream) {
        let mut filled = 0;
        loop {
            match stream.write(&[0; 65536]) {
                Ok(n) if n > 0 => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                other => panic!("unexpected write: {other:?}"),
            }
            assert!(filled < 64 * 1024 * 1024);
        }
    }
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut entry = test_entry("slow", UpdateKind::Routine);
    entry.spawn_record = Some(crate::queue::SpawnRecord::new(
        "slow-log", "removed", "worker", "/missing",
    ));
    queue
        .add(entry, DedupChecks::none(), &crate::test_support::live())
        .unwrap();
    let state = ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        config_path: path.to_string_lossy().into_owned(),
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut slow = TcpStream::connect(addr).unwrap();
    slow.write_all(b"GET /api/item/log?kind=updater&package=slow&run_id=slow-log HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
    let (mut full, _) = listener.accept().unwrap();
    full.set_nonblocking(true).unwrap();
    fill(&mut full);
    full.set_nonblocking(false).unwrap();
    full.set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut dashboard = TcpStream::connect(addr).unwrap();
    dashboard
        .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    dashboard
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut fallback = FallbackCache::default();
        let mut config = Config::default();
        let mut cache = ConfigCache::default();
        let mut scan = ScanCache::default();
        handle_connection(
            &mut full,
            &state,
            &mut fallback,
            &mut config,
            &mut cache,
            &mut scan,
        );
        assert!(fallback.budget.is_none());
        // A delayed ACK can briefly free space even though the peer never reads.
        fill(&mut full);
        let (mut next, _) = listener.accept().unwrap();
        handle_connection(
            &mut next,
            &state,
            &mut fallback,
            &mut config,
            &mut cache,
            &mut scan,
        );
    });
    let mut response = String::new();
    dashboard.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 200 OK"));
    server.join().unwrap();
    drop(slow);
}

#[test]
fn server_serves_the_api_over_loopback() {
    // Pin the socket path
    // (spawn, accept, handle, respond) the port-free handler
    // tests cannot reach. Loopback only, ephemeral port.
    let path = crate::test_support::test_tmp_root()
        .join(format!("freshcrab-webui-smoke-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let mut smoke = test_entry("smoke", UpdateKind::Routine);
    smoke.spawn_record = Some(crate::queue::SpawnRecord::new(
        "smoke-run",
        "removed",
        "worker",
        "/missing",
    ));
    queue
        .add(
            smoke,
            DedupChecks::none(),
            &crate::dry_run::DryRun::new(false),
        )
        .unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("\"smoke\""),
        "got: {}",
        sanitize_for_log(&response)
    );
    {
        // A cycle owns both stores. The published item still follows fresh reports.
        let queue = state.queue.lock().unwrap();
        let observer = state.observer.lock().unwrap();
        state.publish(
            &queue,
            &observer,
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
        let dir = crate::test_support::ShortWorkdir::new("log");
        assert!(crate::worker_log::listen(dir.path(), "smoke-run"));
        let poll = || {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream.write_all(b"GET /api/item/log?kind=updater&package=smoke&run_id=smoke-run HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK"));
            serde_json::from_str::<serde_json::Value>(response.split_once("\r\n\r\n").unwrap().1)
                .unwrap()
        };
        assert_eq!(poll()["next"], 0);
        crate::worker_log::send(dir.path(), Some("build"));
        crate::worker_log::stopped("smoke-run");
        let last = poll();
        assert_eq!(last["events"][0]["step"], "build");
        assert_eq!(last["terminal"], true);
        crate::worker_log::abandon("smoke-run");
    }
    drop(state);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
}

#[test]
fn server_starts_on_a_non_loopback_bind() {
    // An `api_bind` of `0.0.0.0` still starts the server —
    // the off-loopback bind logs a warning, it does not
    // refuse to listen. Reached over loopback, the API
    // answers as usual.
    let path = crate::test_support::test_tmp_root().join(format!(
        "freshcrab-webui-smoke-v4-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    let port = {
        let listener = TcpListener::bind("0.0.0.0:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let _server = spawn_api_server(Arc::clone(&state), "0.0.0.0", port, Config::default()).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );

    drop(state);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
}

#[test]
fn server_binds_ipv6_loopback() {
    // The IPv6 half of the loopback smoke test: an `api_bind`
    // of `::1` binds as "[::1]:port", never "::1:port", which
    // TcpListener::bind rejects outright.
    let path = crate::test_support::test_tmp_root().join(format!(
        "freshcrab-webui-smoke-v6-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            test_entry("smoke-v6", UpdateKind::Routine),
            DedupChecks::none(),
            &crate::dry_run::DryRun::new(false),
        )
        .unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "::1");
    let mut stream = TcpStream::connect((std::net::Ipv6Addr::LOCALHOST, port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .write_all(b"GET /api/queue HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("smoke-v6"),
        "got: {}",
        sanitize_for_log(&response)
    );
    drop(state);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
}

#[test]
fn api_parse_errors_are_json_over_the_socket() {
    // End to end: a 413 for /api/* is JSON,
    // and a 400 on a malformed /api/* request is JSON too.
    let path = crate::test_support::test_tmp_root().join(format!(
        "freshcrab-webui-smoke-api-err-{}.json",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
    let queue = Queue::open(path.to_str().unwrap()).unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: test_observer(path.to_str().unwrap()),
        config_path: path.to_str().unwrap().to_string() + ".missing-config.yaml",
        queue_path: String::new(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        published: ArcSwap::from_pointee(PublishedState::default()),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    });
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    let request = |raw: &[u8]| -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(raw).unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        response
    };
    let response = request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 70000\r\n\r\n");
    assert!(
        response.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("Content-Type: application/json\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("{\"error\":\"request too large\"}"),
        "got: {}",
        sanitize_for_log(&response)
    );
    let response =
        request(b"GET /api/queue HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx");
    assert!(
        response.starts_with("HTTP/1.1 400 Bad Request\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("Content-Type: application/json\r\n"),
        "got: {}",
        sanitize_for_log(&response)
    );
    assert!(
        response.contains("{\"error\":\"bad request\"}"),
        "got: {}",
        sanitize_for_log(&response)
    );
    drop(state);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.display()));
}

#[test]
fn response_renders_content_length_and_close() {
    let response = Response::ok("text/html; charset=utf-8", "<h1>x</h1>".to_string());
    let rendered = response.render();
    assert!(rendered.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(rendered.contains("Content-Length: 10\r\n"));
    assert!(rendered.contains("Connection: close\r\n"));
    assert!(rendered.ends_with("\r\n\r\n<h1>x</h1>"));
}

#[test]
fn error_constructors_agree_on_the_content_type_contract() {
    // JSON errors are application/json; page errors are
    // text/html for the HTML 404s, text/plain otherwise.
    for (json, expected) in [
        (true, "application/json"),
        (false, "text/plain; charset=utf-8"),
    ] {
        assert_eq!(Response::bad_request(json).content_type, expected);
        assert_eq!(Response::ambiguous_item(json).content_type, expected);
        assert_eq!(Response::method_not_allowed(json).content_type, expected);
        assert_eq!(Response::payload_too_large(json).content_type, expected);
        assert_eq!(
            Response::service_unavailable(json, "down").content_type,
            expected
        );
    }
    assert_eq!(Response::not_found(true).content_type, "application/json");
    assert_eq!(
        Response::not_found(false).content_type,
        "text/html; charset=utf-8"
    );
    assert_eq!(
        Response::not_found_route(true).content_type,
        "application/json"
    );
    assert_eq!(
        Response::not_found_route(false).content_type,
        "text/html; charset=utf-8"
    );
    // The bodies agree too: JSON carries the error key, the
    // page carries the plain message.
    assert!(Response::bad_request(true).body.contains("\"error\""));
    assert_eq!(Response::bad_request(false).body, "bad request\n");
    assert!(Response::not_found(false).body.contains("404 no such item"));
    // Both 404 pages are themed like every other page:
    // lang, viewport, color-scheme, favicon, skip link and
    // the token sheet.
    for page in [Response::not_found(false), Response::not_found_route(false)] {
        for needle in [
            "<html lang=\"en\">",
            "name=\"viewport\"",
            "name=\"color-scheme\" content=\"light dark\"",
            super::theme::THEME_CSS,
            r#"<main id="main" tabindex="-1">"#,
            "back to the queue",
        ] {
            assert!(page.body.contains(needle), "404 page lacks {needle:?}");
        }
        assert!(
            page.body.contains(&super::theme::page_head_meta()),
            "404 page lacks the shared head meta"
        );
        assert_eq!(page.body.matches("theme-color").count(), 2);
        assert_eq!(page.body.matches(super::theme::SKIP_LINK).count(), 1);
    }
}

#[test]
fn error_page_body_is_built_only_for_page_clients() {
    // The themed 404 page inlines the whole token sheet;
    // a JSON 404 must not render it just to discard it.
    // The page closure runs only on the page branch.
    let built = std::cell::Cell::new(0);
    let page = || {
        built.set(built.get() + 1);
        Response::not_found_page("no such item").into()
    };
    let json = Response::error(
        404,
        "Not Found",
        true,
        &Response::json_error_body("no such item"),
        page,
    );
    assert_eq!(built.get(), 0, "JSON error built the themed page");
    assert_eq!(json.content_type, "application/json");
    assert!(!json.body.contains("theme-color"));
    let html = Response::error(
        404,
        "Not Found",
        false,
        &Response::json_error_body("no such item"),
        page,
    );
    assert_eq!(built.get(), 1, "page error must build the page once");
    assert_eq!(html.content_type, "text/html; charset=utf-8");
    assert!(html.body.contains("404 no such item"));
    // Both named 404s answer JSON without the sheet.
    for json in [Response::not_found(true), Response::not_found_route(true)] {
        assert_eq!(json.content_type, "application/json");
        assert!(!json.body.contains(super::theme::THEME_CSS));
    }
}

#[test]
fn sanitize_for_log_neutralizes_log_injection() {
    // A crafted value with an embedded newline must not be able
    // to forge a log line: no control character survives, and
    // the value is capped at one line.
    let crafted = "ok\nFAKE freshcrab-api: listening on 1.2.3.4\r\nmore\x00tail";
    let clean = sanitize_for_log(crafted);
    assert_eq!(sanitize_for_log("a\nb"), "a\u{FFFD}b");
    assert!(
        clean.chars().all(|ch| !ch.is_control()),
        "control characters survived: {clean:?}"
    );
    assert!(
        !clean.contains('\n') && !clean.contains('\r'),
        "forged line break intact: {clean:?}"
    );
    // Cf format characters pass through: a bidi override cannot
    // start a new log line, so neutralizing it is out of scope.
    assert_eq!(sanitize_for_log("a\u{202E}b"), "a\u{202E}b");
    let long = "x".repeat(2000);
    assert!(sanitize_for_log(&long).chars().count() <= 500);
}

#[test]
fn reload_gate_is_stale_only_on_a_new_stamp() {
    let t0 = SystemTime::UNIX_EPOCH;
    let t1 = SystemTime::UNIX_EPOCH + Duration::from_secs(1);
    let mut gate = ReloadGate::default();
    assert!(gate.stale(Some(FileStamp::synthetic(t0, 10))));
    assert!(gate.stale(None));
    gate.note_success(Some(FileStamp::synthetic(t0, 10)));
    assert!(!gate.stale(Some(FileStamp::synthetic(t0, 10))));
    assert!(gate.stale(Some(FileStamp::synthetic(t1, 10))));
    // Same mtime, different size: a rewrite inside one
    // timestamp tick is still a change.
    assert!(gate.stale(Some(FileStamp::synthetic(t0, 11))));
    assert!(gate.stale(None));
}

#[test]
fn reload_gate_unchanged_matches_a_missing_stamp() {
    let mut gate = ReloadGate::default();
    assert!(gate.unchanged(None));
    gate.note_success(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10)));
    assert!(!gate.unchanged(None));
    assert!(gate.unchanged(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10))));
    assert!(!gate.unchanged(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 11))));
}

#[test]
fn reload_gate_logs_a_failure_once_per_distinct_error() {
    let mut gate = ReloadGate::default();
    assert!(gate.note_failure("boom"));
    assert!(!gate.note_failure("boom"));
    assert!(gate.note_failure("other"));
    gate.note_success(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10)));
    assert!(gate.note_failure("boom"));
}

#[test]
fn config_cache_reloads_only_when_the_file_changed() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    // Consecutive writes can share a filesystem timestamp.
    let write_config = |port, seconds| {
        use std::io::Write;
        let mut file = std::fs::File::create(&path).unwrap();
        writeln!(file, "api_port: {port}").unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
            .unwrap();
    };
    write_config(9001, 10);
    let mut cache = ConfigCache::default();
    let mut config = Config::default();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9001);
    assert_eq!(cache.gate.stamp, FileStamp::of(&path));
    // A changed file reloads; a missing file keeps the last
    // good config (never the defaults: a broken edit must not
    // silently drop the kill switch or the caps) and records
    // the error.
    write_config(9002, 20);
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9002);
    std::fs::remove_file(&path).unwrap();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9002);
    assert!(cache.gate.last_error.is_some());
    assert!(cache.config_error().is_some());
    // A restored file reloads again and clears the error.
    write_config(9003, 30);
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9003);
    assert!(cache.config_error().is_none());
}

#[test]
fn config_cache_reload_never_flips_safe_mode_to_live() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        "dry_run: false\nreport_only: false\nkill_switch: false\ntesting: false\n\
         review_comment_stage: true\nreview_request_changes_stage: true\n\
         review_accept_stage: true\nreview_follow_up_stage: true\n",
    )
    .unwrap();
    let mut config = Config {
        dry_run: true,
        report_only: true,
        kill_switch: true,
        testing: true,
        ..Config::default()
    };
    let mut cache = ConfigCache::with_boundary(SharedModeBoundary::new(&config, None, None));
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert!(config.dry_run, "reload flipped dry_run off");
    assert!(config.report_only, "reload flipped report_only off");
    assert!(config.kill_switch, "reload lifted the kill switch");
    assert!(config.testing, "reload flipped testing off");
    assert!(!config.review_comment_stage);
    assert!(!config.review_request_changes_stage);
    assert!(!config.review_accept_stage);
    assert!(!config.review_follow_up_stage);
}

#[test]
fn api_reload_tightens_the_broker_gate_never_loosens_it() {
    // A held dry flip forces the kill switch locally in
    // the daemon cycle while the boundary still says
    // dry-run: an unchanged-config API request must not
    // erase the stricter cycle decision, and a boundary
    // ratchet to kill still tightens through the API.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "dry_run: true\n").unwrap();
    let startup = Config {
        dry_run: true,
        report_only: false,
        kill_switch: false,
        testing: false,
        ..Config::default()
    };
    let boundary = SharedModeBoundary::new(&startup, None, None);
    let state = Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::KillSwitch,
    ));
    let mut cache = ConfigCache::with_boundary_and_state(boundary.clone(), Arc::clone(&state));
    let mut config = startup.clone();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
    // Unchanged file, second request: still kill.
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
    // The boundary ratchets to kill; a live broker gate
    // tightens through the next API reload.
    let mut daemon_reloaded = Config {
        kill_switch: true,
        ..startup.clone()
    };
    boundary.clamp_reload(boundary.releaser_switch_generation(), &mut daemon_reloaded);
    state.set_gate(crate::live_gate::LiveGate::Live);
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
}

#[test]
fn api_reload_between_daemon_read_and_reset_still_binds_brokers() {
    // The daemon reads the boundary, then an API reload
    // clamps and publishes DryRun, then the daemon cycle
    // reset stores its stale Live read: a broker
    // authorizing after the reset must still see DryRun,
    // with no window where the reset overwrote the clamp.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "dry_run: true\n").unwrap();
    let live = Config {
        dry_run: false,
        report_only: false,
        kill_switch: false,
        testing: false,
        ..Config::default()
    };
    let boundary = SharedModeBoundary::new(&live, None, None);
    let state = Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let mut cache = ConfigCache::with_boundary_and_state(boundary.clone(), Arc::clone(&state));
    // The daemon's boundary read, before the reload.
    assert_eq!(boundary.gate(), crate::live_gate::LiveGate::Live);
    let mut config = live.clone();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    // The cycle reset stores the cycle gate resolved
    // from the stale snapshot, as the daemon loop does;
    // the clamp stands at every instant after it.
    state.set_gate(crate::live_gate::LiveGate::resolve(
        &live,
        &crate::dry_run::DryRun::new(false),
        false,
    ));
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    state.tighten_gate(boundary.gate());
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
}

#[test]
fn scope_apply_reset_preserves_the_shared_broker_state() {
    // After a scope apply the cache resets, but later
    // API reloads still publish to the daemon-shared
    // broker state: a safe flip observed after the apply
    // binds the brokers the daemon holds.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(
        &path,
        "dry_run: false\nreport_only: false\nkill_switch: false\ntesting: false\n",
    )
    .unwrap();
    let live = Config {
        dry_run: false,
        report_only: false,
        kill_switch: false,
        testing: false,
        ..Config::default()
    };
    let boundary = SharedModeBoundary::new(&live, None, None);
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut cache = ConfigCache::with_boundary_and_state(boundary.clone(), Arc::clone(&state));
    let mut config = live.clone();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::Live);
    cache.reset_for_scope_apply();
    // The replaced file now says kill: the reload after
    // the reset tightens the same shared state.
    std::fs::write(&path, "kill_switch: true\n").unwrap();
    std::fs::File::open(&path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(60))
        .unwrap();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert!(config.kill_switch);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::KillSwitch);
}

#[test]
fn daemon_safe_window_binds_the_api_through_the_shared_boundary() {
    // The daemon and the API share one ratchet: a safe
    // window only the daemon observed (its cycle reload)
    // still binds the API, even when the file has flipped
    // back to live before the next request.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let live_text = "dry_run: false\nreport_only: false\nkill_switch: false\n\
                     testing: false\nreview_comment_stage: true\n";
    let write_live = |seconds| {
        std::fs::write(&path, live_text).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
            .unwrap();
    };
    write_live(10);
    let live = Config {
        dry_run: false,
        report_only: false,
        kill_switch: false,
        testing: false,
        review_comment_stage: true,
        ..Config::default()
    };
    let boundary = SharedModeBoundary::new(&live, None, None);
    let mut cache = ConfigCache::with_boundary(boundary.clone());
    let mut config = live.clone();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert!(!config.dry_run, "live startup must serve live");
    // The daemon cycle observes the safe window; no API
    // request lands while the file says safe.
    let mut daemon_reloaded = Config {
        dry_run: true,
        report_only: true,
        kill_switch: true,
        testing: true,
        review_comment_stage: false,
        ..live.clone()
    };
    boundary.clamp_reload(boundary.releaser_switch_generation(), &mut daemon_reloaded);
    // The file flips back to live before the next request:
    // the API reload is refused by the shared ratchet.
    write_live(20);
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert!(config.dry_run, "API served live after a daemon safe window");
    assert!(config.report_only);
    assert!(config.kill_switch);
    assert!(config.testing);
    assert!(!config.review_comment_stage);
    // Even a cached live config with no file change since
    // the last load is held to the boundary on the next
    // request, never served live.
    config = live.clone();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert!(
        config.dry_run,
        "cached live config served after the ratchet"
    );
    assert!(config.report_only && config.kill_switch && config.testing);
    // The reverse: a safe window only the API observed
    // binds the daemon's next cycle reload.
    let boundary = SharedModeBoundary::new(&live, None, None);
    let mut cache = ConfigCache::with_boundary(boundary.clone());
    std::fs::write(&path, "dry_run: true\nreport_only: true\n").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(30))
        .unwrap();
    let mut config = live.clone();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert!(config.dry_run && config.report_only);
    let mut daemon_reloaded = live;
    boundary.clamp_reload(boundary.releaser_switch_generation(), &mut daemon_reloaded);
    assert!(
        daemon_reloaded.dry_run && daemon_reloaded.report_only,
        "daemon went live after an API safe window"
    );
}

#[test]
fn api_state_serves_the_effective_testing_override_both_ways() {
    let snapshot = canned_snapshot();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    for (config_testing, testing_override, expected_testing, expected_mode) in [
        (false, Some(true), true, "testing"),
        (true, Some(false), false, "live"),
    ] {
        let config = Config {
            dry_run: false,
            report_only: false,
            testing: config_testing,
            ..canned_config()
        };
        let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
        let response = route_api(
            &get("/api/state"),
            &dashboard,
            &panel,
            &config,
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            None,
            testing_override,
            None,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 200);
        let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(state.config_view.testing, expected_testing);
        assert_eq!(state.config_view.mode.label(), expected_mode);
    }
}

#[test]
fn api_state_labels_namespace_and_operating_mode_separately() {
    // Dry-on reload over a live store: the snapshot is
    // still the live fork (`dry_run: false`) while the
    // operating gate already serves `dry-run`. The mirror
    // (shadow snapshot, config flipped live) never serves
    // a mode more live than dry-run either.
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    for (shadow, config_dry_run, expected_namespace, expected_mode) in [
        (false, true, false, "dry-run"),
        (true, false, true, "dry-run"),
        (false, false, false, "live"),
    ] {
        let mut snapshot = canned_snapshot();
        snapshot.shadow = shadow;
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let config = Config {
            dry_run: config_dry_run,
            report_only: false,
            testing: false,
            ..canned_config()
        };
        let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
        let response = route_api(
            &get("/api/state"),
            &dashboard,
            &panel,
            &config,
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            None,
            None,
            None,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 200);
        let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
        assert_eq!(state.config_view.dry_run, expected_namespace);
        assert_eq!(state.config_view.mode.label(), expected_mode);
    }
}

#[test]
fn scan_cache_reuses_the_scan_when_the_config_file_is_missing() {
    let mut cache = ScanCache::default();
    let first = cache.current_with(None).unwrap();
    let second = cache.current_with(None).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    // A config file appearing later still rescans.
    let third = cache
        .current_with(Some(FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10)))
        .unwrap();
    assert!(!Arc::ptr_eq(&first, &third));
}

#[test]
fn scan_cache_reuses_the_scan_while_the_config_is_unchanged() {
    let mut cache = ScanCache::default();
    let stamp = FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10);
    let first = cache.current_with(Some(stamp));
    assert!(first.is_some(), "the empty geectl config still scans");
    let first = first.unwrap();
    let second = cache.current_with(Some(stamp)).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    let third = cache
        .current_with(Some(FileStamp::synthetic(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            10,
        )))
        .unwrap();
    assert!(!Arc::ptr_eq(&first, &third));
    // Same mtime, different size: a rewrite inside one
    // timestamp tick rescans too.
    let fourth = cache
        .current_with(Some(FileStamp::synthetic(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1),
            11,
        )))
        .unwrap();
    assert!(!Arc::ptr_eq(&third, &fourth));
}

#[test]
fn config_cache_reloads_on_a_same_mtime_rewrite() {
    // A rewrite inside one timestamp tick keeps the mtime:
    // size (and on Unix inode/ctime) still names the change,
    // so the new config serves instead of the cached one.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let write_at = |path: &std::path::Path, text: &str| {
        std::fs::write(path, text).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(10))
            .unwrap();
    };
    write_at(&path, "api_port: 9001\n");
    let mut cache = ConfigCache::default();
    let mut config = Config::default();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9001);
    // Same mtime, longer file.
    write_at(&path, "api_port: 10001\n");
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 10001);
    // Same mtime and size, replaced file (new inode).
    // Unix only: off Unix the stamp is mtime and length,
    // which this replacement retains, so the cache cannot
    // distinguish the two ports there.
    #[cfg(unix)]
    {
        let replacement = dir.path().join("config.yaml.new");
        write_at(&replacement, "api_port: 10002\n");
        std::fs::rename(&replacement, &path).unwrap();
        cache.reload_if_stale(path.to_str().unwrap(), &mut config);
        assert_eq!(config.api_port, 10002);
    }
}

#[test]
fn scan_cache_marks_a_failed_rescan_stale() {
    // A failed rescan keeps serving the last good scan,
    // marked stale instead of presented as current; the
    // error text itself never leaves the daemon log.
    // Before any good scan the mark stays off
    // (unavailable covers that case), and a successful
    // rescan clears it.
    let mut cache = ScanCache::default();
    assert!(!cache.is_stale());
    let stamp = FileStamp::synthetic(SystemTime::UNIX_EPOCH, 10);
    assert!(cache.current_with(Some(stamp)).is_some());
    assert!(!cache.is_stale());
    cache.gate.note_failure("config exploded\nforged line");
    assert!(cache.is_stale());
    let next = FileStamp::synthetic(SystemTime::UNIX_EPOCH + Duration::from_secs(1), 10);
    assert!(cache.current_with(Some(next)).is_some());
    assert!(!cache.is_stale());
}

#[test]
fn scan_cache_stale_mark_clears_on_appear_fail_remove() {
    // Appear-fail-remove: a missing geectl config scans good
    // (stamp None), a config file appears and the rescan
    // fails, then the file is removed again and the stamp
    // reverts to the cached None. The unchanged early return
    // serves the same scan — current again for the missing
    // config — so the stale mark must clear there; no
    // rescan runs to clear it. The failed rescan is noted
    // directly: `enumerate_instances` reads the real geectl
    // config, so a test cannot stage its failure.
    let mut cache = ScanCache::default();
    let first = cache.current_with(None).unwrap();
    cache.gate.note_failure("config exploded");
    assert!(cache.is_stale());
    let again = cache.current_with(None).unwrap();
    assert!(Arc::ptr_eq(&first, &again));
    assert!(!cache.is_stale());
    assert!(cache.gate.last_error.is_none());
}

#[test]
fn config_cache_error_clears_on_revert_to_the_cached_stamp() {
    // The ConfigCache sibling of appear-fail-remove: an
    // intervening broken edit failed to load, then the file
    // is back at the cached stamp, so the unchanged early
    // return serves the last good config as current and the
    // recorded error must clear there. The failure is noted
    // directly: an exact stamp revert cannot be staged
    // through the filesystem, where ctime moves on restore.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    std::fs::write(&path, "api_port: 9001\n").unwrap();
    let mut cache = ConfigCache::default();
    let mut config = Config::default();
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9001);
    cache.gate.note_failure("config exploded");
    cache.config_error = Some("config exploded".to_string());
    cache.reload_if_stale(path.to_str().unwrap(), &mut config);
    assert_eq!(config.api_port, 9001);
    assert!(cache.config_error().is_none());
    assert!(cache.gate.last_error.is_none());
}

/// One posted action at an epoch timestamp, for the activity
/// fixture.
fn activity_action(action: &str, at: u64) -> ReviewAction {
    ReviewAction {
        action: action.to_string(),
        id: "1".to_string(),
        at: at.to_string(),
        fingerprint: String::new(),
    }
}

/// A canned snapshot for the activity view: records with
/// dated events around a fixed `now`, so the aggregation is
/// deterministic. Day 2: one self-filed FORWARDED forward and
/// one accept. Day 1: one comment plus one request-changes
/// (rule "no-spec-change") and one filed SR. Day 0: one human
/// decline, one MINE-DECLINED forward, one escalation, one
/// expired cooldown. One old record sits outside the range.
fn canned_activity_snapshot(now: u64) -> QueueSnapshot {
    let day0 = day_start(now);
    let day1 = day0 - DAY_SECS;
    let day2 = day0 - 2 * DAY_SECS;
    let mut a = test_record("obs:101", "default");
    a.tier = "auto".to_string();
    a.backend = "gitea".to_string();
    a.matched_rule = Some("no-spec-change".to_string());
    a.action_history = vec![
        activity_action("comment", day1 + 3600),
        activity_action("request-changes", day1 + 7200),
    ];
    a.updated_at = (day1 + 7200).to_string();
    let mut b = test_record("obs:102", "default");
    b.tier = "human".to_string();
    b.backend = "obs".to_string();
    b.self_filed = true;
    b.human_decision = Some("declined".to_string());
    b.human_decision_at = Some((day0 + 3600).to_string());
    b.forward_verdict = Some("MINE-DECLINED".to_string());
    b.forward_decided_at = Some((day0 + 7200).to_string());
    b.escalation_reason = Some("needs a human".to_string());
    b.escalated_at = Some((day0 + 100).to_string());
    b.cooldown_until = Some((day0 + 50).to_string());
    b.updated_at = (day0 + 7200).to_string();
    let mut c = test_record("obs:103", "default");
    c.tier = "mid".to_string();
    c.backend = "gitea".to_string();
    c.self_filed = true;
    c.forward_verdict = Some("FORWARDED".to_string());
    c.forward_decided_at = Some((day2 + 3600).to_string());
    c.action_history = vec![activity_action("accept", day2 + 7200)];
    c.updated_at = (day2 + 7200).to_string();
    let mut old = test_record("obs:104", "default");
    old.action_history = vec![activity_action("request-changes", day2 - 4 * DAY_SECS)];
    old.updated_at = (day2 - 4 * DAY_SECS).to_string();

    let mut e1 = test_entry("filed-pkg", UpdateKind::Routine);
    e1.sr_id = Some("123".to_string());
    e1.filed_at = Some((day1 + 3600).to_string());
    e1.updated_at = (day1 + 3600).to_string();
    let mut e2 = test_entry("unfiled-pkg", UpdateKind::Routine);
    e2.updated_at = (day1 + 100).to_string();

    QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![e1, e2],
        reviews: vec![a, b, c, old],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    }
}

#[test]
fn day_filter_excludes_a_corrupt_timestamp() {
    let now = 1_769_472_000;
    let mut entry = test_entry("alpha", UpdateKind::Routine);
    entry.updated_at = "not-a-time".to_string();
    let mut record = test_record("obs:101", "default");
    record.updated_at = "not-a-time".to_string();
    for day in [day_start(now), day_start(now) - DAY_SECS, 0] {
        let query = ListQuery {
            day: Some(day),
            ..Default::default()
        };
        assert!(!list_day_matches_entry(&entry, &query));
        assert!(!list_day_matches_record(&record, &query));
    }
}

#[test]
fn activity_ignores_a_corrupt_action_timestamp() {
    let now = 1_769_472_000;
    let mut record = test_record("obs:101", "default");
    record.action_history = vec![activity_action("comment", 0)];
    record.action_history[0].at = "not-a-time".to_string();
    assert!(!record_has_activity(&record, "reviewed"));
    assert!(!record_has_activity_on_day(
        &record,
        "reviewed",
        day_start(now)
    ));
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![],
        reviews: vec![record],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    };
    let stats = activity_stats(&snapshot, 0, now + DAY_SECS, now, Default::default());
    assert_eq!(stats.reviewed, 0);
    assert_eq!(stats.reviewed_records, 0);
}

#[test]
fn activity_human_decisions_key_scrubs_like_served_review() {
    let now = 1_800_000_000;
    let mut snapshot = canned_activity_snapshot(now);
    // Ordinary vocabulary crosses verbatim (pinned in the
    // mock-shape test); an excerpt-shaped decision collapses
    // to the served spelling, never a raw map key.
    snapshot.reviews[1].human_decision =
        Some("OCR NO-GO on tree abc: SECRET finding excerpt".to_string());
    // Sibling activity keys scrub identically.
    snapshot.reviews[0].tier = "OCR NO-GO tier SECRET excerpt".to_string();
    snapshot.reviews[0].backend = "OCR NO-GO backend SECRET excerpt".to_string();
    snapshot.reviews[0].matched_rule = Some("OCR NO-GO rule SECRET excerpt".to_string());
    snapshot.reviews[0].action_history[0].action = "OCR NO-GO action SECRET excerpt".to_string();
    snapshot.reviews[1].forward_verdict = Some("OCR NO-GO verdict SECRET excerpt".to_string());
    let stats = activity_stats(
        &snapshot,
        day_start(now) - 2 * DAY_SECS,
        day_start(now) + DAY_SECS,
        now,
        Default::default(),
    );
    assert_eq!(
        stats.human_decisions,
        BTreeMap::from([("OCR NO-GO (see OCR findings)".to_string(), 1)])
    );
    let scrubbed = "OCR NO-GO (see OCR findings)".to_string();
    assert!(stats.reviewed_by_tier.contains_key(&scrubbed));
    assert!(stats.reviewed_by_backend.contains_key(&scrubbed));
    assert!(stats.actions_by_kind.contains_key(&scrubbed));
    assert!(stats.forward_verdicts.contains_key(&scrubbed));
    assert!(
        stats
            .rejected_by_us_by_reason
            .keys()
            .all(|k| !k.contains("excerpt")),
        "rejected reasons: {:?}",
        stats.rejected_by_us_by_reason
    );
    for map in [
        &stats.human_decisions,
        &stats.reviewed_by_tier,
        &stats.reviewed_by_backend,
        &stats.actions_by_kind,
        &stats.forward_verdicts,
        &stats.rejected_by_us_by_reason,
    ] {
        assert!(
            map.keys()
                .all(|k| !k.contains("excerpt") && !k.contains("SECRET")),
            "raw excerpt key in {map:?}"
        );
    }
}

#[test]
fn pct_rounds_to_one_decimal_and_zero_of_zero_is_zero() {
    assert_eq!(pct(1, 3), 33.3);
    assert_eq!(pct(2, 3), 66.7);
    assert_eq!(pct(0, 0), 0.0);
    assert_eq!(pct(1, 2), 50.0);
    assert_eq!(pct_or_none(1, 2), Some(50.0));
    assert_eq!(pct_or_none(1, 0), None);
}

#[test]
fn resolve_activity_range_pins_defaults_presets_and_caps() {
    let now = 1_800_000_000;
    let today = day_start(now);
    // Default: 30 days.
    let (from, to) = resolve_activity_range(&ActivityQuery::default(), now);
    assert_eq!((from, to), (today - 29 * DAY_SECS, today + DAY_SECS));
    // Presets.
    let q = ActivityQuery {
        range: Some(7),
        ..Default::default()
    };
    assert_eq!(
        resolve_activity_range(&q, now),
        (today - 6 * DAY_SECS, today + DAY_SECS)
    );
    let q = ActivityQuery {
        range: Some(90),
        ..Default::default()
    };
    assert_eq!(
        resolve_activity_range(&q, now),
        (today - 89 * DAY_SECS, today + DAY_SECS)
    );
    // Custom range.
    let q = ActivityQuery {
        from: parse_day("2026-11-01"),
        to: parse_day("2026-11-15"),
        ..Default::default()
    };
    let (from, to) = resolve_activity_range(&q, now);
    assert_eq!(day_key(from), "2026-11-01");
    assert_eq!(day_key(to - DAY_SECS), "2026-11-15");
    // From older than 90 days clamps to the cap.
    let q = ActivityQuery {
        from: parse_day("2020-01-01"),
        to: parse_day("2027-01-15"),
        ..Default::default()
    };
    let (from, to) = resolve_activity_range(&q, now);
    assert_eq!(from, today - 90 * DAY_SECS);
    assert_eq!(to, today + DAY_SECS);
    // From after to falls back to the default.
    let q = ActivityQuery {
        from: parse_day("2027-01-15"),
        to: parse_day("2027-01-10"),
        ..Default::default()
    };
    assert_eq!(
        resolve_activity_range(&q, now),
        (today - 29 * DAY_SECS, today + DAY_SECS)
    );
    // A lone from runs to today; a lone to runs from the cap.
    let q = ActivityQuery {
        from: parse_day("2026-11-01"),
        ..Default::default()
    };
    assert_eq!(
        resolve_activity_range(&q, now),
        (parse_day("2026-11-01").unwrap(), today + DAY_SECS)
    );
    let q = ActivityQuery {
        to: parse_day("2026-11-15"),
        ..Default::default()
    };
    assert_eq!(
        resolve_activity_range(&q, now),
        (
            today - 90 * DAY_SECS,
            parse_day("2026-11-15").unwrap() + DAY_SECS
        )
    );
    // An unknown preset falls back to the default.
    let q = ActivityQuery::from_query(&[("range".to_string(), "45".to_string())]);
    assert_eq!(
        resolve_activity_range(&q, now),
        (today - 29 * DAY_SECS, today + DAY_SECS)
    );
}

#[test]
fn activity_counts_batch_escalations_in_range() {
    let now = 1_800_000_000;
    let mut snapshot = canned_activity_snapshot(now);
    let before = activity_stats(
        &snapshot,
        day_start(now) - 2 * DAY_SECS,
        day_start(now) + DAY_SECS,
        now,
        Default::default(),
    );
    let mut batch: crate::batch::BatchRecord = serde_json::from_value(serde_json::json!({
        "id": "batch-activity",
        "devel_project": "KDE:Gear",
        "factory_version": "1.0",
        "upstream_version": "2.0",
        "members": ["foo", "bar"],
        "status": "escalated",
        "created_at": "100",
        "updated_at": "100"
    }))
    .unwrap();
    batch.escalation_reason = Some("batch blocked by bar".to_string());
    batch.escalated_at = Some((day_start(now) + 200).to_string());
    snapshot.batches = vec![batch];
    let stats = activity_stats(
        &snapshot,
        day_start(now) - 2 * DAY_SECS,
        day_start(now) + DAY_SECS,
        now,
        Default::default(),
    );
    assert_eq!(stats.escalations, before.escalations + 1);
    assert_eq!(
        stats.escalations_by_reason.get("batch blocked by bar"),
        Some(&1)
    );
    // Outside the range the same batch counts nothing.
    let stats = activity_stats(
        &snapshot,
        day_start(now) + DAY_SECS,
        day_start(now) + 2 * DAY_SECS,
        now,
        Default::default(),
    );
    assert_eq!(stats.escalations, 0);
}

#[test]
fn activity_stats_pins_the_mock_shape() {
    let now = 1_800_000_000;
    let snapshot = canned_activity_snapshot(now);
    let day0 = day_start(now);
    let stats = activity_stats(
        &snapshot,
        day0 - 2 * DAY_SECS,
        day0 + DAY_SECS,
        now,
        Default::default(),
    );
    // Headline: 4 decided-outcome events, 2 rejected by us,
    // 2 forwards decided, 1 rejected to us.
    assert_eq!(stats.reviewed, 4);
    assert_eq!(stats.rejected_by_us, 2);
    assert_eq!(stats.rejected_by_us_pct, 50.0);
    assert_eq!(stats.forwards_decided, 2);
    assert_eq!(stats.rejected_to_us, 1);
    assert_eq!(stats.rejected_to_us_pct, 50.0);
    assert_eq!(stats.reviewed_records, 3);
    assert_eq!(
        stats.reviewed_by_tier,
        BTreeMap::from([
            ("auto".to_string(), 2),
            ("human".to_string(), 1),
            ("mid".to_string(), 1),
        ])
    );
    assert_eq!(
        stats.reviewed_by_backend,
        BTreeMap::from([("gitea".to_string(), 3), ("obs".to_string(), 1),])
    );
    assert_eq!(stats.reviewed_self_filed, 2);
    assert_eq!(
        stats.actions_by_kind,
        BTreeMap::from([
            ("accept".to_string(), 1),
            ("comment".to_string(), 1),
            ("request-changes".to_string(), 1),
        ])
    );
    assert_eq!(
        stats.human_decisions,
        BTreeMap::from([("declined".to_string(), 1)])
    );
    assert_eq!(stats.escalations, 1);
    assert_eq!(
        stats.escalations_by_reason,
        BTreeMap::from([("needs a human".to_string(), 1)])
    );
    assert_eq!(stats.srs_filed, 1);
    assert_eq!(stats.cooldowns_expired, 1);
    assert_eq!(
        stats.rejected_by_us_by_reason,
        BTreeMap::from([
            ("human declined".to_string(), 1),
            ("rule \"no-spec-change\"".to_string(), 1),
        ])
    );
    assert_eq!(
        stats.forward_verdicts,
        BTreeMap::from([
            ("FORWARDED".to_string(), 1),
            ("MINE-DECLINED".to_string(), 1),
        ])
    );
    // Per day, zero-filled, oldest first.
    assert_eq!(stats.per_day.len(), 3);
    let day2 = &stats.per_day[0];
    assert_eq!(day2.reviewed, 1);
    assert_eq!(day2.req_changes, 0);
    assert_eq!(day2.human, 0);
    assert_eq!(day2.forwards, 1);
    assert_eq!(day2.declined_to_us, 0);
    assert_eq!(day2.accepted_pct, Some(100.0));
    assert_eq!(day2.rejected_by_us_pct, Some(0.0));
    assert_eq!(day2.rejected_to_us_pct, Some(0.0));
    let day1 = &stats.per_day[1];
    assert_eq!(day1.reviewed, 2);
    assert_eq!(day1.req_changes, 1);
    assert_eq!(day1.human, 0);
    assert_eq!(day1.forwards, 0);
    assert_eq!(day1.declined_to_us, 0);
    assert_eq!(day1.accepted_pct, Some(50.0));
    assert_eq!(day1.rejected_by_us_pct, Some(50.0));
    assert_eq!(day1.rejected_to_us_pct, None);
    let day0 = &stats.per_day[2];
    assert_eq!(day0.reviewed, 1);
    assert_eq!(day0.req_changes, 0);
    assert_eq!(day0.human, 1);
    assert_eq!(day0.human_declined, 1);
    assert_eq!(day0.forwards, 1);
    assert_eq!(day0.declined_to_us, 1);
    assert_eq!(day0.accepted_pct, Some(0.0));
    assert_eq!(day0.rejected_by_us_pct, Some(100.0));
    assert_eq!(day0.rejected_to_us_pct, Some(100.0));
}

#[test]
fn activity_stats_cooldown_expired_requires_self_filed_and_not_hotfix() {
    let now = 1_800_000_000;
    let day0 = day_start(now);
    // Never self-filed, lapsed cooldown: no cooldown to expire.
    let mut never_filed = test_record("obs:201", "default");
    never_filed.cooldown_until = Some((day0 + 50).to_string());
    // Self-filed hotfix, lapsed cooldown: the cooldown never
    // held it back.
    let mut hotfix = test_record("obs:202", "default");
    hotfix.self_filed = true;
    hotfix.hotfix = true;
    hotfix.cooldown_until = Some((day0 + 50).to_string());
    // Self-filed, lapsed cooldown: expired, as before.
    let mut filed = test_record("obs:203", "default");
    filed.self_filed = true;
    filed.cooldown_until = Some((day0 + 50).to_string());
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![],
        reviews: vec![never_filed, hotfix, filed],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    };
    let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
    assert_eq!(stats.cooldowns_expired, 1);
}

#[test]
fn activity_human_requires_a_decision_not_just_a_timestamp() {
    let now = 1_800_000_000;
    let day0 = day_start(now);
    let mut bare = test_record("obs:204", "default");
    bare.human_decision_at = Some((day0 + 3600).to_string());
    assert!(!record_has_activity(&bare, "human"));
    assert!(!record_has_activity_on_day(&bare, "human", day0));
    let mut decided = test_record("obs:205", "default");
    decided.human_decision = Some("approved".to_string());
    decided.human_decision_at = Some((day0 + 3600).to_string());
    assert!(record_has_activity(&decided, "human"));
    assert!(record_has_activity_on_day(&decided, "human", day0));
}

#[test]
fn activity_reviewed_requires_a_decision_not_just_a_timestamp() {
    let now = 1_800_000_000;
    let day0 = day_start(now);
    // A bare timestamp is not a decided outcome: the
    // ?activity=reviewed list must not show it, like the stats.
    let mut bare = test_record("obs:209", "default");
    bare.human_decision_at = Some((day0 + 3600).to_string());
    assert!(!record_has_activity(&bare, "reviewed"));
    assert!(!record_has_activity_on_day(&bare, "reviewed", day0));
    let mut decided = test_record("obs:210", "default");
    decided.human_decision = Some("approved".to_string());
    decided.human_decision_at = Some((day0 + 3600).to_string());
    assert!(record_has_activity(&decided, "reviewed"));
    assert!(record_has_activity_on_day(&decided, "reviewed", day0));
    // List vs totals: the reviewed list over the day matches
    // the stats over the same day exactly.
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![],
        reviews: vec![bare, decided],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    };
    let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
    assert_eq!(stats.reviewed, 1);
    assert_eq!(stats.reviewed_records, 1);
    assert_eq!(
        snapshot
            .reviews
            .iter()
            .filter(|r| record_has_activity_on_day(r, "reviewed", day0))
            .count(),
        stats.reviewed_records as usize
    );
}

#[test]
fn activity_list_matches_stats_on_every_leg() {
    // The list-vs-totals agreement, generalised from `reviewed`
    // to every leg: the filter and the stats read the one event
    // source, so a list filtered to a day shows exactly the
    // records the per-day table counts. Each fixture record
    // carries at most one event of a leg per day, so the record
    // count and the event count coincide there; `reviewed` is
    // compared range-wide against the distinct-record count,
    // like the reviewed-leg test (one record can post twice in
    // a day, so its per-day event count is not a record count).
    let now = 1_800_000_000;
    let snapshot = canned_activity_snapshot(now);
    let day0 = day_start(now);
    let from = day0 - 2 * DAY_SECS;
    let stats = activity_stats(&snapshot, from, day0 + DAY_SECS, now, Default::default());
    assert_eq!(
        snapshot
            .reviews
            .iter()
            .filter(|r| record_has_activity_in(r, "reviewed", from, day0 + DAY_SECS))
            .count(),
        stats.reviewed_records as usize
    );
    for (i, day) in [day0 - 2 * DAY_SECS, day0 - DAY_SECS, day0]
        .iter()
        .enumerate()
    {
        let per_day = &stats.per_day[i];
        for (activity, counted) in [
            ("req-changes", per_day.req_changes),
            ("human", per_day.human),
            ("forwards", per_day.forwards),
            ("declined-to-us", per_day.declined_to_us),
        ] {
            assert_eq!(
                snapshot
                    .reviews
                    .iter()
                    .filter(|r| record_has_activity_on_day(r, activity, *day))
                    .count(),
                counted as usize,
                "{activity} on day {i}"
            );
        }
    }
}

#[test]
fn activity_stats_srs_filed_requires_sr_id_and_counts_forwards_once() {
    let now = 1_800_000_000;
    let day0 = day_start(now);
    let mut with_id = test_entry("filed-pkg", UpdateKind::Routine);
    with_id.sr_id = Some("1400001".to_string());
    with_id.filed_at = Some((day0 + 3600).to_string());
    // A filed_at with no sr_id is not a filing.
    let mut no_id = test_entry("noid-pkg", UpdateKind::Routine);
    no_id.filed_at = Some((day0 + 3600).to_string());
    // A Gitea pull-request handle is not an SR.
    let mut gitea = test_entry("gitea-pkg", UpdateKind::Routine);
    gitea.sr_id = Some("gitea:owner/repo#3".to_string());
    gitea.filed_at = Some((day0 + 3600).to_string());
    // The same SR through the forward leg: counts once.
    let mut forward = test_record("obs:206", "default");
    forward.self_filed = true;
    forward.self_filed_id = Some("1400001".to_string());
    forward.self_filed_at = Some((day0 + 3600).to_string());
    // A forward-only filing: no entry, only the record mark.
    let mut forward_only = test_record("obs:207", "default");
    forward_only.self_filed = true;
    forward_only.self_filed_id = Some("1400002".to_string());
    forward_only.self_filed_at = Some((day0 + 7200).to_string());
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![with_id, no_id, gitea],
        reviews: vec![forward, forward_only],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    };
    let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
    assert_eq!(stats.srs_filed, 2);
}

#[test]
fn activity_stats_counts_entry_escalations_too() {
    let now = 1_800_000_000;
    let day0 = day_start(now);
    let mut entry = test_entry("esc-pkg", UpdateKind::Routine);
    entry.status = "escalated".to_string();
    entry.escalated_at = Some((day0 + 3600).to_string());
    entry.escalation_reason = Some("needs a human".to_string());
    let mut record = test_record("obs:208", "default");
    record.escalated_at = Some((day0 + 7200).to_string());
    record.escalation_reason = Some("needs a human".to_string());
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![entry],
        reviews: vec![record],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    };
    let stats = activity_stats(&snapshot, day0, day0 + DAY_SECS, now, Default::default());
    assert_eq!(stats.escalations, 2);
    assert_eq!(
        stats.escalations_by_reason,
        BTreeMap::from([("needs a human".to_string(), 2)])
    );
}

#[test]
fn resolve_activity_range_returns_empty_for_no_retention_overlap() {
    let now = 1_800_000_000;
    let today = day_start(now);
    // Entirely before retention: empty at the cap, not the default.
    let q = ActivityQuery {
        from: parse_day("2020-01-01"),
        to: parse_day("2020-01-31"),
        ..Default::default()
    };
    assert_eq!(
        resolve_activity_range(&q, now),
        (today - 90 * DAY_SECS, today - 90 * DAY_SECS)
    );
    // Entirely after today: empty at the requested start.
    let q = ActivityQuery {
        from: parse_day("2028-01-01"),
        to: parse_day("2028-01-31"),
        ..Default::default()
    };
    let (from, to) = resolve_activity_range(&q, now);
    assert_eq!(from, to);
    assert_eq!(from, parse_day("2028-01-01").unwrap());
    // And the stats on an empty range are zero with no per-day rows.
    let snapshot = canned_activity_snapshot(now);
    let stats = activity_stats(&snapshot, from, to, now, Default::default());
    assert_eq!(stats.days, 0);
    assert!(stats.per_day.is_empty());
    assert_eq!(stats.reviewed, 0);
    assert_eq!(stats.from, stats.to);
}

#[test]
fn bump_day_drops_timestamps_outside_the_table() {
    let from = 1_800_000_000;
    let mut per_day = vec![DayActivity {
        cohort_coverage: cohorts::Coverage::Full,
        unknown_run_start: false,
        cohorts: Default::default(),
        date: "2027-01-15".to_string(),
        reviewed: 0,
        req_changes: 0,
        human: 0,
        human_declined: 0,
        forwards: 0,
        declined_to_us: 0,
        accepted_pct: None,
        rejected_by_us_pct: None,
        rejected_to_us_pct: None,
    }];
    // Before the range: no longer folded onto day 0.
    bump_day(&mut per_day, from, from - 1, |day| day.reviewed += 1);
    assert_eq!(per_day[0].reviewed, 0);
    // Past the end: dropped.
    bump_day(&mut per_day, from, from + DAY_SECS, |day| day.reviewed += 1);
    assert_eq!(per_day[0].reviewed, 0);
    // In range: counted.
    bump_day(&mut per_day, from, from + 3600, |day| day.reviewed += 1);
    assert_eq!(per_day[0].reviewed, 1);
}

#[test]
fn activity_stats_empty_range_is_zero() {
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        entries: vec![],
        reviews: vec![],
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: 0,
    };
    let stats = activity_stats(&snapshot, 0, 7 * DAY_SECS, 0, Default::default());
    assert_eq!(stats.reviewed, 0);
    assert_eq!(stats.rejected_by_us_pct, 0.0);
    assert_eq!(stats.rejected_to_us_pct, 0.0);
    assert_eq!(stats.per_day.len(), 7);
    assert!(stats.per_day.iter().all(|d| d.accepted_pct.is_none()));
    assert!(stats.per_day.iter().all(|d| d.reviewed == 0));
}

#[test]
fn unnamed_claim_is_visible_until_named_or_finished() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let now = day_start(now_unix()) + 600;
    let _clock = crate::observer::PinnedToday::pin_at_instant(now);
    let live = DryRun::new(false);
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue
        .add(
            test_entry("foo", UpdateKind::Routine),
            crate::queue::DedupChecks::none(),
            &live,
        )
        .unwrap();
    let snapshot = |q: &Queue| QueueSnapshot::from_queue_at(q, now).outcomes.runs;
    queue
        .claim_entry_for("foo", "", "alice", None, &live)
        .unwrap();
    let pending = snapshot(&queue);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].state, cohorts::Run::Pending);
    queue.save(&live).unwrap();
    queue.load().unwrap();
    assert_eq!(snapshot(&queue), pending);
    queue
        .claim_entry_for("foo", "", "alice", Some("named"), &live)
        .unwrap();
    queue.set_status("foo", "blocked", &live).unwrap();
    queue.save(&live).unwrap();
    queue.load().unwrap();
    let runs = snapshot(&queue);
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].id, "named");
    assert_eq!(runs[0].at, pending[0].at);
    assert_eq!(runs[0].state, cohorts::Run::Failed);
}

#[test]
fn legacy_work_named_after_midnight_stays_on_its_acquisition_day() {
    assert_legacy_activity_after_completion(2);
}

#[test]
fn legacy_work_completed_without_renewal_stays_on_its_acquisition_day() {
    assert_legacy_activity_after_completion(0);
}

fn assert_legacy_activity_after_completion(renewals: usize) {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let today = day_start(now_unix());
    let started = today - 60;
    let now = today + 600;
    let _clock = crate::observer::PinnedToday::pin_at_instant(now);
    let mut entry = serde_json::to_value(test_entry("foo", UpdateKind::Routine)).unwrap();
    entry["status"] = "in_progress".into();
    entry["lock"] = serde_json::json!({
        "locked_by": "alice", "locked_at": started.to_string(),
        "last_progress_at": (today + 120).to_string(), "step": "updating"
    });
    entry["events"] = serde_json::json!([
        {"package":"foo", "agent":"alice", "time":started.to_string(),
         "event":"transition", "from":"queued", "to":"updating"},
        {"package":"foo", "agent":"alice", "time":(today + 60).to_string(),
         "event":"claimed", "from":"updating", "to":"updating", "next":"night"},
        {"package":"foo", "agent":"alice", "time":(today + 120).to_string(),
         "event":"claimed", "from":"updating", "to":"updating", "next":"night"}
    ]);
    std::fs::write(&path, serde_json::json!({"entries":[entry]}).to_string()).unwrap();
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    for _ in 0..renewals {
        queue
            .claim_entry_for("foo", "", "alice", Some("night"), &live)
            .unwrap();
        queue.save(&live).unwrap();
        queue.load().unwrap();
    }
    queue.set_status("foo", "blocked", &live).unwrap();
    queue.save(&live).unwrap();
    queue.load().unwrap();
    let snapshot = QueueSnapshot::from_queue_at(&queue, now);
    let response = route_test(&get("/api/activity?range=7"), &snapshot, &canned_config());
    let stats: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(stats["cohort_total"], 1);
    assert_eq!(stats["per_day"][5]["updater"]["failed"], 1);
    assert_eq!(stats["per_day"][6]["updater"]["failed"], 0);
    assert_eq!(stats["cohort_rows"][0]["id"], "night");
    assert_eq!(stats["cohort_rows"][0]["at"], started);
}

#[test]
fn activity_only_shows_retained_future_evidence_when_the_clock_catches_up() {
    let now = day_start(now_unix()) + 600;
    let mut snapshot = canned_activity_snapshot(now);
    snapshot.outcomes.coverage_start = Some(1);
    snapshot
        .outcomes
        .record_run("foo", "", "later", now + 1, cohorts::Run::Failed);
    for offset in [0, 1] {
        snapshot.snapshot_at = now + offset;
        let stats = activity_stats(
            &snapshot,
            day_start(now),
            day_start(now) + DAY_SECS,
            now + offset,
            Default::default(),
        );
        assert_eq!(stats.cohorts.cohort_total, offset as usize);
        assert_eq!(
            stats.cohorts.coverage_start,
            Some(cohorts::Outcomes::oldest_start(now))
        );
    }
}

#[test]
fn unprovable_legacy_start_marks_the_lock_day_without_inventing_a_run() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let today = day_start(now_unix());
    let now = today + 600;
    let _clock = crate::observer::PinnedToday::pin_at_instant(now);
    let mut entry = serde_json::to_value(test_entry("foo", UpdateKind::Routine)).unwrap();
    entry["status"] = "in_progress".into();
    entry["lock"] = serde_json::json!({
        "locked_by":"alice", "locked_at":(today - 60).to_string(),
        "last_progress_at":today.to_string()
    });
    std::fs::write(
        &path,
        serde_json::json!({"entries":[entry],
            "outcomes":{"coverage_start":today - 3 * DAY_SECS}
        })
        .to_string(),
    )
    .unwrap();
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    queue
        .claim_entry_for("foo", "", "alice", Some("legacy"), &live)
        .unwrap();
    queue.set_status("foo", "blocked", &live).unwrap();
    queue.save(&live).unwrap();
    queue.load().unwrap();
    let snapshot = QueueSnapshot::from_queue_at(&queue, now);
    let response = route_test(&get("/api/activity?range=7"), &snapshot, &canned_config());
    let stats: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(stats["cohort_total"], 0);
    assert_eq!(stats["per_day"][4]["cohort_coverage"], "full");
    assert_eq!(stats["per_day"][5]["cohort_coverage"], "partial");
    assert_eq!(stats["per_day"][5]["unknown_run_start"], true);
}

#[test]
fn loaded_legacy_filings_are_unknown_before_any_poll() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let file = path.to_str().unwrap();
    let now = now_unix();
    let legacy = serde_json::json!({
        "entries": [],
        "outcomes": {
            "coverage_start": now, "cursor": 0, "runs": [],
            "obs_submits": [
                {"package":"foo","instance":"default","id":"1","at":now,"state":"open"},
                {"package":"foo","instance":"default","id":"2","at":now,"state":"accepted"},
                {"package":"foo","instance":"default","id":"3","at":now,"state":"declined"}
            ]
        }
    })
    .to_string();
    std::fs::write(&path, &legacy).unwrap();
    let read = Queue::open_read(file).unwrap();
    let snapshot = QueueSnapshot::from_queue_at(&read, now);
    let cfg = canned_config();
    let api = route_test(&get("/api/activity?range=7"), &snapshot, &cfg);
    let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
    assert_eq!(data["outgoing_devel"]["open"], 0);
    assert_eq!(data["outgoing_devel"]["unknown"], 1);
    assert_eq!(data["outgoing_devel"]["accepted_pct"], 50.0);
    assert_eq!(data["cohort_rows"][0]["state"], "unknown");
    assert_eq!(
        data["cohort_rows"][0].get("server_id"),
        Some(&serde_json::Value::Null)
    );
    let mut queue = Queue::open(file).unwrap();
    queue.save(&DryRun::new(true)).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), legacy);
    queue.save(&DryRun::new(false)).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let rows = &saved["outcomes"]["obs_submits"];
    assert_eq!(rows[0]["state"], "unknown");
    assert_eq!(rows[1]["state"], "accepted");
    assert_eq!(rows[2]["state"], "declined");
    queue.load().unwrap();
    assert_eq!(queue.outcomes.obs_submits, snapshot.outcomes.obs_submits);
}

#[test]
#[ignore = "requires Playwright and Chromium"]
fn activity_browser() {
    use crate::outcomes::{Filing, Run};
    let (state, _dir, _) = decide_test_state();
    let mut queue = state.queue.lock().unwrap();
    let day = day_start(now_unix()) - DAY_SECS;
    queue.outcomes.coverage_start = Some(day + 100);
    for i in 0..50 {
        queue.outcomes.record_run(
            "<foo>",
            if i == 1 { "default" } else { "" },
            &match i {
                2 | 3 => format!("{}{i}", "x".repeat(299)),
                4 | 5 => format!("{}{i}", "🦀<&\"".repeat(1024)),
                _ => format!("run-{}", if i == 1 { 0 } else { i }),
            },
            day + 100 + i,
            if i < 25 { Run::Ready } else { Run::Failed },
        );
    }
    for (i, result) in [Filing::Accepted, Filing::Declined, Filing::Open]
        .into_iter()
        .enumerate()
    {
        queue.outcomes.submitted(
            "foo",
            "default",
            if i < 2 { "1" } else { "3" },
            day + 200,
            if i == 1 {
                "https://second.example.org"
            } else {
                geectl::obs::OBS_API_BASE
            },
        );
        queue.outcomes.obs_submits[i].state = result;
    }
    state.publish(
        &queue,
        &state.observer.lock().unwrap(),
        None,
        CycleStatus::default(),
        state.load_releaser_audit(queue.is_shadow()),
    );
    drop(queue);
    let (_server, port) = spawn_api_on_free_port(Arc::clone(&state), "127.0.0.1");
    let status = std::process::Command::new("python3")
        .arg("tests/activity_browser.py")
        .arg(format!("http://127.0.0.1:{port}"))
        .arg(day_key(day))
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn list_day_and_activity_filters_pin() {
    let now = 1_800_000_000;
    let snapshot = canned_activity_snapshot(now);
    let config = canned_config();
    let day0 = day_key(day_start(now));
    let day1 = day_key(day_start(now) - DAY_SECS);
    // Day filter alone: items last updated that day.
    let query = ListQuery {
        day: parse_day(&day0),
        ..Default::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:102"]
    );
    // Request-changes on day 1.
    let query = ListQuery {
        day: parse_day(&day1),
        activity: Some("req-changes".to_string()),
        ..Default::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:101"]
    );
    // Human decisions on day 0.
    let query = ListQuery {
        day: parse_day(&day0),
        activity: Some("human".to_string()),
        ..Default::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:102"]
    );
    // Declined-to-us on day 0; nothing declined on day 1.
    let query = ListQuery {
        day: parse_day(&day0),
        activity: Some("declined-to-us".to_string()),
        ..Default::default()
    };
    assert_eq!(
        handles(&filtered_sorted_rows(&snapshot, &config, &query)),
        vec!["obs:102"]
    );
    let query = ListQuery {
        day: parse_day(&day1),
        activity: Some("declined-to-us".to_string()),
        ..Default::default()
    };
    assert!(filtered_sorted_rows(&snapshot, &config, &query).is_empty());
    // An unknown activity value is ignored, like any other
    // unknown filter value: parsing drops it, so only the day
    // filter applies.
    let query = ListQuery::from_query(&[
        ("day".to_string(), day0.clone()),
        ("activity".to_string(), "bogus".to_string()),
    ]);
    assert_eq!(query.activity, None);
    let rows = filtered_sorted_rows(&snapshot, &config, &query);
    assert_eq!(handles(&rows), vec!["obs:102"]);
}

#[test]
fn unparsable_updated_at_matches_no_day() {
    let mut record = test_record("obs:201", "default");
    record.updated_at = "hand-written".to_string();
    let mut entry = test_entry("bad-pkg", UpdateKind::Routine);
    entry.updated_at = "hand-written".to_string();
    let query = ListQuery {
        day: parse_day("1970-01-01"),
        ..Default::default()
    };
    assert!(!list_day_matches_record(&record, &query));
    assert!(!list_day_matches_entry(&entry, &query));
}

#[test]
fn api_state_serves_the_published_dto_scrubbed_and_redacted() {
    let mut snapshot = canned_snapshot();
    // Shadow snapshot: the DTO labels the namespace shown,
    // even though the route override/config could flip.
    snapshot.shadow = true;
    snapshot.entries[0].spawn_record = Some(crate::queue::SpawnRecord {
        build_target: None,
        dispatch_charge: None,
        settlement_deferred: false,
        finished: false,
        crash_reason: None,
        run_id: "run-1".to_string(),
        backend: crate::config::AgentBackend::Opencode,
        container_id: Some("cid".to_string()),
        container_name: Some("cname".to_string()),
        started_at: "1700000100".to_string(),
        workdir: "/secret/workdir".to_string(),
        handover_path: Some("/secret/handover.json".to_string()),
        extra_container_targets: vec!["cid-extra".to_string()],
        extra_handover_paths: vec!["/secret/handover-extra.json".to_string()],
        mode: None,
    });
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let panel = BudgetPanel::from_snapshots(&dashboard, &canned_config(), None);
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    let response = route_api(
        &get("/api/state"),
        &dashboard,
        &panel,
        &canned_config(),
        None,
        &mut ScanCache::default(),
        "config.yaml",
        &queue,
        dir.path().join("queue.json").to_str().unwrap(),
        &published,
        Some(true),
        None,
        None,
        None,
        &crate::worker_broker::BrokerState::default(),
        &SharedModeBoundary::default(),
    );
    assert_eq!(response.status, 200);
    let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
    assert_eq!(state.api_version, crate::api_dto::API_VERSION);
    assert_eq!(state.daemon_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(state.snapshot.entries.len(), snapshot.entries.len());
    assert!(
        !response.body.contains("entry_views"),
        "state must not ship per-entry views: {}",
        response.body
    );
    assert_eq!(state.snapshot.snapshot_at, snapshot.snapshot_at);
    assert!(state.config_view.dry_run);
    assert!(state.config_view.report_only);
    assert!(!state.config_view.testing);
    assert_eq!(state.config_view.mode.label(), "dry-run");
    let spawn = state.snapshot.entries[0].spawn_record.as_ref().unwrap();
    assert_eq!(spawn.run_id, "run-1");
    assert_eq!(spawn.workdir, "");
    assert_eq!(spawn.handover_path, None);
    assert_eq!(spawn.container_id, None);
    assert_eq!(spawn.container_name, None);
    assert!(spawn.extra_container_targets.is_empty());
    assert!(spawn.extra_handover_paths.is_empty());
    assert!(!response.body.contains("/secret/"));
    assert!(!response.body.contains("cid-extra"));
}

#[test]
fn api_state_scrubs_dispatch_intent_and_orphan_identity() {
    // Every identity record on the served entry scrubs,
    // not just the spawn: the dispatch intent and each
    // orphan carry the same container/handover identity
    // (data-dir paths included) and must not cross the
    // wire beside the scrubbed spawn. Presence, run id,
    // and recorded_at stay, like the spawn's run_id.
    let mut snapshot = canned_snapshot();
    let mut intent = crate::queue::DispatchIntent::new("run-1", "1700000100");
    intent.container_id = Some("intent-cid".to_string());
    intent.container_name = Some("intent-cname".to_string());
    intent.handover_path = Some("/secret/intent-handover.json".to_string());
    intent.extra_container_targets = vec!["intent-cid-extra".to_string()];
    intent.extra_handover_paths = vec!["/secret/intent-handover-extra.json".to_string()];
    snapshot.entries[0].dispatch_intent = Some(intent);
    let mut orphan = crate::queue::DispatchIntent::new("run-0", "1700000000");
    orphan.container_id = Some("orphan-cid".to_string());
    orphan.container_name = Some("orphan-cname".to_string());
    orphan.handover_path = Some("/secret/orphan-handover.json".to_string());
    orphan.extra_container_targets = vec!["orphan-cid-extra".to_string()];
    orphan.extra_handover_paths = vec!["/secret/orphan-handover-extra.json".to_string()];
    snapshot.entries[0].dispatch_orphans = vec![orphan];
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let panel = BudgetPanel::from_snapshots(&dashboard, &canned_config(), None);
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    let response = route_api(
        &get("/api/state"),
        &dashboard,
        &panel,
        &canned_config(),
        None,
        &mut ScanCache::default(),
        "config.yaml",
        &queue,
        dir.path().join("queue.json").to_str().unwrap(),
        &published,
        Some(true),
        None,
        None,
        None,
        &crate::worker_broker::BrokerState::default(),
        &SharedModeBoundary::default(),
    );
    assert_eq!(response.status, 200);
    for marker in [
        "/secret/",
        "intent-cid",
        "intent-cname",
        "orphan-cid",
        "orphan-cname",
    ] {
        assert!(!response.body.contains(marker), "identity crossed the wire");
    }
    let state: crate::api_dto::StateDto = serde_json::from_str(&response.body).unwrap();
    let entry = &state.snapshot.entries[0];
    let intent = entry.dispatch_intent.as_ref().unwrap();
    assert_eq!(intent.run_id, "run-1");
    assert_eq!(intent.recorded_at, "1700000100");
    assert_eq!(intent.container_id, None);
    assert_eq!(intent.container_name, None);
    assert_eq!(intent.handover_path, None);
    assert!(intent.extra_container_targets.is_empty());
    assert!(intent.extra_handover_paths.is_empty());
    assert_eq!(entry.dispatch_orphans.len(), 1);
    let orphan = &entry.dispatch_orphans[0];
    assert_eq!(orphan.run_id, "run-0");
    assert_eq!(orphan.container_id, None);
    assert_eq!(orphan.container_name, None);
    assert_eq!(orphan.handover_path, None);
    assert!(orphan.extra_container_targets.is_empty());
    assert!(orphan.extra_handover_paths.is_empty());
    // The item surface serves the same scrubbed copy.
    let served = served_entry(&snapshot.entries[0], &canned_config());
    let body = Response::pretty_json(&served);
    assert!(!body.contains("/secret/"));
    assert!(!body.contains("intent-cid"));
    assert!(!body.contains("orphan-cid"));
}

#[test]
fn served_batch_scrubs_escalation_and_handoff_text_like_an_entry() {
    // Entry parity: `safe_record` collapses any worker text
    // carrying an OCR NO-GO excerpt before it crosses
    // `/api/state`. A batch escalated from a worker outcome
    // carries the same worker-written text on its escalation
    // reason, handoff and member outcomes, so the served
    // batch scrubs those fields through the same helper
    // instead of rendering the excerpt in the dashboard
    // escalated tab while the solo equivalent is withheld.
    let batch: crate::batch::BatchRecord = serde_json::from_value(serde_json::json!({
        "id": "batch-escalated",
        "devel_project": "KDE:Gear",
        "factory_version": "1.0",
        "upstream_version": "2.0",
        "members": ["foo", "bar"],
        "status": "escalated",
        "escalation_reason": "OCR NO-GO SECRET-REASON",
        "handoff": {
            "step": "validate",
            "tried": ["OCR NO-GO SECRET-TRIED"],
            "unknown": "OCR NO-GO SECRET-UNKNOWN",
            "options": ["OCR NO-GO SECRET-OPTION", "retry the build"],
            "evidence": "OCR NO-GO SECRET-EVIDENCE",
            "crash_log_run_id": "SECRET-CRASH-RUN",
            "fingerprint": "OCR NO-GO SECRET-FINGERPRINT",
            "attempt": 1,
            "worker": "worker-1",
            "at": "100"
        },
        "spawn_record": {
            "run_id": "run-1",
            "started_at": "100",
            "workdir": "/secret/workdir",
            "container_id": "SECRET-CONTAINER",
            "handover_path": "/secret/handover.json"
        },
        "member_outcomes": [{
            "package": "bar",
            "state": "failed",
            "step": "validate",
            "detail": "OCR NO-GO SECRET-DETAIL"
        }],
        "created_at": "100",
        "updated_at": "100"
    }))
    .unwrap();
    let served = served_batch(&batch);
    let body = Response::pretty_json(&served);
    for marker in [
        "SECRET-REASON",
        "SECRET-TRIED",
        "SECRET-UNKNOWN",
        "SECRET-OPTION",
        "SECRET-FINGERPRINT",
        "SECRET-DETAIL",
        "SECRET-EVIDENCE",
        "SECRET-CRASH-RUN",
        "SECRET-CONTAINER",
        "/secret/",
    ] {
        assert!(!body.contains(marker), "{marker} crossed the wire: {body}");
    }
    // The collapsed reason is the entry surface's spelling,
    // so the dashboard escalated tab still names the hold.
    assert_eq!(
        served.escalation_reason.as_deref(),
        Some("OCR NO-GO (see OCR findings)")
    );
    let handoff = served.handoff.as_ref().unwrap();
    assert_eq!(handoff.unknown, "OCR NO-GO (see OCR findings)");
    assert_eq!(handoff.tried, ["OCR NO-GO (see OCR findings)"]);
    assert_eq!(
        handoff.options,
        ["OCR NO-GO (see OCR findings)", "retry the build"]
    );
    assert_eq!(handoff.fingerprint, "OCR NO-GO (see OCR findings)");
    assert_eq!(handoff.evidence, "[withheld]");
    assert_eq!(handoff.crash_log_run_id, None);
    assert_eq!(
        served.member_outcomes[0].detail,
        "OCR NO-GO (see OCR findings)"
    );
    // An ordinary escalation reason crosses verbatim, like an
    // entry's: only the OCR excerpt collapses.
    let mut ordinary = batch;
    ordinary.escalation_reason = Some("batch blocked by bar: build failed".to_string());
    assert_eq!(
        served_batch(&ordinary).escalation_reason.as_deref(),
        Some("batch blocked by bar: build failed")
    );
}

#[test]
fn served_unknown_item_scrubs_every_reason_copy() {
    // The notify fields are verbatim copies of `reason`, so
    // an excerpt-bearing item scrubs on all three fields
    // before it crosses `/api/state`; ordinary text crosses
    // verbatim, like an entry's.
    let item = crate::queue::UnknownItemRecord {
        key: "default:obs:99".to_string(),
        alias: "default".to_string(),
        target: "devel:foo/bar".to_string(),
        reason: "OCR NO-GO SECRET-REASON".to_string(),
        first_seen: "2026-12-30T00:00:00Z".to_string(),
        last_seen: "2026-12-30T01:00:00Z".to_string(),
        notified_reason: Some("OCR NO-GO SECRET-NOTIFIED".to_string()),
        pending_reason: Some("OCR NO-GO SECRET-PENDING".to_string()),
    };
    let served = served_unknown_item(&item);
    let body = Response::pretty_json(&served);
    for marker in ["SECRET-REASON", "SECRET-NOTIFIED", "SECRET-PENDING"] {
        assert!(!body.contains(marker), "{marker} crossed the wire: {body}");
    }
    assert_eq!(served.reason, "OCR NO-GO (see OCR findings)");
    assert_eq!(
        served.notified_reason.as_deref(),
        Some("OCR NO-GO (see OCR findings)")
    );
    assert_eq!(
        served.pending_reason.as_deref(),
        Some("OCR NO-GO (see OCR findings)")
    );
    let ordinary = crate::queue::UnknownItemRecord {
        reason: "unjudgeable submission shape".to_string(),
        notified_reason: Some("unjudgeable submission shape".to_string()),
        pending_reason: None,
        ..item
    };
    let served = served_unknown_item(&ordinary);
    assert_eq!(served.reason, "unjudgeable submission shape");
    assert_eq!(
        served.notified_reason.as_deref(),
        Some("unjudgeable submission shape")
    );
    assert_eq!(served.pending_reason, None);
}

#[test]
fn served_reviews_scrub_escalation_text_like_an_entry() {
    // Entry/batch parity: `safe_record` and `served_batch`
    // collapse any worker text carrying an OCR NO-GO excerpt
    // before it crosses `/api/state`. A review record's
    // escalation reason/question/fingerprint and its testing
    // decisions carry the same worker-written text, so the
    // served snapshot scrubs them through the same helper
    // instead of crossing raw beside the withheld entry and
    // batch equivalents. The activity stats keyed by
    // escalation reason scrub the review leg like the entry
    // leg already does.
    let mut snapshot = canned_snapshot();
    let mut record = test_record("obs:9", "default");
    record.status = "escalated".to_string();
    record.escalation_reason = Some("OCR NO-GO SECRET-REASON".to_string());
    record.escalation_question = Some("OCR NO-GO SECRET-QUESTION".to_string());
    record.escalation_fingerprint = Some("OCR NO-GO SECRET-FINGERPRINT".to_string());
    record.escalated_at = Some((snapshot.snapshot_at - 3600).to_string());
    record.testing_review_decision = Some(HandoffDecision::new(
        "OCR NO-GO SECRET-DECISION-FP",
        "OCR NO-GO SECRET-DECISION",
        "tom",
        None,
        None,
    ));
    record.testing_refusals_by_destination.insert(
        "openSUSE:Factory/foo".to_string(),
        HandoffDecision::new(
            "OCR NO-GO SECRET-REFUSAL-FP",
            "OCR NO-GO SECRET-REFUSAL",
            "tom",
            None,
            None,
        ),
    );
    let mut ordinary = test_record("obs:10", "default");
    ordinary.status = "escalated".to_string();
    ordinary.escalation_reason = Some("needs a human".to_string());
    ordinary.escalation_question = Some("which path?".to_string());
    snapshot.reviews = vec![record, ordinary];
    let response = route_test(
        &get("/api/state?include=activity"),
        &snapshot,
        &canned_config(),
    );
    assert_eq!(response.status, 200);
    for marker in [
        "SECRET-REASON",
        "SECRET-QUESTION",
        "SECRET-FINGERPRINT",
        "SECRET-DECISION-FP",
        "SECRET-DECISION",
        "SECRET-REFUSAL-FP",
        "SECRET-REFUSAL",
    ] {
        assert!(
            !response.body.contains(marker),
            "{marker} crossed the wire: {}",
            response.body
        );
    }
    // The collapsed spelling is the entry surface's, so the
    // dashboard still names the hold; ordinary text crosses
    // verbatim, like an entry's.
    assert!(response.body.contains("OCR NO-GO (see OCR findings)"));
    assert!(response.body.contains("needs a human"));
    assert!(response.body.contains("which path?"));
}

#[test]
fn api_item_review_scrubs_escalation_text_like_state() {
    // The item surface serves the same scrubbed copy as
    // `/api/state`: a review record fetched by ref must not
    // cross raw beside the withheld state equivalent. The
    // residual free-text fields on the served record (the
    // audit trail and the recorded human decision) scrub
    // through the same helper; ordinary text crosses
    // verbatim, like an entry's.
    let mut snapshot = canned_snapshot();
    let mut record = test_record("obs:9", "default");
    record.status = "escalated".to_string();
    record.escalation_reason = Some("OCR NO-GO SECRET-REASON".to_string());
    record.escalation_question = Some("OCR NO-GO SECRET-QUESTION".to_string());
    record.escalation_fingerprint = Some("OCR NO-GO SECRET-FINGERPRINT".to_string());
    record.human_decision = Some("OCR NO-GO SECRET-HUMAN-DECISION".to_string());
    record
        .audit_log
        .push("100: OCR NO-GO SECRET-AUDIT".to_string());
    record.testing_review_decision = Some(HandoffDecision::new(
        "OCR NO-GO SECRET-DECISION-FP",
        "OCR NO-GO SECRET-DECISION",
        "tom",
        None,
        None,
    ));
    let mut ordinary = test_record("obs:10", "default");
    ordinary.status = "escalated".to_string();
    ordinary.escalation_reason = Some("needs a human".to_string());
    ordinary.escalation_question = Some("which path?".to_string());
    snapshot.reviews = vec![record, ordinary];
    let response = route_test(
        &get("/api/item?kind=review&ref=obs:9"),
        &snapshot,
        &canned_config(),
    );
    assert_eq!(response.status, 200);
    for marker in [
        "SECRET-REASON",
        "SECRET-QUESTION",
        "SECRET-FINGERPRINT",
        "SECRET-HUMAN-DECISION",
        "SECRET-AUDIT",
        "SECRET-DECISION-FP",
        "SECRET-DECISION",
    ] {
        assert!(
            !response.body.contains(marker),
            "{marker} crossed the wire: {}",
            response.body
        );
    }
    assert!(response.body.contains("OCR NO-GO (see OCR findings)"));
    let ordinary = route_test(
        &get("/api/item?kind=review&ref=obs:10"),
        &snapshot,
        &canned_config(),
    );
    assert_eq!(ordinary.status, 200);
    assert!(ordinary.body.contains("needs a human"));
    assert!(ordinary.body.contains("which path?"));
}

#[test]
fn served_records_scrub_residual_worker_text() {
    // Sibling parity inside the served copies: a batch's
    // recorded decision, an entry's declined-filing comment
    // (untrusted forge text) and its bounded-wait reason are
    // free text beside the scrubbed escalation fields, so an
    // OCR NO-GO excerpt collapses there too instead of
    // crossing on the residual field.
    let batch: crate::batch::BatchRecord = serde_json::from_value(serde_json::json!({
        "id": "batch-decided",
        "devel_project": "KDE:Gear",
        "factory_version": "1.0",
        "upstream_version": "2.0",
        "members": ["foo"],
        "status": "escalated",
        "decision": "OCR NO-GO SECRET-BATCH-DECISION",
        "created_at": "100",
        "updated_at": "100"
    }))
    .unwrap();
    let body = Response::pretty_json(&served_batch(&batch));
    assert!(
        !body.contains("SECRET-BATCH-DECISION"),
        "batch decision crossed the wire: {body}"
    );
    let mut entry = test_entry("alpha", UpdateKind::Routine);
    entry.declined_filing = Some(crate::queue::DeclinedFiling {
        sr_id: "1401757".to_string(),
        decliner: "reviewer".to_string(),
        comment: "OCR NO-GO SECRET-DECLINE-COMMENT".to_string(),
        upstream_version: "1.1".to_string(),
    });
    entry.wait = Some(crate::waits::WaitState {
        verdict: crate::waits::BuildWaitVerdict::Failed,
        next_check_at: 200,
        reason: "OCR NO-GO SECRET-WAIT-REASON".to_string(),
        recorded_at: 100,
    });
    let body = Response::pretty_json(&served_entry(&entry, &canned_config()));
    for marker in ["SECRET-DECLINE-COMMENT", "SECRET-WAIT-REASON"] {
        assert!(!body.contains(marker), "{marker} crossed the wire: {body}");
    }
    assert!(body.contains("OCR NO-GO (see OCR findings)"));
}

#[test]
fn served_review_scrubs_the_activity_key_fields() {
    // `activity_stats` keys its maps by the scrubbed tier,
    // backend, matched rule, posted action and forward
    // verdict; the served record beside those stats must
    // not cross the same fields raw, or an excerpt-shaped
    // value the stats collapse still crosses `/api/state`
    // (and `/api/item`, the same copy) on the record. The
    // decided action and each posted action's fingerprint
    // are the same vocabulary/fingerprint classes already
    // scrubbed on the record, so they scrub too. Ordinary
    // classification text crosses verbatim.
    let mut record = test_record("obs:9", "default");
    record.tier = "OCR NO-GO SECRET-TIER".to_string();
    record.backend = "OCR NO-GO SECRET-BACKEND".to_string();
    record.matched_rule = Some("OCR NO-GO SECRET-RULE".to_string());
    record.action = Some("OCR NO-GO SECRET-ACTION".to_string());
    record.forward_verdict = Some("OCR NO-GO SECRET-VERDICT".to_string());
    record.action_history = vec![ReviewAction {
        action: "OCR NO-GO SECRET-POSTED".to_string(),
        id: "1".to_string(),
        at: "100".to_string(),
        fingerprint: "OCR NO-GO SECRET-POSTED-FP".to_string(),
    }];
    let mut snapshot = canned_snapshot();
    snapshot.reviews = vec![record];
    let response = route_test(
        &get("/api/state?include=activity"),
        &snapshot,
        &canned_config(),
    );
    assert_eq!(response.status, 200);
    for marker in [
        "SECRET-TIER",
        "SECRET-BACKEND",
        "SECRET-RULE",
        "SECRET-ACTION",
        "SECRET-VERDICT",
        "SECRET-POSTED",
        "SECRET-POSTED-FP",
    ] {
        assert!(
            !response.body.contains(marker),
            "{marker} crossed the wire: {}",
            response.body
        );
    }
    assert!(response.body.contains("OCR NO-GO (see OCR findings)"));
    let mut ordinary = test_record("obs:10", "default");
    ordinary.tier = "human".to_string();
    ordinary.backend = "obs".to_string();
    ordinary.matched_rule = Some("bug-needs-human".to_string());
    ordinary.action = Some("request-changes".to_string());
    ordinary.forward_verdict = Some("MINE-DECLINED".to_string());
    ordinary.action_history = vec![ReviewAction {
        action: "comment".to_string(),
        id: "2".to_string(),
        at: "100".to_string(),
        fingerprint: "abc123".to_string(),
    }];
    let served = served_review(&ordinary);
    assert_eq!(served.tier, "human");
    assert_eq!(served.backend, "obs");
    assert_eq!(served.matched_rule.as_deref(), Some("bug-needs-human"));
    assert_eq!(served.action.as_deref(), Some("request-changes"));
    assert_eq!(served.forward_verdict.as_deref(), Some("MINE-DECLINED"));
    assert_eq!(served.action_history[0].action, "comment");
    assert_eq!(served.action_history[0].fingerprint, "abc123");
}

#[test]
fn api_worker_log_answers_null_without_a_matching_generation() {
    let snapshot = canned_snapshot();
    let entry = &snapshot.entries[0];
    let path = format!(
        "/api/worker-log?package={}&instance={}&created_at={}",
        entry.package, entry.instance, entry.created_at
    );
    let response = route_test(&get(&path), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    // No spawn and no finished sample: the no-page fallback.
    assert_eq!(response.body.trim(), "null");
    let stale = format!(
        "/api/worker-log?package={}&instance={}&created_at=1",
        entry.package, entry.instance
    );
    let response = route_test(&get(&stale), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    assert_eq!(response.body.trim(), "null");
    let response = route_test(
        &get("/api/worker-log?package=alpha"),
        &snapshot,
        &canned_config(),
    );
    assert_eq!(response.status, 400);
}

#[test]
fn api_entry_view_serves_one_entry_and_null_for_stale_generation() {
    let snapshot = canned_snapshot();
    let entry = &snapshot.entries[0];
    let path = format!(
        "/api/entry-view?package={}&instance={}&created_at={}",
        entry.package, entry.instance, entry.created_at
    );
    let response = route_test(&get(&path), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    let view: crate::api_dto::EntryViewDto = serde_json::from_str(&response.body).unwrap();
    assert_eq!(view.package, entry.package);
    let stale = format!(
        "/api/entry-view?package={}&instance={}&created_at=1",
        entry.package, entry.instance
    );
    let response = route_test(&get(&stale), &snapshot, &canned_config());
    assert_eq!(response.status, 200);
    assert_eq!(response.body.trim(), "null");
    let response = route_test(
        &get("/api/entry-view?package=alpha"),
        &snapshot,
        &canned_config(),
    );
    assert_eq!(response.status, 400);
}

#[test]
fn api_get_routes_refuse_duplicate_query_keys() {
    // One duplicate-query policy for every API read: a
    // repeated key is a 400, never first- or last-wins.
    let snapshot = canned_snapshot();
    for path in [
        "/api/state?include=activity&include=activity",
        "/api/metrics?page=1&page=2",
        "/api/entry-view?package=alpha&package=beta&created_at=1",
        "/api/worker-log?package=alpha&package=beta&created_at=1",
        "/api/queue?page=1&page=2",
        "/api/budget?page=1&page=2",
        "/api/item?kind=updater&kind=review&package=alpha",
        "/api/item/log?run_id=a&run_id=b",
        "/api/activity?range=7&range=30",
    ] {
        let response = route_test(&get(path), &snapshot, &canned_config());
        assert_eq!(response.status, 400, "{path}: {}", response.body);
    }
    // The shared item lookup refuses duplicates itself, so
    // the item page follows the same policy.
    for query in [
        "kind=updater&kind=updater&package=alpha",
        "kind=updater&package=alpha&package=beta",
        "kind=review&ref=obs:1&instance=default&instance=other",
    ] {
        assert!(
            matches!(
                item_from_query(&snapshot, &parse_query(query)),
                Err(ItemLookupError::BadRequest)
            ),
            "{query}"
        );
    }
}

#[test]
fn review_item_lookup_folds_folding_forge_references() {
    // A Gitea/GitHub reference spelled in another case
    // names the stored record; the priority default
    // lookup reads the same identity.
    let mut snapshot = canned_snapshot();
    snapshot
        .reviews
        .push(test_record("gitea:openSUSE/Foo#7", "api"));
    let item = item_from_query(
        &snapshot,
        &parse_query("kind=review&ref=gitea:opensuse/foo%237&instance=api"),
    )
    .unwrap()
    .unwrap();
    let Item::Reviewer(record) = item else {
        panic!("reviewer item");
    };
    assert_eq!(record.reference, "gitea:openSUSE/Foo#7");
    assert_eq!(
        priority_default_for("gitea:OPENSUSE/FOO#7", &snapshot.entries, &snapshot.reviews),
        Some(Priority::Routine)
    );
}

#[test]
fn review_item_lookup_pins_an_explicit_empty_instance() {
    // The instance rule is one rule for both kinds: absent
    // matches any instance, an explicit empty value pins
    // the unstamped row.
    let mut snapshot = canned_snapshot();
    snapshot.reviews.push(test_record("obs:1", ""));
    assert!(matches!(
        item_from_query(&snapshot, &parse_query("kind=review&ref=obs:1")),
        Err(ItemLookupError::Ambiguous)
    ));
    let item = item_from_query(&snapshot, &parse_query("kind=review&ref=obs:1&instance="))
        .unwrap()
        .unwrap();
    let Item::Reviewer(record) = item else {
        panic!("reviewer item");
    };
    assert_eq!(record.instance, "");
}

#[test]
fn api_listener_serves_json_only() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    for path in ["/api/queue", "/api/budget", "/api/activity"] {
        let response = route_api(
            &get(path),
            &dashboard,
            &panel,
            &config,
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            None,
            None,
            None,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 200, "{path}");
        assert_eq!(response.content_type, "application/json", "{path}");
    }
    // The API listener serves no HTML.
    for path in ["/", "/item", "/budget", "/activity", "/api/nope"] {
        let response = route_api(
            &get(path),
            &dashboard,
            &panel,
            &config,
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            dir.path().join("queue.json").to_str().unwrap(),
            &published,
            None,
            None,
            None,
            None,
            &crate::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
        assert_eq!(response.status, 404, "{path}");
        assert_eq!(response.content_type, "application/json", "{path}");
    }
}

#[test]
fn api_mutations_refuse_non_loopback_peers() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let panel = BudgetPanel::from_snapshots(&dashboard, &config, None);
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = Mutex::new(Queue::open(dir.path().join("queue.json").to_str().unwrap()).unwrap());
    let published = ArcSwap::from_pointee(PublishedState::default());
    let request = post_priority(r#"{"handle":"alpha","priority":"security"}"#);
    let response = route_api(
        &request,
        &dashboard,
        &panel,
        &config,
        None,
        &mut ScanCache::default(),
        "config.yaml",
        &queue,
        dir.path().join("queue.json").to_str().unwrap(),
        &published,
        None,
        None,
        Some(remote_addr()),
        None,
        &crate::worker_broker::BrokerState::default(),
        &SharedModeBoundary::default(),
    );
    assert_eq!(response.status, 403);
}

#[test]
fn prepared_action_body_parse_is_strict() {
    let ok = parse_prepared_action_body(
        br#"{"instance":"default","reference":"obs:7","action":"approve","prepared_revision":"rev","body":"edited"}"#,
    );
    assert_eq!(
        ok,
        Some((
            "default".to_string(),
            "obs:7".to_string(),
            "approve".to_string(),
            "rev".to_string(),
            Some("edited".to_string())
        ))
    );
    for body in [
        &br#"{"instance":"default","reference":"obs:7","action":"merge","prepared_revision":"rev"}"#[..],
        &br#"{"instance":"default","reference":"obs:7","action":"edit","prepared_revision":"rev"}"#[..],
        &br#"{"instance":"default","reference":"obs:7","action":"dismiss","prepared_revision":"rev","extra":1}"#[..],
        &br#"{"instance":"default","reference":"obs:7","action":"dismiss"}"#[..],
    ] {
        assert_eq!(parse_prepared_action_body(body), None, "{body:?}");
    }
}

#[test]
fn prepared_action_route_approve_edit_dismiss_and_stale_409() {
    // The handler through the real route: a stale revision
    // is a 409 with no store change, then edit, approve,
    // and dismiss land in order.
    let (queue, _dir, path) = decide_test_queue();
    {
        let mut locked = queue.lock().unwrap();
        let record = locked
            .reviews_mut()
            .iter_mut()
            .find(|record| record.reference == "obs:9")
            .unwrap();
        record.prepared_action = Some(crate::review_queue::PreparedReviewAction {
            kind: "comment".to_string(),
            body: "prepared body".to_string(),
            fingerprint: "fp".to_string(),
            revision: "rev-1".to_string(),
            state: "pending".to_string(),
            evidence: vec!["rule: checks-failed".to_string()],
            created_at: String::new(),
            grace_tier: None,
            grace_days: None,
            edited: false,
            approved_at: None,
            approver: None,
        });
        locked.save(&DryRun::new(false)).unwrap();
    }
    let post = |body: &str| {
        route_decide_test(
            &post_decide("/api/prepared-action", body),
            &queue,
            &live_config(),
            None,
            Some(loopback_addr()),
        )
    };
    let stale = post(
        r#"{"instance":"default","reference":"obs:9","action":"approve","prepared_revision":"stale"}"#,
    );
    assert_eq!(stale.status, 409, "{}", stale.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    let prepared = disk
        .find_review("default", "obs:9")
        .unwrap()
        .prepared_action
        .as_ref()
        .expect("prepared stands");
    assert_eq!(prepared.revision, "rev-1", "stale wrote nothing");
    assert_eq!(prepared.state, "pending");
    assert_eq!(prepared.body, "prepared body");

    let edited = post(
        r#"{"instance":"default","reference":"obs:9","action":"edit","prepared_revision":"rev-1","body":"edited by the human"}"#,
    );
    assert_eq!(edited.status, 200, "{}", edited.body);
    let revision = {
        let locked = queue.lock().unwrap();
        let prepared = locked
            .find_review("default", "obs:9")
            .unwrap()
            .prepared_action
            .as_ref()
            .expect("prepared stands");
        assert_eq!(prepared.body, "edited by the human");
        assert!(prepared.edited);
        prepared.revision.clone()
    };
    assert_ne!(revision, "rev-1", "edit mints a new revision");

    let approved = post(&format!(
        r#"{{"instance":"default","reference":"obs:9","action":"approve","prepared_revision":"{revision}"}}"#
    ));
    assert_eq!(approved.status, 200, "{}", approved.body);
    {
        let locked = queue.lock().unwrap();
        let prepared = locked
            .find_review("default", "obs:9")
            .unwrap()
            .prepared_action
            .as_ref()
            .expect("prepared stands");
        assert_eq!(prepared.state, "approved");
    }

    let dismissed = post(&format!(
        r#"{{"instance":"default","reference":"obs:9","action":"dismiss","prepared_revision":"{revision}"}}"#
    ));
    assert_eq!(dismissed.status, 200, "{}", dismissed.body);
    let disk = Queue::open_read(path.to_str().unwrap()).unwrap();
    let record = disk.find_review("default", "obs:9").unwrap();
    assert!(record.prepared_action.is_none(), "dismissed on disk");
    assert!(
        record
            .audit_log
            .iter()
            .any(|line| line.contains("cancelling the approved action")),
        "dismissal of the approved act is audited: {:?}",
        record.audit_log
    );
}

#[test]
fn served_review_scrubs_prepared_body_and_dismissed() {
    let mut record = crate::review_queue::ReviewRecord::new(
        "obs:7",
        "default",
        "obs",
        "Update foo",
        "alice",
        None,
    );
    record.prepared_action = Some(crate::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "prepared body".to_string(),
        fingerprint: "fp".to_string(),
        revision: "rev".to_string(),
        state: "pending".to_string(),
        evidence: vec!["rule: checks-failed".to_string()],
        created_at: String::new(),
        grace_tier: None,
        grace_days: None,
        edited: false,
        approved_at: None,
        approver: None,
    });
    record.prepared_dismissed = vec!["comment:old".to_string()];
    let served = served_review(&record);
    let prepared = served.prepared_action.expect("prepared crosses");
    assert_eq!(prepared.revision, "rev", "opaque binding crosses verbatim");
    assert_eq!(prepared.body, "prepared body");
    assert!(served.prepared_dismissed.is_empty());
}
