use super::*;
use crate::cleanup::CLEANUP_GRACE_SECS;
use crate::config::{ModelPrice, ObserverSettings, load_config_text};
use crate::http::FakeHttpClient;
use crate::hygiene::BROKEN_DURATION_SECS;
use crate::test_support::{live, tmp_queue, token_map};
use std::sync::Arc;

/// A well-formed persisted credential fingerprint: exactly
/// the 64 lowercase hex characters of a SHA-256 digest.
/// Every breaker fixture uses this shape, so a load
/// restores the saved state instead of failing safe on a
/// malformed value and passing for the wrong reason.
const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const FP_OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The explicit broad opt-in: ingest-mechanics fixtures that
/// poll OBS/Gitea submissions name it, since an empty
/// `packages` list alone is the involvement scope and admits
/// no repository by name.
fn broad_config() -> Config {
    Config {
        watch_all_packages: true,
        ..Config::default()
    }
}

fn test_notifier() -> (Notifier, Arc<FakeHttpClient>) {
    // Canned 200s, so the posts succeed and the event is marked
    // sent (without them the fake fails the post and the next
    // flush retries it).
    let client = Arc::new(
        FakeHttpClient::new()
            .with_post("https://discord.example/hook", "")
            .with_post("https://slack.example/hook", ""),
    );
    let notifier = Notifier::with_urls(
        Some("https://discord.example/hook".to_string()),
        Some("https://slack.example/hook".to_string()),
        client.clone(),
    );
    (notifier, client)
}

fn api_state(dir: &Path) -> Arc<ApiState> {
    let queue_path = dir.join("queue.json");
    Arc::new(ApiState {
        queue: Arc::new(Mutex::new(tmp_queue(dir))),
        observer: Arc::new(Mutex::new(
            Observer::initialize(
                &ObserverSettings::default(),
                queue_path.to_str().unwrap(),
                &DryRun::new(true),
            )
            .unwrap(),
        )),
        published: ArcSwap::from_pointee(PublishedState::default()),
        config_path: dir.join("config.yaml").to_str().unwrap().to_string(),
        queue_path: queue_path.to_str().unwrap().to_string(),
        dry_run_override: None,
        testing_override: None,
        mode_boundary: SharedModeBoundary::default(),
        broker_state: Arc::default(),
        metrics: Arc::new(crate::metrics::Metrics::new()),
        mutation_token: None,
    })
}

fn free_port(bind: &str) -> u16 {
    std::net::TcpListener::bind((bind, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[test]
fn classification_health_names_a_missing_ruleset() {
    let missing = classification_health("/nonexistent/review_ruleset.json");
    assert!(missing.degraded());
    assert_eq!(missing.ruleset_path, "/nonexistent/review_ruleset.json");
    let shipped = classification_health(&format!(
        "{}/review_ruleset.json",
        env!("CARGO_MANIFEST_DIR")
    ));
    assert!(!shipped.degraded());
}

#[test]
fn legacy_ui_listener_config_binds_only_the_daemon_api() {
    // Every overlap shape that would make the embedded UI
    // and daemon API fight for one address: identical binds,
    // legacy wildcard over API loopback, API wildcard over
    // legacy loopback, and IPv6 loopback.
    for (ui_bind, api_bind) in [
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "127.0.0.1"),
        ("127.0.0.1", "0.0.0.0"),
        ("::1", "::1"),
    ] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let state = api_state(dir.path());
        let port = free_port(api_bind);
        let config = load_config_text(&format!(
            "ui_bind: {ui_bind}\nui_port: {port}\napi_bind: {api_bind}\napi_port: {port}\n"
        ))
        .unwrap();

        let _server = start_api_listener(Arc::clone(&state), &config)
            .unwrap()
            .expect("the daemon API listener starts");
        std::net::TcpStream::connect((api_bind, port)).unwrap();

        // A second startup attempt reaches the same single
        // API address and fails there; there is no legacy UI
        // listener to bind first or fall back to.
        let error = start_api_listener(state, &config).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
    }
}

#[test]
fn headless_api_port_zero_leaves_no_http_listener() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let state = api_state(dir.path());
    let port = free_port("127.0.0.1");
    let config =
        load_config_text(&format!("ui_bind: 0.0.0.0\nui_port: {port}\napi_port: 0\n")).unwrap();

    assert!(start_api_listener(state, &config).unwrap().is_none());
    // The legacy UI address is still free: headless means no
    // embedded dashboard listener and no API listener.
    let _listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
}

use crate::queue::{DecisionRecord, DedupChecks, QueueEntry, UpdateKind, now_iso, now_unix};
use crate::review_queue::ReviewBinding;
use crate::sources::{
    ItemKind, bugzilla_handle, gitea_handle, github_handle, gitlab_handle, jira_handle, obs_handle,
    redmine_handle,
};
use crate::target::Target;
use std::collections::BTreeMap;
use std::path::Path;

fn labels() -> HashMap<(ForgeKind, String), String> {
    HashMap::from([
        (
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::Gitea, "src.opensuse.org".to_string()),
            "default".to_string(),
        ),
        ((ForgeKind::Obs, "obs".to_string()), "default".to_string()),
        (
            (ForgeKind::Gitea, "gitea".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::GitHub, "github.com".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::GitLab, "gitlab.example.com".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string()),
            "bugzilla.opensuse.org".to_string(),
        ),
        ((ForgeKind::Jira, "jira".to_string()), "jira".to_string()),
        (
            (ForgeKind::Redmine, "redmine".to_string()),
            "redmine".to_string(),
        ),
    ])
}

fn label_urls() -> HashMap<(ForgeKind, String), String> {
    // The production shape for `label_to_url`: keyed per
    // (forge, label), so a label the forges share — the
    // `default` alias — resolves to the instance URL on the
    // item's own forge. A host label resolves to that
    // instance's URL, and the `obs` / `gitea` labels resolve
    // first-wins to the default instance on that forge — the
    // same resolution `client_for` applies. The non-geectl
    // forges resolve to their label itself: no descriptor
    // map entry ever matches them.
    HashMap::from([
        (
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "https://api.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Obs, "default".to_string()),
            "https://api.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Obs, "obs".to_string()),
            "https://api.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Gitea, "src.opensuse.org".to_string()),
            "https://src.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Gitea, "default".to_string()),
            "https://src.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Gitea, "gitea".to_string()),
            "https://src.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::GitHub, "github.com".to_string()),
            "github.com".to_string(),
        ),
        (
            (ForgeKind::GitLab, "gitlab.example.com".to_string()),
            "gitlab.example.com".to_string(),
        ),
        (
            (ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string()),
            "bugzilla.opensuse.org".to_string(),
        ),
        ((ForgeKind::Jira, "jira".to_string()), "jira".to_string()),
        (
            (ForgeKind::Redmine, "redmine".to_string()),
            "redmine".to_string(),
        ),
    ])
}

fn submission(handle: String, forge: ForgeKind) -> SourceItem {
    SourceItem {
        handle,
        forge,
        instance: "default".to_string(),
        instance_url: String::new(),
        title: "title".to_string(),
        author: "author".to_string(),
        kind: ItemKind::Submission,
        status: "open".to_string(),
        target: "devel:foo/foo".to_string(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    }
}

fn bug(handle: String) -> SourceItem {
    SourceItem {
        handle,
        forge: ForgeKind::Bugwarden,
        instance: "bugzilla.opensuse.org".to_string(),
        instance_url: String::new(),
        title: "a bug".to_string(),
        author: "reporter".to_string(),
        kind: ItemKind::Bug,
        status: "CONFIRMED".to_string(),
        target: "openSUSE Tumbleweed/foo".to_string(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    }
}

fn jira_bug(handle: String) -> SourceItem {
    SourceItem {
        handle,
        forge: ForgeKind::Jira,
        instance: "jira".to_string(),
        instance_url: String::new(),
        title: "a jira issue".to_string(),
        author: "reporter".to_string(),
        kind: ItemKind::Bug,
        status: "new".to_string(),
        target: "FACTORY".to_string(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    }
}

fn redmine_bug(handle: String) -> SourceItem {
    SourceItem {
        handle,
        forge: ForgeKind::Redmine,
        instance: "redmine".to_string(),
        instance_url: "https://progress.example.org".to_string(),
        title: "a redmine task".to_string(),
        author: "5".to_string(),
        kind: ItemKind::Bug,
        status: "open".to_string(),
        target: "openSUSE Factory".to_string(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    }
}

fn settings(token_cap: u64, money_cap: u64) -> ObserverSettings {
    let mut prices = BTreeMap::new();
    prices.insert(
        "test-model".to_string(),
        ModelPrice {
            input_per_million_micros: 1_000_000,
            output_per_million_micros: 2_000_000,
        },
    );
    ObserverSettings {
        token_cap: Some(token_cap),
        money_cap_micros: Some(money_cap),
        model_prices: prices,
        budget_file: String::new(),
        action_unit_model: String::new(),
        action_unit_estimate_input_tokens: 0,
        action_unit_estimate_output_tokens: 0,
        batch_per_package_estimate_input_tokens: 0,
        batch_per_package_estimate_output_tokens: 0,
    }
}

fn observer_in(dir: &Path, token_cap: u64, money_cap: u64) -> Observer {
    let queue = dir.join("queue.json");
    Observer::initialize(
        &settings(token_cap, money_cap),
        queue.to_str().unwrap(),
        &live(),
    )
    .unwrap()
}

fn spend(observer: &mut Observer, tokens: u64) {
    let decision = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap();
    let BudgetDecision::Proceed(reservation) = decision else {
        panic!("expected Proceed, got {decision:?}");
    };
    observer
        .commit(
            reservation.id,
            TokenUsage {
                input: tokens,
                output: 0,
            },
            &live(),
        )
        .unwrap();
}

#[test]
fn client_labels_cover_host_alias_and_forge_name() {
    let default = Instance {
        alias: "default".to_string(),
        alias_configured: false,
        url: "https://api.opensuse.org".to_string(),
        obs_credentials: None,
        gitea_credentials: None,
        obs_descriptor: None,
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    assert_eq!(
        client_labels(&default, "obs"),
        vec!["api.opensuse.org", "default", "obs"]
    );
    // A ported host keeps its port, and a non-default
    // instance gets no forge name.
    let named = Instance {
        alias: "staging".to_string(),
        alias_configured: false,
        url: "https://obs.example.com:8443".to_string(),
        obs_credentials: None,
        gitea_credentials: None,
        obs_descriptor: None,
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    assert_eq!(
        client_labels(&named, "obs"),
        vec!["obs.example.com:8443", "staging"]
    );
}

#[test]
fn built_label_keys_cover_only_built_arms() {
    // The builder case: OBS
    // https://forge.example.com and Gitea
    // http://forge.example.com survive dedup as two instances
    // with the same host label under different aliases. Each
    // instance contributes keys only for the arm whose client
    // built, so neither claims the other forge's entry
    // first-wins.
    let obs_only = Instance {
        alias: "obs-prod".to_string(),
        alias_configured: true,
        url: "https://forge.example.com".to_string(),
        obs_credentials: None,
        gitea_credentials: None,
        obs_descriptor: None,
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    assert_eq!(
        built_label_keys(&obs_only, true, false),
        vec![
            (ForgeKind::Obs, "forge.example.com".to_string()),
            (ForgeKind::Obs, "obs-prod".to_string()),
        ]
    );
    let gitea_only = Instance {
        alias: "gitea-prod".to_string(),
        alias_configured: true,
        url: "http://forge.example.com".to_string(),
        obs_credentials: None,
        gitea_credentials: None,
        obs_descriptor: None,
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    assert_eq!(
        built_label_keys(&gitea_only, false, true),
        vec![
            (ForgeKind::Gitea, "forge.example.com".to_string()),
            (ForgeKind::Gitea, "gitea-prod".to_string()),
        ]
    );
    // Merged first-wins into one map, the way the poll loop
    // builds it: the shared host label resolves per forge.
    let mut map: HashMap<(ForgeKind, String), String> = HashMap::new();
    for (instance, obs_built, gitea_built) in [(&obs_only, true, false), (&gitea_only, false, true)]
    {
        for (forge, label) in built_label_keys(instance, obs_built, gitea_built) {
            map.entry((forge, label))
                .or_insert_with(|| instance.alias.clone());
        }
    }
    assert_eq!(
        map.get(&(ForgeKind::Obs, "forge.example.com".to_string())),
        Some(&"obs-prod".to_string())
    );
    assert_eq!(
        map.get(&(ForgeKind::Gitea, "forge.example.com".to_string())),
        Some(&"gitea-prod".to_string())
    );
    // A default instance with both arms built also carries the
    // forge-name labels, one per forge.
    let default = Instance {
        alias: "default".to_string(),
        alias_configured: false,
        url: "https://api.opensuse.org".to_string(),
        obs_credentials: None,
        gitea_credentials: None,
        obs_descriptor: None,
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    assert_eq!(
        built_label_keys(&default, true, true),
        vec![
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            (ForgeKind::Obs, "default".to_string()),
            (ForgeKind::Obs, "obs".to_string()),
            (ForgeKind::Gitea, "api.opensuse.org".to_string()),
            (ForgeKind::Gitea, "default".to_string()),
            (ForgeKind::Gitea, "gitea".to_string()),
        ]
    );
    // A default instance with only one arm built carries the
    // forge-name label for that arm only: the unbuilt arm's
    // forge name must not claim the map, or a second instance
    // at the same host would lose its entries first-wins to
    // an instance that cannot serve them.
    assert_eq!(
        built_label_keys(&default, true, false),
        vec![
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            (ForgeKind::Obs, "default".to_string()),
            (ForgeKind::Obs, "obs".to_string()),
        ]
    );
    assert_eq!(
        built_label_keys(&default, false, true),
        vec![
            (ForgeKind::Gitea, "api.opensuse.org".to_string()),
            (ForgeKind::Gitea, "default".to_string()),
            (ForgeKind::Gitea, "gitea".to_string()),
        ]
    );
}

#[test]
fn daemon_startup_budget_check_rejects_only_live_unlimited() {
    // The startup check covers the same unlimited budget
    // under every mode: kill switch, report-only and
    // dry-run are exempt; Live and Testing refuse.
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let live_dry = DryRun::new(false);
    let testing = Testing::new(false);
    let unlimited = Config {
        report_only: false,
        ..Config::default()
    };
    assert!(unlimited.observer.token_cap.is_none());
    assert!(unlimited.observer.money_cap_micros.is_none());
    let observer = Observer::initialize(&unlimited.observer, queue_path, &live_dry).unwrap();
    let killed = Config {
        kill_switch: true,
        ..unlimited.clone()
    };
    assert!(
        daemon_startup_budget_check(&killed, &live_dry, &testing, &observer).is_ok(),
        "kill switch exempt"
    );
    // Report-only and dry-run are exempt at the same
    // startup boundary, with the same unlimited budget.
    let reported = Config {
        report_only: true,
        ..unlimited.clone()
    };
    assert!(
        daemon_startup_budget_check(&reported, &live_dry, &testing, &observer).is_ok(),
        "report-only exempt"
    );
    assert!(
        daemon_startup_budget_check(&unlimited, &DryRun::new(true), &testing, &observer).is_ok(),
        "dry-run exempt"
    );
    let err = daemon_startup_budget_check(&unlimited, &live_dry, &testing, &observer).unwrap_err();
    assert!(err.to_string().contains("unlimited"), "{err}");
    // Testing is a live run for the budget: it refuses
    // the same unlimited budget at startup.
    let err = daemon_startup_budget_check(&unlimited, &live_dry, &Testing::new(true), &observer)
        .unwrap_err();
    assert!(err.to_string().contains("unlimited"), "{err}");
}

#[test]
fn daemon_startup_podman_check_refuses_every_live_agent_backend() {
    let live_dry = DryRun::new(false);
    let testing = Testing::new(false);
    let agent_config = |backend: &str, fallback: bool| {
        let fallback_fields = if fallback {
            "  model: test-model\n  container_image: localhost/freshcrab-worker:latest\n  workdir_root: /srv/freshcrab/runs\n  egress_allowlist:\n    - api.example.com\n"
        } else if backend == "external" {
            // Handover-only external: image for the daemon
            // spec-cleaner container plus its grader prefix,
            // no fallback fields.
            "  container_image: localhost/freshcrab-worker:latest\n  grader_prefix: skill-changes-review\n"
        } else {
            // Handover-only muse: image for the daemon
            // spec-cleaner container, no fallback fields.
            "  container_image: localhost/freshcrab-worker:latest\n"
        };
        load_config_text(&format!(
            "report_only: false\nobserver:\n  prices:\n    - test-model=1.00:2.00\nagent:\n  backend: {backend}\n{fallback_fields}"
        ))
        .unwrap()
    };
    // Live opencode without podman refuses, naming it.
    let opencode = agent_config("opencode", true);
    let err = daemon_startup_podman_check(&opencode, &live_dry, &testing, false).unwrap_err();
    assert!(err.contains("no podman binary"), "{err}");
    assert!(err.contains("quadlet"), "{err}");
    // Podman present, dry-run, and report-only all pass.
    assert!(daemon_startup_podman_check(&opencode, &live_dry, &testing, true).is_ok());
    assert!(daemon_startup_podman_check(&opencode, &DryRun::new(true), &testing, false).is_ok());
    let reported = Config {
        report_only: true,
        ..opencode.clone()
    };
    assert!(daemon_startup_podman_check(&reported, &live_dry, &testing, false).is_ok());
    // Testing spawns: live for this check.
    assert!(daemon_startup_podman_check(&opencode, &live_dry, &Testing::new(true), false).is_err());
    // A handover-only section still spawns the daemon
    // spec-cleaner container at collect: muse and external
    // refuse without podman exactly like opencode, with or
    // without the opencode fallback configured.
    for backend in ["muse", "external"] {
        let handover = agent_config(backend, false);
        let err = daemon_startup_podman_check(&handover, &live_dry, &testing, false).unwrap_err();
        assert!(err.contains("spec-cleaner"), "{backend}: {err}");
        assert!(daemon_startup_podman_check(&handover, &live_dry, &testing, true).is_ok());
    }
    let fallback = agent_config("muse", true);
    assert!(daemon_startup_podman_check(&fallback, &live_dry, &testing, false).is_err());
    // No agent section: live mode already refuses dispatch.
    let none = Config {
        report_only: false,
        ..Config::default()
    };
    assert!(daemon_startup_podman_check(&none, &live_dry, &testing, false).is_ok());
}

#[test]
fn budget_headroom_proceeds_and_releases() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut observer = observer_in(dir.path(), 1_000_000, 1_000_000_000);
    let decision = budget_headroom(&mut observer).unwrap();
    assert!(matches!(decision, BudgetDecision::Proceed(_)));
    // The probe holds nothing after it returns.
    assert_eq!(observer.reserved(), (0, 0));
}

#[test]
fn budget_headroom_exhausted_when_month_spent() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut observer = observer_in(dir.path(), 100, 1_000_000_000);
    spend(&mut observer, 200);
    let decision = budget_headroom(&mut observer).unwrap();
    assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
}

#[test]
fn budget_headroom_throttled_when_day_allowance_spent() {
    // Pinned mid-month: on the last day the day allowance
    // is the whole month remainder, so 2000 of a 3000 cap
    // would proceed instead of throttling.
    let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 15));
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut observer = observer_in(dir.path(), 3000, 1_000_000_000);
    // 2000 tokens today: over the daily share of a 3000-token
    // month, under the month cap — throttled, not exhausted.
    spend(&mut observer, 2000);
    let decision = budget_headroom(&mut observer).unwrap();
    assert!(matches!(decision, BudgetDecision::Throttled { .. }));
}

#[test]
fn first_live_cycle_discards_simulated_spend_before_budget_gate() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let store = dir.path().join("queue.json");
    let path = store.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let mut config = load_config_text("report_only: false\ndry_run: false\n").unwrap();
    config.observer = settings(3000, 1_000_000_000);
    let preview = DryRun::new(true);
    let mut observer = Observer::initialize(&config.observer, path, &preview).unwrap();
    let BudgetDecision::Proceed(hold) = observer
        .check(
            BudgetClient::Obs,
            "test-model",
            TokenUsage {
                input: 1,
                output: 0,
            },
        )
        .unwrap()
    else {
        panic!("no budget")
    };
    observer
        .commit(
            hold.id,
            TokenUsage {
                input: 3001,
                output: 0,
            },
            &preview,
        )
        .unwrap();
    assert!(matches!(
        budget_headroom(&mut observer).unwrap(),
        BudgetDecision::BudgetExhausted { .. }
    ));
    assert!(observer.path().exists(), "shadow ledger persisted");
    assert!(
        !dir.path().join("budget.json").exists(),
        "live ledger untouched"
    );
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry = live();
    let watcher = Watcher::new(&fake, factory, None, &dry);
    let mut breaker = AuthBreaker::default();
    breaker.trip(now_unix(), FP, "obs rejected".into());
    let (outcome, _, _, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        path,
        "review-ruleset.json",
        &dry,
        &Testing::new(false),
        true,
        &Metrics::new(),
        &mut breaker,
        FP,
        false,
        true,
    );
    assert!(
        matches!(outcome, CycleOutcome::Continue | CycleOutcome::Paused),
        "{outcome:?}"
    );
    assert_eq!(
        Observer::load(&config.observer, path, &dry)
            .unwrap()
            .spent_in_current_month(),
        (0, 0)
    );
    assert!(fake.gets().is_empty());
}

#[test]
fn cycle_with_tripped_auth_breaker_skips_forge_work() {
    // A tripped breaker blocks the whole cycle: no poll, no
    // pipeline, no cleanup — the cycle continues (daemon
    // stays up, dashboard serves) and reports no poll.
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut queue = Queue::open(queue_path).unwrap();
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
    let config = load_config_text("report_only: true\n").unwrap();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = DryRun::new(true);
    let watcher = Watcher::new(&fake, factory, None, &dry_run);
    let testing = Testing::new(false);
    let mut breaker = AuthBreaker::default();
    breaker.trip(now_unix(), FP, "obs rejected".to_string());
    let (outcome, clean, poll, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &dry_run,
        &testing,
        true,
        &Metrics::new(),
        &mut breaker,
        FP,
        false,
        true,
    );
    assert!(matches!(outcome, CycleOutcome::Continue), "{outcome:?}");
    assert!(clean);
    assert!(matches!(
        poll,
        Some(PollAttempt::Skipped {
            reason: "auth circuit breaker open",
            ..
        })
    ));
    assert!(breaker.is_tripped());
}

#[test]
fn breaker_cycle_stage_publishes_skipped_poll() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut queue = Queue::open(queue_path).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_hook = std::sync::Arc::clone(&seen);
    queue.on_progress = Some(Box::new(move |_queue, progress| {
        seen_hook.lock().unwrap().push(progress.clone());
    }));
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
    let config = load_config_text("report_only: true\n").unwrap();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = DryRun::new(true);
    let watcher = Watcher::new(&fake, factory, None, &dry_run);
    let testing = Testing::new(false);
    let mut breaker = AuthBreaker::default();
    breaker.trip(now_unix(), FP, "obs rejected".to_string());
    let (outcome, _clean, _poll, _coverage, _classification) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &dry_run,
        &testing,
        true,
        &Metrics::new(),
        &mut breaker,
        FP,
        false,
        true,
    );
    assert!(matches!(outcome, CycleOutcome::Continue), "{outcome:?}");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().any(|progress| matches!(
            &progress.poll,
            Some(PollAttemptRecord::Skipped {
                reason: "auth circuit breaker open",
                ..
            })
        )),
        "skipped poll stage-published: {seen:?}"
    );
}

#[test]
fn cycle_drain_save_failure_stays_dirty_through_breaker_early_return() {
    // The opening drain mutates the queue; when its save
    // fails, the kill branch's second drain sees zero changes
    // and the breaker return must still report dirty, or the
    // next reload discards the unsaved hold. Same for the
    // report-only breaker return.
    for (kill, report) in [(true, false), (false, true)] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue_path = dir.path().join("queue.json");
        let queue_path_str = queue_path.to_str().unwrap().to_string();
        let mut queue = Queue::open(&queue_path_str).unwrap();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.spawn_record = Some(crate::queue::SpawnRecord::new(
            "run-1",
            "c1",
            "c1",
            "/tmp/run-1",
        ));
        queue
            .add(entry, DedupChecks::none(), &live())
            .expect("queue add");
        queue.save(&live()).unwrap();
        let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
        // Break the store: every save from here fails.
        std::fs::remove_file(&queue_path).unwrap();
        std::fs::create_dir(&queue_path).unwrap();
        let mut config = load_config_text("report_only: false\n").unwrap();
        config.kill_switch = kill;
        config.report_only = report;
        config.observer = settings(300_000, 3_000_000_000);
        let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
        let http = crate::http::UreqClient::new();
        let fake = FakeHttpClient::new();
        let obs = obs_with_creds(&fake);
        let factory = FactoryClient::new(&obs);
        let dry_run = live();
        let watcher = Watcher::new(&fake, factory, None, &dry_run);
        let mut breaker = AuthBreaker::default();
        breaker.trip(now_unix(), FP, "obs rejected".to_string());
        let (outcome, clean, _poll, _coverage, _) = run_cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            &queue_path_str,
            "review-ruleset.json",
            &dry_run,
            &Testing::new(false),
            true,
            &Metrics::new(),
            &mut breaker,
            FP,
            false,
            true,
        );
        assert!(
            matches!(outcome, CycleOutcome::Continue | CycleOutcome::Paused),
            "kill={kill} report={report}: {outcome:?}"
        );
        assert!(
            queue.find("foo").unwrap().testing,
            "kill={kill} report={report}: the drain held the spawn in memory"
        );
        assert!(
            !clean,
            "kill={kill} report={report}: a failed drain save stays dirty"
        );
        assert!(
            !maybe_reload_queue(&mut queue, clean, &live()),
            "kill={kill} report={report}: reload must not discard the unsaved hold"
        );
        assert!(queue.find("foo").unwrap().testing);
    }
}

#[test]
fn update_check_rejection_trips_breaker_and_leaves_probe_for_poll() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let instance = "obs/https/api.opensuse.org";
    queue.check_instance = Some(instance.into());
    for package in ["foo", "bar"] {
        queue
            .request_check(instance, package.into(), 1, &DryRun::new(false))
            .unwrap();
    }
    let mut observer = observer_in(dir.path(), 1_000_000, 1_000_000_000);
    let config = Config {
        watch_all_packages: true,
        report_only: false,
        dry_run: false,
        observer: settings(1_000_000, 1_000_000_000),
        ..Config::default()
    };
    let listing = "https://api.opensuse.org/source/openSUSE:Factory";
    let fake = FakeHttpClient::new().with_status(listing, 401, "rejected");
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry = live();
    let watcher = Watcher::new(&fake, factory, None, &dry);
    let mut breaker = AuthBreaker::default();
    for attempt in 0..3 {
        if attempt == 2 {
            breaker.trip(
                now_unix() - AUTH_BREAKER_PROBE_SECONDS,
                FP,
                "expired".into(),
            );
        }
        let (outcome, _, poll, _, _) = run_cycle(
            &UreqClient::new(geectl::http::Timeout::default()).unwrap(),
            &crate::http::UreqClient::new(),
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            path,
            "",
            &dry,
            &Testing::new(false),
            true,
            &Metrics::new(),
            &mut breaker,
            FP,
            true,
            true,
        );
        assert!(matches!(outcome, CycleOutcome::Continue) && poll.is_none());
        assert!(breaker.is_tripped());
        assert_eq!(fake.authed_gets(), [listing]);
        assert_eq!(
            queue.update_checks[1].outcome,
            crate::queue::checks::Outcome::Pending
        );
    }
}

#[test]
fn update_check_wake_preserves_scheduled_cycle_metrics() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    let instance = "obs/https/api.opensuse.org";
    queue.check_instance = Some(instance.into());
    queue
        .request_check(instance, "foo".into(), 1, &DryRun::new(false))
        .unwrap();
    let mut observer = observer_in(dir.path(), 1_000_000, 1_000_000_000);
    let config = Config {
        packages: vec!["bar".into()],
        report_only: false,
        dry_run: false,
        observer: settings(1_000_000, 1_000_000_000),
        ..Config::default()
    };
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry = live();
    let watcher = Watcher::new(&fake, factory, None, &dry);
    let metrics = Metrics::new();
    metrics.begin_cycle();
    let now = now_unix();
    metrics.record_observation(STAGE_SAVE, 75, now);
    metrics.record_observation(STAGE_SAVE, 20, now);
    metrics.record_observation(STAGE_CYCLE, 110, now);
    let before = metrics.snapshot();
    let summary = metrics.cycle_summary().unwrap();
    let (outcome, clean, poll, _, _) = run_cycle(
        &UreqClient::new(geectl::http::Timeout::default()).unwrap(),
        &crate::http::UreqClient::new(),
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        path,
        "",
        &dry,
        &Testing::new(false),
        true,
        &metrics,
        &mut AuthBreaker::default(),
        FP,
        true,
        true,
    );
    assert!(matches!(outcome, CycleOutcome::Continue) && clean && poll.is_none());
    assert_eq!(
        queue.update_checks[0].outcome,
        crate::queue::checks::Outcome::OutsideScope
    );
    let after = metrics.snapshot();
    assert_eq!(after.cycle, before.cycle);
    assert_eq!(after.cycle_started_unix, before.cycle_started_unix);
    assert_eq!(after.stages, before.stages);
    assert_eq!(metrics.cycle_summary(), Some(summary));
    assert_eq!(metrics.begin_cycle(), 2);
    metrics.record_observation(STAGE_SAVE, 10, now);
    metrics.record_observation(STAGE_CYCLE, 15, now);
    assert_eq!(metrics.cycle_summary(), Some((15, STAGE_SAVE.into(), 10)));
}

#[test]
fn update_check_respects_pause_and_exhausted_budget_before_discovery() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path = path.to_str().unwrap();
    let mut queue = Queue::open(path).unwrap();
    queue.check_instance = Some("obs/https/api.opensuse.org".into());
    queue
        .request_check(
            "obs/https/api.opensuse.org",
            "foo".into(),
            1,
            &DryRun::new(false),
        )
        .unwrap();
    let mut observer = observer_in(dir.path(), 100, 1_000_000_000);
    spend(&mut observer, 200);
    let geectl_http = UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry = live();
    let watcher = Watcher::new(&fake, factory, None, &dry);
    for paused in [true, false] {
        let config = Config {
            kill_switch: paused,
            report_only: false,
            dry_run: false,
            observer: settings(100, 1_000_000_000),
            ..Config::default()
        };
        let (outcome, _, _, _, _) = run_cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            path,
            "",
            &dry,
            &Testing::new(false),
            true,
            &Metrics::new(),
            &mut AuthBreaker::default(),
            FP,
            true,
            true,
        );
        assert!(matches!(
            (paused, outcome),
            (true, CycleOutcome::Paused) | (false, CycleOutcome::Stop(_))
        ));
        assert_eq!(
            queue.update_checks[0].outcome,
            crate::queue::checks::Outcome::Pending
        );
        assert!(
            fake.gets().is_empty() && fake.authed_gets().is_empty() && fake.posted().is_empty()
        );
    }
}

#[test]
fn throttled_cycle_reconciles_only_live_cancellations() {
    // Pinned mid-month, as in
    // `budget_headroom_throttled_when_day_allowance_spent`:
    // the throttle fixture spends 2000 of a 3000 cap, which
    // only throttles while the day allowance is below it.
    let _clock = crate::observer::PinnedToday::pin_at((2026, 12, 15));
    blocked_cancellation(true, false);
    blocked_cancellation(true, true);
}

#[test]
fn open_auth_breaker_reconciles_only_live_cancellations() {
    blocked_cancellation(false, true);
}

fn blocked_cancellation(throttle: bool, tripped: bool) {
    use crate::queue::{CancelPhase, RunAction, SpawnRecord};
    let dir = crate::test_support::test_tempdir().unwrap();
    let (workdir, mut queue) = crate::pipeline::tests::completed_cancel_fixture();
    let store = queue.path().to_owned();
    let path = store.as_str();
    let completed = queue.find("foo").unwrap().clone();
    let live = live();
    for package in ["cancelled", "other"] {
        queue
            .add(
                QueueEntry::new(
                    package,
                    "1",
                    "2",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
    }
    queue
        .transition_to_working_for("cancelled", "", "worker", None, now_unix(), &live)
        .unwrap();
    queue
        .record_spawn_for(
            "cancelled",
            "",
            SpawnRecord::new("run", "id", "name", "."),
            &live,
        )
        .unwrap();
    queue.save(&live).unwrap();
    let request = queue
        .find("cancelled")
        .unwrap()
        .run_request(RunAction::Cancel)
        .unwrap();
    assert!(
        queue
            .request_run_action(RunAction::Cancel, &request, &live)
            .unwrap()
    );
    let entry = queue.find("cancelled").unwrap().clone();
    queue
        .reconcile_cancel(&entry, CancelPhase::Escalated, now_unix(), &live)
        .unwrap();
    queue.pending_marks.push(crate::queue::PendingMark {
        path: dir.path().join("gone.json").to_string_lossy().into_owned(),
        run_id: "gone".into(),
    });
    queue.save(&live).unwrap();
    let mut observer = observer_in(dir.path(), 3000, 1_000_000_000);
    if throttle {
        spend(&mut observer, 2000);
    }
    let mut breaker = AuthBreaker::default();
    if tripped {
        breaker.trip(now_unix(), FP, "obs rejected".into());
    }
    let mut config = load_config_text("report_only: false\n").unwrap();
    config.observer = settings(3000, 1_000_000_000);
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let instance = "obs/https/api.opensuse.org";
    queue.check_instance = Some(instance.into());
    queue
        .request_check(instance, "other".into(), 1, &DryRun::new(false))
        .unwrap();
    let mut graduation_revoked = false;
    for (dry, report, kill, requested) in [
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, false, true),
        (false, false, false, false),
    ] {
        let dry_run = DryRun::new(dry);
        config.report_only = report;
        config.kill_switch = kill;
        let watcher = Watcher::new(&fake, factory, None, &dry_run);
        let metrics = Metrics::new();
        let (outcome, clean, poll, _, _) = run_cycle(
            &geectl_http,
            &http,
            &obs,
            &factory,
            &watcher,
            &config,
            &mut queue,
            &mut observer,
            path,
            "review-ruleset.json",
            &dry_run,
            &Testing::new(false),
            true,
            &metrics,
            &mut breaker,
            FP,
            requested,
            true,
        );
        assert_eq!(breaker.is_tripped(), tripped);
        assert!(
            matches!(outcome, CycleOutcome::Continue | CycleOutcome::Paused),
            "{outcome:?}"
        );
        assert!(clean && metrics.stage(STAGE_PIPELINE).is_none());
        // A scheduled cycle blocked before polling records
        // the skipped attempt; a requested wake records none.
        if requested {
            assert!(poll.is_none(), "{poll:?}");
        } else {
            let reason = if kill {
                "kill switch on"
            } else if throttle {
                "budget throttled"
            } else {
                "auth circuit breaker open"
            };
            assert!(
                matches!(poll, Some(PollAttempt::Skipped { reason: r, .. }) if r == reason),
                "{poll:?}"
            );
        }
        let disk = Queue::open_read(path).unwrap();
        assert_eq!(
            disk.update_checks[0].outcome,
            crate::queue::checks::Outcome::Pending
        );
        assert_eq!(
            disk.pending_marks.is_empty(),
            !(dry || report || kill || requested)
        );
        let entry = disk.find("cancelled").unwrap();
        assert_eq!(
            entry.spawn_record.is_some(),
            dry || report || kill || requested
        );
        assert_eq!(disk.find("other").unwrap().status, "pending");
        // Drain modes mark the in-flight entry testing-held
        // and revoke its graduation; nothing else about it
        // moves. The revocation stands for later iterations.
        let mut expected = completed.clone();
        if (kill || report) && !dry {
            assert!(disk.find("foo").unwrap().testing);
            graduation_revoked = true;
        }
        expected.testing = disk.find("foo").unwrap().testing;
        expected.testing_graduated = completed.testing_graduated && !graduation_revoked;
        expected.updated_at = disk.find("foo").unwrap().updated_at.clone();
        assert_eq!(disk.find("foo").unwrap(), &expected);
        assert!(fake.gets().is_empty());
    }
    drop(queue);
    let mut queue = Queue::open(path).unwrap();
    crate::pipeline::tests::muse_collect(&mut queue, &live, &mut Some(&mut observer));
    if throttle {
        // The throttled budget denies the fresh grader even
        // at a zero estimate: the leg stays UNJUDGED and
        // no filing records until the budget recovers.
        let foo = queue.find("foo").unwrap();
        assert!(
            foo.pending_filing.is_none(),
            "throttled collect filed: {foo:?}"
        );
        assert_eq!(foo.status, "escalated");
    } else {
        assert!(queue.find("foo").unwrap().pending_filing.is_some());
    }
    let _ = std::fs::remove_dir_all(workdir);
}

#[test]
fn cycle_pauses_live_stages_when_the_config_reload_failed() {
    // A broken config edit must not keep acting live on the
    // last good config: the edit may have been the kill
    // switch or dry-run. The live cycle pauses like the kill
    // switch — nothing polled or filed — while a dry-run
    // cycle, which mutates nothing live, proceeds.
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut queue = Queue::open(queue_path).unwrap();
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
    let mut config = load_config_text("report_only: false\n").unwrap();
    config.observer = settings(300_000, 3_000_000_000);
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry = live();
    let watcher = Watcher::new(&fake, factory, None, &dry);
    let (outcome, clean, poll, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &dry,
        &Testing::new(false),
        true,
        &Metrics::new(),
        &mut AuthBreaker::default(),
        FP,
        false,
        false,
    );
    assert!(matches!(outcome, CycleOutcome::Paused), "{outcome:?}");
    assert!(clean);
    assert!(
        matches!(
            poll,
            Some(PollAttempt::Skipped {
                reason: "config reload failed",
                ..
            })
        ),
        "{poll:?}"
    );
    assert!(fake.gets().is_empty() && fake.authed_gets().is_empty() && fake.posted().is_empty());
    // The same broken reload under dry-run proceeds: the
    // cycle is not paused (the poll fails on the empty fake,
    // which is the cycle continuing, not pausing).
    let preview = DryRun::new(true);
    let watcher = Watcher::new(&fake, factory, None, &preview);
    let (outcome, _, poll, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &preview,
        &Testing::new(false),
        true,
        &Metrics::new(),
        &mut AuthBreaker::default(),
        FP,
        false,
        false,
    );
    assert!(
        !matches!(outcome, CycleOutcome::Paused),
        "dry-run must not pause on a broken reload: {outcome:?}"
    );
    assert!(
        !matches!(
            poll,
            Some(PollAttempt::Skipped {
                reason: "config reload failed",
                ..
            })
        ),
        "{poll:?}"
    );
}

#[test]
fn cycle_stops_when_the_budget_gate_cannot_be_trusted() {
    // A live cycle with an unlimited budget: the gate cannot
    // be trusted, so the cycle stops the daemon instead of
    // skipping forever — a degraded observer would otherwise
    // spin skipped cycles with one log line each and no exit.
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut queue = Queue::open(queue_path).unwrap();
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
    let config = load_config_text("report_only: false\n").unwrap();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = live();
    let watcher = Watcher::new(&fake, factory, None, &dry_run);
    let testing = Testing::new(false);
    // Precedence: while the config reload is failing, the
    // reload pause defers this gate failure — the cycle
    // pauses instead of stopping the daemon, because
    // nothing acts live and the broken edit may be the
    // operator fixing the budget. The gate is deferred,
    // not waived: the next live cycle, once the config
    // loads again, stops on it below before acting.
    let (outcome, clean, poll, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &dry_run,
        &testing,
        true,
        &Metrics::new(),
        &mut AuthBreaker::default(),
        FP,
        false,
        false,
    );
    assert!(
        matches!(outcome, CycleOutcome::Paused),
        "failed reload must defer the budget-gate failure: {outcome:?}"
    );
    assert!(clean);
    assert!(
        matches!(
            poll,
            Some(PollAttempt::Skipped {
                reason: "config reload failed",
                ..
            })
        ),
        "{poll:?}"
    );
    let (outcome, clean, _, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &dry_run,
        &testing,
        true,
        &Metrics::new(),
        &mut AuthBreaker::default(),
        FP,
        false,
        true,
    );
    assert!(
        matches!(outcome, CycleOutcome::StopFailed(ref reason) if reason.contains("budget gate failed")),
        "unexpected outcome: {outcome:?}"
    );
    assert!(clean);
}

#[test]
fn cycle_stops_when_the_budget_check_fails() {
    // A degraded observer — its ledger save failed, so no
    // check can be trusted — stops the daemon at the probe,
    // like exhaustion, instead of skipping the cycle forever.
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue_path = dir.path().join("queue.json");
    let queue_path = queue_path.to_str().unwrap();
    let mut queue = Queue::open(queue_path).unwrap();
    let mut observer = observer_in(dir.path(), 300_000, 3_000_000_000);
    let ledger = dir.path().join("budget.json");
    std::fs::remove_file(&ledger).unwrap();
    std::fs::create_dir(&ledger).unwrap();
    assert!(observer.save(&live()).is_err());
    let mut config = load_config_text("report_only: false\n").unwrap();
    config.observer = settings(300_000, 3_000_000_000);
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let http = crate::http::UreqClient::new();
    let fake = FakeHttpClient::new();
    let obs = obs_with_creds(&fake);
    let factory = FactoryClient::new(&obs);
    let dry_run = live();
    let watcher = Watcher::new(&fake, factory, None, &dry_run);
    let testing = Testing::new(false);
    let (outcome, clean, _, _, _) = run_cycle(
        &geectl_http,
        &http,
        &obs,
        &factory,
        &watcher,
        &config,
        &mut queue,
        &mut observer,
        queue_path,
        "review-ruleset.json",
        &dry_run,
        &testing,
        true,
        &Metrics::new(),
        &mut AuthBreaker::default(),
        FP,
        false,
        true,
    );
    assert!(
        matches!(outcome, CycleOutcome::StopFailed(ref reason) if reason.contains("budget check failed")),
        "unexpected outcome: {outcome:?}"
    );
    assert!(clean);
}

#[test]
fn ingest_upserts_submissions_and_bugs() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut items = vec![
        submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs),
        submission(
            gitea_handle("src.opensuse.org", "openSUSE", "foo", 7),
            ForgeKind::Gitea,
        ),
        bug(bugzilla_handle("bugzilla.opensuse.org", 1234567)),
        submission(obs_handle("unknown.example", 999), ForgeKind::Obs),
    ];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 3);
    assert_eq!(report.updated, 0);
    assert_eq!(report.skipped_unknown, 1);
    assert_eq!(report.skipped_out_of_scope, 0);
    let stored = review.record("default", "obs:1400001").unwrap();
    assert_eq!(stored.backend, "obs");
    assert!(stored.binding.is_none());
    let stored = review.record("default", "gitea:openSUSE/foo#7").unwrap();
    assert_eq!(stored.backend, "gitea");
    // The bug is a review record too: backend `bugwarden`,
    // reference `bugzilla:<id>`, title the summary, author
    // the reporter, binding-less and open.
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.backend, "bugwarden");
    assert_eq!(stored.title, "a bug");
    assert_eq!(stored.author, "reporter");
    assert_eq!(stored.status, "open");
    assert_eq!(stored.bugzilla_status, "CONFIRMED");
    assert!(stored.binding.is_none());
    // A second ingest of the same items refreshes, never dupes;
    // a changed title updates the record in place.
    items[2].title = "a bug, updated".to_string();
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 0);
    assert_eq!(report.updated, 3);
    assert_eq!(report.skipped_unknown, 1);
    assert_eq!(report.skipped_out_of_scope, 0);
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.title, "a bug, updated");
}

#[test]
fn ingest_marks_bug_with_non_open_status_terminal() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    item.status = "RESOLVED".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[item],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.status, "terminal");
    assert_eq!(stored.bugzilla_status, "RESOLVED");
}

#[test]
fn ingest_refreshes_bugzilla_status_without_resetting_classification() {
    // A status change on re-poll updates the record's Bugzilla
    // status in place; the classification the record already
    // carries (tier, action, rule) survives the refresh.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    ingest_poll_items(
        &mut review,
        &[item],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(review.set_classification(
        "bugzilla.opensuse.org",
        "bugzilla:1234567",
        "human",
        "escalate-human",
        Some("bug-needs-human"),
        "1",
    ));
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.bugzilla_status, "CONFIRMED");
    assert_eq!(stored.status, "triaged");
    let mut item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    item.status = "IN_PROGRESS".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[item],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.bugzilla_status, "IN_PROGRESS");
    assert_eq!(stored.tier, "human");
    assert_eq!(stored.action.as_deref(), Some("escalate-human"));
    assert_eq!(stored.matched_rule.as_deref(), Some("bug-needs-human"));
    assert_eq!(stored.ruleset_version.as_deref(), Some("1"));
    assert_eq!(stored.status, "triaged");
}

#[test]
fn ingest_refreshes_bugzilla_status_for_human_decided_record() {
    // A human decision freezes the triage state, never the
    // server-derived Bugzilla status: a bug decided while
    // CONFIRMED still carries its current status when a
    // re-poll finds it IN_PROGRESS. The decision, the
    // classification, and the terminal queue status never
    // move; only the Bugzilla status refreshes.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    ingest_poll_items(
        &mut review,
        &[item],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("bugzilla.opensuse.org", "bugzilla:1234567", "dismissed",)
            .unwrap()
    );
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.bugzilla_status, "CONFIRMED");
    assert_eq!(stored.status, "terminal");
    let mut item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    item.status = "IN_PROGRESS".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[item],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.bugzilla_status, "IN_PROGRESS");
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    assert_eq!(stored.status, "terminal");
}

#[test]
fn ingest_carries_github_head_and_review_state() {
    // A GitHub item carrying a head SHA and a collapsed
    // review state lands both on the record at ingest; the
    // per-reviewer entries ride with the state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "abc1234".to_string();
    github.review_state = "changes_requested".to_string();
    github.review_sha = "abc1234".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "changes_requested".to_string(),
        when: Some("2026-12-16T10:46:08Z".to_string()),
        event_id: Some(99),
        commit_id: Some("abc1234".to_string()),
    }];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "abc1234");
    assert_eq!(stored.review_state, "changes_requested");
    assert_eq!(stored.review_sha, "abc1234");
    assert_eq!(stored.reviews.len(), 1);
    assert_eq!(stored.reviews[0].reviewer, "plusky");
    assert_eq!(stored.reviews[0].state, "changes_requested");
    assert_eq!(stored.reviews[0].event_id, Some(99));
    assert_eq!(stored.reviews[0].commit_id.as_deref(), Some("abc1234"));
}

#[test]
fn ingest_applies_listing_asks_on_first_ingest_when_read_missing() {
    // A first ingest whose review read did not happen carries
    // the listing's asks: the record reads `asked_pending`,
    // not an empty state — a review was asked for and nobody
    // has read whether it arrived.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "abc1234".to_string();
    github.asked_reviewers = vec!["carol".to_string()];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.review_state, "asked_pending");
    assert_eq!(stored.asked_reviewers, vec!["carol".to_string()]);
    assert!(stored.review_sha.is_empty());
}

#[test]
fn ingest_applies_listing_team_asks_on_first_ingest_when_read_missing() {
    // A team ask counts the same as a reviewer ask.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "abc1234".to_string();
    github.asked_teams = vec!["reviewers".to_string()];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.review_state, "asked_pending");
    assert_eq!(stored.asked_teams, vec!["reviewers".to_string()]);
}

#[test]
fn ingest_keeps_missing_review_state_empty_on_first_ingest_without_asks() {
    // No asks and no read: the state stays missing — it is
    // incomplete evidence, never defaulted to `none`.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "abc1234".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert!(stored.review_state.is_empty());
    assert!(stored.review_sha.is_empty());
}

#[test]
fn ingest_refreshes_github_head_and_review_state_without_resetting_classification() {
    // A head move and a review-state change on re-poll update
    // the record in place; the classification the record
    // already carries (tier, action, rule) survives the
    // refresh, like the Bugzilla status refresh.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "asked_pending".to_string();
    github.review_sha = "aaa1111".to_string();
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(review.set_classification(
        "default",
        "github:geckonia/freshcrab#12",
        "human",
        "escalate-human",
        Some("needs-human"),
        "1",
    ));
    github.head = "bbb2222".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "bbb2222".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: Some("2026-12-16T11:00:00Z".to_string()),
        event_id: Some(100),
        commit_id: Some("bbb2222".to_string()),
    }];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.review_state, "approved");
    assert_eq!(stored.review_sha, "bbb2222");
    assert_eq!(stored.reviews.len(), 1);
    assert_eq!(stored.reviews[0].reviewer, "plusky");
    assert_eq!(stored.reviews[0].commit_id.as_deref(), Some("bbb2222"));
    assert_eq!(stored.tier, "human");
    assert_eq!(stored.action.as_deref(), Some("escalate-human"));
    assert_eq!(stored.matched_rule.as_deref(), Some("needs-human"));
    assert_eq!(stored.ruleset_version.as_deref(), Some("1"));
}

#[test]
fn ingest_keeps_known_github_review_state_when_read_failed() {
    // A re-poll whose reviews read failed carries an empty
    // review state: the record keeps its known head and
    // reviews instead of clearing them on a read gap.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = String::new();
    github.review_state = String::new();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.review_state, "approved");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.reviews.len(), 1);
}

#[test]
fn ingest_keeps_known_github_review_state_for_human_decided_record_when_read_failed() {
    // The human-decided branch refreshes the head and review
    // state the same way as the normal branch: a re-poll whose
    // reviews read failed carries an empty review state, and
    // the decided record keeps its known head and reviews
    // instead of clearing them on a read gap.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = String::new();
    github.review_state = String::new();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.review_state, "approved");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.reviews.len(), 1);
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    assert_eq!(stored.status, "terminal");
}

#[test]
fn ingest_demotes_approved_to_asked_pending_when_repolled_with_fresh_ask_and_read_failed() {
    // A re-poll whose reviews read failed but whose listing
    // re-asks the approver carries the ask on the item: the
    // record demotes from `approved` to `asked_pending`
    // instead of keeping the approval as current.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.review_state = String::new();
    github.review_sha = String::new();
    github.reviews = Vec::new();
    github.asked_reviewers = vec!["plusky".to_string()];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.review_state, "asked_pending");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.reviews.len(), 1);
    assert_eq!(stored.asked_reviewers, vec!["plusky".to_string()]);
}

#[test]
fn ingest_marks_review_state_stale_when_head_moves_and_read_fails() {
    // A head move past the SHA the stored review state was
    // read at, with the refresh read failed, marks the state
    // `stale`: the approval belongs to the old head, not the
    // current one. The entries stay — they carry the head
    // they were given for — and the next successful read
    // re-determines the state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = "bbb2222".to_string();
    github.review_state = String::new();
    github.review_sha = String::new();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.review_state, "stale");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.reviews.len(), 1);
    assert_eq!(stored.reviews[0].commit_id.as_deref(), Some("aaa1111"));
}

#[test]
fn ingest_marks_review_state_stale_when_head_moves_and_read_fails_for_human_decided_record() {
    // The human-decided branch marks stale the same way as
    // the normal branch: a decided record whose head moved
    // past its approval's head, with the refresh read failed,
    // reads `stale`, not `approved`.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = "bbb2222".to_string();
    github.review_state = String::new();
    github.review_sha = String::new();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.review_state, "stale");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
}

#[test]
fn ingest_keeps_review_state_when_head_unchanged_and_read_fails() {
    // Staleness is about the head moving, not the read
    // failing: the same head with a failed refresh keeps its
    // known approval.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = "aaa1111".to_string();
    github.review_state = String::new();
    github.review_sha = String::new();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.review_state, "approved");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.reviews.len(), 1);
}

#[test]
fn ingest_keeps_review_state_when_head_unchanged_and_read_fails_for_human_decided_record() {
    // Same-head failed refresh on the human-decided branch
    // keeps the known approval, like the normal branch.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = "aaa1111".to_string();
    github.review_state = String::new();
    github.review_sha = String::new();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.review_state, "approved");
    assert_eq!(stored.review_sha, "aaa1111");
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
}

#[test]
fn ingest_clears_github_reviews_when_read_reports_none() {
    // A read that happened and found no standing verdict —
    // state `none`, empty list — clears the stored reviews: a
    // dismissed verdict must not linger past the read that saw
    // it dismissed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "approved".to_string();
    github.review_sha = "aaa1111".to_string();
    github.reviews = vec![crate::sources::SourceReview {
        reviewer: "plusky".to_string(),
        state: "approved".to_string(),
        when: None,
        event_id: None,
        commit_id: Some("aaa1111".to_string()),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = "bbb2222".to_string();
    github.review_state = "none".to_string();
    github.review_sha = "bbb2222".to_string();
    github.reviews = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.review_state, "none");
    assert_eq!(stored.review_sha, "bbb2222");
    assert!(stored.reviews.is_empty());
}

#[test]
fn ingest_carries_github_check_state() {
    // A GitHub item carrying a collapsed check state lands it
    // on the record at ingest; the per-check entries ride
    // with the state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "abc1234".to_string();
    github.check_state = "failed".to_string();
    github.check_sha = "abc1234".to_string();
    github.checks = vec![
        crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: "github-actions".to_string(),
            state: "failure".to_string(),
            when: Some("2026-12-16T09:30:00Z".to_string()),
            event_id: Some(6),
        },
        crate::sources::SourceCheck {
            name: "fmt".to_string(),
            app: "github-actions".to_string(),
            state: "pending".to_string(),
            when: None,
            event_id: Some(7),
        },
    ];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.check_state, "failed");
    assert_eq!(stored.check_sha, "abc1234");
    assert_eq!(stored.checks.len(), 2);
    assert_eq!(stored.checks[0].name, "ci");
    assert_eq!(stored.checks[0].app, "github-actions");
    assert_eq!(stored.checks[0].state, "failure");
    assert_eq!(stored.checks[0].event_id, Some(6));
    assert_eq!(stored.checks[1].name, "fmt");
    assert_eq!(stored.checks[1].app, "github-actions");
    assert_eq!(stored.checks[1].state, "pending");
}

#[test]
fn ingest_carries_github_check_app_identity() {
    // Same-name checks from two publishers land as two
    // entries with their apps: the newer success from one
    // app never hides the older failure from the other.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "abc1234".to_string();
    github.check_state = "failed".to_string();
    github.check_sha = "abc1234".to_string();
    github.checks = vec![
        crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: "github-actions".to_string(),
            state: "failure".to_string(),
            when: Some("2026-12-16T09:00:00Z".to_string()),
            event_id: Some(1),
        },
        crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: "other-ci".to_string(),
            state: "success".to_string(),
            when: Some("2026-12-16T09:30:00Z".to_string()),
            event_id: Some(6),
        },
    ];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.check_state, "failed");
    assert_eq!(stored.checks.len(), 2);
    assert_eq!(stored.checks[0].name, "ci");
    assert_eq!(stored.checks[0].app, "github-actions");
    assert_eq!(stored.checks[0].state, "failure");
    assert_eq!(stored.checks[1].name, "ci");
    assert_eq!(stored.checks[1].app, "other-ci");
    assert_eq!(stored.checks[1].state, "success");
}

#[test]
fn ingest_refreshes_github_check_state_without_resetting_classification() {
    // A check-state change on re-poll updates the record in
    // place; the classification the record already carries
    // (tier, action, rule) survives the refresh, like the
    // review-state refresh.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "success".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "success".to_string(),
        when: Some("2026-12-16T09:00:00Z".to_string()),
        event_id: Some(1),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(review.set_classification(
        "default",
        "github:geckonia/freshcrab#12",
        "human",
        "escalate-human",
        Some("needs-human"),
        "1",
    ));
    github.head = "bbb2222".to_string();
    github.check_state = "failed".to_string();
    github.check_sha = "bbb2222".to_string();
    github.checks = vec![
        crate::sources::SourceCheck {
            name: "ci".to_string(),
            app: String::new(),
            state: "failure".to_string(),
            when: Some("2026-12-16T10:00:00Z".to_string()),
            event_id: Some(2),
        },
        crate::sources::SourceCheck {
            name: "clippy".to_string(),
            app: String::new(),
            state: "failure".to_string(),
            when: None,
            event_id: Some(3),
        },
    ];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.check_state, "failed");
    assert_eq!(stored.check_sha, "bbb2222");
    assert_eq!(stored.checks.len(), 2);
    assert_eq!(stored.checks[0].name, "ci");
    assert_eq!(stored.tier, "human");
    assert_eq!(stored.action.as_deref(), Some("escalate-human"));
    assert_eq!(stored.matched_rule.as_deref(), Some("needs-human"));
    assert_eq!(stored.ruleset_version.as_deref(), Some("1"));
}

#[test]
fn ingest_keeps_known_github_check_state_when_read_failed() {
    // A re-poll whose check-runs read failed carries an empty
    // check state: the record keeps its known checks instead
    // of clearing them on a read gap.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "failed".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "failure".to_string(),
        when: None,
        event_id: Some(6),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = String::new();
    github.check_state = String::new();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.check_state, "failed");
    assert_eq!(stored.check_sha, "aaa1111");
    assert_eq!(stored.checks.len(), 1);
}

#[test]
fn ingest_keeps_known_github_check_state_for_human_decided_record_when_read_failed() {
    // The human-decided branch refreshes the check state the
    // same way as the normal branch: a re-poll whose
    // check-runs read failed carries an empty check state,
    // and the decided record keeps its known checks instead
    // of clearing them on a read gap.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "failed".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "failure".to_string(),
        when: None,
        event_id: Some(6),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = String::new();
    github.check_state = String::new();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.check_state, "failed");
    assert_eq!(stored.check_sha, "aaa1111");
    assert_eq!(stored.checks.len(), 1);
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    assert_eq!(stored.status, "terminal");
}

#[test]
fn ingest_clears_github_checks_when_read_reports_none() {
    // A read that happened and found no failing, pending, or
    // passing check — state `none`, empty list — clears the
    // stored checks: a cleared check must not linger past the
    // read that saw it cleared.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "failed".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "failure".to_string(),
        when: None,
        event_id: Some(6),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = "bbb2222".to_string();
    github.check_state = "none".to_string();
    github.check_sha = "bbb2222".to_string();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.check_state, "none");
    assert_eq!(stored.check_sha, "bbb2222");
    assert!(stored.checks.is_empty());
}

#[test]
fn ingest_marks_check_state_stale_when_head_moves_and_read_fails() {
    // The check state follows the same staleness rule as the
    // review state: a head move past the SHA the stored runs
    // were read at, with the refresh read failed, marks the
    // state `stale` — the passing runs belong to the old head,
    // not the current one. The entries stay, and the next
    // successful read re-determines the state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "success".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "success".to_string(),
        when: None,
        event_id: Some(1),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = "bbb2222".to_string();
    github.check_state = String::new();
    github.check_sha = String::new();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.check_state, "stale");
    assert_eq!(stored.check_sha, "aaa1111");
    assert_eq!(stored.checks.len(), 1);
    assert_eq!(stored.checks[0].name, "ci");
}

#[test]
fn ingest_marks_check_state_stale_when_head_moves_and_read_fails_for_human_decided_record() {
    // The human-decided branch marks the check state stale
    // the same way as the normal branch.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "success".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "success".to_string(),
        when: None,
        event_id: Some(1),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = "bbb2222".to_string();
    github.check_state = String::new();
    github.check_sha = String::new();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.check_state, "stale");
    assert_eq!(stored.check_sha, "aaa1111");
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
}

#[test]
fn ingest_keeps_check_state_when_head_unchanged_and_read_fails() {
    // Staleness is about the head moving, not the read
    // failing: the same head with a failed refresh keeps its
    // known check state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "success".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "success".to_string(),
        when: None,
        event_id: Some(1),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    github.head = "aaa1111".to_string();
    github.check_state = String::new();
    github.check_sha = String::new();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.check_state, "success");
    assert_eq!(stored.check_sha, "aaa1111");
    assert_eq!(stored.checks.len(), 1);
}

#[test]
fn ingest_keeps_check_state_when_head_unchanged_and_read_fails_for_human_decided_record() {
    // Same-head failed refresh on the human-decided branch
    // keeps the known check state, like the normal branch.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.check_state = "success".to_string();
    github.check_sha = "aaa1111".to_string();
    github.checks = vec![crate::sources::SourceCheck {
        name: "ci".to_string(),
        app: String::new(),
        state: "success".to_string(),
        when: None,
        event_id: Some(1),
    }];
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = "aaa1111".to_string();
    github.check_state = String::new();
    github.check_sha = String::new();
    github.checks = Vec::new();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "aaa1111");
    assert_eq!(stored.check_state, "success");
    assert_eq!(stored.check_sha, "aaa1111");
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
}

#[test]
fn ingest_refreshes_github_head_for_human_decided_record() {
    // A human decision freezes the triage state, never the
    // server-derived head and review state: a record decided
    // while its head was `aaa1111` still carries its current
    // head when a re-poll finds `bbb2222`.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.head = "aaa1111".to_string();
    github.review_state = "asked_pending".to_string();
    ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert!(
        review
            .record_human_decision("default", "github:geckonia/freshcrab#12", "dismissed",)
            .unwrap()
    );
    github.head = "bbb2222".to_string();
    github.review_state = "approved".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.head, "bbb2222");
    assert_eq!(stored.review_state, "approved");
    assert_eq!(stored.human_decision.as_deref(), Some("dismissed"));
    assert_eq!(stored.status, "terminal");
}

#[test]
fn ingest_preserves_binding_and_classification() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let binding = ReviewBinding {
        source_repository: "home:foo/foo".to_string(),
        source_commit: Some("abc".to_string()),
        target_repository: "devel:foo/foo".to_string(),
        target_commit: Some("def".to_string()),
    };
    let mut record = ReviewRecord::new(
        "obs:1400001",
        "default",
        "obs",
        "title",
        "author",
        Some(binding.clone()),
    );
    record.tier = "routine".to_string();
    review.upsert(record);
    review.save(&live()).unwrap();
    let items = vec![SourceItem {
        handle: obs_handle("api.opensuse.org", 1400001),
        forge: ForgeKind::Obs,
        instance: "default".to_string(),
        instance_url: String::new(),
        title: "new title".to_string(),
        author: "author".to_string(),
        kind: ItemKind::Submission,
        status: "open".to_string(),
        target: "devel:foo/foo".to_string(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    }];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 0);
    assert_eq!(report.updated, 1);
    let stored = review.record("default", "obs:1400001").unwrap();
    assert_eq!(stored.binding, Some(binding));
    assert_eq!(stored.tier, "routine");
    assert_eq!(stored.title, "new title");
}

#[test]
fn ingest_marks_merged_terminal_and_reopens() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut merged = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
    merged.status = "merged".to_string();
    ingest_poll_items(
        &mut review,
        &[merged],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    let stored = review.record("default", "obs:1400001").unwrap();
    assert_eq!(stored.status, "terminal");
    let open = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
    ingest_poll_items(
        &mut review,
        &[open],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    let stored = review.record("default", "obs:1400001").unwrap();
    assert_eq!(stored.status, "open");
}

/// A descriptor as enumeration would carry it for one
/// instance: the form and source variable named, plain or
/// alias scope as given.
fn test_descriptor(
    form: geectl::auth::CredentialForm,
    source_var: &str,
    scope: geectl::auth::CredentialScope,
) -> ResolvedCredential {
    let suffix = match &scope {
        geectl::auth::CredentialScope::Plain => String::new(),
        geectl::auth::CredentialScope::Alias(alias) => {
            format!("_{}", alias.to_ascii_uppercase())
        }
    };
    let username_var = match form {
        geectl::auth::CredentialForm::ObsSignature | geectl::auth::CredentialForm::ObsBasic => {
            Some(format!("GEECTL_OBS_USERNAME{suffix}"))
        }
        _ => None,
    };
    let scope = match &scope {
        geectl::auth::CredentialScope::Plain => serde_json::json!("plain"),
        geectl::auth::CredentialScope::Alias(alias) => {
            serde_json::json!({"alias": alias})
        }
    };
    serde_json::from_value(serde_json::json!({
        "version": 1,
        "effective_scope": scope,
        "winning_form": form.as_str(),
        "source_var": {"name": source_var, "origin": "caller-supplied"},
        "username_var": username_var.map(|name| {
            serde_json::json!({"name": name, "origin": "caller-supplied"})
        }),
        "file_path": null,
        "key_fingerprint": null,
        "key_kind": null,
    }))
    .unwrap()
}

#[test]
fn ingest_poll_items_with_vars_sets_credential_ref() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("ghe.example.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    gitlab.status = "opened".to_string();
    let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
    let labels = HashMap::from([
        (
            (ForgeKind::GitHub, "ghe.example.com".to_string()),
            "ghe.example.com".to_string(),
        ),
        (
            (ForgeKind::GitLab, "gitlab.example.com".to_string()),
            "gitlab.example.com".to_string(),
        ),
        (
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "default".to_string(),
        ),
    ]);
    let urls = HashMap::from([
        (
            (ForgeKind::GitHub, "ghe.example.com".to_string()),
            "ghe.example.com".to_string(),
        ),
        (
            (ForgeKind::GitLab, "gitlab.example.com".to_string()),
            "gitlab.example.com".to_string(),
        ),
        (
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "https://api.opensuse.org".to_string(),
        ),
    ]);
    let descriptors = HashMap::from([(
        (ForgeKind::Obs, "https://api.opensuse.org".to_string()),
        test_descriptor(
            geectl::auth::CredentialForm::ObsBearer,
            "GEECTL_OBS_APIKEY",
            geectl::auth::CredentialScope::Plain,
        ),
    )]);
    let set = [
        "GITHUB_TOKEN_GHE_EXAMPLE_COM",
        "GITLAB_TOKEN_GITLAB_EXAMPLE_COM",
    ];
    let is_set = |name: &str| set.contains(&name);
    let report = ingest_poll_items_with_vars(
        &mut review,
        &[github, gitlab, obs],
        &labels,
        &urls,
        &broad_config(),
        &[],
        &live(),
        &descriptors,
        &is_set,
    )
    .unwrap();
    assert_eq!(report.upserted, 3);
    assert_eq!(
        review
            .record("ghe.example.com", "github:geckonia/freshcrab#12")
            .unwrap()
            .credential_ref,
        "github:ghe.example.com:GITHUB_TOKEN_GHE_EXAMPLE_COM"
    );
    assert_eq!(
        review
            .record("gitlab.example.com", "gitlab:group/project!7")
            .unwrap()
            .credential_ref,
        "gitlab:gitlab.example.com:GITLAB_TOKEN_GITLAB_EXAMPLE_COM"
    );
    assert_eq!(
        review
            .record("default", "obs:1400001")
            .unwrap()
            .credential_ref,
        "obs:default:GEECTL_OBS_APIKEY"
    );
}

#[test]
fn ingest_poll_items_keys_the_descriptor_per_forge_and_url() {
    // Two instances share the alias `default`: a configured
    // OBS `default` whose descriptor names its `_DEFAULT`
    // variables, and a synthesized Gitea default whose
    // descriptor names the plain token. The ingest keys the
    // descriptor per (forge, URL), so each record names
    // the variable its own resolution read — and a second
    // Gitea instance with its own descriptor names its own
    // alias variable, never the first instance's.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
    let gitea = submission(
        gitea_handle("src.opensuse.org", "openSUSE", "foo", 7),
        ForgeKind::Gitea,
    );
    let gitea_other = submission(
        gitea_handle("gitea.example.com", "openSUSE", "foo", 8),
        ForgeKind::Gitea,
    );
    let labels = HashMap::from([
        (
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::Gitea, "src.opensuse.org".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::Gitea, "gitea.example.com".to_string()),
            "default".to_string(),
        ),
    ]);
    let urls = HashMap::from([
        (
            (ForgeKind::Obs, "api.opensuse.org".to_string()),
            "https://api.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Gitea, "src.opensuse.org".to_string()),
            "https://src.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Gitea, "gitea.example.com".to_string()),
            "https://gitea.example.com".to_string(),
        ),
    ]);
    let descriptors = HashMap::from([
        (
            (ForgeKind::Obs, "https://api.opensuse.org".to_string()),
            test_descriptor(
                geectl::auth::CredentialForm::ObsBearer,
                "GEECTL_OBS_APIKEY_DEFAULT",
                geectl::auth::CredentialScope::Alias("default".to_string()),
            ),
        ),
        (
            (ForgeKind::Gitea, "https://src.opensuse.org".to_string()),
            test_descriptor(
                geectl::auth::CredentialForm::GiteaBearer,
                "GEECTL_GITEA_TOKEN",
                geectl::auth::CredentialScope::Plain,
            ),
        ),
        (
            (ForgeKind::Gitea, "https://gitea.example.com".to_string()),
            test_descriptor(
                geectl::auth::CredentialForm::GiteaBearer,
                "GEECTL_GITEA_TOKEN_DEFAULT",
                geectl::auth::CredentialScope::Alias("default".to_string()),
            ),
        ),
    ]);
    let is_set = |_: &str| false;
    let report = ingest_poll_items_with_vars(
        &mut review,
        &[obs, gitea, gitea_other],
        &labels,
        &urls,
        &broad_config(),
        &[],
        &live(),
        &descriptors,
        &is_set,
    )
    .unwrap();
    assert_eq!(report.upserted, 3);
    assert_eq!(
        review
            .record("default", "obs:1400001")
            .unwrap()
            .credential_ref,
        "obs:default:GEECTL_OBS_APIKEY_DEFAULT"
    );
    assert_eq!(
        review
            .record("default", "gitea:openSUSE/foo#7")
            .unwrap()
            .credential_ref,
        "gitea:default:GEECTL_GITEA_TOKEN"
    );
    assert_eq!(
        review
            .record("default", "gitea:openSUSE/foo#8")
            .unwrap()
            .credential_ref,
        "gitea:default:GEECTL_GITEA_TOKEN_DEFAULT"
    );
}

#[test]
fn ingest_poll_items_resolves_shared_alias_label_per_forge() {
    // Both items arrive under the shared alias label
    // `default`; the label map resolves per forge, so each
    // item reads the descriptor of the instance on its own
    // forge.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let obs = submission(obs_handle("default", 1400001), ForgeKind::Obs);
    let gitea = submission(
        gitea_handle("default", "openSUSE", "foo", 7),
        ForgeKind::Gitea,
    );
    let labels = HashMap::from([
        (
            (ForgeKind::Obs, "default".to_string()),
            "default".to_string(),
        ),
        (
            (ForgeKind::Gitea, "default".to_string()),
            "default".to_string(),
        ),
    ]);
    let urls = HashMap::from([
        (
            (ForgeKind::Obs, "default".to_string()),
            "https://api.opensuse.org".to_string(),
        ),
        (
            (ForgeKind::Gitea, "default".to_string()),
            "https://gitea.example.com".to_string(),
        ),
    ]);
    let descriptors = HashMap::from([
        (
            (ForgeKind::Obs, "https://api.opensuse.org".to_string()),
            test_descriptor(
                geectl::auth::CredentialForm::ObsBearer,
                "GEECTL_OBS_APIKEY_DEFAULT",
                geectl::auth::CredentialScope::Alias("default".to_string()),
            ),
        ),
        (
            (ForgeKind::Gitea, "https://gitea.example.com".to_string()),
            test_descriptor(
                geectl::auth::CredentialForm::GiteaBearer,
                "GEECTL_GITEA_TOKEN_DEFAULT",
                geectl::auth::CredentialScope::Alias("default".to_string()),
            ),
        ),
    ]);
    let is_set = |_: &str| false;
    let report = ingest_poll_items_with_vars(
        &mut review,
        &[obs, gitea],
        &labels,
        &urls,
        &broad_config(),
        &[],
        &live(),
        &descriptors,
        &is_set,
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    assert_eq!(
        review
            .record("default", "obs:1400001")
            .unwrap()
            .credential_ref,
        "obs:default:GEECTL_OBS_APIKEY_DEFAULT"
    );
    assert_eq!(
        review
            .record("default", "gitea:openSUSE/foo#7")
            .unwrap()
            .credential_ref,
        "gitea:default:GEECTL_GITEA_TOKEN_DEFAULT"
    );
}

#[test]
fn ingest_poll_items_tells_same_host_instances_apart_by_url() {
    // Two same-forge instances on one host differing only
    // by path: a (forge, host) descriptor map would keep
    // one instance's descriptor for both and name the
    // wrong variable. Keyed by instance URL, each alias
    // label resolves to its own instance's descriptor.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let first = submission(obs_handle("a", 1400001), ForgeKind::Obs);
    let second = submission(obs_handle("b", 1400002), ForgeKind::Obs);
    let labels = HashMap::from([
        ((ForgeKind::Obs, "a".to_string()), "a".to_string()),
        ((ForgeKind::Obs, "b".to_string()), "b".to_string()),
    ]);
    let urls = HashMap::from([
        (
            (ForgeKind::Obs, "a".to_string()),
            "https://forge.example.com/obs-a".to_string(),
        ),
        (
            (ForgeKind::Obs, "b".to_string()),
            "https://forge.example.com/obs-b".to_string(),
        ),
    ]);
    let instance = |alias: &str, url: &str, source_var: &str| Instance {
        alias: alias.to_string(),
        alias_configured: true,
        url: url.to_string(),
        obs_credentials: None,
        gitea_credentials: None,
        obs_descriptor: Some(test_descriptor(
            geectl::auth::CredentialForm::ObsBearer,
            source_var,
            geectl::auth::CredentialScope::Alias(alias.to_string()),
        )),
        gitea_descriptor: None,
        obs_error: None,
        devel_gitea_credentials: None,
        gitea_error: None,
    };
    let descriptors = descriptors_by_forge_url(&[
        instance(
            "a",
            "https://forge.example.com/obs-a",
            "GEECTL_OBS_APIKEY_A",
        ),
        instance(
            "b",
            "https://forge.example.com/obs-b",
            "GEECTL_OBS_APIKEY_B",
        ),
        // A duplicate (forge, URL) keeps the first
        // descriptor, matching `label_to_url` first-wins.
        {
            let mut dup = instance(
                "a",
                "https://forge.example.com/obs-a",
                "GEECTL_OBS_APIKEY_A",
            );
            dup.obs_descriptor = Some(test_descriptor(
                geectl::auth::CredentialForm::ObsBasic,
                "GEECTL_OBS_PASSWORD_A",
                geectl::auth::CredentialScope::Alias("a".to_string()),
            ));
            dup
        },
    ]);
    assert_eq!(descriptors.len(), 2);
    assert_eq!(
        descriptors[&(
            ForgeKind::Obs,
            "https://forge.example.com/obs-a".to_string()
        )]
            .source_var(),
        "GEECTL_OBS_APIKEY_A"
    );
    let is_set = |_: &str| false;
    let report = ingest_poll_items_with_vars(
        &mut review,
        &[first, second],
        &labels,
        &urls,
        &broad_config(),
        &[],
        &live(),
        &descriptors,
        &is_set,
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    assert_eq!(
        review.record("a", "obs:1400001").unwrap().credential_ref,
        "obs:a:GEECTL_OBS_APIKEY_A"
    );
    assert_eq!(
        review.record("b", "obs:1400002").unwrap().credential_ref,
        "obs:b:GEECTL_OBS_APIKEY_B"
    );
}

#[test]
fn ingest_poll_items_with_vars_resolves_shared_host_label_per_forge() {
    // The sharp edge: one URL
    // host serves the OBS API and the Gitea API under different
    // geectl aliases, so both items arrive under the shared
    // host label. A forge-agnostic label map would resolve the
    // label first-wins to one alias for both forges, and the
    // second forge's record would key on the wrong alias. The
    // ingest keys the label map per (forge, label), so each
    // item resolves to the alias on its own forge.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let obs = submission(obs_handle("forge.example.com", 1400001), ForgeKind::Obs);
    let gitea = submission(
        gitea_handle("forge.example.com", "openSUSE", "foo", 7),
        ForgeKind::Gitea,
    );
    let labels = HashMap::from([
        (
            (ForgeKind::Obs, "forge.example.com".to_string()),
            "obs-prod".to_string(),
        ),
        (
            (ForgeKind::Gitea, "forge.example.com".to_string()),
            "gitea-prod".to_string(),
        ),
    ]);
    let urls = HashMap::from([
        (
            (ForgeKind::Obs, "forge.example.com".to_string()),
            "https://forge.example.com".to_string(),
        ),
        (
            (ForgeKind::Gitea, "forge.example.com".to_string()),
            "https://forge.example.com".to_string(),
        ),
    ]);
    let is_set = |_: &str| false;
    let report = ingest_poll_items_with_vars(
        &mut review,
        &[obs, gitea],
        &labels,
        &urls,
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
        &is_set,
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    assert!(review.record("obs-prod", "obs:1400001").is_some());
    assert!(
        review
            .record("gitea-prod", "gitea:openSUSE/foo#7")
            .is_some()
    );
    assert!(review.record("gitea-prod", "obs:1400001").is_none());
    assert!(review.record("obs-prod", "gitea:openSUSE/foo#7").is_none());
}

#[test]
fn ingest_marks_unlisted_github_and_gitlab_terminal_on_a_complete_poll() {
    // A complete poll that does not list a known open record
    // marks it terminal: the polls list open items only, so
    // absence from a complete poll means the ref left the
    // server.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    gitlab.status = "opened".to_string();
    let complete = [
        (ForgeKind::GitHub, "default".to_string()),
        (ForgeKind::GitLab, "default".to_string()),
    ];
    let report = ingest_poll_items(
        &mut review,
        &[github, gitlab],
        &labels(),
        &label_urls(),
        &broad_config(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    assert_eq!(report.marked_terminal, 0);
    // The next complete poll lists neither: both records go
    // terminal.
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &broad_config(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 2);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "terminal"
    );
    assert_eq!(
        review
            .record("default", "gitlab:group/project!7")
            .unwrap()
            .status,
        "terminal"
    );
}

#[test]
fn ingest_sweep_spares_human_and_escalated_and_retires_listed_out_of_scope_gitlab() {
    // Scope/absence retirement never takes a human-decided or
    // escalated record, on any swept forge: removing a repo
    // from the GitHub scope (absence from a complete poll) or
    // narrowing the shared scope (a listed GitLab item ingest
    // now drops) keeps the human surface. An ordinary absent
    // GitHub record and an ordinary listed out-of-scope GitLab
    // record retire — GitLab has no by-id re-check leg, so the
    // listed retirement is what rescopes it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut seed = |reference: &str, backend: &str, human: bool, escalated: bool| {
        let mut record = ReviewRecord::new(reference, "default", backend, "title", "author", None);
        if human {
            record.human_decision = Some("approved".to_string());
        }
        if escalated {
            record.escalation_reason = Some("needs a human".to_string());
        }
        assert!(review.upsert(record));
    };
    seed("github:geckonia/freshcrab#12", "github", false, true);
    seed("github:geckonia/geectl#7", "github", true, false);
    seed("github:geckonia/rpmcrab#3", "github", false, false);
    seed("gitlab:group/absent!9", "gitlab", false, true);
    seed("gitlab:group/ordinary!1", "gitlab", false, false);
    seed("gitlab:group/escalated!2", "gitlab", false, true);
    seed("gitlab:group/decided!3", "gitlab", true, false);
    // The GitLab global poll still lists the three records;
    // the empty package list admits none of them. The GitHub
    // poll lists nothing (the repos left the configured scope).
    let listed = |project: &str, id: u64, iid: u64| {
        let mut item = submission(
            gitlab_handle("gitlab.example.com", id, iid),
            ForgeKind::GitLab,
        );
        item.target = project.to_string();
        item.status = "opened".to_string();
        item
    };
    let complete = [
        (ForgeKind::GitHub, "default".to_string()),
        (ForgeKind::GitLab, "default".to_string()),
    ];
    let report = ingest_poll_items(
        &mut review,
        &[
            listed("group/ordinary", 41, 1),
            listed("group/escalated", 42, 2),
            listed("group/decided", 43, 3),
        ],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.skipped_out_of_scope, 3);
    // Ordinary absent GitHub + ordinary listed GitLab retire;
    // every human-decided/escalated record stays open.
    assert_eq!(report.marked_terminal, 2, "{report:?}");
    for (reference, status) in [
        ("github:geckonia/freshcrab#12", "open"),
        ("github:geckonia/geectl#7", "open"),
        ("github:geckonia/rpmcrab#3", "terminal"),
        ("gitlab:group/absent!9", "open"),
        ("gitlab:group/ordinary!1", "terminal"),
        ("gitlab:group/escalated!2", "open"),
        ("gitlab:group/decided!3", "open"),
    ] {
        assert_eq!(
            review.record("default", reference).unwrap().status,
            status,
            "{reference}"
        );
    }
    // A later complete poll listing nothing retires nothing
    // more: absence alone never takes the protected records.
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 0);
}

#[test]
fn ingest_keeps_bound_gitlab_work_when_scope_narrows() {
    // Bound work is involvement: a pending entry for `foo`
    // admits a listed GitLab `org/foo` MR under the acting
    // scope even when `packages` narrows to empty with broad
    // watching off, so ingest admits and refreshes it instead
    // of retiring it on the scope evidence. An unbound listed
    // MR beside it still retires, and a finished entry binds
    // nothing. A bare `foo` selector admits the bound MR the
    // same way; an exclusion still wins over the binding.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    queue
        .add(
            QueueEntry::new(
                "foo",
                "1",
                "2",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
    let mut finished = QueueEntry::new(
        "bar",
        "1",
        "2",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    finished.status = "done".to_string();
    queue.add(finished, DedupChecks::none(), &live()).unwrap();
    let mut running = QueueEntry::new(
        "baz",
        "1",
        "2",
        "repology",
        &Target::Factory,
        UpdateKind::Routine,
    );
    running.status = "in_progress".to_string();
    queue.add(running, DedupChecks::none(), &live()).unwrap();
    let mut review = ReviewQueue::new(&mut queue);
    for reference in ["gitlab:org/foo!1", "gitlab:org/bar!2", "gitlab:org/baz!3"] {
        assert!(review.upsert(ReviewRecord::new(
            reference, "default", "gitlab", "title", "author", None,
        )));
    }
    let listed = |project: &str, id: u64, iid: u64| {
        let mut item = submission(
            gitlab_handle("gitlab.example.com", id, iid),
            ForgeKind::GitLab,
        );
        item.target = project.to_string();
        item.status = "opened".to_string();
        item
    };
    let complete = [(ForgeKind::GitLab, "default".to_string())];
    let items = [
        listed("org/foo", 41, 1),
        listed("org/bar", 42, 2),
        listed("org/baz", 43, 3),
    ];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.skipped_out_of_scope, 1, "{report:?}");
    assert_eq!(report.marked_terminal, 1, "{report:?}");
    assert_eq!(
        review.record("default", "gitlab:org/foo!1").unwrap().status,
        "open"
    );
    assert_eq!(
        review.record("default", "gitlab:org/bar!2").unwrap().status,
        "terminal"
    );
    // An in-progress entry binds the same way a pending one does.
    assert_eq!(
        review.record("default", "gitlab:org/baz!3").unwrap().status,
        "open"
    );
    // A bare package selector binds the same way.
    let bare = Config {
        packages: vec!["foo".to_string()],
        ..Config::default()
    };
    let report = ingest_poll_items(
        &mut review,
        &[listed("org/foo", 41, 1)],
        &labels(),
        &label_urls(),
        &bare,
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.skipped_out_of_scope, 0, "{report:?}");
    assert_eq!(report.marked_terminal, 0, "{report:?}");
    assert_eq!(
        review.record("default", "gitlab:org/foo!1").unwrap().status,
        "open"
    );
    // An exclusion wins over the binding, as it does in the
    // acting scope: the listed MR retires.
    let excluded = Config {
        exclusions: vec!["foo".to_string()],
        ..Config::default()
    };
    let report = ingest_poll_items(
        &mut review,
        &[listed("org/foo", 41, 1)],
        &labels(),
        &label_urls(),
        &excluded,
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 1, "{report:?}");
    assert_eq!(
        review.record("default", "gitlab:org/foo!1").unwrap().status,
        "terminal"
    );
    // The bound reading is shared across the repository forges:
    // a listed OBS submission targeting the bound package
    // admits under the empty list too.
    let report = ingest_poll_items(
        &mut review,
        &[submission(
            obs_handle("api.opensuse.org", 1400001),
            ForgeKind::Obs,
        )],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.skipped_out_of_scope, 0, "{report:?}");
    assert_eq!(report.upserted, 1, "{report:?}");
}

#[test]
fn retirement_reason_log_phrases_name_the_reason() {
    // A listed record is not "no longer listed": the scope
    // retirement logs its own reason.
    assert_eq!(
        super::cycle::RetirementReason::Absent.log_phrase(),
        "is no longer listed"
    );
    assert_eq!(
        super::cycle::RetirementReason::OutOfScope.log_phrase(),
        "is outside the watch scope"
    );
}

#[test]
fn ingest_sweep_keeps_case_variant_listed_record() {
    // A complete poll listing the record under another
    // case delivered it: the sweep keys on the reference
    // identity, so a listed-but-excluded case variant
    // never retires the stored record.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "Geckonia", "Freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "Geckonia/Freshcrab".to_string();
    let complete = [(ForgeKind::GitHub, "default".to_string())];
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let mut listed = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    listed.target = "geckonia/freshcrab".to_string();
    let config = Config {
        exclusions: vec!["freshcrab".to_string()],
        ..Config::default()
    };
    let report = ingest_poll_items(
        &mut review,
        &[listed],
        &labels(),
        &label_urls(),
        &config,
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 0);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_sweep_skips_incomplete_polls_and_other_forges() {
    // No complete poll for the forge: an absent record stays
    // open. An OBS record stays open too: its arm re-checks
    // through discover(), never through this sweep.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
    let report = ingest_poll_items(
        &mut review,
        &[github, obs],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 0);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
    // A complete GitHub poll sweeps only the GitHub record.
    let complete = [(ForgeKind::GitHub, "default".to_string())];
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &broad_config(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 1);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "terminal"
    );
    assert_eq!(
        review.record("default", "obs:1400001").unwrap().status,
        "open"
    );
}

#[test]
fn ingest_sweep_marks_unlisted_bug_terminal_on_complete_bugwarden_poll() {
    // A resolved bug is never delivered — the poll asks only
    // for open statuses — so the sweep is the leg that retires
    // it: a complete bugwarden poll that did not list the bug
    // marks its record terminal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let report = ingest_poll_items(
        &mut review,
        &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let complete = [(ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string())];
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 1);
    assert_eq!(
        review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap()
            .status,
        "terminal"
    );
}

#[test]
fn ingest_sweep_leaves_bug_open_without_complete_bugwarden_poll() {
    // A truncated or down bugwarden poll is absent from
    // `complete_polls`, so an unlisted bug stays open: the
    // sweep never runs on a poll that could not enumerate
    // identities completely.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let report = ingest_poll_items(
        &mut review,
        &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 0);
    assert_eq!(
        review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_sweep_leaves_listed_but_excluded_bug_open() {
    // The delivered set keys on the polled item before the
    // ingest-side filters: a bug the poll listed but the
    // exclusions skip still counts as delivered, so the sweep
    // leaves its record open.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let report = ingest_poll_items(
        &mut review,
        &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
        &labels(),
        &label_urls(),
        &Config::default(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    let config = load_config_text("exclusions:\n  - foo\n").unwrap();
    let complete = [(ForgeKind::Bugwarden, "bugzilla.opensuse.org".to_string())];
    let report = ingest_poll_items(
        &mut review,
        &[bug(bugzilla_handle("bugzilla.opensuse.org", 1234567))],
        &labels(),
        &label_urls(),
        &config,
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.skipped_out_of_scope, 1);
    assert_eq!(report.marked_terminal, 0);
    assert_eq!(
        review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_sweep_retires_the_old_gitlab_reference_on_rename() {
    // A project rename upserts a second record under the new
    // reference; the complete poll does not list the old one,
    // so the sweep marks it terminal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    gitlab.status = "opened".to_string();
    let complete = [(ForgeKind::GitLab, "default".to_string())];
    let report = ingest_poll_items(
        &mut review,
        &[gitlab],
        &labels(),
        &label_urls(),
        &broad_config(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.marked_terminal, 0);
    let mut renamed = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    renamed.target = "group/renamed/project".to_string();
    renamed.status = "opened".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[renamed],
        &labels(),
        &label_urls(),
        &broad_config(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.marked_terminal, 1);
    assert_eq!(
        review
            .record("default", "gitlab:group/project!7")
            .unwrap()
            .status,
        "terminal"
    );
    assert_eq!(
        review
            .record("default", "gitlab:group/renamed/project!7")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_excluded_item_keeps_its_record_open_on_a_complete_poll() {
    // The poll lists the item and ingest skips it as
    // excluded: the ref is still on the server, so the
    // complete poll must not sweep its record terminal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    let complete = [(ForgeKind::GitHub, "default".to_string())];
    let report = ingest_poll_items(
        &mut review,
        &[github.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.marked_terminal, 0);
    // The target is excluded after the record exists: the
    // next complete poll still lists the item, ingest skips
    // it, and the record stays open.
    let config = load_config_text("exclusions:\n  - freshcrab\n").unwrap();
    let report = ingest_poll_items(
        &mut review,
        &[github],
        &labels(),
        &label_urls(),
        &config,
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 0);
    assert_eq!(report.skipped_out_of_scope, 1);
    assert_eq!(report.marked_terminal, 0);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_false_absence_never_sweeps_a_human_decided_record_and_redelivery_reopens() {
    // A human decision is final: the upsert never re-opens a
    // human-decided record, so the sweep must never mark one
    // terminal on a false absence. An ordinarily swept record
    // re-opens on re-delivery.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let complete = [(ForgeKind::GitHub, "default".to_string())];
    let mut decided = ReviewRecord::new(
        "github:geckonia/freshcrab#12",
        "default",
        "github",
        "title",
        "author",
        None,
    );
    decided.human_decision = Some("approved".to_string());
    assert!(review.upsert(decided));
    let mut listed = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    listed.target = "geckonia/freshcrab".to_string();
    let mut ordinary = submission(
        github_handle("github.com", "geckonia", "geectl", 7),
        ForgeKind::GitHub,
    );
    ordinary.target = "geckonia/geectl".to_string();
    // Both items listed: the decided record refreshes in
    // place (its decision is final) and the ordinary one
    // upserts; neither is swept.
    let report = ingest_poll_items(
        &mut review,
        &[listed.clone(), ordinary.clone()],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.updated, 1);
    assert_eq!(report.marked_terminal, 0);
    // The decided record's item is listed but excluded at
    // ingest: the record stays open.
    let config = load_config_text("exclusions:\n  - freshcrab\n").unwrap();
    // The ordinary record's item is listed too, so the
    // exclusion is the only absence in this ingest.
    let report = ingest_poll_items(
        &mut review,
        &[listed.clone(), ordinary.clone()],
        &labels(),
        &label_urls(),
        &config,
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.skipped_out_of_scope, 1);
    assert_eq!(report.marked_terminal, 0);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
    // Honest absence sweeps the ordinary record, and
    // re-delivery re-opens it. The complete poll omits the
    // decided record too: the sweep must spare it — a human
    // decision is final, and absence from a complete poll
    // never retires it.
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 1);
    assert_eq!(
        review
            .record("default", "github:geckonia/geectl#7")
            .unwrap()
            .status,
        "terminal"
    );
    let decided = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(decided.status, "open");
    assert_eq!(decided.human_decision.as_deref(), Some("approved"));
    let report = ingest_poll_items(
        &mut review,
        &[ordinary],
        &labels(),
        &label_urls(),
        &Config::default(),
        &complete,
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.updated, 1);
    assert_eq!(
        review
            .record("default", "github:geckonia/geectl#7")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_upserts_github_and_gitlab_items_by_handle() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    // The GitLab source carries the forge-native open spelling.
    gitlab.status = "opened".to_string();
    let items = vec![github.clone(), gitlab.clone()];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    assert_eq!(report.updated, 0);
    assert_eq!(report.skipped_unknown, 0);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.backend, "github");
    assert_eq!(stored.status, "open");
    assert!(stored.binding.is_none());
    let stored = review.record("default", "gitlab:group/project!7").unwrap();
    assert_eq!(stored.backend, "gitlab");
    assert_eq!(stored.status, "open");
    assert!(stored.binding.is_none());
    // A second ingest of the same items refreshes in place,
    // never duplicates: the title change lands on the same
    // records.
    github.title = "new title".to_string();
    let items = vec![github, gitlab];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 0);
    assert_eq!(report.updated, 2);
    let stored = review
        .record("default", "github:geckonia/freshcrab#12")
        .unwrap();
    assert_eq!(stored.title, "new title");
}

#[test]
fn ingest_keeps_nested_group_gitlab_merge_request() {
    // A merge request in a nested GitLab group
    // (`group/subgroup/project`) is in scope: the watch
    // predicate matches the project full path, so the item
    // upserts instead of skipping as out of scope.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/subgroup/project".to_string();
    gitlab.status = "opened".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[gitlab],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.skipped_out_of_scope, 0);
    let stored = review
        .record("default", "gitlab:group/subgroup/project!7")
        .unwrap();
    assert_eq!(stored.backend, "gitlab");
    assert_eq!(stored.status, "open");
}

#[test]
fn ingest_marks_closed_github_and_gitlab_terminal() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let mut github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    github.target = "geckonia/freshcrab".to_string();
    github.status = "closed".to_string();
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    gitlab.status = "merged".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[github.clone(), gitlab.clone()],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 2);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "terminal"
    );
    assert_eq!(
        review
            .record("default", "gitlab:group/project!7")
            .unwrap()
            .status,
        "terminal"
    );
    // Re-discovery of the same requests still open re-opens
    // the records in place.
    github.status = "open".to_string();
    gitlab.status = "opened".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[github, gitlab],
        &labels(),
        &label_urls(),
        &broad_config(),
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 0);
    assert_eq!(report.updated, 2);
    assert_eq!(
        review
            .record("default", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
    assert_eq!(
        review
            .record("default", "gitlab:group/project!7")
            .unwrap()
            .status,
        "open"
    );
}

#[test]
fn ingest_key_maps_github_and_gitlab_handles() {
    let labels = labels();
    let github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    assert_eq!(
        ingest_key(&github, &labels),
        Some((
            "default".to_string(),
            "github:geckonia/freshcrab#12".to_string(),
            "github.com".to_string()
        ))
    );
    // The GitLab reference keys on the project path while the
    // handle keys on the numeric project id.
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    assert_eq!(
        ingest_key(&gitlab, &labels),
        Some((
            "default".to_string(),
            "gitlab:group/project!7".to_string(),
            "gitlab.example.com".to_string()
        ))
    );
    // No path maps to no key: path-less requests would collide
    // on one reference.
    gitlab.target = String::new();
    assert_eq!(ingest_key(&gitlab, &labels), None);
    // An unknown label maps to no key.
    let unknown = submission(
        github_handle("unknown.example", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    assert_eq!(ingest_key(&unknown, &labels), None);
}

#[test]
fn ingest_key_maps_bugzilla_handles() {
    let labels = labels();
    let item = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    assert_eq!(
        ingest_key(&item, &labels),
        Some((
            "bugzilla.opensuse.org".to_string(),
            "bugzilla:1234567".to_string(),
            "bugzilla.opensuse.org".to_string()
        ))
    );
    // An unknown label maps to no key.
    let unknown = bug(bugzilla_handle("unknown.example", 1234567));
    assert_eq!(ingest_key(&unknown, &labels), None);
}

#[test]
fn ingest_key_maps_jira_handles() {
    let labels = labels();
    let item = jira_bug(jira_handle("jira", "FACTORY-1"));
    assert_eq!(
        ingest_key(&item, &labels),
        Some((
            "jira".to_string(),
            "jira:FACTORY-1".to_string(),
            "jira".to_string()
        ))
    );
    // An unknown label maps to no key.
    let unknown = jira_bug(jira_handle("unknown.example", "FACTORY-1"));
    assert_eq!(ingest_key(&unknown, &labels), None);
}

#[test]
fn ingest_key_round_trips_every_builder_handle() {
    // Each builder's handle parses back to its own
    // key — the forward and inverse sides share the one
    // `ForgeKind::handle_prefix` table, so they cannot drift.
    let labels = labels();
    let obs = submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs);
    assert_eq!(
        ingest_key(&obs, &labels),
        Some((
            "default".to_string(),
            "obs:1400001".to_string(),
            "api.opensuse.org".to_string()
        ))
    );
    let gitea = submission(
        gitea_handle("src.opensuse.org", "openSUSE", "foo", 7),
        ForgeKind::Gitea,
    );
    assert_eq!(
        ingest_key(&gitea, &labels),
        Some((
            "default".to_string(),
            "gitea:openSUSE/foo#7".to_string(),
            "src.opensuse.org".to_string()
        ))
    );
    let github = submission(
        github_handle("github.com", "geckonia", "freshcrab", 12),
        ForgeKind::GitHub,
    );
    assert_eq!(
        ingest_key(&github, &labels),
        Some((
            "default".to_string(),
            "github:geckonia/freshcrab#12".to_string(),
            "github.com".to_string()
        ))
    );
    let mut gitlab = submission(
        gitlab_handle("gitlab.example.com", 42, 7),
        ForgeKind::GitLab,
    );
    gitlab.target = "group/project".to_string();
    assert_eq!(
        ingest_key(&gitlab, &labels),
        Some((
            "default".to_string(),
            "gitlab:group/project!7".to_string(),
            "gitlab.example.com".to_string()
        ))
    );
    let bugwarden = bug(bugzilla_handle("bugzilla.opensuse.org", 1234567));
    assert_eq!(
        ingest_key(&bugwarden, &labels),
        Some((
            "bugzilla.opensuse.org".to_string(),
            "bugzilla:1234567".to_string(),
            "bugzilla.opensuse.org".to_string()
        ))
    );
    let jira = jira_bug(jira_handle("jira", "FACTORY-1"));
    assert_eq!(
        ingest_key(&jira, &labels),
        Some((
            "jira".to_string(),
            "jira:FACTORY-1".to_string(),
            "jira".to_string()
        ))
    );
}

#[test]
fn reclaim_at_startup_requeues_stale_locks() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path_str = path.to_str().unwrap();
    let mut queue = Queue::open(path_str).unwrap();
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
            &live(),
        )
        .unwrap();
    queue.lock_entry("foo", "worker", 1000, &live()).unwrap();
    {
        let mut review = ReviewQueue::new(&mut queue);
        let mut record =
            ReviewRecord::new("obs:1400001", "default", "obs", "title", "author", None);
        record.lock = Some(crate::queue::ItemLock::new("worker", 1000));
        review.upsert(record);
        // A fresh lock is not reclaimable at the same `now`.
        let mut fresh = ReviewRecord::new("obs:1400002", "default", "obs", "title", "author", None);
        fresh.lock = Some(crate::queue::ItemLock::new("worker", 8200));
        review.upsert(fresh);
        review.save(&live()).unwrap();
    }
    queue.save(&live()).unwrap();
    let summary = reclaim_at_startup(&mut queue, 8200, &live(), &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_requeued, 1);
    assert_eq!(summary.queue_parked, 0);
    assert_eq!(summary.review_requeued, 1);
    assert_eq!(summary.review_parked, 0);
    // The reclaim persisted: reopen and the locks are gone,
    // except the fresh one.
    drop(queue);
    let reopened = Queue::open(path_str).unwrap();
    assert!(reopened.entries()[0].lock.is_none());
    let reviews = reopened.reviews();
    let stale = reviews
        .iter()
        .find(|r| r.reference == "obs:1400001")
        .unwrap();
    assert!(stale.lock.is_none());
    let fresh = reviews
        .iter()
        .find(|r| r.reference == "obs:1400002")
        .unwrap();
    assert!(fresh.lock.is_some());
}

#[test]
fn reclaim_at_startup_flushes_escalations() {
    // A reclaim that escalates a record with an unreconciled
    // action intent queues a notification: the startup reclaim
    // must flush it after the save lands, like every pipeline
    // stage — otherwise the escalation lingers in pending until
    // the next pipeline flush, and a save failure there would
    // discard a notification that already landed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path_str = path.to_str().unwrap();
    let mut queue = Queue::open(path_str).unwrap();
    let (notifier, client) = test_notifier();
    // With the UI base set on the
    // notifier before the reclaim -- as run_daemon now does -- a
    // startup escalation carries the UI link line.
    notifier.set_ui_base_url(Some("https://freshcrab.lab.example".to_string()));
    queue.set_notifier(notifier);
    {
        let mut review = ReviewQueue::new(&mut queue);
        let mut record =
            ReviewRecord::new("obs:1400001", "default", "obs", "title", "author", None);
        record.lock = Some(crate::queue::ItemLock::new("worker", 1000));
        review.upsert(record);
        review.record_action_intent("default", "obs:1400001", "file SR 1401757", &live());
        review.save(&live()).unwrap();
    }
    queue.save(&live()).unwrap();
    let summary = reclaim_at_startup(&mut queue, 8200, &live(), &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.review_parked, 1);
    assert_eq!(summary.review_requeued, 0);
    // The escalation posted (one post per channel) — it did
    // not linger in pending.
    assert_eq!(client.posted().len(), 2);
    assert!(client.posted()[0].1.contains("obs:1400001"));
    assert!(client.posted()[0].1.contains("file SR 1401757"));
    assert!(client.posted()[0].1.contains(
        "https://freshcrab.lab.example/item?kind=review&ref=obs%3A1400001&instance=default"
    ));
}

#[test]
fn reclaim_at_startup_escalates_content_silence() {
    // A lock heartbeating with frozen content escalates at
    // run start, on both stores, and the escalation persists:
    // reopen and the items are escalated, not merely requeued.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let path_str = path.to_str().unwrap();
    let mut queue = Queue::open(path_str).unwrap();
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
            &live(),
        )
        .unwrap();
    queue.set_status("foo", "in_progress", &live()).unwrap();
    queue.lock_entry("foo", "worker", 1000, &live()).unwrap();
    queue
        .heartbeat_entry(
            "foo",
            Some("validate".to_string()),
            crate::queue::HandoffProgress {
                branch_project: Some("home:foo:branches:bar".to_string()),
                gate_stamp_tree: Some("deadbeef".to_string()),
                identity: Default::default(),
                pending_filing: false,
            },
            1000,
            &live(),
        )
        .unwrap();
    // A bare heartbeat at 8200: alive, not advancing.
    queue
        .heartbeat_entry(
            "foo",
            None,
            crate::queue::HandoffProgress::default(),
            8200,
            &live(),
        )
        .unwrap();
    {
        let mut review = ReviewQueue::new(&mut queue);
        let mut record =
            ReviewRecord::new("obs:1400001", "default", "obs", "title", "author", None);
        let mut lock = crate::queue::ItemLock::new("worker", 1000);
        lock.step = Some("follow-up".to_string());
        lock.last_progress_at = "8200".to_string();
        record.lock = Some(lock);
        review.upsert(record);
        review.save(&live()).unwrap();
    }
    queue.save(&live()).unwrap();
    let summary = reclaim_at_startup(&mut queue, 8200, &live(), &|_| {
        crate::config::DEFAULT_CLAIM_WINDOW_SECS
    })
    .unwrap();
    assert_eq!(summary.queue_content_silence, 1);
    assert_eq!(summary.review_content_silence, 1);
    assert_eq!(summary.queue_requeued, 0);
    assert_eq!(summary.review_requeued, 0);
    assert_eq!(summary.queue_parked, 0);
    assert_eq!(summary.review_parked, 0);
    let entry = queue.find("foo").unwrap();
    assert_eq!(entry.status, "escalated");
    assert!(
        entry
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("frozen at step 'validate'")
    );
    // The escalation persisted: reopen and both items are
    // still escalated.
    drop(queue);
    let reopened = Queue::open(path_str).unwrap();
    assert_eq!(reopened.entries()[0].status, "escalated");
    let record = reopened
        .reviews()
        .iter()
        .find(|r| r.reference == "obs:1400001")
        .unwrap();
    assert_eq!(record.status, "escalated");
}

#[test]
fn ingest_skips_out_of_scope_targets() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let config = load_config_text("packages:\n  - devel:foo/foo\n").unwrap();
    let out_of_scope = SourceItem {
        handle: obs_handle("api.opensuse.org", 1400002),
        forge: ForgeKind::Obs,
        instance: "default".to_string(),
        instance_url: String::new(),
        title: "title".to_string(),
        author: "author".to_string(),
        kind: ItemKind::Submission,
        status: "open".to_string(),
        target: "devel:gcc/gcc".to_string(),
        assignees: Vec::new(),
        asked_reviewers: Vec::new(),
        asked_teams: Vec::new(),
        head: String::new(),
        review_state: String::new(),
        reviews: Vec::new(),
        review_sha: String::new(),
        check_state: String::new(),
        checks: Vec::new(),
        check_sha: String::new(),
    };
    let items = vec![
        submission(obs_handle("api.opensuse.org", 1400001), ForgeKind::Obs),
        out_of_scope,
    ];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &config,
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.skipped_out_of_scope, 1);
    assert!(review.record("default", "obs:1400001").is_some());
    assert!(review.record("default", "obs:1400002").is_none());
}

#[test]
fn ingest_admits_listed_jira_issue_and_carries_base_url() {
    // With `packages:` non-empty, a Jira issue in a configured
    // project is in scope (the shared repository check would
    // drop it — a bare key never equals a `project/package`
    // entry), and the ingested record carries the Jira base
    // URL the item brought from its source, so the browse link
    // resolves through the record path, not just the link
    // builder.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let config = load_config_text(
        "packages:\n  - devel:foo/foo\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n",
    )
    .unwrap();
    let mut listed = jira_bug(jira_handle("jira", "FACTORY-1"));
    // The item carries the base URL from the source that
    // polled it; ingest stamps the record from the item,
    // never from the config.
    listed.instance_url = "https://example.atlassian.net".to_string();
    let mut unlisted = jira_bug(jira_handle("jira", "OTHER-1"));
    unlisted.target = "OTHER".to_string();
    let items = vec![listed, unlisted];
    let report = ingest_poll_items(
        &mut review,
        &items,
        &labels(),
        &label_urls(),
        &config,
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.skipped_out_of_scope, 1);
    let record = review
        .record("jira", "jira:FACTORY-1")
        .expect("listed Jira issue ingested");
    assert_eq!(record.instance_url, "https://example.atlassian.net");
    // The polled target is retained for scope judgement.
    assert_eq!(record.ingest_target, "FACTORY");
    assert_eq!(
        crate::notify::NotifyItem::from_record(record)
            .url
            .as_deref(),
        Some("https://example.atlassian.net/browse/FACTORY-1")
    );
    assert!(review.record("jira", "jira:OTHER-1").is_none());
}

#[test]
fn ingest_admits_redmine_task_carries_base_url_and_sweeps_absent() {
    // With `packages:` non-empty, a Redmine task is in scope
    // through the exclusions-only rule (a bare project name
    // never equals a `project/package` entry), an excluded
    // project stays out, and the record carries the base URL
    // so the issue link resolves. A later complete poll that
    // no longer lists the task sweeps it terminal.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    let mut review = ReviewQueue::new(&mut queue);
    let config = load_config_text(
        "packages:\n  - devel:foo/foo\nexclusions:\n  - gcc\nredmine_assignees:\n  - '7'\nredmine_base_url: https://progress.example.org\n",
    )
    .unwrap();
    let listed = redmine_bug(redmine_handle("redmine", 101));
    let mut excluded = redmine_bug(redmine_handle("redmine", 102));
    excluded.target = "gcc".to_string();
    let report = ingest_poll_items(
        &mut review,
        &[listed, excluded],
        &labels(),
        &label_urls(),
        &config,
        &[],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.upserted, 1);
    assert_eq!(report.skipped_out_of_scope, 1);
    let record = review
        .record("redmine", "redmine:101")
        .expect("redmine task ingested");
    assert_eq!(record.backend, "redmine");
    assert_eq!(record.status, "open");
    assert_eq!(record.instance_url, "https://progress.example.org");
    assert_eq!(record.ingest_target, "openSUSE Factory");
    assert_eq!(
        crate::notify::NotifyItem::from_record(record)
            .url
            .as_deref(),
        Some("https://progress.example.org/issues/101")
    );
    assert!(review.record("redmine", "redmine:102").is_none());
    let report = ingest_poll_items(
        &mut review,
        &[],
        &labels(),
        &label_urls(),
        &config,
        &[(ForgeKind::Redmine, "redmine".to_string())],
        &live(),
        &HashMap::new(),
    )
    .unwrap();
    assert_eq!(report.marked_terminal, 1);
    assert_eq!(
        review.record("redmine", "redmine:101").unwrap().status,
        "terminal"
    );
}

#[test]
fn bare_packages_poll_scope_admits_nothing_on_obs_gitea() {
    // A bare package list admits no repository target on
    // the OBS/Gitea arms (discovery searches nothing
    // there), so the registry poll scope must not read as
    // the broad default and global-search.
    let config = load_config_text("packages:\n  - tmux\n  - geectl\n").unwrap();
    let shared = watch_scope(&config);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        let scope = scope_for_forge(&config, &shared, forge);
        assert!(
            scope.admit_none,
            "{forge:?} scope {scope:?} global-searches"
        );
        assert!(!scope.admits_for(forge, "openSUSE/foo"));
    }
    // Swept forges keep listing: their poll is the
    // retirement/retention read.
    for forge in [ForgeKind::GitHub, ForgeKind::GitLab] {
        assert!(!scope_for_forge(&config, &shared, forge).admit_none);
    }
    // The involvement scope (empty list, no opt-in) searches
    // nothing on OBS/Gitea; the explicit broad opt-in still
    // polls broad on every arm.
    let involvement = Config::default();
    let shared = watch_scope(&involvement);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        assert!(scope_for_forge(&involvement, &shared, forge).admit_none);
    }
    let broad = broad_config();
    let shared = watch_scope(&broad);
    assert!(!scope_for_forge(&broad, &shared, ForgeKind::Gitea).admit_none);
}

#[test]
fn gitlab_poll_scope_lists_bound_work_beside_a_qualified_entry() {
    // The GitLab poll is the retirement read and ingest is
    // its filter: the poll must list every target ingest
    // and acting can admit, whatever shape the package list
    // takes. A bare selector beside a qualified OBS entry
    // admits bound GitLab work (`org/foo` with `foo`
    // pending) at ingest and acting, so a poll scope naming
    // only the qualified entry filters that work out and
    // the absence sweep terminalizes a record the acting
    // stage would still process. The same holds for a
    // qualified-only list: listed out-of-scope retirement
    // needs the listed row, not an absence the poll scope
    // manufactured.
    for text in [
        "packages:\n  - foo\n  - devel:bar/bar\n",
        "packages:\n  - devel:bar/bar\n",
        "packages:\n  - group/bar\n",
    ] {
        let config = load_config_text(text).unwrap();
        let shared = watch_scope(&config);
        let scope = scope_for_forge(&config, &shared, ForgeKind::GitLab);
        assert!(!scope.admit_none, "{text}: {scope:?}");
        assert!(
            scope.admits_for(ForgeKind::GitLab, "org/foo"),
            "{text}: GitLab poll scope {scope:?} filters bound work"
        );
        assert!(
            scope.admits_for(ForgeKind::GitLab, "org/unbound"),
            "{text}: GitLab poll scope {scope:?} hides listed retirement evidence"
        );
    }
}

#[test]
fn excluded_packages_poll_scope_admits_nothing_on_obs_gitea() {
    // A qualified list whose every entry is
    // excluded admits no repository target on the
    // OBS/Gitea arms (discovery searches nothing there),
    // so the registry poll must not search either. The
    // exclusion reads the arm identity rule: FOO excludes
    // the Gitea repo, not the OBS project.
    let config = load_config_text("packages:\n  - openSUSE/foo\nexclusions:\n  - FOO\n").unwrap();
    let shared = watch_scope(&config);
    assert!(scope_for_forge(&config, &shared, ForgeKind::Gitea).admit_none);
    assert!(!scope_for_forge(&config, &shared, ForgeKind::Obs).admit_none);
    let config =
        load_config_text("packages:\n  - devel:tools/foo\nexclusions:\n  - foo\n").unwrap();
    let shared = watch_scope(&config);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        assert!(
            scope_for_forge(&config, &shared, forge).admit_none,
            "{forge:?} poll searches an excluded-only scope"
        );
    }
    // Mixed: the excluded entry scopes no search, the
    // admitted sibling still does.
    let config =
        load_config_text("packages:\n  - openSUSE/foo\n  - openSUSE/bar\nexclusions:\n  - foo\n")
            .unwrap();
    let shared = watch_scope(&config);
    let gitea = scope_for_forge(&config, &shared, ForgeKind::Gitea);
    assert!(!gitea.admit_none);
    assert_eq!(gitea.repositories, vec!["openSUSE/bar".to_string()]);
    // Broad opt-in with exclusions still polls broad; the
    // involvement scope with exclusions searches nothing.
    let config = load_config_text("exclusions:\n  - foo\n").unwrap();
    let shared = watch_scope(&config);
    assert!(scope_for_forge(&config, &shared, ForgeKind::Gitea).admit_none);
    let config = load_config_text("watch_all_packages: true\nexclusions:\n  - foo\n").unwrap();
    let shared = watch_scope(&config);
    assert!(!scope_for_forge(&config, &shared, ForgeKind::Gitea).admit_none);
}

#[test]
fn scope_for_forge_admit_nothing_states() {
    // Admit-nothing is one state however it is spelled:
    // every qualified entry excluded, a nested GitLab-only
    // path, or an OBS-only colon entry on the Gitea arm.
    // None of them may read as the broad default and
    // global-search the OBS/Gitea poll; the swept arms keep
    // listing (their poll is the retirement read; a listed
    // out-of-scope GitLab row retires its record, other
    // listed-but-excluded rows never do).
    let excluded = load_config_text(
        "packages:\n  - geckonia/freshcrab\n  - openSUSE:Factory/tmux\nexclusions:\n  - freshcrab\n  - tmux\n",
    )
    .unwrap();
    let shared = watch_scope(&excluded);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        assert!(
            scope_for_forge(&excluded, &shared, forge).admit_none,
            "{forge:?} excluded-only scope global-searches"
        );
    }
    assert!(!scope_for_forge(&excluded, &shared, ForgeKind::GitHub).admit_none);
    assert!(!scope_for_forge(&excluded, &shared, ForgeKind::GitLab).admit_none);

    let nested = load_config_text("packages:\n  - group/sub/project\n").unwrap();
    let shared = watch_scope(&nested);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        assert!(
            scope_for_forge(&nested, &shared, forge).admit_none,
            "{forge:?} nested-only scope global-searches"
        );
    }
    assert!(!scope_for_forge(&nested, &shared, ForgeKind::GitLab).admit_none);

    let obs_only = load_config_text("packages:\n  - openSUSE:Factory/tmux\n").unwrap();
    let shared = watch_scope(&obs_only);
    assert!(scope_for_forge(&obs_only, &shared, ForgeKind::Gitea).admit_none);
    let obs = scope_for_forge(&obs_only, &shared, ForgeKind::Obs);
    assert!(!obs.admit_none);
    assert_eq!(obs.repositories, vec!["openSUSE:Factory/tmux".to_string()]);

    // Mixed: the excluded and nested entries narrow away,
    // the kept OBS entry is the whole OBS scope, and no
    // Gitea entry can admit, so the Gitea arm admits none.
    let mixed = load_config_text(
        "packages:\n  - geckonia/freshcrab\n  - openSUSE:Factory/tmux\n  - group/sub/project\nexclusions:\n  - freshcrab\n",
    )
    .unwrap();
    let shared = watch_scope(&mixed);
    assert!(scope_for_forge(&mixed, &shared, ForgeKind::Gitea).admit_none);
    assert_eq!(
        scope_for_forge(&mixed, &shared, ForgeKind::Obs).repositories,
        vec!["openSUSE:Factory/tmux".to_string()]
    );

    // The involvement scope admits nothing on OBS/Gitea:
    // no global search behind the operator's back.
    let involvement = load_config_text("exclusions:\n  - tmux\n").unwrap();
    let shared = watch_scope(&involvement);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        assert!(scope_for_forge(&involvement, &shared, forge).admit_none);
    }
    // Broad opt-in with exclusions is still broad: the
    // global search is the only way to list what the
    // exclusions then filter at ingest.
    let broad = load_config_text("watch_all_packages: true\nexclusions:\n  - tmux\n").unwrap();
    let shared = watch_scope(&broad);
    for forge in [ForgeKind::Obs, ForgeKind::Gitea] {
        let scope = scope_for_forge(&broad, &shared, forge);
        assert!(!scope.admit_none, "{forge:?} broad scope admits nothing");
        assert!(scope.repositories.is_empty());
    }
}

#[test]
fn watch_scope_keeps_only_qualified_entries() {
    // A bare project name in `packages:` no longer loads: the
    // pre-pass fails it fast, so only the bare name pins
    // the filtered-out side here.
    let config = load_config_text("packages:\n  - foo\n  - devel:foo/foo\n").unwrap();
    let scope = watch_scope(&config);
    assert_eq!(scope.repositories, vec!["devel:foo/foo".to_string()]);
    assert_eq!(scope.limit, None);
    // The broad default names no repositories.
    let scope = watch_scope(&Config::default());
    assert!(scope.repositories.is_empty());
}

#[test]
fn watch_scope_excludes_jira_projects() {
    // A Jira project key has no `/`, so the qualified-entries
    // filter would drop it before the scope is built — and the
    // keys must not be wired into the shared scope: a bare key
    // never equals a `project/package` target, so folding them
    // in would narrow the scope to Jira keys only.
    let config =
        load_config_text("packages:\n  - devel:foo/foo\njira_projects:\n  - FACTORY\n  - OBS42\n")
            .unwrap();
    let scope = watch_scope(&config);
    assert_eq!(scope.repositories, vec!["devel:foo/foo".to_string()]);
    assert!(scope.admits("devel:foo/foo"));
    assert!(!scope.admits("FACTORY"));
    assert!(!scope.admits("OBS42"));
    assert!(!scope.admits("OTHER"));
    // The broad default names no repositories and admits all.
    let scope = watch_scope(&Config::default());
    assert!(scope.repositories.is_empty());
    assert!(scope.admits("FACTORY"));
}

#[test]
fn item_is_open_reads_jira_category_key() {
    // A Jira status name never equals `open`/`opened`, so the
    // predicate reads the category key the poll carries — never
    // the display name.
    let mut item = jira_bug(jira_handle("jira", "FACTORY-1"));
    item.status = "new".to_string();
    assert!(item_is_open(&item));
    item.status = "indeterminate".to_string();
    assert!(item_is_open(&item));
    item.status = "done".to_string();
    assert!(!item_is_open(&item));
    // A display name is not an open spelling, even one that
    // looks open: the key is the only signal.
    item.status = "In Progress".to_string();
    assert!(!item_is_open(&item));
}

#[test]
fn scope_for_forge_mixed_config_keeps_other_forges_broad() {
    // The mixed config that broke the fold: `jira_projects`
    // set, `packages:` empty (the involvement scope). Jira
    // polls only its keys; OBS/Gitea search nothing, and the
    // configured-list forges keep listing.
    let config = load_config_text("jira_projects:\n  - FACTORY\n").unwrap();
    let shared = watch_scope(&config);
    assert!(shared.repositories.is_empty());
    let jira = scope_for_forge(&config, &shared, ForgeKind::Jira);
    assert_eq!(jira.repositories, vec!["FACTORY".to_string()]);
    assert!(jira.admits("FACTORY"));
    assert!(!jira.admits("OTHER"));
    // The poll scope and the ingest admission agree on Jira:
    // both read the one per-forge rule, so a key the poll
    // admits is a key ingest admits, and vice versa.
    assert!(config.admits_target(ForgeKind::Jira, "FACTORY"));
    assert!(!config.admits_target(ForgeKind::Jira, "OTHER"));
    let obs = scope_for_forge(&config, &shared, ForgeKind::Obs);
    assert!(obs.admit_none);
    assert!(!obs.admits("devel:foo/foo"));
    let github = scope_for_forge(&config, &shared, ForgeKind::GitHub);
    assert!(github.admits("owner/repo"));
    let bugwarden = scope_for_forge(&config, &shared, ForgeKind::Bugwarden);
    assert!(bugwarden.admits("product/component"));
    let redmine = scope_for_forge(&config, &shared, ForgeKind::Redmine);
    assert!(redmine.admits("openSUSE Factory"));
}

#[test]
fn scope_for_forge_empty_listed_list_admits_nothing() {
    // A Listed scope with an empty list admits nothing —
    // the poll scope and the ingest admission agree, so an empty
    // jira_projects cannot poll broad while ingest drops.
    let config = Config::default();
    let shared = watch_scope(&config);
    let jira = scope_for_forge(&config, &shared, ForgeKind::Jira);
    assert!(jira.repositories.is_empty());
    assert!(!jira.admits("FACTORY"));
    assert!(!jira.admits("OTHER"));
    assert!(!jira.admits(""));
    assert!(!config.admits_target(ForgeKind::Jira, "FACTORY"));
    assert!(!config.admits_target(ForgeKind::Jira, "OTHER"));
    assert!(!config.admits_target(ForgeKind::Jira, ""));
}

/// Temp queue path for the poll tests, unique per thread.
/// Shares the construction with `queue::tests::tmp_path` (pid +
/// thread id + counter + clock) via `queue::unique_tmp_path`,
/// keeping the `poll-<name>` label.
fn tmp_poll_path(name: &str) -> String {
    crate::queue::unique_tmp_path(&format!("poll-{name}"))
}

#[test]
fn poll_and_ingest_with_tokens_polls_configured_forges() {
    // The tokens are passed in explicitly, so the covered path
    // never depends on ambient environment: with tokens, both
    // forges poll live off the fake and their items ingest.
    let (config, http) = token_poll_fixture();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("tokens-live");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &token_map("github.com", "tok-github"),
        &token_map("gitlab.com", "tok-gitlab"),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 2);
    assert_eq!(summary.skipped_not_configured, 0);
    assert_eq!(summary.items, 2);
    assert_eq!(summary.upserted, 2);
    assert_eq!(summary.marked_terminal, 0);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_keeps_gitlab_record_open_when_a_row_has_no_path() {
    // A GitLab row that lost its references carries no
    // derivable project path, so the ingest cannot key it:
    // its poll reports truncated, the forge never enters the
    // complete set, and the sweep never runs on it — the
    // record the row belongs to stays open.
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("gitlab-no-path");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = live();
    let (config, http) = token_poll_fixture();
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &token_map("github.com", "tok-github"),
        &token_map("gitlab.com", "tok-gitlab"),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.upserted, 2);
    // The second cycle lists the same merge request without
    // its references: the row enters the poll with an empty
    // target and no key.
    let http = FakeHttpClient::new()
        .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
            r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        )
        .with(
            "https://gitlab.com/api/v4/user",
            r#"{"username": "octocat"}"#,
        )
        .with(
            "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
            r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": []}]"#,
        );
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &token_map("github.com", "tok-github"),
        &token_map("gitlab.com", "tok-gitlab"),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 2);
    // The empty-target row is dropped by the poll before
    // counting, so only the GitHub item arrives; the GitLab
    // poll still reports truncated, and the truncation — not
    // the dropped row — is what blocks the sweep.
    assert_eq!(summary.items, 1);
    assert_eq!(summary.truncated_forges, 1);
    assert_eq!(summary.skipped_unknown, 0);
    assert_eq!(summary.skipped_out_of_scope, 0);
    assert_eq!(summary.upserted, 0);
    assert_eq!(summary.updated, 1);
    assert_eq!(summary.marked_terminal, 0);
    let review = ReviewQueue::new(&mut queue);
    assert_eq!(
        review
            .record("gitlab.com", "gitlab:group/project!7")
            .unwrap()
            .status,
        "open"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_ingests_bugs_with_packages_list_configured() {
    // The OBS package list never filters bugs: the core passes
    // the broad scope to bugwarden (the quicksearch is the bug
    // scope), and the ingest applies only the exclusions check
    // on the component name — so a bug ingests even with a
    // packages list configured.
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("bug-packages");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = live();
    let config = load_config_text(
        "forges:\n  - bugwarden\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\npackages:\n  - openSUSE:Factory/somepkg\n",
    )
    .unwrap();
    let http = FakeHttpClient::new().with(
        "https://bugzilla.opensuse.org/rest/bug?quicksearch=product%3AopenSUSE%20Tumbleweed&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=alice%40example.com",
        r#"{"bugs": [{"id": 1234567, "summary": "crash in foo", "status": "CONFIRMED", "creator": "reporter@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
    );
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &HostTokens::new(),
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 1);
    assert_eq!(summary.items, 1);
    assert_eq!(summary.upserted, 1);
    assert_eq!(summary.skipped_out_of_scope, 0);
    let review = ReviewQueue::new(&mut queue);
    let stored = review
        .record("bugzilla.opensuse.org", "bugzilla:1234567")
        .unwrap();
    assert_eq!(stored.backend, "bugwarden");
    assert_eq!(stored.title, "crash in foo");
    assert_eq!(stored.author, "reporter@example.com");
    assert_eq!(stored.status, "open");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_retires_bug_a_complete_bugwarden_poll_no_longer_lists() {
    // End-to-end retirement through the sweep leg: cycle 1
    // delivers the bug, cycle 2 delivers a complete bugwarden
    // poll without it (the bug closed, so the open-statuses
    // poll never lists it) -- the sweep marks its record
    // terminal. The re-check arm is covered through the
    // tested seam instead:
    // discover_folds_in_the_bugwarden_recheck_report.
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = format!(
        "{}/freshcrab-test-poll-bug-retire-{}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id()
    );
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = live();
    let config = load_config_text(
        "forges:\n  - bugwarden\nbugzilla_search: product:openSUSE Tumbleweed\nbugzilla_assignees:\n  - alice@example.com\n",
    )
    .unwrap();
    let url = "https://bugzilla.opensuse.org/rest/bug?quicksearch=product%3AopenSUSE%20Tumbleweed&include_fields=id,summary,status,creator,assigned_to,product,component&bug_status=UNCONFIRMED,CONFIRMED,IN_PROGRESS,REOPENED&limit=101&assigned_to=alice%40example.com";
    let http = FakeHttpClient::new().with(
        url,
        r#"{"bugs": [{"id": 1234567, "summary": "crash in foo", "status": "CONFIRMED", "creator": "reporter@example.com", "assigned_to": "alice@example.com", "product": "openSUSE Tumbleweed", "component": "foo"}]}"#,
    );
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &HostTokens::new(),
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.upserted, 1);
    assert_eq!(summary.marked_terminal, 0);
    // Cycle 2: the bug closed, so the complete poll no longer lists it.
    let http = FakeHttpClient::new().with(url, r#"{"bugs": []}"#);
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &HostTokens::new(),
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.marked_terminal, 1);
    let review = ReviewQueue::new(&mut queue);
    assert_eq!(
        review
            .record("bugzilla.opensuse.org", "bugzilla:1234567")
            .unwrap()
            .status,
        "terminal"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_with_tokens_skips_unconfigured_forges() {
    // Without tokens both forges read unconfigured and poll
    // nothing.
    let (config, http) = token_poll_fixture();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("tokens-inert");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &HostTokens::new(),
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 0);
    assert_eq!(summary.skipped_not_configured, 2);
    assert_eq!(summary.items, 0);
    assert_eq!(summary.upserted, 0);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

/// The Jira search URL the configured source requests, from the
/// one shared JQL definition: a wiring that rebuilt the shape
/// would request a different URL and fail here.
fn jira_search_url() -> String {
    "https://example.atlassian.net/rest/api/3/search/jql?jql=%28issuetype%20%3D%20Bug%29%20AND%20project%20IN%20%28FACTORY%29%20AND%20statusCategory%20%21%3D%20Done%20AND%20assignee%20IN%20%28%22557058%3Af14b7e17-b5c0-4a14-bbae-37296b8c50a0%22%29&fields=key,summary,status,assignee,reporter,project,issuetype&maxResults=100"
        .to_string()
}

/// One Jira issue in the search answer, in the shape the poll
/// maps: the key, an open status, the configured assignee and
/// project.
fn jira_search_body() -> String {
    r#"{"issues": [{"key": "FACTORY-1", "fields": {"summary": "summary of FACTORY-1", "status": {"name": "Open", "statusCategory": {"key": "new"}}, "assignee": {"accountId": "557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0", "displayName": "Ann Assignee"}, "reporter": {"accountId": "reporter-id", "displayName": "Rex Porter"}, "project": {"key": "FACTORY"}, "issuetype": {"name": "Bug"}}}], "isLast": true}"#.to_string()
}

/// The configured Jira selection, as a config text: the base
/// fragment, the assignee accountIds, the project keys, and the
/// instance base URL.
fn jira_config_text() -> &'static str {
    "forges:\n  - jira\njira_search: issuetype = Bug\njira_assignees:\n  - 557058:f14b7e17-b5c0-4a14-bbae-37296b8c50a0\njira_projects:\n  - FACTORY\njira_base_url: https://example.atlassian.net\n"
}

/// The (`JIRA_USER`, `JIRA_TOKEN`) pair the wiring passes
/// through to the source.
fn jira_test_credentials() -> Option<(String, String)> {
    Some(("jira@example.com".to_string(), "api-token".to_string()))
}

#[test]
fn jira_credentials_from_needs_the_full_pair() {
    // A half-configured pair reads as no credential: only the
    // full (`JIRA_USER`, `JIRA_TOKEN`) pair authenticates, so
    // a source with one half missing reports NotConfigured
    // instead of polling with a missing half.
    assert_eq!(
        crate::sources::jira::jira_credentials_from(
            Some("jira@example.com".to_string()),
            Some("api-token".to_string())
        ),
        Some(("jira@example.com".to_string(), "api-token".to_string()))
    );
    assert_eq!(
        crate::sources::jira::jira_credentials_from(Some("jira@example.com".to_string()), None),
        None
    );
    assert_eq!(
        crate::sources::jira::jira_credentials_from(None, Some("api-token".to_string())),
        None
    );
    assert_eq!(
        crate::sources::jira::jira_credentials_from(None, None),
        None
    );
}

#[test]
fn poll_and_ingest_with_tokens_polls_jira_when_configured() {
    // The credentials pass through to the source: the poll
    // reads through Basic auth (never a plain GET) off the
    // fake, and the Jira arm polls live. The item is ingested:
    // its target is the project key, which names no package,
    // so the ingest scope gate admits it on the Jira arm
    // (a configured `jira_projects` key), not the shared
    // repository check — and the record carries the Jira base
    // URL, so its browse link resolves.
    let config = load_config_text(jira_config_text()).unwrap();
    let http = FakeHttpClient::new().with(&jira_search_url(), &jira_search_body());
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("jira-live");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = live();
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &HostTokens::new(),
        &HostTokens::new(),
        jira_test_credentials(),
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 1);
    assert_eq!(summary.items, 1);
    assert_eq!(summary.skipped_out_of_scope, 0);
    assert_eq!(summary.upserted, 1);
    assert!(http.gets().is_empty());
    assert_eq!(http.authed_gets(), vec![jira_search_url()]);
    let review = ReviewQueue::new(&mut queue);
    let record = review
        .record("jira", "jira:FACTORY-1")
        .expect("polled Jira issue ingested");
    assert_eq!(record.instance_url, "https://example.atlassian.net");
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_with_tokens_jira_without_credentials_is_inert() {
    // Without the credential the Jira arm registers inert:
    // nothing is polled, and the poll report names the gap.
    let config = load_config_text(jira_config_text()).unwrap();
    let http = FakeHttpClient::new();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("jira-inert");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = live();
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &HostTokens::new(),
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 0);
    assert_eq!(summary.skipped_not_configured, 1);
    assert_eq!(summary.items, 0);
    assert!(http.authed_gets().is_empty());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn auth_breaker_trip_latches_the_shared_broker_state() {
    // The breaker latch is daemon-shared for brokers: a trip
    // latches the shared state every running broker
    // checks before presenting, a clear releases it, and
    // a restored trip latches on sharing.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    assert!(!state.auth_latched());
    breaker.trip(1000, FP, "rejected".to_string());
    assert!(state.auth_latched());
    let snapshot = breaker.latch_snapshot();
    assert!(breaker.clear_proved(snapshot));
    assert!(!state.auth_latched());
    breaker.trip(2000, FP, "rejected".to_string());
    let restored_state = Arc::new(crate::worker_broker::BrokerState::default());
    breaker.set_broker_state(restored_state.clone());
    assert!(restored_state.auth_latched());
}

#[test]
fn dry_drain_hold_save_failure_holds_flip_until_saved() {
    // The hold must persist before the dry gate turns:
    // a failed save holds the flip, the retry saves even
    // though the drain then counts zero newly held, and
    // only then may the flip proceed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let store = dir.path().join("queue.json");
    let path = store.to_str().unwrap();
    let live = DryRun::new(false);
    let mut queue = Queue::open(path).unwrap();
    let mut entry = crate::queue::QueueEntry::new(
        "foo",
        "1.9",
        "2.0",
        "repology",
        &crate::target::Target::Factory,
        crate::queue::UpdateKind::Routine,
    );
    entry.pending_filing = Some(crate::queue::PendingFiling {
        kind: "submit".to_string(),
        source_project: "home:alice:branches:devel:languages:python".to_string(),
        source_packages: vec!["foo".to_string()],
        target_project: "devel:languages:python".to_string(),
        target_releaseproject: None,
        description: "Update foo to 2.0".to_string(),
        changes_entry: String::new(),
        cves: Vec::new(),
        tree: "a".repeat(64),
        identity: Default::default(),
        gitea_owner: None,
        gitea_repo: None,
        gitea_head: None,
        gitea_base: None,
        gitea_title: None,
        retry_after: None,
        validator_refusal_rule: None,
        validator_refusal_count: 0,
    });
    queue
        .add(entry, crate::queue::DedupChecks::none(), &live)
        .unwrap();
    queue.save(&live).unwrap();
    // Break the store: the save cannot land.
    std::fs::remove_file(&store).unwrap();
    std::fs::create_dir(&store).unwrap();
    assert!(
        !persist_dry_drain_hold(&mut queue, &live, None, false),
        "flip proceeded on an unsaved hold"
    );
    assert!(queue.find("foo").unwrap().testing, "hold stands in memory");
    assert!(
        !persist_dry_drain_hold(&mut queue, &live, None, true),
        "retry proceeded while the store still fails"
    );
    std::fs::remove_dir(&store).unwrap();
    assert!(
        persist_dry_drain_hold(&mut queue, &live, None, true),
        "retry did not save the standing hold"
    );
    let saved = std::fs::read_to_string(&store).unwrap();
    assert!(saved.contains("\"testing\": true"), "{saved}");
}

#[test]
fn cycle_clamp_publishes_restriction_before_drain_hold_save() {
    // The daemon clamps the boundary at cycle start, then
    // filing-alias lookup and drain-hold persistence run
    // before the cycle gate reset: the restriction must
    // bind running brokers from the clamp, through a
    // paused/failed drain-hold save, and survive the
    // reset storing a stale live cycle gate.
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
    let mut current = live.clone();
    let reloaded = Config {
        dry_run: true,
        ..live.clone()
    };
    assert!(clamp_cycle_config(
        &boundary,
        &state,
        &mut current,
        boundary.releaser_switch_generation(),
        Ok(reloaded)
    ));
    assert!(current.dry_run);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    // The drain-hold save cannot land (store is a
    // directory): the flip holds, and the broker gate
    // stays restricted while it retries.
    let dir = crate::test_support::test_tempdir().unwrap();
    let store = dir.path().join("queue.json");
    let mut queue = Queue::open(store.to_str().unwrap()).unwrap();
    queue.save(&DryRun::new(false)).unwrap();
    std::fs::remove_file(&store).unwrap();
    std::fs::create_dir(&store).unwrap();
    assert!(!persist_dry_drain_hold(
        &mut queue,
        &DryRun::new(false),
        None,
        true
    ));
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    state.set_gate(crate::live_gate::LiveGate::Live);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
    // A failed reload enforces the ratcheted boundary on
    // the last good config and publishes it the same way.
    let dry_boundary = SharedModeBoundary::new(
        &Config {
            dry_run: true,
            ..live.clone()
        },
        None,
        None,
    );
    let state = Arc::new(crate::worker_broker::BrokerState::new(
        crate::live_gate::LiveGate::Live,
    ));
    let mut current = live;
    assert!(!clamp_cycle_config(
        &dry_boundary,
        &state,
        &mut current,
        dry_boundary.releaser_switch_generation(),
        Err(crate::config::ConfigError("broken".into()))
    ));
    assert!(current.dry_run);
    assert_eq!(state.gate(), crate::live_gate::LiveGate::DryRun);
}

#[test]
fn repology_prefetch_attempt_gate_success_failure_panic() {
    // The prefetch gate is the shared mode boundary,
    // checked before every attempt including the first:
    // dry over live and kill pause with no download, dry
    // over shadow downloads into the shadow, a flip an
    // API reload ratchets binds the next attempt without
    // a daemon cycle publishing it, and failure/panic
    // back off longer than the success recheck.
    use crate::collectors::repology::dump_for_state_dir;
    use crate::collectors::repology_dump::{
        DUMP_BASE_URL, DUMP_LATEST_FILE, PREFETCH_FAILURE_BACKOFF, PREFETCH_RECHECK_INTERVAL,
    };
    let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
    let body = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
    let dump_url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
    let boundary = |dry_run: bool, kill_switch: bool| {
        SharedModeBoundary::new(
            &Config {
                dry_run,
                kill_switch,
                report_only: false,
                testing: false,
                ..Config::default()
            },
            None,
            None,
        )
    };
    // Dry over live pauses the first attempt: no
    // download into the live namespace.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = FakeHttpClient::new().with_bytes(&dump_url, 200, body.clone());
    let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
    let (attempt, sleep) = repology_prefetch_attempt(
        &dump.prefetch_handle(),
        &http,
        &boundary(true, false),
        false,
    );
    assert_eq!(attempt, PrefetchAttempt::Paused);
    assert_eq!(sleep, PREFETCH_RECHECK_INTERVAL);
    assert_eq!(http.gets().len(), 0);
    assert!(!dir.path().join("repology-dump.sql.zst").exists());
    // Live over live succeeds and rechecks; the second
    // attempt reads the warmed map with no new download.
    let live_boundary = boundary(false, false);
    let (attempt, sleep) =
        repology_prefetch_attempt(&dump.prefetch_handle(), &http, &live_boundary, false);
    assert_eq!(attempt, PrefetchAttempt::Succeeded);
    assert_eq!(sleep, PREFETCH_RECHECK_INTERVAL);
    assert_eq!(dump.lookup("tmux").unwrap().unwrap().version, "3.8a");
    let (attempt, _) =
        repology_prefetch_attempt(&dump.prefetch_handle(), &http, &live_boundary, false);
    assert_eq!(attempt, PrefetchAttempt::Succeeded);
    assert_eq!(http.gets().len(), 1);
    // An API-side reload ratcheting dry binds the next
    // attempt at once, with no cycle gate publish.
    let api_boundary = live_boundary.clone();
    let mut reloaded = Config {
        dry_run: true,
        report_only: false,
        kill_switch: false,
        testing: false,
        ..Config::default()
    };
    api_boundary.clamp_reload(api_boundary.releaser_switch_generation(), &mut reloaded);
    let (attempt, _) =
        repology_prefetch_attempt(&dump.prefetch_handle(), &http, &live_boundary, false);
    assert_eq!(attempt, PrefetchAttempt::Paused);
    assert_eq!(http.gets().len(), 1);
    // Dry over shadow downloads into the shadow only;
    // the kill switch pauses even there.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = FakeHttpClient::new().with_bytes(&dump_url, 200, body.clone());
    let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), true);
    let (attempt, _) =
        repology_prefetch_attempt(&dump.prefetch_handle(), &http, &boundary(true, true), true);
    assert_eq!(attempt, PrefetchAttempt::Paused);
    assert_eq!(http.gets().len(), 0);
    let (attempt, _) =
        repology_prefetch_attempt(&dump.prefetch_handle(), &http, &boundary(true, false), true);
    assert_eq!(attempt, PrefetchAttempt::Succeeded);
    assert!(
        dir.path()
            .join("repology.dry-run")
            .join("repology-dump.sql.zst")
            .exists()
    );
    assert!(!dir.path().join("repology-dump.sql.zst").exists());
    // A failed attempt backs off longer than a recheck.
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = FakeHttpClient::new();
    let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
    let (attempt, sleep) = repology_prefetch_attempt(
        &dump.prefetch_handle(),
        &http,
        &boundary(false, false),
        false,
    );
    assert_eq!(attempt, PrefetchAttempt::Failed);
    assert_eq!(sleep, PREFETCH_FAILURE_BACKOFF);
    // A panicking attempt is caught and backs off the
    // same way; the thread loop survives it.
    struct PanicHttp;
    impl crate::http::HttpClient for PanicHttp {
        fn get(&self, _url: &str) -> Result<String, crate::http::HttpError> {
            panic!("boom")
        }
        fn post(
            &self,
            _url: &str,
            _body: &str,
            _auth: Option<(&str, &str)>,
        ) -> Result<String, crate::http::HttpError> {
            panic!("boom")
        }
        fn get_stream(
            &self,
            _url: &str,
            _range_from: Option<u64>,
        ) -> Result<crate::http::StreamedGet, crate::http::HttpError> {
            panic!("boom")
        }
    }
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = FakeHttpClient::new();
    let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
    let (attempt, sleep) = repology_prefetch_attempt(
        &dump.prefetch_handle(),
        &PanicHttp,
        &boundary(false, false),
        false,
    );
    assert_eq!(attempt, PrefetchAttempt::Failed);
    assert_eq!(sleep, PREFETCH_FAILURE_BACKOFF);
}

#[test]
fn repology_prefetch_spawn_failure_leaves_lookups_deferred() {
    // A spawn failure is reported, not fatal: the daemon
    // runs with Repology deferred and never downloads
    // in-cycle.
    use crate::collectors::repology::dump_for_state_dir;
    let dir = crate::test_support::test_tempdir().unwrap();
    let http = FakeHttpClient::new();
    let dump = dump_for_state_dir(&http, dir.path().to_path_buf(), false);
    let boundary = SharedModeBoundary::new(
        &Config {
            dry_run: false,
            kill_switch: false,
            report_only: false,
            testing: false,
            ..Config::default()
        },
        None,
        None,
    );
    let spawned =
        spawn_repology_dump_prefetch_with(dump.prefetch_handle(), boundary, false, |_run| {
            Err(std::io::Error::other("no threads"))
        });
    assert!(!spawned);
    let err = dump.lookup("tmux").unwrap_err();
    assert!(err.to_string().contains("deferred"), "{err}");
    assert_eq!(http.gets().len(), 0);
}

#[test]
fn broker_auth_latch_trips_the_breaker_on_sync() {
    // A broker thread latching the shared state stops
    // daemon stages at the next sync point; a tripped
    // breaker's probe stands, and clearing releases both.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    state.trip_auth_latch();
    breaker.sync_broker_auth_latch(
        &state,
        1000,
        FP,
        crate::worker_broker::GenerationStamp::UNPUBLISHED,
    );
    assert!(breaker.is_tripped());
    assert!(breaker.blocks(1000, FP).is_some());
    let snapshot = breaker.latch_snapshot();
    assert!(breaker.clear_proved(snapshot));
    assert!(!state.auth_latched());
    assert!(!breaker.is_tripped());
}

#[test]
fn broker_auth_latch_rotation_before_sync_keeps_the_probe() {
    // The broker rejected the old credential; the
    // credential rotated before the next cycle. The
    // cycle publishes the rotated generation before its
    // sync, releasing the latch bound to the rejected
    // generation instead of tripping the breaker on the
    // new fingerprint and blocking its probe.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    state.set_credential_generation(FP, None);
    state.trip_auth_latch();
    assert!(state.auth_latched());
    let stamp = state.set_credential_generation(FP_OTHER, None);
    breaker.sync_broker_auth_latch(&state, 1000, FP_OTHER, stamp);
    assert!(!breaker.is_tripped(), "rotated credential charged");
    assert!(breaker.blocks(1000, FP_OTHER).is_none());
    assert!(!state.auth_latched(), "stale latch stands");
    // The same generation still trips on sync.
    state.trip_auth_latch();
    breaker.sync_broker_auth_latch(&state, 1000, FP_OTHER, stamp);
    assert!(breaker.is_tripped());
    assert!(breaker.blocks(1000, FP_OTHER).is_some());
    // A rotation after the trip permits the probe and
    // the latch no longer refuses the new generation.
    state.set_credential_generation(FP, None);
    assert!(!state.auth_latched());
    assert!(breaker.blocks(1000, FP).is_none());
}

#[test]
fn broker_auth_latch_current_rejection_replaces_stale_trip() {
    // The breaker tripped on A, the credential rotated to
    // B, and B was rejected before the sync: the stale A
    // trip must not swallow B's rejection — `blocks` for B
    // reads the stored fingerprint, so an A trip left
    // standing would present the refused B again.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    state.set_credential_generation(FP, None);
    breaker.trip(1000, FP, "obs rejected".to_string());
    let stamp = state.set_credential_generation(FP_OTHER, None);
    state.trip_auth_latch();
    breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
    assert_eq!(breaker.tripped_fingerprint(), Some(FP_OTHER));
    assert!(
        breaker.blocks(2000, FP_OTHER).is_some(),
        "current-generation rejection ignored behind a stale trip"
    );
}

#[test]
fn broker_auth_latch_late_stale_rejection_keeps_current_latch() {
    // A late rejection bound to the rotated-away
    // generation arrives after the current generation's
    // rejection latched: it must not erase the current
    // refusal, or the sync releases the stale latch and
    // the refused credential is presented again.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    let stamp = state.set_credential_generation(FP_OTHER, None);
    state.trip_auth_latch_for(Some(FP_OTHER));
    state.trip_auth_latch_for(Some(FP));
    assert!(state.auth_latched(), "current latch erased by a stale one");
    breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
    assert!(
        breaker.blocks(2000, FP_OTHER).is_some(),
        "current-generation rejection erased by a late stale rejection"
    );
}

#[test]
fn broker_auth_latch_sync_does_not_refresh_unchanged_trip() {
    // Re-syncing the same rejection must not re-arm the
    // probe interval: the trip stands from its first
    // sync, so the probe still opens one interval after
    // it, not one interval after the latest sync.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    let stamp = state.set_credential_generation(FP, None);
    state.trip_auth_latch();
    breaker.sync_broker_auth_latch(&state, 1000, FP, stamp);
    breaker.sync_broker_auth_latch(&state, 1000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP, stamp);
    assert!(
        breaker
            .blocks(1000 + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none(),
        "unchanged trip refreshed by a later sync"
    );
}

#[test]
fn broker_auth_latch_sync_binds_the_supplied_state() {
    // The sync reads the latch from the supplied state, so
    // the trip it causes must judge that same state's
    // epoch: a breaker never bound to the state (the test
    // cycle wrapper's fresh state) must not treat the same
    // rejection as new on every sync and refresh the probe
    // interval each time.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    let stamp = state.set_credential_generation(FP, None);
    state.trip_auth_latch();
    breaker.sync_broker_auth_latch(&state, 1000, FP, stamp);
    breaker.sync_broker_auth_latch(&state, 1000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP, stamp);
    assert!(
        breaker
            .blocks(1000 + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none(),
        "same rejection retripped on the second sync"
    );
    // The supplied state is the bound state: the probe
    // snapshot and clear judge its latch.
    let snapshot = breaker.latch_snapshot();
    assert!(snapshot.is_some(), "sync left the state unbound");
    assert!(breaker.clear_proved(snapshot));
    assert!(!state.auth_latched());
}

#[test]
fn broker_auth_latch_sync_to_other_state_judges_its_standing_rejection() {
    // Binding the supplied state must not mirror the
    // tripped fingerprint over a rejection already
    // standing there: that rejection is new evidence and
    // re-arms the probe interval, even on the fingerprint
    // the breaker already tripped on.
    let bound = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(bound.clone());
    breaker.trip(1000, FP, "rejected".to_string());
    let supplied = Arc::new(crate::worker_broker::BrokerState::default());
    let stamp = supplied.set_credential_generation(FP, None);
    supplied.trip_auth_latch();
    let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
    breaker.sync_broker_auth_latch(&supplied, probe_at, FP, stamp);
    assert!(
        breaker.blocks(probe_at, FP).is_some(),
        "fresh rejection on the supplied state swallowed by the bind mirror"
    );
    // The same rejection synced again does not refresh.
    breaker.sync_broker_auth_latch(
        &supplied,
        probe_at + AUTH_BREAKER_PROBE_SECONDS - 1,
        FP,
        stamp,
    );
    assert!(
        breaker
            .blocks(probe_at + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none(),
        "unchanged rejection refreshed by a later sync"
    );
}

#[test]
fn broker_auth_latch_sync_never_downgrades_an_unknown_latch() {
    // An unknown-generation latch on the supplied state
    // fails closed against every generation: neither the
    // bind nor the sync trip may rebind it to the current
    // fingerprint, or a rotation would release it.
    let supplied = Arc::new(crate::worker_broker::BrokerState::default());
    let stamp = supplied.set_credential_generation(FP, None);
    supplied.trip_auth_latch_for(None);
    let mut breaker = AuthBreaker::default();
    breaker.trip(1000, FP, "rejected".to_string());
    breaker.sync_broker_auth_latch(&supplied, 1000, FP, stamp);
    assert!(supplied.auth_latched());
    supplied.set_credential_generation(FP_OTHER, None);
    assert!(
        supplied.auth_latched(),
        "unknown latch downgraded to the old fingerprint and released by rotation"
    );
    breaker.sync_broker_auth_latch(&supplied, 2000, FP_OTHER, stamp);
    assert!(
        breaker.blocks(2000, FP_OTHER).is_some(),
        "unknown latch did not trip the breaker on the rotated credential"
    );
}

#[test]
fn broker_auth_latch_mirror_after_rotation_is_epoch_stable() {
    // The breaker tripped on FP and the credential
    // rotated: syncing the rotated fingerprint releases
    // the FP latch and must not mirror FP back on every
    // sync (stale-release, re-mirror, epoch churn). The
    // epoch stands across unchanged syncs, and rotating
    // back mirrors FP without refreshing the trip.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    state.set_credential_generation(FP, None);
    breaker.trip(1000, FP, "rejected".to_string());
    let stamp = state.set_credential_generation(FP_OTHER, None);
    breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
    assert!(!state.auth_latched());
    assert!(breaker.blocks(2000, FP_OTHER).is_none());
    let snapshot = state.auth_latch_snapshot();
    breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
    breaker.sync_broker_auth_latch(&state, 2000, FP_OTHER, stamp);
    assert_eq!(
        state.auth_latch_snapshot(),
        snapshot,
        "unchanged syncs churned the latch epoch"
    );
    // Rotating back mirrors the tripped fingerprint at
    // that sync; the probe interval is not refreshed.
    let stamp = state.set_credential_generation(FP, None);
    let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
    breaker.sync_broker_auth_latch(&state, probe_at, FP, stamp);
    assert!(state.auth_latched(), "rotated-back credential not latched");
    assert!(
        breaker.blocks(probe_at, FP).is_none(),
        "mirror refreshed the trip"
    );
}

#[test]
fn broker_auth_latch_mirror_over_stale_latch_does_not_refresh() {
    // The breaker tripped on FP; a stale latch bound to
    // the rotated-away generation stands in the state.
    // Syncing FP mirrors the trip over the stale latch:
    // the final latch refuses FP, and the mirror is the
    // breaker's own trip, so the probe interval is not
    // refreshed.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let stamp = state.set_credential_generation(FP, None);
    state.trip_auth_latch_for(Some(FP_OTHER));
    let mut breaker = AuthBreaker::default();
    breaker.trip(1000, FP, "rejected".to_string());
    let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
    breaker.sync_broker_auth_latch(&state, probe_at, FP, stamp);
    assert!(state.auth_latched(), "mirrored rejection not latched");
    assert!(
        breaker.blocks(probe_at, FP).is_none(),
        "mirror over a stale latch refreshed the trip"
    );
    // The mirrored epoch reads as seen on the next sync.
    breaker.sync_broker_auth_latch(&state, probe_at + AUTH_BREAKER_PROBE_SECONDS - 1, FP, stamp);
    assert!(
        breaker
            .blocks(probe_at + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none(),
        "mirrored rejection re-tripped on the next sync"
    );
}

#[test]
fn broker_auth_latch_snapshot_from_other_state_clears_nothing() {
    // A snapshot carries its state's identity: syncing a
    // different state whose fresh rejection lands at a
    // coincident epoch must not let the old snapshot
    // clear it.
    let state_a = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state_a.clone());
    state_a.set_credential_generation(FP, None);
    breaker.trip(1000, FP, "rejected".to_string());
    let snapshot = breaker.latch_snapshot();
    let state_b = Arc::new(crate::worker_broker::BrokerState::default());
    let stamp = state_b.set_credential_generation(FP, None);
    state_b.trip_auth_latch();
    breaker.sync_broker_auth_latch(&state_b, 1000 + AUTH_BREAKER_PROBE_SECONDS, FP, stamp);
    assert!(
        !breaker.clear_proved(snapshot),
        "cross-state snapshot cleared the fresh rejection"
    );
    assert!(state_b.auth_latched());
    assert!(breaker.is_tripped());
}

#[test]
fn broker_auth_latch_resetting_bound_state_keeps_seen_epoch() {
    // Re-setting the already-bound state is not a switch:
    // an unchanged rejection must not read as new at the
    // next sync and refresh the probe interval.
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    let stamp = state.set_credential_generation(FP, None);
    state.trip_auth_latch();
    breaker.sync_broker_auth_latch(&state, 1000, FP, stamp);
    breaker.set_broker_state(state.clone());
    let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
    breaker.sync_broker_auth_latch(&state, probe_at, FP, stamp);
    assert!(
        breaker.blocks(probe_at, FP).is_none(),
        "re-setting the bound state refreshed the trip"
    );
}

#[test]
fn auth_breaker_blocks_same_credentials_until_probe_or_change() {
    let mut breaker = AuthBreaker::default();
    assert!(breaker.blocks(1_000, FP).is_none());
    breaker.trip(1_000, FP, "obs rejected".to_string());
    // Same credentials: blocked, reason surfaced.
    assert_eq!(breaker.blocks(1_060, FP), Some("obs rejected"));
    assert_eq!(
        breaker.blocks(1_000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP),
        Some("obs rejected")
    );
    // Probe interval elapsed: one probe cycle allowed.
    assert!(
        breaker
            .blocks(1_000 + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none()
    );
    // Changed credentials probe immediately.
    assert!(breaker.blocks(1_060, FP_OTHER).is_none());
    // A fresh rejection on the probe re-arms from the probe.
    breaker.trip(
        1_000 + AUTH_BREAKER_PROBE_SECONDS,
        FP,
        "still bad".to_string(),
    );
    assert_eq!(
        breaker.blocks(1_000 + AUTH_BREAKER_PROBE_SECONDS + 60, FP),
        Some("still bad")
    );
    // Success clears.
    let snapshot = breaker.latch_snapshot();
    assert!(breaker.clear_proved(snapshot));
    assert!(breaker.blocks(2_000, FP).is_none());
}

#[test]
fn auth_breaker_probe_is_consumed_by_retrip() {
    let mut breaker = AuthBreaker::default();
    breaker.trip(0, FP, "bad".to_string());
    assert!(breaker.is_tripped());
    // Probe allowed after the interval, then consumed:
    assert!(breaker.blocks(AUTH_BREAKER_PROBE_SECONDS, FP).is_none());
    breaker.retrip(AUTH_BREAKER_PROBE_SECONDS, FP);
    assert_eq!(
        breaker.blocks(AUTH_BREAKER_PROBE_SECONDS + 60, FP),
        Some("bad")
    );
}

#[test]
fn auth_breaker_probe_other_consumes_only_same_fingerprint() {
    let mut breaker = AuthBreaker::default();
    assert!(!breaker.probe_consumed_by_other(FP));
    breaker.trip(1000, FP, "rejected".to_string());
    assert!(breaker.probe_consumed_by_other(FP));
    // Rotated credentials: an Other failure never tested
    // them, so the probe is not consumed against them.
    assert!(!breaker.probe_consumed_by_other(FP_OTHER));
    assert!(breaker.blocks(1000, FP).is_some());
    assert!(breaker.blocks(1000, FP_OTHER).is_none());
}

#[test]
fn auth_breaker_persists_across_restart() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    // Missing file: closed breaker.
    assert!(!AuthBreaker::load(&path, 1000, &|_| FP.to_string()).is_tripped());
    let mut breaker = AuthBreaker::default();
    breaker.trip(1000, FP, "rejected".to_string());
    breaker.save(&path).unwrap();
    let restored = AuthBreaker::load(&path, 1000, &|_| FP.to_string());
    assert!(restored.is_tripped());
    assert_eq!(restored.tripped_fingerprint(), Some(FP));
    // The saved state restored as-is: same salt, and no
    // quarantine a fail-safe load would have created.
    assert_eq!(restored.salt(), breaker.salt());
    assert!(
        !dir.path()
            .join("queue.json.auth-breaker.json.corrupt")
            .exists(),
        "valid persisted state must restore, not fail safe"
    );
    assert!(restored.blocks(1000, FP).is_some());
    assert!(
        restored
            .blocks(1000 + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none()
    );
    // Clearing removes the state file.
    let mut restored = restored;
    let snapshot = restored.latch_snapshot();
    assert!(restored.clear_proved(snapshot));
    restored.save(&path).unwrap();
    assert!(!path.exists());
    assert!(!AuthBreaker::load(&path, 1000, &|_| FP.to_string()).is_tripped());
}

#[test]
fn auth_breaker_dry_load_merges_live_trip_into_shadow_only() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = dir.path().join("queue.json");
    let queue = queue.to_str().unwrap();
    let live_path = auth_breaker_state_path(queue);
    let shadow_path = crate::dry_run::shadow_path(&live_path);
    // Live tripped, no shadow yet: dry load adopts the trip
    // into the shadow file, live bytes untouched.
    let mut live = AuthBreaker::default();
    live.trip(1000, FP, "rejected".to_string());
    live.save(&live_path).unwrap();
    let live_bytes = std::fs::read(&live_path).unwrap();
    let (breaker, path) = AuthBreaker::load_for_mode(queue, true, 2000, &|_| FP.to_string());
    assert_eq!(path, shadow_path);
    assert!(breaker.blocks(2000, FP).is_some());
    assert!(shadow_path.exists());
    assert_eq!(std::fs::read(&live_path).unwrap(), live_bytes);
    // A later shadow trip for a different credential does
    // not discard the live trip for the current one.
    let mut shadow = AuthBreaker::default();
    shadow.trip(3000, FP_OTHER, "shadow rejected".to_string());
    shadow.save(&shadow_path).unwrap();
    let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 4000, &|_| FP.to_string());
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    // Later live trip for the current credential wins over
    // the older shadow trip for it.
    let mut shadow = AuthBreaker::default();
    shadow.trip(3000, FP, "shadow rejected".to_string());
    shadow.save(&shadow_path).unwrap();
    let mut live = AuthBreaker::default();
    live.trip(5000, FP, "rejected again".to_string());
    live.save(&live_path).unwrap();
    let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 6000, &|_| FP.to_string());
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    assert!(breaker.blocks(6000, FP).is_some());
}

#[test]
fn auth_breaker_dry_load_current_credential_trip_beats_later_other() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = dir.path().join("queue.json");
    let queue = queue.to_str().unwrap();
    let live_path = auth_breaker_state_path(queue);
    let shadow_path = crate::dry_run::shadow_path(&live_path);
    // Shadow tripped for the current credential; live later
    // tripped for a different one. Later-wins would discard
    // the current credential's trip and re-present it.
    let mut shadow = AuthBreaker::default();
    shadow.trip(1000, FP, "shadow rejected".to_string());
    shadow.save(&shadow_path).unwrap();
    let mut live = AuthBreaker::default();
    live.trip(2000, FP_OTHER, "live rejected".to_string());
    live.save(&live_path).unwrap();
    let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 2500, &|_| FP.to_string());
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    assert!(breaker.blocks(2500, FP).is_some());
}

#[test]
fn auth_breaker_dry_load_corrupt_live_fails_safe_without_quarantining_live() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = dir.path().join("queue.json");
    let queue = queue.to_str().unwrap();
    let live_path = auth_breaker_state_path(queue);
    std::fs::write(&live_path, "not json").unwrap();
    let (breaker, shadow_path) = AuthBreaker::load_for_mode(queue, true, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    assert!(shadow_path.exists(), "fail-safe trip persists to shadow");
    // Live corrupt file untouched, no live quarantine.
    assert_eq!(std::fs::read_to_string(&live_path).unwrap(), "not json");
    assert!(
        !dir.path()
            .join("queue.json.auth-breaker.json.corrupt")
            .exists()
    );
}

#[test]
fn auth_breaker_dry_load_corrupt_shadow_quarantines_shadow_only() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let queue = dir.path().join("queue.json");
    let queue = queue.to_str().unwrap();
    let live_path = auth_breaker_state_path(queue);
    let shadow_path = crate::dry_run::shadow_path(&live_path);
    std::fs::write(&shadow_path, "not json").unwrap();
    let (breaker, _) = AuthBreaker::load_for_mode(queue, true, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    assert!(!live_path.exists(), "dry load never creates live state");
    let shadow_quarantine = dir
        .path()
        .join("queue.json.auth-breaker.json.dry-run.corrupt");
    assert_eq!(
        std::fs::read_to_string(&shadow_quarantine).unwrap(),
        "not json"
    );
}

#[test]
fn poll_ok_with_noted_rejection_does_not_clear_breaker() {
    let _ = crate::error::take_auth_rejection();
    let mut breaker = AuthBreaker::default();
    breaker.trip(1000, FP, "rejected".to_string());
    crate::error::note_auth_rejection("enrichment rejected".to_string());
    let snapshot = breaker.latch_snapshot();
    clear_breaker_after_poll(&mut breaker, snapshot);
    assert!(breaker.is_tripped(), "poll Ok cleared a noted rejection");
    // The note survives for the pipeline auth stop.
    assert!(crate::error::auth_rejection_noted());
    let _ = crate::error::take_auth_rejection();
    let snapshot = breaker.latch_snapshot();
    clear_breaker_after_poll(&mut breaker, snapshot);
    assert!(!breaker.is_tripped());
}

#[test]
fn poll_ok_does_not_clear_a_broker_latch_that_landed_during_the_poll() {
    // A broker rejection landing while the poll runs is
    // newer evidence than the poll: the poll success
    // clears only the rejection that stood before it, and
    // the boundary sync re-arms the breaker on the latch
    // instead of presenting the refused credential again
    // in the same cycle.
    let _ = crate::error::take_auth_rejection();
    let state = Arc::new(crate::worker_broker::BrokerState::default());
    let mut breaker = AuthBreaker::default();
    breaker.set_broker_state(state.clone());
    state.set_credential_generation(FP, None);
    breaker.trip(1000, FP, "rejected".to_string());
    let snapshot = breaker.latch_snapshot();
    // The broker presents the same credential during the
    // poll and is refused again.
    state.trip_auth_latch_for(Some(FP));
    clear_breaker_after_poll(&mut breaker, snapshot);
    assert!(
        state.auth_latched(),
        "poll Ok erased a broker latch that landed during the poll"
    );
    assert!(breaker.is_tripped(), "poll Ok cleared the breaker");
    let probe_at = 1000 + AUTH_BREAKER_PROBE_SECONDS;
    breaker.sync_broker_auth_latch(
        &state,
        probe_at,
        FP,
        crate::worker_broker::GenerationStamp::UNPUBLISHED,
    );
    assert!(
        breaker.blocks(probe_at, FP).is_some(),
        "refused credential re-presented after the boundary sync"
    );
}

#[test]
fn auth_breaker_malformed_state_fails_safe_and_quarantines() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::fs::write(&path, "not json").unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    // Tripped for the current fingerprint, not open.
    assert!(breaker.blocks(5000, FP).is_some());
    // The rotten file is quarantined and a valid tripped
    // state written back: a restart loads tripped, never
    // closed-and-re-presenting.
    let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
    assert_eq!(std::fs::read_to_string(&quarantine).unwrap(), "not json");
    let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(restored.blocks(5000, FP).is_some());
    assert_eq!(restored.tripped_fingerprint(), Some(FP));
}

#[test]
fn auth_breaker_interrupted_fail_safe_write_stays_blocked_on_restart() {
    // The interrupted-write boundary: the malformed state is
    // quarantined but the replacement write fails (full disk,
    // exit between the steps). The original must still be at
    // the state path, so a restart fails safe again instead
    // of seeing NotFound and re-presenting the same rejected
    // credentials with an open breaker.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::fs::write(&path, "not json").unwrap();
    crate::atomic::FAIL_RENAME.set(Some(path.clone()));
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(crate::atomic::FAIL_RENAME.take().is_none());
    assert!(breaker.blocks(5000, FP).is_some());
    // Restart after the failed replacement write: unchanged
    // credentials stay blocked.
    let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(
        restored.blocks(5000, FP).is_some(),
        "restart after an interrupted fail-safe write opened the breaker"
    );
    assert_eq!(restored.tripped_fingerprint(), Some(FP));
}

#[test]
fn auth_breaker_orphan_quarantine_fails_safe_on_restart() {
    // A quarantine with no state file is the residue of a
    // fail-safe interrupted before the replacement landed
    // (or left by a version that renamed the original away):
    // restart must fail safe, never read it as a clear.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
    std::fs::write(&quarantine, "not json").unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    // The valid tripped state is written back, so the next
    // restart loads it directly and stays blocked.
    let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(restored.blocks(5000, FP).is_some());
    assert_eq!(restored.tripped_fingerprint(), Some(FP));
}

#[test]
#[cfg(unix)]
fn auth_breaker_dangling_symlink_state_fails_safe_on_restart() {
    // A dangling symlink at the state path reads as NotFound
    // through the link, but something is there: it must fail
    // safe like malformed state, never open the breaker and
    // re-present rejected credentials.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::os::unix::fs::symlink(dir.path().join("missing-target"), &path).unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    // The valid tripped state replaces the symlink itself, so
    // a restart loads it directly and stays blocked.
    assert!(!path.symlink_metadata().unwrap().file_type().is_symlink());
    let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(restored.blocks(5000, FP).is_some());
    assert_eq!(restored.tripped_fingerprint(), Some(FP));
}

#[test]
#[cfg(unix)]
fn auth_breaker_dangling_symlink_quarantine_fails_safe_on_restart() {
    // The quarantine sibling of the dangling-symlink state:
    // a dangling symlink at the quarantine path is still a
    // quarantine, so a missing state beside it fails safe.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
    std::os::unix::fs::symlink(dir.path().join("missing-target"), &quarantine).unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
}

#[test]
fn auth_breaker_legitimate_clear_does_not_revive_quarantine() {
    // Clearing after a successful poll removes the quarantine
    // with the state: the orphan check must not revive a
    // breaker the credentials have since cleared.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    let quarantine = dir.path().join("queue.json.auth-breaker.json.corrupt");
    std::fs::write(&path, "not json").unwrap();
    let mut breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(quarantine.exists());
    let snapshot = breaker.latch_snapshot();
    assert!(breaker.clear_proved(snapshot));
    breaker.save(&path).unwrap();
    assert!(!path.exists());
    assert!(!quarantine.exists());
    assert!(!AuthBreaker::load(&path, 5000, &|_| FP.to_string()).is_tripped());
}

#[test]
fn auth_breaker_unreadable_state_stays_blocked_on_restart() {
    // Unreadable, not malformed: a directory at the state
    // path cannot be copied to the quarantine nor replaced
    // by the atomic write, and it must still be there on
    // restart — renaming it away would leave NotFound and
    // an open breaker.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::fs::create_dir(&path).unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    let restored = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(restored.blocks(5000, FP).is_some());
}

#[test]
fn auth_breaker_future_tripped_at_clamps_to_now() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::fs::write(
        &path,
        serde_json::json!({"tripped_at": 9_999_999_999u64, "fingerprint": FP, "salt": "000102030405060708090a0b0c0d0e0f"}).to_string(),
    )
    .unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    // The saved state restored as-is (clamped, not
    // fail-safe): same salt, no quarantine.
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    assert_eq!(
        breaker.salt(),
        &[0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
    );
    assert!(
        !dir.path()
            .join("queue.json.auth-breaker.json.corrupt")
            .exists(),
        "valid persisted state must restore, not fail safe"
    );
    // One probe interval from now, not from the future stamp.
    assert!(
        breaker
            .blocks(5000 + AUTH_BREAKER_PROBE_SECONDS - 1, FP)
            .is_some()
    );
    assert!(
        breaker
            .blocks(5000 + AUTH_BREAKER_PROBE_SECONDS, FP)
            .is_none()
    );
}

#[test]
fn auth_breaker_save_failure_is_an_error() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("missing-dir").join("state.json");
    let mut breaker = AuthBreaker::default();
    breaker.trip(1000, FP, "rejected".to_string());
    assert!(breaker.save(&path).is_err());
}

#[test]
fn credential_fingerprint_value_is_pinned() {
    // The fingerprint is persisted in the auth-breaker
    // state and compared across restarts and toolchain
    // upgrades, so its value for fixed inputs is pinned:
    // an algorithm or encoding change must be a deliberate
    // edit here, never a silent flip that makes a restored
    // breaker probe rejected credentials as if rotated.
    // The v3 domain separator is the deliberate break: v2
    // hashed every geectl variable by name, so a shadowed
    // scope's rotation flipped it; v3 hashes only the
    // winning credential's descriptor and source
    // variables. A tripped breaker probes once on upgrade,
    // like a probe-interval expiry.
    let vars = vec![
        (
            std::ffi::OsString::from("GEECTL_OBS_USERNAME"),
            std::ffi::OsString::from("alice"),
        ),
        (
            std::ffi::OsString::from("GITHUB_TOKEN"),
            std::ffi::OsString::from("tok-123"),
        ),
    ];
    let files = vec![
        None,
        Some(b"instance: obs\n".to_vec()),
        Some(b"forges:\n  - github\n".to_vec()),
    ];
    let salt: [u8; 16] = std::array::from_fn(|index| index as u8);
    assert_eq!(
        credential_fingerprint_of(&vars, &files, &salt),
        "d0ca145b1b40457e2ebd583e4ffc44346b724e7c2f02caf0a04a648a9b6e5e53"
    );
    // A different salt is a different fingerprint for the
    // same credentials: the persisted digest differs per
    // install.
    let other_salt: [u8; 16] = std::array::from_fn(|index| 0xffu8 - index as u8);
    assert_ne!(
        credential_fingerprint_of(&vars, &files, &salt),
        credential_fingerprint_of(&vars, &files, &other_salt)
    );
    // Field boundaries are unambiguous and a missing file
    // differs from an empty one.
    let split_a = vec![(
        std::ffi::OsString::from("GITHUB_TOKEN"),
        std::ffi::OsString::from("ab"),
    )];
    let split_b = vec![(
        std::ffi::OsString::from("GITHUB_TOKENa"),
        std::ffi::OsString::from("b"),
    )];
    assert_ne!(
        credential_fingerprint_of(&split_a, &[], &salt),
        credential_fingerprint_of(&split_b, &[], &salt)
    );
    assert_ne!(
        credential_fingerprint_of(&vars, &[None], &salt),
        credential_fingerprint_of(&vars, &[Some(Vec::new())], &salt)
    );
}

#[test]
fn credential_fingerprint_tracks_selection_not_ui_writes() {
    // A priority/scope write (the UI mutations) must not flip
    // the fingerprint: only credential-relevant selection
    // does, or every UI write re-probes rejected credentials.
    let salt: [u8; 16] = std::array::from_fn(|index| 7u8 + index as u8);
    let base = load_config_text("forges:\n  - obs\n  - github\n").unwrap();
    let first = credential_fingerprint(&base, &salt);
    let ui_write = load_config_text(
        "forges:\n  - github\n  - obs\npackages:\n  - foo\nexclusions:\n  - bar\n\
         priority_overrides:\n  - foo:security\nconcurrency: 9\nkill_switch: true\n",
    )
    .unwrap();
    assert_eq!(first, credential_fingerprint(&ui_write, &salt));
    for changed in [
        "forges:\n  - obs:api.example.org\n  - github\n",
        "forges:\n  - obs\n",
        "forges:\n  - obs\n  - github\nmaintenance_gitea_host: pool\n",
        "forges:\n  - obs\n  - github\njira_base_url: https://example.atlassian.net\n",
        "forges:\n  - obs\n  - github\nredmine_base_url: https://progress.example.org\n",
    ] {
        let config = load_config_text(changed).unwrap();
        assert_ne!(first, credential_fingerprint(&config, &salt), "{changed}");
    }
}

#[test]
fn credential_env_name_covers_every_credential_source() {
    for name in [
        "GITHUB_TOKEN",
        "GITHUB_TOKEN_GHE_EXAMPLE_COM",
        "GITLAB_TOKEN",
        "GITLAB_TOKEN_GITLAB_EXAMPLE_ORG",
        "JIRA_USER",
        "JIRA_TOKEN",
        "BUGZILLA_API_KEY",
        "REDMINE_API_KEY",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "FRESHCRAB_DISCORD_WEBHOOK_URL",
        "FRESHCRAB_SLACK_WEBHOOK_URL",
    ] {
        assert!(is_credential_env_name(name), "{name}");
    }
    // Geectl names are selected by descriptor, never by
    // name: a shadowed scope's variable must not flip the
    // fingerprint.
    for name in [
        "PATH",
        "HOME",
        "GITHUB_TOKENIZER",
        "FRESHCRAB_DRY_RUN",
        "GEECTL_OBS_USERNAME",
        "GEECTL_OBS_PASSWORD_FILE",
        "GEECTL_GITEA_TOKEN",
    ] {
        assert!(!is_credential_env_name(name), "{name}");
    }
}

#[test]
fn descriptor_fingerprint_bytes_track_scope_form_and_source() {
    // The descriptor identity flips the fingerprint on a
    // scope, form, or source change, and is stable for the
    // same descriptor.
    let basic = test_descriptor(
        geectl::auth::CredentialForm::ObsBasic,
        "GEECTL_OBS_PASSWORD",
        geectl::auth::CredentialScope::Plain,
    );
    let bytes = descriptor_fingerprint_bytes("obs", "default", "https://api.opensuse.org", &basic);
    assert_eq!(
        bytes,
        descriptor_fingerprint_bytes("obs", "default", "https://api.opensuse.org", &basic)
    );
    let bearer = test_descriptor(
        geectl::auth::CredentialForm::ObsBearer,
        "GEECTL_OBS_APIKEY",
        geectl::auth::CredentialScope::Plain,
    );
    assert_ne!(
        bytes,
        descriptor_fingerprint_bytes("obs", "default", "https://api.opensuse.org", &bearer)
    );
    let alias_basic = test_descriptor(
        geectl::auth::CredentialForm::ObsBasic,
        "GEECTL_OBS_PASSWORD_SUSE",
        geectl::auth::CredentialScope::Alias("suse".to_string()),
    );
    assert_ne!(
        bytes,
        descriptor_fingerprint_bytes("obs", "suse", "https://api.suse.example", &alias_basic)
    );
}

#[test]
fn descriptor_file_fingerprint_inputs_hash_the_companion_private_key() {
    // A public-key file signs with its companion private
    // key (or the agent): adding or replacing the companion
    // with the same `.pub` file must flip the fingerprint
    // inputs, or a tripped breaker never re-probes that
    // rotation. Absent companion reads `None`, so existence
    // flips it too.
    let dir = crate::test_support::test_tempdir().unwrap();
    let public = dir.path().join("obs-key.pub");
    std::fs::write(&public, "ssh-ed25519 AAAA alice@host\n").unwrap();
    let descriptor: ResolvedCredential = serde_json::from_value(serde_json::json!({
        "version": 1,
        "effective_scope": "plain",
        "winning_form": "obs-signature",
        "source_var": {"name": "GEECTL_OBS_SSH_KEY", "origin": "caller-supplied"},
        "username_var": {"name": "GEECTL_OBS_USERNAME", "origin": "caller-supplied"},
        "file_path": public.to_str().unwrap(),
        "key_fingerprint": null,
        "key_kind": "public-key-file",
    }))
    .unwrap();
    let absent = descriptor_file_fingerprint_inputs(&descriptor);
    assert_eq!(
        absent,
        vec![Some(b"ssh-ed25519 AAAA alice@host\n".to_vec()), None]
    );
    let companion = dir.path().join("obs-key");
    std::fs::write(&companion, "private-one").unwrap();
    let present = descriptor_file_fingerprint_inputs(&descriptor);
    assert_eq!(present[1], Some(b"private-one".to_vec()));
    assert_ne!(absent, present);
    std::fs::write(&companion, "private-two").unwrap();
    assert_ne!(present, descriptor_file_fingerprint_inputs(&descriptor));
}

#[test]
fn auth_breaker_legacy_unsalted_state_fails_safe() {
    // A pre-salt state file (numeric unsalted fingerprint)
    // is not trusted: the breaker re-trips for the current
    // credentials under a fresh salt and quarantines it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::fs::write(
        &path,
        serde_json::json!({"tripped_at": 1000, "fingerprint": 42}).to_string(),
    )
    .unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| FP.to_string());
    assert!(breaker.blocks(5000, FP).is_some());
    assert_eq!(breaker.tripped_fingerprint(), Some(FP));
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"salt\""), "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn auth_breaker_malformed_fingerprint_fails_safe() {
    // A persisted fingerprint is a SHA-256 hex digest: exactly
    // 64 lowercase hex characters. Anything else beside a valid
    // salt — truncated, overlong, uppercase, non-hex — is
    // malformed state, never a credential rotation: the
    // breaker fails safe for the current fingerprint instead
    // of probing early on the mismatch.
    let current = "a".repeat(64);
    for fingerprint in [
        "abc123".to_string(),
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        "g".repeat(64),
        String::new(),
    ] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json.auth-breaker.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "tripped_at": 1000,
                "fingerprint": fingerprint,
                "salt": "00112233445566778899aabbccddeeff",
            })
            .to_string(),
        )
        .unwrap();
        let breaker = AuthBreaker::load(&path, 5000, &|_| current.clone());
        assert!(
            breaker.blocks(5000, &current).is_some(),
            "fingerprint {fingerprint:?} must fail safe, not probe"
        );
        assert_eq!(breaker.tripped_fingerprint(), Some(current.as_str()));
    }
    // A well-formed digest beside its salt restores as-is.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json.auth-breaker.json");
    std::fs::write(
        &path,
        serde_json::json!({
            "tripped_at": 4900,
            "fingerprint": current,
            "salt": "00112233445566778899aabbccddeeff",
        })
        .to_string(),
    )
    .unwrap();
    let breaker = AuthBreaker::load(&path, 5000, &|_| "b".repeat(64));
    assert!(breaker.blocks(5000, &current).is_some());
    assert_eq!(breaker.tripped_fingerprint(), Some(current.as_str()));
}

#[test]
fn poll_and_ingest_with_tokens_auth_rejection_stops_the_poll() {
    // A rotated GitHub token is a loud failure, never a skip:
    // the poll stops, nothing is ingested — not even the
    // healthy forges' items — and the error names the forge.
    let config =
        load_config_text("forges:\n  - github\ngithub_repos:\n  - geckonia/freshcrab\n").unwrap();
    let http = FakeHttpClient::new()
        .with_bearer(
            "https://api.github.com/user",
            "tok-github",
            r#"{"login": "octocat"}"#,
        )
        .with_bearer(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
            "tok-github",
            r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        );
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("tokens-rejected");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let err = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &token_map("github.com", "tok-rotated"),
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap_err();
    assert!(
        matches!(err, PollError::AuthRejected(_)),
        "auth rejection must classify for the circuit breaker: {err}"
    );
    let err = err.to_string();
    assert!(err.contains("github"), "{err}");
    assert!(err.contains("token rejected"), "{err}");
    assert!(err.contains("nothing was ingested"), "{err}");
    // Nothing ingested: the polled PR never became a record.
    let review = ReviewQueue::new(&mut queue);
    assert!(
        review
            .record("github.com", "github:geckonia/freshcrab#12")
            .is_none()
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_with_tokens_polls_two_github_hosts_with_different_tokens() {
    // Two GitHub hosts poll with their own tokens: both hosts'
    // items ingest, keyed by host, so the same repo on two
    // hosts is two records.
    let (config, http) = two_github_hosts_fixture();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("two-github-hosts");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let mut github_tokens = HostTokens::new();
    github_tokens.insert("github.com".to_string(), Some("tok-default".to_string()));
    github_tokens.insert("ghe.example.com".to_string(), Some("tok-ghe".to_string()));
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &github_tokens,
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 2);
    assert_eq!(summary.skipped_not_configured, 0);
    assert_eq!(summary.skipped_down, 0);
    assert_eq!(summary.items, 2);
    assert_eq!(summary.upserted, 2);
    let review = ReviewQueue::new(&mut queue);
    assert_eq!(
        review
            .record("github.com", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
    assert_eq!(
        review
            .record("ghe.example.com", "github:geckonia/freshcrab#34")
            .unwrap()
            .status,
        "open"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_with_tokens_second_host_without_token_is_inert_not_down() {
    // A second host with no token registers inert, not down:
    // the default host still polls and the gap is named as
    // unconfigured, never as a forge outage.
    let (config, http) = two_github_hosts_fixture();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("second-host-inert");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let mut github_tokens = HostTokens::new();
    github_tokens.insert("github.com".to_string(), Some("tok-default".to_string()));
    github_tokens.insert("ghe.example.com".to_string(), None);
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &github_tokens,
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 1);
    assert_eq!(summary.skipped_not_configured, 1);
    assert_eq!(summary.skipped_down, 0);
    assert_eq!(summary.items, 1);
    assert_eq!(summary.upserted, 1);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

#[test]
fn poll_and_ingest_with_tokens_plain_token_serves_default_host_only() {
    // The map carries only the default host: the plain token
    // polls it, and the second host — absent from the map —
    // reads unconfigured rather than borrowing the plain token.
    let (config, http) = two_github_hosts_fixture();
    let geectl_http = geectl::http::UreqClient::new(geectl::http::Timeout::default()).unwrap();
    let path = tmp_poll_path("plain-token-default");
    let mut queue = Queue::open(&path).unwrap();
    let dry_run = DryRun::new(true);
    let github_tokens = token_map("github.com", "tok-default");
    let summary = poll_and_ingest_with_tokens(
        &geectl_http,
        &http,
        &config,
        &mut queue,
        &dry_run,
        &github_tokens,
        &HostTokens::new(),
        None,
        &Metrics::new(),
    )
    .unwrap();
    assert_eq!(summary.polled_forges, 1);
    assert_eq!(summary.skipped_not_configured, 1);
    assert_eq!(summary.skipped_down, 0);
    assert_eq!(summary.items, 1);
    assert_eq!(summary.upserted, 1);
    let review = ReviewQueue::new(&mut queue);
    assert_eq!(
        review
            .record("github.com", "github:geckonia/freshcrab#12")
            .unwrap()
            .status,
        "open"
    );
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(format!("{path}.lock"));
}

fn two_github_hosts_fixture() -> (Config, FakeHttpClient) {
    let config = load_config_text(
        "forges:\n  - github\n  - github:ghe.example.com\ngithub_repos:\n  - geckonia/freshcrab\ngithub_repos_GHE_EXAMPLE_COM:\n  - geckonia/freshcrab\n",
    )
    .unwrap();
    let http = FakeHttpClient::new()
        .with_bearer(
            "https://api.github.com/user",
            "tok-default",
            r#"{"login": "octocat"}"#,
        )
        .with_bearer(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
            "tok-default",
            r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        )
        .with_bearer(
            "https://ghe.example.com/api/v3/user",
            "tok-ghe",
            r#"{"login": "octocat"}"#,
        )
        .with_bearer(
            "https://ghe.example.com/api/v3/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
            "tok-ghe",
            r#"[{"number": 34, "title": "fix the other thing", "state": "open", "user": {"login": "bob"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        );
    (config, http)
}

fn token_poll_fixture() -> (Config, FakeHttpClient) {
    let config = load_config_text(
        "forges:\n  - github\n  - gitlab\ngithub_repos:\n  - geckonia/freshcrab\npackages:\n  - group/project\n",
    )
    .unwrap();
    let http = FakeHttpClient::new()
        .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
        .with(
            "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
            r#"[{"number": 12, "title": "fix the thing", "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}]"#,
        )
        .with(
            "https://gitlab.com/api/v4/user",
            r#"{"username": "octocat"}"#,
        )
        .with(
            "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=100",
            r#"[{"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [], "references": {"full": "group/project!7"}}]"#,
        );
    (config, http)
}

#[test]
fn fold_poll_outcomes_counts_truncation() {
    let outcomes = vec![
        ForgePoll {
            forge: ForgeKind::Obs,
            instance: "default".to_string(),
            outcome: PollOutcome::Polled {
                count: 3,
                truncated: true,
            },
        },
        ForgePoll {
            forge: ForgeKind::Gitea,
            instance: "default".to_string(),
            outcome: PollOutcome::Polled {
                count: 1,
                truncated: false,
            },
        },
        ForgePoll {
            forge: ForgeKind::Obs,
            instance: "other".to_string(),
            outcome: PollOutcome::SkippedDown {
                reason: "down".to_string(),
            },
        },
        ForgePoll {
            forge: ForgeKind::Gitea,
            instance: "other".to_string(),
            outcome: PollOutcome::SkippedNotConfigured {
                reason: "no client".to_string(),
            },
        },
        ForgePoll {
            forge: ForgeKind::Bugwarden,
            instance: "other".to_string(),
            outcome: PollOutcome::SkippedWrongResponse {
                reason: "malformed".to_string(),
            },
        },
    ];
    assert_eq!(
        fold_poll_outcomes(&outcomes),
        OutcomeCounts {
            polled: 2,
            skipped_down: 1,
            skipped_not_configured: 1,
            skipped_wrong_response: 1,
            truncated: 1,
        }
    );
    // The same outcomes build the down set: the down OBS
    // instance and the malformed Bugwarden instance, in
    // registry order; the polled and
    // unconfigured forges are never in it.
    let down = DownSet::from_outcomes(&outcomes);
    assert_eq!(
        down.matching(ForgeKind::Obs, "other"),
        Some((ForgeKind::Obs, "other".to_string()))
    );
    assert_eq!(
        down.matching(ForgeKind::Bugwarden, "other"),
        Some((ForgeKind::Bugwarden, "other".to_string()))
    );
    assert_eq!(down.matching(ForgeKind::Obs, "default"), None);
    assert_eq!(down.matching(ForgeKind::Gitea, "other"), None);
}

#[test]
fn effective_dry_run_override_wins_over_config() {
    assert!(effective_dry_run(Some(true), false));
    assert!(!effective_dry_run(Some(false), true));
    assert!(effective_dry_run(None, true));
    assert!(!effective_dry_run(None, false));
}

#[test]
fn dry_run_reload_engages_the_gate_over_a_live_namespace() {
    // Live startup, config reload turns dry-run on (the
    // mode boundary allows toward-safe): the gate engages
    // so nothing files and no live state is written, even
    // though the store stays the live fork until restart.
    let dry_run = DryRun::new(false);
    assert!(apply_dry_run_reload(&dry_run, true, false));
    assert!(dry_run.enabled());
    // Ratchet: a later flip back is refused, gate holds.
    assert!(!apply_dry_run_reload(&dry_run, false, false));
    assert!(dry_run.enabled());
    // No change is a no-op in both namespaces.
    assert!(!apply_dry_run_reload(&dry_run, true, true));
    let live = DryRun::new(false);
    assert!(!apply_dry_run_reload(&live, false, false));
    assert!(live.live());
}

#[test]
fn auth_breaker_persist_refuses_a_mode_namespace_mismatch() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let live_path = dir.path().join("queue.json.auth-breaker.json");
    let shadow_path = crate::dry_run::shadow_path(&live_path);
    let mut breaker = AuthBreaker::default();
    breaker.trip(100, "fp", "rejected".to_string());
    // Dry gate over the live namespace (dry-on reload):
    // the live breaker file is neither written nor cleared.
    std::fs::write(&live_path, "live-bytes").unwrap();
    assert!(!persist_auth_breaker(
        &breaker,
        &live_path,
        &DryRun::new(true)
    ));
    assert_eq!(std::fs::read_to_string(&live_path).unwrap(), "live-bytes");
    let snapshot = breaker.latch_snapshot();
    assert!(breaker.clear_proved(snapshot));
    assert!(!persist_auth_breaker(
        &breaker,
        &live_path,
        &DryRun::new(true)
    ));
    assert_eq!(std::fs::read_to_string(&live_path).unwrap(), "live-bytes");
    // Live gate over the shadow namespace never clears it.
    std::fs::write(&shadow_path, "shadow-bytes").unwrap();
    assert!(!persist_auth_breaker(
        &breaker,
        &shadow_path,
        &DryRun::new(false)
    ));
    assert_eq!(
        std::fs::read_to_string(&shadow_path).unwrap(),
        "shadow-bytes"
    );
    // Matching namespaces persist as before.
    breaker.trip(200, "fp", "rejected".to_string());
    assert!(persist_auth_breaker(
        &breaker,
        &shadow_path,
        &DryRun::new(true)
    ));
    assert!(
        std::fs::read_to_string(&shadow_path)
            .unwrap()
            .contains("\"tripped_at\":200")
    );
    assert!(persist_auth_breaker(
        &breaker,
        &live_path,
        &DryRun::new(false)
    ));
}

/// Write a queue store file directly, bypassing the lock — the
/// shape a hand edit or a restore leaves behind.
fn write_store(dir: &Path, packages: &[&str]) {
    let entries: Vec<serde_json::Value> = packages
        .iter()
        .map(|p| {
            serde_json::json!({
                "package": p,
                "factory_version": "1.0",
                "upstream_version": "1.1",
                "source": "repology",
                "status": "pending",
                "target": "factory",
                "kind": "routine",
                "created_at": "100",
                "updated_at": "100",
            })
        })
        .collect();
    let store = serde_json::json!({
        "entries": entries,
        "reviews": [],
        "pool_stamps": [],
        "cleanup_last_run_unix": null,
    });
    std::fs::write(
        dir.join("queue.json"),
        serde_json::to_string_pretty(&store).unwrap(),
    )
    .unwrap();
}

fn queued_entry(queue: &mut Queue, package: &str) {
    // The helper serves live and shadow queues; the mode
    // must match the store namespace.
    let mode = DryRun::new(queue.is_shadow());
    queue
        .add(
            QueueEntry::new(
                package,
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &mode,
        )
        .unwrap();
}

#[test]
fn maybe_reload_queue_retires_only_externally_removed_worker_receivers() {
    use crate::worker_log;
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let id = "reload-parked";
    let pending = "reload-in-flight";
    // ShortWorkdirs: the worker-log socket addresses must
    // fit sockaddr_un however long the checkout path is;
    // the queue store itself stays in the test tempdir.
    let mount_dir = crate::test_support::ShortWorkdir::new("mount");
    let mount = mount_dir.path().to_path_buf();
    let pending_dir = crate::test_support::ShortWorkdir::new("pending");
    assert!(worker_log::listen(&mount, id));
    assert!(worker_log::listen(pending_dir.path(), pending));
    queued_entry(&mut queue, "foo");
    queue
        .record_spawn_for(
            "foo",
            "",
            crate::queue::SpawnRecord::new(id, "cid", "worker", mount.to_str().unwrap()),
            &live(),
        )
        .unwrap();
    queue.save(&live()).unwrap();
    let sample = |id: &str| {
        worker_log::samples()
            .into_iter()
            .find(|(key, _)| key == id)
            .unwrap()
            .1
    };
    maybe_reload_queue(&mut queue, true, &live());
    assert!(!sample(id).stopped);
    assert!(!sample(pending).stopped);

    // A separate CLI changes only the persisted record, never this process's registry.
    let mut disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    disk["entries"][0]["spawn_record"] = serde_json::Value::Null;
    std::fs::write(&path, "{").unwrap();
    maybe_reload_queue(&mut queue, true, &live());
    assert!(!sample(id).stopped);
    std::fs::write(&path, serde_json::to_vec(&disk).unwrap()).unwrap();
    maybe_reload_queue(&mut queue, false, &live());
    maybe_reload_queue(&mut queue, true, &DryRun::new(true));
    assert!(!sample(id).stopped);
    assert!(queue.find("foo").unwrap().spawn_record.is_some());
    worker_log::send(&mount, Some("build"));
    maybe_reload_queue(&mut queue, true, &live());
    assert!(queue.find("foo").unwrap().spawn_record.is_none());
    let retired = sample(id);
    assert!(retired.stopped);
    assert_eq!(retired.finished_for.as_ref().unwrap().0, "foo");
    assert_eq!(retired.events.back().unwrap().step, "build");
    assert!(!sample(pending).stopped);
    worker_log::abandon(id);
    worker_log::abandon(pending);
}

#[test]
fn maybe_reload_queue_reloads_on_clean_live_save() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queued_entry(&mut queue, "foo");
    queue.save(&live()).unwrap();
    // An external edit adds an entry behind the daemon's back.
    write_store(dir.path(), &["foo", "external"]);
    maybe_reload_queue(&mut queue, true, &live());
    assert!(queue.find("foo").is_some());
    assert!(queue.find("external").is_some());
}

#[test]
fn maybe_reload_queue_skips_when_previous_save_failed() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    // No save: the entry exists only in memory.
    queued_entry(&mut queue, "unsaved");
    write_store(dir.path(), &["external"]);
    maybe_reload_queue(&mut queue, false, &live());
    assert!(queue.find("unsaved").is_some());
    assert!(queue.find("external").is_none());
}

#[test]
fn maybe_reload_queue_adopts_shadow_writes_in_dry_run() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let dry = DryRun::new(true);
    let mut queue = Queue::open_for_mode(path.to_str().unwrap(), &dry).unwrap();
    queued_entry(&mut queue, "simulated");
    queue.save(&dry).unwrap();
    // A CLI shadow write lands in the shadow file; the daemon
    // reload adopts it instead of overwriting it.
    let shadow = dir.path().join("queue.json.dry-run");
    let mut external = Queue::open_read(shadow.to_str().unwrap()).unwrap();
    queued_entry(&mut external, "external");
    external.save_if_unmodified(&dry).unwrap();
    maybe_reload_queue(&mut queue, true, &dry);
    assert!(queue.find("external").is_some());
    assert!(!path.exists(), "live store never written");
}

#[test]
fn obs_build_failure_cycle_publishes_finished_reloads_and_saves_breaker() {
    // A per-cycle OBS rebuild failure presents nothing, but
    // the cycle still ends: the dashboard publishes it
    // finished (not in progress until credential resolution
    // heals), an external queue edit reloads, and a tripped
    // breaker's save retries instead of waiting for a cycle
    // that can build a client.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queued_entry(&mut queue, "foo");
    queue.save(&live()).unwrap();
    let state = Arc::new(ApiState {
        queue: Arc::new(Mutex::new(queue)),
        observer: Arc::new(Mutex::new(observer_in(dir.path(), 1_000_000, 1_000_000))),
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
    // Seed a prior successful poll: the OBS-unavailable
    // cycle below must retain its counters, not clear them.
    let prior_poll_at = now_unix() - 60;
    let releaser_audit = state.load_releaser_audit(lock_queue(&state.queue).is_shadow());
    state.publish(
        &lock_queue(&state.queue),
        &lock_observer(&state.observer),
        Some(PollAttempt::succeeded(
            prior_poll_at,
            PollSummary {
                items: 7,
                polled_forges: 2,
                upserted: 3,
                ..Default::default()
            },
        )),
        CycleStatus::default(),
        releaser_audit,
    );
    let cycle_started = now_unix();
    state.mark_cycle_started(cycle_started);
    assert!(state.read_published().unwrap().cycle.in_progress);
    // An external edit lands behind the daemon's back, and
    // the tripped breaker has not been persisted yet.
    write_store(dir.path(), &["foo", "external"]);
    let breaker_path = auth_breaker_state_path(path.to_str().unwrap());
    let mut auth_breaker = AuthBreaker::default();
    auth_breaker.trip(cycle_started, FP, "rejected".to_string());
    assert!(!breaker_path.exists());

    let (done, finished) = std::sync::mpsc::channel();
    let worker = Arc::clone(&state);
    let path = breaker_path.clone();
    let cycle = std::thread::spawn(move || {
        let queue = lock_queue(&worker.queue);
        finish_cycle_without_obs_client(
            &worker,
            queue,
            true,
            &live(),
            None,
            crate::config::TrustMode::Agent,
            cycle_started,
            &auth_breaker,
            &path,
            false,
        );
        done.send(()).unwrap();
    });
    finished
        .recv_timeout(Duration::from_secs(5))
        .expect("failed cycle deadlocked");
    cycle.join().unwrap();

    let published = state.read_published().unwrap();
    assert!(!published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(cycle_started));
    assert!(published.cycle.finished_at.is_some());
    // An ordinary OBS-unavailable cycle publishes the
    // skipped reason as the latest outcome and retains the
    // prior successful counters with their own timestamp.
    let poll = published.poll.clone().expect("poll state published");
    assert_eq!(poll.latest.outcome, PollLatestOutcome::Skipped);
    assert_eq!(
        poll.latest.reason.as_deref(),
        Some("OBS client unavailable")
    );
    assert!(poll.latest.at >= cycle_started);
    let success = poll.last_success.as_ref().expect("prior success retained");
    assert_eq!(success.at, prior_poll_at);
    assert_eq!(success.counters.items, 7);
    assert_eq!(success.counters.polled_forges, 2);
    assert_eq!(success.counters.upserted, 3);
    assert!(
        published
            .snapshot
            .entries
            .iter()
            .any(|entry| entry.package == "external")
    );
    assert!(lock_queue(&state.queue).find("external").is_some());
    assert!(breaker_path.exists());
    assert!(AuthBreaker::load(&breaker_path, cycle_started, &|_| FP.to_string()).is_tripped());
    // A requested wake that also cannot build the OBS
    // client records no poll attempt. Re-seed the old-dated
    // prior success first: against the ordinary cycle's
    // just-stamped skipped state, recording the same skip
    // again within the same second would be invisible, so
    // equality there would not pin the guard.
    let releaser_audit = state.load_releaser_audit(lock_queue(&state.queue).is_shadow());
    state.publish(
        &lock_queue(&state.queue),
        &lock_observer(&state.observer),
        Some(PollAttempt::succeeded(
            prior_poll_at,
            PollSummary {
                items: 7,
                polled_forges: 2,
                upserted: 3,
                ..Default::default()
            },
        )),
        CycleStatus::default(),
        releaser_audit,
    );
    let seeded_poll = state.read_published().unwrap().poll.unwrap();
    {
        let queue = lock_queue(&state.queue);
        let auth_breaker = AuthBreaker::load(&breaker_path, cycle_started, &|_| FP.to_string());
        finish_cycle_without_obs_client(
            &state,
            queue,
            true,
            &live(),
            None,
            crate::config::TrustMode::Agent,
            cycle_started + 1,
            &auth_breaker,
            &breaker_path,
            true,
        );
    }
    let published = state.read_published().unwrap();
    assert!(!published.cycle.in_progress);
    assert_eq!(published.cycle.started_at, Some(cycle_started + 1));
    assert_eq!(published.poll.as_ref(), Some(&seeded_poll));
    let mut queue = state
        .queue
        .try_lock()
        .expect("next cycle can take the queue");
    state.mark_cycle_started(cycle_started + 1);
    state.watch_cycle(&mut queue, true);
    assert!(queue.on_progress.is_some());
    assert!(state.read_published().unwrap().cycle.in_progress);
}

/// The `now` for the hygiene wiring tests.
const HYGIENE_NOW: u64 = 1_700_000_000;

/// The config for the hygiene wiring tests: a weekly timer.
/// The swept project comes from the stubbed membership lookup
/// (bob maintains home:alice); `hygiene_projects` is the
/// exclusion list now, so it stays empty here.
fn hygiene_config() -> Config {
    load_config_text("cleanup_interval_hours: 168\n").unwrap()
}

/// An OBS client over a fake, with credentials (the sweeps fail
/// closed without them).
fn obs_with_creds(http: &FakeHttpClient) -> SshObsClient<'_> {
    crate::test_support::test_obs_client_as(http, "bob")
}

/// `home:alice` meta: one obsolete repository
/// (openSUSE_Leap_15.6, path target gone) and two live ones.
fn alice_meta() -> String {
    concat!(
        // bob maintains the project: the membership lookup
        // reads the role from this meta, so the stub names him
        // maintainer — the sweeps read repositories only.
        "<project name=\"home:alice\">",
        "<person userid=\"bob\" role=\"maintainer\"/>",
        "<repository name=\"openSUSE_Leap_15.6\">",
        "<path project=\"openSUSE:Leap:15.6\" repository=\"standard\"/>",
        "<arch>x86_64</arch></repository>",
        "<repository name=\"openSUSE_Leap_15.5\">",
        "<path project=\"openSUSE:Leap:15.5\" repository=\"standard\"/>",
        "<arch>x86_64</arch></repository>",
        "<repository name=\"openSUSE_Tumbleweed\">",
        "<path project=\"openSUSE:Factory\" repository=\"snapshot\"/>",
        "<arch>x86_64</arch></repository>",
        "</project>"
    )
    .to_string()
}

/// Build results for `home:alice`: `broken` failed in every
/// repository, x86_64.
fn alice_results() -> String {
    let mut out = String::from("<resultlist state=\"abc\">");
    for repo in [
        "openSUSE_Leap_15.6",
        "openSUSE_Leap_15.5",
        "openSUSE_Tumbleweed",
    ] {
        out.push_str("<result project=\"home:alice\" repository=\"");
        out.push_str(repo);
        out.push_str("\" arch=\"x86_64\" code=\"published\" state=\"published\" dirty=\"false\">");
        out.push_str("<status package=\"broken\" code=\"failed\"/></result>");
    }
    out.push_str("</resultlist>");
    out
}

/// The job-history URL for `broken` in `repo`.
fn jobhist_url(repo: &str) -> String {
    format!(
        "https://api.opensuse.org/build/home:alice/{repo}/x86_64/_jobhistory?package=broken&limit=200"
    )
}

/// One old failed job, no success in the threshold.
fn jobhist_xml(endtime: u64) -> String {
    format!(
        "<jobhistlist><jobhist repository=\"r\" arch=\"x86_64\" package=\"p\" \
        endtime=\"{endtime}\" code=\"failed\"/></jobhistlist>"
    )
}

/// The accepted-submit-request search URL for `broken` (the
/// never-integrated check).
fn accepted_search_url() -> String {
    "https://api.opensuse.org/search/request?match=source%5B%40package%3D%27broken%27%5D%20and%20state%5B%40name%3D%27accepted%27%5D%20and%20action%5B%40type%3D%27submit%27%5D"
        .to_string()
}

/// The delete URL geectl builds for the hygiene delete (see
/// `tests/test_hygiene.rs` for the encoding).
const DELETE_URL: &str = "https://api.opensuse.org/source/home:alice/broken?comment=freshcrab%20hygiene%3A%20long-broken%20package%2C%20never%20integrated%20%28no%20successful%20build%20in%2090%20days%29";

/// The open-requests search URL geectl builds for the delete
/// pre-check.
fn open_requests_url() -> String {
    let http = FakeHttpClient::new();
    let obs = obs_with_creds(&http);
    obs.package_requests_search_url("home:alice", "broken")
        .unwrap()
}
/// The devel-package search URL the delete guard reads
/// (search_packages_by_devel_package): the packages naming
/// home:alice/broken as their devel package. No geectl URL
/// builder exists for it, so the URL is literal — it must match
/// the match expression geectl builds.
fn devel_package_search_url() -> String {
    "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Aalice%27%20and%20devel%2F%40package%3D%27broken%27"
        .to_string()
}

/// Canned OBS responses for a hygiene sweep of `home:alice`.
fn hygiene_http() -> FakeHttpClient {
    let cutoff = HYGIENE_NOW - BROKEN_DURATION_SECS;
    FakeHttpClient::new()
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory></directory>",
        )
        .with(
            // The membership lookup for bob: no groups, one
            // maintained project (home:alice). The search page
            // is short, so the paged read stops after it.
            "https://api.opensuse.org/group?login=bob",
            "<directory></directory>",
        )
        .with(
            "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
            "<collection matches=\"1\"><project name=\"home:alice\"><title>home:alice</title></project></collection>",
        )
        .with(
            "https://api.opensuse.org/source/home:alice/_meta",
            &alice_meta(),
        )
        .with(
            "https://api.opensuse.org/source/home:alice",
            "<directory><entry name=\"broken\"/></directory>",
        )
        .with(
            "https://api.opensuse.org/build/home:alice/_result?multibuild=1&locallink=1",
            &alice_results(),
        )
        .with(
            &jobhist_url("openSUSE_Leap_15.6"),
            &jobhist_xml(cutoff - 1000),
        )
        .with(
            &jobhist_url("openSUSE_Leap_15.5"),
            &jobhist_xml(cutoff - 1000),
        )
        .with(
            &jobhist_url("openSUSE_Tumbleweed"),
            &jobhist_xml(cutoff - 1000),
        )
        .with(
            &accepted_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with(
            // The delete guard refuses deleting a package that is
            // the devel package of another package; empty means
            // broken is nobody's devel package, so the delete
            // proceeds.
            &devel_package_search_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with(
            // The delete-rdeps judge: clear on every
            // repository cell of home:alice on a judged
            // arch (the Leap repositories included, not
            // only the Tumbleweed one).
            "https://api.opensuse.org/build/home:alice/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=broken",
            "<builddepinfo/>",
        )
        .with(
            "https://api.opensuse.org/build/home:alice/openSUSE_Leap_15.6/x86_64/_builddepinfo?view=revpkgnames&package=broken",
            "<builddepinfo/>",
        )
        .with(
            "https://api.opensuse.org/build/home:alice/openSUSE_Leap_15.5/x86_64/_builddepinfo?view=revpkgnames&package=broken",
            "<builddepinfo/>",
        )
        .with(
            // The delete guard also unions the Factory
            // devel-packages index; broken is recorded there with
            // no devel project, so the union finds nothing and
            // the delete proceeds.
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "broken\n",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:15.6/_meta",
            concat!(
                "<project name=\"openSUSE:Leap:15.6\">",
                "<repository name=\"ports\">",
                "<path project=\"openSUSE:Leap:15.6\" repository=\"ports\"/>",
                "<arch>x86_64</arch></repository></project>"
            ),
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Leap:15.5/_meta",
            concat!(
                "<project name=\"openSUSE:Leap:15.5\">",
                "<repository name=\"standard\">",
                "<path project=\"openSUSE:Leap:15.5\" repository=\"standard\"/>",
                "<arch>x86_64</arch></repository></project>"
            ),
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/_meta",
            concat!(
                "<project name=\"openSUSE:Factory\">",
                "<repository name=\"snapshot\">",
                "<path project=\"openSUSE:Factory\" repository=\"snapshot\"/>",
                "<arch>x86_64</arch></repository></project>"
            ),
        )
}

/// The shared fixture, but with the Leap 15.6 target project
/// 404ing: the obsolete repository's reason is ambiguous, so
/// it must be notified but never enforced.
fn hygiene_http_ambiguous() -> FakeHttpClient {
    hygiene_http().with_status(
        "https://api.opensuse.org/source/openSUSE:Leap:15.6/_meta",
        404,
        "",
    )
}

/// Notify the seeded due entries with their first-seen time as
/// fingerprint and flush, the way the qualification cycle did —
/// the hold gate enforces only delivered notifications. The
/// reasons must be the exact ones the sweep produces for the
/// fixture (the package's `stale_reason`, the repository's
/// notified reason with its path target): the reason is part
/// of the dedup key, so a mismatched reason would not match
/// the hold's rebuilt event. `flush_dry` is the mode to flush
/// with: live sends (delivered), dry only notes (never sent).
/// The package evidence the fixture sweep produces for
/// `broken`: the stale reason the hold rebuilds — the
/// notified reason a seeded first-seen record must carry, or
/// the entry re-qualifies on changed evidence instead of
/// going due.
fn seeded_stale() -> crate::cleanup::QualifiedStale {
    crate::cleanup::QualifiedStale {
        project: "home:alice".to_string(),
        package: "broken".to_string(),
        in_factory: false,
        failures: vec![
            crate::hygiene::RepoFailure {
                repository: "openSUSE_Leap_15.6".to_string(),
                codes: vec!["failed".to_string()],
                last_success_unix: None,
            },
            crate::hygiene::RepoFailure {
                repository: "openSUSE_Leap_15.5".to_string(),
                codes: vec!["failed".to_string()],
                last_success_unix: None,
            },
        ],
    }
}

fn seeded_package_reason() -> String {
    stale_reason(&seeded_stale())
}

fn notify_seeded(queue: &mut Queue, seen: u64, repo_reason: &str, flush_dry: &DryRun) {
    // The package reason is built with the same helper the
    // sweep uses, so a wording change in `stale_reason` does
    // not silently mismatch the hold's rebuilt event.
    let stale = seeded_stale();
    assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
        "home:alice",
        "broken",
        &stale_reason(&stale),
        seen
    )));
    assert!(queue.notifier().notify(&NotifyEvent::hygiene_repository(
        "home:alice",
        "openSUSE_Leap_15.6",
        repo_reason,
        seen
    )));
    queue.notifier().flush(flush_dry);
}

#[test]
fn cleanup_disabled_notifier_records_no_first_seen() {
    // A disabled notifier records nothing, so with no
    // notification channel configured nothing becomes due and
    // nothing is enforced — the grace period must never run
    // for an entry the maintainer was not told about.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue.set_notifier(Notifier::with_urls(
        None,
        None,
        Arc::new(FakeHttpClient::new()),
    ));
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let run = run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    assert!(queue.hygiene_first_seen().is_empty());
    // Both qualified entries stand unrecorded, counted by
    // cause and published in the snapshot beside the empty
    // findings, so the section cannot read clean over them.
    assert_eq!(run.unrecorded_qualified, 2);
    assert_eq!(
        queue.hygiene_unrecorded(),
        crate::queue::HygieneUnrecorded {
            notifier_disabled: 2,
            notify_suppressed: 0,
            duplicate: 0,
        }
    );
    let snapshot = crate::api::QueueSnapshot::from_queue_at(&queue, HYGIENE_NOW);
    assert!(snapshot.hygiene.findings.is_empty());
    assert_eq!(snapshot.hygiene.unrecorded_total(), 2);
    assert_eq!(snapshot.hygiene.unrecorded_notifier_disabled, 2);
}

#[test]
fn cleanup_notify_human_records_unrecorded_counts() {
    // Notify trust human suppresses the notice: like a
    // disabled notifier it records no first-seen, and the
    // qualified entries stand counted as unrecorded by
    // that cause instead of vanishing from the published
    // hygiene state.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    notifier.set_trust_mode(crate::config::TrustMode::Human);
    queue.set_notifier(notifier);
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let run = run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    assert!(queue.hygiene_first_seen().is_empty());
    assert_eq!(run.unrecorded_qualified, 2);
    assert_eq!(
        queue.hygiene_unrecorded(),
        crate::queue::HygieneUnrecorded {
            notifier_disabled: 0,
            notify_suppressed: 2,
            duplicate: 0,
        }
    );
    let snapshot = crate::api::QueueSnapshot::from_queue_at(&queue, HYGIENE_NOW);
    assert_eq!(snapshot.hygiene.unrecorded_notify_suppressed, 2);
}

#[test]
fn cleanup_enabled_notifier_records_first_seen_and_notifies() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, client) = test_notifier();
    queue.set_notifier(notifier);
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    let first_seen = queue.hygiene_first_seen();
    assert_eq!(first_seen.len(), 2);
    assert_eq!(
        first_seen.get("pkg:home:alice/broken"),
        Some(&HygieneFirstSeen {
            first_seen: HYGIENE_NOW,
            notified_reason: seeded_package_reason(),
            held_never_enforce: false,
        })
    );
    assert_eq!(
        first_seen.get("repo:home:alice/openSUSE_Leap_15.6"),
        Some(&HygieneFirstSeen {
            first_seen: HYGIENE_NOW,
            notified_reason: "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
                .to_string(),
            held_never_enforce: false,
        })
    );
    // The notifications were recorded: flushing sends them to
    // both channels.
    queue.notifier().flush(&live());
    let posted = client.posted();
    assert!(
        posted
            .iter()
            .any(|(_, body)| body.contains("home:alice/broken"))
    );
    assert!(
        posted
            .iter()
            .any(|(_, body)| body.contains("home:alice/openSUSE_Leap_15.6"))
    );
}

#[test]
fn cleanup_clears_first_seen_for_enforced_entries() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    // Both entries are due: first seen more than a grace
    // period ago.
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    // The notifications were delivered at first-seen time: the
    // hold gate enforces only delivered notifications.
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &live(),
    );
    let http = hygiene_http()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    // Both landed, so their first-seen records are cleared: a
    // stale sweep read cannot re-attempt the deletes.
    assert!(queue.hygiene_first_seen().is_empty());
    assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
    assert_eq!(http.puts().len(), 1);
}

#[test]
fn cleanup_not_due_records_no_trigger() {
    // Neither the timer nor the threshold is due, so no trigger
    // fires: the run records no trigger, sweeps nothing, and
    // leaves the last-run time alone.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue.set_cleanup_last_run(Some(HYGIENE_NOW - 1000), &live());
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let run = run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    assert_eq!(run.trigger, None);
    assert!(!run.swept);
    assert_eq!(run.newly_qualified, 0);
    assert_eq!(run.due, 0);
    assert_eq!(run.held, 0);
    assert_eq!(run.prev_last_run, Some(HYGIENE_NOW - 1000));
    assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW - 1000));
}

#[test]
fn cleanup_failed_project_resolution_records_trigger() {
    // The timer is due but no project can be resolved: the run
    // records the trigger that fired, sweeps nothing, and leaves
    // the last-run time alone — the caller can tell a trigger
    // fired from a run where nothing was due.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    // No canned membership responses: the lookup fails at the
    // group directory, so the resolution fails closed and
    // nothing is swept.
    let http = FakeHttpClient::new();
    let obs = obs_with_creds(&http);
    let config = load_config_text("cleanup_interval_hours: 168\n").unwrap();
    let run = run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    assert_eq!(run.trigger, Some(CleanupTrigger::Timer));
    assert!(!run.swept);
    assert_eq!(run.newly_qualified, 0);
    assert_eq!(run.due, 0);
    assert_eq!(run.prev_last_run, None);
    assert_eq!(queue.cleanup_last_run(), None);
}

#[test]
fn cleanup_defers_after_live_to_dry_reload_until_shadow() {
    // Live-to-dry reload: the gate is dry over the live
    // fork, so cleanup scheduling state (last run,
    // failure backoff) cannot advance in the live store.
    // The sweep defers until a restart opens the shadow
    // instead of re-sweeping OBS every cycle on an
    // overdue timer, success or failure alike.
    for failing in [false, true] {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
        let (notifier, _client) = test_notifier();
        queue.set_notifier(notifier);
        let http = if failing {
            hygiene_http().with_status("https://api.opensuse.org/source/home:alice", 500, "")
        } else {
            hygiene_http()
        };
        let obs = obs_with_creds(&http);
        let config = hygiene_config();
        let dry_run = DryRun::new(false);
        assert!(apply_dry_run_reload(&dry_run, true, queue.is_shadow()));
        for cycle in 0..2 {
            let run = run_cleanup_if_due(
                &obs,
                &config,
                &mut queue,
                path.to_str().unwrap(),
                HYGIENE_NOW + cycle * 60,
                crate::live_gate::LiveGate::ReportOnly.may_act(),
                &dry_run,
            );
            assert_eq!(run.trigger, None, "failing={failing} cycle={cycle}");
            assert!(!run.swept, "failing={failing} cycle={cycle}");
        }
        assert!(
            http.gets().is_empty(),
            "failing={failing}: {:?}",
            http.gets()
        );
        assert!(
            http.authed_gets().is_empty(),
            "failing={failing}: {:?}",
            http.authed_gets()
        );
        assert_eq!(queue.cleanup_last_run(), None);
        assert_eq!(queue.cleanup_failure_count(), 0);
        assert_eq!(queue.cleanup_retry_after(), None);
        assert!(queue.hygiene_first_seen().is_empty());
    }
}

#[test]
fn manual_runs_when_timer_and_threshold_not_due() {
    // The manual trigger is always due: a starter run sweeps
    // even when the timer just ran and the store is under
    // threshold. The run still counts as a run: it sets the
    // last-run time, so the daemon's timer restarts from it.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    // An older last-run: the timer is not due, and the
    // assertion below can only pass when the manual run
    // actually advances the last-run time to now.
    queue.set_cleanup_last_run(Some(HYGIENE_NOW - 1000), &live());
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
    let run = run_cleanup_manual(
        &obs,
        &mut queue,
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
        &projects,
    );
    assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
    assert_eq!(run.newly_qualified, 2);
    assert_eq!(run.due, 0);
    assert!(run.execution.deleted_packages.is_empty());
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
}

#[test]
fn manual_enforces_the_cli_project_not_the_config_project() {
    // The --project override selects the swept project: the
    // config excludes home:alice, but the CLI names it, so the
    // sweep runs in home:alice. If the body re-resolved with
    // empty overrides it would sweep nothing (the exclusion
    // would empty the lookup result) and report nothing
    // qualified — a live run would then enforce nowhere.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config =
        load_config_text("cleanup_interval_hours: 168\nhygiene_projects:\n  - home:alice\n")
            .unwrap();
    let projects =
        resolve_hygiene_projects_for_obs(&config, &["home:alice".to_string()], &obs).unwrap();
    assert_eq!(projects, vec!["home:alice".to_string()]);
    let run = run_cleanup_manual(
        &obs,
        &mut queue,
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
        &projects,
    );
    assert!(run.swept);
    assert_eq!(run.newly_qualified, 2);
    assert_eq!(queue.hygiene_first_seen().len(), 2);
}

#[test]
fn manual_failed_sweep_reports_not_run() {
    // A sweep that fails (OBS 500) is not a successful empty
    // run: swept is false, the report says ran false, and
    // nothing is recorded or timed — the failure backs off
    // instead of retrying the full sweep next cycle.
    // The failure is on the package listing, not the project
    // meta: the lookup reads the meta too, so a 500 there
    // would fail the resolution instead of the sweep.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let http = hygiene_http().with_status("https://api.opensuse.org/source/home:alice", 500, "");
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
    let run = run_cleanup_manual(
        &obs,
        &mut queue,
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
        &projects,
    );
    assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
    assert!(!run.swept);
    assert_eq!(run.newly_qualified, 0);
    assert_eq!(run.due, 0);
    assert!(queue.hygiene_first_seen().is_empty());
    assert_eq!(queue.cleanup_last_run(), None);
    assert_eq!(queue.cleanup_failure_count(), 1);
    assert_eq!(
        queue.cleanup_retry_after(),
        Some(HYGIENE_NOW + crate::cleanup::CLEANUP_FAILURE_BACKOFF_BASE_SECS)
    );
    let report = EnforcementReport::from_run(&run, true);
    assert!(!report.ran);
    // The manual starter saves even when the sweep failed:
    // the backoff the run recorded must reach disk, or the
    // automatic triggers re-run the failing sweep every
    // cycle. Reloaded from disk, the retry-after stands.
    assert!(save_after_cleanup(&mut queue, &live(), &run));
    let reloaded = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert_eq!(reloaded.cleanup_failure_count(), 1);
    assert_eq!(
        reloaded.cleanup_retry_after(),
        Some(HYGIENE_NOW + crate::cleanup::CLEANUP_FAILURE_BACKOFF_BASE_SECS)
    );
}

#[test]
fn record_cleanup_failure_backoff_persists_through_save() {
    // A resolution failure before sweeping (the manual
    // starter's shape) arms the same backoff, and the
    // save persists it; a failed save would restore the
    // previous backoff through the run's prev fields.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let run = record_cleanup_failure(&mut queue, HYGIENE_NOW, CleanupTrigger::Manual, &live());
    assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
    assert!(!run.swept);
    assert_eq!(run.prev_backoff, CleanupBackoff::cleared());
    assert!(save_after_cleanup(&mut queue, &live(), &run));
    let reloaded = Queue::open_read(path.to_str().unwrap()).unwrap();
    assert_eq!(reloaded.cleanup_failure_count(), 1);
    assert_eq!(
        reloaded.cleanup_retry_after(),
        Some(HYGIENE_NOW + crate::cleanup::CLEANUP_FAILURE_BACKOFF_BASE_SECS)
    );
}

#[test]
fn manual_live_enforces_due_entries() {
    // A live manual run enforces due entries through the same
    // body as the daemon triggers: deletes and removals land,
    // first-seen records clear.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &live(),
    );
    let http = hygiene_http()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
    let run = run_cleanup_manual(
        &obs,
        &mut queue,
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
        &projects,
    );
    assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
    assert_eq!(run.due, 2);
    assert_eq!(
        run.execution.deleted_packages,
        vec!["pkg:home:alice/broken".to_string()]
    );
    assert_eq!(
        run.execution.removed_repositories,
        vec!["repo:home:alice/openSUSE_Leap_15.6".to_string()]
    );
    assert!(queue.hygiene_first_seen().is_empty());
    assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
    assert_eq!(http.puts().len(), 1);
}

#[test]
fn manual_holds_due_entries_with_undelivered_notifications() {
    // Both entries are due by grace, but their notifications
    // were never delivered (no notify, no flush): the manual
    // run sweeps, holds both, and enforces nothing — the sweep
    // ran, so the report says ran with held 2, not an empty
    // success. The held entries keep first-seen.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    let http = hygiene_http()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
    let run = run_cleanup_manual(
        &obs,
        &mut queue,
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
        &projects,
    );
    assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
    assert!(run.swept);
    assert_eq!(run.held, 2);
    assert_eq!(run.due, 0);
    assert!(run.execution.deleted_packages.is_empty());
    assert!(run.execution.removed_repositories.is_empty());
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
    assert_eq!(queue.hygiene_first_seen().len(), 2);
}

#[test]
fn manual_dry_run_skips_enforcement() {
    // A dry manual run lists the due entries instead of
    // executing them: first-seen records stay, so the entries
    // are still due when live.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &live(),
    );
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let projects = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap();
    let run = run_cleanup_manual(
        &obs,
        &mut queue,
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
        &projects,
    );
    assert_eq!(run.trigger, Some(CleanupTrigger::Manual));
    assert_eq!(run.due, 2);
    assert_eq!(run.execution.skipped_dry_run.len(), 2);
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
}

#[test]
fn rollback_hygiene_first_seen_drops_only_the_given_keys() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        1000,
        String::new(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "pkg:home:alice/other".to_string(),
        1000,
        String::new(),
        false,
        &live(),
    );
    rollback_hygiene_first_seen(
        &mut queue,
        &[("pkg:home:alice/broken".to_string(), None)],
        &live(),
    );
    assert!(
        !queue
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/broken")
    );
    assert!(
        queue
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/other")
    );
}

#[test]
fn rollback_hygiene_first_seen_restores_replaced_record() {
    // The entry was first-seen long ago for old evidence; the
    // run re-qualified it on new evidence, replacing the
    // record. A failed save must put the old record back, not
    // drop the entry's history: the old notification was
    // already delivered, and dropping it would restart the
    // grace and re-notify from scratch.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        1000,
        "long-broken in openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
            .to_string(),
     false,
     &live(),
);
    let replaced = queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        2000,
        "long-broken in openSUSE_Slowroll (failed), openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
            .to_string(),
     false,
     &live(),
);
    rollback_hygiene_first_seen(
        &mut queue,
        &[("pkg:home:alice/broken".to_string(), replaced)],
        &live(),
    );
    assert_eq!(
        queue
            .hygiene_first_seen()
            .get("pkg:home:alice/broken"),
        Some(&HygieneFirstSeen {
            first_seen: 1000,
            notified_reason: "long-broken in openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
                .to_string(),
            held_never_enforce: false,
        })
    );
}

#[test]
fn cleanup_failed_entries_keep_first_seen() {
    // Both entries are due but the enforcement fails (no
    // canned delete or meta write): the first-seen records
    // stay, so the next trigger retries them.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    // The notifications were delivered at first-seen time: the
    // hold gate enforces only delivered notifications.
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &live(),
    );
    let http = hygiene_http().with(
        &open_requests_url(),
        "<collection matches=\"0\"></collection>",
    );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    // Enforcement was genuinely attempted (and failed): the
    // delete and the meta write were both tried.
    assert!(!http.deletes().is_empty());
    assert!(!http.puts().is_empty());
}

#[test]
fn cleanup_dry_run_keeps_first_seen_for_due_entries() {
    // Due entries in a dry run are listed, not executed: their
    // first-seen records stay, so they are still due when live.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    // The notifications were delivered at first-seen time: the
    // hold gate enforces only delivered notifications.
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &live(),
    );
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
}

#[test]
fn cleanup_dry_run_note_does_not_satisfy_live_hold() {
    // A dry-run preview is not a delivery: entries noted in
    // dry cycles and then run live — a dry-to-live config flip
    // mid-run — are held, not enforced, until a live send
    // lands them in `sent`.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    // Noted in a dry cycle, never sent to any channel.
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &DryRun::new(true),
    );
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
}

#[test]
fn cleanup_dry_run_hold_counts_noted_entries() {
    // A dry-run preview counts toward the hold when
    // enforcement is dry itself: entries noted in a dry cycle
    // are listed, not held, so the hold does not re-queue
    // them. (The live run is the mirror image: a note never
    // satisfies a live hold — see
    // `cleanup_dry_run_note_does_not_satisfy_live_hold`.)
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    // Noted in a dry cycle, never sent to any channel.
    notify_seeded(
        &mut queue,
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &DryRun::new(true),
    );
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    // Listed (dry run), not held: first-seen kept, nothing
    // enforced, and nothing re-queued — a held entry would
    // have been re-notified into pending.
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
    assert_eq!(queue.notifier().pending_len(), 0);
}

#[test]
fn cleanup_reason_flip_holds_until_new_evidence_delivered() {
    // An entry told one reason and then swept with another is
    // held until the new evidence is delivered: the maintainer
    // was told the repo was a candidate, not the evidence that
    // actually triggers the delete. The package, whose evidence
    // did not change, is enforced while the repository holds.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let seen = HYGIENE_NOW - CLEANUP_GRACE_SECS - 1;
    let ambiguous_repo_reason = format!(
        "{} (path openSUSE:Leap:15.6/standard)",
        crate::hygiene::AMBIGUOUS_TARGET_PROJECT_REASON
    );
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        seen,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        seen,
        ambiguous_repo_reason.clone(),
        false,
        &live(),
    );
    // Delivered under the ambiguous reason.
    notify_seeded(&mut queue, seen, &ambiguous_repo_reason, &live());
    // The target project is now visible but the repository is
    // missing: the reason flips to the definitive one.
    let http = hygiene_http()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    // The package delete was attempted; the repository removal
    // was not — its evidence changed and was never delivered.
    assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
    assert!(http.puts().is_empty());
    assert!(
        queue
            .hygiene_first_seen()
            .contains_key("repo:home:alice/openSUSE_Leap_15.6")
    );
}

#[test]
fn save_after_cleanup_flushes_and_keeps_first_seen_on_success() {
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, client) = test_notifier();
    queue.set_notifier(notifier);
    assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
        "home:alice",
        "broken",
        "long-broken",
        HYGIENE_NOW
    )));
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW,
        String::new(),
        false,
        &live(),
    );
    // The cleanup run set the last-run time before the save, so
    // the save persists it.
    queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
    assert!(save_after_cleanup(
        &mut queue,
        &live(),
        &CleanupRun {
            newly_recorded: vec![("pkg:home:alice/broken".to_string(), None)],
            prev_last_run: Some(1000),
            prev_backoff: CleanupBackoff::cleared(),
            prev_unrecorded: crate::queue::HygieneUnrecorded::default(),
            unrecorded_qualified: 0,
            trigger: None,
            swept: true,
            auth_rejected: None,
            held: 0,
            newly_qualified: 0,
            due: 0,
            execution: ExecutionReport::default()
        }
    ));
    assert!(!client.posted().is_empty());
    assert!(
        queue
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/broken")
    );
    // The save kept the last-run time the run set.
    assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
}

#[test]
fn finish_cycle_saves_when_the_poll_or_pipeline_failed() {
    let _clock = crate::observer::PinnedToday::pin();
    // A filed forward whose inline save failed leaves the
    // filed decision in memory only: the cycle-end flush must
    // not report clean without persisting it, or the next
    // cycle's reload drops the decision and the forward
    // refiles.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    queue.save(&live()).unwrap();
    queue.record_decision(
        DecisionRecord {
            package: "foo".to_string(),
            decision: "filed".to_string(),
            landed_id: Some("1400001".to_string()),
            at: now_iso(),
            instance: String::new(),
        },
        &live(),
    );
    let run = CleanupRun::not_run(&queue, None);
    assert!(finish_cycle(&mut queue, &live(), &run, true, true, false));
    // The rescue save landed the mutation: the next cycle's
    // reload keeps it.
    queue.load().unwrap();
    assert_eq!(queue.decisions().len(), 1);
    assert_eq!(queue.decisions()[0].package, "foo");
    assert_eq!(queue.decisions()[0].decision, "filed");
    assert_eq!(queue.srs_filed_today(), 1);
}

#[test]
fn finish_cycle_reports_dirty_when_the_rescue_save_fails() {
    // The rescue save fails too: the cycle must report dirty,
    // so the next cycle keeps the in-memory queue instead of
    // reloading from disk and dropping the mutation.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue.save(&live()).unwrap();
    queue.record_decision(
        DecisionRecord {
            package: "foo".to_string(),
            decision: "filed".to_string(),
            landed_id: Some("1400001".to_string()),
            at: now_iso(),
            instance: String::new(),
        },
        &live(),
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    let run = CleanupRun::not_run(&queue, None);
    assert!(!finish_cycle(&mut queue, &live(), &run, true, true, false));
    // The mutation is still in memory for the next cycle.
    assert_eq!(queue.decisions().len(), 1);
}

#[test]
fn finish_cycle_flushes_without_saving_when_nothing_failed() {
    // The flush shortcut stays: with no mid-cycle failure the
    // poll ingest, dispatcher, and submitter already saved
    // every mutation of theirs, so the cycle-end save would
    // persist nothing and its failure path would discard the
    // submitter's notifications for filings that already
    // landed.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    queue.save(&live()).unwrap();
    queue.record_decision(
        DecisionRecord {
            package: "foo".to_string(),
            decision: "filed".to_string(),
            landed_id: Some("1400001".to_string()),
            at: now_iso(),
            instance: String::new(),
        },
        &live(),
    );
    let run = CleanupRun::not_run(&queue, None);
    assert!(finish_cycle(&mut queue, &live(), &run, true, false, false));
    // The flush persisted nothing: the reload drops the
    // unsaved in-memory mutation, as before.
    queue.load().unwrap();
    assert!(queue.decisions().is_empty());
}

#[test]
fn finish_cycle_saves_when_the_last_cycle_record_changed() {
    // A changed last-cycle dispatch record forces the
    // cycle-end save even when nothing else in the cycle
    // mutated the store: the status view reads the record
    // from the file, so a skipped save would leave it
    // reading the cycle before.
    let dir = crate::test_support::test_tempdir().unwrap();
    let mut queue = tmp_queue(dir.path());
    queue.save(&live()).unwrap();
    let changed = queue.record_last_cycle_dispatch(
        now_unix(),
        std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 1,
                skipped: 0,
                cap_stopped: 0,
            },
        )]),
        &live(),
    );
    assert!(changed);
    let run = CleanupRun::not_run(&queue, None);
    assert!(finish_cycle(&mut queue, &live(), &run, true, false, true));
    // The save landed the record: the reload keeps it.
    queue.load().unwrap();
    let record = queue
        .last_cycle_dispatch()
        .expect("last-cycle record persisted");
    assert_eq!(record.by_forge.len(), 1);
    assert_eq!(
        record
            .by_forge
            .get("obs/default")
            .expect("obs/default counts")
            .dispatched,
        1
    );
}

#[test]
fn pipeline_by_forge_line_names_an_empty_cycle() {
    // An empty cycle logs a line too: the store records the
    // pass, so the log must say the pass dispatched nothing
    // instead of saying nothing at all.
    assert_eq!(
        pipeline_by_forge_line(&std::collections::BTreeMap::new()),
        "pipeline by forge: none dispatched or skipped"
    );
    let by_forge = std::collections::BTreeMap::from([(
        "obs/default".to_string(),
        crate::dispatcher::ForgeDispatchCounts {
            dispatched: 2,
            skipped: 1,
            cap_stopped: 0,
        },
    )]);
    assert_eq!(
        pipeline_by_forge_line(&by_forge),
        "pipeline by forge: obs/default dispatched 2 skipped 1 cap-stopped 0"
    );
}

#[test]
fn save_after_cleanup_rolls_back_first_seen_on_failure() {
    // Force the save to fail: the queue path becomes a
    // directory, so the atomic rename fails.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, client) = test_notifier();
    queue.set_notifier(notifier);
    assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
        "home:alice",
        "broken",
        "long-broken",
        HYGIENE_NOW
    )));
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW,
        String::new(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "pkg:home:alice/other".to_string(),
        HYGIENE_NOW,
        String::new(),
        false,
        &live(),
    );
    // The save creates the file, so remove it first.
    queue.set_cleanup_last_run(Some(1000), &live());
    queue.save(&live()).unwrap();
    // The cleanup run set the last-run time before the save.
    queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(!save_after_cleanup(
        &mut queue,
        &live(),
        &CleanupRun {
            newly_recorded: vec![("pkg:home:alice/broken".to_string(), None)],
            prev_last_run: Some(1000),
            prev_backoff: CleanupBackoff::cleared(),
            prev_unrecorded: crate::queue::HygieneUnrecorded::default(),
            unrecorded_qualified: 0,
            trigger: None,
            swept: true,
            auth_rejected: None,
            held: 0,
            newly_qualified: 0,
            due: 0,
            execution: ExecutionReport::default()
        }
    ));
    // The pending event was discarded, not sent, and only the
    // recorded key was rolled back.
    assert!(client.posted().is_empty());
    assert!(
        !queue
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/broken")
    );
    assert!(
        queue
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/other")
    );
    // A failed save restores the last-run time the run
    // replaced, so the next cycle's timer is still due.
    assert_eq!(queue.cleanup_last_run(), Some(1000));
    let _ = std::fs::remove_dir(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.to_str().unwrap()));
}

#[test]
fn save_after_cleanup_restores_replaced_record_on_failure() {
    // The run re-qualified an entry on new evidence, replacing
    // a record that was already notified and saved. A failed
    // save must put the old record back, not drop the entry's
    // history: the old notification was already delivered, and
    // dropping it would restart the grace and re-notify from
    // scratch.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, client) = test_notifier();
    queue.set_notifier(notifier);
    assert!(queue.notifier().notify(&NotifyEvent::hygiene_package(
        "home:alice",
        "broken",
        "long-broken",
        HYGIENE_NOW
    )));
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        1000,
        "old reason".to_string(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "pkg:home:alice/other".to_string(),
        HYGIENE_NOW,
        String::new(),
        false,
        &live(),
    );
    // The save creates the file, so remove it first.
    queue.set_cleanup_last_run(Some(1000), &live());
    queue.save(&live()).unwrap();
    // The cleanup run set the last-run time before the save, so
    // the save persists it.
    queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
    // The run re-qualified the entry on new evidence, replacing
    // the saved record.
    let replaced = queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW,
        "new reason".to_string(),
        false,
        &live(),
    );
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(!save_after_cleanup(
        &mut queue,
        &live(),
        &CleanupRun {
            newly_recorded: vec![("pkg:home:alice/broken".to_string(), replaced)],
            prev_last_run: Some(1000),
            prev_backoff: CleanupBackoff::cleared(),
            prev_unrecorded: crate::queue::HygieneUnrecorded::default(),
            unrecorded_qualified: 0,
            trigger: None,
            swept: true,
            auth_rejected: None,
            held: 0,
            newly_qualified: 0,
            due: 0,
            execution: ExecutionReport::default()
        }
    ));
    // The pending event was discarded, not sent, and the
    // replaced record was restored.
    assert_eq!(queue.notifier().pending_len(), 0);
    assert!(client.posted().is_empty());
    assert_eq!(
        queue.hygiene_first_seen().get("pkg:home:alice/broken"),
        Some(&HygieneFirstSeen {
            first_seen: 1000,
            notified_reason: "old reason".to_string(),
            held_never_enforce: false,
        })
    );
    assert!(
        queue
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/other")
    );
    // A failed save restores the last-run time the run
    // replaced, so the next cycle's timer is still due.
    assert_eq!(queue.cleanup_last_run(), Some(1000));
    let _ = std::fs::remove_dir(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.to_str().unwrap()));
}

#[test]
fn save_after_cleanup_restores_nonzero_backoff_on_failure() {
    // A queue already carrying a failure backoff: the run
    // changes both the retry deadline and the failure count,
    // the save fails, and both previous values come back —
    // not the default None/0 a fresh queue would restore.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    queue.set_cleanup_backoff(
        CleanupBackoff::failed(5000, std::num::NonZeroU32::new(3).unwrap()),
        &live(),
    );
    queue.set_cleanup_last_run(Some(1000), &live());
    queue.save(&live()).unwrap();
    // The run re-armed the backoff and advanced the timer.
    queue.set_cleanup_backoff(
        CleanupBackoff::failed(9999, std::num::NonZeroU32::new(4).unwrap()),
        &live(),
    );
    queue.set_cleanup_last_run(Some(HYGIENE_NOW), &live());
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(!save_after_cleanup(
        &mut queue,
        &live(),
        &CleanupRun {
            newly_recorded: Vec::new(),
            prev_last_run: Some(1000),
            prev_backoff: CleanupBackoff::failed(5000, std::num::NonZeroU32::new(3).unwrap(),),
            prev_unrecorded: crate::queue::HygieneUnrecorded {
                notifier_disabled: 2,
                notify_suppressed: 0,
                duplicate: 1,
            },
            unrecorded_qualified: 0,
            trigger: Some(CleanupTrigger::Timer),
            swept: false,
            auth_rejected: None,
            held: 0,
            newly_qualified: 0,
            due: 0,
            execution: ExecutionReport::default()
        }
    ));
    assert_eq!(queue.cleanup_retry_after(), Some(5000));
    assert_eq!(queue.cleanup_failure_count(), 3);
    assert_eq!(queue.cleanup_last_run(), Some(1000));
    // The unrecorded counts the run replaced come back too:
    // a failed save must not persist the new sweep's counts
    // over the last completed sweep's.
    assert_eq!(
        queue.hygiene_unrecorded(),
        crate::queue::HygieneUnrecorded {
            notifier_disabled: 2,
            notify_suppressed: 0,
            duplicate: 1,
        }
    );
    let _ = std::fs::remove_dir(&path);
    let _ = std::fs::remove_file(format!("{}.lock", path.to_str().unwrap()));
}

#[test]
fn cleanup_last_run_survives_reload_after_save() {
    // The last-run time is set before the cycle's save, so the
    // save persists it and the next cycle's reload reads it
    // back: setting it only in memory after the save would be
    // reverted by the reload and the timer would fire every
    // cycle.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let http = hygiene_http();
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    let run = run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::ReportOnly.may_act(),
        &live(),
    );
    assert_eq!(run.prev_last_run, None);
    assert!(save_after_cleanup(&mut queue, &live(), &run));
    assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
    // The next cycle reloads the store from disk: the last-run
    // time and the first-seen records survive it.
    maybe_reload_queue(&mut queue, true, &live());
    assert_eq!(queue.cleanup_last_run(), Some(HYGIENE_NOW));
    assert_eq!(queue.hygiene_first_seen().len(), 2);
}

#[test]
fn cleanup_holds_due_entries_with_undelivered_notifications() {
    // Both entries are due by grace, but their notifications
    // were never delivered (no notify, no flush): enforcement
    // is held, not run — a failing webhook must never let the
    // grace period run untold. The held entries
    // keep first-seen, and their notifications are re-queued
    // for this cycle's flush.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, client) = test_notifier();
    queue.set_notifier(notifier);
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        HYGIENE_NOW - CLEANUP_GRACE_SECS - 1,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    let http = hygiene_http()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    // Nothing was enforced: no delete, no meta write.
    assert!(http.deletes().is_empty());
    assert!(http.puts().is_empty());
    assert_eq!(queue.hygiene_first_seen().len(), 2);
    // The held notifications were re-queued: flushing sends
    // them, so the next trigger enforces once delivered.
    queue.notifier().flush(&live());
    let posted = client.posted();
    assert!(
        posted
            .iter()
            .any(|(_, body)| body.contains("home:alice/broken"))
    );
    assert!(
        posted
            .iter()
            .any(|(_, body)| body.contains("home:alice/openSUSE_Leap_15.6"))
    );
}

#[test]
fn cleanup_ambiguous_repo_is_notified_but_never_enforced() {
    // The target project 404s: the obsolete repository is
    // notified once but never enforced, even past grace and
    // with its notification delivered — a visibility or
    // permission regression must never delete a live
    // repository.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let seen = HYGIENE_NOW - CLEANUP_GRACE_SECS - 1;
    let ambiguous_repo_reason = format!(
        "{} (path openSUSE:Leap:15.6/standard)",
        crate::hygiene::AMBIGUOUS_TARGET_PROJECT_REASON
    );
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        seen,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        seen,
        ambiguous_repo_reason.clone(),
        false,
        &live(),
    );
    notify_seeded(&mut queue, seen, &ambiguous_repo_reason, &live());
    let http = hygiene_http_ambiguous()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete(DELETE_URL, "<status code=\"ok\"/>")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    // The package landed; the repository was never attempted.
    assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
    assert!(http.puts().is_empty());
    assert_eq!(queue.hygiene_first_seen().len(), 1);
    assert!(
        queue
            .hygiene_first_seen()
            .contains_key("repo:home:alice/openSUSE_Leap_15.6")
    );
    // The published finding carries the held state even
    // though this seeded record predates the held flag:
    // the ambiguous evidence itself judges it held.
    let snapshot = crate::api::QueueSnapshot::from_queue_at(&queue, HYGIENE_NOW);
    assert_eq!(snapshot.hygiene.findings.len(), 1);
    assert!(snapshot.hygiene.findings[0].held_never_enforce);
}

#[test]
fn cleanup_missing_package_is_already_gone() {
    // The package was deleted out from under the sweep: the
    // delete 404s, and that is already-gone, not a failure —
    // the entry's first-seen record is cleared instead of
    // being kept for retry.
    let dir = crate::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let (notifier, _client) = test_notifier();
    queue.set_notifier(notifier);
    let seen = HYGIENE_NOW - CLEANUP_GRACE_SECS - 1;
    queue.set_hygiene_first_seen(
        "pkg:home:alice/broken".to_string(),
        seen,
        seeded_package_reason(),
        false,
        &live(),
    );
    queue.set_hygiene_first_seen(
        "repo:home:alice/openSUSE_Leap_15.6".to_string(),
        seen,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)"
            .to_string(),
        false,
        &live(),
    );
    notify_seeded(
        &mut queue,
        seen,
        "target repository does not exist in target project (path openSUSE:Leap:15.6/standard)",
        &live(),
    );
    let http = hygiene_http()
        .with(
            &open_requests_url(),
            "<collection matches=\"0\"></collection>",
        )
        .with_delete_status(DELETE_URL, 404, "")
        .with_put(
            "https://api.opensuse.org/source/home:alice/_meta",
            "<status code=\"ok\"/>",
        );
    let obs = obs_with_creds(&http);
    let config = hygiene_config();
    run_cleanup_if_due(
        &obs,
        &config,
        &mut queue,
        path.to_str().unwrap(),
        HYGIENE_NOW,
        crate::live_gate::LiveGate::Live.may_act(),
        &live(),
    );
    // The delete was attempted and the package was already
    // gone; both entries landed, so no first-seen remains.
    assert_eq!(http.deletes(), vec![DELETE_URL.to_string()]);
    assert_eq!(http.puts().len(), 1);
    assert!(queue.hygiene_first_seen().is_empty());
}
