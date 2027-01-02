//! Dashboard rendering tests, moved with the HTML surface
//! from the daemon crate. The harness routes `/api/*` through
//! the daemon API route and HTML through the state DTO, the
//! same seam the two processes use in production.

use arc_swap::ArcSwap;
use freshcrab::api::escape_html;
use freshcrab::api::{
    ActivityQuery, CycleStatus, Item, ItemLookupError, activity_stats, age_text, budget_response,
    filtered_sorted_rows, grouped_tokens, item_from_query, record_row, resolve_activity_range,
    spend, utc_time,
};
use freshcrab::api::{
    ApiState, BudgetPanel, BudgetTake, DashboardSnapshot, HttpRequest, ListQuery, PublishedState,
    QueueRow, QueueSnapshot, Response, ScanCache, item_log, parse_query, route_api, state_dto,
};
use freshcrab::config::{Config, SharedModeBoundary};
use freshcrab::daemon::{PollAttempt, PollState, PollSummary};
use freshcrab::dispatcher::ForgeDispatchCounts;
use freshcrab::dry_run::DryRun;
use freshcrab::observer::{BudgetSnapshot, Observer, TokenAttribution};
use freshcrab::queue::day_key;
use freshcrab::queue::{
    DAY_SECS, DedupChecks, DispatchIntent, HandoffKind, HandoffProgress, HandoffRecord, ItemLock,
    LastCycleDispatch, PendingFiling, Queue, QueueEntry, UpdateKind, day_start, now_unix,
    parse_day,
};
use freshcrab::review_queue::{ReviewAction, ReviewRecord, format_cap};
use freshcrab::target::Target;
use freshcrab_ui::webui::{cohorts, render_activity};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

fn route_test(request: &HttpRequest, snapshot: &QueueSnapshot, config: &Config) -> Response {
    route_test_with_budget(request, snapshot, &canned_budget(), config)
}

fn route_test_with_budget(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    budget: &BudgetTake,
    config: &Config,
) -> Response {
    route_test_full(request, snapshot, budget, config, None, None, None)
}

/// The full route harness: the efficiency metrics, the
/// daemon-computed entry view, and the present-instance
/// set are the seams a caller seeds when the page under
/// test renders from them (the accessibility dump seeds
/// all three so no section renders behind an empty
/// fixture). `present` replaces the instance scan the
/// canned harness cannot run, warning included.
fn route_test_full(
    request: &HttpRequest,
    snapshot: &QueueSnapshot,
    budget: &BudgetTake,
    config: &Config,
    efficiency: Option<&freshcrab::api_dto::EfficiencyMetricsDto>,
    entry_view: Option<&freshcrab_api::EntryViewDto>,
    present: Option<&BTreeSet<String>>,
) -> Response {
    let mut dashboard = dashboard_for(snapshot, budget);
    if let Some(efficiency) = efficiency {
        dashboard.efficiency_metrics = efficiency.clone();
    }
    let panel = BudgetPanel::from_snapshots(&dashboard, config, None);
    if request.path.starts_with("/api/") {
        let dir = freshcrab::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let queue = Mutex::new(Queue::open(path.to_str().unwrap()).unwrap());
        let published = ArcSwap::from_pointee(PublishedState::default());
        return route_api(
            request,
            &dashboard,
            &panel,
            config,
            None,
            &mut ScanCache::default(),
            "config.yaml",
            &queue,
            path.to_str().unwrap(),
            &published,
            None,
            None,
            None,
            None,
            &freshcrab::worker_broker::BrokerState::default(),
            &SharedModeBoundary::default(),
        );
    }
    let mut state = if request.path == "/activity" {
        let mut projection = get("/api/state?include=activity");
        projection.query.extend_from_slice(&request.query);
        let response = route_test_with_budget(&projection, snapshot, budget, config);
        serde_json::from_str(&response.body).unwrap()
    } else {
        state_dto(
            &dashboard,
            config,
            None,
            &mut ScanCache::default(),
            None,
            None,
            false,
        )
    };
    if let Some(present) = present {
        state.instances.present = Some(present.clone());
        state.instances.warning = None;
    }
    let worker_log = snapshot
        .entries
        .iter()
        .find(|entry| {
            request
                .query
                .iter()
                .any(|(key, value)| key == "package" && value == &entry.package)
        })
        .and_then(item_log::initial_page);
    freshcrab_ui::webui::route_html(request, &state, worker_log.as_ref(), entry_view, true)
}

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
    route_api(
        request,
        &dashboard,
        &panel,
        config,
        None,
        &mut ScanCache::default(),
        "config.yaml",
        &state.queue,
        &state.queue_path,
        &state.published,
        dry_run_override,
        state.testing_override,
        remote,
        state.mutation_token.as_deref(),
        &state.broker_state,
        &state.mode_boundary,
    )
}

fn test_entry(package: &str, kind: UpdateKind) -> QueueEntry {
    QueueEntry::new(package, "1.0", "1.1", "test", &Target::Factory, kind)
}

#[test]
fn obs_build_renders_from_served_state_with_safe_links_and_wrapping() {
    let mut snapshot = canned_snapshot();
    let config = canned_config();
    let mut entry = test_entry("branch", UpdateKind::Routine);
    entry.status = "in_progress".into();
    entry.lock = Some(ItemLock::new("worker", now_unix()));
    let mut record = serde_json::to_value(entry).unwrap();
    record["obs_build"] = serde_json::json!({
        "run_id":"run", "instance":"default", "project":"home:me:branch",
        "package":"renamed", "revision":"abcd".repeat(8), "observed_at":now_unix()-601,
        "rows":[{"repository":"<script>","arch":"x86_64","state":"failed","revision_bound":true}],
        "omitted":2, "incomplete":true, "url":"javascript:alert(1)",
        "counts":{"failed":1,"running":2,"succeeded":0,"unknown":0,"pending":0},
        "checked_at":now_unix(),"submitted_at":1
    });
    snapshot.entries = vec![serde_json::from_value(record).unwrap()];
    let running = route_test(&get("/?tab=in-progress"), &snapshot, &config).body;
    assert!(running.contains("1 failed · stale") && running.contains(&"abcd".repeat(8)));
    assert!(running.contains("branch activity, revision unverified"));
    let html = route_test(
        &get("/item?kind=updater&package=branch"),
        &snapshot,
        &config,
    )
    .body;
    assert!(html.contains("<h2>OBS Branch Build</h2>"));
    assert!(rule_present(&html, "overflow-wrap: anywhere"));
    assert!(html.contains("translate=\"no\">default · home:me:branch/renamed"));
    assert!(html.contains("translate=\"no\">&lt;script&gt; / x86_64"));
    assert!(html.contains("worker-reported, revision unverified"));
    assert!(!html.contains("revision verified"));
    assert!(!html.contains("href=\"javascript:"));
    assert!(html.contains("2 targets omitted"));
    let mut record = serde_json::to_value(&snapshot.entries[0]).unwrap();
    let row = &mut record["obs_build"]["rows"][0];
    row["daemon_verified"] = true.into();
    row["flavor"] = "<debug>".into();
    row["state"] = "broken".into();
    snapshot.entries = vec![serde_json::from_value(record).unwrap()];
    let html = route_test(
        &get("/item?kind=updater&package=branch"),
        &snapshot,
        &config,
    )
    .body;
    assert!(html.contains("broken") && html.contains("revision verified"));
    assert!(html.contains(":&lt;debug&gt;"));
}

#[test]
fn in_progress_renders_dispatch_orphan_and_counts_pre_spawn_once() {
    // A dispatch intent without a spawn record renders as an
    // orphan row; the saved pre-spawn state (dispatcher lock
    // and its intent persisted together) is one dispatch, so
    // the total counts it once and no orphan row renders for
    // its run. A distinct extra run beside a lock still
    // renders and counts.
    let mut snapshot = canned_snapshot();
    let config = canned_config();
    let now = now_unix();
    let mut orphan = test_entry("orphan", UpdateKind::Routine);
    orphan.dispatch_intent = Some(DispatchIntent::new("run-orphan", "1700000000"));
    let mut prespawn = test_entry("prespawn", UpdateKind::Routine);
    prespawn.lock = Some(ItemLock::new("dispatcher", now));
    prespawn.dispatch_intent = Some(DispatchIntent::new("run-current", &now.to_string()));
    let mut extra = test_entry("extra", UpdateKind::Routine);
    extra.lock = Some(ItemLock::new("dispatcher", now));
    extra.dispatch_intent = Some(DispatchIntent::new("run-extra-owner", &now.to_string()));
    extra
        .dispatch_orphans
        .push(DispatchIntent::new("run-extra", &now.to_string()));
    snapshot.entries = vec![orphan, prespawn, extra];
    snapshot.reviews = Vec::new();
    let html = route_test(&get("/?tab=in-progress"), &snapshot, &config).body;
    assert!(
        html.contains("In progress (4)"),
        "total double-counted the pre-spawn dispatch; html was: {html}"
    );
    assert!(
        html.contains("dispatch-intent orphan") && html.contains("run-orphan"),
        "orphan row missing; html was: {html}"
    );
    assert!(
        html.contains("recorded 2023-11-14T22:13:20Z") && !html.contains("recorded 1700000000"),
        "orphan row must format the recorded epoch as UTC; html was: {html}"
    );
    assert!(
        html.contains("run-extra") && !html.contains("run-current"),
        "extra run missing or current intent rendered as orphan; html was: {html}"
    );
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
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        entries: vec![alpha, beta, gamma, delta, epsilon, zeta, nine],
        reviews: vec![one, two, three, four, five, six, seven, eight],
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

/// Whitespace-normalized CSS for assertions, mirroring the
/// theme tests: formatting changes do not break a pin, a
/// changed selector or declaration does.
fn css_normalized(css: &str) -> String {
    // Punctuation whose surrounding whitespace is formatting:
    // a space before or after it never changes the rule. The
    // descendant combinator (a bare space, as in `nav a`,
    // `a [href]` or `a :hover`) is not punctuation and
    // survives; quoted strings and comments never leak into
    // the comparison (strings verbatim, comments dropped),
    // so a selector naming a different attribute value
    // cannot false-match.
    const DROP_BEFORE: &[char] = &[
        '{', '}', ':', ';', ',', '>', ')', '=', '!', '+', '~', ']', '/', '|',
    ];
    const DROP_AFTER: &[char] = &[
        '{', '}', ':', ';', ',', '>', '(', '=', '!', '+', '~', '[', '/', '|',
    ];
    // What a parenthesis holds decides whether spaces inside
    // it are formatting: a media feature, a selector list, a
    // calc() sum (where `+` needs its spaces) or a value.
    #[derive(Clone, Copy, PartialEq)]
    enum Paren {
        Media,
        Selector,
        Calc,
        Value,
    }
    let mut out = String::with_capacity(css.len());
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut comment = false;
    let mut pending_space = false;
    // One entry per open brace: whether it holds declarations
    // (a style rule) rather than nested rules (@media …).
    let mut blocks: Vec<bool> = Vec::new();
    let mut parens: Vec<Paren> = Vec::new();
    let mut prelude_start = 0;
    let mut chars = css.chars().peekable();
    while let Some(ch) = chars.next() {
        if comment {
            if ch == '*' && chars.peek() == Some(&'/') {
                chars.next();
                comment = false;
            }
            continue;
        }
        if let Some(open) = quote {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == open {
                quote = None;
            }
            continue;
        }
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            comment = true;
            pending_space = !out.is_empty();
            continue;
        }
        if ch.is_whitespace() {
            pending_space = !out.is_empty();
            continue;
        }
        if pending_space {
            // A colon at selector level starts a pseudo-class:
            // `a :hover` (descendant) is not `a:hover`. In a
            // declaration block or a media feature the space
            // before it is formatting.
            let selector_colon = ch == ':'
                && !blocks.last().copied().unwrap_or(false)
                && matches!(parens.last(), None | Some(Paren::Selector))
                && !out.ends_with(|last| DROP_AFTER.contains(&last));
            // `@media (`: the space before a media query
            // parenthesis is formatting; before any other
            // parenthesis it can be a descendant combinator
            // (`a :not(…)`), so it stays.
            let media_paren = ch == '('
                && ["@media", "@supports", "@container"]
                    .iter()
                    .any(|word| out.ends_with(word));
            // calc() sums need the spaces around `+`.
            let calc_plus =
                parens.last() == Some(&Paren::Calc) && (ch == '+' || out.ends_with('+'));
            if selector_colon
                || calc_plus
                || (!media_paren
                    && !DROP_BEFORE.contains(&ch)
                    && !out.ends_with(|last| DROP_AFTER.contains(&last)))
            {
                out.push(' ');
            }
            pending_space = false;
        }
        match ch {
            '"' | '\'' => quote = Some(ch),
            '(' => {
                let kind = if ["@media", "@supports", "@container"]
                    .iter()
                    .any(|word| out.ends_with(word))
                {
                    Paren::Media
                } else if [":not", ":is", ":where", ":has", ":matches"]
                    .iter()
                    .any(|word| out.ends_with(word))
                {
                    Paren::Selector
                } else if ["calc", "min", "max", "clamp"]
                    .iter()
                    .any(|word| out.ends_with(word))
                {
                    Paren::Calc
                } else {
                    Paren::Value
                };
                parens.push(kind);
            }
            ')' => {
                parens.pop();
            }
            '{' => {
                let prelude = out[prelude_start..].trim_start();
                let nested_rules = [
                    "@media",
                    "@supports",
                    "@keyframes",
                    "@layer",
                    "@container",
                    "@scope",
                ]
                .iter()
                .any(|at| prelude.starts_with(at));
                blocks.push(!nested_rules);
            }
            '}' => {
                blocks.pop();
                // A trailing declaration semicolon is
                // formatting; one inside a quoted string was
                // emitted verbatim above and never reaches here.
                if out.ends_with(';') {
                    out.pop();
                }
            }
            _ => {}
        }
        out.push(ch);
        if matches!(ch, '{' | '}' | ';') {
            prelude_start = out.len();
        }
    }
    // A pin ending mid-rule at a declaration semicolon
    // matches whether or not that declaration ends the rule.
    if quote.is_none() {
        while out.ends_with(';') {
            out.pop();
            if out.ends_with(['"', '\'']) {
                break;
            }
        }
    }
    out
}

/// Where `css` carries `rule` as complete selector text
/// (or a declaration): both ends on a boundary, so an
/// ancestor-narrowed or descendant variant cannot satisfy
/// the pin. Mirrors the theme tests' helper; this crate
/// cannot reach it (test-only in the daemon crate).
fn rule_at(css: &str, rule: &str) -> Option<usize> {
    let sheet = css_normalized(css);
    let needle = css_normalized(rule);
    if needle.is_empty() {
        return None;
    }
    sheet.match_indices(&needle).find_map(|(at, _)| {
        let before_ok = matches!(
            sheet[..at].chars().next_back(),
            None | Some('}' | ',' | '{' | ';')
        ) || sheet[..at].ends_with("<style>");
        let after = sheet[at + needle.len()..].chars().next();
        let after_ok = needle.ends_with('}') || matches!(after, None | Some(',' | '{' | ';' | '}'));
        (before_ok && after_ok).then_some(at)
    })
}

fn rule_present(css: &str, rule: &str) -> bool {
    rule_at(css, rule).is_some()
}

#[test]
fn scope_page_renders_shared_theme_and_theme_color() {
    let response = route_test(&get("/scope"), &canned_snapshot(), &canned_config());
    assert_eq!(response.status, 200);
    let html = &response.body;
    // The token sheet is injected into the static page: the
    // placeholder is gone and the sheet itself is present.
    assert!(
        html.contains(freshcrab::api::theme::THEME_CSS),
        "scope page lacks the shared theme sheet"
    );
    assert!(
        !html.contains("__THEME") && !html.contains("__PAGE_HEAD_META__"),
        "scope page still carries a theme placeholder: {html}"
    );
    // The head meta is the shared builder's: the data-URI
    // favicon beside the theme-color pair (the two --bg
    // tokens), exactly once each, beside the color-scheme
    // meta. The static page carries placeholders, never its
    // own copies, so it cannot drift from the other pages.
    assert!(
        html.contains(&freshcrab::api::theme::page_head_meta()),
        "scope page lacks the shared head meta"
    );
    assert_eq!(html.matches("theme-color").count(), 2);
    // The skip link is the shared spelling, exactly once,
    // pointing at the main landmark: the browser gate
    // judges it clipped, this pin judges it present with
    // the class the sheet clips.
    assert_eq!(html.matches(freshcrab::api::theme::SKIP_LINK).count(), 1);
    assert!(html.contains(r#"<main id="main" tabindex="-1">"#));
    assert!(html.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
    // Busy is not disabled: the spinner keys on aria-busy,
    // the initial load starts busy, and the request script
    // sets and clears the mark around its fetch — an error
    // leaves the controls disabled with no spinner.
    let sheet = css_normalized(html);
    for rule in [
        "#controls[aria-busy=\"true\"] button::before",
        "#apply[aria-busy=\"true\"]::before",
    ] {
        assert!(
            rule_present(html, rule),
            "scope spinner must key on aria-busy: {rule}"
        );
    }
    assert!(
        !sheet.contains(&css_normalized("#controls:disabled")),
        "scope spinner must not key on disabled"
    );
    assert!(
        html.contains("<fieldset id=\"controls\" disabled aria-busy=\"true\">"),
        "scope controls start disabled and busy while loading"
    );
    assert!(html.contains("setAttribute('aria-busy', 'true')"));
    assert!(html.contains("removeAttribute('aria-busy')"));
    // Set before the fetch, cleared after it: busy spans
    // the request, not just the page text.
    let set = html.find("setAttribute('aria-busy'").expect("set busy");
    let fetch = html.find("await fetch('/api/scope'").expect("scope fetch");
    let clear = html
        .find("removeAttribute('aria-busy')")
        .expect("clear busy");
    assert!(
        set < fetch && fetch < clear,
        "aria-busy must span the fetch"
    );
    // The dashboard head carries the same shared pair.
    let dashboard = route_test(&get("/"), &canned_snapshot(), &canned_config()).body;
    assert!(dashboard.contains(&freshcrab::api::theme::theme_color_meta()));
    assert_eq!(dashboard.matches("theme-color").count(), 2);
}

#[test]
fn component_fragments_distinguish_disabled_from_busy() {
    // The fragments render verbatim (include_str in
    // run_controls.rs / item_log.rs), so pinning the files
    // pins the rendered page: hover/active feedback skips
    // disabled buttons, and the worker-control script marks
    // its button busy for the request, not merely disabled.
    for (name, fragment, rules) in [
        (
            "run_controls",
            include_str!("../src/webui/run_controls.html"),
            [
                "#worker-control button:hover:not(:disabled)",
                "#worker-control button:active:not(:disabled)",
            ],
        ),
        (
            "item_log",
            include_str!("../src/webui/item_log.html"),
            [
                "#worker-log button:hover:not(:disabled)",
                "#worker-log button:active:not(:disabled)",
            ],
        ),
    ] {
        let sheet = css_normalized(fragment);
        for rule in rules {
            assert!(rule_present(fragment, rule), "{name} lacks {rule}");
        }
        for unguarded in [
            "button:hover{",
            "button:hover,",
            "button:hover:not(.",
            "button:hover::",
            "button:hover>",
            "button:active{",
            "button:active,",
            "button:active:not(.",
            "button:active::",
            "button:active>",
        ] {
            assert!(
                !sheet.contains(unguarded),
                "{name} has an unguarded hover/active rule: {unguarded}"
            );
        }
    }
    let run_controls = include_str!("../src/webui/run_controls.html");
    // Pressed is distinct from hover: hover alone fills the
    // inset background with no filter, while pressing (hover
    // included, so the later equal-specificity rule must win)
    // darkens it. An active rule that only repeats the hover
    // background reads as no press at all.
    let hover_at = rule_at(
        run_controls,
        "#worker-control button:hover:not(:disabled) \
         { border-color: var(--link); background: var(--inset); filter: none; }",
    )
    .expect("run_controls lacks hover rule");
    let pressed_at = rule_at(
        run_controls,
        "#worker-control button:active:not(:disabled) \
         { border-color: var(--link); background: var(--inset); \
           filter: brightness(.92); }",
    )
    .expect("run_controls lacks pressed rule");
    assert!(
        pressed_at > hover_at,
        "pressed rule must follow hover at equal specificity, \
         or hover filter:none overrides the pressed darkening"
    );
    assert!(run_controls.contains("button.setAttribute('aria-busy', 'true')"));
    assert!(run_controls.contains("button.removeAttribute('aria-busy')"));
    let set = run_controls
        .find("button.setAttribute('aria-busy'")
        .expect("set busy");
    let fetch = run_controls.find("await fetch(").expect("control fetch");
    let clear = run_controls
        .find("button.removeAttribute('aria-busy')")
        .expect("clear busy");
    assert!(
        set < fetch && fetch < clear,
        "aria-busy must span the fetch"
    );
}

fn loopback_addr() -> SocketAddr {
    "127.0.0.1:54321".parse().unwrap()
}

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

fn dashboard_for(snapshot: &QueueSnapshot, budget: &BudgetTake) -> DashboardSnapshot {
    DashboardSnapshot {
        snapshot: Arc::new(snapshot.clone()),
        budget: Arc::new(budget.clone()),
        cycle: CycleStatus::default(),
        poll: None,
        coverage: None,
        review_classification: None,
        releaser_audit: None,
        tool_metrics: freshcrab::api_dto::ToolMetricsDto::default(),
        efficiency_metrics: freshcrab::api_dto::EfficiencyMetricsDto::default(),
    }
}

fn canned_panel(snapshot: &QueueSnapshot, config: &Config) -> BudgetPanel {
    BudgetPanel::from_snapshots(&dashboard_for(snapshot, &canned_budget()), config, None)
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
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        entries: vec![e1, e2],
        reviews: vec![a, b, c, old],
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: now,
    }
}

fn activity_action(action: &str, at: u64) -> ReviewAction {
    ReviewAction {
        action: action.to_string(),
        id: "1".to_string(),
        at: at.to_string(),
        fingerprint: String::new(),
    }
}

fn test_observer(queue_path: &str) -> Arc<Mutex<Observer>> {
    let settings = freshcrab::config::ObserverSettings {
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
        Observer::initialize(
            &settings,
            queue_path,
            &freshcrab::dry_run::DryRun::new(true),
        )
        .unwrap(),
    ))
}

fn post_decide(path: &str, body: &str) -> HttpRequest {
    HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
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

fn decide_test_queue() -> (
    Mutex<Queue>,
    freshcrab::test_support::TestTempDir,
    std::path::PathBuf,
) {
    let dir = freshcrab::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let dry_run = DryRun::new(false);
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
    queue
        .reviews_mut_for_test()
        .push(test_record("obs:9", "default"));
    queue.save(&dry_run).unwrap();
    (Mutex::new(queue), dir, path)
}

fn live_config() -> Config {
    let mut config = canned_config();
    config.dry_run = false;
    config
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
        mode_boundary: freshcrab::config::SharedModeBoundary::default(),
        broker_state: std::sync::Arc::default(),
        metrics: Arc::new(freshcrab::metrics::Metrics::new()),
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

fn decide_test_state() -> (
    Arc<ApiState>,
    freshcrab::test_support::TestTempDir,
    std::path::PathBuf,
) {
    let (queue, dir, path) = decide_test_queue();
    (seed_state(queue, &path), dir, path)
}

#[test]
fn cooldown_countdown_requires_self_filed_and_excludes_hotfix() {
    let config = canned_config();
    let now = now_unix();
    // Self-filed, running cooldown: the countdown shows.
    let mut self_filed = test_record("obs:13", "default");
    self_filed.self_filed = true;
    self_filed.cooldown_until = Some((now + 3600).to_string());
    assert_eq!(
        record_row(&self_filed, &config.prepare_priority_overrides(), now).cooldown_remaining_secs,
        Some(3600)
    );
    // Self-filed hotfix, future cooldown: the cooldown never
    // applies, so no countdown — the cell reads like no cooldown.
    let mut hotfix = test_record("obs:14", "default");
    hotfix.self_filed = true;
    hotfix.hotfix = true;
    hotfix.cooldown_until = Some((now + 3600).to_string());
    let hotfix_row = record_row(&hotfix, &config.prepare_priority_overrides(), now);
    assert_eq!(hotfix_row.cooldown_remaining_secs, None);
    assert_eq!(freshcrab_ui::webui::cooldown_text(&hotfix_row), "—");
    // Never self-filed, future cooldown: likewise no countdown.
    let mut never_filed = test_record("obs:15", "default");
    never_filed.cooldown_until = Some((now + 3600).to_string());
    let never_row = record_row(&never_filed, &config.prepare_priority_overrides(), now);
    assert_eq!(never_row.cooldown_remaining_secs, None);
    assert_eq!(freshcrab_ui::webui::cooldown_text(&never_row), "—");
}

#[test]
fn dashboard_pages_keep_escaped_details_and_empty_states() {
    let mut snapshot = canned_snapshot();
    snapshot.entries[0].package = "<a&".repeat(150);
    let config = canned_config();
    let item = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        None,
        None,
        true,
        None,
    );
    let queue = route_test(&get("/?tab=queue"), &snapshot, &config).body;
    for html in [&item, &queue] {
        assert!(html.contains(&"&lt;a&amp;".repeat(150)));
        assert!(html.contains("href=\"#main\""));
        assert!(html.contains("width=device-width"));
        // The vendored token sheet is inlined: no external
        // stylesheet or font, so pages render offline.
        assert!(html.contains("<style>"));
        assert!(html.contains("--accent:"));
        assert!(!html.contains("cdn.jsdelivr.net"));
        assert!(!html.contains("<link rel=\"stylesheet\""));
    }
    assert!(item.contains("<summary>Full record</summary>"));
    assert!(queue.contains("aria-label=\"Filter by status\""));
    assert!(queue.contains("Updated (UTC)"));
    snapshot.entries.clear();
    snapshot.reviews.clear();
    let empty = route_test(&get("/?tab=queue"), &snapshot, &config).body;
    assert!(empty.contains("All Updates</span> <strong>0</strong>"));
    assert!(empty.contains("No items match these filters."));
    let activity = route_test(&get("/activity?range=90"), &snapshot, &config).body;
    assert!(activity.contains("aria-label=\"Daily activity and percentages\""));
    assert!(activity.contains("Rejected by us unavailable"));
    assert!(activity.contains("Rejected to us unavailable"));
    assert!(!activity.contains("(0 of 0)"));
    let api = route_test(&get("/api/activity?range=90"), &snapshot, &config);
    let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
    assert_eq!(data["rejected_by_us_pct"], 0.0);
    assert_eq!(data["rejected_to_us_pct"], 0.0);
    assert_eq!(
        activity.matches("<td>—</td><td>—</td><td>—</td>").count(),
        90
    );
}

#[test]
fn operator_pages_carry_the_shared_skip_link_and_head_meta() {
    // The theme sheet hides `.skip:not(:focus)`; every full
    // page's skip link must carry that class or it renders
    // as a visible link, and every page must carry the
    // shared head meta or the browser 404s /favicon.ico on
    // it. Dashboard, scope, budget and the 404 page render
    // here; sign-in, sign-in-basic and daemon-unreachable
    // pin the same in the auth suite and the browser gate.
    let snapshot = canned_snapshot();
    let config = canned_config();
    for path in [
        "/?tab=queue",
        "/?tab=system",
        "/scope",
        "/budget",
        "/nope",
        "/item?kind=review&ref=obs:1",
        "/activity",
    ] {
        let html = route_test(&get(path), &snapshot, &config).body;
        assert_eq!(
            html.matches(freshcrab::api::theme::SKIP_LINK).count(),
            1,
            "{path} must carry exactly one shared skip link"
        );
        assert!(
            html.contains(r#"<main id="main" tabindex="-1">"#),
            "{path} skip link must point at the main landmark"
        );
        assert_eq!(
            html.matches(&freshcrab::api::theme::page_head_meta())
                .count(),
            1,
            "{path} must carry exactly one shared head meta"
        );
    }
    // Each section nav must carry the <ol> the `nav ol`
    // rule styles and mark its active section, inside the
    // labelled nav itself: a label alone would pass with
    // the list or the current marker gone.
    for (path, label) in [
        ("/?tab=queue", "Queue sections"),
        ("/?tab=held", "Queue sections"),
        ("/?tab=system", "System sections"),
        ("/?tab=cycle", "System sections"),
    ] {
        let html = route_test(&get(path), &snapshot, &config).body;
        let nav = html
            .split(&format!("<nav aria-label=\"{label}\"><ol>"))
            .nth(1)
            .unwrap_or_else(|| panic!("{path} {label} nav must open with an <ol>"));
        let nav = nav
            .split("</ol></nav>")
            .next()
            .expect("section nav closes its list");
        assert!(
            nav.contains(&format!("<a href=\"{path}\" aria-current=\"true\">")),
            "{path} {label} nav must mark its active section link"
        );
    }
}

#[test]
fn cycle_tab_renders_tool_metrics() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let query = ListQuery::from_dashboard(&[("tab".into(), "cycle".into())]);
    let tool_metrics = freshcrab::api_dto::ToolMetricsDto {
        geectl: freshcrab::api_dto::GeectlMetricsDto {
            http_requests: 1234,
            http_retries: 3,
            http_errors: 2,
            cache_hits: 40,
            cache_misses: 9,
        },
        rpmcrab: Some(freshcrab::api_dto::RpmcrabMetricsDto {
            checks_run: 10,
            checks_skipped: 11,
            packages_parsed: 12,
            specfiles_parsed: 13,
            parse_failures: 14,
            findings_error: 15,
            findings_warning: 16,
            findings_info: 17,
            findings_filtered: 18,
        }),
    };
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &query,
        None,
        &CycleStatus::default(),
        None,
        &tool_metrics,
        &freshcrab::api_dto::EfficiencyMetricsDto {
            cycle: 3,
            started_unix: 1_700_000_000,
            cycle_started_unix: 1_700_000_600,
            stages: std::collections::BTreeMap::from([
                (
                    "poll".to_string(),
                    freshcrab::api_dto::StageStatsDto {
                        count: 3,
                        total_ms: 900,
                        avg_ms: 300,
                        max_ms: 500,
                        min_ms: 100,
                        last_ms: 300,
                        last_unix: 1_700_000_600,
                        cycle_max_ms: 300,
                    },
                ),
                (
                    "api_request".to_string(),
                    freshcrab::api_dto::StageStatsDto {
                        count: 10,
                        total_ms: 50,
                        avg_ms: 5,
                        max_ms: 9,
                        min_ms: 1,
                        last_ms: 4,
                        last_unix: 1_700_000_610,
                        cycle_max_ms: 0,
                    },
                ),
            ]),
        },
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(html.contains("<div id=\"tool-metrics\"><h2>Tool metrics</h2>"));
    assert!(html.contains("<div id=\"efficiency-metrics\"><h2>Efficiency metrics</h2>"));
    assert!(html.contains("Cycle 3 since"));
    // Slowest total first: poll (900 ms) before api_request (50 ms).
    let poll_row = html.find(">poll</th>").expect("poll stage row");
    let api_row = html
        .find(">api_request</th>")
        .expect("api_request stage row");
    assert!(poll_row < api_row, "got: {html}");
    assert!(html.contains("<td>300 ms</td>"), "got: {html}");
    for row in [
        "geectl HTTP requests</th><td>1,234</td>",
        "geectl HTTP retries</th><td>3</td>",
        "geectl HTTP errors</th><td>2</td>",
        "geectl cache hits</th><td>40</td>",
        "geectl cache misses</th><td>9</td>",
        "rpmcrab checks run</th><td>10</td>",
        "rpmcrab checks skipped</th><td>11</td>",
        "rpmcrab packages parsed</th><td>12</td>",
        "rpmcrab specfiles parsed</th><td>13</td>",
        "rpmcrab parse failures</th><td>14</td>",
        "rpmcrab findings (error)</th><td>15</td>",
        "rpmcrab findings (warning)</th><td>16</td>",
        "rpmcrab findings (info)</th><td>17</td>",
        "rpmcrab findings filtered</th><td>18</td>",
    ] {
        assert!(html.contains(row), "missing row {row}: {html}");
    }
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &query,
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(html.contains("rpmcrab</th><td>no metrics reported yet</td>"));
}

#[test]
fn dashboard_sections_carry_batches_beside_entries() {
    // A batch lock, escalation and testing hold stand on the
    // batch record with member state untouched: the held,
    // escalated and in-progress tabs must list the batch
    // beside the solo items, never read false none.
    let mut snapshot = canned_snapshot();
    let batch = |value: serde_json::Value| -> freshcrab::batch::BatchRecord {
        serde_json::from_value(value).unwrap()
    };
    snapshot.batches = vec![
        batch(serde_json::json!({
            "id": "batch-held",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo", "bar"],
            "status": "pending",
            "testing": true,
            "pending_filing": {
                "kind": "submit",
                "source_project": "home:alice:branches:kde-gear-2.0",
                "source_packages": ["foo", "bar"],
                "target_project": "KDE:Gear",
                "description": "Coordinated release",
                "tree": "tree-batch"
            },
            "created_at": "100",
            "updated_at": "100"
        })),
        batch(serde_json::json!({
            "id": "batch-escalated",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo", "bar"],
            "status": "escalated",
            "escalation_reason": "batch KDE:Gear 1.0 -> 2.0 (2 members) blocked by bar: build failed",
            "created_at": "100",
            "updated_at": "100"
        })),
        batch(serde_json::json!({
            "id": "batch-running",
            "devel_project": "KDE:Gear",
            "factory_version": "1.0",
            "upstream_version": "2.0",
            "members": ["foo", "bar"],
            "status": "in_progress",
            "lock": {
                "locked_by": "dispatcher",
                "locked_at": "100",
                "last_progress_at": "100"
            },
            "created_at": "100",
            "updated_at": "100"
        })),
    ];
    let config = canned_config();
    for (tab, text) in [
        ("held", "batch:batch-held"),
        ("escalated", "batch:batch-escalated escalated"),
        ("in-progress", "batch:batch-running in progress"),
    ] {
        let query = ListQuery::from_dashboard(&[("tab".into(), tab.into())]);
        let html = freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &query,
            Some(&HashSet::from(["default".into()])),
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        );
        assert!(html.contains(text), "tab {tab} missing {text}: {html}");
    }
}

#[test]
fn expired_cooldown_renders_expired_not_a_dash() {
    // The canned snapshot's obs:4 record has a cooldown that
    // lapsed a minute ago: its cooldown cell must say so, not
    // render the same "—" as a row with no cooldown at all.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("queue"),
            ..Default::default()
        },
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(
        html.contains("<dt>Cooldown</dt><dd>expired</dd>"),
        "got: {html}"
    );
}

#[test]
fn dashboard_tabs_are_shareable_and_only_render_the_selected_section() {
    // Four tabs; legacy nine-tab ids land on the same
    // section inside its new tab, and an unknown tab is
    // the Needs-you home.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let render = |tab: &str| {
        let query = ListQuery::from_dashboard(&[("tab".into(), tab.into())]);
        freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &query,
            Some(&HashSet::from(["default".into()])),
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        )
    };
    for (tab, label) in [
        ("needs-you", "Needs you"),
        ("queue", "Queue"),
        ("activity", "Activity &amp; budget"),
        ("system", "System"),
    ] {
        let html = render(tab);
        assert_eq!(html.matches("aria-current=\"page\"><strong>").count(), 1);
        assert!(
            html.contains(&format!(
                "tab={tab}\" aria-current=\"page\"><strong>{label}</strong>"
            )),
            "tab {tab} not current: {html}"
        );
        assert!(html.contains(&format!("<section id=\"{tab}\"")));
        assert!(html.contains("id=\"status-line\""));
        assert!(html.contains("id=\"trust-strip\""));
        assert!(!html.contains("store-read"), "narration on {tab}");
    }
    // 7 entries + 7 non-terminal records: the terminal
    // obs:6 record leaves the default queue surface.
    assert!(render("queue").contains("14 of 14 shown (page 1)"));
    assert!(render("activity").contains("Budget — 2026-12"));
    assert!(render("system").contains("Trust &amp; roles"));
    assert!(render("needs-you").contains("Needs you ("));
    for (legacy, text) in [
        ("budget", "Budget — 2026-12"),
        (
            "cycle",
            "obs/default: 2 dispatched, 1 skipped, 0 cap-stopped",
        ),
        ("held", "Held filings (1)"),
        ("escalated", "Escalated (2)"),
        ("in-progress", "In progress (1)"),
        ("parked", "Parked (1)"),
        ("orphaned", "Orphaned (1 on 1 missing instance(s))"),
        ("releaser", "Trust &amp; roles"),
    ] {
        let html = render(legacy);
        assert!(html.contains(text), "legacy {legacy} missing {text}");
        assert!(!html.contains("store-read"), "narration on {legacy}");
    }
    let html = route_test(
        &get("/?tab=budget&q=a%26b&progress=1&page=3"),
        &snapshot,
        &config,
    )
    .body;
    assert!(html.contains("/?q=a%26b&amp;progress=1&amp;page=3&amp;tab=queue"));
    let html = route_test(&get("/?tab=unknown"), &snapshot, &config).body;
    assert!(html.contains("<section id=\"needs-you\""));
}

#[test]
fn dashboard_rows_with_the_same_updated_at_render_the_same_age() {
    // The rows carry their ages from the row builders' one
    // `now`, and the render loop prints the stored age — it
    // reads no clock, so two rows with the same updated_at
    // can never render different ages across a minute
    // boundary mid-page. The epoch tick arms the pinned
    // clock to advance 2s on every `now_unix()` read, so a
    // render loop that re-read the clock per row would see
    // 61s and 63s ("1m ago") instead of the captured 59s, so
    // the test catches a render loop that re-reads the clock,
    // not just a builder that does. The tick is armed only for the
    // render, after the snapshot is built, so no setup read
    // moves the pin. The clock is pinned, so the expected
    // age is exact, not just equal between rows.
    let _clock = freshcrab::observer::PinnedToday::pin_at_instant(1_700_000_000);
    let mut one = test_entry("one", UpdateKind::Routine);
    one.updated_at = "1699999941".to_string();
    let mut two = test_entry("two", UpdateKind::Routine);
    two.updated_at = "1699999941".to_string();
    let snapshot = QueueSnapshot {
        batches: Vec::new(),
        unknown_items: Vec::new(),
        shadow: false,
        incoming: Vec::new(),
        incoming_total: 0,
        incoming_warnings: Vec::new(),
        incoming_last_poll_unix: 0,
        incoming_arms_scanned: 0,
        check_instance: None,
        update_checks: vec![],
        outcomes: Default::default(),
        entries: vec![one, two],
        reviews: vec![],
        last_cycle_dispatch: None,
        srs_filed_today: 0,
        reserved_sr_slots: 0,
        hygiene_watched: HashSet::new(),
        hygiene: Default::default(),
        snapshot_at: 1_700_000_000,
    };
    let config = canned_config();
    let present = HashSet::from(["default".to_string()]);
    let panel = canned_panel(&snapshot, &config);
    let _tick = freshcrab::observer::PinnedEpochTick::arm(2);
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &panel,
        &config,
        &ListQuery {
            tab: Some("queue"),
            ..Default::default()
        },
        Some(&present),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    let age_of = |handle: &str| -> String {
        let row = html
            .split("<tr data-row-key=")
            .find(|row| row.contains(&format!(">{handle}</a>")))
            .unwrap_or_else(|| panic!("no row for {handle}"));
        row.split("</summary>")
            .next()
            .and_then(|before| before.rsplit('>').next())
            .map(String::from)
            .unwrap_or_else(|| panic!("no age in row for {handle}"))
    };
    assert_eq!(age_of("one"), "59s ago");
    assert_eq!(age_of("two"), "59s ago");
}

#[test]
fn budget_panel_pins_rendered_values() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let panel = canned_panel(&snapshot, &config);
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(html.contains("<h2>Budget — 2026-12</h2>"), "got: {html}");
    assert!(
        html.contains("month 1,000/100,000 tokens, $2.00/$50.00"),
        "got: {html}"
    );
    assert!(
        html.contains("today 100/5,000 tokens, $0.20/$2.50"),
        "got: {html}"
    );
    assert!(
        html.contains("pacing 99,000 tokens ($48.00) over 20 days remaining"),
        "got: {html}"
    );
    assert!(html.contains("live reservations: none"), "got: {html}");
    let kinds = format!(
        "comment 0/{}, request-changes 0/{}, follow-up 0/{}, accept 0/{}",
        format_cap(config.max_comment_actions_per_day.map(|cap| cap as usize)),
        format_cap(
            config
                .max_request_changes_actions_per_day
                .map(|cap| cap as usize)
        ),
        format_cap(config.max_follow_up_actions_per_day.map(|cap| cap as usize)),
        format_cap(config.max_accept_actions_per_day.map(|cap| cap as usize)),
    );
    assert!(html.contains(&kinds), "got: {html}");
    assert!(
        html.contains(&format!(
            "total 0/{}",
            format_cap(config.max_review_actions_per_day.map(|cap| cap as usize))
        )),
        "got: {html}"
    );
    assert!(
        html.contains("Daily SR cap: 0 filed today / 10"),
        "got: {html}"
    );
    assert!(!html.contains("budget ledger degraded"), "got: {html}");
    let html = freshcrab_ui::webui::render_dispatch(&panel);
    assert!(html.contains("Last cycle dispatch"), "got: {html}");
    assert!(
        html.contains("obs/default: 2 dispatched, 1 skipped, 0 cap-stopped"),
        "got: {html}"
    );
}

#[test]
fn budget_panel_marks_cap_reached() {
    let mut snapshot = canned_snapshot();
    // Two comment actions today against a day cap of two:
    // the kind and the total both read cap reached.
    let mut one = test_record("obs:9", "default");
    one.action_history = vec![
        freshcrab::review_queue::ReviewAction {
            action: "comment".to_string(),
            id: "1".to_string(),
            at: now_unix().to_string(),
            fingerprint: String::new(),
        },
        freshcrab::review_queue::ReviewAction {
            action: "comment".to_string(),
            id: "2".to_string(),
            at: now_unix().to_string(),
            fingerprint: String::new(),
        },
    ];
    snapshot.reviews.push(one);
    let mut config = canned_config();
    config.max_comment_actions_per_day = Some(2);
    config.max_review_actions_per_day = Some(2);
    let html = freshcrab_ui::webui::render_budget_panel(&canned_panel(&snapshot, &config));
    assert!(html.contains("comment 2/2 (cap reached)"), "got: {html}");
    assert!(html.contains("total 2/2 (cap reached)"), "got: {html}");
}

#[test]
fn budget_panel_warns_when_degraded() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    budget.degraded = Some("cannot save budget ledger /tmp/budget.json: disk full".to_string());
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(
        html.contains(
            "warning: budget ledger degraded: cannot save budget ledger /tmp/budget.json"
        ),
        "got: {html}"
    );
}

#[test]
fn budget_panel_shows_the_config_warning() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let panel = BudgetPanel::from_snapshots(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        Some("no such file"),
    );
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(
        html.contains("warning: config unreadable: no such file (showing last good config)"),
        "got: {html}"
    );
    let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
    assert_eq!(
        json["config_warning"],
        "config unreadable: no such file (showing last good config)"
    );
}

#[test]
fn budget_panel_unlimited_reads_unlimited() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    budget.snapshot.month_caps = (None, None);
    budget.snapshot.daily_allowances = (None, None);
    budget.snapshot.pacing = (None, None, 20);
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(
        html.contains("month 1,000/unlimited tokens, $2.00/unlimited"),
        "got: {html}"
    );
    assert!(
        html.contains("today 100/unlimited tokens, $0.20/unlimited"),
        "got: {html}"
    );
    assert!(!html.contains("pacing"), "got: {html}");
}

#[test]
fn budget_panel_records_both_stamps() {
    // The torn-read fix, pinned: the panel records the budget
    // take's stamp and the queue snapshot's stamp separately,
    // the API carries both, and the dashboard labels each half
    // with its own — a pair straddling generations is visible,
    // never silently one instant.
    let mut snapshot = canned_snapshot();
    snapshot.snapshot_at = 1_700_000_100;
    let mut budget = canned_budget();
    budget.at = 1_700_000_000;
    let panel =
        BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &canned_config(), None);
    assert_eq!(panel.snapshot_at, 1_700_000_000);
    assert_eq!(panel.queue_snapshot_at, 1_700_000_100);
    let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
    assert_eq!(json["snapshot_at"], 1_700_000_000);
    assert_eq!(json["queue_snapshot_at"], 1_700_000_100);
    let response = route_test_with_budget(&get("/"), &snapshot, &budget, &canned_config());
    assert_eq!(response.status, 200);
    // No poll is recorded in this take: the snapshot stamp
    // (22:15:00Z) is not labelled a poll time.
    assert!(
        response.body.contains("no poll recorded") && !response.body.contains("last poll <time"),
        "got: {}",
        response.body
    );
    assert!(response.body.contains("budget "), "got: {}", response.body);
}

#[test]
fn api_budget_returns_the_panel_as_json() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(&get("/api/budget"), &snapshot, &config);
    assert_eq!(response.status, 200);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["snapshot_at"], 1_700_000_000);
    assert_eq!(json["month"], "2026-12");
    assert_eq!(json["spent_month"]["tokens"], 1000);
    assert_eq!(json["month_caps"]["tokens"], 100_000);
    assert_eq!(json["pacing"]["remaining_tokens"], 99_000);
    assert_eq!(json["pacing"]["days_remaining"], 20);
    assert_eq!(json["review_action_caps"][0]["kind"], "comment");
    assert_eq!(json["review_action_caps"][0]["used"], 0);
    assert_eq!(json["review_action_caps"][0]["cap_reached"], false);
    assert_eq!(json["daily_sr_cap"]["filed_today"], 0);
    assert_eq!(json["daily_sr_cap"]["cap"], 10);
    assert_eq!(json["daily_sr_cap"]["cap_reached"], false);
    assert_eq!(
        json["last_cycle"]["by_forge"]["obs/default"]["dispatched"],
        2
    );
    assert_eq!(
        json["last_cycle"]["by_forge"]["obs/default"]["cap_stopped"],
        0
    );
    assert_eq!(json["last_cycle"]["cap_stopped"], 0);
    assert!(json["warning"].is_null());
    assert!(json["config_warning"].is_null());
}

#[test]
fn dashboard_shows_the_budget_panel() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(&get("/?tab=budget"), &snapshot, &config);
    assert_eq!(response.status, 200);
    assert!(
        response.body.contains("<h2>Budget — 2026-12</h2>"),
        "got: {}",
        response.body
    );
    assert!(
        response
            .body
            .contains("pacing 99,000 tokens ($48.00) over 20 days remaining"),
        "got: {}",
        response.body
    );
}

#[test]
fn dashboard_suppresses_orphaned_section_on_unreadable_config() {
    let mut snapshot = canned_snapshot();
    let mut gone = test_record("obs:301", "gone");
    gone.updated_at = "100".to_string();
    snapshot.reviews.push(gone);
    let config = canned_config();
    let present: HashSet<String> = HashSet::from(["default".to_string()]);
    // Config unreadable: the present set is partial, so the
    // section says unknown instead of listing the record
    // on the missing instance as orphaned.
    let panel = BudgetPanel::from_snapshots(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        Some("config unreadable: no such file"),
    );
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &panel,
        &config,
        &ListQuery {
            tab: Some("orphaned"),
            ..Default::default()
        },
        Some(&present),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(
        html.contains("Instance scan unavailable — orphaned state unknown"),
        "got: {html}"
    );
    assert!(!html.contains("orphaned instance gone"), "got: {html}");
    // Config fine: the same present set lists the orphans
    // (the canned snapshot already holds one on "gone").
    let panel = canned_panel(&snapshot, &config);
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &panel,
        &config,
        &ListQuery {
            tab: Some("orphaned"),
            ..Default::default()
        },
        Some(&present),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(
        html.contains("orphaned instance gone: 2 record(s)"),
        "got: {html}"
    );
}

#[test]
fn cycle_tab_does_not_duplicate_banner_cycle_and_poll_lines() {
    // The cycle tab renders its own cycle/poll section, so the
    // operator banner omits its cycle-in-progress and
    // last-poll lines there; other pages keep them.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let mut state = state_dto(
        &dashboard,
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    state.cycle.in_progress = true;
    state.cycle.started_at = Some(now_unix());
    state.poll = Some(PollState::from_attempt(PollAttempt::Failed {
        at: now_unix(),
        reason: "forge unreachable",
    }));
    let cycle = freshcrab_ui::webui::route_html(&get("/?tab=cycle"), &state, None, None, true);
    assert_eq!(cycle.status, 200);
    assert!(
        cycle.body.contains("Cycle in progress since"),
        "{}",
        cycle.body
    );
    assert!(cycle.body.contains("Latest poll failed"), "{}", cycle.body);
    assert!(
        !cycle
            .body
            .contains("Decisions and controls record during the cycle"),
        "banner cycle line duplicated on the cycle tab: {}",
        cycle.body
    );
    assert!(
        !cycle.body.contains("Last forge poll failed"),
        "banner poll line duplicated on the cycle tab: {}",
        cycle.body
    );
    for path in ["/", "/budget", "/activity", "/scope"] {
        let response = freshcrab_ui::webui::route_html(&get(path), &state, None, None, true);
        assert_eq!(response.status, 200, "{path}");
        assert!(
            response
                .body
                .contains("Decisions and controls record during the cycle"),
            "{path} lost the banner cycle line: {}",
            response.body
        );
        assert!(
            response.body.contains("Last forge poll failed"),
            "{path} lost the banner poll line: {}",
            response.body
        );
    }
}

#[test]
fn dashboard_shows_last_good_config_banner_on_unreadable_config() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    assert!(!config.kill_switch);
    let panel = BudgetPanel::from_snapshots(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        Some("config unreadable: no such file"),
    );
    let banner = freshcrab_ui::webui::operator_banner(
        config.kill_switch,
        Some("config unreadable: no such file"),
        panel.degraded.as_deref(),
        None,
        &[],
        None,
        None,
        &CycleStatus::default(),
        snapshot.snapshot_at,
        config.planner.poll_interval_seconds,
        None,
        false,
        snapshot.snapshot_at,
        true,
        &[],
    );
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &panel,
        &config,
        &ListQuery::default(),
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        &banner,
        banner.is_empty(),
        None,
        &[],
    );
    // The banner names the last good config and the live
    // pause, not an unknown kill-switch state on defaults.
    assert!(
        html.contains("Config unreadable")
            && html.contains("showing last good config, live stages paused"),
        "got: {html}"
    );
    // Config fine and switch off: no note at all.
    let panel = canned_panel(&snapshot, &config);
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &panel,
        &config,
        &ListQuery::default(),
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(!html.contains("Kill switch"), "got: {html}");
}

#[test]
fn dashboard_shows_incoming_escalations_and_watching_nothing_warnings() {
    // The incoming queue escalates to the human in the UI:
    // the queue tab rows it, the escalated tab lists it
    // with its proposed action, and a watching-nothing
    // warning banners instead of a silent empty queue.
    let mut snapshot = canned_snapshot();
    snapshot.incoming = vec![freshcrab::review_queue::IncomingEscalation {
        key: "k".to_string(),
        instance: "default".to_string(),
        instance_url: "https://api.opensuse.org".to_string(),
        kind: "comment".to_string(),
        request_id: Some(1407906),
        reference: "obs:1407906".to_string(),
        title: "fix thing".to_string(),
        author: "reviewer".to_string(),
        summary: "reviewer commented on SR 1407906: please rebase".to_string(),
        proposed_action: "Reply on SR 1407906.".to_string(),
        first_seen_unix: 1_700_000_000,
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    }];
    snapshot.incoming_total = 1;
    snapshot.incoming_warnings =
        vec!["GitHub queue is not watched: no GitHub forge is configured".to_string()];
    let config = canned_config();
    let panel = canned_panel(&snapshot, &config);
    let render = |query: &ListQuery, banner: &str| {
        freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &panel,
            &config,
            query,
            None,
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            banner,
            banner.is_empty(),
            None,
            &[],
        )
    };
    let html = render(&ListQuery::default(), "");
    assert!(html.contains("obs:1407906"), "got: {html}");
    assert!(html.contains("incoming"), "got: {html}");
    assert!(html.contains("please rebase"), "got: {html}");
    let html = render(
        &ListQuery {
            tab: Some("escalated"),
            ..ListQuery::default()
        },
        "",
    );
    assert!(html.contains("escalated to you"), "got: {html}");
    assert!(html.contains("Reply on SR 1407906."), "got: {html}");
    // The banner carries the watch-scope and queue
    // warnings verbatim.
    let banner = freshcrab_ui::webui::operator_banner(
        false,
        None,
        None,
        None,
        &[],
        None,
        None,
        &CycleStatus::default(),
        snapshot.snapshot_at,
        config.planner.poll_interval_seconds,
        None,
        false,
        snapshot.snapshot_at,
        true,
        &[
            "watch list carries only bare package names (foo): the review queue watches nothing"
                .to_string(),
            "GitHub queue is not watched: no GitHub forge is configured".to_string(),
        ],
    );
    assert!(banner.contains("watches nothing"), "got: {banner}");
    assert!(
        banner.contains("GitHub queue is not watched"),
        "got: {banner}"
    );
}

#[test]
fn dashboard_incoming_partial_window_last_poll_and_no_link_row() {
    // The queue tab discloses the serving window and when
    // the incoming poll last ran, and an incoming row with
    // no forge link renders no link instead of a wrong
    // updater item page.
    let mut snapshot = canned_snapshot();
    snapshot.incoming = vec![freshcrab::review_queue::IncomingEscalation {
        key: "k".to_string(),
        instance: "default".to_string(),
        instance_url: "https://api.opensuse.org".to_string(),
        kind: "notification".to_string(),
        request_id: None,
        reference: "obs-notification:99".to_string(),
        title: "something happened".to_string(),
        author: "reviewer".to_string(),
        summary: "something happened".to_string(),
        proposed_action: "Open the notification on OBS.".to_string(),
        first_seen_unix: 1_700_000_000,
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    }];
    snapshot.incoming_total = 5;
    snapshot.incoming_last_poll_unix = snapshot.snapshot_at.saturating_sub(3600);
    snapshot.incoming_arms_scanned = 3;
    let config = canned_config();
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery::default(),
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(html.contains("obs-notification:99"), "got: {html}");
    assert!(
        !html.contains("kind=updater&package=obs-notification"),
        "got: {html}"
    );
    assert!(
        html.contains("newest 1 of 5 incoming escalations"),
        "got: {html}"
    );
    assert!(html.contains("last polled"), "got: {html}");
    assert!(html.contains("across 3 arm(s)"), "got: {html}");
}

#[test]
fn incoming_never_polled_and_stale_poll_banner() {
    // Never-polled and stale are banner facts: neither
    // reads as a polled-empty queue.
    let mut snapshot = canned_snapshot();
    snapshot.snapshot_at = now_unix();
    let config = canned_config();
    let state = state_dto(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response = freshcrab_ui::webui::route_html(&get("/"), &state, None, None, true);
    assert!(
        response.body.contains("incoming queue has never polled"),
        "{}",
        response.body
    );
    snapshot.incoming_last_poll_unix = now_unix() - 100_000;
    snapshot.incoming_arms_scanned = 2;
    let state = state_dto(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response = freshcrab_ui::webui::route_html(&get("/"), &state, None, None, true);
    assert!(
        response
            .body
            .contains("incoming queue poll is stale: last polled"),
        "{}",
        response.body
    );
    assert!(
        response.body.contains("across 2 arm(s)"),
        "{}",
        response.body
    );
}

#[test]
fn queue_empty_state_names_why_nothing_is_watched() {
    // The empty state carries the full warning set, not
    // only the persisted incoming warnings: never-polled
    // and poll-off name themselves where the empty queue
    // reads, instead of a bare "no items" under the banner.
    let mut snapshot = canned_snapshot();
    snapshot.snapshot_at = now_unix();
    let config = canned_config();
    let state = state_dto(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response =
        freshcrab_ui::webui::route_html(&get("/?queue=incoming"), &state, None, None, true);
    let empty = response
        .body
        .split("id=\"queue-empty\"")
        .nth(1)
        .expect("empty state renders");
    assert!(
        empty.contains("incoming queue has never polled"),
        "empty state: {empty}"
    );
    // Poll off: same, from the config view.
    let mut config = canned_config();
    config.incoming_poll = false;
    let state = state_dto(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response =
        freshcrab_ui::webui::route_html(&get("/?queue=incoming"), &state, None, None, true);
    let empty = response
        .body
        .split("id=\"queue-empty\"")
        .nth(1)
        .expect("empty state renders");
    assert!(
        empty.contains("incoming queue poll is off"),
        "empty state: {empty}"
    );
    // Rows first, warnings present: the warning list still
    // renders independently of the initial row state, so a
    // refresh draining the queue to empty names the same
    // causes instead of falling back to a bare no-items.
    let mut snapshot = canned_snapshot();
    snapshot.snapshot_at = now_unix();
    let config = canned_config();
    let state = state_dto(
        &dashboard_for(&snapshot, &canned_budget()),
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response = freshcrab_ui::webui::route_html(&get("/?tab=queue"), &state, None, None, true);
    let template = response
        .body
        .split("id=\"queue-empty-warnings\"")
        .nth(1)
        .expect("empty warnings render beside rows");
    assert!(
        template.contains("incoming queue has never polled"),
        "template: {template}"
    );
    assert!(
        response.body.contains("queue-empty-warnings"),
        "refresh script captures the independent warning list"
    );
}

#[test]
fn dashboard_shows_kill_switch_banner() {
    let snapshot = canned_snapshot();
    let mut config = canned_config();
    config.kill_switch = true;
    let banner = freshcrab_ui::webui::operator_banner(
        true,
        None,
        None,
        None,
        &[],
        None,
        None,
        &CycleStatus::default(),
        snapshot.snapshot_at,
        config.planner.poll_interval_seconds,
        None,
        false,
        snapshot.snapshot_at,
        true,
        &[],
    );
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("orphaned"),
            ..Default::default()
        },
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        &banner,
        banner.is_empty(),
        None,
        &[],
    );
    assert!(html.contains("Kill switch is ON"), "got: {html}");
    assert!(
        html.contains("Instance scan unavailable — orphaned state unknown"),
        "got: {html}"
    );
}

#[test]
fn operator_banner_distinguishes_stale_scan_from_unavailable() {
    // Stale: last-good data is serving, so the banner says
    // stale and never unavailable. Unavailable: no data, the
    // reverse. The two states must not share wording.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let banner = |warning, stale| {
        freshcrab_ui::webui::operator_banner(
            false,
            None,
            None,
            None,
            &[],
            None,
            None,
            &CycleStatus::default(),
            snapshot.snapshot_at,
            config.planner.poll_interval_seconds,
            warning,
            stale,
            snapshot.snapshot_at,
            true,
            &[],
        )
    };
    let stale = banner(None, true);
    assert!(stale.contains("Instance scan stale"), "got: {stale}");
    assert!(!stale.contains("Instance scan unavailable"), "got: {stale}");
    let unavailable = banner(Some("instance scan unavailable"), false);
    assert!(
        unavailable.contains("Instance scan unavailable"),
        "got: {unavailable}"
    );
    assert!(
        !unavailable.contains("Instance scan stale"),
        "got: {unavailable}"
    );
    assert_eq!(banner(None, false), "");
}

#[test]
fn dashboard_escapes_store_values() {
    let mut snapshot = canned_snapshot();
    let mut evil = test_entry("<b>evil</b>", UpdateKind::Routine);
    evil.updated_at = "50".to_string();
    snapshot.entries.push(evil);
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &canned_config()),
        &canned_config(),
        &ListQuery {
            tab: Some("queue"),
            ..Default::default()
        },
        Some(&HashSet::new()),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(html.contains("&lt;b&gt;evil&lt;/b&gt;"), "got: {html}");
    assert!(!html.contains("<b>evil</b>"), "got: {html}");
}

#[test]
#[ignore = "requires Playwright and Chromium"]
fn worker_log_browser() {
    let dir = freshcrab::test_support::ShortWorkdir::new("log");
    let mut snapshot = canned_snapshot();
    let config = canned_config();
    let entry = snapshot
        .entries
        .iter_mut()
        .find(|e| e.package == "alpha")
        .unwrap();
    entry.instance.clear();
    entry.spawn_record = Some(freshcrab::queue::SpawnRecord::new(
        "browser-run",
        "removed",
        "worker",
        "/missing",
    ));
    assert!(freshcrab::worker_log::listen(dir.path(), "browser-run"));
    let html = route_test(&get("/item?kind=updater&package=alpha"), &snapshot, &config);
    std::fs::write(dir.path().join("item.html"), html.body).unwrap();
    freshcrab::worker_log::send(dir.path(), Some("branch"));
    freshcrab::worker_log::send(dir.path(), Some("build"));
    std::fs::remove_file(dir.path().join(".steps")).unwrap();
    freshcrab::worker_log::send(dir.path(), Some("validate"));
    freshcrab::worker_log::stopped("browser-run");
    let log = route_test(
        &get("/api/item/log?kind=updater&package=alpha&instance=&run_id=browser-run&after=0"),
        &snapshot,
        &config,
    );
    std::fs::write(dir.path().join("log.json"), log.body).unwrap();
    freshcrab::worker_log::abandon("browser-run");
    assert!(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/worker_log_browser.py"
            ))
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn item_page_shows_every_field_and_the_forge_link() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let item = item_from_query(&snapshot, &parse_query("kind=review&ref=obs:123"))
        .unwrap()
        .unwrap();
    let html = freshcrab_ui::webui::render_item(&snapshot, &config, item, None, None, true, None);
    assert!(html.contains("← Needs you"), "got: {html}");
    assert!(
        html.contains("https://build.opensuse.org/request/show/123"),
        "got: {html}"
    );
    assert!(
        html.contains("&quot;reference&quot;: &quot;obs:123&quot;"),
        "got: {html}"
    );
    let item = item_from_query(&snapshot, &parse_query("kind=updater&package=theta"))
        .unwrap()
        .unwrap();
    let html = freshcrab_ui::webui::render_item(&snapshot, &config, item, None, None, true, None);
    assert!(
        html.contains("https://build.opensuse.org/request/show/456"),
        "got: {html}"
    );
    assert!(
        html.contains("&quot;package&quot;: &quot;theta&quot;"),
        "got: {html}"
    );
}

#[test]
#[ignore = "uv run --with playwright cargo test -p freshcrab-ui --test webui _browser -- --ignored"]
fn dashboard_browser() {
    let (state, dir, _) = decide_test_state();
    let config = live_config();
    let request = HttpRequest {
        update_check_v1: false,
        worker_protocol: false,
        authorization: None,
        cookie: None,
        csrf_token: None,
        forwarded_proto: None,
        method: "GET".into(),
        path: "/api/queue".into(),
        query: parse_query("q=pkg&page=1"),
        body: Vec::new(),
        content_type: None,
        loopback_trusted: false,
        forwarded_present: false,
        origin_null: false,
    };
    let mut snapshot = state.read_published().unwrap().snapshot;
    Arc::make_mut(&mut snapshot).check_instance = Some("obs/https/api.opensuse.org".into());
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("queue"),
            ..ListQuery::from_query(&request.query)
        },
        Some(&HashSet::new()),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &["GitHub queue is not watched: drain warning".to_string()],
    );
    std::fs::write(dir.path().join("index.html"), html).unwrap();
    let mut paged = canned_snapshot();
    paged.reviews.clear();
    paged.entries = (0..240)
        .map(|i| test_entry(&format!("pkg-{i:03}"), UpdateKind::Routine))
        .collect();
    for (name, query) in [
        ("encoded", "state=pending&q=pkg%2D&page=2&tab=queue"),
        ("reordered", "q=pkg&state=pending&page=2&tab=queue"),
        ("explicit", "state=pending&q=pkg&page=2&tab=queue"),
        (
            "duplicate",
            "q=zzz&q=pkg&state=pending&page=2&tab=queue&tab=cycle",
        ),
    ] {
        for (endpoint, ext) in [("/", "html"), ("/api/queue", "json")] {
            // The API refuses duplicate keys by policy; the
            // duplicate fixture exercises client pager
            // normalization, so its JSON payload comes from
            // the effective single-value query.
            let effective = if name == "duplicate" && ext == "json" {
                "q=pkg&state=pending&page=2"
            } else {
                query
            };
            let response = route_test(&get(&format!("{endpoint}?{effective}")), &paged, &config);
            assert_eq!(response.status, 200);
            std::fs::write(dir.path().join(format!("{name}.{ext}")), response.body).unwrap();
        }
        std::fs::write(dir.path().join(format!("{name}.query")), query).unwrap();
    }
    for (name, query) in [
        ("needs-you", "tab=needs-you"),
        ("queue", "tab=queue"),
        ("filtered", "tab=queue&progress=1"),
        ("cycle", "tab=cycle"),
        ("budget", "tab=budget"),
        ("held", "tab=held"),
        ("escalated", "tab=escalated"),
        ("in-progress", "tab=in-progress"),
        ("parked", "tab=parked"),
        ("orphaned", "tab=orphaned"),
    ] {
        let html = route_test(&get(&format!("/?{query}")), &snapshot, &config).body;
        std::fs::write(dir.path().join(format!("{name}.html")), html).unwrap();
    }
    // A warning-banner dashboard: the operator-warnings
    // section stands beside the tab section, so browser
    // selectors must scope to the tab section by id.
    let warning_config = Config {
        kill_switch: true,
        ..config.clone()
    };
    let warning_html = route_test(&get("/?tab=needs-you"), &snapshot, &warning_config).body;
    assert!(warning_html.contains("Operator warnings"), "{warning_html}");
    std::fs::write(dir.path().join("needs-you-warning.html"), warning_html).unwrap();
    // The cycle fixture starts from a recorded poll, so the
    // browser sequence exercises refresh over a non-null
    // server-rendered poll line, not only the empty shape.
    let initial_poll = PollState::from_attempt(PollAttempt::succeeded(
        1_700_000_000,
        PollSummary {
            items: 17,
            polled_forges: 1,
            ..Default::default()
        },
    ));
    let cycle_html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("cycle"),
            ..Default::default()
        },
        None,
        &CycleStatus::default(),
        Some(&initial_poll),
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    std::fs::write(dir.path().join("cycle.html"), cycle_html).unwrap();
    // Prepared-action item page for the body round-trip
    // browser check: untouched omits the scrubbed preview,
    // cleared/edited sends the change.
    let mut prepared_snapshot = canned_snapshot();
    prepared_snapshot.reviews[0].prepared_action =
        Some(freshcrab::review_queue::PreparedReviewAction {
            kind: "comment".to_string(),
            body: "prepared exact body".to_string(),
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
    let prepared_item = item_from_query(&prepared_snapshot, &parse_query("kind=review&ref=obs:1"))
        .unwrap()
        .unwrap();
    let prepared_html = freshcrab_ui::webui::render_item(
        &prepared_snapshot,
        &config,
        prepared_item,
        None,
        None,
        true,
        None,
    );
    std::fs::write(dir.path().join("prepared.html"), prepared_html).unwrap();
    let capture = |name| {
        let response =
            route_decide_published_test(&request, &state, &config, None, Some(loopback_addr()));
        assert_eq!(response.status, 200);
        std::fs::write(dir.path().join(format!("{name}.json")), response.body).unwrap();
    };
    let releaser_audit = state.load_releaser_audit(state.queue.lock().unwrap().is_shadow());
    state.publish(
        &state.queue.lock().unwrap(),
        &state.observer.lock().unwrap(),
        Some(PollAttempt::succeeded(
            1_700_000_000,
            PollSummary {
                items: 17,
                polled_forges: 1,
                ..Default::default()
            },
        )),
        CycleStatus::default(),
        releaser_audit,
    );
    let live = DryRun::new(false);
    state.mark_cycle_started(123);
    {
        let mut queue = state.queue.lock().unwrap();
        state.watch_cycle(&mut queue, false);
        queue.lock_entry("grad-pkg", "worker", 123, &live).unwrap();
        queue
            .set_status_for("grad-pkg", "", "in_progress", &live)
            .unwrap();
        queue.save(&live).unwrap();
        capture("start");
        queue.set_status_for("grad-pkg", "", "done", &live).unwrap();
        queue.save(&live).unwrap();
        capture("done");
        queue.on_progress = None;
        state.publish(
            &queue,
            &state.observer.lock().unwrap(),
            None,
            CycleStatus::default(),
            state.load_releaser_audit(queue.is_shadow()),
        );
    }
    let response = route_decide_published_test(
        &post_decide(
            "/api/decide",
            r#"{"package":"esc-pkg","fingerprint":"build:why?","decision":"retry","decided_by":"tom"}"#,
        ),
        &state,
        &config,
        None,
        Some(loopback_addr()),
    );
    assert_eq!(response.status, 200);
    capture("decision");
    assert!(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/dashboard_browser.py"
            ))
            .arg(dir.path())
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn priority_get_is_405_naming_post() {
    let response = route_test(&get("/api/priority"), &canned_snapshot(), &canned_config());
    assert_eq!(response.status, 405);
    assert!(
        response.body.contains("use POST"),
        "body was: {}",
        response.body
    );
}

#[test]
fn router_serves_pages_json_and_errors() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(&get("/"), &snapshot, &config);
    assert_eq!(response.status, 200);
    assert!(response.body.contains("Needs you"));
    let response = route_test(&get("/api/queue"), &snapshot, &config);
    assert_eq!(response.status, 200);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    // 15 canned rows minus the terminal obs:6, excluded
    // unless state=terminal is requested.
    assert_eq!(json["total"], 14);
    assert_eq!(json["shown"], 14);
    assert_eq!(json["rows"][0]["handle"], "beta");
    // Priority serializes as the lowercase word, as before.
    assert_eq!(json["rows"][0]["priority"], "security");
    let response = route_test(&get("/api/queue?queue=hotfix"), &snapshot, &config);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["total"], 2);
    let response = route_test(&get("/api/item?kind=review&ref=obs:1"), &snapshot, &config);
    assert_eq!(response.status, 200);
    assert!(response.body.contains("\"kind\": \"review\""));
    let response = route_test(&get("/item?kind=updater&package=nope"), &snapshot, &config);
    assert_eq!(response.status, 404);
    assert!(response.body.contains("no such item"));
    let response = route_test(
        &get("/api/item?kind=updater&package=nope"),
        &snapshot,
        &config,
    );
    assert_eq!(response.status, 404);
    assert!(response.body.contains("\"error\""));
    let response = route_test(&get("/item"), &snapshot, &config);
    assert_eq!(response.status, 400);
    let response = route_test(&get("/nope"), &snapshot, &config);
    assert_eq!(response.status, 404);
    assert!(response.body.contains("no such route"));
    let mut post = get("/");
    post.method = "POST".to_string();
    let response = route_test(&post, &snapshot, &config);
    assert_eq!(response.status, 405);
    // An unknown path is a 404 whatever the method; a known
    // path with a wrong method stays a 405.
    let mut post = get("/nope");
    post.method = "POST".to_string();
    let response = route_test(&post, &snapshot, &config);
    assert_eq!(response.status, 404);
    assert!(response.body.contains("no such route"));
    let mut post = get("/api/nope");
    post.method = "POST".to_string();
    let response = route_test(&post, &snapshot, &config);
    assert_eq!(response.status, 404);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["error"], "no such route");
}

#[test]
fn dashboard_table_renders_the_open_ask() {
    // The ask is a dashboard column, not JSON-only: a human
    // reading the queue view sees the open question.
    let mut snapshot = canned_snapshot();
    let waiting = snapshot
        .entries
        .iter_mut()
        .find(|entry| entry.package == "epsilon")
        .unwrap();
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
    let config = canned_config();
    let response = route_test(&get("/?tab=queue"), &snapshot, &config);
    assert_eq!(response.status, 200);
    assert!(response.body.contains(">Phase / Ask</th>"));
    assert!(response.body.contains("which path?"));
}

#[test]
fn budget_response_and_panel_carry_attribution() {
    let row = spend_row("foo", 225);
    let mut budget = canned_budget();
    budget.snapshot.attribution_today = vec![row.clone()];
    budget.snapshot.attribution_month = vec![row];
    let snapshot = canned_snapshot();
    let config = canned_config();
    let panel = BudgetPanel::from_snapshots(&dashboard_for(&snapshot, &budget), &config, None);
    let json = serde_json::to_value(budget_response(&panel, &[])).unwrap();
    assert_eq!(json["attribution_today"][0]["package"], "foo");
    assert_eq!(json["attribution_today"][0]["cache_read"], 20);
    assert_eq!(json["attribution_month"][0]["step"], "build");
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(html.contains("foo build test-model/opencode: 150 fresh + 25 cached tokens"));
    assert!(html.contains("/budget?period=today"));
    assert!(html.contains("/budget?period=month"));
    for period in ["today", "month"] {
        assert_eq!(json["package_totals"][period][0]["cost_micros"], 225);
        let html = spend::render(
            &panel,
            &parse_query(&format!("period={period}&package=foo")),
        );
        for value in ["build", "test-model", "opencode", "$0.000225"] {
            assert!(html.contains(value));
        }
    }
}

/// The dashboard renders the daemon status as-is: a cycle in
/// progress with its poll line, and the no-cycle-yet state
/// when nothing ran.
#[test]
fn dashboard_shows_cycle_and_poll_status() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let poll = PollState::from_attempt(PollAttempt::succeeded(
        1_700_000_300,
        PollSummary {
            items: 7,
            polled_forges: 1,
            skipped_wrong_response: 1,
            skipped_out_of_scope: 7,
            ..Default::default()
        },
    ));
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("cycle"),
            ..Default::default()
        },
        None,
        &CycleStatus {
            in_progress: true,
            started_at: Some(1_700_000_000),
            finished_at: Some(1_700_000_300),
        },
        Some(&poll),
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    // The client refresh matches the server fallback for a
    // failed/skipped poll without a reason.
    assert!(
        html.contains("forge poll failed")
            && html.contains(
                "poll.latest.outcome === \"failed\" ? \"forge poll failed\" : \"skipped\""
            )
            && !html.contains("reason ?? poll.latest.outcome"),
        "client poll fallback must match the server: {html}"
    );
    let html = html.split("<script>").next().unwrap();
    assert!(html.contains("Cycle in progress since"), "got: {html}");
    assert!(html.contains("last cycle finished at"), "got: {html}");
    assert!(
        html.contains("Last poll: 7 items from 1 forge"),
        "got: {html}"
    );
    // Running after the first cycle, without a start stamp:
    // the in-progress line still carries the last finish.
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("cycle"),
            ..Default::default()
        },
        None,
        &CycleStatus {
            in_progress: true,
            started_at: None,
            finished_at: Some(1_700_000_300),
        },
        Some(&poll),
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    let html = html.split("<script>").next().unwrap();
    assert!(html.contains("Cycle in progress"), "got: {html}");
    assert!(html.contains("last cycle finished at"), "got: {html}");
    // Running with no previous cycle: no finish line at all.
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("cycle"),
            ..Default::default()
        },
        None,
        &CycleStatus {
            in_progress: true,
            started_at: Some(1_700_000_600),
            finished_at: None,
        },
        Some(&poll),
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    let html = html.split("<script>").next().unwrap();
    assert!(html.contains("Cycle in progress since"), "got: {html}");
    assert!(!html.contains("cycle finished at"), "got: {html}");
    assert!(html.contains("1 malformed"), "got: {html}");
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("cycle"),
            ..Default::default()
        },
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    let html = html.split("<script>").next().unwrap();
    assert!(html.contains("No cycle completed yet."), "got: {html}");
    assert!(html.contains("No poll recorded yet."), "got: {html}");
    // A failed, then skipped, attempt keeps the retained
    // counters labelled with the success's own time.
    for (attempt, label, reason) in [
        (
            PollAttempt::Failed {
                at: 1_700_000_900,
                reason: "forge unreachable",
            },
            "Latest poll failed",
            "forge unreachable",
        ),
        (
            PollAttempt::Skipped {
                at: 1_700_001_200,
                reason: "kill switch on",
            },
            "Latest poll skipped",
            "kill switch on",
        ),
    ] {
        let mut retained = poll.clone();
        retained.record(attempt);
        let html = freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("cycle"),
                ..Default::default()
            },
            None,
            &CycleStatus {
                in_progress: false,
                started_at: Some(1_700_001_200),
                finished_at: Some(1_700_001_500),
            },
            Some(&retained),
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        );
        let html = html.split("<script>").next().unwrap();
        assert!(html.contains(label), "outcome label: {html}");
        assert!(html.contains(reason), "poll reason: {html}");
        assert!(html.contains("Last successful poll at"), "got: {html}");
        assert!(html.contains("7 items from 1 forge"), "got: {html}");
    }
    // Failed and skipped attempts before any success render
    // their outcome and reason with no retained counters.
    for (attempt, label, reason) in [
        (
            PollAttempt::Failed {
                at: 1_700_000_900,
                reason: "forge unreachable",
            },
            "Latest poll failed",
            "forge unreachable",
        ),
        (
            PollAttempt::Skipped {
                at: 1_700_001_200,
                reason: "kill switch on",
            },
            "Latest poll skipped",
            "kill switch on",
        ),
    ] {
        let poll = PollState::from_attempt(attempt);
        let html = freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery {
                tab: Some("cycle"),
                ..Default::default()
            },
            None,
            &CycleStatus::default(),
            Some(&poll),
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        );
        let html = html.split("<script>").next().unwrap();
        assert!(html.contains(label), "outcome label: {html}");
        assert!(html.contains(reason), "poll reason: {html}");
        assert!(
            html.contains("No successful poll recorded yet."),
            "got: {html}"
        );
        assert!(!html.contains("items from"), "got: {html}");
    }
}

#[test]
fn dashboard_pagination_hrefs_escape_ampersands() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(
        &get("/?tab=queue&page=2&queue=hotfix&kind=security"),
        &snapshot,
        &config,
    );
    assert_eq!(response.status, 200);
    assert!(
        response
            .body
            .contains("href=\"/?queue=hotfix&amp;kind=security&amp;page=1&amp;tab=queue\""),
        "got: {}",
        response.body
    );
}

#[test]
fn list_query_ignores_unknown_filter_values() {
    let query = ListQuery::from_query(&parse_query("kind=bogus&queue=bogus"));
    assert_eq!(query.kind, None);
    assert_eq!(query.queue, None);
    let query = ListQuery::from_query(&parse_query("kind=security&queue=hotfix"));
    assert_eq!(query.kind.as_deref(), Some("security"));
    assert_eq!(query.queue.as_deref(), Some("hotfix"));
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(&get("/api/queue?kind=bogus"), &snapshot, &config);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["total"], 14);
}

#[test]
fn activity_empty_range_link_and_form_round_trip() {
    let now = 1_800_000_000;
    let snapshot = canned_activity_snapshot(now);
    // Entirely before retention: the page shows 0 days, and
    // the JSON link and the From/To form carry the original
    // custom query — not the resolved (from, from), which
    // would re-resolve as a 1-day range.
    let query = ActivityQuery {
        from: parse_day("2020-01-01"),
        to: parse_day("2020-01-31"),
        ..Default::default()
    };
    let html = freshcrab_ui::webui::render_activity(&snapshot, &query, now);
    assert!(html.contains("0 days"));
    assert!(html.contains("name=\"from\" value=\"2020-01-01\""));
    assert!(html.contains("name=\"to\" value=\"2020-01-31\""));
    assert!(html.contains("/api/activity?from=2020-01-01&amp;to=2020-01-31"));
    // Following the JSON link re-resolves to the same empty range.
    let href = html
        .split("/api/activity?")
        .nth(1)
        .expect("JSON link")
        .split('"')
        .next()
        .expect("link end");
    let params: Vec<(String, String)> = href
        .replace("&amp;", "&")
        .split('&')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((k.to_string(), v.to_string()))
        })
        .collect();
    let relinked = ActivityQuery::from_query(&params);
    let (from, to) = resolve_activity_range(&relinked, now);
    assert_eq!(from, to);
    assert_eq!(
        activity_stats(&snapshot, from, to, now, Default::default()).days,
        0
    );
    // A lone `from` in the future round-trips the same way:
    // the form leaves To blank and the link carries `from` only.
    let query = ActivityQuery {
        from: parse_day("2028-01-01"),
        ..Default::default()
    };
    let html = freshcrab_ui::webui::render_activity(&snapshot, &query, now);
    assert!(html.contains("name=\"from\" value=\"2028-01-01\""));
    assert!(html.contains("name=\"to\" value=\"\""));
    assert!(html.contains("/api/activity?from=2028-01-01\""));
}

#[test]
fn activity_page_rejected_to_us_table_shows_declined_verdicts_only() {
    let now = now_unix();
    let snapshot = canned_activity_snapshot(now);
    let config = canned_config();
    let page = route_test(&get("/activity"), &snapshot, &config);
    assert_eq!(page.status, 200);
    assert!(
        page.body.contains("<td>MINE-DECLINED</td>"),
        "got: {}",
        page.body
    );
    assert!(
        !page.body.contains("<td>FORWARDED</td>"),
        "got: {}",
        page.body
    );
}

#[test]
fn activity_graph_breaks_on_undefined_days() {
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
    let svg = freshcrab_ui::webui::render_activity_graph(&stats.per_day);
    assert!(svg.contains("<svg"));
    assert_eq!(svg.matches("role=\"img\"").count(), 3);
    assert_eq!(svg.matches("<svg width=\"100%\"").count(), 3);
    assert!(svg.contains("stroke-dasharray=\"none\""));
    assert!(svg.contains("stroke-dasharray=\"10 5\""));
    // % rejected to us is undefined on day 1 (no forward
    // decided), so its line breaks into two isolated diamonds.
    assert_eq!(svg.matches("<polyline").count(), 2);
    assert_eq!(svg.matches("fill=\"var(--link)\"><path").count(), 2);
}

#[test]
fn activity_page_rounds_daily_percentages() {
    let now = now_unix();
    let mut snapshot = canned_activity_snapshot(now);
    let mut record = test_record("obs:105", "default");
    record.action_history = vec![
        activity_action("accept", now),
        activity_action("accept", now),
        activity_action("request-changes", now),
    ];
    snapshot.reviews = vec![record];
    let html = route_test(&get("/activity"), &snapshot, &canned_config()).body;
    assert!(html.contains("<td>66.7%</td><td>33.3%</td>"));
}

#[test]
fn activity_routes_render_stats_graph_and_dashboard_link() {
    let now = now_unix();
    let snapshot = canned_activity_snapshot(now);
    let config = canned_config();
    let page = route_test(&get("/activity"), &snapshot, &config);
    assert_eq!(page.status, 200);
    assert!(page.body.contains("Activity"));
    // The heading labels the 30-day lookback, which the
    // range covers exactly.
    assert!(page.body.contains("last 30 days ("));
    assert!(!page.body.contains("last 31 days"));
    // The default 30-day range also catches the old record's
    // request-changes (6 days back), so the route totals are
    // 5 reviewed / 3 rejected, not the 3-day totals.
    assert!(page.body.contains("Rejected by us 60.0% (3 of 5)"));
    assert!(page.body.contains("Rejected to us 50.0% (1 of 2)"));
    assert!(
        page.body
            .contains("<td>100.0%</td><td>0.0%</td><td>0.0%</td>")
    );
    assert!(page.body.contains("<td>50.0%</td><td>50.0%</td><td>—</td>"));
    assert!(page.body.contains("<svg"));
    assert!(page.body.contains("Per-day %"));
    let api = route_test(&get("/api/activity"), &snapshot, &config);
    assert_eq!(api.status, 200);
    let value: serde_json::Value = serde_json::from_str(&api.body).unwrap();
    assert_eq!(value["reviewed"], 5);
    assert_eq!(value["rejected_by_us"], 3);
    // 30 days: 29 days back plus today.
    assert_eq!(value["per_day"].as_array().unwrap().len(), 30);
    let dash = route_test(&get("/?tab=activity"), &snapshot, &config);
    assert!(dash.body.contains("href=\"/activity\""));
}

#[test]
fn cooldown_expired_requires_self_filed_and_excludes_hotfix() {
    let config = canned_config();
    let now = now_unix();
    // Self-filed, lapsed cooldown: expired, as before.
    let mut self_filed = test_record("obs:10", "default");
    self_filed.self_filed = true;
    self_filed.cooldown_until = Some((now - 60).to_string());
    assert!(record_row(&self_filed, &config.prepare_priority_overrides(), now).cooldown_expired);
    // Self-filed hotfix, lapsed cooldown: the cooldown never
    // held it back, so the row is not expired and the cell
    // reads like no cooldown, not "expired".
    let mut hotfix = test_record("obs:11", "default");
    hotfix.self_filed = true;
    hotfix.hotfix = true;
    hotfix.cooldown_until = Some((now - 60).to_string());
    let hotfix_row = record_row(&hotfix, &config.prepare_priority_overrides(), now);
    assert!(!hotfix_row.cooldown_expired);
    assert_eq!(freshcrab_ui::webui::cooldown_text(&hotfix_row), "—");
    // Never self-filed, lapsed cooldown: no cooldown to expire.
    let mut never_filed = test_record("obs:12", "default");
    never_filed.cooldown_until = Some((now - 60).to_string());
    assert!(!record_row(&never_filed, &config.prepare_priority_overrides(), now).cooldown_expired);
    // Neither gated-out row matches the needs-human filter
    // through its cooldown.
    let mut snapshot = canned_snapshot();
    snapshot.reviews.push(hotfix);
    snapshot.reviews.push(never_filed);
    let query = ListQuery {
        needs_human: true,
        ..ListQuery::default()
    };
    let rows = filtered_sorted_rows(&snapshot, &config, &query);
    let found = handles(&rows);
    assert!(!found.contains(&"obs:11"));
    assert!(!found.contains(&"obs:12"));
}

#[test]
fn huge_page_number_does_not_panic_and_renders_empty() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let response = route_test(
        &get("/api/queue?page=18446744073709551615"),
        &snapshot,
        &config,
    );
    assert_eq!(response.status, 200);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["shown"], 0);
    assert_eq!(json["total"], 14);
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("queue"),
            ..ListQuery::from_query(&parse_query("page=99"))
        },
        Some(&HashSet::new()),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(
        html.contains("Page 99 is past the end of the list"),
        "got: {html}"
    );
}

#[test]
fn dashboard_uses_relative_ages_until_a_month_and_groups_token_counts() {
    let now = 1_700_000_000;
    assert_eq!(age_text("1699999940", now), "1m ago");
    assert_eq!(age_text("300", now), "1970-01-01");
    assert_eq!(utc_time("<bad>"), "&lt;bad&gt;");
    assert_eq!(grouped_tokens(1_234_567), "1,234,567");
}

#[test]
fn summary_counts_before_pagination_and_keeps_non_status_filters() {
    let mut snapshot = canned_snapshot();
    for i in 0..101 {
        snapshot
            .entries
            .push(test_entry(&format!("pkg-{i}"), UpdateKind::Routine));
    }
    let config = canned_config();
    let html = route_test(&get("/?tab=queue&q=pkg-&state=pending"), &snapshot, &config).body;
    assert!(html.contains("Pending</span> <strong>101</strong>"));
    assert!(html.contains("100 of 101 shown (page 1)"));
    assert_eq!(html.matches("<tr data-row-key=").count(), 100);
    assert!(html.contains("q=pkg%2D&amp;progress=1&amp;page=1&amp;tab=queue"));
    assert!(html.contains("state=pending&amp;q=pkg%2D&amp;page=2&amp;tab=queue"));
    let locked = route_test(&get("/?tab=queue&progress=1"), &snapshot, &config).body;
    assert!(locked.contains("Has Lock</span> <strong>1</strong>"));
    assert!(locked.contains("<br><small>Has lock</small>"));
    assert!(locked.contains("1 of 1 shown (page 1)"));
    assert!(locked.contains("time and queue details for obs:5"));
    assert!(locked.contains("name=\"progress\" value=\"1\" checked"));
    let filters = route_test(
        &get("/?tab=queue&queue=reviewer&kind=hotfix&activity=human&human=1"),
        &snapshot,
        &config,
    )
    .body;
    for value in ["reviewer", "hotfix", "human"] {
        assert!(filters.contains(&format!("<option value=\"{value}\" selected>")));
    }
    assert!(filters.contains("name=\"human\" value=\"1\" checked"));
    assert!(filters.contains("<details open>"));
    let api = route_test(&get("/api/queue?progress=1"), &snapshot, &config);
    let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
    assert_eq!(data["total"], 115);
    assert!(data["rows"][0].get("entry_index").is_none());
}

#[test]
fn budget_panel_unlimited_sr_cap_never_reached() {
    // A 0 daily SR cap is unlimited (None): the panel never
    // marks it reached and renders "unlimited".
    let mut snapshot = canned_snapshot();
    snapshot.srs_filed_today = 10;
    let config = Config {
        daily_sr_cap: None,
        ..Config::default()
    };
    let panel = canned_panel(&snapshot, &config);
    assert!(!panel.daily_sr_cap_reached);
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(
        html.contains("Daily SR cap: 10 filed today / unlimited"),
        "got: {html}"
    );
    let response = route_test(&get("/api/budget"), &snapshot, &config);
    assert_eq!(response.status, 200);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["daily_sr_cap"]["cap"], serde_json::Value::Null);
    assert_eq!(json["daily_sr_cap"]["cap_reached"], false);
}

#[test]
fn budget_panel_marks_daily_sr_cap_reached() {
    let mut snapshot = canned_snapshot();
    snapshot.srs_filed_today = 10;
    let config = canned_config();
    assert_eq!(config.daily_sr_cap, Some(10));
    let panel = canned_panel(&snapshot, &config);
    assert!(panel.daily_sr_cap_reached);
    let html = freshcrab_ui::webui::render_budget_panel(&panel);
    assert!(
        html.contains("Daily SR cap: 10 filed today / 10 (cap reached)"),
        "got: {html}"
    );
    let response = route_test(&get("/api/budget"), &snapshot, &config);
    assert_eq!(response.status, 200);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["daily_sr_cap"]["filed_today"], 10);
    assert_eq!(json["daily_sr_cap"]["cap"], 10);
    assert_eq!(json["daily_sr_cap"]["cap_reached"], true);
}

#[test]
fn budget_panel_shows_cap_stopped() {
    let mut snapshot = canned_snapshot();
    let config = canned_config();
    if let Some(dispatch) = &mut snapshot.last_cycle_dispatch {
        dispatch.cap_stopped = 3;
        if let Some(counts) = dispatch.by_forge.get_mut("obs/default") {
            counts.cap_stopped = 3;
        }
    }
    let html = freshcrab_ui::webui::render_dispatch(&canned_panel(&snapshot, &config));
    assert!(
        html.contains("obs/default: 2 dispatched, 1 skipped, 3 cap-stopped"),
        "got: {html}"
    );
    let response = route_test(&get("/api/budget"), &snapshot, &config);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(
        json["last_cycle"]["by_forge"]["obs/default"]["cap_stopped"],
        3
    );
    assert_eq!(json["last_cycle"]["cap_stopped"], 3);
}

#[test]
fn updater_item_distinguishes_empty_instance_from_omission() {
    let mut snapshot = canned_snapshot();
    let mut tagged = test_entry("alpha", UpdateKind::Routine);
    tagged.instance = "other".into();
    tagged.status = "cancelled".into();
    snapshot.entries.push(tagged);
    let config = canned_config();
    for route in ["/item", "/api/item"] {
        let url = format!("{route}?kind=updater&package=alpha");
        assert_eq!(route_test(&get(&url), &snapshot, &config).status, 400);
        for (instance, status) in [("", "pending"), ("other", "cancelled")] {
            let response = route_test(
                &get(&format!("{url}&instance={instance}")),
                &snapshot,
                &config,
            );
            assert_eq!(response.status, 200);
            if route == "/api/item" {
                let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
                assert_eq!(json["item"]["status"], status);
            }
        }
    }
}

#[test]
fn item_lookup_needs_kind_and_names_nothing_unknown() {
    let snapshot = canned_snapshot();
    assert!(item_from_query(&snapshot, &parse_query("package=alpha")).is_err());
    assert!(item_from_query(&snapshot, &parse_query("kind=other&package=alpha")).is_err());
    assert!(item_from_query(&snapshot, &parse_query("kind=updater")).is_err());
    assert!(
        item_from_query(&snapshot, &parse_query("kind=updater&package=nope"))
            .unwrap()
            .is_none()
    );
    assert!(
        item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=obs:1&instance=default")
        )
        .unwrap()
        .is_some()
    );
    assert!(
        item_from_query(
            &snapshot,
            &parse_query("kind=review&ref=obs:1&instance=other")
        )
        .unwrap()
        .is_none()
    );
    // A query matching more than one item is ambiguous (400),
    // not the first match: a package in two instances, or a
    // reference in two instances, with no instance given.
    let mut ambiguous = canned_snapshot();
    let mut second_theta = test_entry("theta", UpdateKind::Routine);
    second_theta.instance = "other".to_string();
    ambiguous.entries.push(second_theta);
    ambiguous.reviews.push(test_record("obs:1", "other"));
    assert!(matches!(
        item_from_query(&ambiguous, &parse_query("kind=updater&package=theta")),
        Err(ItemLookupError::Ambiguous)
    ));
    assert!(matches!(
        item_from_query(&ambiguous, &parse_query("kind=review&ref=obs:1")),
        Err(ItemLookupError::Ambiguous)
    ));
    // Naming the instance disambiguates.
    assert!(
        item_from_query(
            &ambiguous,
            &parse_query("kind=updater&package=theta&instance=other")
        )
        .unwrap()
        .is_some()
    );
    assert!(
        item_from_query(
            &ambiguous,
            &parse_query("kind=review&ref=obs:1&instance=other")
        )
        .unwrap()
        .is_some()
    );
    // And the route answers 400 with the ambiguous wording.
    let config = canned_config();
    let response = route_test(
        &get("/api/item?kind=updater&package=theta"),
        &ambiguous,
        &config,
    );
    assert_eq!(response.status, 400);
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["error"], "ambiguous item");
    let response = route_test(&get("/item?kind=review&ref=obs:1"), &ambiguous, &config);
    assert_eq!(response.status, 400);
    assert_eq!(response.body, "ambiguous item\n");
}

#[test]
fn queue_identity_survives_filtering_and_distinguishes_instances() {
    let mut snapshot = canned_snapshot();
    let mut other = snapshot.entries[0].clone();
    other.instance = "other&host".into();
    snapshot.entries.push(other);
    let config = canned_config();
    let key = "data-row-key=\"updater:other&amp;host:alpha\"";
    for path in ["/?tab=queue", "/?tab=queue&instance=other%26host"] {
        let html = route_test(&get(path), &snapshot, &config).body;
        assert_eq!(html.matches(key).count(), 1);
        let row = html
            .split_once(key)
            .unwrap()
            .1
            .split_once("</tr>")
            .unwrap()
            .0;
        assert_eq!(row.matches("<td").count(), 5);
        assert!(row.contains("<details data-disclosure=\"queue-details\"><summary"));
    }
}

#[test]
fn spend_links_combine_instances_and_escape_exact_names() {
    let mut snapshot = canned_snapshot();
    let name = "a+<&";
    for (entry, instance) in snapshot.entries.iter_mut().zip(["one", "two"]) {
        entry.package = name.into();
        entry.instance = instance.into();
    }
    let config = canned_config();
    let mut budget = canned_budget();
    let mut second = spend_row(name, 2);
    budget.snapshot.reserved = (10, 7);
    second.model = "<model>".into();
    second.step = "test".into();
    budget.snapshot.attribution_today = vec![spend_row(name, 1)];
    budget.snapshot.attribution_month = vec![
        spend_row("z", 3),
        spend_row(name, 1),
        second,
        spend_row("A+<&", 0),
    ];
    let render = |url: &str| route_test_with_budget(&get(url), &snapshot, &budget, &config).body;
    let link = "/budget?period=month&amp;package=a%2B%3C%26";
    for instance in ["one", "two"] {
        assert!(
            render(&format!(
                "/item?kind=updater&package=a%2B%3C%26&instance={instance}"
            ))
            .contains(link)
        );
    }
    let table = render("/budget");
    assert!(table.contains(link), "{table}");
    assert!(table.find("a+&lt;&amp;").unwrap() < table.find(">z</a>").unwrap());
    assert!(table.contains("$0.000000"));
    assert!(table.contains("10 tokens ($0.000007)"));
    let detail = render(&link.replace("&amp;", "&"));
    assert!(detail.contains("$0.000003"));
    assert!(detail.contains("&lt;model&gt;"));
    assert!(!detail.contains("<model>"));
    assert!(!detail.contains("A+&lt;"));
    let json: serde_json::Value = serde_json::from_str(&render("/api/budget")).unwrap();
    let totals = &json["package_totals"];
    assert_eq!(totals["today"][0]["cost_micros"], 1);
    assert_eq!(totals["month"][0]["package"], name);
    assert_eq!(totals["month"][0]["cost_micros"], 3);
    assert_eq!(totals["month"][1]["package"], "z");
    assert_eq!(totals["month"][2]["cost_micros"], 0);
}

#[test]
fn oversized_budget_pages_do_not_repeat_page_one() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let mut budget = canned_budget();
    budget.snapshot.attribution_month.push(spend_row("foo", 1));
    let page = format!("page={}", usize::MAX as u128 + 1);
    let html = route_test_with_budget(
        &get(&format!("/budget?{page}")),
        &snapshot,
        &budget,
        &config,
    );
    assert!(html.body.contains("Page unavailable"));
    assert!(!html.body.contains(">foo</a>"));
    let response = route_test_with_budget(
        &get(&format!("/api/budget?{page}")),
        &snapshot,
        &budget,
        &config,
    );
    let json: serde_json::Value = serde_json::from_str(&response.body).unwrap();
    assert_eq!(json["package_coverage"]["month"]["page"], usize::MAX);
    assert_eq!(json["package_totals"]["month"], serde_json::json!([]));
    assert_eq!(json["attribution_month"], serde_json::json!([]));
}

#[test]
fn activity_distinguishes_identical_submissions_on_different_servers() {
    let now = now_unix();
    let mut snapshot = canned_activity_snapshot(now);
    for url in ["https://first.example.org", "https://second.example.org"] {
        snapshot.outcomes.submitted("foo", "alias", "7", now, url);
    }
    let cfg = canned_config();
    let api = route_test(&get("/api/activity?range=7"), &snapshot, &cfg);
    let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
    let rows = data["cohort_rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    let html = route_test(&get("/activity?range=7"), &snapshot, &cfg);
    let text = html.body.replace("<wbr>", "");
    assert!(!api.body.contains("example.org"));
    assert!(!text.contains("example.org"));
    let mut ids: Vec<_> = snapshot
        .outcomes
        .obs_submits
        .iter()
        .map(|r| r.server.as_deref().unwrap())
        .collect();
    ids.sort_unstable();
    assert_ne!(ids[0], ids[1]);
    for (row, id) in rows.iter().zip(ids) {
        assert_eq!(row["server_id"], id);
        assert!(text.contains(&format!("Server {id}")));
    }
}

#[test]
fn named_takeover_of_unnamed_claim_appears_on_its_own_day() {
    use freshcrab::observer::PinnedToday;

    let dir = freshcrab::test_support::test_tempdir().unwrap();
    let path = dir.path().join("queue.json");
    let mut queue = Queue::open(path.to_str().unwrap()).unwrap();
    let live = DryRun::new(false);
    let today = day_start(1_800_000_000);
    let started = today + 3600;
    {
        let _clock = PinnedToday::pin_at_instant(today - 3600);
        queue
            .add(
                test_entry("foo", UpdateKind::Routine),
                DedupChecks::none(),
                &live,
            )
            .unwrap();
        queue
            .claim_entry_for("foo", "", "worker-a", None, &live)
            .unwrap();
        queue.save(&live).unwrap();
    }
    let _clock = PinnedToday::pin_at_instant(started);
    queue.load().unwrap();
    let entry = queue.find("foo").unwrap();
    assert!(entry.events.last().unwrap().next.is_none());
    assert!(entry.lock.as_ref().unwrap().reclaimable(started));
    queue
        .claim_entry_for("foo", "", "worker-b", Some("run-b"), &live)
        .unwrap();
    queue.save(&live).unwrap();
    queue.load().unwrap();
    let pending = QueueSnapshot::from_queue_at(&queue, started);
    let config = canned_config();
    let get_stats = |snapshot| {
        let response = route_test(&get("/api/activity?range=7"), snapshot, &config);
        serde_json::from_str::<serde_json::Value>(&response.body).unwrap()
    };
    let _later = PinnedToday::pin_at_instant(started + 60);
    queue.set_status("foo", "blocked", &live).unwrap();
    queue.save(&live).unwrap();
    queue.load().unwrap();
    let snapshot = QueueSnapshot::from_queue_at(&queue, now_unix());
    let stats = get_stats(&snapshot);
    assert_eq!(stats["cohort_total"], 2);
    assert_eq!(stats["updater"]["cancelled"], 1);
    assert_eq!(stats["per_day"][5]["updater"]["cancelled"], 1);
    assert_eq!(stats["cohort_rows"][0]["at"], today - 3600);
    assert_eq!(stats["cohort_rows"][0]["state"], "cancelled");
    assert_eq!(stats["updater"]["failed"], 1);
    assert_eq!(stats["per_day"][6]["updater"]["failed"], 1);
    assert_eq!(stats["cohort_rows"][1]["id"], "run-b");
    assert_eq!(stats["cohort_rows"][1]["at"], started);
    assert_eq!(get_stats(&pending)["updater"]["pending"], 1);
    let day = day_key(today);
    let html = route_test(
        &get(&format!("/activity?from={day}&to={day}&sample=1-0")),
        &snapshot,
        &config,
    );
    assert!(html.body.contains("Run · Failed"));
    assert!(html.body.contains("Unlabeled instance / foo / run-b"));
    assert!(!html.body.contains("Run · Cancelled"));
}

#[test]
fn activity_routes_use_published_day_across_midnight() {
    let day = day_start(1_700_000_000);
    let now = day + DAY_SECS - 1;
    let mut snapshot = canned_activity_snapshot(now);
    snapshot
        .outcomes
        .record_run("foo", "", "last", now, freshcrab::api::cohorts::Run::Ready);
    let cfg = canned_config();
    let api = route_test(&get("/api/activity?range=7"), &snapshot, &cfg);
    let data: serde_json::Value = serde_json::from_str(&api.body).unwrap();
    assert_eq!(data["to"], day_key(day));
    assert_eq!(data["per_day"][6]["updater"]["ready"], 1);
    let html = route_test(&get("/activity?range=7"), &snapshot, &cfg);
    assert!(html.body.contains(&format!("to {})", day_key(day))));
    assert!(html.body.contains("Unlabeled instance / foo / last"));
}

#[test]
fn oversized_legacy_run_ids_keep_activity_responses_bounded_and_distinct() {
    let now = 1_800_000_000;
    let mut snapshot = canned_activity_snapshot(now);
    let prefix = format!("{}{}", "🦀<&\"".repeat(16), "\"".repeat(16_384));
    for i in 0..50 {
        snapshot.outcomes.record_run(
            "foo",
            "",
            &format!("{prefix}{i}"),
            now - 50 + i,
            freshcrab::api::cohorts::Run::Ready,
        );
    }
    let stats = activity_stats(
        &snapshot,
        day_start(now - 50),
        day_start(now) + DAY_SECS,
        now,
        Default::default(),
    );
    let json = serde_json::to_string(&stats).unwrap();
    let html = render_activity(&snapshot, &ActivityQuery::default(), now);
    assert!(
        json.len() < 128 * 1024 && html.len() < 128 * 1024,
        "JSON: {} bytes, HTML: {} bytes",
        json.len(),
        html.len()
    );
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    let rows = json["cohort_rows"].as_array().unwrap();
    assert_eq!(rows.len(), 50);
    let html = html.replace("<wbr>", "");
    let mut seen = std::collections::HashSet::new();
    for (i, row) in rows.iter().enumerate() {
        let label = row["id"].as_str().unwrap();
        assert!(label.starts_with("🦀<&\""));
        assert!(label.chars().count() <= 128);
        assert!(seen.insert(label));
        assert!(html.contains(&escape_html(label)));
        assert_eq!(snapshot.outcomes.runs[i].id, format!("{prefix}{i}"));
    }
}

#[test]
fn cohort_rows_keep_distinct_full_length_run_ids() {
    let now = 1_800_000_000;
    let mut snapshot = canned_activity_snapshot(now);
    let ids = ["a", "b"].map(|suffix| format!("{}{suffix}", "x".repeat(299)));
    for (i, id) in ids.iter().enumerate() {
        snapshot.outcomes.record_run(
            "<foo>",
            "",
            id,
            now - 2 + i as u64,
            freshcrab::api::cohorts::Run::Ready,
        );
    }
    let stats = activity_stats(
        &snapshot,
        day_start(now - 2),
        day_start(now) + DAY_SECS,
        now,
        Default::default(),
    );
    let json = serde_json::to_value(&stats).unwrap();
    let html = cohorts::render(&stats).replace("<wbr>", "");
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(json["cohort_rows"][i]["id"], *id);
        assert!(html.contains(id));
    }
}

#[test]
fn historical_cohorts_share_range_graph_and_paginated_evidence() {
    use freshcrab::api::cohorts::{Filing, Outcome, Run};
    let now = 1_800_000_000;
    let today = day_start(now);
    let mut snapshot = canned_activity_snapshot(now);
    let h = &mut snapshot.outcomes;
    for (i, state) in [Filing::Accepted, Filing::Declined, Filing::Open]
        .into_iter()
        .enumerate()
    {
        h.obs_submits.push(Outcome {
            server: None,
            id: i.to_string(),
            package: "<foo>".into(),
            instance: "obs".into(),
            state,
            at: today - 1,
        });
    }
    for i in 0..50 {
        h.runs.push(Outcome {
            server: None,
            id: format!("run-{i}"),
            instance: "".into(),
            package: "foo".into(),
            at: if i == 0 { today - 1 } else { today },
            state: match i {
                0 => Run::Ready,
                1 | 2 => Run::Failed,
                3 => Run::Unknown,
                4 => Run::Cancelled,
                _ => Run::Pending,
            },
        });
    }
    let from = today - DAY_SECS;
    let stats = activity_stats(
        &snapshot,
        from,
        today + DAY_SECS,
        now,
        freshcrab::api::cohorts::Page {
            number: 2,
            sample: None,
        },
    );
    let json = serde_json::to_value(&stats).unwrap();
    assert_eq!(json["outgoing_devel"]["accepted_pct"], 50.0);
    assert_eq!(json["outgoing_devel"]["open"], 1);
    assert_eq!(json["per_day"][0]["outgoing_devel"], json["outgoing_devel"]);
    assert!(json["per_day"][1]["outgoing_devel"]["accepted_pct"].is_null());
    assert_eq!(
        json["updater"]["ready_pct"],
        freshcrab::api::pct_or_none(1, 3).unwrap()
    );
    assert_eq!(json["updater"]["pending"], 45);
    assert_eq!(json["cohort_total"], 53);
    assert_eq!(json["cohort_rows"].as_array().unwrap().len(), 3);
    let first = activity_stats(&snapshot, from, today + DAY_SECS, now, Default::default());
    let first_html = cohorts::render(&first);
    assert!(first_html.contains("&lt;foo&gt;"));
    assert!(!first_html.contains("<foo>"));
    let html = cohorts::render(&stats);
    assert!(html.contains("50.0%"));
    assert!(html.contains("Page 2 of 2"));
    assert!(html.contains("<circle"));
    let empty = activity_stats(&snapshot, from, from, now, Default::default());
    let json = serde_json::to_value(&empty).unwrap();
    assert_eq!(json["cohort_total"], 0);
    assert!(json["updater"]["ready_pct"].is_null());
    assert!(json["outgoing_devel"]["accepted_pct"].is_null());
    assert!(cohorts::render(&empty).contains("Unavailable"));
}

#[test]
fn activity_marks_undated_legacy_work_outside_the_rate() {
    let today = day_start(1_800_000_000);
    let mut snapshot = canned_activity_snapshot(today + 60);
    snapshot.outcomes.coverage_start = Some(today - 2 * DAY_SECS);
    snapshot
        .outcomes
        .unknown_start_days
        .insert(today - DAY_SECS);
    let stats = activity_stats(
        &snapshot,
        today - DAY_SECS,
        today,
        today + 60,
        Default::default(),
    );
    assert!(cohorts::render(&stats).contains("Partial coverage · unknown run start"));
}

#[test]
fn cohort_coverage_and_equal_rates_keep_both_markers_and_partial_evidence() {
    use freshcrab::api::cohorts::{Filing, Run};
    let today = day_start(1_800_000_000);
    let mut snapshot = canned_activity_snapshot(today + 60);
    let start = today - 2 * DAY_SECS + 3600;
    let h = &mut snapshot.outcomes;
    h.coverage_start = Some(start);
    h.record_run("foo", "", "1", start, Run::Ready);
    h.record_run("bar", "", "2", start, Run::Cancelled);
    h.submitted("foo", "default", "7", start, "https://api.opensuse.org");
    h.obs_submits[0].state = Filing::Accepted;
    let stats = activity_stats(
        &snapshot,
        today - 3 * DAY_SECS,
        today + DAY_SECS,
        today + 60,
        Default::default(),
    );
    let json = serde_json::to_value(&stats).unwrap();
    let days = &json["per_day"];
    assert_eq!(days[0]["cohort_coverage"], "uncovered");
    assert_eq!(days[1]["cohort_coverage"], "partial");
    assert_eq!(days[1]["updater"]["ready"], 1);
    assert_eq!(days[2]["cohort_coverage"], "full");
    assert_eq!(days[2]["updater"]["ready"], 0);
    assert_eq!(days[3]["cohort_coverage"], "partial");
    let html = cohorts::render(&stats);
    assert!(html.contains("No coverage"));
    assert!(html.contains("Partial coverage · Ready 100.0%"));
    assert!(html.contains("Full coverage · Ready Unavailable (0 ready"));
    assert!(html.contains("1 ready of 1 ready or failed attempts"));
    assert!(html.contains("1 cancelled"));
    let one = activity_stats(
        &snapshot,
        day_start(start),
        day_start(start) + DAY_SECS,
        today + 60,
        Default::default(),
    );
    let svg = cohorts::render(&one);
    assert_eq!(svg.matches("<svg ").count(), 2);
    assert_eq!(svg.matches("<circle ").count(), 2);
    assert!(svg.contains("Daily updater readiness"));
    assert!(svg.contains("Daily devel acceptance"));
}

#[test]
fn history_distinguishes_unlabeled_and_literal_default_runs() {
    use freshcrab::api::cohorts::Run;
    let now = day_start(1_800_000_000) + 3600;
    let mut snapshot = canned_activity_snapshot(now);
    for instance in ["default", ""] {
        snapshot
            .outcomes
            .record_run("foo", instance, "same", now, Run::Ready);
    }
    let query = ActivityQuery::default();
    let (from, to) = resolve_activity_range(&query, now);
    let json = serde_json::to_value(activity_stats(&snapshot, from, to, now, query.page)).unwrap();
    assert_eq!(json["updater"]["ready"], 2);
    assert_eq!(json["cohort_rows"][0]["instance"], "");
    assert_eq!(json["cohort_rows"][1]["instance"], "default");
    let html = render_activity(&snapshot, &query, now);
    assert!(html.contains("Unlabeled instance / foo / same"));
    assert!(html.contains("default / foo / same"));
}

#[test]
fn activity_json_link_tracks_the_effective_page() {
    let now = 1_800_000_000;
    let mut snapshot = canned_activity_snapshot(now);
    let query = ActivityQuery::from_query(&[("page".into(), "999".into())]);
    for i in 0..51 {
        snapshot.outcomes.record_run(
            "foo",
            "",
            &i.to_string(),
            now,
            freshcrab::api::cohorts::Run::Ready,
        );
        if i == 0 || i == 50 {
            let html = render_activity(&snapshot, &query, now);
            let href = html
                .split_once("/api/activity?")
                .unwrap()
                .1
                .split('"')
                .next()
                .unwrap();
            assert!(!href.contains("page=999"));
            assert_eq!(href.contains("page=2&amp;"), i == 50);
            assert!(href.ends_with(&format!("sample={}-0", i + 1)));
        }
    }
}

#[test]
fn cohort_middle_page_orders_only_its_slice_and_keeps_range_totals() {
    use freshcrab::api::cohorts::Run;
    let now = day_start(1_800_000_000) + 3600;
    let mut snapshot = canned_activity_snapshot(now);
    for i in (0..125).rev() {
        let id = (i + 1).to_string();
        if i % 2 == 0 {
            snapshot
                .outcomes
                .record_run("foo", "", &id, now - 125 + i, Run::Ready);
        } else {
            snapshot.outcomes.submitted(
                "foo",
                "default",
                &id,
                now - 125 + i,
                "https://api.opensuse.org",
            );
        }
    }
    let stats = activity_stats(
        &snapshot,
        day_start(now),
        day_start(now) + DAY_SECS,
        now,
        freshcrab::api::cohorts::Page {
            number: 2,
            sample: None,
        },
    );
    let json = serde_json::to_value(stats).unwrap();
    assert_eq!(json["updater"]["ready"], 63);
    assert_eq!(json["outgoing_devel"]["open"], 62);
    let rows = json["cohort_rows"].as_array().unwrap();
    assert_eq!(rows.len(), 50);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["id"], (i + 51).to_string());
        assert_eq!(
            row["instance"],
            if i.is_multiple_of(2) { "" } else { "default" }
        );
    }
}

#[test]
fn cohort_day_links_pin_each_days_membership_including_empty_days() {
    use freshcrab::api::cohorts::Run;
    let now = 1_800_000_000;
    let today = day_start(now);
    let yesterday = today - DAY_SECS;
    let mut snapshot = canned_activity_snapshot(now);
    let h = &mut snapshot.outcomes;
    h.coverage_start = Some(yesterday - DAY_SECS);
    for (id, at) in [("1", yesterday - 1), ("2", yesterday + 30)] {
        h.record_run("foo", "", id, at, Run::Ready);
        h.submitted("foo", "", id, at, "https://api.opensuse.org");
    }
    let pinned = ActivityQuery::from_query(&[("sample".into(), "2-2".into())]);
    let html = render_activity(&snapshot, &pinned, now);
    for (day, expected) in [(yesterday, 1), (today, 0)] {
        let date = day_key(day);
        let href = html
            .split_once(&format!("#history\">{date}</a>"))
            .unwrap()
            .0
            .rsplit_once("href=\"/activity?")
            .unwrap()
            .1
            .replace("&amp;", "&");
        let query = ActivityQuery::from_query(&parse_query(&href));
        let (from, to) = resolve_activity_range(&query, now);
        assert_eq!((from, to), (day, day + DAY_SECS));
        let later = day.to_string();
        snapshot
            .outcomes
            .record_run("foo", "", &later, day, Run::Failed);
        snapshot
            .outcomes
            .submitted("foo", "", &later, day, "https://api.opensuse.org");
        let stats = activity_stats(&snapshot, from, to, now, query.page);
        let json = serde_json::to_value(stats).unwrap();
        assert_eq!(json["cohort_total"], 2 * expected);
        assert_eq!(json["updater"]["ready"], expected);
        assert_eq!(json["outgoing_devel"]["open"], expected);
        assert_eq!(json["cohort_sample"], format!("{expected}-{expected}"));
    }
}

#[test]
fn cohort_page_links_pin_membership_across_appends() {
    use freshcrab::api::cohorts::Run;
    let now = 1_800_000_000;
    let mut snapshot = canned_activity_snapshot(now);
    for i in 0..49 {
        snapshot
            .outcomes
            .record_run("foo", "", &i.to_string(), now - 10, Run::Pending);
    }
    snapshot
        .outcomes
        .submitted("one", "default", "101", now - 3, "https://api.opensuse.org");
    snapshot
        .outcomes
        .submitted("two", "default", "102", now - 2, "https://api.opensuse.org");
    let first = render_activity(&snapshot, &ActivityQuery::default(), now);
    assert!(first.contains("default / one / 101"));
    assert!(!first.contains("default / two / 102"));
    assert!(first.contains("page=2&amp;sample=49-2#history"));
    let href = first
        .split_once("/api/activity?")
        .unwrap()
        .1
        .split('"')
        .next()
        .unwrap();
    let pinned = ActivityQuery::from_query(&parse_query(&href.replace("&amp;", "&")));
    snapshot
        .outcomes
        .record_run("foo", "", "later", now - 5, Run::Pending);
    snapshot.outcomes.submitted(
        "three",
        "default",
        "103",
        now - 7,
        "https://api.opensuse.org",
    );
    let (from, to) = resolve_activity_range(&pinned, now);
    let json = serde_json::to_value(activity_stats(&snapshot, from, to, now, pinned.page)).unwrap();
    assert_eq!(json["cohort_total"], 51);
    assert_eq!(json["cohort_rows"][49]["id"], "101");
    let query = ActivityQuery::from_query(&[
        ("page".into(), "2".into()),
        ("sample".into(), "49-2".into()),
    ]);
    let second = render_activity(&snapshot, &query, now);
    assert!(second.contains("default / two / 102"));
    assert!(!second.contains("default / one / 101"));
    assert!(second.contains("page=1&amp;sample=49-2#history"));
    assert!(second.contains("&amp;page=2&amp;sample=49-2"));
    let (from, to) = resolve_activity_range(&query, now);
    let json = serde_json::to_value(activity_stats(&snapshot, from, to, now, query.page)).unwrap();
    assert_eq!(json["cohort_total"], 51);
    assert_eq!(json["cohort_sample"], "49-2");
    assert_eq!(json["cohort_rows"][0]["id"], "102");
    // The sample caps the prefix, not its identities.
    snapshot.outcomes.obs_submits.swap(1, 2);
    let rows = serde_json::to_value(activity_stats(&snapshot, from, to, now, query.page)).unwrap();
    assert_eq!(rows["cohort_sample"], "49-2");
    assert_eq!(rows["cohort_rows"][0]["id"], "101");
}

/// Both decision forms: no browser token field exists (the
/// form posts,
/// never GETs, so nothing lands in the URL); the submit button
/// starts disabled and the islands handler enables it;
/// a 2xx is read back and a dry-run
/// (`recorded: false`) is shown as simulated, never reloaded
/// as if persisted.
fn assert_decision_form(html: &str, endpoint: &str) {
    assert!(
        html.contains(&format!(
            "<form method=\"post\" data-decide=\"{endpoint}\">"
        )),
        "{html}"
    );
    // No browser token field: the daemon token is server-side.
    assert!(!html.contains("data-token"), "{html}");
    assert!(!html.contains("name=\"token\""), "{html}");
    assert!(!html.contains("daemon token"), "{html}");
    assert!(!html.contains("dashboard sign-in"), "{html}");
    assert!(
        html.contains("Record decision locally"),
        "outcome-labelled button missing: {html}"
    );
    // The handler lives in islands.js, delegated: no
    // per-section inline script in the rendered page, and
    // the submit is enabled there, on load and after swaps.
    assert!(
        !html.contains("mutationBound"),
        "inline mutation script still rendered: {html}"
    );
    let islands = freshcrab_ui::webui::ISLANDS_JS;
    let handler = islands
        .find("document.addEventListener(\"submit\"")
        .expect("delegated submit handler");
    // Two enable passes: one inside the htmx:afterSwap
    // listener for swapped-in forms, one on load. Pin the
    // count so dropping either call fails here instead of
    // leaving submits dead on that path.
    assert_eq!(
        islands.matches("enableMutationForms(document)").count(),
        2,
        "enable pass must run on load and after htmx swaps"
    );
    let after_swap = islands
        .find("document.addEventListener(\"htmx:afterSwap\"")
        .expect("afterSwap enable listener");
    let swap_enable = islands
        .find("enableMutationForms(document)")
        .expect("enable submit after swap");
    let load_enable = islands
        .rfind("enableMutationForms(document)")
        .expect("enable submit on load");
    assert!(
        handler < after_swap && after_swap < swap_enable && swap_enable < load_enable,
        "enable passes out of order: handler, afterSwap, swap enable, load enable"
    );
    // Busy while recording, merely disabled before the
    // handler binds: aria-busy is set with the submit
    // disable and cleared wherever the button re-enables.
    assert!(
        islands.contains("button.setAttribute(\"aria-busy\", \"true\")"),
        "submit does not mark the button busy"
    );
    assert!(
        islands.contains("button.removeAttribute(\"aria-busy\")"),
        "busy mark is never cleared"
    );
    // An htmx swap elsewhere re-runs the enable pass over
    // the whole document: it must skip a submit already in
    // flight, and the handler itself must refuse a second
    // submit (keyboard requestSubmit bypasses the disabled
    // button), or the same decision posts twice.
    assert!(
        islands
            .contains("button.getAttribute(\"aria-busy\") !== \"true\") button.disabled = false"),
        "enable pass re-enables an in-flight submit"
    );
    assert!(
        islands.contains("button.getAttribute(\"aria-busy\") === \"true\") return;"),
        "submit handler does not refuse an in-flight resubmit"
    );
    assert!(
        islands.contains("meta[name=\"csrf-token\"]"),
        "decision handler does not send the CSRF header"
    );
    assert!(islands.contains("X-CSRF-Token"));
    assert!(!islands.contains("\"Authorization\""));
    assert!(islands.contains("data.recorded === false"));
    assert!(islands.contains("namespace mismatch"));
    assert!(islands.contains("Not recorded"));
    assert!(!islands.contains("if (response.ok) { window.location.reload(); return; }"));
    // The handler refuses a form whose decision revision
    // is missing or empty instead of posting the decision
    // without its binding: the guard runs before the fetch.
    assert!(islands.contains("[name=decision_revision]"));
    assert!(islands.contains("!revisionInput.value.trim()"));
    assert!(islands.contains("no decision binding"));
    let guard = islands.find("no decision binding").expect("binding guard");
    let fetch = islands
        .find("fetch(priority || roleMode || prepared || form.dataset.decide")
        .expect("fetch");
    assert!(guard < fetch, "binding guard after fetch");
    // A stale question is distinguished from other
    // refusals, by the error kind, not the message text.
    assert!(islands.contains(r#"data.kind === "stale_decision""#));
    assert!(islands.contains("changed since this page loaded"));
}

#[test]
fn item_page_priority_form_posts_to_the_priority_endpoint() {
    // The item page is where the operator sees the priority;
    // changing it there posts the same {handle, priority}
    // body the CLI-shaped endpoint takes, through the shared
    // mutation handler in islands.js: session CSRF header
    // from the page chrome, JSON body, no browser token
    // field, submit disabled until the handler binds.
    let config = canned_config();
    let mut snapshot = canned_snapshot();
    snapshot.entries = vec![test_entry("alpha", UpdateKind::Routine)];
    snapshot.reviews = vec![test_record("obs:2", "default")];
    snapshot.reviews[0].hotfix = true;
    for (html, handle, current) in [
        (
            freshcrab_ui::webui::render_item(
                &snapshot,
                &config,
                Item::Updater(&snapshot.entries[0]),
                None,
                None,
                true,
                None,
            ),
            "alpha",
            "routine",
        ),
        (
            freshcrab_ui::webui::render_item(
                &snapshot,
                &config,
                Item::Reviewer(&snapshot.reviews[0]),
                None,
                None,
                true,
                None,
            ),
            "obs:2",
            "hotfix",
        ),
    ] {
        assert!(
            html.contains("<form method=\"post\" data-priority=\"/api/priority\">"),
            "{html}"
        );
        assert!(
            html.contains(&format!(
                "<input type=\"hidden\" name=\"handle\" value=\"{handle}\">"
            )),
            "{html}"
        );
        for priority in ["security", "hotfix", "routine"] {
            let checked = if priority == current { " checked" } else { "" };
            assert!(
                html.contains(&format!(
                    "name=\"priority\" value=\"{priority}\" required{checked}>"
                )),
                "{priority} option missing or wrongly checked: {html}"
            );
        }
        assert!(
            html.contains("<button type=\"submit\" disabled>Save priority locally</button>"),
            "{html}"
        );
        // The shared mutation handler in islands.js: CSRF
        // header from the meta tag, JSON to the form
        // endpoint, the stored effective priority read back
        // before any reload.
        let islands = freshcrab_ui::webui::ISLANDS_JS;
        assert!(islands.contains("meta[name=\"csrf-token\"]"));
        assert!(islands.contains("X-CSRF-Token"));
        assert!(islands.contains("data.effective"));
        assert!(!html.contains("Authorization"), "{html}");
        assert!(!html.contains("name=\"token\""), "{html}");
        assert!(!html.contains("daemon token"), "{html}");
        assert!(!html.contains("dashboard sign-in"), "{html}");
    }
}

#[test]
fn scope_page_script_sends_the_session_csrf_header() {
    // The scope page's fetch carries the per-session CSRF
    // token from the page chrome as a header, like every
    // other mutation script; without it a signed-in scope
    // preview/apply would refuse at the UI edge.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let html = route_test(&get("/scope"), &snapshot, &config).body;
    assert!(
        html.contains("meta[name=\"csrf-token\"]"),
        "scope script does not read the CSRF meta tag: {html}"
    );
    assert!(
        html.contains("headers['X-CSRF-Token'] = csrf.content"),
        "scope script does not send the CSRF header: {html}"
    );
}

#[test]
fn interactive_review_renders_only_for_escalated_items() {
    let config = canned_config();
    let mut snapshot = canned_snapshot();
    // Escalated updater with a decision binding: options,
    // decided_by, auth explanation, revision-bound form.
    let mut entry = test_entry("esc-pkg", UpdateKind::Routine);
    entry.status = "escalated".to_string();
    entry.escalated_at = Some("1700000200".to_string());
    entry.escalation_reason = Some("content silence".to_string());
    snapshot.entries = vec![entry];
    let view = freshcrab_api::EntryViewDto {
        package: "esc-pkg".to_string(),
        instance: String::new(),
        worker_control: None,
        ocr: freshcrab_api::OcrViewDto {
            verdict: "GO".to_string(),
            binding: "bound".to_string(),
            grader: None,
            tree: None,
            findings: Vec::new(),
            truncated: false,
        },
        comparison: freshcrab_api::ComparisonViewDto::Missing(
            freshcrab_api::ComparisonMissingDto {
                status: freshcrab_api::UnavailableStatusDto,
                reason: "none".to_string(),
            },
        ),
        decision: Some(freshcrab_api::DecisionViewDto {
            decision_revision: "a".repeat(64),
            options: vec!["retry".to_string(), "drop it".to_string()],
            escalation_reason: Some("content silence".to_string()),
            escalated_at: Some("1700000200".to_string()),
        }),
    };
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        Some(&view),
        None,
        true,
        None,
    );
    assert!(html.contains(">Decision</h2>"), "{html}");
    assert!(html.contains("data-decide=\"/api/decide\""), "{html}");
    assert!(html.contains("name=\"decision_revision\""), "{html}");
    assert!(html.contains("name=\"instance\""), "{html}");
    assert!(html.contains("value=\"retry\""), "{html}");
    assert!(html.contains("value=\"drop it\""), "{html}");
    assert!(html.contains("name=\"decided_by\""), "{html}");
    assert_decision_form(&html, "/api/decide");
    assert!(!html.contains("localStorage"), "{html}");
    let updater_page = html.clone();
    // The auth explanation never offers a browser token field.
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        Some(&view),
        None,
        true,
        None,
    );
    assert!(!html.contains("dashboard sign-in"), "{html}");
    assert!(
        html.contains("name=\"decided_by\" value=\"dashboard (loopback)\""),
        "decided-by defaulted, not typed: {html}"
    );
    assert!(!html.contains("data-token"), "{html}");
    // No decision binding: no form at all.
    let mut plain = view.clone();
    plain.decision = None;
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        Some(&plain),
        None,
        true,
        None,
    );
    assert!(!html.contains("data-decide=\""), "{html}");

    // An empty or whitespace revision in the binding view
    // renders no form: the submit handler drops empty fields,
    // so the form could only post without its binding.
    for empty in ["", "   "] {
        let mut blank = view.clone();
        blank.decision.as_mut().unwrap().decision_revision = empty.to_string();
        let html = freshcrab_ui::webui::render_item(
            &snapshot,
            &config,
            Item::Updater(&snapshot.entries[0]),
            Some(&blank),
            None,
            true,
            None,
        );
        assert!(!html.contains("data-decide=\""), "{empty:?}: {html}");
    }

    // Escalated review record: the three existing kinds only.
    let mut record = test_record("obs:9", "default");
    record.status = "escalated".to_string();
    record.escalated_at = Some("1700000200".to_string());
    record.escalation_reason = Some("needs a human".to_string());
    record.escalation_revision = Some("a".repeat(64));
    snapshot.reviews = vec![record];
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Reviewer(&snapshot.reviews[0]),
        None,
        None,
        true,
        None,
    );
    assert!(
        html.contains("data-decide=\"/api/review-decide\""),
        "{html}"
    );
    for kind in ["approved", "declined", "dismissed"] {
        assert!(html.contains(&format!("value=\"{kind}\"")), "{html}");
    }
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Reviewer(&snapshot.reviews[0]),
        None,
        None,
        true,
        None,
    );
    assert_decision_form(&html, "/api/review-decide");
    // Two decision sections on one page share the one
    // delegated islands handler; neither page carries a
    // per-section inline mutation script that could
    // double-bind or leave a submit disabled.
    let combined = format!("{updater_page}{html}");
    assert_eq!(
        combined
            .matches("form method=\"post\" data-decide=")
            .count(),
        2
    );
    assert!(!combined.contains("mutationBound"), "{combined}");
    assert_eq!(
        freshcrab_ui::webui::ISLANDS_JS
            .matches("document.addEventListener(\"submit\"")
            .count(),
        1
    );
    assert_eq!(combined.matches("id=\"decision-updater\"").count(), 1);
    assert_eq!(combined.matches("id=\"decision-review\"").count(), 1);
    assert!(
        !combined.contains("id=\"decision\""),
        "duplicate decision-section id: {combined}"
    );
    // Legacy escalated record without a revision: no form —
    // an empty binding would post an unbound direct decide.
    snapshot.reviews[0].escalation_revision = None;
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Reviewer(&snapshot.reviews[0]),
        None,
        None,
        true,
        None,
    );
    assert!(!html.contains("data-decide=\""), "{html}");
    // An empty or whitespace escalation revision renders no
    // form either, for the same reason.
    for empty in ["", "   "] {
        snapshot.reviews[0].escalation_revision = Some(empty.to_string());
        let html = freshcrab_ui::webui::render_item(
            &snapshot,
            &config,
            Item::Reviewer(&snapshot.reviews[0]),
            None,
            None,
            true,
            None,
        );
        assert!(!html.contains("data-decide=\""), "{empty:?}: {html}");
    }
    snapshot.reviews[0].escalation_revision = None;
    // Non-escalated review record: no decision actions.
    snapshot.reviews[0].status = "open".to_string();
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Reviewer(&snapshot.reviews[0]),
        None,
        None,
        true,
        None,
    );
    assert!(!html.contains("data-decide=\""), "{html}");

    // The escalated list labels each item with its time.
    snapshot.reviews[0].status = "escalated".to_string();
    let page = route_test(&get("/?tab=escalated"), &snapshot, &config).body;
    assert!(page.contains("esc-pkg"), "{page}");
    assert!(page.contains("escalated at"), "{page}");
}

#[test]
fn remote_dashboard_disables_loopback_only_controls() {
    // A signed-in remote caller gets loopback-only controls
    // disabled and named, never an enabled button whose
    // submit 403s; the loopback caller keeps them enabled.
    let mut snapshot = canned_snapshot();
    snapshot.check_instance = Some("obs/https/api.opensuse.org".into());
    let config = canned_config();
    let query = ListQuery::from_dashboard(&[("tab".into(), "queue".into())]);
    let render = |loopback_caller: bool| {
        freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &query,
            None,
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            loopback_caller,
            "",
            true,
            None,
            &[],
        )
    };
    let remote = render(false);
    assert!(
        remote.contains("<button type=\"submit\" disabled>Request check</button>"),
        "remote update-check button not disabled"
    );
    assert!(remote.contains("disabled on this connection"));
    let local = render(true);
    assert!(local.contains("<button type=\"submit\">Request check</button>"));
    assert!(!local.contains("disabled on this connection"));
    // The disabled state and hint are explicit template
    // slots, not exact markup/copy replacements a new
    // button attribute could silently break.
    let template = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/webui/update_check.html"
    ))
    .unwrap();
    assert!(template.contains("{{disabled}}"), "{template}");
    assert!(template.contains("{{hint}}"), "{template}");
    let render_rs = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/src/webui/update_check.rs"
    ))
    .unwrap();
    assert!(!render_rs.contains(".replace(\"<button"), "{render_rs}");

    // The item-page worker button follows the same rule:
    // eligible entry, both caller types.
    let mut entry = test_entry("alpha", UpdateKind::Routine);
    entry.status = "in_progress".into();
    entry.spawn_record = Some(freshcrab::queue::SpawnRecord::new(
        "run-1", "c1", "worker", ".",
    ));
    let generation = entry.run_generation;
    let instance = entry.instance.clone();
    snapshot.entries = vec![entry];
    let view = freshcrab_api::EntryViewDto {
        package: "alpha".to_string(),
        instance: instance.clone(),
        worker_control: Some(freshcrab_api::WorkerControlDto::Cancel(
            freshcrab_api::RunRequest {
                instance,
                package: "alpha".to_string(),
                expected_run_id: "run-1".to_string(),
                expected_generation: generation,
            },
        )),
        ocr: freshcrab_api::OcrViewDto {
            verdict: "GO".to_string(),
            binding: "bound".to_string(),
            grader: None,
            tree: None,
            findings: Vec::new(),
            truncated: false,
        },
        comparison: freshcrab_api::ComparisonViewDto::Missing(
            freshcrab_api::ComparisonMissingDto {
                status: freshcrab_api::UnavailableStatusDto,
                reason: "none".to_string(),
            },
        ),
        decision: None,
    };
    let item = |loopback_caller: bool| {
        freshcrab_ui::webui::render_item(
            &snapshot,
            &config,
            Item::Updater(&snapshot.entries[0]),
            Some(&view),
            None,
            loopback_caller,
            None,
        )
    };
    let remote_item = item(false);
    assert!(
        remote_item.contains("data-action=\"cancel\"")
            && remote_item.contains("disabled>Cancel Worker</button>"),
        "remote worker button not disabled: {remote_item}"
    );
    assert!(
        remote_item.contains("Loopback dashboard only — disabled on this connection."),
        "{remote_item}"
    );
    let local_item = item(true);
    assert!(
        local_item.contains(">Cancel Worker</button>")
            && !local_item.contains("disabled>Cancel Worker</button>"),
        "loopback worker button not enabled: {local_item}"
    );
    assert!(
        local_item.contains("Loopback dashboard only.")
            && !local_item.contains("disabled on this connection"),
        "{local_item}"
    );
    // A 409 keeps its refresh guidance beside the server
    // error instead of data.error winning outright.
    let conflict = local_item
        .find("response.status === 409")
        .expect("409 handling in worker script");
    let guidance = local_item
        .find("Refresh this page.")
        .expect("409 refresh guidance");
    assert!(conflict < guidance, "{local_item}");
    assert!(
        !local_item.contains("data.error || (response.status === 409"),
        "{local_item}"
    );
}

#[test]
fn operator_banner_collapses_repeated_warnings_by_class() {
    // Stored warnings from a sweep that warned per
    // project or per package collapse to one banner line
    // per class, with a count and examples; exact repeats
    // show once.
    let snapshot = canned_snapshot();
    let config = canned_config();
    let queue_warnings = vec![
        "GitHub queue search truncated (is:open org:one -author:alice): unseen items past this poll's cap escalate on later polls as seen items page past".to_string(),
        "GitHub queue search truncated (is:open org:two -author:alice): unseen items past this poll's cap escalate on later polls as seen items page past".to_string(),
        "GitHub queue is not watched: no GitHub forge is configured".to_string(),
        "GitHub queue is not watched: no GitHub forge is configured".to_string(),
        // Stored per-query search failures sharing an error
        // collapse by arm and underlying error.
        "incoming queue read failed (github:github.com): queue search is:open org:one -author:alice: source down: github queue search failed".to_string(),
        "incoming queue read failed (github:github.com): queue search is:open org:two -author:alice: source down: github queue search failed".to_string(),
        "incoming queue read failed (github:github.com): queue search is:open repo:owner/widgets -author:alice: source down: github queue search failed".to_string(),
        // The same read error on two arms collapses to one
        // line naming both.
        "incoming queue read failed (obs-a): source down: boom".to_string(),
        "incoming queue read failed (obs-b): source down: boom".to_string(),
        // An already-collapsed producer line passes through
        // as its own line, never re-collapsed.
        "incoming queue read failed (github:ghe.example.com): queue search (4 queries: is:open org:three -author:alice, is:open org:four -author:alice (+2 more)): source down: github queue search failed".to_string(),
    ];
    let coverage = freshcrab::api_dto::CoverageHealthDto {
        verdict: "partial".to_string(),
        checked: 7,
        scope_packages: Some(7),
        lost: vec!["git-maintainership".to_string(), "distrowatch".to_string()],
        undetermined: Vec::new(),
        failed: Vec::new(),
        deliberate_skips: Vec::new(),
        warnings: vec![
            "WARNING: maintainer scope: git maintainership read failed for Archiving: boom".to_string(),
            "WARNING: maintainer scope: git maintainership read failed for M17N:fonts: boom".to_string(),
            "WARNING: maintainer scope: git maintainership read failed for X11:common:Factory: boom".to_string(),
            "WARNING: maintainer scope: git maintainership read failed for devel:LLDC: boom".to_string(),
            "WARNING: maintainer scope: git maintainership read failed for devel:languages:python: boom".to_string(),
            "WARNING: maintainer scope: git maintainership read failed for devel:libraries:c_c++: boom".to_string(),
            "WARNING: maintainer scope: git maintainership read failed for devel:tools: other".to_string(),
            "WARNING: source distrowatch lost for foo: down".to_string(),
            "WARNING: source distrowatch lost for bar: down".to_string(),
            // Already-collapsed source lines stay their
            // own lines: re-collapsing would drop the
            // "(+N more)" packages from the count.
            "WARNING: source anitya lost for a, b, c, d, e (+7 more): down".to_string(),
            "WARNING: source anitya lost for f, g, h, i, j (+3 more): down".to_string(),
            "WARNING: upstream confirm failed for pkg-a: boom".to_string(),
            "WARNING: upstream confirm failed for pkg-b: boom".to_string(),
            "WARNING: upstream confirm failed for pkg-c: other".to_string(),
        ],
        at: snapshot.snapshot_at,
    };
    let banner = freshcrab_ui::webui::operator_banner(
        false,
        None,
        None,
        Some(&coverage),
        &[],
        None,
        None,
        &CycleStatus::default(),
        snapshot.snapshot_at,
        config.planner.poll_interval_seconds,
        None,
        false,
        snapshot.snapshot_at,
        true,
        &queue_warnings,
    );
    assert_eq!(
        banner.matches("git maintainership read failed").count(),
        1,
        "{banner}"
    );
    assert!(
        banner.contains("for 7 project(s): Archiving, M17N:fonts"),
        "{banner}"
    );
    assert!(banner.contains("(+2 more)"), "{banner}");
    assert_eq!(
        banner.matches("source distrowatch lost").count(),
        1,
        "{banner}"
    );
    assert!(banner.contains("lost for foo, bar: down"), "{banner}");
    assert_eq!(banner.matches("source anitya lost").count(), 2, "{banner}");
    assert!(banner.contains("(+7 more)"), "{banner}");
    assert!(banner.contains("(+3 more)"), "{banner}");
    assert_eq!(banner.matches("search truncated").count(), 1, "{banner}");
    assert!(banner.contains("truncated (2 queries:"), "{banner}");
    assert_eq!(
        banner.matches("GitHub queue is not watched").count(),
        1,
        "{banner}"
    );
    assert_eq!(
        banner.matches("upstream confirm failed").count(),
        1,
        "{banner}"
    );
    assert!(
        banner.contains(
            "upstream confirm failed for 3 package(s): \
             pkg-a, pkg-b, pkg-c: boom (+1 other error(s))"
        ),
        "{banner}"
    );
    // Per-query failures, the two-arm failure, and the
    // already-collapsed line are three read-failed lines.
    assert_eq!(
        banner.matches("incoming queue read failed").count(),
        3,
        "{banner}"
    );
    assert!(
        banner.contains(
            "incoming queue read failed (github:github.com): \
             queue search (3 queries: is:open org:one \
             -author:alice, is:open org:two -author:alice \
             (+1 more)): source down: github queue search failed"
        ),
        "{banner}"
    );
    assert!(!banner.contains("queue search is:open"), "{banner}");
    assert!(
        banner.contains(
            "incoming queue read failed (2 arms: obs-a, obs-b): \
             source down: boom"
        ),
        "{banner}"
    );
    assert!(
        banner.contains(
            "incoming queue read failed (github:ghe.example.com): \
             queue search (4 queries: is:open org:three \
             -author:alice, is:open org:four -author:alice \
             (+2 more)): source down: github queue search failed"
        ),
        "{banner}"
    );
}

#[test]
fn operator_banner_shows_every_health_line_on_every_page() {
    let snapshot = canned_snapshot();
    let mut config = canned_config();
    config.kill_switch = true;
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let mut state = state_dto(
        &dashboard,
        &config,
        Some("config <b>broken</b> at line 3"),
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    state.coverage = Some(freshcrab::api_dto::CoverageHealthDto {
        verdict: "partial".to_string(),
        checked: 7,
        scope_packages: Some(7),
        lost: vec!["repology".to_string()],
        undetermined: vec!["curl".to_string()],
        failed: vec!["wget".to_string()],
        deliberate_skips: vec!["pinned-pkg".to_string()],
        warnings: vec!["WARNING: source <repology> lost".to_string()],
        at: now_unix() - 3_600,
    });
    state.review_classification = Some(freshcrab::api_dto::ReviewClassificationHealthDto::failed(
        "review_ruleset.json",
        now_unix() - 3_600,
        "cannot read ruleset file review_ruleset.json: <missing>".to_string(),
    ));
    state.watch_health = vec![freshcrab::api_dto::WatchHealthDto {
        forge: "github".to_string(),
        instance: "github.com".to_string(),
        reason: "no github_repos configured".to_string(),
    }];
    state.cycle.in_progress = true;
    state.instances.warning = Some("instance scan unavailable".to_string());
    for path in ["/", "/budget", "/activity", "/scope"] {
        let response = freshcrab_ui::webui::route_html(&get(path), &state, None, None, true);
        assert_eq!(response.status, 200, "{path}");
        for needle in [
            "Kill switch is ON",
            "Config unreadable",
            "config &lt;b&gt;broken&lt;/b&gt; at line 3",
            "Discovery coverage partial: checked 7 package(s), sweep 1h old",
            "lost source(s): repology",
            "undetermined: curl",
            "failed: wget",
            "deliberate skips: pinned-pkg",
            "WARNING: source &lt;repology&gt; lost",
            "Review classification failed, 1h old: cannot read ruleset file review_ruleset.json: &lt;missing&gt; (ruleset review_ruleset.json)",
            "Forge github (github.com) cannot poll: no github_repos configured.",
            "Instance scan unavailable",
            "Cycle in progress",
            "Decisions and controls record during the cycle",
        ] {
            assert!(
                response.body.contains(needle),
                "{path} missing {needle:?}: {}",
                response.body
            );
        }
    }
    // A complete sweep that checked nothing banners as
    // watching nothing, with the empty resolved scope named.
    state.coverage = Some(freshcrab::api_dto::CoverageHealthDto {
        verdict: "complete".to_string(),
        checked: 0,
        scope_packages: Some(0),
        lost: Vec::new(),
        undetermined: Vec::new(),
        failed: Vec::new(),
        deliberate_skips: Vec::new(),
        warnings: Vec::new(),
        at: now_unix(),
    });
    let response = freshcrab_ui::webui::route_html(&get("/"), &state, None, None, true);
    assert!(
        response
            .body
            .contains("Discovery coverage complete: checked 0 package(s)"),
        "{}",
        response.body
    );
    assert!(
        response
            .body
            .contains("watching nothing (resolved scope is empty)"),
        "{}",
        response.body
    );
    // A config naming no forge at all banners: nothing is
    // polled, and the empty leg list never reads healthy.
    let mut fresh = snapshot.clone();
    fresh.snapshot_at = now_unix();
    fresh.incoming_last_poll_unix = now_unix();
    fresh.incoming_arms_scanned = 1;
    let no_forges = state_dto(
        &dashboard_for(&fresh, &canned_budget()),
        &canned_config(),
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response = freshcrab_ui::webui::route_html(&get("/"), &no_forges, None, None, true);
    assert!(
        response
            .body
            .contains("no forges configured; no forge leg is polled."),
        "{}",
        response.body
    );
    // Healthy state: a configured leg and no warnings, so no
    // banner at all.
    let mut healthy_config = canned_config();
    healthy_config.forges = vec![freshcrab::config::ForgeEntry {
        forge: "bugwarden".to_string(),
        instance: String::new(),
    }];
    healthy_config.bugzilla_search = "product:openSUSE Tumbleweed".to_string();
    healthy_config.bugzilla_assignees = vec!["alice@example.com".to_string()];
    let healthy = state_dto(
        &dashboard_for(&fresh, &canned_budget()),
        &healthy_config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    let response = freshcrab_ui::webui::route_html(&get("/"), &healthy, None, None, true);
    assert!(
        !response.body.contains("Operator warnings"),
        "{}",
        response.body
    );
}

#[test]
fn dashboard_shows_unknown_items_and_inconclusive_in_needs_human() {
    let mut snapshot = canned_snapshot();
    snapshot.unknown_items = vec![freshcrab::queue::UnknownItemRecord {
        key: "default:obs:99".to_string(),
        alias: "default".to_string(),
        target: "devel:foo/bar".to_string(),
        reason: "unjudgeable submission shape".to_string(),
        first_seen: "2026-12-30T00:00:00Z".to_string(),
        last_seen: "2026-12-30T01:00:00Z".to_string(),
        notified_reason: None,
        pending_reason: None,
    }];
    let mut inconclusive = test_record("obs:42", "default");
    inconclusive.status = "inconclusive".to_string();
    inconclusive.updated_at = "850".to_string();
    snapshot.reviews.push(inconclusive);
    let config = canned_config();
    let query = ListQuery {
        tab: Some("queue"),
        ..Default::default()
    };
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &query,
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(html.contains("Unknown items (1)"), "{html}");
    assert!(html.contains("default:obs:99"), "{html}");
    assert!(html.contains("unjudgeable submission shape"), "{html}");
    // The preset is the home set: canned escalated entry,
    // escalated record, held filing and expired cooldown,
    // plus the inconclusive record and the unknown item
    // (orphaned unjudged — no present set here).
    assert!(
        html.contains("Needs you</span> <strong>6</strong>"),
        "{html}"
    );
    // A state filter hides the unknown section (unknown items
    // carry no state) while the Needs-you preset count keeps
    // it: the preset is the home set, not the filtered rows.
    let filtered = ListQuery {
        tab: Some("queue"),
        state: Some("escalated".to_string()),
        ..ListQuery::default()
    };
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &filtered,
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(!html.contains("Unknown items ("), "{html}");
    assert!(
        html.contains("Needs you</span> <strong>6</strong>"),
        "{html}"
    );
    // In-progress is the same render-only exclusion as state:
    // the section hides, the preset count keeps the item.
    let filtered = ListQuery {
        tab: Some("queue"),
        in_progress: true,
        ..ListQuery::default()
    };
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &filtered,
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(!html.contains("Unknown items ("), "{html}");
    assert!(
        html.contains("Needs you</span> <strong>6</strong>"),
        "{html}"
    );
    // Queue/kind/day/activity name row properties an unknown
    // item does not carry: each excludes it from the section,
    // while the Needs-you preset count stays the home set.
    for filtered in [
        ListQuery {
            tab: Some("queue"),
            queue: Some("updater".to_string()),
            ..ListQuery::default()
        },
        ListQuery {
            tab: Some("queue"),
            kind: Some("routine".to_string()),
            ..ListQuery::default()
        },
        ListQuery {
            tab: Some("queue"),
            day: Some(0),
            ..ListQuery::default()
        },
        ListQuery {
            tab: Some("queue"),
            activity: Some("reviewed".to_string()),
            ..ListQuery::default()
        },
    ] {
        let html = freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &filtered,
            None,
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        );
        assert!(!html.contains("Unknown items ("), "{filtered:?}: {html}");
        // The preset count is the home set either way: the
        // unknown item counts once in it, filter or not.
        let mut baseline = snapshot.clone();
        baseline.unknown_items.clear();
        let baseline_html = freshcrab_ui::webui::render_dashboard(
            &baseline,
            &canned_panel(&baseline, &config),
            &config,
            &filtered,
            None,
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        );
        let needs_you = |html: &str| {
            html.split("Needs you</span> <strong>")
                .nth(1)
                .and_then(|rest| rest.split('<').next())
                .and_then(|count| count.parse::<usize>().ok())
        };
        assert_eq!(
            needs_you(&html),
            needs_you(&baseline_html).map(|count| count + 1),
            "{filtered:?}"
        );
    }
    let row = record_row(
        snapshot.reviews.last().unwrap(),
        &config.prepare_priority_overrides(),
        now_unix(),
    );
    assert!(
        row.ask
            .as_deref()
            .is_some_and(|ask| ask.contains("manual handling")),
        "{row:?}"
    );
}

#[test]
fn needs_you_dedupes_by_reference_and_skips_terminal_records() {
    // One Needs-you row per reference under its richest
    // kind, across incoming findings and reviewer
    // records; a terminal record's prepared action and
    // expired cooldown ask nothing.
    let mut snapshot = canned_snapshot();
    let escalation = |key: &str, kind: &str, reference: &str, action: &str| {
        freshcrab::review_queue::IncomingEscalation {
            key: key.to_string(),
            instance: "github.com".to_string(),
            instance_url: "https://github.com".to_string(),
            kind: kind.to_string(),
            request_id: None,
            reference: reference.to_string(),
            title: "t".to_string(),
            author: "bob".to_string(),
            summary: "s".to_string(),
            proposed_action: action.to_string(),
            first_seen_unix: 100,
            external_url: None,
            notified: true,
            evidence: Vec::new(),
        }
    };
    snapshot.incoming = vec![
        escalation(
            "k-org",
            "github-org-queue",
            "github:bob/widgets#7",
            "triage the org queue row",
        ),
        escalation(
            "k-review",
            "github-review-requested",
            "github:bob/widgets#7",
            "review the widgets pull request",
        ),
        // Same SR as the escalated obs:2 record, and an
        // accept/decline row beside a comment row for
        // obs:123: the decision ask outranks the comment.
        escalation(
            "k-obs2",
            "review-requested",
            "obs:2",
            "review SR 2 from the incoming queue",
        ),
        escalation(
            "k-obs123-comment",
            "comment",
            "obs:123",
            "reply to the SR 123 comment",
        ),
        escalation(
            "k-obs123-incoming",
            "incoming",
            "obs:123",
            "accept or decline SR 123",
        ),
    ];
    snapshot.incoming[2].instance = "default".to_string();
    snapshot.incoming[3].instance = "default".to_string();
    snapshot.incoming[4].instance = "default".to_string();
    // The terminal obs:6 record carries an unapproved
    // prepared action and an expired cooldown.
    snapshot.reviews[5].prepared_action = Some(freshcrab::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "terminal prepared body".to_string(),
        fingerprint: "fp".to_string(),
        revision: "rev-terminal".to_string(),
        state: "pending".to_string(),
        evidence: Vec::new(),
        created_at: String::new(),
        grace_tier: None,
        grace_days: None,
        edited: false,
        approved_at: None,
        approver: None,
    });
    snapshot.reviews[5].self_filed = true;
    snapshot.reviews[5].cooldown_until = Some((now_unix() - 60).to_string());
    let html = route_test(&get("/?tab=needs-you"), &snapshot, &canned_config()).body;
    // Richest incoming kind stands for the GitHub item.
    assert!(
        html.contains("review the widgets pull request"),
        "got: {html}"
    );
    assert!(
        !html.contains("triage the org queue row"),
        "org-queue copy deduped: {html}"
    );
    // The escalated record stands for obs:2; the
    // incoming copy does not list beside it.
    assert!(
        !html.contains("review SR 2 from the incoming queue"),
        "incoming copy deduped: {html}"
    );
    // Accept/decline outranks the comment for obs:123.
    assert!(html.contains("accept or decline SR 123"), "got: {html}");
    assert!(
        !html.contains("reply to the SR 123 comment"),
        "comment copy deduped: {html}"
    );
    // Terminal obs:6 asks nothing.
    assert!(
        !html.contains("Approve prepared comment?"),
        "terminal prepared action listed: {html}"
    );
    assert!(
        !html.contains("terminal prepared body"),
        "terminal prepared body listed: {html}"
    );
    // Only the live obs:4 cooldown asks; the terminal
    // obs:6 cooldown does not.
    assert_eq!(
        html.matches("Cooldown expired — review").count(),
        1,
        "terminal cooldown listed: {html}"
    );
}

#[test]
fn prepared_action_renders_in_escalated_and_item_pages() {
    let mut snapshot = canned_snapshot();
    snapshot.reviews[0].prepared_action = Some(freshcrab::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "prepared exact body".to_string(),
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
    let config = canned_config();
    let html = route_test(&get("/?tab=escalated"), &snapshot, &config);
    // Header count and rows read one filtered collection:
    // the escalated entry, the escalated record, and the
    // prepared-only record.
    assert!(
        html.body.contains("Escalated (3)"),
        "prepared-only record counts in the header: {}",
        html.body
    );
    assert!(
        html.body
            .contains("prepared comment (pending) awaiting human approval"),
        "got: {}",
        html.body
    );
    let item = item_from_query(&snapshot, &parse_query("kind=review&ref=obs:1"))
        .unwrap()
        .unwrap();
    let html = freshcrab_ui::webui::render_item(&snapshot, &config, item, None, None, true, None);
    assert!(
        html.contains("Prepared action (audit trust)"),
        "got: {html}"
    );
    assert!(html.contains("prepared exact body"), "got: {html}");
    assert!(html.contains("rule: checks-failed"), "got: {html}");
    assert!(
        html.contains("data-prepared=\"/api/prepared-action\""),
        "got: {html}"
    );
    assert!(
        html.contains("name=\"prepared_revision\" value=\"rev-1\""),
        "got: {html}"
    );
    assert!(
        html.contains("<textarea name=\"body\" data-prepared-body"),
        "e shortcut editor target renders: {html}"
    );
    assert!(html.contains("Approve prepared action"), "got: {html}");
    assert!(html.contains("Dismiss prepared action"), "got: {html}");
    // The body round-trip: untouched preview omitted, a
    // changed (even cleared) body sent for validation.
    assert!(
        freshcrab_ui::webui::ISLANDS_JS.contains("bodyField.defaultValue.replace"),
        "prepared body sends only when changed"
    );
    assert!(
        html.contains("approving untouched posts the original prepared body exactly"),
        "what posts is stated: {html}"
    );
    // An escalated record with a prepared action lists once
    // in the escalated section, not once per loop; an
    // approved action reads as awaiting execution.
    let mut snapshot = canned_snapshot();
    snapshot.reviews[1].prepared_action = Some(freshcrab::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "prepared exact body".to_string(),
        fingerprint: "fp".to_string(),
        revision: "rev-2".to_string(),
        state: "approved".to_string(),
        evidence: Vec::new(),
        created_at: String::new(),
        grace_tier: None,
        grace_days: None,
        edited: false,
        approved_at: Some("1000".to_string()),
        approver: None,
    });
    let html = route_test(&get("/?tab=escalated"), &snapshot, &config);
    assert_eq!(
        html.body.matches("obs:2").count(),
        1,
        "escalated+prepared lists once: {}",
        html.body
    );
    assert!(
        html.body.contains("Escalated (2)"),
        "escalated+prepared counts once in the header too: {}",
        html.body
    );
    // A prepared-only approved record labels execution, not
    // approval.
    let mut snapshot = canned_snapshot();
    snapshot.reviews[0].prepared_action = Some(freshcrab::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "prepared exact body".to_string(),
        fingerprint: "fp".to_string(),
        revision: "rev-3".to_string(),
        state: "approved".to_string(),
        evidence: Vec::new(),
        created_at: String::new(),
        grace_tier: None,
        grace_days: None,
        edited: false,
        approved_at: Some("1000".to_string()),
        approver: None,
    });
    let html = route_test(&get("/?tab=escalated"), &snapshot, &config);
    assert!(
        html.body
            .contains("prepared comment (approved) approved, awaiting execution next cycle"),
        "approved label: {}",
        html.body
    );
}

#[test]
fn needs_you_home_aggregates_kinds_oldest_wait_first() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("Needs you ("), "{html}");
    // Escalated reviewer (250) before held filing (400)
    // before escalated updater (500): waiting-since order.
    let reviewer = html.find("obs:2").unwrap();
    let held = html.find("Approve held filing for delta?").unwrap();
    let updater = html.find("content silence").unwrap();
    assert!(reviewer < held && held < updater, "{html}");
    assert!(html.contains("waiting "), "{html}");
    assert!(html.contains("data-needs-you-item"), "{html}");
    // Keyboard island loaded, typing-safe.
    assert!(html.contains("/assets/islands.js?v="), "{html}");
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("event.key === \"j\""));
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("isContentEditable"));
    // Chrome: one status line, trust strip, no narration.
    assert_eq!(html.matches("id=\"status-line\"").count(), 1);
    assert!(html.contains("id=\"trust-strip\""), "{html}");
    assert!(!html.contains("store-read"), "{html}");
    assert!(!html.contains("page-load snapshot"), "{html}");
}

#[test]
fn needs_you_empty_state_and_bulk_revision_binding() {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    snapshot.reviews.clear();
    let config = canned_config();
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("Nothing needs you"), "{html}");

    let mut snapshot = canned_snapshot();
    snapshot.reviews[1].escalation_revision = Some("b".repeat(64));
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("data-bulk-item"), "{html}");
    assert!(
        html.contains(&format!("data-decision-revision=\"{}\"", "b".repeat(64))),
        "bulk checkbox carries the decision revision: {html}"
    );
    assert!(html.contains("data-bulk-decision=\"dismissed\""), "{html}");
    // The checkbox and bar explain themselves in situ:
    // what selecting does, that recording is local-only
    // (no GitHub/OBS approve, merge or comment), why only
    // reviewer items are selectable, and buttons that
    // start disabled with a live selected count.
    for needle in [
        "Select for bulk decision",
        "Select for bulk decision: ",
        "does not approve, merge or comment on GitHub or OBS",
        "other items have no checkbox",
        "data-bulk-count role=\"status\">0 selected",
        "data-bulk-decision=\"approved\" disabled",
        "data-bulk-clear disabled>Clear selection",
    ] {
        assert!(html.contains(needle), "bulk UI missing {needle}: {html}");
    }
    assert!(
        !html.contains("> select</label>"),
        "bare select label: {html}"
    );
    for needle in ["updateBulkSelection", "data-bulk-clear", "\" selected\""] {
        assert!(
            freshcrab_ui::webui::ISLANDS_JS.contains(needle),
            "islands missing {needle}"
        );
    }
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("/api/review-decide"));
    // Partial failure is reported per item, not hidden.
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("not recorded ("));
}

#[test]
fn mutation_forms_bind_in_islands_not_inline_script() {
    // Decision, priority, prepared and releaser-mode forms
    // share one delegated submit handler in islands.js, the
    // same pattern bulk decisions use: a form swapped in by
    // htmx, or a page whose inline script never runs, must
    // not leave its submit disabled forever. The rendered
    // page carries no per-section inline mutation script.
    let islands = freshcrab_ui::webui::ISLANDS_JS;
    for needle in [
        "form[data-decide], form[data-priority], form[data-role-mode], form[data-prepared]",
        "document.addEventListener(\"submit\"",
        "htmx:afterSwap",
        "enableMutationForms",
    ] {
        assert!(islands.contains(needle), "islands missing {needle}");
    }
    let mut snapshot = canned_snapshot();
    snapshot.reviews[1].escalation_revision = Some("c".repeat(64));
    let config = canned_config();
    let html = route_test(
        &get("/item?kind=review&ref=obs:2&instance=default"),
        &snapshot,
        &config,
    )
    .body;
    assert!(html.contains("data-decide="), "{html}");
    assert!(
        !html.contains("mutationBound"),
        "inline mutation script still rendered: {html}"
    );
    assert!(
        !html.contains("document.currentScript"),
        "inline mutation script still rendered: {html}"
    );
}

#[test]
fn item_page_is_decision_first_with_collapsed_rest() {
    let mut snapshot = canned_snapshot();
    snapshot.reviews[1].escalation_revision = Some("c".repeat(64));
    snapshot.reviews[1].check_state = "failed".to_string();
    snapshot.reviews[1].review_state = "changes_requested".to_string();
    snapshot.reviews[1].tier = "human".to_string();
    let config = canned_config();
    let html = route_test(
        &get("/item?kind=review&ref=obs:2&instance=default"),
        &snapshot,
        &config,
    )
    .body;
    let ask = html.find("needs a human").unwrap();
    let evidence = html.find(">Evidence</h2>").unwrap();
    let decision = html.find(">Decision</h2>").unwrap();
    let details = html.find("<summary>Details</summary>").unwrap();
    assert!(
        ask < evidence && evidence < decision && decision < details,
        "{html}"
    );
    // Reviewer evidence parity from record fields, honest
    // absence for the diff stat.
    assert!(html.contains("Checks (build state)"), "{html}");
    assert!(html.contains("changes_requested"), "{html}");
    assert!(html.contains("Diff stat is not in the record"), "{html}");
    // Outcome-labelled buttons, next item, keyboard a/d.
    assert!(html.contains("no forge write"), "{html}");
    assert!(html.contains("data-next-item"), "{html}");
    assert!(html.contains("/assets/islands.js?v="), "{html}");
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("event.key === \"a\""));
    assert!(!html.contains("Decided by <input"), "{html}");
}

#[test]
fn held_filing_summary_precedes_collapsed_raw_json() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let html = route_test(&get("/?tab=held"), &snapshot, &config).body;
    let summary = html.find("submit:").unwrap();
    let raw = html.find("<summary>Raw filing</summary>").unwrap();
    assert!(summary < raw, "{html}");
    assert!(!html.contains("pending filing: <pre"), "{html}");
}

#[test]
fn trust_strip_marks_holding_surfaces() {
    let snapshot = canned_snapshot();
    let mut config = canned_config();
    config.testing = true;
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("Trust: updater"), "{html}");
    assert!(html.contains("<mark>holding</mark>"), "{html}");
}

fn batch_record(value: serde_json::Value) -> freshcrab::batch::BatchRecord {
    serde_json::from_value(value).unwrap()
}

fn unknown_record(key: &str, first_seen: &str) -> freshcrab::queue::UnknownItemRecord {
    freshcrab::queue::UnknownItemRecord {
        key: format!("default:{key}"),
        alias: "default".to_string(),
        target: "devel:foo/bar".to_string(),
        reason: "unjudgeable submission shape".to_string(),
        first_seen: first_seen.to_string(),
        last_seen: first_seen.to_string(),
        notified_reason: None,
        pending_reason: None,
    }
}

#[test]
fn needs_you_dedup_keys_on_identity_not_generic_href() {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    snapshot.reviews.clear();
    snapshot.unknown_items = vec![
        unknown_record("obs:91", "2026-12-30T00:00:00Z"),
        unknown_record("obs:92", "2026-12-30T01:00:00Z"),
    ];
    let held = |id: &str| {
        batch_record(serde_json::json!({
            "id": id, "devel_project": "KDE:Gear", "factory_version": "1.0",
            "upstream_version": "2.0", "members": ["foo"], "status": "pending",
            "testing": true,
            "pending_filing": {"kind": "submit", "source_project": "home:alice",
                "source_packages": ["foo"], "target_project": "KDE:Gear",
                "description": "release", "tree": "tree"},
            "created_at": "100", "updated_at": "100"
        }))
    };
    let escalated = |id: &str| {
        batch_record(serde_json::json!({
            "id": id, "devel_project": "KDE:Gear", "factory_version": "1.0",
            "upstream_version": "2.0", "members": ["foo"], "status": "escalated",
            "escalation_reason": "OCR NO-GO on tree abc: secret finding detail",
            "created_at": "100", "updated_at": "100"
        }))
    };
    snapshot.batches = vec![
        held("held-one"),
        held("held-two"),
        escalated("esc-one"),
        escalated("esc-two"),
    ];
    let config = canned_config();
    let html = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery::default(),
        Some(&HashSet::from(["default".to_string()])),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert!(html.contains("data-needs-you-count>6<"), "{html}");
    for reference in [
        "obs:91",
        "obs:92",
        "batch:held-one",
        "batch:held-two",
        "batch:esc-one",
        "batch:esc-two",
    ] {
        assert!(html.contains(reference), "missing {reference}: {html}");
    }
    // The batch ask collapses a NO-GO excerpt like every
    // other ask, never headlining the finding detail.
    assert!(html.contains("OCR NO-GO (see OCR findings)"), "{html}");
    assert!(!html.contains("secret finding detail"), "{html}");
}

#[test]
fn mapping_held_forward_needs_you_and_asks_on_item_page() {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    let mut record = test_record("obs:77", "default");
    record.updated_at = "100".to_string();
    let mut value = serde_json::to_value(&record).unwrap();
    value["testing_mapping_hold"] = serde_json::json!(true);
    record = serde_json::from_value(value).unwrap();
    assert!(record.forward_withheld());
    snapshot.reviews = vec![record];
    let config = canned_config();
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("Approve held forward?"), "{html}");
    assert!(html.contains("obs:77"), "{html}");
    let held = route_test(&get("/?tab=held"), &snapshot, &config).body;
    assert!(held.contains("Held items (1)"), "{held}");
    assert!(!held.contains("Held filings (0)"), "{held}");
    assert!(held.contains("Held forwards (1)"), "{held}");
    assert!(held.contains("obs:77"), "{held}");
    let item = route_test(
        &get("/item?kind=review&ref=obs:77&instance=default"),
        &snapshot,
        &config,
    )
    .body;
    assert!(item.contains("Approve held forward?"), "{item}");
}

#[test]
fn empty_home_never_claims_all_clear_under_warning_or_unknown_orphans() {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    snapshot.reviews.clear();
    let config = canned_config();
    let render = |present: Option<&HashSet<String>>, banner: &str| {
        freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery::default(),
            present,
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            banner,
            banner.is_empty(),
            None,
            &[],
        )
    };
    let present = HashSet::from(["default".to_string()]);
    let healthy = render(Some(&present), "");
    assert!(
        healthy.contains("Nothing needs you. The queue is handling itself."),
        "{healthy}"
    );
    for html in [
        render(None, ""),
        render(Some(&present), "<p><mark>Warning</mark> poll failed</p>"),
    ] {
        assert!(!html.contains("handling itself"), "{html}");
        assert!(html.contains("Nothing needs you"), "{html}");
    }
    let unknown = render(None, "");
    assert!(unknown.contains("orphaned state unknown"), "{unknown}");
}

#[test]
fn status_line_health_and_last_poll_are_honest_on_every_tab() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let mut state = state_dto(
        &dashboard,
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    state.poll = Some(PollState::from_attempt(PollAttempt::Failed {
        at: now_unix(),
        reason: "forge unreachable",
    }));
    for tab in ["needs-you", "queue", "activity", "system", "cycle"] {
        let html = freshcrab_ui::webui::route_html(
            &get(&format!("/?tab={tab}")),
            &state,
            None,
            None,
            true,
        )
        .body;
        assert!(
            html.contains("<strong>Needs attention</strong>"),
            "tab {tab}: {html}"
        );
        assert!(
            !html.contains("<strong>Healthy</strong>"),
            "tab {tab}: {html}"
        );
    }
    // No poll recorded: the snapshot stamp is not a poll time.
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("no poll recorded"), "{html}");
    assert!(!html.contains("last poll <time"), "{html}");
}

#[test]
fn trust_strip_releaser_holding_reflects_live_caps() {
    let snapshot = canned_snapshot();
    for (name, mutate) in [
        (
            "kill switch",
            (|c: &mut Config| c.kill_switch = true) as fn(&mut Config),
        ),
        ("dry-run", |c: &mut Config| c.dry_run = true),
        ("report-only", |c: &mut Config| c.report_only = true),
        ("testing", |c: &mut Config| c.testing = true),
    ] {
        let mut config = canned_config();
        config.releaser_mode = freshcrab::releaser::ReleaserMode::Live;
        config.kill_switch = false;
        config.dry_run = false;
        config.report_only = false;
        config.testing = false;
        mutate(&mut config);
        let html = route_test(&get("/"), &snapshot, &config).body;
        let strip = html
            .split("id=\"trust-strip\"")
            .nth(1)
            .and_then(|rest| rest.split("</p>").next())
            .unwrap();
        let releaser = strip.split("releaser").nth(1).unwrap();
        assert!(
            releaser.contains("<mark>holding</mark>"),
            "{name} cap not holding: {strip}"
        );
        assert!(releaser.contains(name), "{name} cap unnamed: {strip}");
    }
    let mut config = canned_config();
    config.releaser_mode = freshcrab::releaser::ReleaserMode::Live;
    config.dry_run = false;
    config.report_only = false;
    config.testing = false;
    let html = route_test(&get("/"), &snapshot, &config).body;
    let strip = html
        .split("id=\"trust-strip\"")
        .nth(1)
        .and_then(|rest| rest.split("</p>").next())
        .unwrap();
    let releaser = strip.split("releaser").nth(1).unwrap();
    // Live with no operating-gate cap still holds on the
    // per-invocation --live cap, named in the strip: config
    // alone never executes a decision.
    assert!(
        releaser.contains("--live required per invocation"),
        "missing --live cap unnamed: {strip}"
    );
    assert!(
        releaser.contains("<mark>holding</mark>"),
        "missing --live cap not holding: {strip}"
    );
}

#[test]
fn queue_needs_you_preset_count_matches_home_set() {
    let mut snapshot = canned_snapshot();
    snapshot.unknown_items = vec![unknown_record("obs:99", "2026-12-30T00:00:00Z")];
    let config = canned_config();
    let present = HashSet::from(["default".to_string()]);
    let render = |query: &ListQuery| {
        freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            query,
            Some(&present),
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            true,
            None,
            &[],
        )
    };
    let home = render(&ListQuery::default());
    let count = home
        .split("data-needs-you-count>")
        .nth(1)
        .and_then(|rest| rest.split('<').next())
        .unwrap()
        .to_string();
    let queue = render(&ListQuery {
        tab: Some("queue"),
        ..Default::default()
    });
    assert!(
        queue.contains(&format!("Needs you</span> <strong>{count}</strong>")),
        "preset count != home count {count}: {queue}"
    );
    // The queue-row human filter keeps its own predicate
    // name, distinct from the home set.
    assert!(queue.contains("> Needs human</label>"), "{queue}");
}

#[test]
fn legacy_filter_only_urls_land_on_queue() {
    let snapshot = canned_snapshot();
    let config = canned_config();
    for path in ["/?state=pending", "/?human=1", "/?q=alpha", "/?progress=1"] {
        let html = route_test(&get(path), &snapshot, &config).body;
        assert!(html.contains("<section id=\"queue\""), "{path}: {html}");
    }
    let html = route_test(&get("/"), &snapshot, &config).body;
    assert!(html.contains("<section id=\"needs-you\""), "{html}");
}

#[test]
fn next_item_includes_orphaned_and_generic_href_kinds() {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    let mut current = test_record("obs:1", "default");
    current.status = "escalated".to_string();
    current.escalation_reason = Some("decide".to_string());
    // Oldest first: the current row precedes the orphaned
    // row, so the following row is the orphan.
    current.updated_at = "50".to_string();
    let mut orphan = test_record("obs:2", "gone");
    orphan.updated_at = "100".to_string();
    snapshot.reviews = vec![current, orphan];
    let config = canned_config();
    let dashboard = dashboard_for(&snapshot, &canned_budget());
    let mut state = state_dto(
        &dashboard,
        &config,
        None,
        &mut ScanCache::default(),
        None,
        None,
        false,
    );
    state.instances.present = Some(std::collections::BTreeSet::from(["default".to_string()]));
    state.instances.warning = None;
    let html = freshcrab_ui::webui::route_html(
        &get("/item?kind=review&ref=obs:1&instance=default"),
        &state,
        None,
        None,
        true,
    )
    .body;
    assert!(html.contains("data-next-item"), "{html}");
    assert!(html.contains("Next needing you: obs:2"), "{html}");
}

#[test]
fn bulk_and_keyboard_scripts_guard_their_edges() {
    let mut snapshot = canned_snapshot();
    snapshot.reviews[1].escalation_revision = Some("b".repeat(64));
    let config = canned_config();
    let html = route_test(&get("/"), &snapshot, &config).body;
    // Bulk: in-flight disable, error detail, recorded rows
    // leave the list with the count updated.
    assert!(html.contains("/assets/islands.js?v="), "{html}");
    for needle in [
        "button.disabled = true",
        "data.error",
        "stale_decision",
        ".remove()",
        "data-needs-you-count",
        // A proxy 503 or unreadable success body is an
        // unknown outcome, never a refusal.
        "response.status === 503",
        "whether the decision was recorded is unknown",
    ] {
        assert!(
            freshcrab_ui::webui::ISLANDS_JS.contains(needle),
            "missing {needle}"
        );
    }
    // Keyboard: checkbox/radio focus does not kill j/k/a/d;
    // only text-like inputs guard.
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("\"checkbox\""));
    assert!(freshcrab_ui::webui::ISLANDS_JS.contains("\"radio\""));
}

#[test]
fn unknown_waiting_since_rejects_impossible_dates_and_reads_fractional() {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    snapshot.reviews.clear();
    snapshot.unknown_items = vec![
        unknown_record("obs:bad", "2026-02-31T00:00:00Z"),
        unknown_record("obs:frac", "2026-12-30T00:00:00.500Z"),
    ];
    let config = canned_config();
    let html = route_test(&get("/"), &snapshot, &config).body;
    // The impossible date is unknown (oldest, start unknown);
    // the fractional-second instant parses to a real wait.
    let bad = html.find("obs:bad").unwrap();
    let frac = html.find("obs:frac").unwrap();
    assert!(bad < frac, "{html}");
    assert!(html.contains("waiting (start unknown)"), "{html}");
    assert_eq!(html.matches("waiting (start unknown)").count(), 1, "{html}");
}

// Conceptual flow tests: the decision cockpit as a human
// walks it, at server-rendered DOM level. Each test drives
// the rendered pages in sequence — home, item, decision,
// next — over snapshot states the daemon publishes.

fn flow_snapshot() -> QueueSnapshot {
    let mut snapshot = canned_snapshot();
    snapshot.entries.clear();
    snapshot.reviews.clear();
    snapshot.batches.clear();
    snapshot.unknown_items.clear();
    snapshot.incoming.clear();
    snapshot.incoming_total = 0;
    snapshot
}

fn flow_escalated(reference: &str, updated_at: &str, revision: &str) -> ReviewRecord {
    let mut record = test_record(reference, "default");
    record.status = "escalated".to_string();
    record.escalation_reason = Some("needs a human".to_string());
    record.escalation_revision = Some(revision.to_string());
    record.updated_at = updated_at.to_string();
    record
}

fn flow_incoming(
    key: &str,
    reference: &str,
    first_seen_unix: u64,
) -> freshcrab::review_queue::IncomingEscalation {
    freshcrab::review_queue::IncomingEscalation {
        key: key.to_string(),
        instance: "default".to_string(),
        instance_url: "https://api.opensuse.org".to_string(),
        kind: "comment".to_string(),
        request_id: Some(1407906),
        reference: reference.to_string(),
        title: "fix thing".to_string(),
        author: "reviewer".to_string(),
        summary: "reviewer commented: please rebase".to_string(),
        proposed_action: "Reply on the request.".to_string(),
        first_seen_unix,
        external_url: None,
        notified: false,
        evidence: Vec::new(),
    }
}

fn flow_prepared(reference: &str, updated_at: &str) -> ReviewRecord {
    let mut record = test_record(reference, "default");
    record.updated_at = updated_at.to_string();
    record.prepared_action = Some(freshcrab::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "prepared exact body".to_string(),
        fingerprint: "fp".to_string(),
        revision: "rev-flow".to_string(),
        state: "pending".to_string(),
        evidence: vec!["rule: checks-failed".to_string()],
        created_at: String::new(),
        grace_tier: None,
        grace_days: None,
        edited: false,
        approved_at: None,
        approver: None,
    });
    record
}

/// The needs-you row links in rendered order, unescaped to
/// request paths.
fn needs_you_hrefs(html: &str) -> Vec<String> {
    html.split("data-needs-you-item>")
        .skip(1)
        .filter_map(|row| {
            row.split("href=\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .map(|href| href.replace("&amp;", "&"))
        })
        .collect()
}

fn home_count(html: &str) -> usize {
    html.split("data-needs-you-count>")
        .nth(1)
        .and_then(|rest| rest.split('<').next())
        .and_then(|count| count.parse().ok())
        .expect("home count renders")
}

#[test]
fn flow_needs_you_open_item_decide_and_next_advances() {
    // (a) Home list -> open the first item -> the decision
    // form is present and outcome-labelled -> the recorded
    // decision (record terminal, as record_human_decision
    // leaves it) removes the item from needs-you and the
    // next item becomes the first row.
    let mut snapshot = flow_snapshot();
    snapshot.reviews = vec![
        flow_escalated("obs:2", "250", &"b".repeat(64)),
        flow_escalated("obs:9", "260", &"c".repeat(64)),
        flow_escalated("obs:12", "270", &"d".repeat(64)),
    ];
    let config = canned_config();
    let home = route_test(&get("/"), &snapshot, &config).body;
    assert_eq!(home_count(&home), 3, "{home}");
    let hrefs = needs_you_hrefs(&home);
    assert_eq!(hrefs.len(), 3, "{home}");
    assert!(hrefs[0].contains("ref=obs%3A2"), "{hrefs:?}");
    assert!(hrefs[1].contains("ref=obs%3A9"), "{hrefs:?}");
    assert!(hrefs[2].contains("ref=obs%3A12"), "{hrefs:?}");

    let item = route_test(&get(&hrefs[0]), &snapshot, &config).body;
    assert!(
        item.contains("data-decide=\"/api/review-decide\""),
        "{item}"
    );
    for label in [
        "Approve — record locally, no forge write",
        "Decline — record locally, no forge write",
        "Dismiss — remove from queue locally, no forge write",
        "Record decision locally (no forge write)",
    ] {
        assert!(item.contains(label), "missing {label}: {item}");
    }
    // The next-item link advances to the second row.
    let next = item
        .split("data-next-item href=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("next item link renders")
        .replace("&amp;", "&");
    assert_eq!(next, hrefs[1], "{item}");

    // Opening a non-first row: next is the following row,
    // never back to the first (already-decided) row. The
    // last row has no next link at all.
    let next_of = |href: &str| {
        let item = route_test(&get(href), &snapshot, &config).body;
        item.split("data-next-item href=\"")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .map(|next| next.replace("&amp;", "&"))
    };
    assert_eq!(next_of(&hrefs[1]).as_deref(), Some(hrefs[2].as_str()));
    assert_eq!(next_of(&hrefs[2]), None);

    // The decision lands: the record is terminal with the
    // decision recorded, and the home no longer lists it.
    snapshot.reviews[0].status = "terminal".to_string();
    snapshot.reviews[0].human_decision = Some("dismissed".to_string());
    let home = route_test(&get("/"), &snapshot, &config).body;
    assert_eq!(home_count(&home), 2, "{home}");
    let hrefs = needs_you_hrefs(&home);
    assert_eq!(hrefs.len(), 2, "{home}");
    assert!(hrefs[0].contains("ref=obs%3A9"), "{hrefs:?}");
    assert!(!home.contains("obs:2"), "decided item leaves: {home}");
}

#[test]
fn flow_empty_needs_you_state() {
    // (b) Nothing awaiting a decision: the home says so,
    // carries no list or bulk bar, and the count is zero.
    let mut snapshot = flow_snapshot();
    snapshot.snapshot_at = now_unix();
    snapshot.incoming_last_poll_unix = now_unix();
    snapshot.incoming_arms_scanned = 1;
    let config = canned_config();
    let home = route_test(&get("/"), &snapshot, &config).body;
    assert_eq!(home_count(&home), 0, "{home}");
    assert!(home.contains("Nothing needs you"), "{home}");
    assert!(!home.contains("data-needs-you-item"), "{home}");
    // The bulk bar markup, not the bare attribute name: the
    // inlined theme sheet styles the decline/dismiss bulk
    // buttons by that attribute on every page.
    assert!(
        !home.contains("<button type=\"button\" data-bulk-decision"),
        "{home}"
    );
    // With a healthy banner and a known instance scan the
    // empty home is an all-clear, stated as one.
    let present = HashSet::from(["default".to_string()]);
    let home = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery::default(),
        Some(&present),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        true,
        "",
        true,
        None,
        &[],
    );
    assert_eq!(home_count(&home), 0, "{home}");
    assert!(
        home.contains("Nothing needs you. The queue is handling itself."),
        "{home}"
    );

    // Empty under a warning, and empty with the instance
    // scan unavailable, are not all-clears and never claim
    // the queue is handling itself.
    for (present, healthy) in [(Some(&present), false), (None, true)] {
        let home = freshcrab_ui::webui::render_dashboard(
            &snapshot,
            &canned_panel(&snapshot, &config),
            &config,
            &ListQuery::default(),
            present,
            &CycleStatus::default(),
            None,
            &freshcrab::api_dto::ToolMetricsDto::default(),
            &freshcrab::api_dto::EfficiencyMetricsDto::default(),
            true,
            "",
            healthy,
            None,
            &[],
        );
        assert_eq!(home_count(&home), 0, "{home}");
        assert!(home.contains("Nothing needs you"), "{home}");
        assert!(!home.contains("handling itself"), "{home}");
        assert!(home.contains("not an all-clear"), "{home}");
    }
}

#[test]
fn flow_needs_you_liveness_fragments_and_js_off() {
    // Liveness enhances the server-rendered home: htmx and
    // the islands load as static files, the needs-you
    // section and trust strip re-fetch their fragments on
    // the liveness trigger, and the fragments are the same
    // markup the page inlines. With JavaScript off the
    // rows, the trust strip and the queue filter are plain
    // links and forms, and the bulk bar names its script
    // requirement instead of offering dead buttons.
    let mut snapshot = flow_snapshot();
    snapshot.reviews = vec![flow_escalated("obs:2", "250", &"b".repeat(64))];
    let config = canned_config();
    let home = route_test(&get("/"), &snapshot, &config).body;
    for needle in [
        "data-hx-get=\"/fragments/needs-you\"",
        "data-hx-get=\"/fragments/trust-strip\"",
        "data-hx-trigger=\"liveness from:body\"",
        "data-liveness-status",
        "<noscript><p>Bulk decisions need JavaScript; open each item instead.</p></noscript>",
    ] {
        assert!(home.contains(needle), "missing {needle}: {home}");
    }
    // htmx runs without eval or script-tag execution, and
    // both script files are same-origin assets.
    assert!(
        home.contains("\"allowEval\":false") && home.contains("\"allowScriptTags\":false"),
        "{home}"
    );
    assert!(
        home.contains(&format!(
            "<script src=\"/assets/htmx.min.js?v={}\" integrity=\"sha384-",
            freshcrab_ui::webui::HTMX_VERSION
        )),
        "{home}"
    );
    assert!(
        home.contains("<script src=\"/assets/islands.js?v="),
        "{home}"
    );
    // The bulk results survive a liveness swap and the
    // swap is held back mid-bulk: the results node is
    // carried across, the in-flight guard lives on the
    // body (not on swappable buttons), and pending swap
    // state is keyed per target so interleaved fragment
    // swaps cannot lose each other's focus/selection.
    for needle in [
        "data-bulk-results",
        "bulkInFlight",
        "shouldSwap = false",
        "pending.get(target)",
        "replaceWith(state.results)",
    ] {
        assert!(
            freshcrab_ui::webui::ISLANDS_JS.contains(needle),
            "islands missing {needle}"
        );
    }
    // A failed refresh (503/204: htmx fires beforeSwap
    // with shouldSwap false and never afterSwap) queues
    // no capture state: the guard returns before the
    // pending queue is touched, so the next successful
    // swap cannot shift stale selection or results.
    let islands = freshcrab_ui::webui::ISLANDS_JS;
    let guard = islands
        .find("event.detail.shouldSwap === false")
        .expect("beforeSwap shouldSwap guard");
    let queue = islands
        .find("pending.get(target).push(state)")
        .expect("pending queue push");
    assert!(guard < queue, "shouldSwap guard must precede capture");
    // Cancelling a bulk decision clears nothing: the
    // results list is emptied only after confirmation
    // (the empty-selection branch clears separately,
    // before it). The last replaceChildren in the bulk
    // handler follows the confirm.
    let bulk_confirm = islands
        .find("if (!window.confirm(button.textContent.trim()")
        .expect("bulk confirm");
    let bulk_clear = islands[bulk_confirm..]
        .find("results.replaceChildren()")
        .map(|at| bulk_confirm + at)
        .expect("bulk clear after confirm");
    assert!(bulk_confirm < bulk_clear, "clear must follow confirm");
    assert!(
        !islands.contains("addEventListener(\"open\""),
        "open must not reset the liveness error count"
    );
    // A dead liveness stream marks the page stale instead
    // of leaving the count and rows looking live: the
    // terminal CLOSED state and five consecutive errors
    // both recover, an authorization refusal is probed
    // and never retried, capacity/network recovery is
    // bounded, and only a liveness event clears the mark.
    for needle in [
        "source.readyState === EventSource.CLOSED",
        "errors >= 5",
        "Live updates disconnected",
        "Reload now",
        "classList.remove(\"visually-hidden\")",
        "classList.add(\"visually-hidden\")",
        "response.status === 401 || response.status === 403",
        "MAX_RECONNECTS = 6",
        "window.fetch(\"/fragments/needs-you\"",
        "Open alone never resets the error count",
    ] {
        assert!(islands.contains(needle), "islands missing {needle}");
    }
    // No inline handlers and no boosted navigation: every
    // enhanced action keeps its plain link or form.
    for handler in [" onclick=", " onload=", "data-hx-boost", " hx-boost"] {
        assert!(!home.contains(handler), "inline handler {handler}: {home}");
    }
    let hrefs = needs_you_hrefs(&home);
    assert_eq!(hrefs.len(), 1, "{home}");
    assert!(home.contains("href=\"/?tab=system\""), "{home}");
    let queue = route_test(&get("/?tab=queue"), &snapshot, &config).body;
    assert!(
        queue.contains("<form method=\"get\" action=\"/\""),
        "queue filter is a plain form: {queue}"
    );

    // The fragments are the inlined markup alone: no
    // document, no script, same count and rows.
    let fragment = route_test(&get("/fragments/needs-you"), &snapshot, &config);
    assert_eq!(fragment.status, 200);
    assert_eq!(home_count(&fragment.body), 1, "{}", fragment.body);
    assert!(fragment.body.contains("obs:2"), "{}", fragment.body);
    for absent in ["<!DOCTYPE", "<html", "<script", "csrf-token", "Log out"] {
        assert!(
            !fragment.body.contains(absent),
            "fragment carries {absent}: {}",
            fragment.body
        );
    }
    let strip = route_test(&get("/fragments/trust-strip"), &snapshot, &config);
    assert_eq!(strip.status, 200);
    assert!(
        strip.body.starts_with("<p id=\"trust-strip\""),
        "{}",
        strip.body
    );
    assert!(home.contains(strip.body.trim_end()), "{home}");
    // A fragment is a read: the wrong method is a 405.
    let mut post = get("/fragments/needs-you");
    post.method = "POST".to_string();
    assert_eq!(route_test(&post, &snapshot, &config).status, 405);
}

#[test]
fn liveness_fingerprint_moves_with_waiting_since() {
    // A single blocked entry whose stored timestamp alone
    // changes renders a different "since" and duration
    // start: the fingerprint must move or the stream
    // skips the refresh. The stored timestamp, not the
    // ticking duration, is what fingerprints.
    let config = canned_config();
    let fingerprint = |updated_at: &str| {
        let mut snapshot = flow_snapshot();
        snapshot.reviews = vec![flow_escalated("obs:2", updated_at, &"b".repeat(64))];
        let dashboard = dashboard_for(&snapshot, &canned_budget());
        let state = state_dto(
            &dashboard,
            &config,
            None,
            &mut ScanCache::default(),
            None,
            None,
            false,
        );
        freshcrab_ui::webui::liveness_payload(&state)
    };
    let (count, before) = fingerprint("250");
    let (count_after, after) = fingerprint("999999");
    assert_eq!(count, 1);
    assert_eq!(count_after, 1);
    assert_ne!(before, after, "waiting_since must fingerprint");
    // Unchanged state fingerprints identically: no ticking.
    assert_eq!(fingerprint("250").1, before);
}

#[test]
fn csp_hashes_cover_rendered_pages() {
    // Every inline script/style body a rendered page
    // carries is hash-pinned in the strict CSP; a new
    // inline block that skips the registry fails here
    // instead of silently breaking in the browser.
    use base64::Engine;
    use sha2::Digest;
    let policy = freshcrab_ui::content_security_policy();
    assert!(!policy.contains("unsafe-inline"), "{policy}");
    assert!(!policy.contains("unsafe-eval"), "{policy}");
    let mut snapshot = flow_snapshot();
    snapshot.reviews = vec![flow_escalated("obs:2", "250", &"b".repeat(64))];
    let config = canned_config();
    let home = route_test(&get("/"), &snapshot, &config).body;
    let item_href = needs_you_hrefs(&home)[0].clone();
    for path in [
        "/",
        "/?tab=queue",
        "/?tab=system",
        "/?tab=activity",
        "/budget",
        "/activity",
        "/scope",
        item_href.as_str(),
    ] {
        let html = route_test(&get(path), &snapshot, &config).body;
        for tag in ["script", "style"] {
            // Attributed inline tags count too
            // (`<script type=module>`, `<style media=...>`):
            // the browser hashes them whatever the
            // attributes, so the guard must see them.
            // External scripts carry no inline body.
            let open = format!("<{tag}");
            let close = format!("</{tag}>");
            let mut rest = html.as_str();
            while let Some(start) = rest.find(&open) {
                let after_name = &rest[start + open.len()..];
                let boundary = after_name.chars().next().expect("tag name ends");
                if boundary != '>' && !boundary.is_whitespace() {
                    rest = after_name;
                    continue;
                }
                let open_end = after_name.find('>').expect("open tag closes");
                let attributes = &after_name[..open_end];
                let after = &after_name[open_end + 1..];
                let end = after.find(&close).expect("inline block closes");
                if !(tag == "script" && attributes.contains("src=")) {
                    let hash = base64::engine::general_purpose::STANDARD
                        .encode(sha2::Sha256::digest(&after.as_bytes()[..end]));
                    assert!(
                        policy.contains(&format!("'sha256-{hash}'")),
                        "{path}: inline {tag} block missing from CSP"
                    );
                }
                rest = &after[end + close.len()..];
            }
        }
    }
}

#[test]
fn flow_held_escalated_sections_and_counts_agree() {
    // (c) Held and escalated sections are reachable, and
    // the home count, the escalated header count, and the
    // queue Needs-you preset count name the same set when
    // the awaiting work is one escalated record, one
    // incoming escalation, and one prepared action.
    let mut snapshot = flow_snapshot();
    snapshot.reviews = vec![
        flow_escalated("obs:2", "250", &"b".repeat(64)),
        flow_prepared("obs:7", "270"),
    ];
    snapshot.incoming = vec![flow_incoming("k1", "obs:1407906", 280)];
    snapshot.incoming_total = 1;
    let config = canned_config();

    let home = route_test(&get("/"), &snapshot, &config).body;
    assert_eq!(home_count(&home), 3, "{home}");
    assert_eq!(needs_you_hrefs(&home).len(), 3, "{home}");

    let escalated = route_test(&get("/?tab=escalated"), &snapshot, &config).body;
    assert!(escalated.contains("Escalated (3)"), "{escalated}");
    assert!(escalated.contains("obs:1407906"), "{escalated}");
    assert!(
        escalated.contains("prepared comment (pending) awaiting human approval"),
        "{escalated}"
    );

    let held = route_test(&get("/?tab=held"), &snapshot, &config).body;
    assert!(held.contains("Held items (0)"), "{held}");
    assert!(held.contains("No held items."), "{held}");

    let queue = route_test(&get("/?tab=queue"), &snapshot, &config).body;
    let preset = queue
        .split("Needs you</span> <strong>")
        .nth(1)
        .and_then(|rest| rest.split('<').next())
        .expect("queue preset count renders");
    assert_eq!(preset, "3", "{queue}");
}

#[test]
fn flow_trust_strip_holding_matches_blocked_item_action() {
    // (d) Audit review trust: the strip marks review
    // holding, and the item page carries the blocked
    // prepared action awaiting the click. Human incoming
    // trust: the strip marks incoming holding, and the
    // incoming item page offers the forge action with no
    // local decision form.
    let mut snapshot = flow_snapshot();
    snapshot.reviews = vec![flow_prepared("obs:7", "270")];
    snapshot.incoming = vec![flow_incoming("k1", "obs:1407906", 280)];
    snapshot.incoming_total = 1;
    let mut config = canned_config();
    config.trust.review = freshcrab::config::TrustMode::Audit;
    config.trust.incoming = freshcrab::config::TrustMode::Human;

    let home = route_test(&get("/"), &snapshot, &config).body;
    let strip = home
        .split("id=\"trust-strip\"")
        .nth(1)
        .and_then(|rest| rest.split("</p>").next())
        .expect("trust strip renders");
    assert!(
        strip.contains("review <strong>audit (")
            && strip.contains("</strong> <mark>holding</mark>"),
        "{strip}"
    );
    assert!(
        strip.contains("incoming <strong>human</strong> <mark>holding</mark>"),
        "{strip}"
    );

    let hrefs = needs_you_hrefs(&home);
    let prepared_href = hrefs
        .iter()
        .find(|href| href.contains("ref=obs%3A7"))
        .expect("prepared row links its item page");
    let item = route_test(&get(prepared_href), &snapshot, &config).body;
    assert!(item.contains("Approve prepared comment?"), "{item}");
    assert!(item.contains("Prepared action (audit trust)"), "{item}");
    assert!(item.contains("nothing has been posted"), "{item}");
    assert!(
        item.contains("data-prepared=\"/api/prepared-action\""),
        "{item}"
    );
    assert!(item.contains("Approve prepared action"), "{item}");

    let incoming_href = hrefs
        .iter()
        .find(|href| href.contains("kind=incoming"))
        .expect("incoming row links its item page");
    let item = route_test(&get(incoming_href), &snapshot, &config).body;
    assert!(item.contains("Reply on the request."), "{item}");
    assert!(item.contains("Incoming trust is human"), "{item}");
    assert!(item.contains("Act on the forge"), "{item}");
    assert!(!item.contains("data-decide="), "no invented form: {item}");
    assert!(!item.contains("<form"), "no invented form: {item}");
}

#[test]
fn flow_bulk_partial_failure_surfaces_per_item() {
    // (e) Bulk decisions bind each checkbox to its revision
    // and the bulk script reports every item's outcome: a
    // recorded item, a refused item, and an unreachable
    // daemon each get their own result line, and any
    // failure keeps the page (and the failure list) instead
    // of reloading over it.
    let mut snapshot = flow_snapshot();
    snapshot.reviews = vec![
        flow_escalated("obs:2", "250", &"b".repeat(64)),
        flow_escalated("obs:9", "260", &"c".repeat(64)),
    ];
    let config = canned_config();
    let home = route_test(&get("/"), &snapshot, &config).body;
    assert_eq!(
        home.matches("data-bulk-item data-instance").count(),
        2,
        "{home}"
    );
    assert!(
        home.contains(&format!(
            "data-reference=\"obs:2\" data-decision-revision=\"{}\"",
            "b".repeat(64)
        )),
        "{home}"
    );
    assert!(
        home.contains(&format!(
            "data-reference=\"obs:9\" data-decision-revision=\"{}\"",
            "c".repeat(64)
        )),
        "{home}"
    );
    assert!(home.contains("data-bulk-results role=\"status\""), "{home}");
    assert!(home.contains("/assets/islands.js?v="), "{home}");
    for outcome in [
        ": recorded.",
        ": not recorded (",
        ": unknown — daemon unreachable, check before retrying.",
        "if (!failed) {\n    window.location.reload();",
    ] {
        assert!(
            freshcrab_ui::webui::ISLANDS_JS.contains(outcome),
            "missing {outcome}"
        );
    }
}

#[test]
fn flow_legacy_tab_ids_land_on_sane_pages() {
    // (f) Every legacy nine-tab id lands on its section
    // inside the four-tab layout; an unknown tab is the
    // needs-you home.
    let snapshot = canned_snapshot();
    let config = canned_config();
    for (legacy, tab, heading) in [
        ("held", "queue", "Held items ("),
        ("escalated", "queue", "Escalated ("),
        ("parked", "queue", "Parked ("),
        ("orphaned", "queue", "Orphaned ("),
        ("in-progress", "queue", "In progress ("),
        ("budget", "activity", "Activity &amp; budget"),
        ("cycle", "system", "System"),
        ("releaser", "system", "Trust &amp; roles"),
        ("hygiene", "queue", "Hygiene ("),
    ] {
        let html = route_test(&get(&format!("/?tab={legacy}")), &snapshot, &config).body;
        assert!(
            html.contains(&format!("tab={tab}\" aria-current=\"page\"")),
            "legacy {legacy} lands on {tab}: {html}"
        );
        assert!(html.contains(heading), "legacy {legacy}: {html}");
    }
    let html = route_test(&get("/?tab=no-such-tab"), &snapshot, &config).body;
    assert!(html.contains("Needs you ("), "{html}");
    assert!(
        html.contains("tab=needs-you\" aria-current=\"page\""),
        "{html}"
    );
}

// Releaser and hygiene flow tests, asserting against
// docs/validation/releaser.md and docs/validation/hygiene.md:
// the documents are the spec, a mismatch is a bug.

fn render_system_section(
    snapshot: &QueueSnapshot,
    config: &Config,
    audit: Option<&freshcrab::api_dto::ReleaserAuditDto>,
    loopback_caller: bool,
) -> String {
    let query = ListQuery {
        tab: Some("releaser"),
        ..ListQuery::default()
    };
    freshcrab_ui::webui::render_dashboard(
        snapshot,
        &canned_panel(snapshot, config),
        config,
        &query,
        None,
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        loopback_caller,
        "",
        true,
        audit,
        &[],
    )
}

#[test]
fn flow_releaser_decision_surface_is_audit_read_only() {
    // Entry: the section id lands on System with its section
    // nav; the surface names all four staging decisions,
    // states audit/read-only and human-only accept/decline,
    // and offers no decision form. An ambiguous landing
    // derivation refuses UNJUDGED, stated, and no external
    // staging normalisation is assumed.
    let snapshot = flow_snapshot();
    let config = canned_config();
    let html = route_test(&get("/?tab=releaser"), &snapshot, &config).body;
    assert!(
        html.contains("tab=system\" aria-current=\"page\""),
        "{html}"
    );
    for needle in [
        "Releaser decisions",
        "audit/read-only on this page",
        "no decision form here and no forge write from here",
        "Accept and decline are human-only decisions",
        "<strong>accept</strong>",
        "<strong>decline</strong>",
        "<strong>supersede</strong>",
        "<strong>rebuild</strong>",
        "installcheck",
        "never forces past open reviews",
        "disabled refuses",
        "dry-run records a would-do line",
        "live executes only a gate-passing decision",
        "refuses UNJUDGED",
        "derived landing cell",
        "ambiguous or unreadable derivation refuses",
        "No external staging normalisation is assumed",
        "gates judge the request as served",
    ] {
        assert!(html.contains(needle), "missing {needle}: {html}");
    }
    // The only form on the page is the loopback mode switch.
    assert_eq!(html.matches("<form").count(), 1, "{html}");
    assert!(
        html.contains("data-role-mode=\"/api/roles/releaser-mode\""),
        "{html}"
    );
    assert!(!html.contains("data-decide="), "{html}");

    // A remote caller gets no form at all.
    let remote = render_system_section(&snapshot, &config, None, false);
    assert!(!remote.contains("<form"), "{remote}");
    assert!(
        remote.contains("mode switching is disabled on this connection"),
        "{remote}"
    );

    // A capped live mode names its cap in the surface and
    // holds in the trust strip.
    let mut capped = canned_config();
    capped.releaser_mode = freshcrab::releaser::ReleaserMode::Live;
    capped.dry_run = true;
    let html = render_system_section(&snapshot, &capped, None, true);
    assert!(html.contains("live, capped by dry-run"), "{html}");
    let strip = html
        .split("id=\"trust-strip\"")
        .nth(1)
        .and_then(|rest| rest.split("</p>").next())
        .expect("trust strip renders");
    assert!(strip.contains("releaser"), "{strip}");
    assert!(strip.contains("holding"), "{strip}");
}

#[test]
fn flow_releaser_audit_outcomes_and_empty_states() {
    let snapshot = flow_snapshot();
    let config = canned_config();

    // Not served, unreadable, and empty are three states.
    let html = render_system_section(&snapshot, &config, None, true);
    assert!(
        html.contains("Audit trail not served by this daemon."),
        "{html}"
    );
    let unreadable = freshcrab::api_dto::ReleaserAuditDto {
        total: 0,
        records: Vec::new(),
        error: Some("releaser audit trail unreadable".to_string()),
    };
    let html = render_system_section(&snapshot, &config, Some(&unreadable), true);
    assert!(
        html.contains("Audit trail unreadable: releaser audit trail unreadable."),
        "{html}"
    );
    let empty = freshcrab::api_dto::ReleaserAuditDto {
        total: 0,
        records: Vec::new(),
        error: None,
    };
    let html = render_system_section(&snapshot, &config, Some(&empty), true);
    assert!(html.contains("No decisions recorded."), "{html}");

    // Judged decisions list newest first with outcome counts:
    // a dry-run would-do decline and a disabled refusal.
    let gate = || {
        vec![freshcrab::releaser::GateVerdict {
            gate: "request-state".to_string(),
            verdict: freshcrab::releaser::GateVerdictKind::Pass,
            detail: "new".to_string(),
        }]
    };
    let would_do = freshcrab::releaser::record_decision(
        1_700_000_000,
        freshcrab::releaser::ReleaserMode::DryRun,
        freshcrab::releaser::ReleaserDecision::Decline {
            request: "123".to_string(),
            reason: "does not build".to_string(),
        },
        gate(),
    )
    .unwrap();
    let refused = freshcrab::releaser::record_decision(
        1_700_000_100,
        freshcrab::releaser::ReleaserMode::Disabled,
        freshcrab::releaser::ReleaserDecision::Accept {
            request: "124".to_string(),
        },
        gate(),
    )
    .unwrap();
    let audit = freshcrab::api_dto::ReleaserAuditDto {
        total: 2,
        records: vec![would_do, refused],
        error: None,
    };
    let html = render_system_section(&snapshot, &config, Some(&audit), true);
    assert!(
        html.contains("Shown outcomes: 0 executed, 1 would-do, 1 refused."),
        "{html}"
    );
    let accept_at = html.find("accept request 124").expect("accept row");
    let decline_at = html.find("decline request 123").expect("decline row");
    assert!(accept_at < decline_at, "newest first: {html}");
    assert!(html.contains("Gates: request-state:"), "{html}");
}

fn hygiene_finding(
    kind: &str,
    project: &str,
    name: &str,
    first_seen_unix: u64,
    reason: &str,
) -> freshcrab::api_dto::HygieneFindingDto {
    freshcrab::api_dto::HygieneFindingDto {
        kind: kind.to_string(),
        project: project.to_string(),
        name: name.to_string(),
        first_seen_unix,
        reason: reason.to_string(),
        held_never_enforce: false,
    }
}

#[test]
fn flow_hygiene_finding_grace_due_and_recheck_clears() {
    // Entry: the section id lands on Queue. The checks and
    // last sweep are named; an in-grace package needs the
    // human, a due repository is auto-fix queued, and the
    // counts agree with the rows. Enforcement holds under
    // dry-run and reads live with the gate open. A recheck
    // that clears the package leaves only the due row.
    let now = now_unix();
    let mut snapshot = flow_snapshot();
    snapshot.hygiene = freshcrab::api_dto::HygieneStateDto {
        last_run_unix: Some(now - 3600),
        retry_after_unix: None,
        failure_count: 0,
        findings: vec![
            hygiene_finding(
                "repository",
                "home:example",
                "openSUSE_Leap_15.4",
                now - 8 * 86_400,
                "obsolete repository",
            ),
            hygiene_finding(
                "package",
                "devel:example",
                "stale-pkg",
                now - 86_400,
                "long-broken and never integrated",
            ),
        ],
        ..Default::default()
    };
    let config = canned_config();
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("tab=queue\" aria-current=\"page\""), "{html}");
    for needle in [
        "Hygiene (2)",
        "obsolete repositories in the maintained devel and home projects",
        "long-broken in every repository that counts",
        "never integrated",
        "Last sweep",
        "7-day grace period",
        "that window needs you",
        "auto-fixed at the next sweep",
        "Each sweep rechecks every finding",
        "Enforcement: held (dry-run)",
        "1 finding(s) in grace (needs you), 1 due (auto-fix queued), 0 held (never auto-fixed), 0 qualified but unrecorded",
        "package devel:example/stale-pkg",
        "in grace until",
        "needs you before then",
        "long-broken and never integrated",
        "repository home:example/openSUSE_Leap_15.4",
        "due — auto-fix queued for the next sweep",
        "obsolete repository",
    ] {
        assert!(html.contains(needle), "missing {needle}: {html}");
    }
    assert_eq!(html.matches("data-hygiene-finding").count(), 2, "{html}");
    let section = html
        .split("<h2>Hygiene (2)</h2>")
        .nth(1)
        .and_then(|rest| rest.split("</section>").next())
        .expect("hygiene section renders");
    assert!(
        !section.contains("<form"),
        "no enforcement button: {section}"
    );
    assert!(
        !section.contains("<button"),
        "no enforcement button: {section}"
    );

    // The live gate open reads as live enforcement.
    let mut live = canned_config();
    live.dry_run = false;
    live.report_only = false;
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &live).body;
    assert!(
        html.contains("Enforcement: live (due findings are enforced at the next sweep)"),
        "{html}"
    );

    // Recheck clears the package: it leaves the list, the
    // due repository remains, counts follow.
    snapshot.hygiene.last_run_unix = Some(now);
    snapshot
        .hygiene
        .findings
        .retain(|finding| finding.kind == "repository");
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("Hygiene (1)"), "{html}");
    assert!(
        !html.contains("stale-pkg"),
        "cleared finding leaves: {html}"
    );
    assert!(
        html.contains("0 finding(s) in grace (needs you), 1 due (auto-fix queued), 0 held (never auto-fixed), 0 qualified but unrecorded"),
        "{html}"
    );
}

#[test]
fn flow_hygiene_empty_unknown_and_failing_states() {
    let now = now_unix();
    let config = canned_config();

    // Never swept: unknown, not clean, not an all-clear.
    let mut snapshot = flow_snapshot();
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("Hygiene (0)"), "{html}");
    assert!(
        html.contains("No hygiene sweep has run yet — hygiene state is unknown, not clean."),
        "{html}"
    );
    assert!(html.contains("not an all-clear"), "{html}");
    assert!(!html.contains("found nothing still qualifying"), "{html}");

    // Swept clean: the empty state is an all-clear.
    snapshot.hygiene.last_run_unix = Some(now - 3600);
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(
        html.contains("No findings. The last sweep found nothing still qualifying."),
        "{html}"
    );
    assert!(!html.contains("unknown, not clean"), "{html}");

    // Failing sweep: failures and retry named, findings
    // labelled as of the last completed sweep.
    snapshot.hygiene.failure_count = 3;
    snapshot.hygiene.retry_after_unix = Some(now + 3600);
    snapshot.hygiene.findings = vec![hygiene_finding(
        "package",
        "devel:example",
        "stale-pkg",
        now - 86_400,
        "long-broken and never integrated",
    )];
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(
        html.contains("The sweep is failing: 3 consecutive failure(s)"),
        "{html}"
    );
    assert!(html.contains("retry after"), "{html}");
    assert!(
        html.contains("Findings below are as of the last completed sweep."),
        "{html}"
    );
    assert!(html.contains("package devel:example/stale-pkg"), "{html}");
}

#[test]
fn flow_hygiene_held_ambiguous_never_due_and_enforcement_causes() {
    // A held ambiguous repository past grace reads held,
    // never due/auto-fix queued, and counts as held. The
    // enforcement line and the trust strip's mutations leg
    // read the one predicate: live gate + audit/human
    // mutations holds naming the trust; agent mutations
    // under a held gate holds naming the gate.
    let now = now_unix();
    let mut snapshot = flow_snapshot();
    let mut held = hygiene_finding(
        "repository",
        "home:example",
        "openSUSE_Leap_15.4",
        now - 30 * 86_400,
        "target project not found or not visible to these credentials (path gone/standard)",
    );
    held.held_never_enforce = true;
    snapshot.hygiene = freshcrab::api_dto::HygieneStateDto {
        last_run_unix: Some(now - 3600),
        findings: vec![held],
        ..Default::default()
    };
    let mut live = canned_config();
    live.dry_run = false;
    live.report_only = false;
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &live).body;
    assert!(
        html.contains("held — ambiguous target, never auto-fixed"),
        "{html}"
    );
    assert!(
        !html.contains("due — auto-fix queued for the next sweep"),
        "held never reads due: {html}"
    );
    assert!(
        html.contains(
            "0 finding(s) in grace (needs you), 0 due (auto-fix queued), 1 held (never auto-fixed), 0 qualified but unrecorded"
        ),
        "{html}"
    );
    assert!(
        html.contains("Enforcement: live (due findings are enforced at the next sweep)"),
        "{html}"
    );

    // Live gate, mutations trust audit/human: enforcement
    // holds naming the trust, in the section and the strip.
    for mode in [
        freshcrab::config::TrustMode::Audit,
        freshcrab::config::TrustMode::Human,
    ] {
        let mut config = live.clone();
        config.trust.mutations = mode;
        let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
        assert!(
            html.contains(&format!(
                "Enforcement: held (mutations trust is {})",
                mode.label()
            )),
            "{html}"
        );
        assert!(
            !html.contains("Enforcement: live"),
            "mutations trust {mode:?} never reads live: {html}"
        );
        let strip = html
            .split("id=\"trust-strip\"")
            .nth(1)
            .and_then(|rest| rest.split("</p>").next())
            .expect("trust strip renders");
        let mutations = strip
            .split("mutations <strong>")
            .nth(1)
            .and_then(|rest| rest.split("releaser").next())
            .expect("mutations leg renders");
        assert!(
            mutations.contains("<mark>holding</mark>"),
            "mutations {mode:?} holding in strip: {strip}"
        );
    }

    // Agent mutations under a held gate: the gate cause is
    // named in both surfaces.
    let mut config = live.clone();
    config.dry_run = true;
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("Enforcement: held (dry-run)"), "{html}");
    let strip = html
        .split("id=\"trust-strip\"")
        .nth(1)
        .and_then(|rest| rest.split("</p>").next())
        .expect("trust strip renders");
    assert!(
        strip.contains("mutations <strong>agent (held: dry-run)</strong> <mark>holding</mark>"),
        "{strip}"
    );
}

#[test]
fn flow_hygiene_unrecorded_qualified_never_reads_clean() {
    // Qualified findings whose notification was not recorded
    // (notifier disabled, notify trust human) stand outside
    // the findings list: the section names the count and
    // cause in a warning, and an empty list beside them is
    // not an all-clear.
    let now = now_unix();
    let config = canned_config();
    let mut snapshot = flow_snapshot();
    snapshot.hygiene = freshcrab::api_dto::HygieneStateDto {
        last_run_unix: Some(now - 3600),
        unrecorded_notifier_disabled: 2,
        unrecorded_notify_suppressed: 1,
        ..Default::default()
    };
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("Hygiene (0)"), "{html}");
    assert!(
        html.contains("3 qualified finding(s) at the last completed sweep were not recorded"),
        "{html}"
    );
    assert!(
        html.contains("2 with the notifier disabled (no webhook configured)"),
        "{html}"
    );
    assert!(
        html.contains("1 suppressed by notify trust human"),
        "{html}"
    );
    assert!(html.contains("3 qualified but unrecorded"), "{html}");
    assert!(
        !html.contains("found nothing still qualifying"),
        "unrecorded never reads clean: {html}"
    );
    assert!(html.contains("not an all-clear"), "{html}");
    assert!(
        html.contains("Fix the notification path and the next sweep records them."),
        "disabled/suppressed remedy is the path fix: {html}"
    );

    // A duplicate alone is transient: the next sweep
    // re-notifies and records it, so the warning must not
    // tell the human to fix the notification path.
    snapshot.hygiene = freshcrab::api_dto::HygieneStateDto {
        last_run_unix: Some(now - 3600),
        unrecorded_duplicate: 1,
        ..Default::default()
    };
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("1 duplicate notice(s)"), "{html}");
    assert!(
        html.contains("Duplicate notice(s) are transient"),
        "duplicate remedy is the next sweep, not a path fix: {html}"
    );
    assert!(
        !html.contains("Fix the notification path"),
        "duplicate-only warning names no path fix: {html}"
    );

    // Beside recorded findings the warning stands too.
    snapshot.hygiene = freshcrab::api_dto::HygieneStateDto {
        last_run_unix: Some(now - 3600),
        unrecorded_notifier_disabled: 2,
        unrecorded_notify_suppressed: 1,
        ..Default::default()
    };
    snapshot.hygiene.findings = vec![hygiene_finding(
        "package",
        "devel:example",
        "stale-pkg",
        now - 86_400,
        "long-broken and never integrated",
    )];
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(html.contains("Hygiene (1)"), "{html}");
    assert!(
        html.contains("were not recorded"),
        "warning beside findings: {html}"
    );
    assert!(html.contains("package devel:example/stale-pkg"), "{html}");
}

#[test]
fn flow_hygiene_persisted_extremes_neither_overflow_nor_read_clean() {
    // Persisted counts and first-seen times deserialize
    // unchecked: extremes must saturate / fall back, never
    // panic, wrap to zero, or read clean.
    let now = now_unix();
    let config = canned_config();
    let mut snapshot = flow_snapshot();
    snapshot.hygiene = freshcrab::api_dto::HygieneStateDto {
        last_run_unix: Some(now - 3600),
        unrecorded_notifier_disabled: usize::MAX,
        unrecorded_duplicate: 1,
        ..Default::default()
    };
    snapshot.hygiene.findings = vec![hygiene_finding(
        "package",
        "devel:example",
        "stale-pkg",
        u64::MAX,
        "long-broken and never integrated",
    )];
    let html = route_test(&get("/?tab=hygiene"), &snapshot, &config).body;
    assert!(
        html.contains("qualified finding(s) at the last completed sweep were not recorded"),
        "{html}"
    );
    assert!(html.contains("not an all-clear"), "{html}");
    assert!(
        html.contains("first-seen time out of range"),
        "no wrapped deadline: {html}"
    );
}

/// Dump the operator pages as rendered HTML for the
/// static accessibility and standards gate
/// (`scripts/ui-a11y.sh`): every dashboard tab and queue
/// section, the activity and spend tables, the three item
/// kinds, scope, and the 404 page. The sign-in pages and
/// the daemon-unreachable page dump from the auth suite,
/// which owns that harness; the script asserts the exact
/// file set across both suites, so a renamed dump test
/// drops no page silently.
///
/// The fixture seeds what the canned snapshot lacks —
/// hygiene findings, an incoming escalation, build
/// observations, an available filing comparison,
/// efficiency stages, spend rows, activity history, and
/// the present-instance set — and every page asserts its
/// sections are present, so no table or section renders
/// behind an empty fixture unjudged. All seeded times
/// hang off one captured `now` and the snapshot stamp
/// matches it, so relative ages and section membership
/// do not flip as wall time passes. Ignored in the normal
/// suite: it writes files and needs
/// `FRESHCRAB_A11Y_DUMP_DIR` naming the output directory.
#[test]
#[ignore = "writes rendered pages to FRESHCRAB_A11Y_DUMP_DIR for scripts/ui-a11y.sh"]
fn a11y_dump_rendered_pages() {
    let dir = std::env::var("FRESHCRAB_A11Y_DUMP_DIR")
        .expect("FRESHCRAB_A11Y_DUMP_DIR names the dump directory");
    dump_operator_pages(std::path::Path::new(&dir));
}

/// Render the seeded operator pages into `dir`, one HTML
/// file per page. Shared by the static accessibility gate
/// and the generic controls browser gate, so both judge
/// exactly the same rendered surface.
fn dump_operator_pages(dir: &std::path::Path) {
    std::fs::create_dir_all(dir).unwrap();
    let now = now_unix();
    let mut snapshot = canned_snapshot();
    snapshot.snapshot_at = now;
    // The canned stamps are small offsets; rebase them
    // onto the captured instant, order preserved.
    for entry in &mut snapshot.entries {
        let offset = entry.updated_at.parse::<u64>().unwrap_or(0);
        entry.updated_at = (now - 10_000 + offset).to_string();
    }
    for record in &mut snapshot.reviews {
        let offset = record.updated_at.parse::<u64>().unwrap_or(0);
        record.updated_at = (now - 10_000 + offset).to_string();
    }
    snapshot.hygiene.last_run_unix = Some(now - 3600);
    snapshot.hygiene.findings = vec![
        hygiene_finding(
            "package",
            "devel:example",
            "stale-pkg",
            now - 86_400,
            "long-broken and never integrated",
        ),
        hygiene_finding(
            "repository",
            "home:example",
            "openSUSE_Leap_15.5",
            now - 40 * 86_400,
            "obsolete repository",
        ),
    ];
    let mut incoming = flow_incoming("k-incoming", "obs:1407906", now - 3600);
    incoming.evidence = vec!["trust.incoming: human".to_string()];
    snapshot.incoming = vec![incoming];
    snapshot.incoming_total = 1;
    snapshot.incoming_last_poll_unix = now - 60;
    snapshot.incoming_arms_scanned = 3;
    // Locked entries render in progress with their build
    // observation beside them: gamma carries a failed
    // count, zeta the empty-count stale arm.
    for package in ["gamma", "zeta"] {
        let entry = snapshot
            .entries
            .iter_mut()
            .find(|entry| entry.package == package)
            .unwrap();
        entry.lock = Some(ItemLock::new("worker-1", now));
    }
    let seed_build = |snapshot: &mut QueueSnapshot,
                      package: &str,
                      counts: serde_json::Value,
                      rows: serde_json::Value,
                      observed_at: u64| {
        let index = snapshot
            .entries
            .iter()
            .position(|entry| entry.package == package)
            .unwrap();
        let mut record = serde_json::to_value(&snapshot.entries[index]).unwrap();
        record["obs_build"] = serde_json::json!({
            "run_id": "run-1", "instance": "default",
            "project": "home:me:branch", "package": package,
            "revision": "abcd".repeat(8), "observed_at": observed_at,
            "rows": rows, "omitted": 0, "incomplete": false,
            "url": "https://build.opensuse.org/package/show/home:me:branch/gamma",
            "counts": counts, "checked_at": now, "submitted_at": now - 7200
        });
        snapshot.entries[index] = serde_json::from_value(record).unwrap();
    };
    seed_build(
        &mut snapshot,
        "gamma",
        serde_json::json!({"failed": 1, "running": 0, "succeeded": 2, "unknown": 0, "pending": 0}),
        serde_json::json!([
            {"repository": "openSUSE_Tumbleweed", "arch": "x86_64", "state": "failed", "revision_bound": true},
            {"repository": "openSUSE_Tumbleweed", "arch": "aarch64", "state": "succeeded", "revision_bound": true}
        ]),
        now - 60,
    );
    seed_build(
        &mut snapshot,
        "zeta",
        serde_json::json!({"failed": 0, "running": 0, "succeeded": 0, "unknown": 0, "pending": 0}),
        serde_json::json!([]),
        now - 601,
    );
    let config = canned_config();
    let present = BTreeSet::from(["default".to_string()]);
    let efficiency = freshcrab::api_dto::EfficiencyMetricsDto {
        cycle: 3,
        started_unix: now - 3600,
        cycle_started_unix: now - 600,
        stages: BTreeMap::from([(
            "poll".to_string(),
            freshcrab::api_dto::StageStatsDto {
                count: 3,
                total_ms: 900,
                avg_ms: 300,
                max_ms: 500,
                min_ms: 100,
                last_ms: 300,
                last_unix: now - 600,
                cycle_max_ms: 300,
            },
        )]),
    };
    // The daemon-computed entry view for gamma: an
    // available filing comparison, so the compared
    // revisions and the unified diff render.
    let entry_view = freshcrab_api::EntryViewDto {
        package: "gamma".to_string(),
        instance: String::new(),
        worker_control: None,
        ocr: freshcrab_api::OcrViewDto {
            verdict: "GO".to_string(),
            binding: "bound".to_string(),
            grader: None,
            tree: None,
            findings: Vec::new(),
            truncated: false,
        },
        comparison: freshcrab_api::ComparisonViewDto::Current(Box::new(
            freshcrab::filing_diff::Record {
                version: 1,
                instance: String::new(),
                package: "gamma".to_string(),
                upstream: "1.1".to_string(),
                factory: "1.0".to_string(),
                devel: "devel:example".to_string(),
                branch: "home:alice".to_string(),
                source_package: "delta".to_string(),
                tree: "abc123".to_string(),
                evidence: freshcrab::filing_diff::Evidence::Available {
                    baseline: "a".repeat(32),
                    revision: "b".repeat(32),
                    patch: "--- a/gamma.spec\n+++ b/gamma.spec\n@@ -1 +1 @@\n-Version: 1.0\n+Version: 1.1\n"
                        .to_string(),
                    truncated: false,
                },
            },
        )),
        decision: None,
    };
    let budget = {
        let mut budget = canned_budget();
        budget.snapshot.attribution_month = vec![spend_row("alpha", 1_500_000)];
        budget.snapshot.attribution_today = vec![spend_row("alpha", 500_000)];
        budget
    };
    let activity_snapshot = canned_activity_snapshot(now);
    // (file stem, path, status, section markers that must
    // render) for the pages the seeded snapshot serves.
    let pages: &[(&str, &str, u16, &[&str])] = &[
        (
            "needs-you",
            "/?tab=needs-you",
            200,
            &["Needs you (", "obs:1407906", "Reply on the request."],
        ),
        (
            "queue",
            "/?tab=queue",
            200,
            &["aria-label=\"Queue items\"", "gamma", "obs:1407906"],
        ),
        (
            "held",
            "/?tab=held",
            200,
            &[
                "Held items (",
                "Held filings (",
                "aria-label=\"Pending filing for delta\"",
            ],
        ),
        (
            "escalated",
            "/?tab=escalated",
            200,
            &["Escalated (", "epsilon", "escalated to you", "obs:1407906"],
        ),
        (
            "in-progress",
            "/?tab=in-progress",
            200,
            &[
                "In progress (",
                "gamma",
                "1 failed",
                "stale · unknown · incomplete read",
            ],
        ),
        (
            "parked",
            "/?tab=parked",
            200,
            &["Parked (", "parked &mdash;"],
        ),
        (
            "orphaned",
            "/?tab=orphaned",
            200,
            &["Orphaned (", "orphaned instance gone:", "obs:7"],
        ),
        (
            "hygiene",
            "/?tab=hygiene",
            200,
            &["data-hygiene-finding", "stale-pkg"],
        ),
        (
            "activity-tab",
            "/?tab=activity",
            200,
            &["Activity &amp; budget", "id=\"budget-spend\""],
        ),
        (
            "system",
            "/?tab=system",
            200,
            &[
                "Releaser decisions",
                "aria-label=\"Efficiency metrics\"",
                ">poll</th>",
                "aria-label=\"Tool metrics\"",
            ],
        ),
        (
            "releaser",
            "/?tab=releaser",
            200,
            &["Trust &amp; roles", "Releaser decisions"],
        ),
        (
            "cycle",
            "/?tab=cycle",
            200,
            &[
                "aria-label=\"System sections\"",
                "href=\"/?tab=cycle\" aria-current=\"true\"",
                "aria-label=\"Efficiency metrics\"",
            ],
        ),
        (
            "item-review",
            "/item?kind=review&ref=obs:1",
            200,
            &["obs:1", "Evidence"],
        ),
        (
            "item-incoming",
            "/item?kind=incoming&ref=obs:1407906",
            200,
            &[
                "Reply on the request.",
                "trust.incoming: human",
                "Act on the forge",
            ],
        ),
        ("scope", "/scope", 200, &["Updater Scope", "Preview Change"]),
        ("not-found", "/nope", 404, &["404 no such route"]),
    ];
    for (name, path, status, markers) in pages {
        let response = route_test_full(
            &get(path),
            &snapshot,
            &budget,
            &config,
            Some(&efficiency),
            None,
            Some(&present),
        );
        assert_eq!(response.status, *status, "{path}: {}", response.body);
        for marker in *markers {
            assert!(
                response.body.contains(marker),
                "{name} missing {marker:?}: {}",
                response.body
            );
        }
        std::fs::write(dir.join(format!("{name}.html")), &response.body).unwrap();
    }
    // The updater item page renders from the entry view.
    let response = route_test_full(
        &get("/item?kind=updater&package=gamma"),
        &snapshot,
        &budget,
        &config,
        Some(&efficiency),
        Some(&entry_view),
        Some(&present),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    for marker in [
        "OCR Findings",
        "Spec and changelog",
        "aria-label=\"Compared revisions\"",
        "aria-label=\"Unified diff\"",
        "+Version: 1.1",
        "OBS Branch Build",
        "1 failed",
        "class=\"text-danger\"",
    ] {
        assert!(
            response.body.contains(marker),
            "item-updater missing {marker:?}: {}",
            response.body
        );
    }
    std::fs::write(dir.join("item-updater.html"), &response.body).unwrap();
    // Activity detail renders its breakdowns and cohorts
    // from recorded history, which the activity fixture
    // carries and the queue fixture does not.
    let response = route_test_full(
        &get("/activity"),
        &activity_snapshot,
        &budget,
        &config,
        Some(&efficiency),
        None,
        Some(&present),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    for marker in [
        "aria-label=\"Reviewed by tier\"",
        "aria-label=\"Actions by kind\"",
        "aria-label=\"Daily activity and percentages\"",
        "Updater &amp; Outgoing Devel Outcomes",
        "Daily Counts (UTC)",
    ] {
        assert!(
            response.body.contains(marker),
            "activity missing {marker:?}: {}",
            response.body
        );
    }
    std::fs::write(dir.join("activity.html"), &response.body).unwrap();
    // The spend page for one package renders the package
    // totals and the metered rows under them.
    let response = route_test_full(
        &get("/budget?package=alpha"),
        &snapshot,
        &budget,
        &config,
        Some(&efficiency),
        None,
        Some(&present),
    );
    assert_eq!(response.status, 200, "{}", response.body);
    for marker in [
        "aria-label=\"Package totals\"",
        "Metered Usage",
        "aria-label=\"Metered usage\"",
    ] {
        assert!(
            response.body.contains(marker),
            "budget missing {marker:?}: {}",
            response.body
        );
    }
    std::fs::write(dir.join("budget.html"), &response.body).unwrap();
}

/// Generic interactive-controls browser gate
/// (`tests/controls_browser.py`): render every operator
/// page plus the seeded control variants the canned dump
/// does not reach -- decision forms, prepared actions,
/// bulk decisions, the update check, worker control, the
/// worker-log pause button, the sign-in and sign-in-basic
/// forms, the session logout form the chrome injection
/// adds, and a remote-caller page whose loopback-only
/// controls must render disabled with their reason -- then
/// let the
/// harness discover the controls from the DOM and prove
/// each one moves in a real browser under the served CSP.
/// No per-form list lives here or in the harness: a new
/// page or control joins by rendering in this set, and
/// the harness coverage floor fails if a control family
/// drops out of the fixtures.
#[test]
#[ignore = "uv run --with playwright cargo test -p freshcrab-ui --test webui controls_browser -- --ignored"]
fn controls_browser() {
    let dir = freshcrab::test_support::test_tempdir().unwrap();
    let dir = dir.path();
    dump_operator_pages(dir);
    let config = canned_config();
    // (file stem, path) for the dump set, then the seeded
    // variants below.
    let mut pages: Vec<(&str, &str)> = vec![
        ("needs-you", "/?tab=needs-you"),
        ("queue", "/?tab=queue"),
        ("held", "/?tab=held"),
        ("escalated", "/?tab=escalated"),
        ("in-progress", "/?tab=in-progress"),
        ("parked", "/?tab=parked"),
        ("orphaned", "/?tab=orphaned"),
        ("hygiene", "/?tab=hygiene"),
        ("activity-tab", "/?tab=activity"),
        ("system", "/?tab=system"),
        ("releaser", "/?tab=releaser"),
        ("cycle", "/?tab=cycle"),
        ("item-review", "/item?kind=review&ref=obs:1"),
        ("item-incoming", "/item?kind=incoming&ref=obs:1407906"),
        ("scope", "/scope"),
        ("not-found", "/nope"),
        ("item-updater", "/item?kind=updater&package=gamma"),
        ("activity", "/activity"),
        ("budget", "/budget?package=alpha"),
    ];
    let mut write_page = |name: &'static str, path: &'static str, html: String| {
        std::fs::write(dir.join(format!("{name}.html")), html).unwrap();
        pages.push((name, path));
    };
    // Escalated updater decision form.
    let mut snapshot = canned_snapshot();
    let mut entry = test_entry("esc-pkg", UpdateKind::Routine);
    entry.status = "escalated".to_string();
    entry.escalated_at = Some("1700000200".to_string());
    entry.escalation_reason = Some("content silence".to_string());
    snapshot.entries = vec![entry];
    let view = freshcrab_api::EntryViewDto {
        package: "esc-pkg".to_string(),
        instance: String::new(),
        worker_control: None,
        ocr: freshcrab_api::OcrViewDto {
            verdict: "GO".to_string(),
            binding: "bound".to_string(),
            grader: None,
            tree: None,
            findings: Vec::new(),
            truncated: false,
        },
        comparison: freshcrab_api::ComparisonViewDto::Missing(
            freshcrab_api::ComparisonMissingDto {
                status: freshcrab_api::UnavailableStatusDto,
                reason: "none".to_string(),
            },
        ),
        decision: Some(freshcrab_api::DecisionViewDto {
            decision_revision: "a".repeat(64),
            options: vec!["retry".to_string(), "drop it".to_string()],
            escalation_reason: Some("content silence".to_string()),
            escalated_at: Some("1700000200".to_string()),
        }),
    };
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        Some(&view),
        None,
        true,
        None,
    );
    assert!(html.contains("data-decide=\"/api/decide\""), "{html}");
    write_page(
        "decision-updater",
        "/item?kind=updater&package=esc-pkg",
        html,
    );
    // Escalated reviewer decision form, with a prepared
    // action beside it.
    let mut record = test_record("obs:9", "default");
    record.status = "escalated".to_string();
    record.escalated_at = Some("1700000200".to_string());
    record.escalation_reason = Some("needs a human".to_string());
    record.escalation_revision = Some("a".repeat(64));
    record.prepared_action = Some(freshcrab::review_queue::PreparedReviewAction {
        kind: "comment".to_string(),
        body: "prepared exact body".to_string(),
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
    snapshot.reviews = vec![record];
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Reviewer(&snapshot.reviews[0]),
        None,
        None,
        true,
        None,
    );
    assert!(
        html.contains("data-decide=\"/api/review-decide\""),
        "{html}"
    );
    assert!(html.contains("data-prepared="), "{html}");
    write_page("decision-review", "/item?kind=review&ref=obs:9", html);
    // Needs-you with a bulk-selectable escalation, and the
    // queue with the update check armed; the same queue
    // rendered for a remote caller, whose loopback-only
    // controls must be disabled with the reason named.
    let mut snapshot = canned_snapshot();
    snapshot.reviews[1].escalation_revision = Some("b".repeat(64));
    snapshot.check_instance = Some("obs/https/api.opensuse.org".to_string());
    let html = route_test(&get("/?tab=needs-you"), &snapshot, &config).body;
    assert!(html.contains("data-bulk-decision="), "{html}");
    write_page("needs-you-bulk", "/?tab=needs-you", html);
    let html = route_test(&get("/?tab=queue"), &snapshot, &config).body;
    assert!(html.contains("id=\"update-check\""), "{html}");
    write_page("queue-update-check", "/?tab=queue", html);
    let remote = freshcrab_ui::webui::render_dashboard(
        &snapshot,
        &canned_panel(&snapshot, &config),
        &config,
        &ListQuery {
            tab: Some("queue"),
            ..Default::default()
        },
        Some(&HashSet::new()),
        &CycleStatus::default(),
        None,
        &freshcrab::api_dto::ToolMetricsDto::default(),
        &freshcrab::api_dto::EfficiencyMetricsDto::default(),
        false,
        "",
        true,
        None,
        &[],
    );
    assert!(remote.contains("disabled on this connection"), "{remote}");
    write_page("queue-remote", "/?tab=queue", remote);
    // Worker cancel control on an in-progress item.
    let mut entry = test_entry("alpha", UpdateKind::Routine);
    entry.status = "in_progress".into();
    entry.spawn_record = Some(freshcrab::queue::SpawnRecord::new(
        "run-1", "c1", "worker", ".",
    ));
    let generation = entry.run_generation;
    let instance = entry.instance.clone();
    snapshot.entries = vec![entry];
    let view = freshcrab_api::EntryViewDto {
        package: "alpha".to_string(),
        instance: instance.clone(),
        worker_control: Some(freshcrab_api::WorkerControlDto::Cancel(
            freshcrab_api::RunRequest {
                instance,
                package: "alpha".to_string(),
                expected_run_id: "run-1".to_string(),
                expected_generation: generation,
            },
        )),
        ocr: freshcrab_api::OcrViewDto {
            verdict: "GO".to_string(),
            binding: "bound".to_string(),
            grader: None,
            tree: None,
            findings: Vec::new(),
            truncated: false,
        },
        comparison: freshcrab_api::ComparisonViewDto::Missing(
            freshcrab_api::ComparisonMissingDto {
                status: freshcrab_api::UnavailableStatusDto,
                reason: "none".to_string(),
            },
        ),
        decision: None,
    };
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        Some(&view),
        None,
        true,
        None,
    );
    assert!(html.contains("data-action=\"cancel\""), "{html}");
    write_page(
        "item-worker-control",
        "/item?kind=updater&package=alpha",
        html,
    );

    // Worker-log section on an in-progress updater item:
    // the OpenCode step stream with its script-revealed
    // Pause Updates button polling /api/item/log. The
    // harness proves pause stops the polling and resume
    // restarts it; the family floor fails if this variant
    // drops out of the fixtures.
    let mut entry = test_entry("beta", UpdateKind::Routine);
    entry.status = "in_progress".into();
    entry.spawn_record = Some(freshcrab::queue::SpawnRecord::new(
        "run-1", "c1", "worker", ".",
    ));
    snapshot.entries = vec![entry];
    let worker_log = freshcrab_api::WorkerLogPageDto {
        run_id: "run-1".to_string(),
        source: "OpenCode".to_string(),
        events: vec![freshcrab_api::WorkerLogEventDto {
            seq: 1,
            time: 1_700_000_000,
            step: "build".to_string(),
            severity: "info".to_string(),
            message: "compiling".to_string(),
        }],
        next: 1,
        gap: false,
        terminal: false,
        more: false,
        heartbeat: Some(1_700_000_100),
    };
    let html = freshcrab_ui::webui::render_item(
        &snapshot,
        &config,
        Item::Updater(&snapshot.entries[0]),
        None,
        Some(&worker_log),
        true,
        None,
    );
    assert!(html.contains(r#"id="worker-log""#), "{html}");
    assert!(html.contains("Pause Updates"), "{html}");
    write_page("item-worker-log", "/item?kind=updater&package=beta", html);
    // Sign-in, sign-in-basic and the session logout form,
    // rendered through the real auth server: the pre-auth
    // pages a remote operator lands on, and the logout
    // form the session chrome injects into an authenticated
    // page (here the daemon-unreachable page a dead daemon
    // answers). The credential is generated per process,
    // like the auth suite's, so no password value sits in
    // the tree.
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let credential = format!("test-{}-{nanos:x}-credential", std::process::id());
    let hash = freshcrab_ui::auth::hash_password(credential.as_bytes()).unwrap();
    let auth = freshcrab_ui::auth::UiAuth::new("operator", &hash).unwrap();
    let mut server =
        freshcrab_ui::UiServer::new(freshcrab_ui::DaemonUrl::parse("http://127.0.0.1:1").unwrap())
            .with_auth(Some(auth), None);
    let remote: Option<SocketAddr> = Some("192.168.1.50:12345".parse().unwrap());
    let mut login_csrf = String::new();
    let mut login_cookie = String::new();
    for (name, path, marker) in [
        ("sign-in", "/login", "Sign in"),
        (
            "sign-in-basic",
            "/login/basic",
            "Sign in with the browser Basic prompt",
        ),
    ] {
        let response = server.handle(&get(path), remote);
        assert_eq!(response.status, 200, "{path}");
        let html = String::from_utf8_lossy(&response.body).into_owned();
        assert!(html.contains(marker), "{name} missing {marker:?}: {html}");
        if name == "sign-in" {
            login_csrf = html
                .split(r#"name="csrf_token" value=""#)
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .expect("sign-in form carries a CSRF token")
                .to_string();
            login_cookie = response
                .headers
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, value)| value.as_str())
                .find(|cookie| cookie.starts_with("freshcrab_login_csrf="))
                .expect("sign-in form sets the CSRF cookie")
                .split(';')
                .next()
                .unwrap()
                .to_string();
        }
        write_page(name, path, html);
    }
    // Log in as a browser would, then load a page with the
    // session cookie: the dead daemon answers unreachable,
    // and the session chrome injects the logout form.
    let mut post = get("/login");
    post.method = "POST".to_string();
    post.content_type = Some("application/x-www-form-urlencoded".to_string());
    post.cookie = Some(login_cookie);
    post.body = format!(
        "username=operator&password={}&csrf_token={}&next=%2F",
        freshcrab::api::encode_query_value(&credential),
        freshcrab::api::encode_query_value(&login_csrf)
    )
    .into_bytes();
    let response = server.handle(&post, remote);
    assert_eq!(response.status, 303, "sign-in post must mint a session");
    let session = response
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, value)| value.as_str())
        .find(|cookie| cookie.starts_with("freshcrab_session="))
        .expect("sign-in sets the session cookie")
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let mut page = get("/");
    page.cookie = Some(session);
    let response = server.handle(&page, remote);
    assert_eq!(response.status, 503, "dead daemon answers unreachable");
    let html = String::from_utf8_lossy(&response.body).into_owned();
    assert!(html.contains("Daemon unreachable"), "{html}");
    assert!(
        html.contains(r#"method="post" action="/logout""#),
        "session page lacks the injected logout form: {html}"
    );
    write_page("daemon-unreachable-session", "/", html);
    // The daemon-unreachable page: no controls, but its
    // rendered sanity (classes, overflow) is judged like
    // every other page.
    let html = freshcrab_ui::unreachable_page(
        &freshcrab_ui::DaemonUrl::parse("http://127.0.0.1:1").unwrap(),
        &freshcrab_ui::StateError::Unreachable("connection refused".to_string()),
        None,
    )
    .body;
    assert!(html.contains("Daemon unreachable"), "{html}");
    write_page("daemon-unreachable", "/", html);
    // The script assets the pages name, byte-exact so the
    // subresource-integrity hashes judge the served bytes.
    std::fs::write(dir.join("islands.js"), freshcrab_ui::webui::ISLANDS_JS).unwrap();
    std::fs::write(dir.join("htmx.min.js"), freshcrab_ui::webui::HTMX_JS).unwrap();
    let manifest = serde_json::json!({
        "csp": freshcrab_ui::content_security_policy(),
        "pages": pages.iter().map(|(name, path)| serde_json::json!({
            "name": name,
            "file": format!("{name}.html"),
            "path": path,
        })).collect::<Vec<_>>(),
    });
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_string(&manifest).unwrap(),
    )
    .unwrap();
    assert!(
        std::process::Command::new("python3")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../tests/controls_browser.py"
            ))
            .arg(dir)
            .status()
            .unwrap()
            .success()
    );
}
