//! The dashboard HTML rendering: server-rendered pages over
//! the daemon's published state.
//!
//! Rendering reads the `StateDto` the daemon serves at
//! `GET /api/state` — the same snapshot, budget, cycle, poll,
//! config view, and instance scan the daemon API serves as
//! JSON — so the page and the API can never disagree. This
//! process holds no credentials, queue file, or config file:
//! mutations proxy to the daemon, which is the only writer.

mod builds;
pub mod cohorts;
pub mod item_log;
mod run_controls;
mod update_check;

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use freshcrab::api::spend;
use freshcrab::api::{
    ACTIVITY_VALUES, ActivityQuery, ActivityStats, BudgetPanel, BudgetTake, CycleStatus,
    DASHBOARD_TABS, DashboardSnapshot, DayActivity, HttpRequest, Item, ItemLookupError,
    KIND_FILTER_VALUES, ListQuery, PAGE_SIZE, QUEUE_FILTER_VALUES, QueueRow, QueueSnapshot,
    Response, activity_stats, age_text, apply_status_and_sort, dashboard_rows,
    dedupe_rows_by_reference, duration_text, encode_query_value, escape_html, forge_link_entry,
    format_cycle_time, grouped_tokens, incoming_kind_richness, item_from_query, item_href_reviewer,
    item_href_updater, matches_status, ocr, paginate, pct_or_none, queue_of_entry, queue_of_record,
    resolve_activity_range, update_kind_str, utc_time,
};
use freshcrab::config::{Config, Priority, TrustMode};
use freshcrab::forward::ForwardVerdict;
use freshcrab::notify::submission_url;
use freshcrab::queue::{day_key, now_unix, parse_instant};
use freshcrab::review_queue::{ReviewStage, format_cap, format_cap_with, review_stage_ready};
use freshcrab::status::{
    credential_sources, dispatch_orphan_entries, escalated_batches, escalated_entries,
    escalated_records, format_micros, held_batch_filings, held_filings, in_progress_batches,
    in_progress_entries, in_progress_records, lock_staleness_label, orphaned_records,
    parked_records,
};
use freshcrab_api::{
    ConfigViewDto, EfficiencyMetricsDto, EntryViewDto, PollCounters, PollLatestOutcome, PollState,
    ReleaserAuditDto, StateDto, ToolMetricsDto, WorkerLogPageDto,
};

/// The vendored htmx release: one pinned file, served
/// static from `assets/` with its licence beside it. The
/// tool-pin check compares this version against the npm
/// `latest` tag; a bump replaces the vendored file and
/// this constant together.
pub const HTMX_VERSION: &str = "2.0.11";
/// Content pin for the vendored file: the tool-pin check
/// hashes the vendored bytes against this, so a renamed
/// old release or substituted content cannot pass under
/// the version label. A bump updates file, licence,
/// version and this hash together.
pub const HTMX_SHA256: &str = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717";
pub const HTMX_JS: &str = include_str!("../assets/htmx-2.0.11.min.js");
/// The vanilla islands (keyboard, bulk decisions, the
/// liveness trigger): no domain rendering, no domain state.
pub const ISLANDS_JS: &str = include_str!("../assets/islands.js");

/// Cache-busting asset URLs: the htmx URL carries its
/// pinned version, the islands URL a content hash, so a
/// versioned URL may cache immutably and an upgrade never
/// serves a stale island beside fresh markup.
pub fn htmx_asset_url() -> String {
    format!("/assets/htmx.min.js?v={HTMX_VERSION}")
}

pub fn islands_version() -> String {
    format!("{:08x}", content_hash(ISLANDS_JS))
}

pub fn islands_asset_url() -> String {
    format!("/assets/islands.js?v={}", islands_version())
}

/// Subresource integrity for one script asset, computed
/// from the vendored/own bytes the server serves: the
/// accessibility gate requires SRI on script elements, and
/// the browser refuses a mismatched asset outright.
fn asset_integrity(body: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    format!(
        "sha384-{}",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha384::digest(body.as_bytes()))
    )
}

fn content_hash(text: &str) -> u32 {
    // FNV-1a: a cache key, not a security digest.
    let mut hash: u32 = 0x811c_9dc5;
    for byte in text.bytes() {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Bodies of the inline `<script>` and `<style>` blocks the
/// trusted compile-time page sources carry, for the
/// content-security-policy hash list. Extracted from the
/// sources themselves, never from a rendered response: a
/// hash computed over response bytes would bless whatever
/// a rendering bug injected. The dashboard, scope,
/// item-log, update-check and
/// run-controls fragments are the remaining inline islands;
/// new inline blocks must join this list or the CSP test
/// that hashes every rendered page fails.
pub(crate) fn inline_script_bodies() -> Vec<String> {
    let mut bodies = Vec::new();
    for source in [
        include_str!("dashboard.html"),
        include_str!("scope.html"),
        include_str!("webui/item_log.html"),
        include_str!("webui/update_check.html"),
        include_str!("webui/run_controls.html"),
    ] {
        bodies.extend(inline_bodies(source, "script"));
    }
    bodies
}

pub(crate) fn inline_style_bodies() -> Vec<String> {
    let theme = freshcrab::api::theme::THEME_CSS;
    let mut bodies = vec![theme.to_string(), format!("{theme}{}", spend::SPEND_CSS)];
    // The scope sheet inlines the theme at its placeholder;
    // hash the substituted body the page actually carries.
    let scope = include_str!("scope.html").replacen("/*__THEME__*/", theme, 1);
    bodies.extend(inline_bodies(&scope, "style"));
    for source in [
        include_str!("webui/item_log.html"),
        include_str!("webui/update_check.html"),
        include_str!("webui/run_controls.html"),
    ] {
        bodies.extend(inline_bodies(source, "style"));
    }
    bodies
}

/// Bodies of every inline `<tag>` block in `source`,
/// attributed tags included (`<script type=module>`,
/// `<style media=...>`): the CSP hash list and its test
/// must see the same blocks the browser judges, or an
/// attributed block passes both and is blocked live.
/// An external script (`src=...`) carries no inline body
/// to hash and is skipped; a longer tag name sharing the
/// prefix (`<scriptx>`) is not this tag.
fn inline_bodies(source: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut bodies = Vec::new();
    let mut rest = source;
    while let Some(start) = rest.find(&open) {
        let after_name = &rest[start + open.len()..];
        let Some(boundary) = after_name.chars().next() else {
            break;
        };
        if boundary != '>' && !boundary.is_whitespace() {
            rest = after_name;
            continue;
        }
        let Some(open_end) = after_name.find('>') else {
            break;
        };
        let attributes = &after_name[..open_end];
        let after = &after_name[open_end + 1..];
        let Some(end) = after.find(&close) else {
            break;
        };
        if !(tag == "script" && attributes.contains("src=")) {
            bodies.push(after[..end].to_string());
        }
        rest = &after[end + close.len()..];
    }
    bodies
}

/// The disabled attribute and hint for a loopback-only
/// control (update check, worker run controls): a
/// signed-in remote caller gets it disabled and named,
/// never an enabled button whose submit 403s. One pair,
/// so the controls keep the same wording and state.
fn loopback_control_state(loopback_caller: bool) -> (&'static str, &'static str) {
    if loopback_caller {
        ("", "Loopback dashboard only.")
    } else {
        (
            " disabled",
            "Loopback dashboard only — disabled on this connection.",
        )
    }
}

/// The config rendering reads, rebuilt from the daemon's
/// config view: defaults everywhere the view does not name a
/// value, because the UI holds no config file.
pub fn config_from_view(view: &ConfigViewDto) -> Config {
    let mut config = Config {
        kill_switch: view.kill_switch || view.mode == freshcrab_api::OperatingMode::KillSwitch,
        daily_sr_cap: view.daily_sr_cap,
        max_review_actions_per_day: view.max_review_actions_per_day,
        max_comment_actions_per_day: view.max_comment_actions_per_day,
        max_request_changes_actions_per_day: view.max_request_changes_actions_per_day,
        max_follow_up_actions_per_day: view.max_follow_up_actions_per_day,
        max_accept_actions_per_day: view.max_accept_actions_per_day,
        testing_graduate_after: view.testing_graduate_after,
        priority_overrides: view.priority_overrides.clone(),
        // The gate flags follow the daemon-resolved
        // operating mode, not only the namespace label
        // `view.dry_run` carries: a dry-on reload over a
        // live store serves mode dry-run beside a live
        // snapshot, and the Roles state must read dry-run.
        dry_run: view.dry_run || view.mode == freshcrab_api::OperatingMode::DryRun,
        report_only: view.report_only || view.mode == freshcrab_api::OperatingMode::ReportOnly,
        testing: view.testing || view.mode == freshcrab_api::OperatingMode::Testing,
        review_comment_stage: view.review_comment_stage,
        review_request_changes_stage: view.review_request_changes_stage,
        review_accept_stage: view.review_accept_stage,
        review_follow_up_stage: view.review_follow_up_stage,
        releaser_mode: view.releaser_mode,
        incoming_poll: view.incoming_poll,
        github_queue_repos: view.github_tracking_repos.clone(),
        github_queue_repos_by_host: view.github_tracking_repos_by_host.clone(),
        trust: view.trust,
        ..Config::default()
    };
    config.planner.poll_interval_seconds = view.poll_interval_seconds;
    config
}

/// One dashboard take rebuilt from the state DTO: the snapshot
/// and budget halves keep their own stamps, as published.
pub fn dashboard_from_state(state: &StateDto) -> DashboardSnapshot {
    DashboardSnapshot {
        snapshot: Arc::new(QueueSnapshot {
            batches: state.snapshot.batches.clone(),
            unknown_items: state.snapshot.unknown_items.clone(),
            shadow: state.config_view.dry_run,
            check_instance: state.snapshot.check_instance.clone(),
            update_checks: state.snapshot.update_checks.clone(),
            outcomes: Default::default(),
            entries: state.snapshot.entries.clone(),
            reviews: state.snapshot.reviews.clone(),
            last_cycle_dispatch: state.snapshot.last_cycle_dispatch.clone(),
            srs_filed_today: state.snapshot.srs_filed_today,
            reserved_sr_slots: state.snapshot.reserved_sr_slots,
            hygiene_watched: state.snapshot.hygiene_watched.iter().cloned().collect(),
            hygiene: state.snapshot.hygiene.clone(),
            snapshot_at: state.snapshot.snapshot_at,
            incoming: state.snapshot.incoming.clone(),
            incoming_total: state.snapshot.incoming_total,
            incoming_warnings: state.snapshot.incoming_warnings.clone(),
            incoming_last_poll_unix: state.snapshot.incoming_last_poll_unix,
            incoming_arms_scanned: state.snapshot.incoming_arms_scanned,
        }),
        budget: Arc::new(BudgetTake {
            snapshot: state.budget.snapshot.clone(),
            degraded: state.budget.degraded.clone(),
            at: state.budget.at,
        }),
        cycle: state.cycle.clone(),
        poll: state.poll.clone(),
        coverage: state.coverage.clone(),
        review_classification: state.review_classification.clone(),
        releaser_audit: state.releaser_audit.clone(),
        tool_metrics: state.tool_metrics.clone(),
        efficiency_metrics: state.efficiency_metrics.clone(),
    }
}

/// Collapse repeated warnings to one line per class,
/// with a count and examples: stored state from a sweep
/// that warned per project or per package must not fill
/// the banner, whatever produced the lines. Exact
/// repeats show once. Already-collapsed lines (a count
/// in the subject) pass through as their own line.
fn collapse_warnings(warnings: &[String]) -> Vec<String> {
    fn examples(items: &[String], max: usize) -> String {
        let mut distinct: Vec<&str> = Vec::new();
        for item in items {
            if !distinct.contains(&item.as_str()) {
                distinct.push(item.as_str());
            }
        }
        let mut named = distinct
            .iter()
            .take(max)
            .copied()
            .collect::<Vec<_>>()
            .join(", ");
        if distinct.len() > max {
            named.push_str(&format!(" (+{} more)", distinct.len() - max));
        }
        named
    }
    fn distinct_count(items: &[String]) -> usize {
        let mut distinct: Vec<&str> = Vec::new();
        for item in items {
            if !distinct.contains(&item.as_str()) {
                distinct.push(item.as_str());
            }
        }
        distinct.len()
    }
    fn other_errors(errors: &[String]) -> String {
        let count = distinct_count(errors);
        if count > 1 {
            format!(" (+{} other error(s))", count - 1)
        } else {
            String::new()
        }
    }
    // The class key one warning groups under, when its
    // shape is a known per-member warning.
    fn class_key(warning: &str) -> String {
        const MAINTAINER: &str = "WARNING: maintainer scope: git maintainership read failed for ";
        if let Some(rest) = warning.strip_prefix(MAINTAINER)
            && !rest.contains(" project(s):")
        {
            return "maintainer".to_string();
        }
        if let Some(rest) = warning.strip_prefix("WARNING: source ")
            && let Some((name, named)) = rest.split_once(" lost for ")
            // An already-collapsed line names five
            // packages and a "(+N more)" count:
            // re-collapsing it would drop those N
            // packages from the count, so it stays its
            // own line, like the maintainer/confirm
            // collapsed shapes.
            && !named
                .split_once(": ")
                .is_some_and(|(packages, _)| packages.contains("(+"))
        {
            return format!("source:{name}");
        }
        if let Some(rest) = warning.strip_prefix("WARNING: upstream confirm failed for ")
            && !rest.contains(" package(s):")
        {
            return "confirm".to_string();
        }
        if let Some(rest) = warning.strip_prefix("GitHub queue search truncated (")
            && let Some((query, reason)) = rest.split_once("): ")
            && !query.contains(" queries:")
        {
            return format!("truncated:{reason}");
        }
        if let Some(rest) = warning.strip_prefix("incoming queue read failed (")
            && let Some((arm, error)) = rest.split_once("): ")
            && !arm.contains(" arms:")
        {
            // Stored per-query search failures group by arm
            // and underlying error, the shape the producer
            // now emits collapsed; an already-collapsed
            // line (a query count) stays its own line. A
            // generated query carries no ": ", so the first
            // one separates query from error.
            if let Some(search) = error.strip_prefix("queue search ")
                && !search.starts_with('(')
                && let Some((_query, underlying)) = search.split_once(": ")
            {
                return format!("queue-search:{arm}\n{underlying}");
            }
            return format!("read-failed:{error}");
        }
        format!("exact:{warning}")
    }
    let mut groups: Vec<(String, Vec<String>)> = Vec::new();
    for warning in warnings {
        let key = class_key(warning);
        match groups.iter_mut().find(|(known, _)| *known == key) {
            Some((_, lines)) => {
                if !lines.contains(warning) {
                    lines.push(warning.clone());
                }
            }
            None => groups.push((key, vec![warning.clone()])),
        }
    }
    groups
        .into_iter()
        .map(|(key, lines)| {
            if lines.len() == 1 {
                return lines[0].clone();
            }
            if key == "maintainer" {
                let mut projects = Vec::new();
                let mut errors = Vec::new();
                for line in &lines {
                    let rest = line
                        .strip_prefix(
                            "WARNING: maintainer scope: git maintainership read failed for ",
                        )
                        .unwrap_or_default();
                    if let Some((project, error)) = rest.split_once(": ") {
                        projects.push(project.to_string());
                        errors.push(error.to_string());
                    }
                }
                return format!(
                    "WARNING: maintainer scope: git maintainership read failed for \
                     {} project(s): {}: {}{}",
                    distinct_count(&projects),
                    examples(&projects, 5),
                    errors.first().cloned().unwrap_or_default(),
                    other_errors(&errors)
                );
            }
            if let Some(name) = key.strip_prefix("source:") {
                let mut packages = Vec::new();
                let mut errors = Vec::new();
                for line in &lines {
                    let rest = line
                        .strip_prefix(&format!("WARNING: source {name} lost for "))
                        .unwrap_or_default();
                    if let Some((named, error)) = rest.split_once(": ") {
                        for package in named.split(", ") {
                            if !package.starts_with("(+") {
                                packages.push(package.to_string());
                            }
                        }
                        errors.push(error.to_string());
                    }
                }
                return format!(
                    "WARNING: source {name} lost for {}: {}{}",
                    examples(&packages, 5),
                    errors.first().cloned().unwrap_or_default(),
                    other_errors(&errors)
                );
            }
            if key == "confirm" {
                let mut packages = Vec::new();
                let mut errors = Vec::new();
                for line in &lines {
                    let rest = line
                        .strip_prefix("WARNING: upstream confirm failed for ")
                        .unwrap_or_default();
                    if let Some((package, error)) = rest.split_once(": ") {
                        packages.push(package.to_string());
                        errors.push(error.to_string());
                    }
                }
                return format!(
                    "WARNING: upstream confirm failed for {} package(s): {}: {}{}",
                    distinct_count(&packages),
                    examples(&packages, 5),
                    errors.first().cloned().unwrap_or_default(),
                    other_errors(&errors)
                );
            }
            if let Some(reason) = key.strip_prefix("truncated:") {
                let queries: Vec<String> = lines
                    .iter()
                    .filter_map(|line| {
                        line.strip_prefix("GitHub queue search truncated (")
                            .and_then(|rest| rest.split_once("): "))
                            .map(|(query, _)| query.to_string())
                    })
                    .collect();
                return format!(
                    "GitHub queue search truncated ({} queries: {}): {reason}",
                    queries.len(),
                    examples(&queries, 2)
                );
            }
            if key.starts_with("queue-search:") {
                let mut arm = "";
                let mut underlying = "";
                let mut queries = Vec::new();
                for line in &lines {
                    if let Some(rest) = line.strip_prefix("incoming queue read failed (")
                        && let Some((named_arm, error)) = rest.split_once("): ")
                        && let Some(search) = error.strip_prefix("queue search ")
                        && let Some((query, named_error)) = search.split_once(": ")
                    {
                        arm = named_arm;
                        underlying = named_error;
                        queries.push(query.to_string());
                    }
                }
                return format!(
                    "incoming queue read failed ({arm}): \
                     queue search ({} queries: {}): {underlying}",
                    distinct_count(&queries),
                    examples(&queries, 2)
                );
            }
            if let Some(error) = key.strip_prefix("read-failed:") {
                let arms: Vec<String> = lines
                    .iter()
                    .filter_map(|line| {
                        line.strip_prefix("incoming queue read failed (")
                            .and_then(|rest| rest.split_once("): "))
                            .map(|(arm, _)| arm.to_string())
                    })
                    .collect();
                return format!(
                    "incoming queue read failed ({} arms: {}): {error}",
                    distinct_count(&arms),
                    examples(&arms, 3)
                );
            }
            lines[0].clone()
        })
        .collect()
}

/// The one operator-health banner every page carries: kill
/// switch, config error (with its detail), discovery
/// coverage that is partial or watching nothing, configured
/// forge legs that cannot poll (and a config with no forge
/// legs at all), incoming-queue warnings, failed review
/// classification, latest poll failure/skip, budget
/// degradation, instance-scan failure or staleness, and
/// cycle/snapshot age. Repeated warnings collapse to one
/// line per class with a count and examples; every
/// interpolated value is escaped. Empty when healthy.
/// The dashboard cycle tab renders its own cycle/poll
/// section, so it passes
/// `include_cycle_poll` false and the banner omits those
/// two lines there instead of stating each fact twice.
#[allow(clippy::too_many_arguments)]
pub fn operator_banner(
    kill_switch: bool,
    config_error: Option<&str>,
    degraded: Option<&str>,
    coverage: Option<&freshcrab_api::CoverageHealthDto>,
    watch_health: &[freshcrab_api::WatchHealthDto],
    review_classification: Option<&freshcrab_api::ReviewClassificationHealthDto>,
    poll: Option<&PollState>,
    cycle: &CycleStatus,
    snapshot_at: u64,
    poll_interval_seconds: u64,
    instance_warning: Option<&str>,
    instance_stale: bool,
    now: u64,
    include_cycle_poll: bool,
    queue_warnings: &[String],
) -> String {
    let mut lines: Vec<String> = Vec::new();
    if kill_switch {
        lines.push(
            "Kill switch is ON &mdash; the daemon is paused (kill_switch in config.yaml)."
                .to_string(),
        );
    }
    if let Some(error) = config_error {
        lines.push(format!(
            "Config unreadable &mdash; showing last good config, live stages paused: {}",
            escape_html(error)
        ));
    }
    // Watching nothing is loud on every page: a bare-name
    // watch list, a missing queue identity or credential,
    // a failed queue read. Repeats collapse by class.
    for warning in collapse_warnings(queue_warnings) {
        lines.push(escape_html(&warning));
    }
    if let Some(coverage) = coverage.filter(|coverage| coverage.degraded()) {
        // The sweep age rides the line: coverage is retained
        // across cycles that ran no sweep, so a partial verdict
        // from an hour ago must not read as this minute's.
        let age = if coverage.at > 0 {
            format!(
                ", sweep {} old",
                duration_text(now.saturating_sub(coverage.at))
            )
        } else {
            String::new()
        };
        let mut line = format!(
            "Discovery coverage {}: checked {} package(s){age}",
            escape_html(&coverage.verdict),
            coverage.checked
        );
        if coverage.watching_nothing() {
            line.push_str("; watching nothing");
            if coverage.scope_packages == Some(0) {
                line.push_str(" (resolved scope is empty)");
            }
        }
        if !coverage.lost.is_empty() {
            line.push_str(&format!(
                "; lost source(s): {}",
                escape_html(&coverage.lost.join(", "))
            ));
        }
        if !coverage.undetermined.is_empty() {
            line.push_str(&format!(
                "; undetermined: {}",
                escape_html(&coverage.undetermined.join(", "))
            ));
        }
        if !coverage.failed.is_empty() {
            line.push_str(&format!(
                "; failed: {}",
                escape_html(&coverage.failed.join(", "))
            ));
        }
        if !coverage.deliberate_skips.is_empty() {
            line.push_str(&format!(
                "; deliberate skips: {}",
                escape_html(&coverage.deliberate_skips.join(", "))
            ));
        }
        line.push('.');
        lines.push(line);
        for warning in collapse_warnings(&coverage.warnings) {
            let line = escape_html(&warning);
            if !lines.contains(&line) {
                lines.push(line);
            }
        }
    }
    for health in watch_health {
        if health.forge.is_empty() {
            // The no-forge-legs entry: no leg exists to name.
            lines.push(format!("{}.", escape_html(&health.reason)));
        } else {
            lines.push(format!(
                "Forge {} ({}) cannot poll: {}.",
                escape_html(&health.forge),
                escape_html(&health.instance),
                escape_html(&health.reason)
            ));
        }
    }
    if let Some(health) = review_classification.filter(|health| health.degraded()) {
        // The failure age rides the line: classification
        // health is retained across cycles that ran none, so
        // an old failure must not read as this minute's.
        let age = if health.at > 0 {
            format!(", {} old", duration_text(now.saturating_sub(health.at)))
        } else {
            String::new()
        };
        lines.push(format!(
            "Review classification failed{age}: {} (ruleset {})",
            escape_html(health.error.as_deref().unwrap_or_default()),
            escape_html(&health.ruleset_path)
        ));
    }
    if include_cycle_poll && let Some(poll) = poll {
        let reason = poll
            .latest
            .reason
            .as_deref()
            .map(|reason| format!(": {}", escape_html(reason)))
            .unwrap_or_default();
        match poll.latest.outcome {
            PollLatestOutcome::Failed => {
                lines.push(format!("Last forge poll failed{reason}."));
            }
            PollLatestOutcome::Skipped => {
                lines.push(format!("Last forge poll skipped{reason}."));
            }
            PollLatestOutcome::Succeeded => {}
        }
    }
    if let Some(degraded) = degraded {
        lines.push(format!(
            "Budget observer degraded. Usage is unverified: {}",
            escape_html(degraded)
        ));
    }
    if let Some(warning) = instance_warning {
        lines.push(format!(
            "Instance scan unavailable: {}",
            escape_html(warning)
        ));
    }
    if instance_stale {
        // Data is available, just last-good: never worded as
        // unavailable, and the rescan error stays in the
        // daemon log.
        lines.push(
            "Instance scan stale &mdash; showing the last good scan; the latest rescan failed (see the daemon log)."
                .to_string(),
        );
    }
    let age = now.saturating_sub(snapshot_at);
    if include_cycle_poll && cycle.in_progress {
        lines.push(format!(
            "Cycle in progress; snapshot is {} old. Decisions and controls record during the cycle and take effect from the next cycle or collect.",
            duration_text(age)
        ));
    } else if !cycle.in_progress
        && poll_interval_seconds > 0
        && age > poll_interval_seconds.saturating_mul(2)
    {
        lines.push(format!(
            "Snapshot is {} old (poll interval {}); the daemon may be stopped or stuck.",
            duration_text(age),
            duration_text(poll_interval_seconds)
        ));
    }
    if lines.is_empty() {
        return String::new();
    }
    let mut out = String::from("<section aria-label=\"Operator warnings\">\n");
    for line in lines {
        out.push_str(&format!("<p><mark>Warning</mark> {line}</p>\n"));
    }
    out.push_str("</section>\n");
    out
}

/// Insert the operator banner after the page's `<main ...>`
/// opening tag, so every HTML page carries it in the same
/// place. A page without a main tag gets the banner first.
fn with_operator_banner(html: String, banner: &str) -> String {
    if banner.is_empty() {
        return html;
    }
    if let Some(main) = html.find("<main")
        && let Some(end) = html[main..].find('>')
    {
        let at = main + end + 1;
        let mut out = String::with_capacity(html.len() + banner.len());
        out.push_str(&html[..at]);
        out.push_str(banner);
        out.push_str(&html[at..]);
        return out;
    }
    format!("{banner}{html}")
}

/// The shared page context every HTML surface and the
/// liveness stream judge from: one derivation of dashboard,
/// config, panel, warnings, banner, health and the present
/// set, so a fragment, a page and a stream event can never
/// disagree about the state they render.
struct PageContext {
    dashboard: DashboardSnapshot,
    config: Config,
    panel: BudgetPanel,
    queue_warnings: Vec<String>,
    banner: String,
    healthy: bool,
    present: Option<HashSet<String>>,
}

fn page_context(state: &StateDto, on_system_tab: bool) -> PageContext {
    let dashboard = dashboard_from_state(state);
    let config = config_from_view(&state.config_view);
    let panel = BudgetPanel::from_snapshots(
        &dashboard,
        &config,
        state.config_view.config_error.as_deref(),
    );
    let snapshot = &dashboard.snapshot;
    let mut queue_warnings: Vec<String> = Vec::new();
    if let Some(warning) = &state.config_view.watch_warning {
        queue_warnings.push(warning.clone());
    }
    if !state.config_view.incoming_poll {
        queue_warnings.push(
            "incoming queue poll is off (incoming_poll in config.yaml): OBS and GitHub queue items are not watched"
                .to_string(),
        );
    }
    queue_warnings.extend(snapshot.incoming_warnings.iter().cloned());
    // Never-polled and stale are banner facts, not a silent
    // empty queue: the poll stamp distinguishes them from
    // polled-empty. The kill switch and the off switch
    // already banner their own line, so neither repeats here.
    let now = now_unix();
    if state.config_view.incoming_poll && !config.kill_switch {
        if snapshot.incoming_last_poll_unix == 0 {
            queue_warnings.push(
                "incoming queue has never polled: OBS and GitHub queue items are not watched yet"
                    .to_string(),
            );
        } else if config.planner.poll_interval_seconds > 0
            && now.saturating_sub(snapshot.incoming_last_poll_unix)
                > config.planner.poll_interval_seconds.saturating_mul(2)
        {
            queue_warnings.push(format!(
                "incoming queue poll is stale: last polled {} ago across {} arm(s)",
                duration_text(now.saturating_sub(snapshot.incoming_last_poll_unix)),
                snapshot.incoming_arms_scanned
            ));
        }
    }
    let make_banner = |include_cycle_poll: bool| {
        operator_banner(
            config.kill_switch,
            state.config_view.config_error.as_deref(),
            panel.degraded.as_deref(),
            dashboard.coverage.as_ref(),
            &state.watch_health,
            dashboard.review_classification.as_ref(),
            dashboard.poll.as_ref(),
            &dashboard.cycle,
            snapshot.snapshot_at,
            config.planner.poll_interval_seconds,
            state.instances.warning.as_deref(),
            state.instances.stale,
            now,
            include_cycle_poll,
            &queue_warnings,
        )
    };
    let banner = make_banner(!on_system_tab);
    let healthy = make_banner(true).is_empty();
    let present = state
        .instances
        .present
        .as_ref()
        .map(|names| names.iter().cloned().collect::<HashSet<String>>());
    PageContext {
        dashboard,
        config,
        panel,
        queue_warnings,
        banner,
        healthy,
        present,
    }
}

/// The liveness stream's judgement of one state: the
/// needs-you count the event carries, and a fingerprint of
/// everything the needs-you fragment and the trust strip
/// render except waiting durations, which tick on their
/// own and must not swap the list every poll. The stream
/// sends an event only when the fingerprint moves; the
/// event itself carries the count alone, and the browser
/// re-fetches the server-rendered fragments.
pub fn liveness_payload(state: &StateDto) -> (usize, String) {
    let context = page_context(state, false);
    let present = effective_present(&context.panel, context.present.as_ref());
    let items = needs_you_items(&context.dashboard.snapshot, present, now_unix());
    // The incoming poll line renders the arms scanned,
    // the retained window and the never-polled state
    // beside the total: all of them fingerprint, or the
    // line goes stale until an unrelated change swaps
    // the fragment. Only its durations tick unfingerprinted.
    let snapshot = &context.dashboard.snapshot;
    let mut fingerprint = format!(
        "count={} healthy={} present_known={} incoming_total={} \
         incoming_retained={} incoming_arms={} incoming_polled={}\n{}",
        items.len(),
        context.healthy,
        present.is_some(),
        snapshot.incoming_total,
        snapshot.incoming.len(),
        snapshot.incoming_arms_scanned,
        snapshot.incoming_last_poll_unix != 0,
        trust_strip(&context.config),
    );
    for item in &items {
        // Every rendered field fingerprints, waiting_since
        // included: it renders the "since" timestamp and
        // starts the duration, so a stored-timestamp change
        // alone must swap the fragment. The stored value,
        // not the ticking duration, keeps polls quiet.
        fingerprint.push_str(&format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{:?}\n",
            item.identity,
            item.kind,
            item.ask,
            item.reference,
            item.instance,
            item.waiting_since,
            item.evidence,
            item.href,
            item.bulk,
        ));
    }
    (items.len(), fingerprint)
}

/// Route one HTML page request from the daemon state:
/// `GET /`, `/budget`, `/item`, `/activity`, `/scope`. An unknown path
/// is 404 whatever the method; a known path with the wrong
/// method is 405. `worker_log` is the item page's initial
/// worker-activity page, fetched from the daemon for updater
/// items.
pub fn route_html(
    request: &HttpRequest,
    state: &StateDto,
    worker_log: Option<&WorkerLogPageDto>,
    entry_view: Option<&EntryViewDto>,
    loopback_caller: bool,
) -> Response {
    let list_query = ListQuery::from_dashboard(&request.query);
    // The System tab's own section states cycle and poll, so
    // its banner omits those lines; health is still judged on
    // the full banner, or a failed poll would read Healthy
    // there. One builder, two inclusions — never two spellings
    // of the warning set.
    let on_system_tab = request.path == "/" && resolve_tab(&list_query).0 == "system";
    let PageContext {
        dashboard,
        config,
        panel,
        queue_warnings,
        banner,
        healthy,
        present,
    } = page_context(state, on_system_tab);
    let snapshot = &dashboard.snapshot;
    if !matches!(
        freshcrab::api::route_class(&request.path),
        Some(freshcrab::api::RouteClass::PageRead | freshcrab::api::RouteClass::LoopbackOnlyRead)
    ) || request.path == "/api/scope"
    {
        return Response::not_found_route(false);
    }
    if request.method != "GET" {
        return Response::method_not_allowed(false);
    }
    match request.path.as_str() {
        // htmx fragments: the same server-rendered markup
        // the dashboard inlines, alone. No script rides a
        // fragment; the islands loaded with the page bind
        // by delegation.
        "/fragments/needs-you" => Response::ok(
            "text/html; charset=utf-8",
            render_needs_you(
                snapshot,
                effective_present(&panel, present.as_ref()),
                now_unix(),
                healthy,
            ),
        ),
        "/fragments/trust-strip" => Response::ok("text/html; charset=utf-8", trust_strip(&config)),
        "/scope" => Response::ok(
            "text/html; charset=utf-8",
            with_operator_banner(
                include_str!("scope.html")
                    .replacen("/*__THEME__*/", freshcrab::api::theme::THEME_CSS, 1)
                    .replacen(
                        "<!--__PAGE_HEAD_META__-->",
                        &freshcrab::api::theme::page_head_meta(),
                        1,
                    ),
                &banner,
            ),
        ),
        "/" => Response::ok(
            "text/html; charset=utf-8",
            render_dashboard(
                snapshot,
                &panel,
                &config,
                &list_query,
                present.as_ref(),
                &dashboard.cycle,
                dashboard.poll.as_ref(),
                &dashboard.tool_metrics,
                &dashboard.efficiency_metrics,
                loopback_caller,
                &banner,
                healthy,
                dashboard.releaser_audit.as_ref(),
                &queue_warnings,
            ),
        ),
        "/budget" => Response::ok(
            "text/html; charset=utf-8",
            with_operator_banner(spend::render(&panel, &request.query), &banner),
        ),
        "/activity" => {
            let query = ActivityQuery::from_query(&request.query);
            Response::ok(
                "text/html; charset=utf-8",
                with_operator_banner(
                    match &state.activity {
                        Some(stats) => activity_page(snapshot, &query, stats, true),
                        None => {
                            let now = snapshot.snapshot_at;
                            let (from, to) = resolve_activity_range(&query, now);
                            let stats = activity_stats(snapshot, from, to, now, query.page);
                            activity_page(snapshot, &query, &stats, false)
                        }
                    },
                    &banner,
                ),
            )
        }
        "/item" => match item_from_query(snapshot, &request.query) {
            Ok(Some(item)) => {
                let entry_view = match &item {
                    Item::Updater(_) => entry_view,
                    Item::Reviewer(_) | Item::Incoming(_) => None,
                };
                Response::ok(
                    "text/html; charset=utf-8",
                    with_operator_banner(
                        render_item(
                            snapshot,
                            &config,
                            item,
                            entry_view,
                            worker_log,
                            loopback_caller,
                            effective_present(&panel, present.as_ref()),
                        ),
                        &banner,
                    ),
                )
            }
            Ok(None) => Response::not_found(false),
            Err(ItemLookupError::Ambiguous) => Response::ambiguous_item(false),
            Err(ItemLookupError::BadRequest) => Response::bad_request(false),
        },
        _ => Response::not_found_route(false),
    }
}

// Every page inlines the vendored token sheet
// (`freshcrab::api::theme::THEME_CSS`): no CDN stylesheet or
// webfont, so the dashboard renders identically offline and
// light/dark come from one token set.

fn page_start(title: &str) -> String {
    format!(
        r##"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
{theme_color}
<title>freshcrab {title}</title>
<meta name="htmx-config" content='{{"allowEval":false,"allowScriptTags":false,"includeIndicatorStyles":false,"selfRequestsOnly":true,"historyCacheSize":0,"responseHandling":[{{"code":"204","swap":false}},{{"code":"[23]..","swap":true}},{{"code":"[45]..","swap":false,"error":true}}]}}'>
<script src="{htmx}" integrity="{htmx_integrity}" defer></script>
<script src="{islands}" integrity="{islands_integrity}" defer></script>
<style>{theme}</style></head>
<body><header id="top"><nav aria-label="Site"><div>
{skip}<a href="/" aria-label="freshcrab dashboard"><strong translate="no">
<svg width="32" height="26" viewBox="0 0 48 38" aria-hidden="true" fill="currentColor">
<path d="M12 17C5 19 0 13 3 4l5 6 6-7c3 6 2 10-2 14Zm24 0c7 2 12-4 9-13l-5 6-6-7c-3 6-2 10 2 14Z"/>
<path d="M13 21 6 20l-4 4m12 2-7 1-3 5m15-3-6 3-1 4m23-15 7-1 4 4m-12 2 7 1 3 5m-15-3 6 3 1 4" stroke="currentColor" fill="none" stroke-width="3" stroke-linecap="round"/>
<rect x="10" y="13" width="28" height="19" rx="9"/><circle cx="19" cy="21" r="2" fill="var(--bg)"/><circle cx="29" cy="21" r="2" fill="var(--bg)"/>
</svg> freshcrab</strong></a>
</div></nav></header>
<main id="main" tabindex="-1">
"##,
        theme = freshcrab::api::theme::THEME_CSS,
        theme_color = freshcrab::api::theme::page_head_meta(),
        skip = freshcrab::api::theme::SKIP_LINK,
        htmx = htmx_asset_url(),
        islands = islands_asset_url(),
        htmx_integrity = asset_integrity(HTMX_JS),
        islands_integrity = asset_integrity(ISLANDS_JS)
    )
}

const PAGE_END: &str = "</main><footer><a href=\"#top\">Back to Top ↑</a></footer></body></html>\n";
/// The present-instance set a surface may judge orphaned
/// records against: an unreadable config makes the scan
/// partial (hosts known only via config are missing), so it
/// reads as unknown everywhere — home, item next-link, and
/// the orphaned section alike.
fn effective_present<'a>(
    panel: &BudgetPanel,
    present: Option<&'a HashSet<String>>,
) -> Option<&'a HashSet<String>> {
    if panel.config_warning.is_some() {
        None
    } else {
        present
    }
}

/// Whether the query carries a queue filter. A filter-only
/// URL is a pre-overhaul queue link: it lands on the Queue
/// with its filter applied, never on the home ignoring it.
fn has_queue_filters(query: &ListQuery) -> bool {
    query.queue.is_some()
        || query.state.is_some()
        || query.instance.is_some()
        || query.kind.is_some()
        || query.text.is_some()
        || query.needs_human
        || query.in_progress
        || query.day.is_some()
        || query.activity.is_some()
        || query.page > 1
}

/// Resolve a requested tab id into the four-tab layout plus
/// an optional Queue/System section. Legacy nine-tab ids
/// land on the same section inside its new tab; no tab (or
/// an unknown one, already filtered by the query parser)
/// is the Needs-you home, unless queue filters ride along.
fn resolve_tab(query: &ListQuery) -> (&'static str, Option<&'static str>) {
    match query.tab {
        // An explicit tab always wins over the filter
        // fallback below: tab links preserve filters and
        // pagination, so Needs you clicked from a filtered
        // Queue URL still lands on Needs you.
        Some("needs-you") => ("needs-you", None),
        Some("queue") => ("queue", None),
        Some("activity" | "budget") => ("activity", None),
        Some("system") => ("system", None),
        Some("cycle") => ("system", Some("cycle")),
        Some("releaser") => ("system", Some("releaser")),
        Some("hygiene") => ("queue", Some("hygiene")),
        Some("held") => ("queue", Some("held")),
        Some("escalated") => ("queue", Some("escalated")),
        Some("in-progress") => ("queue", Some("in-progress")),
        Some("parked") => ("queue", Some("parked")),
        Some("orphaned") => ("queue", Some("orphaned")),
        _ if has_queue_filters(query) => ("queue", None),
        _ => ("needs-you", None),
    }
}

/// The one status line every dashboard tab carries:
/// healthy or needing attention, watching or cycling, the
/// last poll, and the month budget used. Warnings detail
/// themselves in the banner below it, only when unhealthy.
fn status_line(
    healthy: bool,
    cycle: &CycleStatus,
    poll: Option<&PollState>,
    panel: &BudgetPanel,
) -> String {
    // `healthy` is judged on the full operator banner (see
    // `route_html`), never on the lines this tab happens to
    // display: the System tab omits the cycle/poll lines and
    // must not read Healthy over a failed poll.
    let health = if healthy {
        "Healthy"
    } else {
        "Needs attention"
    };
    let watching = if cycle.in_progress {
        "cycle running"
    } else {
        "watching"
    };
    // No recorded poll is stated as such; the snapshot stamp
    // is not a poll time and never labels as one.
    let last_poll = match poll {
        Some(poll) if poll.latest.at > 0 => {
            format!("last poll {}", utc_time(&poll.latest.at.to_string()))
        }
        _ => "no poll recorded".to_string(),
    };
    let spent = panel.snapshot.spent_month.0;
    let budget = match panel.snapshot.month_caps.0 {
        Some(cap) if cap > 0 && panel.degraded.is_none() => {
            format!("budget {}%", spent.saturating_mul(100) / cap)
        }
        _ => format!("budget {} tokens", grouped_tokens(spent)),
    };
    format!(
        "<p id=\"status-line\"><strong>{health}</strong> · {watching} · {last_poll} · {budget}</p>\n"
    )
}

/// Presets replace status filters but keep the rest of the
/// search. The Needs-you preset is the home set itself —
/// same aggregation, same count, linking home — never the
/// narrower queue-row human filter under the home's name;
/// that filter keeps its own predicate name in the form.
fn status_summary(rows: &[QueueRow], needs_you_count: usize, query: &ListQuery) -> String {
    let mut out = String::from("<nav id=\"summary\" aria-label=\"Filter by status\"><ol>");
    for (tone, label, state, icon) in [
        (
            "all",
            "All Updates",
            None,
            "M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5",
        ),
        (
            "human",
            "Needs you",
            None,
            "M5 21v-2a7 6 0 0 1 14 0v2M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0",
        ),
        (
            "blocked",
            "Blocked",
            Some("blocked"),
            "M8 3h8l5 5v8l-5 5H8l-5-5V8zM8 12h8",
        ),
        (
            "progress",
            "Has Lock",
            None,
            "M12 3a9 9 0 1 1-9 9M4 8l.1-.2M7 4.5l.2-.1",
        ),
        (
            "pending",
            "Pending",
            Some("pending"),
            "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0M12 7v5l3 2",
        ),
    ] {
        let preset = ListQuery {
            needs_human: false,
            in_progress: tone == "progress",
            state: state.map(String::from),
            ..query.clone()
        };
        let (count, url, current) = if tone == "human" {
            (needs_you_count, "/?tab=needs-you".to_string(), "")
        } else {
            (
                // Dedupe within the preset's filtered set,
                // like the queue view: one reference counts
                // once, under the row the preset matched.
                dedupe_rows_by_reference(
                    rows.iter()
                        .filter(|row| matches_status(row, &preset))
                        .cloned()
                        .collect(),
                )
                .len(),
                format!("/{}&amp;tab=queue", escape_html(&preset.to_query_string(1))),
                if preset == *query {
                    " aria-current=\"true\""
                } else {
                    ""
                },
            )
        };
        out.push_str(&format!(
            r#"<li><a href="{url}"{current}><span><svg width="20" height="20" aria-hidden="true" viewBox="0 0 24 24" stroke="currentColor" fill="none" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="{icon}"/></svg> {label}</span> <strong>{count}</strong></a></li>"#
        ));
    }
    out.push_str("</ol></nav>");
    out
}

/// The selected dashboard view. `present` is the set of
/// instance names still configured (for the orphaned section);
/// None when the instance scan failed, in which case the
/// orphaned section says so instead of guessing. The section
/// also says so when the config did not load (`panel` carries
/// the warning): the present set is partial then — hosts known
/// only via config are missing — and a wrong section is worse
/// than none, the same suppression the status view applies.
#[allow(clippy::too_many_arguments)]
pub fn render_dashboard(
    snapshot: &QueueSnapshot,
    panel: &BudgetPanel,
    config: &Config,
    query: &ListQuery,
    present: Option<&HashSet<String>>,
    cycle: &CycleStatus,
    poll: Option<&PollState>,
    tool_metrics: &ToolMetricsDto,
    efficiency_metrics: &EfficiencyMetricsDto,
    loopback_caller: bool,
    banner: &str,
    healthy: bool,
    releaser_audit: Option<&ReleaserAuditDto>,
    queue_warnings: &[String],
) -> String {
    let (tab, section) = resolve_tab(query);
    let present = effective_present(panel, present);
    let mut out = page_start(tab);
    out.push_str("<h1>freshcrab</h1><nav aria-label=\"Dashboard\"><ol>");
    let filters = escape_html(&query.to_query_string(query.page.max(1)));
    for &(id, label) in DASHBOARD_TABS {
        let href = format!("/{filters}&amp;tab={id}");
        if id == tab {
            out.push_str(&format!(
                "<li><a href=\"{href}\" aria-current=\"page\"><strong>{}</strong></a></li>",
                escape_html(label)
            ));
        } else {
            out.push_str(&format!(
                "<li><a href=\"{href}\">{}</a></li>",
                escape_html(label)
            ));
        }
    }
    out.push_str("</ol></nav>");
    out.push_str(&status_line(healthy, cycle, poll, panel));
    out.push_str(banner);
    out.push_str(&trust_strip(config));
    // The liveness island connects only where this marker
    // stands; the status line announces count changes to
    // assistive tech without re-reading the swapped list.
    out.push_str(
        "<p class=\"visually-hidden\" role=\"status\" data-liveness data-liveness-status></p>\n",
    );
    if tab == "needs-you" {
        out.push_str(
            "<section id=\"needs-you\" data-hx-get=\"/fragments/needs-you\" \
             data-hx-trigger=\"liveness from:body\" data-hx-swap=\"innerHTML\">",
        );
    } else if tab == "queue" && section.is_none() {
        out.push_str(&format!(
            "<section id=\"queue\" aria-label=\"Queue\" data-page-size=\"{PAGE_SIZE}\">"
        ));
    } else {
        out.push_str(&format!("<section id=\"{tab}\">"));
    }
    match (tab, section) {
        ("activity", _) => {
            out.push_str("<h2>Activity &amp; budget</h2><p><a href=\"/activity\">Activity detail</a> · <a href=\"/budget\">Package spend</a></p>\n");
            out.push_str(&render_budget_panel(panel));
        }
        ("system", _) => {
            out.push_str("<h2>System</h2>\n");
            out.push_str(&system_section_nav(section));
            if loopback_caller {
                out.push_str("<p><a href=\"/scope\">Updater scope</a></p>\n");
            }
            out.push_str(&render_cycle(
                cycle,
                poll,
                panel,
                tool_metrics,
                efficiency_metrics,
            ));
            out.push_str(&render_roles_section(
                config,
                releaser_audit,
                loopback_caller,
            ));
        }
        ("queue", Some(section)) => {
            out.push_str(&queue_section_nav(section));
            match section {
                "held" => out.push_str(&render_held_section(snapshot)),
                "escalated" => out.push_str(&render_escalated_section(snapshot)),
                "in-progress" => out.push_str(&render_in_progress_at(snapshot, now_unix())),
                "parked" => out.push_str(&render_parked_section(snapshot)),
                "hygiene" => out.push_str(&render_hygiene_section(snapshot, config, now_unix())),
                _ => out.push_str(&render_orphaned_section(snapshot, present)),
            }
        }
        ("queue", None) => {
            out.push_str(&queue_section_nav("all"));
            render_queue(
                &mut out,
                snapshot,
                config,
                query,
                loopback_caller,
                present,
                queue_warnings,
            );
        }
        _ => out.push_str(&render_needs_you(snapshot, present, now_unix(), healthy)),
    }
    out.push_str("</section>");
    out.push_str(include_str!("dashboard.html"));
    out.push_str(PAGE_END);
    out
}

/// The updater role state from the operating gate the
/// config view resolved daemon-side: the most restrictive
/// mode holding, in the gate's own precedence.
fn updater_state(config: &Config) -> &'static str {
    if config.kill_switch {
        "paused (kill switch)"
    } else if config.dry_run {
        "dry-run (would-do, no live writes)"
    } else if config.report_only {
        "report-only (watcher runs, dispatcher does not)"
    } else if config.testing {
        "testing (filings held for human review)"
    } else {
        "live (files updates)"
    }
}

/// The accept/follow-up stages effective testing
/// suppresses under this config, judged by the same gate
/// resolution and stage-readiness predicate the pipeline
/// suppresses with (`pipeline::gate`): comment and
/// request-changes writes still run in testing, a
/// misordered stage errors instead of suppressing, and
/// kill/dry-run/report-only outrank testing so it has no
/// effect to name beside their holds.
fn testing_suppressed_stages(config: &Config) -> Vec<&'static str> {
    let effective = freshcrab::live_gate::MayAct::resolve(
        config,
        &freshcrab::dry_run::DryRun::new(config.dry_run),
        config.testing,
    )
    .effective_testing();
    if !effective {
        return Vec::new();
    }
    [ReviewStage::Accept, ReviewStage::FollowUp]
        .into_iter()
        .filter(|stage| matches!(review_stage_ready(config, *stage), Ok(true)))
        .map(|stage| stage.name())
        .collect()
}

/// The maintainer role state from the review stages as
/// effectively loaded. No stage on is off, named as such;
/// the kill switch pauses every stage. A later stage on
/// while an earlier one is off is misordered — the stage
/// refuses, never acts — and report-only suppresses every
/// reviewer write, so neither reads as a plain stage-on.
/// Dry-run binds the stages too: with stages ordered and
/// report-only off, reviewer actions are recorded as
/// planned instead of posted, and the state says so; beside
/// a misorder or report-only it is still named.
fn maintainer_state(config: &Config) -> String {
    if config.kill_switch {
        return "paused (kill switch)".to_string();
    }
    let stages = [
        (config.review_comment_stage, "comment"),
        (config.review_request_changes_stage, "request-changes"),
        (config.review_accept_stage, "accept"),
        (config.review_follow_up_stage, "follow-up"),
    ];
    let enabled: Vec<String> = stages
        .iter()
        .filter(|(on, _)| *on)
        .map(|(_, name)| format!("{name} stage on"))
        .collect();
    if enabled.is_empty() {
        return "off (no review stage enabled)".to_string();
    }
    // The first enabled stage whose earlier stage is off,
    // naming that earlier stage like the stage gate does.
    let misordered = stages.iter().enumerate().find_map(|(index, (on, name))| {
        if !on {
            return None;
        }
        stages[..index]
            .iter()
            .find(|(earlier_on, _)| !earlier_on)
            .map(|(_, earlier)| (*name, *earlier))
    });
    let state = match (misordered, config.report_only) {
        (Some((stage, earlier)), true) => format!(
            "misordered stages ({stage} stage on but {earlier} stage off; \
             stages start in order comment, request-changes, accept, \
             follow-up); report-only also suppresses reviewer writes"
        ),
        (Some((stage, earlier)), false) => format!(
            "misordered stages ({stage} stage on but {earlier} stage off; \
             stages start in order comment, request-changes, accept, follow-up)"
        ),
        (None, true) => format!(
            "report-only ({}; reviewer writes suppressed)",
            enabled.join(", ")
        ),
        (None, false) => enabled.join(", "),
    };
    let state = if !config.dry_run {
        state
    } else if misordered.is_none() && !config.report_only {
        format!("{state}; dry-run records reviewer actions as planned, not posted")
    } else {
        format!("{state}; dry-run also on")
    };
    let suppressed = testing_suppressed_stages(config);
    if suppressed.is_empty() {
        state
    } else {
        format!(
            "{state}; testing suppresses {} stage{}",
            suppressed.join(" and "),
            if suppressed.len() > 1 { "s" } else { "" }
        )
    }
}

/// The gate capping a live releaser, in the precedence
/// `execution_wording` names: kill switch refuses; global
/// dry-run, report-only, and testing cap at dry-run. None
/// when no cap holds. The strip reads holding off this, so
/// a capped live releaser never reads as acting live.
fn releaser_cap(config: &Config) -> Option<&'static str> {
    if config.kill_switch {
        Some("kill switch")
    } else if config.dry_run {
        Some("dry-run")
    } else if config.report_only {
        Some("report-only")
    } else if config.testing {
        Some("testing")
    } else {
        None
    }
}

/// Why hygiene enforcement is held under this config,
/// naming the holding cause, or `None` when due findings
/// enforce: the daemon's one enforcement predicate (the
/// operating gate and the mutations trust together), so
/// the hygiene section and the trust strip can never read
/// live while either leg holds deletions.
fn cleanup_enforcement_holding(config: &Config) -> Option<String> {
    freshcrab::live_gate::MayAct::resolve(
        config,
        &freshcrab::dry_run::DryRun::new(config.dry_run),
        config.testing,
    )
    .cleanup_enforcement_holding()
}

/// The trust posture strip on every tab: each surface's
/// trust mode from the per-surface trust config, with a
/// holding marker on every surface that is not acting
/// autonomously. The operating gate holds a surface too:
/// testing, dry-run, report-only, a paused stage, or the
/// kill switch mark updater/review holding even when the
/// trust mode reads agent, and a capped live releaser
/// names its cap, so the strip never claims a surface
/// acts while its gate holds it. The releaser trust mode
/// mirrors the releaser mode, so the strip reads the
/// effective pair together.
fn trust_strip(config: &Config) -> String {
    let trust = config.trust;
    let updater_holding =
        trust.updater != TrustMode::Agent || updater_state(config) != "live (files updates)";
    let maintainer = maintainer_state(config);
    let review_holding = trust.review != TrustMode::Agent
        || config.kill_switch
        || config.dry_run
        || config.report_only
        || !testing_suppressed_stages(config).is_empty()
        || maintainer.starts_with("off")
        || maintainer.starts_with("misordered");
    let releaser_trust = TrustMode::from_releaser(config.releaser_mode);
    let cap = releaser_cap(config);
    // Live with no operating-gate cap still executes
    // nothing on config alone: each decision needs its
    // explicit per-invocation --live, so the strip names
    // that cap and marks the leg holding like every other
    // capped surface.
    let releaser_label = match (config.releaser_mode.label(), cap) {
        ("live", Some(cap)) => format!("{} (live, capped: {cap})", releaser_trust.label()),
        ("live", None) => format!(
            "{} (live, --live required per invocation)",
            releaser_trust.label()
        ),
        (label, _) => format!("{} ({label})", releaser_trust.label()),
    };
    let mutations_holding = cleanup_enforcement_holding(config);
    let mutations_label = match &mutations_holding {
        Some(cause) => format!("{} (held: {cause})", trust.mutations.label()),
        None => trust.mutations.label().to_string(),
    };
    let surfaces: [(&str, String, bool); 8] = [
        (
            "updater",
            format!("{} ({})", trust.updater.label(), updater_state(config)),
            updater_holding,
        ),
        (
            "review",
            format!("{} ({maintainer})", trust.review.label()),
            review_holding,
        ),
        (
            "incoming",
            trust.incoming.label().to_string(),
            trust.incoming != TrustMode::Agent,
        ),
        (
            "decide",
            trust.decide.label().to_string(),
            trust.decide != TrustMode::Agent,
        ),
        (
            "notify",
            trust.notify.label().to_string(),
            trust.notify != TrustMode::Agent,
        ),
        (
            "unknown",
            trust.unknown.label().to_string(),
            trust.unknown != TrustMode::Agent,
        ),
        ("mutations", mutations_label, mutations_holding.is_some()),
        (
            "releaser",
            releaser_label,
            // Live uncapped still holds on the
            // per-invocation --live cap named in the label.
            true,
        ),
    ];
    let mut out = String::from(
        "<p id=\"trust-strip\" data-hx-get=\"/fragments/trust-strip\" \
         data-hx-trigger=\"liveness from:body\" data-hx-swap=\"outerHTML\">Trust:",
    );
    for (index, (name, label, holding)) in surfaces.iter().enumerate() {
        if index > 0 {
            out.push_str(" ·");
        }
        out.push_str(&format!(
            " {name} <strong>{label}</strong>{}",
            if *holding {
                " <mark>holding</mark>"
            } else {
                ""
            }
        ));
    }
    out.push_str(" (<a href=\"/?tab=system\">System</a>)</p>\n");
    out
}

/// The Queue tab's section nav: the full queue plus the
/// held/escalated/parked/orphaned/in-progress/hygiene sections,
/// reached by their legacy tab ids so old links and the
/// section URLs stay the same.
fn queue_section_nav(active: &str) -> String {
    let mut out = String::from("<nav aria-label=\"Queue sections\"><ol>");
    for (id, label) in [
        ("all", "All queue"),
        ("held", "Held"),
        ("escalated", "Escalated"),
        ("parked", "Parked"),
        ("orphaned", "Orphaned"),
        ("in-progress", "In progress"),
        ("hygiene", "Hygiene"),
    ] {
        let href = if id == "all" {
            "/?tab=queue".to_string()
        } else {
            format!("/?tab={id}")
        };
        if id == active {
            out.push_str(&format!(
                "<li><a href=\"{href}\" aria-current=\"true\"><strong>{label}</strong></a></li>"
            ));
        } else {
            out.push_str(&format!(
                "<li><a href=\"{href}\">{}</a></li>",
                escape_html(label)
            ));
        }
    }
    out.push_str("</ol></nav>\n");
    out
}

/// The System tab's section nav: cycle, trust/roles, and
/// the releaser decision surface are sections of one tab,
/// reached by their section ids, so the four-tab layout
/// carries them without a tab per surface.
fn system_section_nav(active: Option<&str>) -> String {
    let mut out = String::from("<nav aria-label=\"System sections\"><ol>");
    for (id, label, href) in [
        ("cycle", "Cycle", "/?tab=cycle"),
        ("roles", "Trust & roles", "/?tab=system"),
        ("releaser", "Releaser decisions", "/?tab=releaser"),
    ] {
        let current = match (active, id) {
            (Some(section), _) if section == id => true,
            (None, "roles") => true,
            _ => false,
        };
        if current {
            out.push_str(&format!(
                "<li><a href=\"{href}\" aria-current=\"true\"><strong>{}</strong></a></li>",
                escape_html(label)
            ));
        } else {
            out.push_str(&format!(
                "<li><a href=\"{href}\">{}</a></li>",
                escape_html(label)
            ));
        }
    }
    out.push_str("</ol></nav>\n");
    out
}

/// The Queue tab's hygiene section: what the sweep checks,
/// when it last ran, every finding still qualifying with
/// its per-package state, and the finding-to-fix flow.
/// A finding inside its grace period is the needs-you
/// window (fix it or object before enforcement); a due
/// finding is the auto-fix queue (delete the package or
/// remove the repository at the next sweep, when
/// enforcement is live and the notification was delivered);
/// a held finding — an obsolete repository whose target
/// project 404'd ambiguously — is notified but never
/// enforced, however old it gets, so it never reads due.
/// Qualified entries whose notification was not recorded
/// stand outside the findings and are named with their
/// count and cause, so an empty list never reads clean
/// over them. A finding the recheck no longer qualifies
/// is absent: absence after a sweep is the cleared state.
/// No sweep yet is unknown, never clean, and a failed
/// sweep's backoff is stated beside the findings it froze.
fn render_hygiene_section(snapshot: &QueueSnapshot, config: &Config, now: u64) -> String {
    let hygiene = &snapshot.hygiene;
    let grace = freshcrab::cleanup::CLEANUP_GRACE_SECS;
    let held = hygiene
        .findings
        .iter()
        .filter(|finding| finding.held_never_enforce)
        .count();
    let due = hygiene
        .findings
        .iter()
        .filter(|finding| {
            !finding.held_never_enforce && now.saturating_sub(finding.first_seen_unix) >= grace
        })
        .count();
    let in_grace = hygiene.findings.len() - due - held;
    let unrecorded = hygiene.unrecorded_total();
    let mut out = format!("<h2>Hygiene ({})</h2>\n", hygiene.findings.len());
    out.push_str(
        "<p>Checks: obsolete repositories in the maintained devel and home \
         projects, and packages long-broken in every repository that counts \
         and never integrated. The sweep itself only reads; enforcement is \
         the one write, and it is gated below.</p>\n",
    );
    match hygiene.last_run_unix {
        Some(at) => out.push_str(&format!(
            "<p>Last sweep {} ago ({}).</p>\n",
            duration_text(now.saturating_sub(at)),
            format_cycle_time(&at.to_string())
        )),
        None => out.push_str(
            "<p><mark>Warning</mark> No hygiene sweep has run yet — hygiene \
             state is unknown, not clean.</p>\n",
        ),
    }
    if hygiene.failure_count > 0 {
        let retry = match hygiene.retry_after_unix {
            Some(at) if at > now => format!("; retry after {}", format_cycle_time(&at.to_string())),
            _ => String::new(),
        };
        out.push_str(&format!(
            "<p><mark>Warning</mark> The sweep is failing: {} consecutive \
             failure(s){retry}. Findings below are as of the last completed \
             sweep.</p>\n",
            hygiene.failure_count
        ));
    }
    if unrecorded > 0 {
        let mut causes: Vec<String> = Vec::new();
        if hygiene.unrecorded_notifier_disabled > 0 {
            causes.push(format!(
                "{} with the notifier disabled (no webhook configured)",
                hygiene.unrecorded_notifier_disabled
            ));
        }
        if hygiene.unrecorded_notify_suppressed > 0 {
            causes.push(format!(
                "{} suppressed by notify trust human",
                hygiene.unrecorded_notify_suppressed
            ));
        }
        if hygiene.unrecorded_duplicate > 0 {
            causes.push(format!(
                "{} duplicate notice(s)",
                hygiene.unrecorded_duplicate
            ));
        }
        let remedy = match (
            hygiene.unrecorded_notifier_disabled > 0 || hygiene.unrecorded_notify_suppressed > 0,
            hygiene.unrecorded_duplicate > 0,
        ) {
            (true, true) => {
                "Fix the notification path for the disabled/suppressed \
                 cause(s) and the next sweep records them; duplicate \
                 notice(s) are transient and the next sweep re-notifies \
                 and records them with no path fix needed."
            }
            (true, false) => "Fix the notification path and the next sweep records them.",
            (false, true) => {
                "Duplicate notice(s) are transient: the next sweep \
                 re-notifies and records them, no path fix needed."
            }
            (false, false) => unreachable!("unrecorded > 0 names a cause"),
        };
        out.push_str(&format!(
            "<p><mark>Warning</mark> {} qualified finding(s) at the last \
             completed sweep were not recorded — {} — so they never entered \
             grace and are not listed below. This is not an all-clear. \
             {remedy}</p>\n",
            unrecorded,
            causes.join(", ")
        ));
    }
    out.push_str(&format!(
        "<p>Flow: a finding is notified, then holds for a {}-day grace \
         period — that window needs you: fix the package or object before \
         it ends. A finding still qualifying after grace is due and \
         auto-fixed at the next sweep (package deleted, repository \
         removed) when enforcement is live and its notification was \
         delivered; a failed enforcement keeps the finding for retry. \
         An obsolete repository whose target project is not found or not \
         visible to these credentials is ambiguous: it is notified and \
         held, never auto-fixed, however long it stands. Each sweep \
         rechecks every finding: one that no longer qualifies clears and \
         leaves this list, and changed evidence re-qualifies with a fresh \
         notice and grace period.</p>\n",
        freshcrab::cleanup::CLEANUP_GRACE_DAYS
    ));
    let enforcement = match cleanup_enforcement_holding(config) {
        Some(cause) => format!("held ({cause})"),
        None => "live (due findings are enforced at the next sweep)".to_string(),
    };
    out.push_str(&format!(
        "<p>Enforcement: {enforcement}. {} finding(s) in grace (needs you), \
         {} due (auto-fix queued), {} held (never auto-fixed), \
         {} qualified but unrecorded.</p>\n",
        in_grace, due, held, unrecorded
    ));
    if hygiene.findings.is_empty() {
        if unrecorded > 0 {
            out.push_str(
                "<p>No findings recorded. Qualified findings stand unrecorded \
                 above, so this is not an all-clear.</p>\n",
            );
        } else if hygiene.last_run_unix.is_some() && hygiene.failure_count == 0 {
            out.push_str("<p>No findings. The last sweep found nothing still qualifying.</p>\n");
        } else {
            out.push_str(
                "<p>No findings recorded. Without a completed sweep this is \
                 not an all-clear.</p>\n",
            );
        }
        return out;
    }
    out.push_str("<ol>\n");
    for finding in &hygiene.findings {
        let state = if finding.held_never_enforce {
            "held — ambiguous target, never auto-fixed; needs you to resolve it".to_string()
        } else if now.saturating_sub(finding.first_seen_unix) >= grace {
            "due — auto-fix queued for the next sweep".to_string()
        } else {
            match finding.first_seen_unix.checked_add(grace) {
                Some(deadline) => format!(
                    "in grace until {} — needs you before then",
                    format_cycle_time(&deadline.to_string())
                ),
                None => {
                    "in grace — first-seen time out of range, no deadline can be shown; needs you"
                        .to_string()
                }
            }
        };
        let reason = if finding.reason.trim().is_empty() {
            "no reason recorded".to_string()
        } else {
            escape_html(finding.reason.trim())
        };
        out.push_str(&format!(
            "<li data-hygiene-finding><strong>{} {}/{}</strong> — {state}<br>\
             <small>first seen {} ({} ago)</small><br>{reason}</li>\n",
            escape_html(&finding.kind),
            escape_html(&finding.project),
            escape_html(&finding.name),
            format_cycle_time(&finding.first_seen_unix.to_string()),
            duration_text(now.saturating_sub(finding.first_seen_unix)),
        ));
    }
    out.push_str("</ol>\n");
    out
}

/// The System tab's trust/roles section (legacy tab id
/// `releaser` lands here): updater, maintainer, and
/// releaser each with
/// their current state, the releaser audit decision list
/// as published, and — loopback caller only — the
/// releaser mode switch form. Decisions are typed and
/// gate-bound; the tab offers no decision action, only
/// the mode switch the daemon's loopback-only endpoint
/// audits. An audit trail the daemon did not serve, could
/// not read, or has not recorded into each read as what
/// they are — never as one another.
fn render_roles_section(
    config: &Config,
    audit: Option<&ReleaserAuditDto>,
    loopback_caller: bool,
) -> String {
    let mode = config.releaser_mode;
    let execution = freshcrab::releaser::execution_wording(mode);
    let mut out = format!(
        "<h2>Trust &amp; roles</h2>\n<dl><dt>updater</dt><dd>{}</dd>\
         <dt>maintainer</dt><dd>{}</dd>\
         <dt>releaser</dt><dd>{} — {execution}; decisions accept, decline, \
         supersede, rebuild, stage, unstage, accept-staging, exclude, \
         unexclude, register-staging (typed, gate-bound, audited)</dd></dl>\n",
        updater_state(config),
        maintainer_state(config),
        mode.label(),
    );
    let trust = config.trust;
    out.push_str(&format!(
        "<h3>Trust modes</h3>\n<dl>\
         <dt>updater</dt><dd>{}</dd><dt>review</dt><dd>{}</dd>\
         <dt>releaser</dt><dd>{}</dd><dt>incoming</dt><dd>{}</dd>\
         <dt>decide</dt><dd>{}</dd><dt>notify</dt><dd>{}</dd>\
         <dt>unknown</dt><dd>{}</dd><dt>mutations</dt><dd>{}</dd></dl>\
         <p>agent acts autonomously; audit prepares the exact act and waits \
         for a human click; human escalates and acts on nothing.</p>\n",
        trust.updater.label(),
        trust.review.label(),
        TrustMode::from_releaser(config.releaser_mode).label(),
        trust.incoming.label(),
        trust.decide.label(),
        trust.notify.label(),
        trust.unknown.label(),
        trust.mutations.label(),
    ));
    out.push_str(&render_releaser_decision_surface(config));
    out.push_str(&releaser_mode_switch_html(mode, loopback_caller));
    out.push_str("<h3>Audit</h3>\n");
    let Some(audit) = audit else {
        out.push_str("<p>Audit trail not served by this daemon.</p>\n");
        return out;
    };
    if let Some(error) = &audit.error {
        out.push_str(&format!(
            "<p>Audit trail unreadable: {}.</p>\n",
            escape_html(error)
        ));
        return out;
    }
    if audit.records.is_empty() {
        out.push_str("<p>No decisions recorded.</p>\n");
        return out;
    }
    if audit.records.len() < audit.total {
        out.push_str(&format!(
            "<p>Showing the latest {} of {} recorded decision(s), newest first.</p>\n",
            audit.records.len(),
            audit.total
        ));
    } else {
        out.push_str(&format!(
            "<p>{} recorded decision(s), newest first.</p>\n",
            audit.total
        ));
    }
    let (mut executed, mut would_do, mut refused) = (0usize, 0usize, 0usize);
    for record in &audit.records {
        match record.outcome {
            freshcrab::releaser::DecisionOutcome::Executed { .. } => executed += 1,
            freshcrab::releaser::DecisionOutcome::WouldDo { .. } => would_do += 1,
            freshcrab::releaser::DecisionOutcome::Refused { .. } => refused += 1,
        }
    }
    out.push_str(&format!(
        "<p>Shown outcomes: {executed} executed, {would_do} would-do, \
         {refused} refused.</p>\n"
    ));
    out.push_str("<ol>\n");
    for record in audit.records.iter().rev() {
        let decision = match &record.decision {
            freshcrab::releaser::ReleaserDecision::Accept { request } => {
                format!("accept request {}", escape_html(request))
            }
            freshcrab::releaser::ReleaserDecision::Decline { request, reason } => format!(
                "decline request {}: {}",
                escape_html(request),
                escape_html(reason.trim())
            ),
            freshcrab::releaser::ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => format!(
                "supersede request {} with {}",
                escape_html(request),
                escape_html(superseded_by)
            ),
            freshcrab::releaser::ReleaserDecision::Rebuild {
                project,
                package,
                repository,
                arch,
            } => format!(
                "rebuild {} in {} ({}/{})",
                escape_html(package),
                escape_html(project),
                escape_html(repository),
                escape_html(arch)
            ),
            freshcrab::releaser::ReleaserDecision::Stage {
                workflow_project,
                staging,
                request,
            } => format!(
                "stage request {} into {} of {}",
                escape_html(request),
                escape_html(staging),
                escape_html(workflow_project)
            ),
            freshcrab::releaser::ReleaserDecision::Unstage {
                workflow_project,
                staging,
                request,
            } => format!(
                "unstage request {} from {} of {}",
                escape_html(request),
                escape_html(staging),
                escape_html(workflow_project)
            ),
            freshcrab::releaser::ReleaserDecision::AcceptStaging {
                workflow_project,
                staging,
            } => format!(
                "accept staging {} into {}",
                escape_html(staging),
                escape_html(workflow_project)
            ),
            freshcrab::releaser::ReleaserDecision::Exclude {
                workflow_project,
                request,
                reason,
            } => format!(
                "exclude request {} from {}: {}",
                escape_html(request),
                escape_html(workflow_project),
                escape_html(reason.trim())
            ),
            freshcrab::releaser::ReleaserDecision::Unexclude {
                workflow_project,
                request,
            } => format!(
                "unexclude request {} in {}",
                escape_html(request),
                escape_html(workflow_project)
            ),
            freshcrab::releaser::ReleaserDecision::RegisterStaging {
                workflow_project,
                staging,
            } => format!(
                "register {} as staging of {}",
                escape_html(staging),
                escape_html(workflow_project)
            ),
        };
        let gates = record
            .gates
            .iter()
            .map(|gate| {
                format!(
                    "{}: {} ({})",
                    escape_html(&gate.gate),
                    gate.verdict.label(),
                    escape_html(gate.detail.trim())
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        let outcome = match &record.outcome {
            freshcrab::releaser::DecisionOutcome::WouldDo { line } => escape_html(line),
            freshcrab::releaser::DecisionOutcome::Executed { line } => escape_html(line),
            freshcrab::releaser::DecisionOutcome::Refused { reason } => {
                format!("refused: {}", escape_html(reason))
            }
        };
        out.push_str(&format!(
            "<li>{} · {} · mode {}<br>Gates: {}<br>Outcome: {}</li>\n",
            utc_time(&record.recorded_at.to_string()),
            decision,
            record.mode.label(),
            gates,
            outcome,
        ));
    }
    out.push_str("</ol>\n");
    out
}

/// The releaser decision surface: accept, decline,
/// supersede, rebuild, and the staging-workflow decisions
/// as typed, gate-bound decisions,
/// rendered audit/read-only. This page records no decision
/// and writes nothing to a forge; accept and decline are
/// human-only decisions, taken by the operator through the
/// typed decision path and judged by their required gates
/// under the configured mode. A submit target the gates
/// cannot judge refuses UNJUDGED, stated here rather than
/// smoothed over, and no external staging normalisation is
/// assumed: the gates judge the request as served.
fn render_releaser_decision_surface(config: &Config) -> String {
    let mode = config.releaser_mode;
    let cap = releaser_cap(config);
    let effective = match (mode.label(), cap) {
        ("live", Some(cap)) => format!("live, capped by {cap}"),
        (label, _) => label.to_string(),
    };
    format!(
        "<h3>Releaser decisions</h3>\n\
         <p>Staging decisions, audit/read-only on this page: no decision \
         form here and no forge write from here. Accept and decline are \
         human-only decisions; the operator takes each one through the \
         typed decision path, where its required gates judge it under \
         the releaser mode (<strong>{}</strong> — {}). The only write on \
         this page is the loopback mode switch below.</p>\n\
         <ul>\n\
         <li><strong>accept</strong> a request in new or review, judged by \
         the gate set of its action shape (a submit carries installcheck, \
         build-cycles, duplicated-binaries, and downgrade-guard, plus \
         accept-effects for its accept effects; deletes, role and devel \
         changes, and maintenance and release actions carry their shape \
         gate; accept never forces past open reviews)</li>\n\
         <li><strong>decline</strong> a request in new or review, with a \
         required reason</li>\n\
         <li><strong>supersede</strong> a request in new, review, or \
         declined with a newer one in new, review, or accepted</li>\n\
         <li><strong>rebuild</strong> a package cell with a known build \
         status in its repository and arch (no request is involved)</li>\n\
         <li><strong>stage</strong> a request into a staging project, \
         judged by request state and the staging target; \
         <strong>unstage</strong> a request out of a staging project, \
         judged by staging membership alone (the undo needs no open \
         request state)</li>\n\
         <li><strong>accept-staging</strong> a staging project judged \
         acceptable by its status sections (never forced)</li>\n\
         <li><strong>exclude</strong> / <strong>unexclude</strong> a \
         request from the staging backlog, exclusion with a required \
         recorded reason</li>\n\
         <li><strong>register-staging</strong> an existing project as a \
         staging project of the workflow</li>\n</ul>\n\
         <p>Flow: the decision's required gates are judged — accept and \
         decline judge a request in new or review, supersede judges both \
         requests' states, rebuild judges the package cell, and the \
         staging decisions judge request state, staging target and \
         membership, status sections, exclusion, and registration — \
         the mode judges the outcome — disabled refuses, \
         dry-run records a would-do line, live executes only a \
         gate-passing decision — and every judged decision lands in the \
         audit trail below. A failed, unproven, or missing gate refuses \
         with its reason and writes nothing.</p>\n\
         <p>Submit accept judges the derived landing cell: a Factory \
         target keeps its staging derivation, another target derives \
         its landing repository from its project meta (judged-arch \
         repositories, download-only ones excluded, grouped by \
         repository identity: exactly one identity, or the single \
         standard among several identities), and an ambiguous or \
         unreadable derivation refuses \
         UNJUDGED. No external staging normalisation is assumed; the \
         gates judge the request as served.</p>\n",
        escape_html(&effective),
        freshcrab::releaser::execution_wording(mode),
    )
}

/// The releaser mode switch form, loopback caller only:
/// the current mode checked and bound as `expected_mode`
/// (a stale page refuses at the daemon), posting
/// `{mode, expected_mode, confirm}` to the loopback-only
/// endpoint. Switching toward safer always works;
/// switching to live additionally requires typing the
/// exact confirm word. A remote caller gets the state
/// and the reason, never a form whose submit would 403.
fn releaser_mode_switch_html(
    mode: freshcrab::releaser::ReleaserMode,
    loopback_caller: bool,
) -> String {
    let mut out = String::from(
        "<section aria-labelledby=\"releaser-mode-switch\"><h3 id=\"releaser-mode-switch\">Switch releaser mode</h3>\n",
    );
    if !loopback_caller {
        out.push_str(
            "<p>Loopback dashboard only — mode switching is disabled on this connection.</p>\n</section>\n",
        );
        return out;
    }
    out.push_str(&format!(
        "<p>Current releaser mode: <strong>{}</strong>. Switching persists \
         <code translate=\"no\">releaser_mode</code> to the config file and takes \
         effect immediately; a config file edit alone cannot lift the mode. \
         Switching toward safer always works; switching to live requires the \
         exact confirm word.</p>\n",
        mode.label()
    ));
    out.push_str("<form method=\"post\" data-role-mode=\"/api/roles/releaser-mode\">\n");
    out.push_str(&format!(
        "<input type=\"hidden\" name=\"expected_mode\" value=\"{}\">\n",
        mode.label()
    ));
    out.push_str("<fieldset><legend>Releaser mode</legend>\n");
    for candidate in [
        freshcrab::releaser::ReleaserMode::Disabled,
        freshcrab::releaser::ReleaserMode::DryRun,
        freshcrab::releaser::ReleaserMode::Live,
    ] {
        out.push_str(&format!(
            "<label><input type=\"radio\" name=\"mode\" value=\"{0}\" required{1}> {0} — {2}</label>\n",
            candidate.label(),
            if candidate == mode { " checked" } else { "" },
            freshcrab::releaser::execution_wording(candidate),
        ));
    }
    out.push_str("</fieldset>\n");
    out.push_str(
        "<label>Confirm live switch: type <code translate=\"no\">live</code> \
         <input type=\"text\" name=\"confirm\" autocomplete=\"off\"></label>\n",
    );
    out.push_str(
        "<button type=\"submit\" disabled>Switch mode</button> <span data-result role=\"status\"></span>\n</form>\n",
    );
    out.push_str("</section>\n");
    out
}

/// One retained-success counters line, labelled with the
/// success's own time — never the latest cycle's.
fn poll_counters_line(counters: &PollCounters, at: u64, latest: bool) -> String {
    let forges = if counters.polled_forges == 1 {
        "1 forge".to_string()
    } else {
        format!("{} forges", counters.polled_forges)
    };
    let label = if latest {
        "Last poll".to_string()
    } else {
        format!(
            "Last successful poll at {}",
            escape_html(&format_cycle_time(&at.to_string()))
        )
    };
    format!(
        "{label}: {} items from {} ({} down, {} unconfigured, {} truncated, {} malformed); ingest: {} new, {} updated, {} skipped, {} out of scope, {} marked terminal.",
        counters.items,
        forges,
        counters.skipped_down,
        counters.skipped_not_configured,
        counters.truncated_forges,
        counters.skipped_wrong_response,
        counters.upserted,
        counters.updated,
        counters.skipped_unknown,
        counters.skipped_out_of_scope,
        counters.marked_terminal
    )
}

fn render_cycle(
    cycle: &CycleStatus,
    poll: Option<&PollState>,
    panel: &BudgetPanel,
    tool_metrics: &ToolMetricsDto,
    efficiency_metrics: &EfficiencyMetricsDto,
) -> String {
    let mut out = String::from("<h2>Cycle</h2><div id=\"cycle-state\">");
    // The daemon status, as-is: whether a cycle is running, when
    // the last one finished, and what its poll produced — an
    // empty queue is a state to display, not an error.
    match (cycle.in_progress, cycle.started_at, cycle.finished_at) {
        (true, Some(started), Some(finished)) => {
            out.push_str(&format!(
                "<p>Cycle in progress since {} &mdash; last cycle finished at {}.</p>\n",
                escape_html(&format_cycle_time(&started.to_string())),
                escape_html(&format_cycle_time(&finished.to_string()))
            ));
        }
        (true, Some(started), None) => {
            out.push_str(&format!(
                "<p>Cycle in progress since {}.</p>\n",
                escape_html(&format_cycle_time(&started.to_string()))
            ));
        }
        (true, None, Some(finished)) => {
            out.push_str(&format!(
                "<p>Cycle in progress &mdash; last cycle finished at {}.</p>\n",
                escape_html(&format_cycle_time(&finished.to_string()))
            ));
        }
        (true, None, None) => {
            out.push_str("<p>Cycle in progress.</p>\n");
        }
        (false, _, Some(finished)) => {
            out.push_str(&format!(
                "<p>Last cycle finished at {}.</p>\n",
                escape_html(&format_cycle_time(&finished.to_string()))
            ));
        }
        (false, _, None) => {
            out.push_str("<p>No cycle completed yet.</p>\n");
        }
    }
    out.push_str("</div><div id=\"poll-state\">");
    match poll {
        Some(poll) => {
            let latest = &poll.latest;
            let at = escape_html(&format_cycle_time(&latest.at.to_string()));
            // One paragraph, matching the client refresh, so a
            // refresh never leaves a stale second line behind.
            let outcome = match latest.outcome {
                PollLatestOutcome::Succeeded => format!("Last poll succeeded at {at}."),
                PollLatestOutcome::Failed => format!(
                    "Latest poll failed at {at}: {}.",
                    escape_html(latest.reason.as_deref().unwrap_or("forge poll failed"))
                ),
                PollLatestOutcome::Skipped => format!(
                    "Latest poll skipped at {at}: {}.",
                    escape_html(latest.reason.as_deref().unwrap_or("skipped"))
                ),
            };
            let retained = match &poll.last_success {
                Some(success) => poll_counters_line(
                    &success.counters,
                    success.at,
                    latest.outcome == PollLatestOutcome::Succeeded,
                ),
                None => "No successful poll recorded yet.".to_string(),
            };
            out.push_str(&format!("<p>{outcome} {retained}</p>\n"));
        }
        None => {
            out.push_str("<p>No poll recorded yet.</p>\n");
        }
    }
    out.push_str("</div>");
    out.push_str(&render_dispatch(panel));
    out.push_str(&render_tool_metrics(tool_metrics));
    out.push_str(&render_efficiency_metrics(efficiency_metrics));
    out
}

/// Stage timings as published: one row per stage, slowest
/// total first, so the cycle's cost centres read top-down.
/// In-memory only; the start stamp says since when.
fn render_efficiency_metrics(metrics: &EfficiencyMetricsDto) -> String {
    let mut out = String::from("<div id=\"efficiency-metrics\"><h2>Efficiency metrics</h2>\n");
    if metrics.stages.is_empty() {
        out.push_str("<p>No stage timings recorded yet.</p></div>\n");
        return out;
    }
    out.push_str(&format!(
        "<p>Cycle {} since {}.</p>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Efficiency metrics\"><table>\n<thead><tr><th scope=\"col\">Stage</th><th scope=\"col\">Count</th><th scope=\"col\">Average</th><th scope=\"col\">Slowest</th><th scope=\"col\">Last</th><th scope=\"col\">Total</th></tr></thead>\n<tbody>\n",
        metrics.cycle,
        escape_html(&format_cycle_time(&metrics.started_unix.to_string()))
    ));
    let mut stages: Vec<_> = metrics.stages.iter().collect();
    stages.sort_by(|a, b| b.1.total_ms.cmp(&a.1.total_ms).then_with(|| a.0.cmp(b.0)));
    for (stage, stats) in stages {
        out.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td>{}</td><td>{} ms</td><td>{} ms</td><td>{} ms</td><td>{} ms</td></tr>\n",
            escape_html(stage),
            grouped_tokens(stats.count),
            grouped_tokens(stats.avg_ms),
            grouped_tokens(stats.max_ms),
            grouped_tokens(stats.last_ms),
            grouped_tokens(stats.total_ms),
        ));
    }
    out.push_str("</tbody></table></section></div>\n");
    out
}

/// The tool counters as published: geectl's process-wide
/// counts, and the rpmcrab sum over collected completions.
fn render_tool_metrics(tool_metrics: &ToolMetricsDto) -> String {
    let geectl = &tool_metrics.geectl;
    let mut out = String::from(
        "<div id=\"tool-metrics\"><h2>Tool metrics</h2>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Tool metrics\"><table class=\"narrow\">\n<tbody>\n",
    );
    for (label, value) in [
        ("geectl HTTP requests", geectl.http_requests),
        ("geectl HTTP retries", geectl.http_retries),
        ("geectl HTTP errors", geectl.http_errors),
        ("geectl cache hits", geectl.cache_hits),
        ("geectl cache misses", geectl.cache_misses),
    ] {
        out.push_str(&format!(
            "<tr><th scope=\"row\">{label}</th><td>{}</td></tr>\n",
            grouped_tokens(value)
        ));
    }
    match &tool_metrics.rpmcrab {
        Some(rpmcrab) => {
            for (label, value) in [
                ("rpmcrab checks run", rpmcrab.checks_run),
                ("rpmcrab checks skipped", rpmcrab.checks_skipped),
                ("rpmcrab packages parsed", rpmcrab.packages_parsed),
                ("rpmcrab specfiles parsed", rpmcrab.specfiles_parsed),
                ("rpmcrab parse failures", rpmcrab.parse_failures),
                ("rpmcrab findings (error)", rpmcrab.findings_error),
                ("rpmcrab findings (warning)", rpmcrab.findings_warning),
                ("rpmcrab findings (info)", rpmcrab.findings_info),
                ("rpmcrab findings filtered", rpmcrab.findings_filtered),
            ] {
                out.push_str(&format!(
                    "<tr><th scope=\"row\">{label}</th><td>{}</td></tr>\n",
                    grouped_tokens(value)
                ));
            }
        }
        None => {
            out.push_str(
                "<tr><th scope=\"row\">rpmcrab</th><td>no metrics reported yet</td></tr>\n",
            );
        }
    }
    out.push_str("</tbody></table></section></div>\n");
    out
}

/// Whether an unknown item renders under the dashboard
/// filters: the count predicate plus state/in-progress,
/// which name row states an unknown item does not carry.
fn unknown_matches(item: &freshcrab::queue::UnknownItemRecord, query: &ListQuery) -> bool {
    if query.state.is_some() || query.in_progress {
        return false;
    }
    unknown_count_matches(item, query)
}

/// Whether an unknown item matches the text/instance
/// filters: text over key/target/reason and the instance
/// alias. Queue/kind/day/activity filters name row
/// properties an unknown item does not carry, so they
/// exclude it.
fn unknown_count_matches(item: &freshcrab::queue::UnknownItemRecord, query: &ListQuery) -> bool {
    if query.queue.is_some()
        || query.kind.is_some()
        || query.day.is_some()
        || query.activity.is_some()
    {
        return false;
    }
    if let Some(instance) = &query.instance
        && &item.alias != instance
    {
        return false;
    }
    if let Some(text) = &query.text {
        let needle = text.to_lowercase();
        let haystack = format!("{} {} {}", item.key, item.target, item.reason).to_lowercase();
        if !haystack.contains(&needle) {
            return false;
        }
    }
    true
}

/// Unknown items needing human review: the same section
/// `status` renders, beside the queue rows. No decision
/// action is invented for them.
fn render_unknown_items(out: &mut String, unknown: &[&freshcrab::queue::UnknownItemRecord]) {
    if unknown.is_empty() {
        return;
    }
    out.push_str(&format!(
        "<section id=\"unknown-items\" aria-labelledby=\"unknown-items-title\"><h2 id=\"unknown-items-title\">Unknown items ({})</h2>\n<ul>\n",
        unknown.len()
    ));
    for item in unknown {
        out.push_str(&format!(
            "<li><code translate=\"no\">{}</code> ({}): {}</li>\n",
            escape_html(&item.key),
            escape_html(&item.target),
            escape_html(&public_ask(&item.reason)),
        ));
    }
    out.push_str("</ul></section>\n");
}

/// One item awaiting a human decision, normalized across
/// kinds for the Needs-you home: the ask in plain words,
/// the reference and forge/instance, since when it waits,
/// one line of evidence, and the decision page link.
/// `bulk` carries the revision-bound review-decide binding
/// for the homogeneous set bulk actions may act on.
struct NeedsYouItem {
    /// The item's identity (kind family + instance + id):
    /// the dedup key. The href is only the link — distinct
    /// batches and unknown items share generic section
    /// hrefs and must never collapse into one row.
    identity: String,
    kind: &'static str,
    ask: String,
    reference: String,
    instance: String,
    waiting_since: u64,
    evidence: String,
    href: String,
    bulk: Option<(String, String, String)>,
}

/// A stored timestamp as epoch seconds, through the shared
/// `parse_instant`; anything unparsable is 0 (oldest, so it
/// surfaces, labelled start-unknown).
fn waiting_since(value: &str) -> u64 {
    parse_instant(value).unwrap_or(0)
}

/// The plain ask for a stored escalation reason: a NO-GO
/// excerpt collapses, exactly as every other ask surface
/// renders it. One spelling for entry, batch, and record
/// asks, home and item page alike.
fn public_ask(reason: &str) -> String {
    freshcrab::worker::public_escalation_reason(reason).to_string()
}

/// An updater entry's open ask, if it carries one: the
/// handoff question first, then the escalation reason,
/// both through `public_ask`.
fn entry_ask(entry: &freshcrab::queue::QueueEntry) -> Option<String> {
    entry
        .handoff
        .as_ref()
        .map(|handoff| public_ask(&handoff.unknown))
        .or_else(|| entry.escalation_reason.as_deref().map(public_ask))
}

/// A batch's ask: its escalation reason through
/// `public_ask`, or the plain default.
fn batch_ask(batch: &freshcrab::batch::BatchRecord) -> String {
    batch
        .escalation_reason
        .as_deref()
        .map(public_ask)
        .unwrap_or_else(|| "Batch escalated — decide how to proceed".to_string())
}

/// Whether a record's forward is held for a human: the
/// shared `forward_withheld` predicate (testing hold,
/// refused hold, and mapping hold alike) on a non-terminal
/// record. Home, held section, and item ask all read this
/// one spelling.
fn held_forward(record: &freshcrab::review_queue::ReviewRecord) -> bool {
    record.status != "terminal" && record.forward_withheld()
}

/// The decision page link for one incoming escalation:
/// keyed by the escalation dedupe key, because several
/// findings share one reference.
fn item_href_incoming(escalation: &freshcrab::review_queue::IncomingEscalation) -> String {
    format!(
        "/item?kind=incoming&key={}&instance={}",
        encode_query_value(&escalation.key),
        encode_query_value(&escalation.instance),
    )
}

/// Incoming awaiting-decision items in the same shape as
/// every other needs-you source: the proposed action is
/// the ask, the summary the evidence. The decision page
/// carries the forge action; no local endpoint records a
/// decision for work freshcrab does not own, so these rows
/// carry no bulk binding.
fn incoming_needs_you_items(snapshot: &QueueSnapshot) -> Vec<NeedsYouItem> {
    // One item per reference, richest kind: an SR with a
    // bucket row and two comments is one ask, not three.
    let mut winners: std::collections::HashMap<(String, String), usize> =
        std::collections::HashMap::new();
    for (index, escalation) in snapshot.incoming.iter().enumerate() {
        if !(escalation.reference.starts_with("github:")
            || escalation.reference.starts_with("obs:"))
        {
            continue;
        }
        let key = (escalation.instance.clone(), escalation.reference.clone());
        let replace = match winners.get(&key) {
            None => true,
            Some(&kept) => {
                incoming_kind_richness(&escalation.kind)
                    > incoming_kind_richness(&snapshot.incoming[kept].kind)
            }
        };
        if replace {
            winners.insert(key, index);
        }
    }
    let keep: std::collections::HashSet<usize> = winners.values().copied().collect();
    snapshot
        .incoming
        .iter()
        .enumerate()
        .filter(|(index, escalation)| {
            !(escalation.reference.starts_with("github:")
                || escalation.reference.starts_with("obs:"))
                || keep.contains(index)
        })
        .map(|(_, escalation)| escalation)
        .map(|escalation| NeedsYouItem {
            identity: format!("incoming\0{}\0{}", escalation.instance, escalation.key),
            kind: "incoming",
            ask: if escalation.proposed_action.trim().is_empty() {
                escalation.summary.clone()
            } else {
                escalation.proposed_action.clone()
            },
            reference: escalation.reference.clone(),
            instance: escalation.instance.clone(),
            waiting_since: escalation.first_seen_unix,
            evidence: if escalation.author.is_empty() {
                escalation.summary.clone()
            } else {
                format!("{} — by {}", escalation.summary, escalation.author)
            },
            href: item_href_incoming(escalation),
            bulk: None,
        })
        .collect()
}

/// Prepared audit actions awaiting the human click, in the
/// same shape. An approved preparation waits on the next
/// cycle, not on the human, so it leaves this list. The
/// identity is the record's, so an escalated record with a
/// preparation appears once, under its escalation ask.
fn prepared_needs_you_items(snapshot: &QueueSnapshot) -> Vec<NeedsYouItem> {
    snapshot
        .reviews
        .iter()
        .filter_map(|record| {
            // A terminal record is archive: its prepared
            // action asks nothing of the human any more.
            if record.status == "terminal" {
                return None;
            }
            let prepared = record.prepared_action.as_ref()?;
            if prepared.is_approved() {
                return None;
            }
            Some(NeedsYouItem {
                identity: format!("reviewer\0{}\0{}", record.instance, record.reference),
                kind: "prepared action",
                ask: format!("Approve prepared {}?", prepared.kind),
                reference: record.reference.clone(),
                instance: record.instance.clone(),
                waiting_since: waiting_since(&record.updated_at),
                evidence: format!(
                    "prepared {} ({}) awaiting human approval{}",
                    prepared.kind,
                    prepared.state,
                    prepared
                        .evidence
                        .first()
                        .map(|line| format!(" — {line}"))
                        .unwrap_or_default()
                ),
                href: item_href_reviewer(record),
                bulk: None,
            })
        })
        .collect()
}

/// Every item awaiting Tom, across kinds, oldest wait
/// first: escalated updater entries and batches, escalated/
/// inconclusive review records, held filings and held
/// forwards, unknown items, cooldown-expired records,
/// blocked entries, incoming escalations, prepared audit
/// actions, and orphaned records (when the
/// instance scan is known). One row per item: an item
/// matching several predicates appears once, under its
/// most specific ask.
fn needs_you_items(
    snapshot: &QueueSnapshot,
    present: Option<&HashSet<String>>,
    now: u64,
) -> Vec<NeedsYouItem> {
    let mut items: Vec<NeedsYouItem> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    // One row per forge reference across kinds: a PR that
    // is both a reviewer record and an incoming finding
    // asks once. The first (most specific) ask stands.
    let mut seen_references: HashSet<(String, String)> = HashSet::new();
    let mut push = |items: &mut Vec<NeedsYouItem>, item: NeedsYouItem| {
        let reference_key = (item.instance.clone(), item.reference.clone());
        if (item.reference.starts_with("github:") || item.reference.starts_with("obs:"))
            && !seen_references.insert(reference_key)
        {
            return;
        }
        if seen.insert(item.identity.clone()) {
            items.push(item);
        }
    };
    for entry in escalated_entries(&snapshot.entries) {
        let ask =
            entry_ask(entry).unwrap_or_else(|| "Escalated — decide how to proceed".to_string());
        push(
            &mut items,
            NeedsYouItem {
                identity: format!("updater\0{}\0{}", entry.instance, entry.package),
                kind: "updater",
                ask,
                reference: entry.package.clone(),
                instance: entry.instance.clone(),
                waiting_since: waiting_since(
                    entry.escalated_at.as_deref().unwrap_or(&entry.updated_at),
                ),
                evidence: format!(
                    "{} → {} ({})",
                    entry.factory_version,
                    entry.upstream_version,
                    update_kind_str(entry.kind)
                ),
                href: item_href_updater(entry),
                bulk: None,
            },
        );
    }
    for batch in escalated_batches(&snapshot.batches) {
        push(
            &mut items,
            NeedsYouItem {
                identity: format!("batch\0{}", batch.id),
                kind: "batch",
                ask: batch_ask(batch),
                reference: format!("batch:{}", batch.id),
                instance: batch.devel_project.clone(),
                waiting_since: waiting_since(
                    batch.escalated_at.as_deref().unwrap_or(&batch.updated_at),
                ),
                evidence: format!("members: {}", batch.members.join(", ")),
                href: "/?tab=escalated".to_string(),
                bulk: None,
            },
        );
    }
    for record in escalated_records(&snapshot.reviews) {
        let ask = record
            .manual_handling_reason()
            .map(|reason| public_ask(&reason))
            .unwrap_or_else(|| "Escalated — decide how to proceed".to_string());
        let bulk = freshcrab::api::review_decision_revision(record)
            .map(|revision| (record.instance.clone(), record.reference.clone(), revision));
        push(
            &mut items,
            NeedsYouItem {
                identity: format!("reviewer\0{}\0{}", record.instance, record.reference),
                kind: "reviewer",
                ask,
                reference: record.reference.clone(),
                instance: record.instance.clone(),
                waiting_since: waiting_since(
                    record.escalated_at.as_deref().unwrap_or(&record.updated_at),
                ),
                evidence: reviewer_evidence_line(record),
                href: item_href_reviewer(record),
                bulk,
            },
        );
    }
    for (entry, filing) in held_filings(&snapshot.entries) {
        push(
            &mut items,
            NeedsYouItem {
                identity: format!("updater\0{}\0{}", entry.instance, entry.package),
                kind: "held filing",
                ask: format!("Approve held filing for {}?", entry.package),
                reference: entry.package.clone(),
                instance: entry.instance.clone(),
                waiting_since: waiting_since(&entry.updated_at),
                evidence: held_filing_summary(filing),
                href: item_href_updater(entry),
                bulk: None,
            },
        );
    }
    for (batch, filing) in held_batch_filings(&snapshot.batches) {
        push(
            &mut items,
            NeedsYouItem {
                identity: format!("batch\0{}", batch.id),
                kind: "held filing",
                ask: format!("Approve held batch filing {}?", batch.id),
                reference: format!("batch:{}", batch.id),
                instance: batch.devel_project.clone(),
                waiting_since: waiting_since(&batch.updated_at),
                evidence: held_filing_summary(filing),
                href: "/?tab=held".to_string(),
                bulk: None,
            },
        );
    }
    for record in &snapshot.reviews {
        if held_forward(record) {
            push(
                &mut items,
                NeedsYouItem {
                    identity: format!("reviewer\0{}\0{}", record.instance, record.reference),
                    kind: "held forward",
                    ask: "Approve held forward?".to_string(),
                    reference: record.reference.clone(),
                    instance: record.instance.clone(),
                    waiting_since: waiting_since(&record.updated_at),
                    evidence: reviewer_evidence_line(record),
                    href: item_href_reviewer(record),
                    bulk: None,
                },
            );
        }
        if record.status != "terminal" && record.cooldown_expired(now) {
            push(
                &mut items,
                NeedsYouItem {
                    identity: format!("reviewer\0{}\0{}", record.instance, record.reference),
                    kind: "reviewer",
                    ask: "Cooldown expired — review this self-filed submission".to_string(),
                    reference: record.reference.clone(),
                    instance: record.instance.clone(),
                    waiting_since: waiting_since(
                        record
                            .cooldown_until
                            .as_deref()
                            .unwrap_or(&record.updated_at),
                    ),
                    evidence: reviewer_evidence_line(record),
                    href: item_href_reviewer(record),
                    bulk: None,
                },
            );
        }
    }
    for entry in &snapshot.entries {
        if entry.status == "blocked" {
            push(
                &mut items,
                NeedsYouItem {
                    identity: format!("updater\0{}\0{}", entry.instance, entry.package),
                    kind: "updater",
                    ask: "Blocked — decide how to unblock".to_string(),
                    reference: entry.package.clone(),
                    instance: entry.instance.clone(),
                    waiting_since: waiting_since(&entry.updated_at),
                    evidence: format!(
                        "{} → {} ({})",
                        entry.factory_version,
                        entry.upstream_version,
                        update_kind_str(entry.kind)
                    ),
                    href: item_href_updater(entry),
                    bulk: None,
                },
            );
        }
    }
    if let Some(present) = present {
        for records in orphaned_records(&snapshot.reviews, present).values() {
            for record in records {
                push(
                    &mut items,
                    NeedsYouItem {
                        identity: format!("reviewer\0{}\0{}", record.instance, record.reference),
                        kind: "orphaned",
                        ask: format!(
                            "Instance {} is no longer configured — decide this record's fate",
                            record.instance
                        ),
                        reference: record.reference.clone(),
                        instance: record.instance.clone(),
                        waiting_since: waiting_since(&record.updated_at),
                        evidence: reviewer_evidence_line(record),
                        href: item_href_reviewer(record),
                        bulk: None,
                    },
                );
            }
        }
    }
    for item in &snapshot.unknown_items {
        push(
            &mut items,
            NeedsYouItem {
                identity: format!("unknown\0{}\0{}", item.alias, item.key),
                kind: "unknown",
                ask: "Classify this unknown item".to_string(),
                reference: item.handle().to_string(),
                instance: item.alias.clone(),
                waiting_since: waiting_since(&item.first_seen),
                evidence: format!("{} — {}", item.target, public_ask(&item.reason)),
                href: "/?tab=queue&human=1".to_string(),
                bulk: None,
            },
        );
    }
    for item in incoming_needs_you_items(snapshot) {
        push(&mut items, item);
    }
    for item in prepared_needs_you_items(snapshot) {
        push(&mut items, item);
    }
    items.sort_by(|a, b| {
        a.waiting_since
            .cmp(&b.waiting_since)
            .then_with(|| a.reference.cmp(&b.reference))
            .then_with(|| a.identity.cmp(&b.identity))
    });
    items
}

/// One evidence line for a review record, from fields the
/// record actually carries: title, author, verdict, check
/// and review state. Absent fields say so, never invent.
fn reviewer_evidence_line(record: &freshcrab::review_queue::ReviewRecord) -> String {
    let mut parts: Vec<String> = Vec::new();
    if !record.title.is_empty() {
        parts.push(record.title.clone());
    }
    if !record.author.is_empty() {
        parts.push(format!("by {}", record.author));
    }
    parts.push(match &record.verdict {
        Some(verdict) => format!("verdict {verdict}"),
        None => "no verdict recorded".to_string(),
    });
    if !record.check_state.is_empty() {
        parts.push(format!("checks {}", record.check_state));
    }
    if !record.review_state.is_empty() {
        parts.push(format!("reviews {}", record.review_state));
    }
    parts.join(" · ")
}

/// The human summary of a held filing: what would be
/// filed, from where to where, and the description's
/// first line. The raw filing JSON stays collapsed
/// behind this summary wherever it renders.
fn held_filing_summary(filing: &freshcrab::queue::PendingFiling) -> String {
    let mut summary = format!(
        "{}: {} ({}) → {}",
        filing.kind,
        filing.source_packages.join(", "),
        filing.source_project,
        filing.target_project
    );
    if let Some(repo) = filing
        .gitea_owner
        .as_ref()
        .zip(filing.gitea_repo.as_ref())
        .map(|(owner, repo)| format!("{owner}/{repo}"))
    {
        summary.push_str(&format!(" ({repo})"));
    }
    if !filing.cves.is_empty() {
        summary.push_str(&format!(" · fixes {}", filing.cves.join(", ")));
    }
    if let Some(first) = filing
        .description
        .lines()
        .find(|line| !line.trim().is_empty())
    {
        summary.push_str(&format!(" — {}", first.trim()));
    }
    summary
}

/// The Needs-you home: every awaiting decision, oldest
/// wait first, each row the ask, reference, forge,
/// waiting duration and one evidence line, linking to
/// the decision page. Reviewer escalations carry bulk
/// checkboxes bound to their decision revision; bulk
/// posts each item to the same revision-checked endpoint
/// and reports per item. Kinds with no decision endpoint
/// (unknown, held) get no invented action.
fn render_needs_you(
    snapshot: &QueueSnapshot,
    present: Option<&HashSet<String>>,
    now: u64,
    healthy: bool,
) -> String {
    let items = needs_you_items(snapshot, present, now);
    let mut out = format!(
        "<h2>Needs you (<span data-needs-you-count>{}</span>)</h2>\n",
        items.len()
    );
    if snapshot.incoming_total > 0 {
        // The retained incoming window is disclosed beside
        // the rows it contributed: a cut window never reads
        // as the whole incoming queue.
        out.push_str(&format!("<p>{}</p>\n", incoming_poll_line(snapshot, now)));
    }
    if present.is_none() {
        // Orphaned records cannot be judged without the
        // instance scan: say so beside the list (and in the
        // count's place), never silently omit the kind.
        out.push_str(
            "<p><mark>Warning</mark> Instance scan unavailable — orphaned state unknown; \
             orphaned records, if any, are not listed or counted.</p>\n",
        );
    }
    if items.is_empty() {
        if healthy && present.is_some() {
            out.push_str("<p>Nothing needs you. The queue is handling itself.</p>\n");
        } else {
            // An empty list under a warning or an unknown
            // kind is not an all-clear and never claims the
            // queue is handling itself.
            out.push_str(
                "<p>Nothing needs you that can be judged right now. \
                 This is not an all-clear: see the warning above.</p>\n",
            );
        }
        return out;
    }
    let bulk_count = items.iter().filter(|item| item.bulk.is_some()).count();
    if bulk_count > 0 {
        out.push_str(&format!(
            "<div id=\"bulk-bar\"><p><strong>Bulk reviewer decisions.</strong> \
             Tick \u{201c}Select for bulk decision\u{201d} on reviewer items below \
             ({bulk_count} selectable; other items have no checkbox \
             because they are decided by opening the item, not here). \
             Recording an approval, decline or dismissal only writes freshcrab\u{2019}s \
             local record \u{2014} it does not approve, merge or comment on GitHub or OBS. \
             Each item is revision-checked, so a changed item is refused, not decided stale.</p>\
             <p><span data-bulk-count role=\"status\">0 selected</span> <span id=\"bulk-disabled-hint\">Buttons stay disabled until at least one item is selected.</span> \
             <button type=\"button\" data-bulk-decision=\"approved\" disabled aria-describedby=\"bulk-disabled-hint\">Record approval for selected</button> \
             <button type=\"button\" data-bulk-decision=\"declined\" disabled aria-describedby=\"bulk-disabled-hint\">Record decline for selected</button> \
             <button type=\"button\" data-bulk-decision=\"dismissed\" disabled aria-describedby=\"bulk-disabled-hint\">Dismiss selected locally</button> \
             <button type=\"button\" data-bulk-clear disabled aria-describedby=\"bulk-disabled-hint\">Clear selection</button></p>\
             <ul data-bulk-results role=\"status\"></ul>\
             <noscript><p>Bulk decisions need JavaScript; open each item instead.</p></noscript></div>\n"
        ));
    }
    out.push_str("<ol id=\"needs-you-list\">\n");
    for item in &items {
        let waiting = if item.waiting_since == 0 {
            "waiting (start unknown)".to_string()
        } else {
            format!(
                "waiting {} (since {})",
                duration_text(now.saturating_sub(item.waiting_since)),
                format_cycle_time(&item.waiting_since.to_string())
            )
        };
        let bulk = match &item.bulk {
            Some((instance, reference, revision)) => format!(
                "<label><input type=\"checkbox\" data-bulk-item data-instance=\"{}\" data-reference=\"{}\" data-decision-revision=\"{}\" aria-label=\"Select for bulk decision: {}\"> Select for bulk decision</label><br>",
                escape_html(instance),
                escape_html(reference),
                escape_html(revision),
                escape_html(reference),
            ),
            None => String::new(),
        };
        out.push_str(&format!(
            "<li data-needs-you-item>{bulk}<a href=\"{}\"><strong>{}</strong></a><br>\
             <small>{} · <code translate=\"no\">{}</code> · {} · {}</small><br>{}</li>\n",
            escape_html(&item.href),
            escape_html(&item.ask),
            escape_html(item.kind),
            escape_html(&item.reference),
            escape_html(&item.instance),
            escape_html(&waiting),
            escape_html(&item.evidence),
        ));
    }
    out.push_str("</ol>\n");
    out.push_str(
        "<p><small>Keys: <kbd>j</kbd>/<kbd>k</kbd> move, <kbd>Enter</kbd> open.</small></p>\n",
    );
    out
}

fn render_queue(
    out: &mut String,
    snapshot: &QueueSnapshot,
    config: &Config,
    query: &ListQuery,
    loopback_caller: bool,
    present: Option<&HashSet<String>>,
    queue_warnings: &[String],
) {
    // One captured instant for the row builders and the age
    // formatting below: ages are derived per visible row after
    // filtering and pagination, from this same `now`, so they
    // cannot straddle a minute boundary mid-page.
    let now = now_unix();
    let mut rows = dashboard_rows(snapshot, config, query, now);
    out.push_str("<h2>Queue</h2>");
    update_check::render(out, snapshot, loopback_caller);
    let unknown: Vec<&freshcrab::queue::UnknownItemRecord> = snapshot
        .unknown_items
        .iter()
        .filter(|item| unknown_matches(item, query))
        .collect();
    // The Needs-you preset count is the home aggregation
    // itself, judged against the same present set.
    let needs_you_count = needs_you_items(snapshot, present, now).len();
    out.push_str(&status_summary(&rows, needs_you_count, query));
    render_unknown_items(out, &unknown);
    apply_status_and_sort(&mut rows, query);
    let total = rows.len();
    let (page_rows, page) = paginate(rows, query.page);
    let shown = page_rows.len();

    out.push_str(
        "<form method=\"get\" action=\"/\" autocomplete=\"off\" aria-label=\"Filter queue\"><input type=\"hidden\" name=\"tab\" value=\"queue\"><div class=\"grid\">\n",
    );
    out.push_str(&format!(
        "<label>Search <input type=\"search\" spellcheck=\"false\" placeholder=\"Handle, title or author…\" name=\"q\" value=\"{}\"></label>\n",
        escape_html(query.text.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Queue <select name=\"queue\">{}</select></label>\n",
        select_options(QUEUE_FILTER_VALUES, query.queue.as_deref())
    ));
    out.push_str("</div><div class=\"grid\"><button type=\"submit\">Filter</button><a href=\"/?tab=queue\">Reset</a></div>\n");
    let advanced = query.state.is_some()
        || query.instance.is_some()
        || query.kind.is_some()
        || query.in_progress
        || query.needs_human
        || query.day.is_some()
        || query.activity.is_some();
    out.push_str(&format!(
        "<details{}><summary>More Filters</summary><div class=\"grid\">",
        if advanced { " open" } else { "" }
    ));
    out.push_str(&format!(
        "<label>State <input type=\"text\" spellcheck=\"false\" name=\"state\" value=\"{}\"></label>\n",
        escape_html(query.state.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Instance <input type=\"text\" spellcheck=\"false\" name=\"instance\" value=\"{}\"></label>\n",
        escape_html(query.instance.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Kind <select name=\"kind\">{}</select></label>\n",
        select_options(KIND_FILTER_VALUES, query.kind.as_deref())
    ));
    out.push_str(&format!(
        "</div><label><input type=\"checkbox\" name=\"progress\" value=\"1\"{}> Has Lock</label>\n",
        if query.in_progress { " checked" } else { "" }
    ));
    out.push_str(&format!(
        "<label><input type=\"checkbox\" name=\"human\" value=\"1\"{}> Needs human</label>\n",
        if query.needs_human { " checked" } else { "" }
    ));
    out.push_str(&format!(
        "<div class=\"grid\"><label>Day <input type=\"date\" name=\"day\" value=\"{}\"></label>\n",
        escape_html(query.day.map(day_key).as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>Activity <select name=\"activity\">{}</select></label>\n",
        select_options(ACTIVITY_VALUES, query.activity.as_deref())
    ));
    out.push_str("</div><button type=\"submit\">Apply Filters</button></details></form>\n");
    out.push_str(&format!(
        "<p id=\"queue-count\" tabindex=\"-1\">{shown} of {total} shown (page {page})</p>\n"
    ));
    out.push_str(&format!("<p>{}</p>\n", incoming_poll_line(snapshot, now)));
    if let Some(line) = github_tracking_line(config) {
        out.push_str(&format!("<p>{}</p>\n", escape_html(&line)));
    }
    out.push_str(
        "<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Queue items\">\
        <table class=\"striped\"><thead><tr><th scope=\"col\">Handle</th><th scope=\"col\">Version / Title</th><th scope=\"col\">State</th><th scope=\"col\">Phase / Ask</th><th scope=\"col\">Updated</th></tr></thead>\n<tbody>\n");
    for row in &page_rows {
        let href = row_href(row);
        let key = escape_html(&row.row_id);
        // A row with no page here and no forge page renders
        // its handle plain: a wrong link is worse than none.
        let handle = match &href {
            Some(url) => format!(
                "<a href=\"{}\">{}</a>",
                escape_html(url),
                escape_html(&row.handle)
            ),
            None => escape_html(&row.handle),
        };
        let age = escape_html(&age_text(&row.updated_at, now));
        let version = match row.entry_index {
            Some(index) => format!(
                "<code translate=\"no\">{} <span>→</span> <b>{}</b></code>",
                escape_html(&snapshot.entries[index].factory_version),
                escape_html(&snapshot.entries[index].upstream_version)
            ),
            None => escape_html(&row.title),
        };
        out.push_str(&format!(
            "<tr data-row-key=\"{key}\"><td translate=\"no\">{handle}<br><small>{} {}</small></td>\
             <td>{version}</td><td><strong class=\"badge\">{}</strong>{}{}</td>\
             <td>{}<br><small>{}</small></td>\
             <td><details data-disclosure=\"queue-details\"><summary aria-label=\"{age} — time and queue details for {}\">{age}</summary>\
             <dl><dt>Updated (UTC)</dt><dd>{}</dd><dt>Kind</dt><dd>{}</dd><dt>Priority</dt><dd>{}{}</dd>\
             <dt>Lock</dt><dd>{}</dd><dt>Cooldown</dt><dd>{}</dd><dt>Grace</dt><dd>{}</dd></dl></details></td></tr>\n",
            escape_html(row.queue),
            escape_html(&row.instance),
            escape_html(&row.state),
            if row.lock_holder.is_some() { "<br><small>Has lock</small>" } else { "" },
            if row.cooldown_expired { "<br><small>Cooldown expired</small>" } else { "" },
            escape_html(&phase_text(row)),
            escape_html(&ask_text(row)),
            escape_html(&row.handle),
            utc_time(&row.updated_at),
            escape_html(&row.kind),
            escape_html(row.priority.as_str()),
            if row.priority_overridden { " (override)" } else { "" },
            escape_html(&lock_text(row)),
            escape_html(&cooldown_text(row)),
            escape_html(&remaining_text(row.grace_remaining_secs)),
        ));
    }
    // An empty queue while part of it is unwatched must
    // not read as "nothing to do": the full warning set
    // names itself in the empty state, as in the banner.
    // It renders independently of the initial row state
    // (a template beside the table), so a refresh that
    // drains rows — or a past-end page — to empty names
    // the same causes instead of a bare no-items.
    let empty_warnings = if queue_warnings.is_empty() {
        String::new()
    } else {
        let mut html = String::from(
            "<p>No items match these filters, and part of the queue is not being watched:</p>\n<ul>\n",
        );
        for warning in collapse_warnings(queue_warnings) {
            html.push_str(&format!("<li>{}</li>\n", escape_html(&warning)));
        }
        html.push_str("</ul>\n");
        html
    };
    out.push_str("</tbody></table></section>\n<div id=\"queue-empty\">");
    if page_rows.is_empty() {
        if total > 0 {
            out.push_str(&format!(
                "<p>Page {page} is past the end of the list &mdash; {total} items in total.</p>\n"
            ));
        } else if !empty_warnings.is_empty() {
            out.push_str(&empty_warnings);
        } else {
            out.push_str("<p>No items match these filters.</p>\n");
        }
    }
    out.push_str("</div>");
    if !empty_warnings.is_empty() {
        out.push_str("<template id=\"queue-empty-warnings\">");
        out.push_str(&empty_warnings);
        out.push_str("</template>");
    }
    out.push_str("<p id=\"queue-pages\">");
    if page > 1 {
        out.push_str(&format!(
            "<a href=\"/{}&amp;tab=queue\">Previous</a> ",
            escape_html(&query.to_query_string(page - 1))
        ));
    }
    if shown.saturating_add((page - 1).saturating_mul(PAGE_SIZE)) < total {
        out.push_str(&format!(
            "<a href=\"/{}&amp;tab=queue\">Next</a>",
            escape_html(&query.to_query_string(page.saturating_add(1)))
        ));
    }
    out.push_str("</p>\n");
}

/// The incoming poll's health line for the queue and
/// escalated tabs: when it last ran, the arms it scanned,
/// and the retained window the snapshot serves — so
/// never-polled, stale, polled-empty, and a cut serving
/// window each read as themselves, never as the whole
/// queue.
/// The tracking scope the queue tab states beside the
/// incoming rows: the repos whose whole open unassigned
/// queue triages here (`github_queue_repos`, per host),
/// so an unassigned row from a repo nobody remembers
/// naming explains itself. None when no tracking repo
/// is configured: the involvement queue needs no list.
fn github_tracking_line(config: &Config) -> Option<String> {
    let mut named: Vec<String> = config.github_queue_repos.clone();
    for (host, repos) in &config.github_queue_repos_by_host {
        for repo in repos {
            named.push(format!("{host}: {repo}"));
        }
    }
    if named.is_empty() {
        return None;
    }
    Some(format!(
        "GitHub tracking repos (all open unassigned issues/PRs queue for triage): {}.",
        named.join(", ")
    ))
}

fn incoming_poll_line(snapshot: &QueueSnapshot, now: u64) -> String {
    let poll = if snapshot.incoming_last_poll_unix == 0 {
        "Incoming queue has never polled".to_string()
    } else {
        format!(
            "Incoming queue last polled {} ago across {} arm(s)",
            duration_text(now.saturating_sub(snapshot.incoming_last_poll_unix)),
            snapshot.incoming_arms_scanned
        )
    };
    if snapshot.incoming_total > snapshot.incoming.len() {
        format!(
            "{poll}; showing the newest {} of {} incoming escalations (the oldest retained are not listed).",
            snapshot.incoming.len(),
            snapshot.incoming_total
        )
    } else {
        format!(
            "{poll}; {} incoming escalation(s) retained.",
            snapshot.incoming_total
        )
    }
}

/// The item-page link for one row: entries link by package,
/// records by ref, incoming findings by dedupe key, each
/// with the instance. The forge page stays on the item
/// page as the action link.
fn row_href(row: &QueueRow) -> Option<String> {
    if row.queue == "incoming" {
        let key = row.row_id.strip_prefix("incoming:").unwrap_or(&row.row_id);
        if key.is_empty() {
            return row.external_url.clone();
        }
        return Some(format!(
            "/item?kind=incoming&key={}&instance={}",
            encode_query_value(key),
            encode_query_value(&row.instance),
        ));
    }
    if row.is_record {
        Some(format!(
            "/item?kind=review&ref={}&instance={}",
            encode_query_value(&row.handle),
            encode_query_value(&row.instance),
        ))
    } else {
        Some(format!(
            "/item?kind=updater&package={}&instance={}",
            encode_query_value(&row.handle),
            encode_query_value(&row.instance),
        ))
    }
}

/// The `<option>` elements for a filter select: "any" first,
/// then the values, with the active one selected.
fn select_options(values: &[&str], active: Option<&str>) -> String {
    let mut out = String::from("<option value=\"\"");
    if active.is_none() {
        out.push_str(" selected");
    }
    out.push_str(">any</option>");
    for value in values {
        out.push_str(&format!("<option value=\"{value}\""));
        if active == Some(*value) {
            out.push_str(" selected");
        }
        out.push_str(&format!(">{value}</option>"));
    }
    out
}

/// The phase cell: the board phase for an entry, "—" for a
/// record, with a stale marker when the entry's lock is stale.
fn phase_text(row: &QueueRow) -> String {
    let phase = if row.phase.is_empty() {
        "—".to_string()
    } else {
        row.phase.clone()
    };
    if row.stale {
        format!("{phase} (stale)")
    } else {
        phase
    }
}

/// The ask cell: the open human question for an escalated
/// entry, "—" when the row carries none.
fn ask_text(row: &QueueRow) -> String {
    row.ask.clone().unwrap_or_else(|| "—".to_string())
}

/// The lock cell: holder and step while in progress, "—" when
/// the item holds no lock.
fn lock_text(row: &QueueRow) -> String {
    match (&row.lock_holder, &row.lock_step) {
        (Some(holder), Some(step)) => format!("{holder} — {step}"),
        (Some(holder), None) => holder.clone(),
        (None, _) => "—".to_string(),
    }
}

/// A remaining-seconds cell: the duration while active, "—" when
/// there is no deadline.
fn remaining_text(remaining: Option<u64>) -> String {
    match remaining {
        Some(secs) => duration_text(secs),
        None => "—".to_string(),
    }
}

/// The cooldown cell: "expired" once the cooldown lapsed (the
/// operator must act), the remaining time while it runs, "—"
/// when the row carries no cooldown at all. An expired cooldown
/// must not render like no cooldown — the two states need
/// opposite actions.
pub fn cooldown_text(row: &QueueRow) -> String {
    if row.cooldown_expired {
        "expired".to_string()
    } else {
        remaining_text(row.cooldown_remaining_secs)
    }
}

/// The held section: the testing-mode filings the
/// submitter held for human review (summary first, raw
/// filing collapsed) and the held forwards beside them.
/// The filing predicate is the status view's
/// (`status::held_filings`), so the surfaces cannot drift.
fn render_held_section(snapshot: &QueueSnapshot) -> String {
    let held = held_filings(&snapshot.entries);
    // Held forwards stand beside held filings, through the
    // same `held_forward` predicate the home reads.
    let forwards: Vec<_> = snapshot
        .reviews
        .iter()
        .filter(|record| held_forward(record))
        .collect();
    // A testing-held batch filing stands on the batch record:
    // beside the solo held filings, or the section reads
    // "none held" over a held coordinated release.
    let held_batches = held_batch_filings(&snapshot.batches);
    // The heading counts every held item in the section --
    // filings, batch filings and forwards -- so a
    // forwards-only section never reads "Held filings (0)"
    // above its held forwards.
    let mut out = format!(
        "<h2>Held items ({})</h2>\n",
        held.len() + held_batches.len() + forwards.len()
    );
    if held.is_empty() && held_batches.is_empty() && forwards.is_empty() {
        out.push_str("<p>No held items. Nothing is waiting for approval.</p>\n");
        return out;
    }
    let filings = !held.is_empty() || !held_batches.is_empty();
    if filings {
        out.push_str(&format!(
            "<h3>Held filings ({})</h3>\n<ul>\n",
            held.len() + held_batches.len()
        ));
    }
    for (entry, filing) in held {
        let filing_json = serde_json::to_string_pretty(filing).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> — {}\n<details><summary>Raw filing</summary>\
             <section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Pending filing for {}\"><pre translate=\"no\">{}</pre></section></details></li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&held_filing_summary(filing)),
            escape_html(&entry.package),
            escape_html(&filing_json),
        ));
    }
    for (batch, filing) in held_batches {
        let filing_json = serde_json::to_string_pretty(filing).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "<li>batch:{} — members [{}] — {}\n<details><summary>Raw filing</summary>\
             <section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Pending filing for batch {}\"><pre translate=\"no\">{}</pre></section></details></li>\n",
            escape_html(&batch.id),
            escape_html(&batch.members.join(",")),
            escape_html(&held_filing_summary(filing)),
            escape_html(&batch.id),
            escape_html(&filing_json),
        ));
    }
    if filings {
        out.push_str("</ul>\n");
    }
    if !forwards.is_empty() {
        out.push_str(&format!(
            "<h3>Held forwards ({})</h3>\n<ul>\n",
            forwards.len()
        ));
        for record in forwards {
            out.push_str(&format!(
                "<li><a href=\"{}\">{}</a> — Approve held forward? {}</li>\n",
                escape_html(&item_href_reviewer(record)),
                escape_html(&record.location()),
                escape_html(&reviewer_evidence_line(record)),
            ));
        }
        out.push_str("</ul>\n");
    }
    out
}

/// The escalated section: entries and records the daemon parked
/// for human triage, with the escalation reason. The predicates
/// are the status view's, so the two surfaces cannot drift.
fn render_escalated_section(snapshot: &QueueSnapshot) -> String {
    let entries = escalated_entries(&snapshot.entries);
    let records = escalated_records(&snapshot.reviews);
    // A batch escalation leaves member state untouched: the
    // batch rows stand beside the entries and records.
    let batches = escalated_batches(&snapshot.batches);
    // The incoming queue escalates to the human here too:
    // everything the acting login owns that the poll found,
    // beside the entries and records.
    let incoming = &snapshot.incoming;
    // Prepared audit actions wait here too, escalated or
    // not: the human click is the next act.
    let prepared: Vec<_> = snapshot
        .reviews
        .iter()
        .filter(|record| record.prepared_action.is_some())
        .collect();
    // Index the escalated (instance, reference) pairs once:
    // the header count and the rendering loop below share
    // the one filtered collection instead of each scanning
    // every escalated record per prepared record.
    let escalated_keys: HashSet<(&str, &str)> = records
        .iter()
        .map(|r| (r.instance.as_str(), r.reference.as_str()))
        .collect();
    let prepared_only: Vec<_> = prepared
        .iter()
        .copied()
        .filter(|record| {
            !escalated_keys.contains(&(record.instance.as_str(), record.reference.as_str()))
        })
        .collect();
    // The header counts the retained incoming total, not
    // the served window; the poll line below discloses the
    // cut when the window is partial.
    let mut out = format!(
        "<h2>Escalated ({})</h2>\n",
        entries.len()
            + records.len()
            + batches.len()
            + snapshot.incoming_total
            + prepared_only.len()
    );
    if entries.is_empty()
        && records.is_empty()
        && batches.is_empty()
        && incoming.is_empty()
        && prepared.is_empty()
    {
        out.push_str("<p>Nothing escalated.</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for entry in entries {
        let reason = ocr::reason(entry).unwrap_or("no reason recorded");
        let at = entry
            .escalated_at
            .as_deref()
            .map(|at| format!(" at {}", format_cycle_time(at)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> escalated{} &mdash; {}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&at),
            escape_html(reason),
        ));
    }
    for record in &records {
        let reason = record
            .manual_handling_reason()
            .map(|reason| public_ask(&reason))
            .unwrap_or_else(|| "no reason recorded".to_string());
        let at = record
            .escalated_at
            .as_deref()
            .map(|at| format!(" at {}", format_cycle_time(at)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> {}{} &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&record.status),
            escape_html(&at),
            escape_html(&reason),
        ));
    }
    for batch in batches {
        let reason = batch
            .escalation_reason
            .as_deref()
            .map(public_ask)
            .unwrap_or_else(|| "no reason recorded".to_string());
        let reason = &reason;
        out.push_str(&format!(
            "<li>batch:{} escalated &mdash; {}</li>\n",
            escape_html(&batch.id),
            escape_html(reason),
        ));
    }
    // Only preparations not already listed as escalations
    // render here, matching the header count: an audit
    // escalation with a prepared action appears once.
    for record in &prepared_only {
        let action = record.prepared_action.as_ref().expect("prepared");
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> prepared {} ({}) {} (audit trust)</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&action.kind),
            escape_html(&action.state),
            if action.is_approved() {
                "approved, awaiting execution next cycle"
            } else {
                "awaiting human approval"
            },
        ));
    }
    for escalation in incoming {
        let link = freshcrab::notify::incoming_external_url(
            &escalation.reference,
            &escalation.instance,
            &escalation.instance_url,
            escalation.external_url.as_deref(),
        );
        let handle = format!(
            "<a href=\"{}\">{}</a>",
            escape_html(&item_href_incoming(escalation)),
            escape_html(&escalation.reference)
        );
        let forge = match &link {
            Some(url) => format!(
                " Forge: <a href=\"{}\">open on the forge</a>",
                escape_html(url)
            ),
            None => String::new(),
        };
        let evidence = if escalation.evidence.is_empty() {
            String::new()
        } else {
            format!(
                " Audit: {}",
                escalation
                    .evidence
                    .iter()
                    .map(|line| escape_html(line))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        out.push_str(&format!(
            "<li>{handle} escalated to you &mdash; {} Proposed: {}{evidence}{forge}</li>\n",
            escape_html(&escalation.summary),
            escape_html(&escalation.proposed_action),
        ));
    }
    out.push_str("</ul>\n");
    out.push_str(&format!(
        "<p>{}</p>\n",
        incoming_poll_line(snapshot, now_unix())
    ));
    out
}

/// The in-progress section: the items holding a live assignment
/// lock, with the lock holder and step. The predicates are the
/// status view's, so the two surfaces cannot drift.
fn render_in_progress_at(snapshot: &QueueSnapshot, now: u64) -> String {
    let entries = in_progress_entries(&snapshot.entries);
    let records = in_progress_records(&snapshot.reviews);
    let orphans = dispatch_orphan_entries(&snapshot.entries);
    // A batch run holds its lock on the batch record with
    // member locks empty: the batch rows stand beside the
    // entries and records, or the section reads idle
    // mid-batch. An unfinished entry spawn beside no lock
    // stands too, like the status view.
    let batches = in_progress_batches(&snapshot.batches);
    let spawn_only: Vec<_> = snapshot
        .entries
        .iter()
        .filter(|entry| entry.lock.is_none())
        .filter_map(|entry| entry.unfinished_spawn().map(|spawn| (entry, spawn)))
        .collect();
    let mut out = format!(
        "<h2>In progress ({})</h2>\n",
        entries.len() + records.len() + orphans.len() + batches.len() + spawn_only.len()
    );
    if entries.is_empty()
        && records.is_empty()
        && orphans.is_empty()
        && batches.is_empty()
        && spawn_only.is_empty()
    {
        out.push_str("<p>Nothing in progress.</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for (entry, lock) in entries {
        let step = lock.step.as_deref().unwrap_or("no step yet");
        let staleness = lock_staleness_label(lock, now)
            .map(|label| format!(" &mdash; {}", escape_html(&label)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; {} &mdash; {}{}{}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&lock.locked_by),
            escape_html(step),
            builds::running(entry, now),
            staleness,
        ));
    }
    for (record, lock) in records {
        let step = lock.step.as_deref().unwrap_or("no step yet");
        let staleness = lock_staleness_label(lock, now)
            .map(|label| format!(" &mdash; {}", escape_html(&label)))
            .unwrap_or_default();
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; {} &mdash; {}{}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&lock.locked_by),
            escape_html(step),
            staleness,
        ));
    }
    for (entry, intent) in orphans {
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> dispatch-intent orphan &mdash; run {} &mdash; backend {} &mdash; recorded {}</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&intent.run_id),
            intent.backend.as_str().unwrap_or("none"),
            escape_html(&format_cycle_time(&intent.recorded_at)),
        ));
    }
    for batch in batches {
        match &batch.lock {
            Some(lock) => {
                let step = lock.step.as_deref().unwrap_or("no step yet");
                let staleness = lock_staleness_label(lock, now)
                    .map(|label| format!(" &mdash; {}", escape_html(&label)))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "<li>batch:{} in progress &mdash; {} &mdash; {}{}</li>\n",
                    escape_html(&batch.id),
                    escape_html(&lock.locked_by),
                    escape_html(step),
                    staleness,
                ));
            }
            None => {
                let spawn = batch
                    .spawn_record
                    .as_ref()
                    .expect("in-progress batch without a lock carries a spawn");
                out.push_str(&format!(
                    "<li>batch:{} in progress &mdash; spawn run {} unfinished</li>\n",
                    escape_html(&batch.id),
                    escape_html(&spawn.run_id),
                ));
            }
        }
    }
    for (entry, spawn) in spawn_only {
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> in progress &mdash; spawn run {} unfinished</li>\n",
            escape_html(&item_href_updater(entry)),
            escape_html(&entry.package),
            escape_html(&spawn.run_id),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The parked section: the escalated review records with their
/// reconciliation state. The predicate is the status view's, so
/// the two surfaces cannot drift.
fn render_parked_section(snapshot: &QueueSnapshot) -> String {
    let parked = parked_records(&snapshot.reviews);
    let mut out = format!("<h2>Parked ({})</h2>\n", parked.len());
    if parked.is_empty() {
        out.push_str("<p>Nothing parked.</p>\n");
        return out;
    }
    out.push_str("<ul>\n");
    for record in parked {
        let state = match freshcrab::review_queue::parked_follow_up_intent(record) {
            Some(intent) => format!("intent {intent} (reconcile candidate)"),
            None => {
                let reason = record
                    .escalation_reason
                    .as_deref()
                    .map(public_ask)
                    .unwrap_or_else(|| "no reason recorded".to_string());
                format!("no follow-up intent: {reason}")
            }
        };
        out.push_str(&format!(
            "<li><a href=\"{}\">{}</a> parked &mdash; {}</li>\n",
            escape_html(&item_href_reviewer(record)),
            escape_html(&record.location()),
            escape_html(&state),
        ));
    }
    out.push_str("</ul>\n");
    out
}

/// The orphaned section: the non-terminal review records whose
/// instance left the config, grouped under the missing instance
/// with the credential source each instance's records name. The
/// predicate is the status view's, so the two surfaces cannot
/// drift. When the instance scan failed (`present` is None) the
/// section says so instead of guessing: a GitHub record would
/// read as orphaned on an empty present set.
fn render_orphaned_section(snapshot: &QueueSnapshot, present: Option<&HashSet<String>>) -> String {
    let Some(present) = present else {
        return "<h2>Orphaned</h2>\n<p>Instance scan unavailable — orphaned state unknown.</p>\n"
            .to_string();
    };
    let orphaned = orphaned_records(&snapshot.reviews, present);
    let total: usize = orphaned.values().map(Vec::len).sum();
    let mut out = format!(
        "<h2>Orphaned ({total} on {} missing instance(s))</h2>\n",
        orphaned.len()
    );
    if total == 0 {
        out.push_str("<p>Nothing orphaned.</p>\n");
        return out;
    }
    for (instance, records) in &orphaned {
        let sources = credential_sources(records);
        let sources = if sources.is_empty() {
            "unknown".to_string()
        } else {
            sources.join(", ")
        };
        out.push_str(&format!(
            "<h3>orphaned instance {}: {} record(s), credential source: {}</h3>\n<ul>\n",
            escape_html(instance),
            records.len(),
            escape_html(&sources),
        ));
        for record in records {
            out.push_str(&format!(
                "<li><a href=\"{}\">{}</a> orphaned &mdash; instance {} not in the current scan</li>\n",
                escape_html(&item_href_reviewer(record)),
                escape_html(&record.location()),
                escape_html(&record.instance),
            ));
        }
        out.push_str("</ul>\n");
    }
    out
}

/// Render the budget panel as HTML: the month and today
/// lines, the pacing line, live reservations, the
/// review-action caps with cap-reached marking, the daily SR
/// cap, the degraded warning when the observer is degraded.
pub fn render_budget_panel(panel: &BudgetPanel) -> String {
    let snapshot = &panel.snapshot;
    let mut out = String::new();
    out.push_str(&format!(
        "<div id=\"budget-spend\"><h2>Budget — {}</h2>\n",
        escape_html(&snapshot.month)
    ));
    let (spent_tokens, spent_micros) = snapshot.spent_month;
    let (token_cap, money_cap) = snapshot.month_caps;
    let spent_tokens = grouped_tokens(spent_tokens);
    let cap_tokens = format_cap_with(token_cap, grouped_tokens);
    let cap_money = format_cap_with(money_cap, format_micros);
    out.push_str(&format!(
        "<p>month {spent_tokens}/{cap_tokens} tokens, {}/{cap_money}</p>\n",
        format_micros(spent_micros)
    ));
    let (today_tokens, today_micros) = snapshot.spent_today;
    let (allowance_tokens, allowance_micros) = snapshot.daily_allowances;
    let today_tokens = grouped_tokens(today_tokens);
    let allowance_tokens = format_cap_with(allowance_tokens, grouped_tokens);
    let allowance_money = format_cap_with(allowance_micros, format_micros);
    out.push_str(&format!(
        "<p>today {today_tokens}/{allowance_tokens} tokens, {}/{allowance_money}</p>\n",
        format_micros(today_micros)
    ));
    let (pacing_tokens, pacing_micros, days_remaining) = snapshot.pacing;
    if pacing_tokens.is_some() || pacing_micros.is_some() {
        let pacing_tokens = format_cap_with(pacing_tokens, grouped_tokens);
        let pacing_money = format_cap_with(pacing_micros, format_micros);
        let days = if days_remaining == 1 {
            "1 day".to_string()
        } else {
            format!("{days_remaining} days")
        };
        out.push_str(&format!(
            "<p>pacing {pacing_tokens} tokens ({pacing_money}) over {days} remaining</p>\n"
        ));
    }
    let (reserved_tokens, reserved_micros) = snapshot.reserved;
    if reserved_tokens == 0 && reserved_micros == 0 {
        out.push_str("<p>live reservations: none</p>\n");
    } else {
        out.push_str(&format!(
            "<p>live reservations: {} tokens ({})</p>\n",
            grouped_tokens(reserved_tokens),
            format_micros(reserved_micros)
        ));
    }
    out.push_str("<p>Package Spend (attributed metered rows only, same names combined): ");
    for (period, label, rows) in [
        ("today", "Today", &snapshot.attribution_today),
        ("month", "This Month", &snapshot.attribution_month),
    ] {
        out.push_str(&format!("<a href=\"/budget?period={period}\">{label}</a>"));
        if rows.is_empty() {
            out.push_str(" (unavailable)");
        }
        if period == "today" {
            out.push_str(" · ");
        }
    }
    out.push_str("</p>\n");
    if spend::inline_breakdown(&snapshot.attribution_today) {
        out.push_str(
            "<h3>By package and phase today (metered use, truncated to cents)</h3>\n<ul>\n",
        );
        for row in &snapshot.attribution_today {
            out.push_str(&format!(
                "<li>{} {} {}/{}: {} fresh + {} cached tokens ({})</li>\n",
                escape_html(&row.package),
                escape_html(&row.step),
                escape_html(&row.model),
                escape_html(&row.backend),
                grouped_tokens(row.input.saturating_add(row.output)),
                grouped_tokens(row.cache_read.saturating_add(row.cache_write)),
                format_micros(row.cost_micros),
            ));
        }
        out.push_str("</ul>\n");
    }
    if spend::inline_breakdown(&snapshot.attribution_month) {
        out.push_str(
            "<h3>By package and phase this month (metered use, truncated to cents)</h3>\n<ul>\n",
        );
        for row in &snapshot.attribution_month {
            out.push_str(&format!(
                "<li>{} {} {}/{}: {} fresh + {} cached tokens ({})</li>\n",
                escape_html(&row.package),
                escape_html(&row.step),
                escape_html(&row.model),
                escape_html(&row.backend),
                grouped_tokens(row.input.saturating_add(row.output)),
                grouped_tokens(row.cache_read.saturating_add(row.cache_write)),
                format_micros(row.cost_micros),
            ));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</div>\n");
    let mut kinds = String::new();
    for row in &panel.caps {
        if !kinds.is_empty() {
            kinds.push_str(", ");
        }
        kinds.push_str(&format!(
            "{} {}/{}",
            row.kind,
            row.used,
            format_cap(row.day_cap)
        ));
        if row.cap_reached {
            kinds.push_str(" (cap reached)");
        }
    }
    let total = format!("total {}/{}", panel.total_used, format_cap(panel.total_cap));
    let total = if panel.total_reached {
        format!("{total} (cap reached)")
    } else {
        total
    };
    out.push_str(&format!(
        "<p>Review action caps today: {kinds} — {total}</p>\n"
    ));
    let sr = format!(
        "{} filed today / {}",
        panel.srs_filed_today,
        format_cap(panel.daily_sr_cap.map(|cap| cap as usize))
    );
    let sr = if panel.daily_sr_cap_reached {
        format!("{sr} (cap reached)")
    } else {
        sr
    };
    out.push_str(&format!("<p>Daily SR cap: {sr}</p>\n"));
    if let Some(degraded) = &panel.degraded {
        out.push_str(&format!(
            "<p><mark>warning: budget ledger degraded: {}</mark></p>\n",
            escape_html(degraded)
        ));
    }
    if let Some(warning) = &panel.config_warning {
        out.push_str(&format!(
            "<p><mark>warning: {}</mark></p>\n",
            escape_html(warning)
        ));
    }
    out
}

pub fn render_dispatch(panel: &BudgetPanel) -> String {
    let mut out = String::new();
    match &panel.last_cycle {
        Some(dispatch) => {
            out.push_str(&format!(
                "<h2>Last cycle dispatch: {}</h2>\n<ul>\n",
                escape_html(&format_cycle_time(&dispatch.at))
            ));
            for (key, counts) in &dispatch.by_forge {
                let legs = freshcrab::dispatcher::dispatch_legs(counts)
                    .iter()
                    .map(|(label, n)| format!("{n} {label}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("<li>{}: {legs}</li>\n", escape_html(key)));
            }
            out.push_str("</ul>\n");
        }
        None => {
            out.push_str("<h2>Last cycle dispatch</h2>\n<p>None recorded yet.</p>\n");
        }
    }
    out
}

/// The filing-comparison section from the daemon-computed
/// view: the pinned record rendered as the daemon's own view
/// renders it, or the unavailable reason.
fn comparison_html(view: &EntryViewDto) -> String {
    match &view.comparison {
        freshcrab_api::ComparisonViewDto::Current(record) => {
            freshcrab::filing_diff::View::Current(record).html(escape_html)
        }
        freshcrab_api::ComparisonViewDto::Missing(missing) => {
            // The status word is the daemon's ("unavailable"),
            // pinned by its type; the reason is the page text,
            // as served today.
            let reason = &missing.reason;
            format!(
                "<section aria-labelledby=\"filing-diff\"><h2 id=\"filing-diff\">Spec and changelog</h2><p>Unavailable: {}.</p></section>
",
                escape_html(reason)
            )
        }
    }
}

/// The next awaiting item after this one, for the
/// next-item link and the post-decision navigation: the
/// row following this page in the home's order, judged
/// against the same present set as the home — orphaned
/// records included. The last row has no next, and a
/// page whose row is no longer listed (already decided)
/// has none either: navigation returns home instead of
/// looping back to an earlier, already-decided row.
/// Batch and unknown items link to their section, the
/// page that carries them.
fn next_needs_you(
    snapshot: &QueueSnapshot,
    present: Option<&HashSet<String>>,
    current_href: &str,
) -> Option<NeedsYouItem> {
    let items = needs_you_items(snapshot, present, now_unix());
    let position = items.iter().position(|item| item.href == current_href)?;
    items.into_iter().nth(position + 1)
}

/// Reviewer evidence parity from the record fields:
/// forge link, head/draft/mergeable, check (build) state
/// with per-check rows, review/approval state with
/// per-reviewer rows, ruleset tier/rule/version, verdict
/// and forward state. A datum the record does not carry
/// (diff stat) says so and links to the forge instead of
/// inventing a number.
fn reviewer_evidence_html(record: &freshcrab::review_queue::ReviewRecord) -> String {
    let mut out = String::from(
        "<section aria-labelledby=\"evidence\"><h2 id=\"evidence\">Evidence</h2>\n<dl>\n",
    );
    let or_absent = |value: &str| {
        if value.is_empty() {
            "not in record".to_string()
        } else {
            value.to_string()
        }
    };
    item_field(&mut out, "Title", &or_absent(&record.title));
    item_field(&mut out, "Author", &or_absent(&record.author));
    item_field(&mut out, "Head", &or_absent(&record.head));
    item_field(
        &mut out,
        "Draft",
        match record.draft {
            Some(true) => "yes",
            Some(false) => "no",
            None => "not in record",
        },
    );
    item_field(
        &mut out,
        "Mergeable",
        match record.mergeable {
            Some(true) => "yes",
            Some(false) => "no",
            None => "not in record",
        },
    );
    item_field(
        &mut out,
        "Checks (build state)",
        &or_absent(&record.check_state),
    );
    item_field(&mut out, "Review state", &or_absent(&record.review_state));
    item_field(
        &mut out,
        "Approval",
        &match (&record.approval_approver, &record.approval_at) {
            (Some(approver), Some(at)) => format!("{approver} at {at}"),
            (Some(approver), None) => approver.clone(),
            _ => "no approval recorded".to_string(),
        },
    );
    item_field(&mut out, "Tier", &or_absent(&record.tier));
    item_field(
        &mut out,
        "Matched rule",
        record.matched_rule.as_deref().unwrap_or("none"),
    );
    item_field(
        &mut out,
        "Ruleset version",
        record.ruleset_version.as_deref().unwrap_or("not in record"),
    );
    item_field(
        &mut out,
        "Ruleset action",
        record.action.as_deref().unwrap_or("not in record"),
    );
    item_field(
        &mut out,
        "Verdict",
        &match &record.verdict {
            Some(verdict) if !record.verdict_grader.is_empty() => {
                format!("{verdict} (graded by {})", record.verdict_grader)
            }
            Some(verdict) => verdict.clone(),
            None => "no verdict recorded".to_string(),
        },
    );
    item_field(
        &mut out,
        "Forward verdict",
        record.forward_verdict.as_deref().unwrap_or("not decided"),
    );
    if !record.asked_reviewers.is_empty() || !record.asked_teams.is_empty() {
        let mut asked = record.asked_reviewers.clone();
        asked.extend(record.asked_teams.iter().cloned());
        item_field(&mut out, "Review asked from", &asked.join(", "));
    }
    if !record.assignees.is_empty() {
        item_field(&mut out, "Assignees", &record.assignees.join(", "));
    }
    out.push_str("</dl>\n");
    if !record.checks.is_empty() {
        out.push_str("<h3>Checks</h3><ul>\n");
        for check in &record.checks {
            out.push_str(&format!(
                "<li>{}{}: {}</li>\n",
                escape_html(&check.name),
                if check.app.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", escape_html(&check.app))
                },
                escape_html(&check.state),
            ));
        }
        out.push_str("</ul>\n");
    }
    if !record.reviews.is_empty() {
        out.push_str("<h3>Reviews</h3><ul>\n");
        for review in &record.reviews {
            out.push_str(&format!(
                "<li>{}: {}</li>\n",
                escape_html(&review.reviewer),
                escape_html(&review.state),
            ));
        }
        out.push_str("</ul>\n");
    }
    match submission_url(&record.reference, &record.instance, &record.instance_url) {
        Some(link) => out.push_str(&format!(
            "<p>Diff stat is not in the record — <a href=\"{}\">open on the forge</a> for the diff.</p>\n",
            escape_html(&link)
        )),
        None => out.push_str("<p>Diff stat and forge link are not in the record.</p>\n"),
    }
    if let Some(signals) = &record.signal_snapshot {
        let json = serde_json::to_string_pretty(signals).unwrap_or_else(|_| "{}".to_string());
        out.push_str(&format!(
            "<details><summary>Ruleset signals</summary>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Ruleset signals\"><pre translate=\"no\">{}</pre></section></details>\n",
            escape_html(&json)
        ));
    }
    out.push_str("</section>\n");
    out
}

/// The item page, decision-first for every kind: the ask
/// as headline, the evidence, the decision form, then
/// everything else (fields, priority, log, spend, raw
/// record) collapsed.
pub fn render_item(
    snapshot: &QueueSnapshot,
    config: &Config,
    item: Item<'_>,
    entry_view: Option<&EntryViewDto>,
    worker_log: Option<&WorkerLogPageDto>,
    loopback_caller: bool,
    present: Option<&HashSet<String>>,
) -> String {
    // Incoming escalations render through their own
    // decision page (forge action, no local form); the
    // lookup and route are the one shared item path.
    if let Item::Incoming(escalation) = item {
        return render_incoming_item(snapshot, config, escalation, present);
    }
    let current_href = match &item {
        Item::Updater(entry) => item_href_updater(entry),
        Item::Reviewer(record) => item_href_reviewer(record),
        Item::Incoming(_) => unreachable!("incoming returned above"),
    };
    let mut out = page_start("item");
    out.push_str("<p><a href=\"/?tab=needs-you\">← Needs you</a>");
    if let Some(next) = next_needs_you(snapshot, present, &current_href) {
        out.push_str(&format!(
            " · <a data-next-item href=\"{}\">Next needing you: {} →</a>",
            escape_html(&next.href),
            escape_html(&next.reference),
        ));
    }
    out.push_str("</p>\n");
    match item {
        Item::Updater(entry) => {
            let (priority, overridden) = config
                .effective_priority_with_override(&entry.package, entry.kind.default_priority());
            out.push_str(&format!(
                "<h1 translate=\"no\">{}</h1>\n",
                escape_html(&entry.package)
            ));
            let ask = entry_ask(entry)
                .or_else(|| {
                    entry
                        .pending_filing
                        .as_ref()
                        .filter(|_| entry.testing)
                        .map(|_| format!("Approve held filing for {}?", entry.package))
                })
                .unwrap_or_else(|| {
                    format!(
                        "{} {} → {} ({})",
                        entry.package,
                        entry.factory_version,
                        entry.upstream_version,
                        update_kind_str(entry.kind)
                    )
                });
            out.push_str(&format!("<p><strong>{}</strong></p>\n", escape_html(&ask)));
            // Evidence.
            out.push_str(
                "<section aria-labelledby=\"evidence\"><h2 id=\"evidence\">Evidence</h2>\n<dl>\n",
            );
            item_field(
                &mut out,
                "Version",
                &format!("{} → {}", entry.factory_version, entry.upstream_version),
            );
            item_field(&mut out, "State", &entry.status);
            item_field(&mut out, "Kind", update_kind_str(entry.kind));
            item_field(&mut out, "Instance", &entry.instance);
            item_field(&mut out, "Source", &entry.source);
            item_field(&mut out, "Target", &entry.target.to_string());
            if !entry.cves.is_empty() {
                item_field(&mut out, "CVEs", &entry.cves.join(", "));
            }
            if let Some(filing) = &entry.pending_filing {
                item_field(&mut out, "Held filing", &held_filing_summary(filing));
            }
            out.push_str("</dl>\n");
            if let Some(view) = entry_view {
                ocr::View::render_dto(&mut out, &view.ocr);
                out.push_str(&comparison_html(view));
            }
            out.push_str(&builds::details(entry, now_unix()));
            if let Some(link) = forge_link_entry(entry) {
                out.push_str(&format!(
                    "<p>Forge: <a href=\"{}\">{}</a></p>\n",
                    escape_html(&link),
                    escape_html(&link)
                ));
            }
            out.push_str("</section>\n");
            // Decision.
            let decision = entry_view
                .and_then(|view| view.decision.as_ref())
                .filter(|decision| !decision.decision_revision.trim().is_empty());
            match decision {
                Some(decision) => {
                    out.push_str(&updater_decision_html(entry, decision, loopback_caller))
                }
                None if entry.testing && entry.pending_filing.is_some() => {
                    out.push_str(
                        "<p>Held filing: approval binds the exact filing tree and is recorded \
                         through the decide path; no revision-bound approval form exists for \
                         held filings yet, so this page offers no button that could approve \
                         a different filing than the one summarized above.</p>\n",
                    );
                }
                None => {}
            }
            run_controls::render(
                &mut out,
                entry,
                entry_view.and_then(|v| v.worker_control.as_ref()),
                loopback_caller,
            );
            // Rest, collapsed.
            out.push_str("<details><summary>Details</summary>\n<dl>\n");
            item_field(
                &mut out,
                "Queue",
                queue_of_entry(entry, &snapshot.hygiene_watched),
            );
            item_field(
                &mut out,
                "Priority",
                &format!(
                    "{}{}",
                    priority.as_str(),
                    if overridden { " (override)" } else { "" }
                ),
            );
            item_field(
                &mut out,
                "Testing",
                if entry.testing { "yes" } else { "no" },
            );
            item_field(&mut out, "SR id", entry.sr_id.as_deref().unwrap_or("—"));
            item_field(
                &mut out,
                "Escalation reason",
                entry.escalation_reason.as_deref().unwrap_or("—"),
            );
            item_field(&mut out, "Created", &format_cycle_time(&entry.created_at));
            item_field(&mut out, "Updated", &format_cycle_time(&entry.updated_at));
            if let Some(lock) = &entry.lock {
                item_field(&mut out, "Lock holder", &lock.locked_by);
                item_field(
                    &mut out,
                    "Lock step",
                    lock.step.as_deref().unwrap_or("no step yet"),
                );
            }
            out.push_str("</dl>\n");
            out.push_str(&priority_html(&entry.package, priority, overridden));
            item_log::render(&mut out, &item, worker_log);
            out.push_str(&format!(
                "<p><a href=\"{}\">Package spend this month (all runs and instances)</a></p>\n",
                spend::href("month", Some(&entry.package), 1)
            ));
            if let Some(filing) = &entry.pending_filing {
                let filing_json =
                    serde_json::to_string_pretty(filing).unwrap_or_else(|_| "{}".to_string());
                out.push_str(&format!(
                    "<details><summary>Raw filing</summary>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Pending filing\"><pre translate=\"no\">{}</pre></section></details>\n",
                    escape_html(&filing_json)
                ));
            }
            let json = Response::pretty_json(entry);
            out.push_str("<details><summary>Full record</summary>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Full record\"><pre translate=\"no\">");
            out.push_str(&escape_html(&json));
            out.push_str("</pre></section></details>\n</details>\n");
        }
        Item::Incoming(_) => unreachable!("incoming returned above"),
        Item::Reviewer(record) => {
            let default = if record.hotfix {
                Priority::Hotfix
            } else {
                Priority::Routine
            };
            let (priority, overridden) =
                config.effective_priority_with_override(&record.reference, default);
            out.push_str(&format!(
                "<h1 translate=\"no\">{} {}</h1>\n",
                escape_html(&record.instance),
                escape_html(&record.reference)
            ));
            let ask = record
                .manual_handling_reason()
                .map(|reason| public_ask(&reason))
                .or_else(|| {
                    record
                        .prepared_action
                        .as_ref()
                        .filter(|prepared| !prepared.is_approved())
                        .map(|prepared| format!("Approve prepared {}?", prepared.kind))
                })
                .or_else(|| held_forward(record).then(|| "Approve held forward?".to_string()))
                .unwrap_or_else(|| {
                    if record.title.is_empty() {
                        record.reference.clone()
                    } else {
                        record.title.clone()
                    }
                });
            out.push_str(&format!("<p><strong>{}</strong></p>\n", escape_html(&ask)));
            out.push_str(&reviewer_evidence_html(record));
            if record.prepared_action.is_some() {
                out.push_str(&prepared_action_html(record));
            }
            // No revision, no form: a legacy escalated record
            // exposes no decision actions until re-escalated.
            if freshcrab::api::review_decision_revision(record).is_some() {
                out.push_str(&review_decision_html(record));
            } else if record.needs_manual_handling() {
                out.push_str(
                    "<p>No decision form: this escalation carries no decision revision, \
                     so a decision here could bind the wrong question. It re-escalates \
                     with a revision on the next cycle.</p>\n",
                );
            }
            out.push_str("<details><summary>Details</summary>\n<dl>\n");
            item_field(&mut out, "Queue", queue_of_record(record));
            item_field(&mut out, "State", &record.status);
            item_field(&mut out, "Instance", &record.instance);
            item_field(&mut out, "Backend", &record.backend);
            item_field(
                &mut out,
                "Priority",
                &format!(
                    "{}{}",
                    priority.as_str(),
                    if overridden { " (override)" } else { "" }
                ),
            );
            item_field(&mut out, "Kind", if record.hotfix { "hotfix" } else { "—" });
            item_field(&mut out, "Hold", if record.hold { "yes" } else { "no" });
            item_field(
                &mut out,
                "Cooldown until",
                record
                    .cooldown_until
                    .as_deref()
                    .map(format_cycle_time)
                    .as_deref()
                    .unwrap_or("—"),
            );
            item_field(
                &mut out,
                "Grace until",
                record
                    .grace_until
                    .as_deref()
                    .map(format_cycle_time)
                    .as_deref()
                    .unwrap_or("—"),
            );
            item_field(&mut out, "Created", &format_cycle_time(&record.created_at));
            item_field(&mut out, "Updated", &format_cycle_time(&record.updated_at));
            if let Some(lock) = &record.lock {
                item_field(&mut out, "Lock holder", &lock.locked_by);
                item_field(
                    &mut out,
                    "Lock step",
                    lock.step.as_deref().unwrap_or("no step yet"),
                );
            }
            out.push_str("</dl>\n");
            out.push_str(&priority_html(&record.reference, priority, overridden));
            item_log::render(&mut out, &item, worker_log);
            if let Some(link) =
                submission_url(&record.reference, &record.instance, &record.instance_url)
            {
                out.push_str(&format!(
                    "<p>Forge: <a href=\"{}\">{}</a></p>\n",
                    escape_html(&link),
                    escape_html(&link)
                ));
            }
            let json = Response::pretty_json(record);
            out.push_str("<details><summary>Full record</summary>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Full record\"><pre translate=\"no\">");
            out.push_str(&escape_html(&json));
            out.push_str("</pre></section></details>\n</details>\n");
        }
    }
    out.push_str(PAGE_END);
    out
}

/// The incoming item page, decision-first like every other
/// kind: the proposed action as headline, the evidence,
/// then the decision — which happens on the forge, because
/// freshcrab owns no record of this work and no local
/// endpoint records a decision for it. The page offers the
/// forge action and invents no form.
pub fn render_incoming_item(
    snapshot: &QueueSnapshot,
    config: &Config,
    escalation: &freshcrab::review_queue::IncomingEscalation,
    present: Option<&HashSet<String>>,
) -> String {
    let current_href = item_href_incoming(escalation);
    let mut out = page_start("item");
    out.push_str("<p><a href=\"/?tab=needs-you\">← Needs you</a>");
    if let Some(next) = next_needs_you(snapshot, present, &current_href) {
        out.push_str(&format!(
            " · <a data-next-item href=\"{}\">Next needing you: {} →</a>",
            escape_html(&next.href),
            escape_html(&next.reference),
        ));
    }
    out.push_str("</p>\n");
    out.push_str(&format!(
        "<h1 translate=\"no\">{} {}</h1>\n",
        escape_html(&escalation.instance),
        escape_html(&escalation.reference)
    ));
    let ask = if escalation.proposed_action.trim().is_empty() {
        escalation.summary.clone()
    } else {
        escalation.proposed_action.clone()
    };
    out.push_str(&format!("<p><strong>{}</strong></p>\n", escape_html(&ask)));
    out.push_str("<section aria-labelledby=\"evidence\"><h2 id=\"evidence\">Evidence</h2>\n<dl>\n");
    item_field(&mut out, "Summary", &escalation.summary);
    if !escalation.title.is_empty() {
        item_field(&mut out, "Title", &escalation.title);
    }
    if !escalation.author.is_empty() {
        item_field(&mut out, "Author", &escalation.author);
    }
    item_field(&mut out, "Kind", &escalation.kind);
    item_field(&mut out, "Instance", &escalation.instance);
    item_field(
        &mut out,
        "Waiting since",
        &format_cycle_time(&escalation.first_seen_unix.to_string()),
    );
    out.push_str("</dl>\n");
    if !escalation.evidence.is_empty() {
        out.push_str("<ul>\n");
        for line in &escalation.evidence {
            out.push_str(&format!("<li>{}</li>\n", escape_html(line)));
        }
        out.push_str("</ul>\n");
    }
    out.push_str("</section>\n");
    out.push_str(
        "<section aria-labelledby=\"decision-incoming\"><h2 id=\"decision-incoming\">Decision</h2>\n",
    );
    out.push_str(&format!(
        "<p>Incoming trust is {}: freshcrab escalates this to you and acts on \
         nothing. The decision happens on the forge; no local form records it.</p>\n",
        config.trust.incoming.label()
    ));
    match freshcrab::notify::incoming_external_url(
        &escalation.reference,
        &escalation.instance,
        &escalation.instance_url,
        escalation.external_url.as_deref(),
    ) {
        Some(url) => out.push_str(&format!(
            "<p><a href=\"{}\">Act on the forge — {}</a></p>\n",
            escape_html(&url),
            escape_html(&ask)
        )),
        None => out
            .push_str("<p>No forge page is named in the record; act in the instance above.</p>\n"),
    }
    out.push_str("</section>\n");
    out.push_str("<details><summary>Details</summary>\n<dl>\n");
    item_field(&mut out, "Reference", &escalation.reference);
    item_field(&mut out, "Instance URL", &escalation.instance_url);
    if let Some(request_id) = escalation.request_id {
        item_field(&mut out, "Request", &request_id.to_string());
    }
    out.push_str("</dl>\n");
    let json = Response::pretty_json(escalation);
    out.push_str("<details><summary>Full record</summary>\n<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Full record\"><pre translate=\"no\">");
    out.push_str(&escape_html(&json));
    out.push_str("</pre></section></details>\n</details>\n");
    out.push_str(PAGE_END);
    out
}

/// The priority form on the item page: the current effective
/// priority checked, posting `{handle, priority}` to the
/// same endpoint the `prioritize` CLI records through. The
/// handle is the package for an updater entry and the
/// reference for a review record, the two handle shapes the
/// endpoint stores overrides for.
fn priority_html(handle: &str, current: Priority, overridden: bool) -> String {
    let mut out = String::from(
        "<section aria-labelledby=\"priority-override\"><h2 id=\"priority-override\">Priority</h2>\n",
    );
    out.push_str(&format!(
        "<p>Effective priority: {}{}. Setting one stores an override for <code translate=\"no\">{}</code>.</p>\n",
        current.as_str(),
        if overridden { " (override)" } else { "" },
        escape_html(handle),
    ));
    out.push_str("<form method=\"post\" data-priority=\"/api/priority\">\n");
    out.push_str(&format!(
        "<input type=\"hidden\" name=\"handle\" value=\"{}\">\n",
        escape_html(handle)
    ));
    out.push_str("<fieldset><legend>Priority</legend>\n");
    for priority in [Priority::Security, Priority::Hotfix, Priority::Routine] {
        out.push_str(&format!(
            "<label><input type=\"radio\" name=\"priority\" value=\"{0}\" required{1}> {0}</label>\n",
            priority.as_str(),
            if priority == current { " checked" } else { "" },
        ));
    }
    out.push_str("</fieldset>\n");
    out.push_str(
        "<button type=\"submit\" disabled>Save priority locally</button> <span data-result role=\"status\"></span>\n</form>\n",
    );
    out.push_str("</section>\n");
    out
}

/// Interactive review for one escalated updater entry: the
/// escalation reason and time, the handoff options as choices
/// (or a free-text answer), and the same decide endpoint the
/// CLI records through, bound by decision revision.
fn updater_decision_html(
    entry: &freshcrab::queue::QueueEntry,
    decision: &freshcrab_api::DecisionViewDto,
    loopback_caller: bool,
) -> String {
    let mut out = String::from(
        "<section aria-labelledby=\"decision-updater\"><h2 id=\"decision-updater\">Decision</h2>\n",
    );
    if let Some(reason) = &decision.escalation_reason {
        out.push_str(&format!(
            "<p>Escalation reason: {}</p>\n",
            escape_html(reason)
        ));
    }
    if let Some(at) = &decision.escalated_at {
        out.push_str(&format!(
            "<p>Escalated at {}</p>\n",
            escape_html(&format_cycle_time(at))
        ));
    }
    out.push_str("<form method=\"post\" data-decide=\"/api/decide\">\n");
    out.push_str(&format!(
        "<input type=\"hidden\" name=\"package\" value=\"{}\">\n<input type=\"hidden\" name=\"instance\" value=\"{}\">\n<input type=\"hidden\" name=\"decision_revision\" value=\"{}\">\n",
        escape_html(&entry.package),
        escape_html(&entry.instance),
        escape_html(&decision.decision_revision),
    ));
    if decision.options.is_empty() {
        out.push_str("<label>Decision <input type=\"text\" name=\"decision\" required></label>\n");
    } else {
        out.push_str("<fieldset><legend>Decision</legend>\n");
        for option in &decision.options {
            out.push_str(&format!(
                "<label><input type=\"radio\" name=\"decision\" value=\"{}\" required> {}</label>\n",
                escape_html(option),
                escape_html(option),
            ));
        }
        out.push_str("</fieldset>\n");
    }
    // Decided-by defaults to the dashboard operator; the
    // operator never types their own name to decide. The
    // audit value distinguishes the loopback dashboard from
    // a signed-in remote operator — the identity the UI
    // actually knows — instead of one indistinguishable
    // surface name for both.
    let decided_by = if loopback_caller {
        "dashboard (loopback)"
    } else {
        "dashboard (signed-in operator)"
    };
    out.push_str(&format!(
        "<input type=\"hidden\" name=\"decided_by\" value=\"{decided_by}\">\n"
    ));
    out.push_str(
        "<button type=\"submit\" disabled>Record decision locally (next cycle acts on it)</button> <span data-result role=\"status\"></span>\n</form>\n",
    );
    out.push_str("</section>\n");
    out
}

/// One prepared audit action: the exact prepared body
/// (editable for executable kinds), the audit evidence,
/// and approve/dismiss clicks bound by the prepared
/// revision. Approval records the click; the next cycle
/// executes through the same arm after revalidation. A
/// prepared escalation is evidence beside the human
/// decision form — dismiss only, no executable act.
fn prepared_action_html(record: &freshcrab::review_queue::ReviewRecord) -> String {
    let Some(prepared) = &record.prepared_action else {
        return String::new();
    };
    let mut out = String::from(
        "<section aria-labelledby=\"prepared-action\"><h2 id=\"prepared-action\">Prepared action (audit trust)</h2>\n",
    );
    out.push_str(&format!(
        "<p>Prepared {} ({}){}: nothing has been posted. {}</p>\n",
        escape_html(&prepared.kind),
        escape_html(&prepared.state),
        if prepared.edited { ", edited" } else { "" },
        if prepared.is_executable() {
            "Approving records your click; the next cycle executes after revalidating head, binding, authority, and budget. The preview below is scrubbed where private content stands: approving untouched posts the original prepared body exactly; editing posts your edited text exactly, redactions included unless you replace them."
        } else {
            "Recommendation evidence for the human decision below; accept, decline, and merge stay human-only."
        },
    ));
    if !prepared.evidence.is_empty() {
        out.push_str("<ul>\n");
        for line in &prepared.evidence {
            out.push_str(&format!("<li>{}</li>\n", escape_html(line)));
        }
        out.push_str("</ul>\n");
    }
    let hidden = format!(
        "<input type=\"hidden\" name=\"instance\" value=\"{}\">\n<input type=\"hidden\" name=\"reference\" value=\"{}\">\n<input type=\"hidden\" name=\"prepared_revision\" value=\"{}\">\n",
        escape_html(&record.instance),
        escape_html(&record.reference),
        escape_html(&prepared.revision),
    );
    if prepared.is_executable() && !prepared.is_approved() {
        out.push_str("<form method=\"post\" data-prepared=\"/api/prepared-action\">\n");
        out.push_str(&hidden);
        out.push_str("<input type=\"hidden\" name=\"action\" value=\"approve\">\n");
        out.push_str(&format!(
            "<label>Prepared body <textarea name=\"body\" data-prepared-body rows=\"10\" cols=\"80\">{}</textarea></label>\n",
            escape_html(&prepared.body)
        ));
        out.push_str(
            "<button type=\"submit\" disabled>Approve prepared action</button> <span data-result role=\"status\"></span>\n</form>\n",
        );
    } else if prepared.is_executable() {
        out.push_str(&format!(
            "<pre>{}</pre>\n<p>Approved; execution runs next cycle after revalidation.</p>\n",
            escape_html(&prepared.body)
        ));
    }
    out.push_str("<form method=\"post\" data-prepared=\"/api/prepared-action\">\n");
    out.push_str(&hidden);
    out.push_str("<input type=\"hidden\" name=\"action\" value=\"dismiss\">\n");
    out.push_str(
        "<button type=\"submit\" disabled>Dismiss prepared action</button> <span data-result role=\"status\"></span>\n</form>\n",
    );
    out.push_str("</section>\n");
    out
}

/// Interactive review for one escalated review record: the
/// existing review-decide kinds only — approved, declined,
/// dismissed — through the same endpoint the CLI records
/// through. No new decision kinds.
fn review_decision_html(record: &freshcrab::review_queue::ReviewRecord) -> String {
    let mut out = String::from(
        "<section aria-labelledby=\"decision-review\"><h2 id=\"decision-review\">Decision</h2>\n",
    );
    if let Some(reason) = &record.escalation_reason {
        out.push_str(&format!(
            "<p>Escalation reason: {}</p>\n",
            escape_html(reason)
        ));
    }
    if let Some(at) = &record.escalated_at {
        out.push_str(&format!(
            "<p>Escalated at {}</p>\n",
            escape_html(&format_cycle_time(at))
        ));
    }
    out.push_str("<form method=\"post\" data-decide=\"/api/review-decide\">\n");
    out.push_str(&format!(
        "<input type=\"hidden\" name=\"instance\" value=\"{}\">\n<input type=\"hidden\" name=\"reference\" value=\"{}\">\n<input type=\"hidden\" name=\"decision_revision\" value=\"{}\">\n",
        escape_html(&record.instance),
        escape_html(&record.reference),
        escape_html(
            &freshcrab::api::review_decision_revision(record).unwrap_or_default()
        ),
    ));
    out.push_str("<fieldset><legend>Decision</legend>\n");
    for (value, label) in [
        ("approved", "Approve — record locally, no forge write"),
        ("declined", "Decline — record locally, no forge write"),
        (
            "dismissed",
            "Dismiss — remove from queue locally, no forge write",
        ),
    ] {
        out.push_str(&format!(
            "<label><input type=\"radio\" name=\"decision\" value=\"{value}\" required> {label}</label>\n"
        ));
    }
    out.push_str("</fieldset>\n");
    out.push_str("<p><small>Keys: <kbd>a</kbd> approve, <kbd>d</kbd> decline (both ask first).</small></p>\n");
    out.push_str(
        "<button type=\"submit\" disabled>Record decision locally (no forge write)</button> <span data-result role=\"status\"></span>\n</form>\n",
    );
    out.push_str("</section>\n");
    out
}

/// One definition-list field on the item page.
fn item_field(out: &mut String, name: &str, value: &str) {
    out.push_str(&format!(
        "<dt>{}</dt><dd>{}</dd>\n",
        escape_html(name),
        escape_html(value)
    ));
}

// The activity view.
//
// The stats are an aggregation over the snapshot's review
// records and updater entries, over a 7 / 30 / 90-day preset or
// a custom range, default 30 days, capped at 90 days back
// (terminal records older than `TERMINAL_RETENTION_DAYS` are
// pruned, so older would silently undercount). Every count
// traces to a recorded field: decided-outcome events are posted
// actions (`action_history`, each entry one event at `at`) plus
// human decisions (`human_decision` at `human_decision_at`); a
// forward decision is a `forward_verdict` at
// `forward_decided_at` on a self-filed record; an SR filing is
// a distinct filed id — an updater entry's `sr_id` at
// `filed_at`, or a self-filed record's `self_filed_id` at
// `self_filed_at` (the decision-ledger leg is not in the
// snapshot, so ledger-only filings are not counted); a cooldown
// expiry is a `cooldown_until` in range that has passed
// (`cooldown_until <= now`) on a self-filed, non-hotfix record.
// Counts are events, not records: one record can carry
// several posted actions plus a human decision, and each counts
// — except `reviewed_records`, which counts distinct records

/// One breakdown as an HTML table: rows sorted by count
/// descending, then name ascending, so the top reasons read
/// first. An empty map renders a "none" line instead of an
/// empty table.
fn breakdown_table(title: &str, map: &BTreeMap<String, u64>) -> String {
    let mut out = String::new();
    out.push_str(&format!("<h2>{}</h2>\n", escape_html(title)));
    if map.is_empty() {
        out.push_str("<p>none</p>\n");
        return out;
    }
    let mut rows: Vec<(&String, &u64)> = map.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    out.push_str(&format!(
        "<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"{}\"><table class=\"narrow\"><thead><tr><th scope=\"col\">Reason</th><th scope=\"col\">Count</th></tr></thead>\n<tbody>\n",
        escape_html(title)
    ));
    for (name, count) in rows {
        out.push_str(&format!(
            "<tr><td>{}</td><td>{}</td></tr>\n",
            escape_html(name),
            count
        ));
    }
    out.push_str("</tbody></table></section>\n");
    out
}

/// One graph series: the per-day percentage a line plots, or
/// None on a day with no denominator.
type ActivitySeries = fn(&DayActivity) -> Option<f64>;

/// The per-day % graph: % accepted, %
/// rejected by us, % rejected to us over the selected range, one
/// line each, from the same per-day aggregation as the table.
/// Server-rendered inline SVG — no JavaScript, no static files,
/// like the rest of the page. A day with no denominator leaves a
/// gap in that line instead of plotting a false 0; the table
/// stays as the exact numbers.
pub fn render_activity_graph(per_day: &[DayActivity]) -> String {
    if per_day.is_empty() {
        return "<p>No days in range.</p>\n".to_string();
    }
    const WIDTH: f64 = 480.0;
    const HEIGHT: f64 = 184.0;
    const LEFT: f64 = 80.0;
    const RIGHT: f64 = 8.0;
    const TOP: f64 = 22.0;
    const BOTTOM: f64 = 40.0;
    let plot_w = WIDTH - LEFT - RIGHT;
    let plot_h = HEIGHT - TOP - BOTTOM;
    let n = per_day.len();
    let x = |i: usize| -> f64 {
        if n <= 1 {
            LEFT + plot_w / 2.0
        } else {
            LEFT + (i as f64) * plot_w / (n - 1) as f64
        }
    };
    let y = |pct: f64| -> f64 { TOP + (100.0 - pct.clamp(0.0, 100.0)) / 100.0 * plot_h };
    // One polyline per contiguous run of defined points; a
    // single defined day renders as a dot, not a line.
    fn polyline(points: &[(f64, f64)], color: &str, dash: &str) -> String {
        match points {
            [] => String::new(),
            [(x, y)] => {
                let shape = match dash {
                    "none" => "<circle r=\"6\"/>",
                    "10 5" => "<rect x=\"-4\" y=\"-4\" width=\"8\" height=\"8\"/>",
                    _ => "<path d=\"M0 -3 3 0 0 3 -3 0Z\"/>",
                };
                format!("<g transform=\"translate({x:.1} {y:.1})\" fill=\"{color}\">{shape}</g>\n")
            }
            [first, .., last] => {
                let pts: Vec<String> = points
                    .iter()
                    .map(|(x, y)| format!("{x:.1},{y:.1}"))
                    .collect();
                format!(
                    "<polyline points=\"{}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"3\" stroke-dasharray=\"{dash}\"/>\n{}{}",
                    pts.join(" "),
                    polyline(&[*first], color, dash),
                    polyline(&[*last], color, dash)
                )
            }
        }
    }
    // Separate plots keep coincident series visible, even on short runs.
    let mut out = String::from(
        "<p>Gaps mean unavailable.</p><section class=\"overflow-auto\" aria-label=\"Daily percentage charts\">",
    );
    let series: [(ActivitySeries, &str, &str, &str); 3] = [
        (
            |d| d.accepted_pct,
            "var(--success)",
            "none",
            "● Accepted (solid)",
        ),
        (
            |d| d.rejected_by_us_pct,
            "var(--danger)",
            "10 5",
            "■ Rejected by us (dashed)",
        ),
        (
            |d| d.rejected_to_us_pct,
            "var(--link)",
            "2 4",
            "◆ Rejected to us (dotted)",
        ),
    ];
    for (get, color, dash, label) in series {
        out.push_str(&format!(
        "<h3>{label}</h3><svg width=\"100%\" fill=\"currentColor\" viewBox=\"0 0 {WIDTH} {HEIGHT}\" role=\"img\" aria-label=\"{label}. See daily table for values.\">\n"
    ));
        for pct in [0.0, 25.0, 50.0, 75.0, 100.0] {
            let gy = y(pct);
            out.push_str(&format!(
            "<line x1=\"{LEFT}\" y1=\"{gy:.1}\" x2=\"{:.1}\" y2=\"{gy:.1}\" stroke=\"var(--line)\"/>\n",
            LEFT + plot_w,
        ));
        }
        let mut run: Vec<(f64, f64)> = Vec::new();
        for (i, day) in per_day.iter().enumerate() {
            match get(day) {
                Some(pct) => run.push((x(i), y(pct))),
                None => {
                    out.push_str(&polyline(&run, color, dash));
                    run.clear();
                }
            }
        }
        out.push_str(&polyline(&run, color, dash));
        if let Some(first) = per_day.first() {
            out.push_str(&format!(
                "<text x=\"{LEFT}\" y=\"{:.1}\">{}</text>\n",
                HEIGHT - 8.0,
                escape_html(&first.date)
            ));
        }
        if n > 1
            && let Some(last) = per_day.last()
        {
            out.push_str(&format!(
                "<text x=\"{:.1}\" y=\"{:.1}\" text-anchor=\"end\">{}</text>\n",
                LEFT + plot_w,
                HEIGHT - 8.0,
                escape_html(&last.date)
            ));
        }
        for pct in [0.0, 25.0, 50.0, 75.0, 100.0] {
            out.push_str(&format!(
                "<text x=\"{}\" y=\"{:.1}\" text-anchor=\"end\">{pct:.0}%</text>",
                LEFT - 10.0,
                y(pct) + 4.0
            ));
        }
        out.push_str("</svg>\n");
    }
    out.push_str("</section>");
    out
}

/// The From/To values the form and the JSON link carry:
/// normally the resolved range the stats cover, but an empty
/// range resolves to (from, from) with days 0, which
/// re-resolves as a 1-day range — so an empty range carries the
/// original custom query instead, which re-resolves to the same
/// empty range. A side the query never named stays absent, so a
/// lone `from` or `to` round-trips too.
fn activity_link_range(
    query: &ActivityQuery,
    stats: &ActivityStats,
) -> (Option<String>, Option<String>) {
    if stats.days == 0 && (query.from.is_some() || query.to.is_some()) {
        (query.from.map(day_key), query.to.map(day_key))
    } else {
        (Some(stats.from.clone()), Some(stats.to.clone()))
    }
}

/// The activity page: the headline percentages, the
/// reason breakdowns, the supporting counts, the per-day table
/// with links to the list view filtered to that day, and the
/// per-day % graph — all from `activity_stats` over the
/// requested range. Store-read, like the dashboard: every value
/// comes from the queue store as of the last poll.
pub fn render_activity(snapshot: &QueueSnapshot, query: &ActivityQuery, now: u64) -> String {
    let (from, to) = resolve_activity_range(query, now);
    let stats = activity_stats(snapshot, from, to, now, query.page);
    activity_page(snapshot, query, &stats, true)
}

fn activity_page(
    _snapshot: &QueueSnapshot,
    query: &ActivityQuery,
    stats: &ActivityStats,
    has_history: bool,
) -> String {
    let preset = query.from.is_none() && query.to.is_none();
    let range_label = if preset {
        // The preset names the lookback; label the days the range
        // actually covers (the same number, unless the retention
        // cap clamped it), with the covered dates in parens.
        format!("last {} days ({} to {})", stats.days, stats.from, stats.to)
    } else {
        format!("{} days ({} to {})", stats.days, stats.from, stats.to)
    };
    let mut out = page_start("activity");
    out.push_str(&format!(
        "<h1>Activity &mdash; {}</h1>\n",
        escape_html(&range_label)
    ));
    out.push_str("<p>[<a href=\"/activity?range=7\">7d</a>] [<a href=\"/activity?range=30\">30d</a>] [<a href=\"/activity?range=90\">90d</a>]</p>\n");
    let (link_from, link_to) = activity_link_range(query, stats);
    out.push_str(
        "<form method=\"get\" action=\"/activity\" autocomplete=\"off\"><div class=\"grid\">\n",
    );
    out.push_str(&format!(
        "<label>From <input type=\"date\" name=\"from\" value=\"{}\"></label>\n",
        escape_html(link_from.as_deref().unwrap_or(""))
    ));
    out.push_str(&format!(
        "<label>To <input type=\"date\" name=\"to\" value=\"{}\"></label>\n",
        escape_html(link_to.as_deref().unwrap_or(""))
    ));
    out.push_str("</div><button type=\"submit\">Show</button>\n</form>\n");
    let rejection_rate = |part, total| {
        pct_or_none(part, total).map_or_else(
            || "unavailable".to_string(),
            |rate| format!("{rate:.1}% ({part} of {total})"),
        )
    };
    out.push_str(&format!(
        "<p>Reviewed {} &nbsp; Rejected by us {} &nbsp; Rejected to us {}</p>\n",
        stats.reviewed,
        rejection_rate(stats.rejected_by_us, stats.reviewed),
        rejection_rate(stats.rejected_to_us, stats.forwards_decided)
    ));
    out.push_str(&format!(
        "<p>Escalated {} &nbsp; SRs filed {} &nbsp; Forwards decided {} &nbsp; Cooldowns expired {}</p>\n",
        stats.escalations, stats.srs_filed, stats.forwards_decided, stats.cooldowns_expired
    ));
    out.push_str(&format!(
        "<p>Reviewed records: {} distinct; {} of the decided events on self-filed records.</p>\n",
        stats.reviewed_records, stats.reviewed_self_filed
    ));
    out.push_str(&breakdown_table(
        "Rejected by us — by reason",
        &stats.rejected_by_us_by_reason,
    ));
    // The table is the declined forwards only: the full
    // `forward_verdicts` map carries every verdict (FORWARDED
    // included), which the title would misread as rejections.
    let declined_to_us: BTreeMap<String, u64> = stats
        .forward_verdicts
        .iter()
        .filter(|(verdict, _)| {
            ForwardVerdict::parse(verdict).is_some_and(|v| v.is_declined_to_us())
        })
        .map(|(verdict, count)| (verdict.clone(), *count))
        .collect();
    out.push_str(&breakdown_table(
        "Rejected to us — by forward verdict",
        &declined_to_us,
    ));
    out.push_str(&breakdown_table(
        "Reviewed by tier",
        &stats.reviewed_by_tier,
    ));
    out.push_str(&breakdown_table(
        "Reviewed by backend",
        &stats.reviewed_by_backend,
    ));
    out.push_str(&breakdown_table("Actions by kind", &stats.actions_by_kind));
    out.push_str(&breakdown_table("Human decisions", &stats.human_decisions));
    out.push_str(&breakdown_table(
        "Escalations by reason",
        &stats.escalations_by_reason,
    ));
    out.push_str("<h2>Per-day %</h2>\n");
    out.push_str(&render_activity_graph(&stats.per_day));
    out.push_str("<h2>Per day</h2><p>Gaps and dashes mean unavailable. Scroll the table horizontally for all columns.</p>\n");
    out.push_str("<section class=\"overflow-auto\" tabindex=\"0\" aria-label=\"Daily activity and percentages\"><table><thead><tr><th scope=\"col\">Date</th><th scope=\"col\">Reviewed</th><th scope=\"col\">Req-changes</th><th scope=\"col\">Human</th><th scope=\"col\">Forwards</th><th scope=\"col\">Declined to us</th><th scope=\"col\">Accepted</th><th scope=\"col\">Rejected by us</th><th scope=\"col\">Rejected to us</th></tr></thead>\n<tbody>\n");
    let pct = |value: Option<f64>| value.map_or_else(|| "—".to_string(), |v| format!("{v:.1}%"));
    for day in &stats.per_day {
        out.push_str(&format!(
            "<tr><th scope=\"row\">{}</th><td><a href=\"/?tab=queue&amp;day={}&amp;activity=reviewed\">{}</a></td><td><a href=\"/?tab=queue&amp;day={}&amp;activity=req-changes\">{}</a></td><td><a href=\"/?tab=queue&amp;day={}&amp;activity=human\">{}</a></td><td><a href=\"/?tab=queue&amp;day={}&amp;activity=forwards\">{}</a></td><td><a href=\"/?tab=queue&amp;day={}&amp;activity=declined-to-us\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
            escape_html(&day.date),
            escape_html(&day.date), day.reviewed,
            escape_html(&day.date), day.req_changes,
            escape_html(&day.date), day.human,
            escape_html(&day.date), day.forwards,
            escape_html(&day.date), day.declined_to_us,
            pct(day.accepted_pct), pct(day.rejected_by_us_pct), pct(day.rejected_to_us_pct)
        ));
    }
    out.push_str("</tbody></table></section>\n");
    out.push_str("<p>Terminal reviews older than 90 days are pruned; counts cover recorded forward declines only.</p>\n");
    if has_history {
        out.push_str(&cohorts::render(stats));
    } else {
        out.push_str("<p>Run and filing history is unavailable from this daemon.</p>");
    }
    let mut json_query = match (&link_from, &link_to) {
        (Some(from), Some(to)) => format!("from={from}&to={to}"),
        (Some(from), None) => format!("from={from}"),
        (None, Some(to)) => format!("to={to}"),
        // Unreachable: the helper always yields at least one
        // side (the resolved range when the query named none).
        (None, None) => format!("from={}&to={}", stats.from, stats.to),
    };
    if has_history && stats.days > 0 {
        if stats.cohorts.cohort_page > 1 {
            json_query.push_str(&format!("&page={}", stats.cohorts.cohort_page));
        }
        json_query.push_str(&format!("&sample={}", stats.cohorts.cohort_sample));
    }
    let json_query = escape_html(&json_query);
    out.push_str(&format!(
        "<p><a href=\"/?tab=activity\">back to activity &amp; budget</a> &middot; <a href=\"/api/activity?{json_query}\">JSON</a></p>\n",
    ));
    out.push_str(PAGE_END);
    out
}

#[cfg(test)]
mod releaser_tab_tests {
    use super::*;

    fn audit_record() -> freshcrab::releaser::AuditRecord {
        freshcrab::releaser::record_decision(
            1_700_000_000,
            freshcrab::releaser::ReleaserMode::DryRun,
            freshcrab::releaser::ReleaserDecision::Decline {
                request: "123".to_string(),
                reason: "<b>does not build</b>".to_string(),
            },
            vec![freshcrab::releaser::GateVerdict {
                gate: "request-state".to_string(),
                verdict: freshcrab::releaser::GateVerdictKind::Pass,
                detail: "clean <i>tree</i>".to_string(),
            }],
        )
        .unwrap()
    }

    #[test]
    fn releaser_tab_states_mode_and_execution() {
        let section = render_roles_section(&Config::default(), None, false);
        assert!(section.contains("<h2>Trust &amp; roles</h2>"), "{section}");
        assert!(
            section.contains("<dt>releaser</dt><dd>disabled"),
            "{section}"
        );
        assert!(section.contains("refused (role disabled)"), "{section}");
        assert!(section.contains("gate-bound, audited"), "{section}");
        assert!(section.contains("<h3>Audit</h3>"), "{section}");
        // Not served is its own state, never an empty trail.
        assert!(
            section.contains("Audit trail not served by this daemon."),
            "{section}"
        );
        let config = Config {
            releaser_mode: freshcrab::releaser::ReleaserMode::DryRun,
            ..Config::default()
        };
        let empty = ReleaserAuditDto::from_trail(Ok(Vec::new()));
        let section = render_roles_section(&config, Some(&empty), false);
        assert!(
            section.contains("<dt>releaser</dt><dd>dry-run"),
            "{section}"
        );
        assert!(
            section.contains("dry-run only (would-do, no writes)"),
            "{section}"
        );
        assert!(section.contains("No decisions recorded."), "{section}");
        let config = Config {
            releaser_mode: freshcrab::releaser::ReleaserMode::Live,
            ..Config::default()
        };
        let section = render_roles_section(&config, Some(&empty), false);
        assert!(
            section.contains("gate-passing accept, decline, supersede, rebuild, stage, unstage, accept-staging, exclude, unexclude, register-staging execute"),
            "{section}"
        );
    }

    #[test]
    fn roles_section_states_three_roles_and_switch_form_only_loopback() {
        let config = Config {
            dry_run: false,
            report_only: false,
            review_comment_stage: true,
            releaser_mode: freshcrab::releaser::ReleaserMode::DryRun,
            ..Config::default()
        };
        let section = render_roles_section(&config, None, true);
        for needle in [
            "<h2>Trust &amp; roles</h2>",
            "updater",
            "live (files updates)",
            "maintainer",
            "comment stage on",
            "releaser",
            "<dt>releaser</dt><dd>dry-run",
            "dry-run only (would-do, no writes)",
            "data-role-mode=\"/api/roles/releaser-mode\"",
            "name=\"expected_mode\" value=\"dry-run\"",
            "name=\"confirm\"",
        ] {
            assert!(section.contains(needle), "missing {needle} in {section}");
        }
        let remote = render_roles_section(&config, None, false);
        assert!(!remote.contains("data-role-mode"), "{remote}");
        assert!(remote.contains("Loopback dashboard only"), "{remote}");
        // No stage on and kill switch read honestly.
        let idle = render_roles_section(&Config::default(), None, false);
        assert!(idle.contains("no review stage enabled"), "{idle}");
        let killed = Config {
            kill_switch: true,
            ..Config::default()
        };
        let section = render_roles_section(&killed, None, false);
        assert!(section.contains("paused (kill switch)"), "{section}");
    }

    #[test]
    fn explicit_needs_you_tab_wins_over_queue_filters() {
        // Tab links preserve filters and pagination, so an
        // explicit Needs-you click from a filtered Queue URL
        // must land on Needs you, not back on Queue. The
        // filter fallback is only for legacy filter-only URLs.
        let explicit = ListQuery {
            tab: Some("needs-you"),
            state: Some("new".to_string()),
            page: 2,
            ..ListQuery::default()
        };
        assert_eq!(resolve_tab(&explicit), ("needs-you", None));
        let legacy = ListQuery {
            state: Some("new".to_string()),
            page: 2,
            ..ListQuery::default()
        };
        assert_eq!(resolve_tab(&legacy), ("queue", None));
        for tab in ["queue", "activity", "system"] {
            let query = ListQuery {
                tab: Some(tab),
                state: Some("new".to_string()),
                page: 2,
                ..ListQuery::default()
            };
            assert_eq!(resolve_tab(&query), (tab, None));
        }
    }

    #[test]
    fn inline_bodies_see_attributed_tags_and_skip_external_scripts() {
        // The CSP registry must hash what the browser
        // hashes: attributed inline blocks count, an
        // external script has no inline body, and a
        // longer tag name sharing the prefix is not a
        // script block.
        let source = "<script>one</script>\
                      <script type=\"module\">two</script>\
                      <script src=\"/assets/islands.js\"></script>\
                      <scriptx>three</scriptx>\
                      <style media=\"print\">four</style>";
        assert_eq!(inline_bodies(source, "script"), ["one", "two"]);
        assert_eq!(inline_bodies(source, "style"), ["four"]);
    }

    #[test]
    fn vendored_htmx_matches_its_content_pin() {
        // The version label alone cannot vouch for the
        // bytes: the vendored file hashes to the pinned
        // digest and carries its own version string.
        use sha2::Digest;
        let digest = sha2::Sha256::digest(HTMX_JS.as_bytes());
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, HTMX_SHA256);
        assert!(
            HTMX_JS.contains(&format!("version:\"{HTMX_VERSION}\"")),
            "vendored htmx does not name {HTMX_VERSION}"
        );
    }

    #[test]
    fn trust_strip_names_testing_hold_on_ordered_accept_stages() {
        // Ordered stages under agent trust: testing alone
        // suppresses accept/follow-up, so the strip must
        // name the hold and mark review holding instead of
        // reading as acting. Comment/request-changes writes
        // still run in testing, so they carry no hold.
        let ordered = Config {
            dry_run: false,
            report_only: false,
            testing: true,
            review_comment_stage: true,
            review_request_changes_stage: true,
            review_accept_stage: true,
            review_follow_up_stage: true,
            ..Config::default()
        };
        let state = maintainer_state(&ordered);
        assert!(
            state.contains("testing suppresses accept and follow-up stages"),
            "{state}"
        );
        let strip = trust_strip(&ordered);
        assert!(
            strip.contains("testing suppresses accept and follow-up stages"),
            "{strip}"
        );
        let review = strip
            .split("review <strong>")
            .nth(1)
            .expect("review surface in strip");
        assert!(review.contains("<mark>holding</mark>"), "{strip}");
        let comment_only = Config {
            review_accept_stage: false,
            review_follow_up_stage: false,
            ..ordered.clone()
        };
        assert!(
            !maintainer_state(&comment_only).contains("testing suppresses"),
            "{}",
            maintainer_state(&comment_only)
        );
        // Dry-run outranks testing in the gate: the dry-run
        // hold is named, testing has no effect to name.
        let dry = Config {
            dry_run: true,
            ..ordered
        };
        let state = maintainer_state(&dry);
        assert!(state.contains("dry-run"), "{state}");
        assert!(!state.contains("testing suppresses"), "{state}");
    }

    #[test]
    fn maintainer_state_names_report_only_and_misordered_stages() {
        let base = Config {
            dry_run: false,
            report_only: false,
            review_comment_stage: true,
            ..Config::default()
        };
        assert_eq!(maintainer_state(&base), "comment stage on");
        let report_only = Config {
            report_only: true,
            ..base.clone()
        };
        let state = maintainer_state(&report_only);
        assert!(state.contains("report-only"), "{state}");
        assert!(state.contains("comment stage on"), "{state}");
        assert!(state.contains("reviewer writes suppressed"), "{state}");
        // Accept on with comment/request-changes off is
        // misordered, never a plain "accept stage on".
        let misordered = Config {
            review_comment_stage: false,
            review_accept_stage: true,
            ..base.clone()
        };
        let state = maintainer_state(&misordered);
        assert!(state.contains("misordered"), "{state}");
        assert!(
            state.contains("accept stage on but comment stage off"),
            "{state}"
        );
        // Request-changes on, comment off, report-only too:
        // both facts stand.
        let both = Config {
            report_only: true,
            review_comment_stage: false,
            review_request_changes_stage: true,
            ..base
        };
        let state = maintainer_state(&both);
        assert!(state.contains("misordered"), "{state}");
        assert!(
            state.contains("request-changes stage on but comment stage off"),
            "{state}"
        );
        assert!(state.contains("report-only"), "{state}");
    }

    #[test]
    fn maintainer_state_names_dry_run_restriction() {
        // Dry-run on, report-only off, comment stage on: the
        // action records a plan instead of posting, and both
        // role displays say so instead of a plain stage-on.
        let config = Config {
            dry_run: true,
            report_only: false,
            review_comment_stage: true,
            ..Config::default()
        };
        let state = maintainer_state(&config);
        assert!(state.contains("comment stage on"), "{state}");
        assert!(
            state.contains("dry-run records reviewer actions as planned, not posted"),
            "{state}"
        );
        let section = render_roles_section(&config, None, false);
        assert!(
            section.contains("dry-run records reviewer actions as planned, not posted"),
            "{section}"
        );
        let strip = trust_strip(&config);
        assert!(
            strip.contains("dry-run records reviewer actions as planned, not posted"),
            "{strip}"
        );
        // Beside report-only or a misorder, dry-run is still
        // named, without claiming actions are planned.
        let both = Config {
            report_only: true,
            ..config.clone()
        };
        let state = maintainer_state(&both);
        assert!(state.contains("report-only"), "{state}");
        assert!(state.contains("dry-run also on"), "{state}");
        let misordered = Config {
            review_comment_stage: false,
            review_accept_stage: true,
            ..config
        };
        let state = maintainer_state(&misordered);
        assert!(state.contains("misordered"), "{state}");
        assert!(state.contains("dry-run also on"), "{state}");
    }

    #[test]
    fn releaser_live_wording_names_caps_and_network_error_is_unknown() {
        let config = Config {
            releaser_mode: freshcrab::releaser::ReleaserMode::Live,
            ..Config::default()
        };
        let section = render_roles_section(&config, None, true);
        for cap in [
            "kill switch",
            "global dry-run",
            "missing `--live`",
            "report-only",
            "testing",
        ] {
            assert!(section.contains(cap), "missing cap {cap} in {section}");
        }
        // A network error can land after the daemon acted:
        // the outcome is unknown, never "was not changed".
        // The wording lives in the islands mutation handler.
        assert!(
            ISLANDS_JS.contains("whether the releaser mode changed is unknown"),
            "{section}"
        );
        assert!(
            !ISLANDS_JS.contains("could not be reached; the releaser mode was not changed"),
            "{section}"
        );
        assert!(
            ISLANDS_JS.contains("whether the priority changed is unknown"),
            "{section}"
        );
        assert!(
            ISLANDS_JS.contains("whether the decision was recorded is unknown"),
            "{section}"
        );
        // An unconfirmed proxy 503 is the same unknown for
        // every mutation form, never a definite refusal: the
        // daemon may have committed before its response
        // became unreadable.
        for needle in [
            "response.status === 503",
            "whether the releaser mode changed is unknown. Reload the page to check before retrying.",
            "whether the priority changed is unknown. Reload the page to check before retrying.",
            "whether the decision was recorded is unknown. Reload the page to check before retrying.",
        ] {
            assert!(ISLANDS_JS.contains(needle), "missing {needle} in islands");
        }
    }

    #[test]
    fn releaser_tab_lists_decisions_escaped_and_names_unreadable() {
        let audit = ReleaserAuditDto::from_trail(Ok(vec![audit_record()]));
        let section = render_roles_section(&Config::default(), Some(&audit), false);
        assert!(
            section.contains("1 recorded decision(s), newest first."),
            "{section}"
        );
        assert!(
            section.contains("decline request 123: &lt;b&gt;does not build&lt;/b&gt;"),
            "{section}"
        );
        assert!(
            section.contains("request-state: pass (clean &lt;i&gt;tree&lt;/i&gt;)"),
            "{section}"
        );
        assert!(
            section.contains(
                "Outcome: releaser would decline request 123: &lt;b&gt;does not build&lt;/b&gt;"
            ),
            "{section}"
        );
        assert!(!section.contains("<b>does not build</b>"), "{section}");
        // A truncated window names the whole trail.
        let audit = ReleaserAuditDto {
            total: 51,
            records: vec![audit_record()],
            error: None,
        };
        let section = render_roles_section(&Config::default(), Some(&audit), false);
        assert!(
            section.contains("Showing the latest 1 of 51 recorded decision(s), newest first."),
            "{section}"
        );
        // Unreadable never reads as empty.
        let audit = ReleaserAuditDto::from_trail(Err("torn".to_string()));
        let section = render_roles_section(&Config::default(), Some(&audit), false);
        assert!(
            section.contains("Audit trail unreadable: releaser audit trail unreadable."),
            "{section}"
        );
        assert!(!section.contains("No decisions recorded."), "{section}");
    }

    #[test]
    fn releaser_tab_escapes_every_decision_kind_and_refused_reason() {
        let record = |at: u64,
                      decision: freshcrab::releaser::ReleaserDecision,
                      verdict: freshcrab::releaser::GateVerdictKind,
                      detail: &str| {
            freshcrab::releaser::record_decision(
                at,
                freshcrab::releaser::ReleaserMode::DryRun,
                decision,
                vec![freshcrab::releaser::GateVerdict {
                    gate: "installcheck".to_string(),
                    verdict,
                    detail: detail.to_string(),
                }],
            )
            .unwrap()
        };
        use freshcrab::releaser::{GateVerdictKind, ReleaserDecision};
        let audit = ReleaserAuditDto::from_trail(Ok(vec![
            record(
                1,
                ReleaserDecision::Accept {
                    request: "<b>accept</b>".to_string(),
                },
                GateVerdictKind::Pass,
                "clean",
            ),
            record(
                2,
                ReleaserDecision::Supersede {
                    request: "<i>old</i>".to_string(),
                    superseded_by: "<u>new</u>".to_string(),
                },
                GateVerdictKind::Pass,
                "clean",
            ),
            record(
                3,
                ReleaserDecision::Rebuild {
                    project: "<s>proj</s>".to_string(),
                    package: "<em>pkg</em>".to_string(),
                    repository: "<q>repo</q>".to_string(),
                    arch: "<a>arch</a>".to_string(),
                },
                GateVerdictKind::Pass,
                "clean",
            ),
            // A failed gate refuses, and the refusal reason
            // carries the gate detail: markup in either the
            // decision id or the reason must not render raw.
            record(
                4,
                ReleaserDecision::Accept {
                    request: "<strong>refused</strong>".to_string(),
                },
                GateVerdictKind::Fail,
                "<mark>bad</mark>",
            ),
        ]));
        let section = render_roles_section(&Config::default(), Some(&audit), false);
        let missing: Vec<&str> = [
            "accept request &lt;b&gt;accept&lt;/b&gt;",
            "supersede request &lt;i&gt;old&lt;/i&gt; with &lt;u&gt;new&lt;/u&gt;",
            "rebuild &lt;em&gt;pkg&lt;/em&gt; in &lt;s&gt;proj&lt;/s&gt; (&lt;q&gt;repo&lt;/q&gt;/&lt;a&gt;arch&lt;/a&gt;)",
            "accept request &lt;strong&gt;refused&lt;/strong&gt;",
            "Outcome: refused: releaser gate failed: installcheck: &lt;mark&gt;bad&lt;/mark&gt;",
        ]
        .into_iter()
        .filter(|escaped| !section.contains(escaped))
        .collect();
        assert!(missing.is_empty(), "missing {missing:?} in {section}");
        let raw_present: Vec<&str> = [
            "<b>accept</b>",
            "<i>old</i>",
            "<u>new</u>",
            "<s>proj</s>",
            "<em>pkg</em>",
            "<q>repo</q>",
            "<a>arch</a>",
            "<strong>refused</strong>",
            "<mark>bad</mark>",
        ]
        .into_iter()
        .filter(|raw| section.contains(raw))
        .collect();
        assert!(raw_present.is_empty(), "raw {raw_present:?} in {section}");
    }
}

#[cfg(test)]
mod row_href_tests {
    use super::*;

    fn incoming(row_id: &str, external_url: Option<&str>) -> QueueRow {
        QueueRow {
            row_id: row_id.to_string(),
            handle: "obs:123".to_string(),
            entry_index: None,
            title: "finding".to_string(),
            author: String::new(),
            instance: "obs".to_string(),
            queue: "incoming",
            is_record: false,
            state: "escalated".to_string(),
            phase: String::new(),
            stale: false,
            ask: None,
            kind: "comment".to_string(),
            priority: Priority::Routine,
            priority_overridden: false,
            updated_at: "0".to_string(),
            cooldown_expired: false,
            lock_holder: None,
            lock_step: None,
            cooldown_remaining_secs: None,
            grace_remaining_secs: None,
            obs_build: None,
            external_url: external_url.map(str::to_string),
        }
    }

    #[test]
    fn incoming_empty_key_falls_back_to_external_url() {
        // No dedupe key (empty row_id, or the bare prefix):
        // the forge page is the row link, and without one
        // the row links nowhere. The dashboard JS twin pins
        // the same shapes plus a missing row_id.
        let forge = "https://build.opensuse.org/request/show/123";
        for row_id in ["", "incoming:"] {
            assert_eq!(
                row_href(&incoming(row_id, Some(forge))).as_deref(),
                Some(forge),
                "{row_id:?} with external_url"
            );
            assert_eq!(
                row_href(&incoming(row_id, None)),
                None,
                "{row_id:?} without external_url"
            );
        }
        // A present key links the item page even when the
        // forge page rides along.
        assert_eq!(
            row_href(&incoming("incoming:keya", Some(forge))).as_deref(),
            Some("/item?kind=incoming&key=keya&instance=obs")
        );
    }
}
