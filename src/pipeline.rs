//! One full pipeline pass: watcher, queue, review queue, dispatcher.
//!
//! The one-shot CLI runs this once; the daemon loop (`crate::daemon`)
//! runs it once per poll cycle with the reloaded config. The pipeline
//! owns no long-lived state: the clients are built by the caller and
//! passed in, the queue is opened by the caller and passed in, and
//! the config is the caller's (reloaded) one — so a cycle that
//! reloads the config picks up new forges, priority overrides, and
//! the kill switch without a restart (the kill switch itself is
//! checked by the caller before the pipeline runs, never inside it).
//!
//! The return is the outcome, not an exit code: `Ok` carries the
//! dispatch counts (for the daemon's per-cycle log line) and the
//! stdout JSON the one-shot path prints (the dispatch report, or
//! the watcher entries in report-only mode). `Err` is a fatal
//! failure — an OBS auth rejection, a Factory list failure, a
//! queue save or serialization failure — with the same message the
//! one-shot path used to print before exiting 1; the daemon logs
//! it and retries on the next cycle, the one-shot prints it and
//! exits 1. The pipeline's own progress logging stays on stderr
//! in both paths, so stdout stays machine-readable JSON.

use std::collections::BTreeSet;

use crate::config::{AgentBackend, AgentSettings, Config, DEFAULT_AGENT_MAX_RUN_SECS};
use crate::discovery::{
    classify_github, classify_gitlab, discover_leg, fetch_final_requests, render_final_state,
    reviewer_discovery_split, GateError, GateInput, GroupMembershipCache, LegOutcome,
    ProjectMetaRead, ReviewRow, ReviewerDiscovery, ReviewerRoleRead, UnknownItem,
};
use crate::dispatcher::GateSource;
use crate::dispatcher::{
    record_dispatch_outcome, CollectRouter, DispatchEntryOutcome, DispatchReport, Dispatcher,
};
use crate::dry_run::DryRun;
use crate::factory::parse_spec_version;
use crate::factory::FactoryClient;
use crate::factory::FACTORY_PROJECT;
use crate::forward::ForwardVerdict;
use crate::handover::{
    handover_data_dir, mark_handover_collected, HandoverExecutor, HandoverFile, HandoverReadError,
    MarkCollectedOutcome, HANDOVER_STATE_COLLECTED, HANDOVER_STATE_COMPLETED,
    HANDOVER_STATE_FAILED, HANDOVER_STATE_REQUESTED, HANDOVER_STATE_REVOKED,
};
use crate::ident::{forge_of_backend, package_of_target, split_repository};
use crate::live_executor::{
    reports_missing_container, CompletionFile, ContainerInspector, ContainerState, LiveExecutor,
    PodmanInspector, WorkdirReadError, LOG_FILE,
};
use crate::metrics::{
    Metrics, STAGE_COLLECT, STAGE_DELTA_WATCH, STAGE_DISPATCH, STAGE_RECLAIM, STAGE_RECONCILE,
    STAGE_REVIEWER_DISCOVERY, STAGE_REVIEWER_VERDICT, STAGE_REVIEW_CLASSIFY, STAGE_REVIEW_COMMENT,
    STAGE_REVIEW_DISCOVERY, STAGE_REVIEW_FOLLOWUP, STAGE_REVIEW_REQUEST_CHANGES,
    STAGE_REVIEW_SIGNALS, STAGE_REVIEW_TRIVIAL, STAGE_SPAWN_TO_COLLECT, STAGE_WORKER_RUN,
};
use crate::notify::strip_newlines;
use crate::obs_gateway::OBS_CREDENTIAL_SOURCES;
use crate::observer::Observer;
use crate::queue::{
    now_iso, now_unix, DedupChecks, HandoffKind, HandoffProgress, HandoffRecord, Queue, QueueEntry,
    QueueError, ReclaimSummary, ReviewerDiscoveryBucketItem, ReviewerDiscoveryInstance,
    ReviewerDiscoveryRecord, SpawnRecord, StoredUnknownItem, SubmissionBaseline, UnknownItemRecord,
    DAILY_SR_CAP_REASON,
};
use crate::review_queue::{
    act_accept_trivial, act_follow_up, acting_login, classify_records, discover,
    effective_obs_url_and_instances, enumerate_instances, filing_obs_instance, format_cap,
    freshness_token, human_handoff_report, instance_clients, is_maintenance_target,
    notify_expired_cooldowns, notify_hotfix_arrivals, own_filings, post_comments, reconcile_parked,
    record_pending_verdicts, refresh_signals, request_changes, review_stage_ready,
    route_hotfix_fix_work, ActionBudget, Instance, InstanceScan, PullRequestSource,
    ReviewActionKind, ReviewQueue, ReviewStage,
};
use crate::sources::github::GitHubSource;
use crate::sources::gitlab::GitLabSource;
use crate::sources::registry::DownSet;
use crate::sources::{env_token, ForgeKind, ForgeSource, PollScope};
use crate::testing::Testing;
use crate::watcher::{WatchCoverage, Watcher};
use crate::worker::{
    merge_handover_verdict, merge_muse_verdict, read_verdict_sidecar,
    stable_merge_escalation_reason, validate_external_completion, validate_muse_completion,
    DryRunExecutor, MuseCompletion, MuseVerdictMerge, UpdateExecutor, Worker, WorkerOutcome,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs::{BuildResults, DevelRecord};
use geectl::pull_request::{PullRequestBackend, PullRequestClient};

/// The outcome of one pipeline pass: the dispatch counts and the
/// stdout JSON for the one-shot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineReport {
    /// Entries handed to the worker.
    pub dispatched: usize,
    /// Entries whose request was filed.
    pub filed: usize,
    /// Entries planned in dry-run.
    pub planned: usize,
    /// Entries skipped (already handled).
    pub skipped: usize,
    /// Forward candidates stopped by the daily SR cap, split out
    /// of `skipped` so cap exhaustion is visible in the totals.
    pub cap_stopped: usize,
    /// Entries escalated to a human.
    pub escalated: usize,
    /// Entries parked with a handoff record for re-spawn with
    /// context (the LLM-side takeover).
    pub stuck: usize,
    /// Entries handed to a live-executor backend and parked with
    /// their lock held.
    pub parked: usize,
    /// Entries whose filing the submitter held in testing mode.
    pub held: usize,
    /// Per-forge dispatched/skipped counts, keyed
    /// `"{forge}/{instance}"`: the same events
    /// the `dispatched`/`skipped` totals count, broken down by
    /// the (forge, instance) pair. The map sums equal the totals.
    pub dispatch_by_forge:
        std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
    /// A reviewer-discovery or delta-watch queue save failed
    /// mid-run: the in-memory queue holds a mutation the file
    /// lacks, so the cycle-end flush shortcut is unsafe and the
    /// cycle takes the rescue save instead (see `finish_cycle`).
    pub save_failed: bool,
    /// The stdout JSON: the dispatch report, or the watcher
    /// entries in report-only mode.
    pub stdout_json: String,
}

/// Fold the submitter's counts and per-entry outcomes into the
/// dispatch report before anything prints it: the dispatcher files
/// nothing anymore, so the pre-fold report would print filed: 0 with
/// the start-of-run cap remaining — and every handed-off entry as
/// `pending-filing` with no SR id. The cap is recomputed from the
/// filed-today count the caller passes in (after the submitter's
/// filings landed). A direct filing replaces the dispatcher's
/// `pending-filing` outcome for the same package; a forward filing
/// is appended (a forward is a review record, not a queue entry).
/// A filing the submitter skips (retry backoff, direct cap stop)
/// is replaced the same way, by the submitter's `skipped` row:
/// both stages record the same event, so the fold counts it once.
/// A direct outcome that supersedes a different dispatcher row
/// counts once too: the fold takes back the superseded row's
/// count, so a package the dispatcher skipped and the submitter
/// then held is held once, never skipped and held. The superseded
/// row is the dispatcher's row for the same leg (package, forge,
/// instance): matching by package only takes back the count from
/// the wrong leg when one package has rows on two legs. No row
/// for the leg falls back to the row for the package unless the
/// outcome carries no leg key and that row is the package's only
/// non-forward row — a legged outcome that matches no row appends
/// instead, so no leg's count is taken back for another leg's
/// outcome. A forward cap
/// stop is appended as a `cap-stopped` row and counted apart, in
/// `cap_stopped`. The submitter's per-forge skipped counts merge into
/// the dispatch report's per-forge map, and a superseded skipped row's
/// count leaves the map with the row, so the folded map sums equal the
/// folded `skipped` total.
fn fold_submitter_report(
    report: &mut crate::dispatcher::DispatchReport,
    submitter: &crate::submitter::SubmitterReport,
    cap_remaining: Option<u32>,
) {
    report.filed += submitter.direct_filed + submitter.forwards_filed;
    report.planned += submitter.direct_planned + submitter.forwards_planned;
    report.skipped += submitter.direct_skipped + submitter.forwards_skipped;
    // Cap stops are counted apart from `skipped`, like the
    // submitter counts them apart from `direct_skipped` /
    // `forwards_skipped`: the totals show cap exhaustion instead
    // of folding it into skips. The dispatcher's own pre-check cap
    // stops already counted into `cap_stopped` above the fold; the
    // submitter's land here.
    report.cap_stopped += submitter.direct_cap_stopped + submitter.forwards_cap_stopped;
    report.held += submitter.direct_held + submitter.forwards_held;
    // Filings waiting on the OCR fix loop park with a handoff
    // record for re-spawn with context: they land in `stuck`,
    // like the dispatcher's own parked handoffs.
    report.stuck += submitter.direct_waiting_nits;
    report.escalated += submitter.escalated;
    // Merge the submitter's per-forge skipped counts: every skipped
    // count the submitter recorded has a row below, and the take-back
    // removes the superseded rows' counts with their rows.
    for (key, count) in &submitter.skipped_by_forge {
        let counts = report.dispatch_by_forge.entry(key.clone()).or_default();
        counts.skipped += count;
    }
    // Merge the submitter's per-forge cap-stop counts the same way,
    // so the folded map sums equal the folded `cap_stopped` total.
    for (key, count) in &submitter.cap_stopped_by_forge {
        let counts = report.dispatch_by_forge.entry(key.clone()).or_default();
        counts.cap_stopped += count;
    }
    for outcome in &submitter.outcomes {
        let mapped = crate::dispatcher::DispatchEntryOutcome {
            package: outcome.package.clone(),
            forge: outcome.forge.clone(),
            instance: outcome.instance.clone(),
            outcome: outcome.outcome.clone(),
            reason: outcome.reason.clone(),
            sr_id: outcome.sr_id.clone(),
            forward: outcome.forward,
        };
        if outcome.forward {
            report.outcomes.push(mapped);
        } else if let Some(existing_idx) = report
            .outcomes
            .iter()
            .position(|existing| {
                // A direct outcome replaces the dispatcher's row for
                // the same leg — package, forge and instance — never
                // a forward row: a forward is a review record, not
                // a queue entry, so it is appended above — matching
                // it here would drop the forward row and its marker,
                // whatever order the submitter listed them in.
                !existing.forward
                    && existing.package == outcome.package
                    && existing.forge == outcome.forge
                    && existing.instance == outcome.instance
            })
            .or_else(|| {
                // No row for this leg: fall back to the row for
                // the package only when the outcome carries no
                // leg key and that row is the package's only
                // non-forward row — a legged outcome that matches
                // no row belongs to its own leg, and superseding
                // the package's only row would take back another
                // leg's count for an outcome that is not its
                // event, so the outcome appends instead and both
                // rows keep their counts.
                if !outcome.forge.is_empty() || !outcome.instance.is_empty() {
                    return None;
                }
                let mut fallback = None;
                for (idx, existing) in report.outcomes.iter().enumerate() {
                    if !existing.forward && existing.package == outcome.package {
                        if fallback.is_some() {
                            return None;
                        }
                        fallback = Some(idx);
                    }
                }
                fallback
            })
        {
            let existing = &mut report.outcomes[existing_idx];
            // The submitter's outcome supersedes the dispatcher's
            // row for the package: the row reports the new outcome,
            // so the counts must too. The counts above added the
            // submitter's outcome already; take back the
            // dispatcher's count for the superseded outcome when
            // it was a counted one — a `pending-filing` row carries
            // no count. Without this, one package counts twice: a
            // cap skip the dispatcher recorded and a hold the
            // submitter recorded for the same filing, or a backoff
            // skip both stages recorded.
            let old_outcome = existing.outcome.clone();
            let old_key =
                crate::dispatcher::forge_dispatch_key(&existing.forge, &existing.instance);
            match old_outcome.as_str() {
                "filed" => report.filed = report.filed.saturating_sub(1),
                "planned" => report.planned = report.planned.saturating_sub(1),
                "skipped" => {
                    report.skipped = report.skipped.saturating_sub(1);
                    // The superseded row's skipped count leaves the
                    // per-forge map with the row — and when that was
                    // the leg's only count, the entry goes away
                    // instead of lingering as a zero-count entry
                    // both the log line and the status view would
                    // render as counts instead of their none branch.
                    let zeroed = if let Some(counts) = report.dispatch_by_forge.get_mut(&old_key) {
                        counts.skipped = counts.skipped.saturating_sub(1);
                        counts.dispatched == 0 && counts.skipped == 0 && counts.cap_stopped == 0
                    } else {
                        false
                    };
                    if zeroed {
                        report.dispatch_by_forge.remove(&old_key);
                    }
                }
                "cap-stopped" => {
                    report.cap_stopped = report.cap_stopped.saturating_sub(1);
                    // The superseded row's cap-stop count leaves the
                    // per-forge map with the row, like the skipped
                    // count above.
                    let zeroed = if let Some(counts) = report.dispatch_by_forge.get_mut(&old_key) {
                        counts.cap_stopped = counts.cap_stopped.saturating_sub(1);
                        counts.dispatched == 0 && counts.skipped == 0 && counts.cap_stopped == 0
                    } else {
                        false
                    };
                    if zeroed {
                        report.dispatch_by_forge.remove(&old_key);
                    }
                }
                "escalated" => report.escalated = report.escalated.saturating_sub(1),
                "held" => report.held = report.held.saturating_sub(1),
                _ => {}
            }
            *existing = mapped;
        } else {
            report.outcomes.push(mapped);
        }
    }
    report.cap_remaining = cap_remaining;
}

/// Apply a sweep's per-source states to the store. `Queue::add`
/// above refreshes entries in place and resets their states, so the
/// states land here, after the add — not on the watcher entries. A
/// package with no entry (up to date, or skipped by dedup) carries
/// no state: the coverage verdict still names it when no source
/// determined it. The states land on every entry the sweep covers,
/// whatever its status: the filing date lives in `filed_at`, which
/// no store write touches, so recording states for a `done` entry
/// cannot re-date its filing. Failures to record one
/// package's states warn and move on, never fail the run.
fn record_coverage_states(queue: &mut Queue, coverage: &WatchCoverage, dry_run: &DryRun) {
    for package_coverage in &coverage.packages {
        if queue.find_for(&package_coverage.package, "").is_none() {
            continue;
        }
        for (source, state) in &package_coverage.sources {
            if let Err(e) =
                queue.set_source_state_for(&package_coverage.package, "", source, *state, dry_run)
            {
                eprintln!(
                    "updater discovery: cannot record source {source} state for {}: {e}",
                    package_coverage.package
                );
            }
        }
    }
}

/// Choose the Gitea client for the maintenance Gitea arm from an
/// The outcome of selecting the Gitea client the maintainer scope
/// and the maintenance arm read through: the client with its
/// instance alias, or None with the reason the selection failed.
/// The reason tells a configuration error (a named pool host that
/// matches nothing, an unusable token, a client that would not
/// build, several buildable instances with no name) from a missing
/// token (`error` None — no Gitea credentials anywhere, so the
/// caller reports the no-token wording instead). The CLI
/// `--maintainer` path selects the same way (see
/// [`maintenance_gitea_client`]).
pub struct MaintenanceGiteaSelection<'a> {
    pub client: Option<(String, geectl::gitea::GiteaClient<'a>)>,
    pub error: Option<String>,
}

/// The Gitea client for the maintenance arm, from the instance
/// scan: the pool host named in config when it is set and
/// buildable (matched case-insensitively: a miscased name still
/// selects the instance, since config validation only rejects
/// whitespace), else the one instance whose Gitea client builds.
/// Logged loudly, because the choice is silent otherwise: a run
/// that files a Gitea maintenance pull request must say which
/// instance it files to. None when no instance carries buildable
/// Gitea credentials — the gateway then stays OBS-only and the
/// Gitea arm fails closed. More than one buildable instance with
/// no pool host named is also None, logged loudly: picking the
/// first would silently file to whichever instance happens to sort
/// first, and the pool host is the selection that matters — name
/// it in `maintenance_gitea_host` instead of guessing. A named
/// pool host whose client does not build is None the same way,
/// with the name in the log. Returns the instance alias with the
/// client: the down-skip matches Gitea-routed entries against it.
/// The `error` tells a configuration error from a missing token
/// (see [`MaintenanceGiteaSelection`]).
fn select_maintenance_gitea_client<'a>(
    scan: &InstanceScan,
    geectl_http: &'a dyn geectl::http::HttpClient,
    pool_host: Option<&str>,
) -> MaintenanceGiteaSelection<'a> {
    let none = |error: Option<String>| MaintenanceGiteaSelection {
        client: None,
        error,
    };
    let mut buildable: Vec<(&Instance, geectl::gitea::GiteaClient<'a>)> = Vec::new();
    let mut failed = 0usize;
    let mut named_build_error: Option<String> = None;
    let mut unusable_tokens: Vec<String> = Vec::new();
    for instance in &scan.instances {
        if instance.gitea_credentials.is_none() {
            // A token that failed to resolve is a configuration
            // failure, not a missing token: keep its reason, so
            // the no-buildable fall-through below reports it
            // instead of reading as no token at all.
            if let Some(error) = &instance.gitea_error {
                unusable_tokens.push(format!(
                    "Gitea token unusable for {}: {}",
                    strip_newlines(&instance.alias),
                    strip_newlines(error)
                ));
            }
            continue;
        }
        let clients = instance_clients(geectl_http, instance);
        match clients.gitea {
            Some(gitea) => buildable.push((instance, gitea)),
            None => {
                failed += 1;
                if pool_host.is_some_and(|name| instance.alias.eq_ignore_ascii_case(name)) {
                    named_build_error = clients.gitea_error.as_deref().map(strip_newlines);
                }
                eprintln!(
                    "maintenance Gitea client: instance {} ({}) carries Gitea credentials but no client could be built{}",
                    strip_newlines(&instance.alias),
                    strip_newlines(&instance.url),
                    clients
                        .gitea_error
                        .as_deref()
                        .map(|e| format!(": {}", strip_newlines(e)))
                        .unwrap_or_default()
                );
            }
        }
    }
    if let Some(name) = pool_host.filter(|name| !name.is_empty()) {
        if let Some((instance, gitea)) = buildable
            .into_iter()
            .find(|(instance, _)| instance.alias.eq_ignore_ascii_case(name))
        {
            eprintln!(
                "maintenance Gitea client: using pool host {} ({})",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url)
            );
            return MaintenanceGiteaSelection {
                client: Some((instance.alias.clone(), gitea)),
                error: None,
            };
        }
        let error = match scan
            .instances
            .iter()
            .find(|instance| instance.alias.eq_ignore_ascii_case(name))
        {
            None => {
                // An unscannable instance is still configured: a
                // pool host naming one carries its diagnostic
                // instead of reading as an unknown host.
                if let Some((alias, reason)) = scan
                    .unscannable
                    .iter()
                    .find(|(alias, _)| alias.eq_ignore_ascii_case(name))
                {
                    let reason = format!(
                        "instance {} unscannable: {}",
                        strip_newlines(alias),
                        strip_newlines(reason)
                    );
                    eprintln!(
                        "maintenance Gitea client: pool host {} is unscannable: {reason}; the maintenance Gitea arm is unavailable",
                        strip_newlines(name)
                    );
                    Some(reason)
                } else {
                    eprintln!(
                        "maintenance Gitea client: pool host {} matches no configured instance; the maintenance Gitea arm is unavailable",
                        strip_newlines(name)
                    );
                    Some(format!("pool host {name} matches no configured instance"))
                }
            }
            Some(instance) if instance.gitea_credentials.is_none() => {
                eprintln!(
                    "maintenance Gitea client: pool host {} ({}) carries no Gitea credentials; the maintenance Gitea arm is unavailable",
                    strip_newlines(&instance.alias),
                    strip_newlines(&instance.url)
                );
                // A misconfigured token is a configuration error,
                // not a missing one: the enumeration kept the
                // reason on the instance, so the leg-level failure
                // names it instead of reading as no token.
                instance.gitea_error.as_ref().map(|e| {
                    format!(
                        "Gitea token unusable for pool host {}: {}",
                        strip_newlines(&instance.alias),
                        strip_newlines(e)
                    )
                })
            }
            Some(instance) => {
                eprintln!(
                    "maintenance Gitea client: pool host {} ({}) carries Gitea credentials but no client could be built; the maintenance Gitea arm is unavailable",
                    strip_newlines(&instance.alias),
                    strip_newlines(&instance.url)
                );
                Some(
                    named_build_error
                        .unwrap_or_else(|| "Gitea client could not be built".to_string()),
                )
            }
        };
        return none(error);
    }
    match buildable.len() {
        0 => {
            // An unscannable instance is still configured: its
            // diagnostic is a configuration error, not a missing
            // token — a Gitea-only instance with an unusable token
            // and no OBS credentials lands there, and this
            // fall-through would otherwise report a missing token.
            // The reasons are sanitized before they are logged or
            // carried, like the status view does for the same data.
            let mut reasons = unusable_tokens;
            reasons.extend(scan.unscannable.iter().map(|(alias, reason)| {
                format!(
                    "instance {} unscannable: {}",
                    strip_newlines(alias),
                    strip_newlines(reason)
                )
            }));
            if failed > 0 || !reasons.is_empty() {
                if failed > 0 {
                    reasons.push(format!(
                        "{failed} Gitea instance(s) failed to build a client"
                    ));
                }
                let error = reasons.join("; ");
                eprintln!(
                    "maintenance Gitea client: {error}; the maintenance Gitea arm is unavailable"
                );
                none(Some(error))
            } else {
                eprintln!("maintenance Gitea client: no Gitea instance configured; the maintenance Gitea arm is unavailable");
                none(None)
            }
        }
        1 => {
            let (instance, gitea) = buildable
                .into_iter()
                .next()
                .expect("one buildable instance");
            eprintln!(
                "maintenance Gitea client: using instance {} ({})",
                strip_newlines(&instance.alias),
                strip_newlines(&instance.url)
            );
            MaintenanceGiteaSelection {
                client: Some((instance.alias.clone(), gitea)),
                error: None,
            }
        }
        n => {
            eprintln!(
                "maintenance Gitea client: {n} Gitea instances are buildable ({}); refusing to pick one — set maintenance_gitea_host to name the pool host, so the maintenance Gitea arm is unavailable",
                buildable
                    .iter()
                    .map(|(instance, _)| format!(
                        "{} ({})",
                        strip_newlines(&instance.alias),
                        strip_newlines(&instance.url)
                    ))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            none(Some(format!(
                "{n} Gitea instances are buildable; refusing to pick one — set maintenance_gitea_host to name the pool host"
            )))
        }
    }
}

/// The Gitea client for the maintenance Gitea arm — and for the
/// CLI `--maintainer` scope, which selects the same way (see
/// [`select_maintenance_gitea_client`]): from the same instance
/// scan the review queue uses, for the pool host named in config
/// (`None` when it is unset). Returns the instance alias with the
/// client, for the down-skip's Gitea match, plus the reason the
/// selection failed when there is none — so a configuration error
/// reads as one, not as a missing token. None when the scan fails
/// — the gateway then stays OBS-only and the Gitea arm fails
/// closed.
pub fn maintenance_gitea_client<'a>(
    geectl_http: &'a dyn geectl::http::HttpClient,
    pool_host: Option<&str>,
) -> MaintenanceGiteaSelection<'a> {
    let scan = match enumerate_instances() {
        Ok(scan) => scan,
        Err(e) => {
            let error = format!("cannot enumerate geectl instances: {e}");
            eprintln!("maintenance Gitea client: {error}");
            return MaintenanceGiteaSelection {
                client: None,
                error: Some(error),
            };
        }
    };
    select_maintenance_gitea_client(&scan, geectl_http, pool_host)
}

/// Kill the containers of reclaimable live-executor spawns before
/// the reclaim clears their records: a live agent must never
/// survive its lock. Only live mode kills:
/// dry-run reclaims nothing, so it kills nothing. A Muse spawn
/// runs no container, and a spawn with no container id or name
/// has nothing to kill. A container already gone or exited needs
/// no kill; a running container is killed, and a kill that fails
/// for any reason other than the container already being gone
/// defers the reclaim (the lock is heartbeated, so `reclaim_stale`
/// below skips the entry and the next cycle retries the kill, unless
/// the entry escalates for triage in the same pass — then a human
/// re-queues it before any retry) — reclaiming anyway would orphan
/// a live agent with no record.
/// A podman outage (inspect error) defers the same way: an
/// unprovable container is treated as alive.
fn kill_reclaimable_spawns(
    queue: &mut Queue,
    now: u64,
    dry_run: &DryRun,
    inspector: &dyn ContainerInspector,
) {
    if !dry_run.live() {
        return;
    }
    for (package, instance, spawn) in queue.reclaimable_spawns(now) {
        if spawn.backend != AgentBackend::Opencode {
            continue;
        }
        let Some(container) = spawn.container() else {
            continue;
        };
        let running = match inspector.inspect(container) {
            Ok(ContainerState::Running) => true,
            Ok(_) => false,
            Err(e) => {
                eprintln!("reclaim: {package}: podman inspect failed: {e}; deferring reclaim");
                defer_reclaim(queue, &package, &instance, now, dry_run);
                continue;
            }
        };
        if !running {
            continue;
        }
        match inspector.kill(container) {
            Ok(()) => {}
            Err(e) if reports_missing_container(&e) => {
                // Raced with the container exiting under `--rm`:
                // it is gone now, which is the state the kill
                // wanted. The match is the shared predicate (see
                // `reports_missing_container`): a bare `no such`
                // would also swallow a storage/config failure
                // (`no such file ...`) on a live container and
                // reclaim it alive.
            }
            Err(e) => {
                eprintln!("reclaim: {package}: podman kill failed: {e}; deferring reclaim");
                defer_reclaim(queue, &package, &instance, now, dry_run);
            }
        }
    }
}

/// Defer one entry's reclaim this cycle by heartbeating its lock:
/// the lock stops being reclaimable until the worker limit passes
/// again, so `reclaim_stale` skips it and the next cycle retries
/// the kill. A heartbeat that fails (no lock — impossible for a
/// reclaimable entry) is logged loudly: the entry may still be
/// reclaimed below with its container alive.
fn defer_reclaim(queue: &mut Queue, package: &str, instance: &str, now: u64, dry_run: &DryRun) {
    if let Err(e) = queue.heartbeat_entry_for(
        package,
        instance,
        None,
        HandoffProgress::default(),
        now,
        dry_run,
    ) {
        eprintln!(
            "reclaim: {package}: heartbeat to defer reclaim failed: {e}; the entry may be reclaimed with its container alive"
        );
    }
}

/// Reclaim stale locks and escalate content-silence once per
/// pipeline run, for both stores: the updater queue and the review
/// records. The single reclaim pass runs here, before the acting
/// stages and before the dispatcher's `in_progress` reset, and
/// the arms consume it instead of re-running it. The per-store
/// filter and exemption differences
/// stay in the two store methods (`Queue::reclaim_stale` filters
/// `in_progress`/`pending` with the build-step exemption;
/// `ReviewQueue::reclaim_stale_records` filters non-terminal
/// records and parks under the reclaim fingerprint): the pass is
/// the one driver over both halves, not a second implementation
/// of either. The review half saves like the startup reclaim
/// did, so the pass's mutations persist even when every stage is
/// skipped. The daemon's cycle runs this pipeline once per
/// cycle, and the one-shot path runs the same pipeline, so one
/// pass covers both.
pub(crate) fn reclaim_for_cycle(
    queue: &mut Queue,
    now: u64,
    dry_run: &DryRun,
    inspector: &dyn ContainerInspector,
    claim_window: &dyn Fn(AgentBackend) -> u64,
) -> Result<ReclaimSummary, String> {
    // Kill the recorded containers before the reclaim clears
    // their records — a live agent must never survive its lock
    // (see `kill_reclaimable_spawns`).
    kill_reclaimable_spawns(queue, now, dry_run, inspector);
    let queue_report = queue
        .reclaim_stale(now, dry_run, claim_window)
        .map_err(|e| format!("reclaim failed: {e}"))?;
    // The reclaim resolved each cleared spawn's handover revoke
    // before clearing it (see `Queue::reclaim_stale`): a run
    // that finished after the filter keeps its spawn for the
    // next collect instead of being revoked away from under it.
    let queue_silence = queue
        .escalate_content_silence(now, dry_run)
        .map_err(|e| format!("reclaim failed: {e}"))?;
    let (review_report, review_silence) = {
        let mut review = ReviewQueue::new(queue);
        let report = review.reclaim_stale_records(now, dry_run);
        let silence = review.escalate_content_silence_records(now, dry_run);
        // The reclaim may have queued escalation notifications
        // (see `reclaim_stale_records`): they ride the same
        // save-then-flush contract as every pipeline stage
        // (`ReviewQueue::save_and_flush`).
        match review.save_and_flush(dry_run) {
            Ok(()) => (report, silence),
            Err(e) => return Err(format!("reclaim failed: {}", e.0)),
        }
    };
    Ok(ReclaimSummary {
        queue_requeued: queue_report.requeued,
        queue_parked: queue_report.parked,
        review_requeued: review_report.requeued,
        review_parked: review_report.parked,
        queue_content_silence: queue_silence,
        review_content_silence: review_silence,
    })
}

/// The cap tail of a stage summary line: the kind's run/day
/// caps and the total run/day caps, formatted. The one cap tail:
/// the four stage summaries read it, so a cap wording change
/// lands once.
fn cap_tail(action_budget: &ActionBudget, kind: ReviewActionKind) -> String {
    format!(
        "({} cap {}/run, {}/day; total cap {}/run, {}/day)",
        kind.name(),
        format_cap(action_budget.per_kind_run_limit(kind)),
        format_cap(action_budget.per_kind_day_limit(kind)),
        format_cap(action_budget.per_run_limit()),
        format_cap(action_budget.per_day_limit())
    )
}

/// Heartbeat a parked entry's lock and persist it, so reclaim
/// (later this run, or the next) does not clear the spawn and
/// requeue the entry while its container may still be alive. A
/// bare heartbeat moves only the progress timestamp — it proves
/// the daemon saw the entry alive, not that the run made
/// progress, so content-silence escalation still applies. A
/// heartbeat that fails because the entry carries no lock is
/// logged and ignored — a lockless entry is not reclaimable, so
/// there is nothing to protect. A failed save aborts: a
/// heartbeat that never lands protects nothing.
fn heartbeat_parked(
    queue: &mut Queue,
    entry: &QueueEntry,
    now: u64,
    dry_run: &DryRun,
) -> Result<(), String> {
    // Only a stale lock needs the heartbeat: a fresh lock already
    // exempts the entry from reclaim, and a lockless entry is not
    // reclaimable — heartbeating either would save every cycle for
    // a timestamp nothing reads.
    if !entry.lock.as_ref().is_some_and(|lock| lock.is_stale(now)) {
        return Ok(());
    }
    if let Err(e) = queue.heartbeat_entry_for(
        &entry.package,
        &entry.instance,
        None,
        HandoffProgress::default(),
        now,
        dry_run,
    ) {
        eprintln!(
            "collect: {}: heartbeat for parked entry failed: {e}",
            entry.package
        );
        return Ok(());
    }
    queue
        .save(dry_run)
        .map_err(|e| format!("collect: {}: queue save failed: {e}", entry.package))
}

/// Heartbeat a parked entry, logging instead of failing, and
/// report whether the heartbeat's save failed: a heartbeat that
/// never lands protects nothing, but one entry's save failure
/// must not strand every entry behind it in snapshot order — the
/// entry stays parked, unspent, with no filing, so the cycle
/// continues and the next cycle retries it. The caller folds the
/// failure into the report's `save_failed`, so the cycle-end save
/// takes the rescue path instead of the flush shortcut (see
/// `finish_cycle`): without it the next reload would drop the
/// heartbeat the entry's reclaim protection depends on.
fn heartbeat_parked_log(queue: &mut Queue, entry: &QueueEntry, now: u64, dry_run: &DryRun) -> bool {
    if let Err(e) = heartbeat_parked(queue, entry, now, dry_run) {
        eprintln!(
            "collect: {}: heartbeat for parked entry failed: {e}; continuing with the next entry",
            entry.package
        );
        return true;
    }
    false
}

/// Heartbeat a parked entry and fold a save failure into the
/// report: the one parked-tail the four park paths in
/// `collect_finished_runs` share (a backend with no collector
/// yet, no container id or name, an inspect error, a kill
/// failure) — see `heartbeat_parked_log`. A heartbeat that never
/// lands protects nothing, so the failure rides the report's
/// `save_failed` to the cycle-end rescue save instead of the
/// flush shortcut.
fn park_with_heartbeat(
    queue: &mut Queue,
    entry: &QueueEntry,
    report: &mut DispatchReport,
    now: u64,
    dry_run: &DryRun,
) {
    if heartbeat_parked_log(queue, entry, now, dry_run) {
        report.save_failed = true;
    }
}

/// Collect finished live-executor runs:
/// entries with a spawn record whose container finished, crashed,
/// or went stale are finished here, before `reclaim_for_cycle`
/// reclaims stale locks — a collected entry's lock clears with
/// its routing, so reclaim must never see it first. Only live
/// mode collects: dry-run and report-only runs leave parked runs
/// alone (the call site gates on that).
///
/// The state machine, per spawned entry:
/// - Muse: no container to inspect — the state machine is the
///   handover state plus heartbeat freshness: a `failed`
///   handover takes the crash path; `collected` stays parked
///   without a heartbeat; `revoked` without a watcher-attested
///   completion parks without a heartbeat — reclaim clears the
///   spawn and requeues a fresh run when no completion sidecar
///   is present and the attestation window has run out, and
///   parks the entry with its spawn record when one is, keeping
///   the collect path for the attestation to come; past the
///   window an unattested completion escalates for triage
///   instead of parking forever, with its evidence kept; a
///   `revoked` handover the watcher already attested files
///   through the normal completed path, and only the
///   attested-pair race (the presence check saw the attested
///   pair but a fresh read no longer shows it) escalates for
///   triage; otherwise a completion present validates (a sidecar
///   is only trusted once the watcher marked the pair
///   `completed`); no completion with a fresh lock parks, with
///   a stale lock or over the backstop takes the crash path — unless the handover is a live, unclaimed request (still `requested` with a fresh watcher marker), which parks like the fresh case: the watcher is about to claim it, and the reclaim that follows preserves it the same way.
/// - inspect error: leave parked, log loudly, and heartbeat
///   the lock so reclaim does not clear the spawn while the
///   container may still mutate the branch; a running container
///   that is fresh and within its backstop: leave parked.
/// - running + stale (no progress for the worker limit) or over
///   `max_run_secs`: kill, then the crash path; a kill failure
///   leaves the entry parked, heartbeating the lock like the
///   inspect error.
/// - exited non-zero: the crash path directly.
/// - exited 0, or gone (`--rm` already removed the container):
///   read + validate the completion file; a valid completion
///   runs `Worker::collect`, routes the outcome, clears the
///   spawn, and only then commits the metered spend; an
///   unreadable or invalid completion takes the crash path.
///
/// The crash path synthesises a `Stuck` handoff (the agent died
/// without attesting its steps) and routes it like dispatch does,
/// with the agent log as the evidence pointer. The metered
/// estimate stands on a crash: without a validated completion
/// there is nothing to replace it with.
///
/// The spawn record clears before routing, and the routing save
/// inside route() lands the routed + cleared state in one save —
/// a routing failure on a later entry aborts the collect loudly,
/// but the entries already routed stay routed (and their spend
/// stays recorded exactly once). A filing the cap stops stays
/// parked with its spawn for the next cycle.
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_finished_runs(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    worker: &Worker<'_>,
    inspector: &dyn ContainerInspector,
    now: u64,
) -> Result<DispatchReport, String> {
    let mut report = DispatchReport {
        dispatched: 0,
        filed: 0,
        planned: 0,
        skipped: 0,
        cap_stopped: 0,
        escalated: 0,
        save_failed: false,
        stuck: 0,
        parked: 0,
        held: 0,
        cap_remaining: None,
        dispatch_by_forge: std::collections::BTreeMap::new(),
        outcomes: Vec::new(),
    };
    let router = CollectRouter::new(config, dry_run, testing);
    let max_run_secs = config
        .agent
        .as_ref()
        .map_or(DEFAULT_AGENT_MAX_RUN_SECS, |agent| agent.max_run_secs);
    // Snapshot the spawned entries first: routing mutates the
    // queue, so the loop must not hold a borrow on it. The filter
    // is the parked states only — pending or in_progress, the same
    // scope reclaim uses: an escalated, done, or blocked entry
    // keeps its spawn record until human triage, and re-collecting
    // it would flip it back to pending and overwrite that triage.
    let spawned: Vec<QueueEntry> = queue
        .entries()
        .iter()
        .filter(|entry| {
            entry.spawn_record.is_some()
                && (entry.status == "pending" || entry.status == "in_progress")
        })
        .cloned()
        .collect();
    let mut cleared_any = false;
    for entry in &spawned {
        let spawn = entry
            .spawn_record
            .as_ref()
            .expect("filtered on spawn_record");
        if spawn.backend.is_handover() {
            if collect_handover_entry(
                queue,
                observer,
                &router,
                &mut report,
                entry,
                spawn,
                worker,
                config,
                dry_run,
                testing,
                now,
                max_run_secs,
            )? {
                cleared_any = true;
            }
            continue;
        }
        if spawn.backend != AgentBackend::Opencode {
            eprintln!(
                "collect: {}: backend {:?} has no collector yet, leaving parked",
                entry.package, spawn.backend
            );
            // No collector exists for this backend yet, so the
            // entry stays parked — but a stale lock would let
            // reclaim clear the spawn and requeue it while the run
            // may still mutate the branch: heartbeat first, like
            // the inspect-error and kill-failure paths.
            park_with_heartbeat(queue, entry, &mut report, now, dry_run);
            continue;
        }
        let Some(container) = spawn.container() else {
            eprintln!(
                "collect: {}: spawn record carries no container id or name, leaving parked",
                entry.package
            );
            // Same hazard as the backend path above: the container
            // is unknown, so its state cannot be proven — heartbeat
            // before parking so reclaim does not clear the spawn
            // while the run may still be alive.
            park_with_heartbeat(queue, entry, &mut report, now, dry_run);
            continue;
        };
        let state = match inspector.inspect(container) {
            Ok(state) => state,
            Err(e) => {
                eprintln!(
                    "collect: {}: podman inspect failed: {e}, leaving parked",
                    entry.package
                );
                // The entry stays spawned with a stale lock, and
                // reclaim (later this run) would clear the spawn
                // and requeue it while the container may still
                // mutate the branch: heartbeat before parking.
                park_with_heartbeat(queue, entry, &mut report, now, dry_run);
                continue;
            }
        };
        // The crash reason, when the run died instead of
        // finishing: `None` takes the completion path.
        let crash_reason = match state {
            ContainerState::Running => {
                let stale = entry.lock.as_ref().is_some_and(|lock| lock.is_stale(now));
                let started = spawn.started_at.parse::<u64>().unwrap_or(0);
                // An unparsable started_at cannot prove the run
                // fresh: fail closed and treat it as over the
                // backstop. A record our own spawner wrote always
                // parses — a malformed one is corruption, not a
                // fresh run.
                let over_backstop = started == 0 || now.saturating_sub(started) > max_run_secs;
                if !stale && !over_backstop {
                    continue;
                }
                let why = match (stale, over_backstop) {
                    (true, true) => "stale and over max_run_secs",
                    (true, false) => "stale (no progress for the worker limit)",
                    (false, true) => "over max_run_secs",
                    (false, false) => unreachable!(),
                };
                match inspector.kill(container) {
                    Ok(()) => Some(format!("container still running: {why}")),
                    Err(e) => {
                        eprintln!(
                            "collect: {}: podman kill failed: {e}, leaving parked",
                            entry.package
                        );
                        // The kill failed, so the container may
                        // still be alive: heartbeat before parking,
                        // like the inspect-error path above.
                        park_with_heartbeat(queue, entry, &mut report, now, dry_run);
                        continue;
                    }
                }
            }
            ContainerState::Exited { exit_code: 0 } | ContainerState::Gone => None,
            ContainerState::Exited { exit_code } => {
                Some(format!("container exited with code {exit_code}"))
            }
        };
        if let Some(reason) = crash_reason {
            route_crash_handoff(
                queue,
                &router,
                observer,
                &mut report,
                entry,
                &spawn.workdir,
                &reason,
                dry_run,
                worker.metrics(),
            )?;
            cleared_any = true;
            continue;
        }
        // Completion path: the container finished (or `--rm`
        // already removed it). An unreadable or invalid
        // completion is a crash, not a filing: the agent died
        // without attesting its steps.
        let workdir = std::path::Path::new(&spawn.workdir);
        let completion = match CompletionFile::read_from(workdir) {
            Ok(completion) => match completion.validate_for(spawn, entry) {
                Ok(()) => completion,
                Err(e) => {
                    route_crash_handoff(
                        queue,
                        &router,
                        observer,
                        &mut report,
                        entry,
                        &spawn.workdir,
                        &format!("completion file invalid: {e}"),
                        dry_run,
                        worker.metrics(),
                    )?;
                    cleared_any = true;
                    continue;
                }
            },
            Err(e) => {
                route_crash_handoff(
                    queue,
                    &router,
                    observer,
                    &mut report,
                    entry,
                    &spawn.workdir,
                    &format!("completion file unreadable: {e}"),
                    dry_run,
                    worker.metrics(),
                )?;
                cleared_any = true;
                continue;
            }
        };
        let outcome = worker.collect(entry, queue, &completion);
        if route_collected_outcome(
            queue,
            &router,
            observer,
            entry,
            outcome,
            Some(&completion),
            &mut report,
            config,
            dry_run,
            testing,
            now,
            worker.metrics(),
        )? {
            cleared_any = true;
        }
    }
    // Persist the cleared spawn records (and the routings) before
    // dispatch runs: a run that aborts after collect must not
    // re-collect — and re-record the spend — on the next cycle.
    if cleared_any {
        queue
            .save(dry_run)
            .map_err(|e| format!("collect: queue save failed: {e}"))?;
    }
    Ok(report)
}

/// Escalate a revoked run that finished anyway: the completion
/// file is present but the watcher never marked the pair
/// `completed`, so the verdict sidecar is unattested and collect
/// cannot file on it — the handover-state attestation is the half
/// of the boundary that stops a worker forging a GO with the exact
/// grader string. The run escalates for triage with no handoff
/// record: the run finished, so there is nothing for the fix loop
/// to re-run, and the reason names the run and workdir so the
/// human can verify the verdict and file it. Returns `Ok(true)`
/// when the spawn was cleared (routed or crash-pathed) and
/// `Ok(false)` when the entry stays parked with its spawn: a
/// completion that vanished between the presence check and the
/// read parks without a heartbeat, like a run that never
/// finished. The handover stays `revoked` — no collect mark: the
/// mark only moves `completed` files, and the revoked file is the
/// watcher's to archive.
#[allow(clippy::too_many_arguments)]
fn escalate_revoked_finished_run(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    router: &CollectRouter<'_>,
    report: &mut DispatchReport,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    now: u64,
    metrics: Option<&Metrics>,
) -> Result<bool, String> {
    let workdir = std::path::Path::new(&spawn.workdir);
    let completion = match MuseCompletion::read_from_opt(workdir) {
        Ok(completion) => completion,
        Err(e) => {
            route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("completion file unreadable: {e}"),
                dry_run,
                metrics,
            )?;
            return Ok(true);
        }
    };
    let Some(completion) = completion else {
        // The completion vanished between the presence check and
        // the read: the run has no state to prove any more, so
        // park without a heartbeat like a run that never
        // finished — reclaim clears the spawn and requeues it.
        eprintln!(
            "collect: {}: handover revoked and the completion file vanished, leaving parked without a heartbeat",
            entry.package
        );
        return Ok(false);
    };
    if let Err(e) = validate_collected_handover_completion(&completion, spawn, entry) {
        route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!("completion file invalid: {e}"),
            dry_run,
            metrics,
        )?;
        return Ok(true);
    }
    eprintln!(
        "collect: {}: handover revoked but the run finished; the watcher never attested the pair, so the verdict cannot be filed — escalating for triage",
        entry.package
    );
    // No handoff record: a handoff would route the entry to the
    // stuck fix loop and re-run a finished run. The reason names
    // the run and workdir so the human can find the completion
    // and verdict files to verify and file.
    let outcome = WorkerOutcome::Escalated {
        reason: format!(
            "handover revoked but the run finished (run {}, workdir {}); the watcher never attested the pair, so the verdict cannot be filed",
            spawn.run_id, spawn.workdir
        ),
        handoff: None,
    };
    route_collected_outcome(
        queue,
        router,
        observer,
        entry,
        outcome,
        Some(&completion),
        report,
        config,
        dry_run,
        testing,
        now,
        metrics,
    )
}

/// Collect one Muse-backend run: no container
/// to inspect, so the state machine is the handover state plus
/// heartbeat freshness. Returns `Ok(true)` when the spawn was
/// cleared (routed or crash-pathed) and `Ok(false)` when the
/// entry stays parked with its spawn. An error aborts the whole
/// collect, like the opencode crash path's `?`.
/// Validate a handover completion for the backend that
/// wrote it: Muse completions refuse metered tokens and a
/// model, external completions accept them. Anything else has
/// no handover validation and fails closed — collect only
/// calls this for handover spawns.
fn validate_collected_handover_completion(
    completion: &MuseCompletion,
    spawn: &SpawnRecord,
    entry: &QueueEntry,
) -> Result<(), String> {
    match spawn.backend {
        AgentBackend::Muse => validate_muse_completion(completion, spawn, entry),
        AgentBackend::External => validate_external_completion(completion, spawn, entry),
        other => Err(format!(
            "backend {} has no handover completion validation",
            other.as_str()
        )),
    }
}

/// Convert a handover pair to the filing shape: Muse
/// completions force tokens and model null, external ones
/// keep the metered values for the spend commit. The match is
/// explicit per backend, like the validation above it: a
/// backend with no conversion fails closed instead of silently
/// inheriting the Muse null-forcing one and dropping real
/// metering — the merge already routes any other backend to
/// Escalated, so this arm is defense in depth for a backend
/// that gains a merge arm without gaining a conversion.
fn convert_handover_completion(
    completion: &MuseCompletion,
    verdict: crate::worker::OcrVerdict,
    backend: AgentBackend,
) -> Result<MuseCompletion, String> {
    match backend {
        AgentBackend::Muse => Ok(completion.to_completion_file(verdict)),
        AgentBackend::External => Ok(completion.to_completion_file_metered(verdict)),
        other => Err(format!(
            "backend {} has no handover metering conversion",
            other.as_str()
        )),
    }
}

/// Collect one handover run (Muse or external): the same
/// lifecycle for both backends — the handover file is the
/// liveness signal, the completion + verdict sidecar pair is
/// the proof, and the grader binding comes from the handover
/// file. The backends differ only in what the completion may
/// carry (metered tokens and a model for external, never for
/// Muse) and in how the pair converts to the filing shape.
#[allow(clippy::too_many_arguments)]
fn collect_handover_entry(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    router: &CollectRouter<'_>,
    report: &mut DispatchReport,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    worker: &Worker<'_>,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    now: u64,
    max_run_secs: u64,
) -> Result<bool, String> {
    // The handover file is the run's liveness signal: the
    // watcher transitions it, the daemon reads it. An unreadable
    // file proves nothing, so the entry parks with a heartbeat
    // like the opencode inspect-error path — reclaim must not
    // clear the spawn while the run may still mutate the branch.
    let Some(handover_path) = spawn.handover_path.as_deref() else {
        eprintln!(
            "collect: {}: handover spawn record carries no handover path, leaving parked",
            entry.package
        );
        if heartbeat_parked_log(queue, entry, now, dry_run) {
            report.save_failed = true;
        }
        return Ok(false);
    };
    // The handover is read at its live path: the watcher claims
    // by renaming, so the recorded path is gone after claim and
    // reading it directly strands every claimed run parked.
    // Absence of both variants parks with a
    // heartbeat — the run has no state to prove — but any other
    // read failure is corruption, not absence, and takes the
    // crash path like an unreadable completion.
    let mut handover = match HandoverFile::read_live(std::path::Path::new(handover_path)) {
        Ok(handover) => handover,
        Err(HandoverReadError::NotFound) => {
            // The handover is gone: the revoke removed it before a
            // restart saved the queue, or the watcher archived it.
            // Either way the run has no state to prove, and the
            // entry will never progress. The park carries no
            // heartbeat, like the revoked arm below: a heartbeat
            // would defer reclaim forever, and reclaim must clear
            // the spawn and requeue a fresh run.
            eprintln!(
                "collect: {}: handover file absent, leaving parked without a heartbeat",
                entry.package
            );
            return Ok(false);
        }
        Err(HandoverReadError::Other(e)) => {
            route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("handover file unreadable: {e}"),
                dry_run,
                worker.metrics(),
            )?;
            return Ok(true);
        }
    };
    // A run-id mismatch is permanent corruption (per-run UUID
    // paths; the watcher never rewrites run_id), not a race to
    // wait out: parking it heartbeats, so reclaim never clears
    // it. Log both ids and crash with the stable unknown, so
    // the per-fingerprint respawn cap can trip.
    if handover.run_id != spawn.run_id {
        route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!(
                "handover run id mismatch: handover names {} but the spawn is {}",
                handover.run_id, spawn.run_id
            ),
            dry_run,
            worker.metrics(),
        )?;
        return Ok(true);
    }
    // A failed handover is the watcher's terminal stop without a
    // completion file: the crash path, per the design.
    if handover.state == HANDOVER_STATE_FAILED {
        route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            "handover state is failed: the watcher reported a terminal stop without a completion file",
            dry_run,
            worker.metrics(),
        )?;
        return Ok(true);
    }
    // `collected` is the daemon's own mark: the outcome was
    // already routed, so it is never collected twice. The park
    // carries no heartbeat: the entry is terminal and will never
    // progress, so a heartbeat would defer reclaim forever
    // instead of letting it clear the spawn and requeue a fresh
    // run.
    if handover.state == HANDOVER_STATE_COLLECTED {
        return Ok(false);
    }
    // `revoked` is reclaim's mark: the run was stale when the
    // revoke ran. Without a watcher-attested completion the run
    // has not finished: park without a heartbeat, like the
    // absent arm above, so the next reclaim cycle can act on
    // it — it clears the spawn and requeues a fresh run when
    // no completion sidecar is present, and parks the entry
    // with its spawn record when one is, keeping the collect
    // path for the attestation to come. A completion sidecar
    // alone proves nothing — the watcher never marked the pair
    // `completed`, so collect cannot trust the verdict sidecar
    // — and parking no longer pins the entry: reclaim and
    // content-silence escalation leave only attested-finished
    // runs for collect. Only a fresh read showing the watcher
    // marked the pair `completed` since the `read_live` above
    // files it: the pair is attested and the normal path below
    // files it. A fresh read that no longer shows the attested
    // pair the presence check just saw is a race, and it
    // escalates for triage instead (see
    // `escalate_revoked_finished_run`).
    if handover.state == HANDOVER_STATE_REVOKED {
        if !crate::handover::handover_completion_present(std::path::Path::new(handover_path)) {
            // The park is bounded, not forever: a completion
            // sidecar older than the attestation window will never
            // be attested — the verdict never landed, or the
            // watcher never saw it — so the run escalates for
            // triage with its completion attached instead of
            // parking until reclaim notices. A sidecar still
            // within the window, or no sidecar at all, parks as
            // before: reclaim keeps the collect path open for the
            // window and clears the spawn after it.
            if let Some(age) = crate::handover::unattested_completion_age_secs(
                std::path::Path::new(handover_path),
                &spawn.run_id,
                now,
            ) {
                // The wait is capped by the persisted first
                // revocation time, not the sidecar's mtime alone:
                // a refreshed sidecar must not extend the window
                // past the deadline. The call also anchors
                // `revoked_at` on the first park, so the cap
                // survives daemon restarts.
                let elapsed = queue
                    .revoked_sidecar_wait_elapsed_secs(
                        &entry.package,
                        &entry.instance,
                        age,
                        now,
                        dry_run,
                    )
                    .map_err(|e| {
                        format!(
                            "collect: {}: attestation wait check failed: {e}",
                            entry.package
                        )
                    })?;
                if elapsed > crate::handover::ATTESTATION_WINDOW_SECS {
                    return escalate_revoked_finished_run(
                        queue,
                        observer,
                        router,
                        report,
                        entry,
                        spawn,
                        config,
                        dry_run,
                        testing,
                        now,
                        worker.metrics(),
                    );
                }
            }
            eprintln!(
                "collect: {}: handover revoked and no attested completion, leaving parked without a heartbeat",
                entry.package
            );
            return Ok(false);
        }
        // The completion re-read above is a second read after the
        // `read_live` at the top: the watcher may have marked the
        // pair `completed` in between, and then the verdict is
        // attested — file it through the normal completed path
        // below instead of escalating a run the watcher did
        // attest. The fresh read replaces the stale one, so the
        // attested-pair checks below see `completed`, not
        // `revoked` — but only when it names this run: the
        // run-id check from the first read repeats here, so a
        // replaced file for another run is never accepted as
        // attested. A fresh unreadable or `failed` read takes
        // the crash path, as the first read does. Any other
        // fresh outcome (still revoked, or the file gone)
        // escalates as before: the safe direction, and the
        // escalation reason still holds.
        match HandoverFile::read_live(std::path::Path::new(handover_path)) {
            Ok(fresh)
                if fresh.state == HANDOVER_STATE_COMPLETED && fresh.run_id == spawn.run_id =>
            {
                handover = fresh
            }
            Ok(fresh) if fresh.run_id != spawn.run_id => {
                route_crash_handoff(
                    queue,
                    router,
                    observer,
                    report,
                    entry,
                    &spawn.workdir,
                    &format!(
                        "handover run id mismatch: handover names {} but the spawn is {}",
                        fresh.run_id, spawn.run_id
                    ),
                    dry_run,
                    worker.metrics(),
                )?;
                return Ok(true);
            }
            Ok(fresh) if fresh.state == HANDOVER_STATE_FAILED => {
                route_crash_handoff(
                    queue,
                    router,
                    observer,
                    report,
                    entry,
                    &spawn.workdir,
                    "handover state is failed: the watcher reported a terminal stop without a completion file",
                    dry_run,
                    worker.metrics(),
                )?;
                return Ok(true);
            }
            Err(HandoverReadError::Other(e)) => {
                route_crash_handoff(
                    queue,
                    router,
                    observer,
                    report,
                    entry,
                    &spawn.workdir,
                    &format!("handover file unreadable: {e}"),
                    dry_run,
                    worker.metrics(),
                )?;
                return Ok(true);
            }
            _ => {
                return escalate_revoked_finished_run(
                    queue,
                    observer,
                    router,
                    report,
                    entry,
                    spawn,
                    config,
                    dry_run,
                    testing,
                    now,
                    worker.metrics(),
                );
            }
        }
    }
    // Completion presence comes before the freshness crash: a
    // finished run's lock goes stale — the worker stops
    // heartbeating when it exits — so a stale lock with a
    // completion present is a finished run, not a dead one. A
    // missing completion is not an error: the run
    // has not finished yet, so it parks.
    let workdir = std::path::Path::new(&spawn.workdir);
    let completion = match MuseCompletion::read_from_opt(workdir) {
        Ok(completion) => completion,
        Err(e) => {
            route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("completion file unreadable: {e}"),
                dry_run,
                worker.metrics(),
            )?;
            return Ok(true);
        }
    };
    let Some(completion) = completion else {
        // No completion yet. The watcher marked the pair complete
        // but the file is gone: fail closed on the crash path
        // instead of parking a run the watcher already attested
        // as finished.
        if handover.state == HANDOVER_STATE_COMPLETED {
            route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                "handover state is completed but the completion file is missing",
                dry_run,
                worker.metrics(),
            )?;
            return Ok(true);
        }
        let stale = entry.lock.as_ref().is_some_and(|lock| lock.is_stale(now));
        let started = spawn.started_at.parse::<u64>().unwrap_or(0);
        // An unparsable started_at cannot prove the run fresh:
        // fail closed and treat it as over the backstop, like
        // the opencode path.
        let over_backstop = started == 0 || now.saturating_sub(started) > max_run_secs;
        if !stale && !over_backstop {
            return Ok(false);
        }
        // A live, unclaimed request is preserved, never crashed:
        // the watcher is full and queuing internally, about to
        // claim the request — the same check reclaim applies
        // (see `Queue::handover_is_live_unclaimed_request`).
        // Collect runs before reclaim in the live cycle, so
        // without this the crash would destroy the request
        // reclaim would have preserved. Parked without a
        // heartbeat, like the fresh case above: the marker is
        // the liveness signal, and when it goes stale the next
        // cycle crashes (or reclaims) as before.
        if queue.handover_is_live_unclaimed_request(
            &entry.package,
            &entry.instance,
            spawn.backend,
            now,
            config
                .agent
                .as_ref()
                .map(|agent| agent.claim_window_secs(spawn.backend))
                .unwrap_or(crate::config::DEFAULT_CLAIM_WINDOW_SECS),
        ) {
            if dry_run.live() {
                eprintln!(
                    "collect: {}: handover still requested with a fresh watcher liveness signal; preserving the live request",
                    entry.package
                );
            }
            return Ok(false);
        }
        let why = match (stale, over_backstop) {
            (true, true) => "stale and over max_run_secs",
            (true, false) => "stale (no progress for the worker limit)",
            (false, true) => "over max_run_secs",
            (false, false) => unreachable!(),
        };
        // The crash reason names the backend that is still
        // running: the Muse wording is frozen (it is a handoff
        // fingerprint), and the external worker gets its own
        // name instead of inheriting it.
        let backend_name = match spawn.backend {
            AgentBackend::Muse => "Muse",
            AgentBackend::External => "external",
            other => other.as_str(),
        };
        route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!("{backend_name} worker still running: {why}"),
            dry_run,
            worker.metrics(),
        )?;
        return Ok(true);
    };
    // A present completion validates against the spawn and the
    // entry (shapes, timestamps, null tokens/model): a worker
    // that died without attesting takes the crash path, like the
    // opencode invalid completion.
    if let Err(e) = validate_collected_handover_completion(&completion, spawn, entry) {
        route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!("completion file invalid: {e}"),
            dry_run,
            worker.metrics(),
        )?;
        return Ok(true);
    }
    // The verdict sidecar: a present but malformed sidecar fails
    // the read and the run takes the crash path — it escalates
    // fail-closed instead of filing on an unproven verdict.
    // Absent parks: the watcher spawns the delegate.
    let sidecar = match read_verdict_sidecar(workdir) {
        Ok(sidecar) => sidecar,
        Err(e) => {
            route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("verdict file unreadable: {e}"),
                dry_run,
                worker.metrics(),
            )?;
            return Ok(true);
        }
    };
    // A watcher-attested pair with no verdict sidecar is
    // deletion/corruption like the missing-completion case:
    // crash instead of parking a finished run the watcher
    // already attested — the merge would park it, and the
    // park heartbeats, so reclaim never clears it.
    if sidecar.is_none() && handover.state == HANDOVER_STATE_COMPLETED {
        route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            "handover state is completed but the verdict sidecar is missing",
            dry_run,
            worker.metrics(),
        )?;
        return Ok(true);
    }
    // The sidecar is only trusted once the watcher attested the
    // pair (handover state `completed`): the delegate is spawned
    // by the watcher, so a verdict present while the run is still
    // `working` may be the worker's own forgery — it parks until
    // the watcher marks the pair complete. The grader binding in
    // the merge is the second half of that boundary.
    if sidecar.is_some() && handover.state != HANDOVER_STATE_COMPLETED {
        eprintln!(
            "collect: {}: verdict sidecar present but handover state is {}, leaving parked until the watcher attests the pair",
            entry.package, handover.state
        );
        if heartbeat_parked_log(queue, entry, now, dry_run) {
            report.save_failed = true;
        }
        return Ok(false);
    }
    // The grader binding is the run's, not the handover
    // file's: the file's grader is only a record of what the
    // executor bound at dispatch. A Muse run always merges
    // against the run-derived delegate grader, so a handover
    // file naming another run cannot smuggle that run's
    // verdict in through the generic comparison; an external
    // run validates the file's grader against the dispatched
    // run identity first — it must name this run — and only
    // then merges against it. A Muse file from before the
    // field existed still falls back to the pinned delegate
    // string; an external file with no grader could only come
    // from a writer that never set it, so it escalates
    // instead of merging against nothing.
    let merge = match spawn.backend {
        AgentBackend::Muse => merge_muse_verdict(&completion, sidecar.as_ref()),
        AgentBackend::External => match handover.expected_grader.as_str() {
            "" => MuseVerdictMerge::Escalated {
                reason: "handover file carries no expected grader for the external run".to_string(),
                verdict: None,
            },
            expected if handover_grader_names_run(expected, &completion.run_id) => {
                merge_handover_verdict(
                    &completion,
                    sidecar.as_ref(),
                    expected,
                    "the expected grader",
                )
            }
            _ => MuseVerdictMerge::Escalated {
                reason: "handover file names a grader for another run".to_string(),
                verdict: None,
            },
        },
        other => MuseVerdictMerge::Escalated {
            reason: format!("backend {} has no handover grader binding", other.as_str()),
            verdict: None,
        },
    };
    let (outcome, converted) = match merge {
        MuseVerdictMerge::Parked => {
            if heartbeat_parked_log(queue, entry, now, dry_run) {
                report.save_failed = true;
            }
            return Ok(false);
        }
        MuseVerdictMerge::Escalated {
            reason: _,
            verdict: Some(verdict),
        } => {
            // NO-GO: convert the pair to the opencode shape and
            // let Worker::collect record the verdict and build the
            // ocr-review handoff, exactly like the opencode NO-GO.
            let converted = convert_handover_completion(&completion, verdict, spawn.backend)?;
            (worker.collect(entry, queue, &converted), Some(converted))
        }
        MuseVerdictMerge::Escalated {
            reason,
            verdict: None,
        } => {
            // A worker-written verdict, unattested steps, a tree
            // mismatch, or an unbound grader: escalate with the
            // merge's reason, not the crash path — the run
            // finished, only the verdict is untrusted. The full
            // reason is logged: the handoff keeps only the
            // stable class, so a worker-controlled grader or
            // tree in the reason cannot mint a fresh fingerprint
            // per cycle and defeat the respawn cap.
            eprintln!("collect: {}: merge escalated: {reason}", entry.package);
            (
                worker.escalate(
                    entry,
                    "collect",
                    stable_merge_escalation_reason(&reason),
                    Some(completion.branch_project.as_str()),
                ),
                None,
            )
        }
        MuseVerdictMerge::ReadyToFile { verdict } => {
            let converted = convert_handover_completion(&completion, verdict, spawn.backend)?;
            (worker.collect(entry, queue, &converted), Some(converted))
        }
    };
    let routed = route_collected_outcome(
        queue,
        router,
        observer,
        entry,
        outcome,
        converted.as_ref(),
        &mut *report,
        config,
        dry_run,
        testing,
        now,
        worker.metrics(),
    )?;
    if routed && dry_run.live() {
        // The daemon's own collect mark (design §2): the outcome
        // was routed, so the watcher archives the file and a
        // later cycle never collects the run twice. A mark
        // failure is bookkeeping, not a routing failure: the
        // filing already happened, so log it loudly and carry
        // on instead of failing the collect. A file the watcher
        // moved out of `completed` before collect's read is left
        // in place, not clobbered: it keeps its terminal state
        // for the watcher, and the routing already cleared the
        // spawn, so the run is not collected twice. A move landing
        // between the read and the write refuses the guarded
        // write and maps to `NotCompleted`, so it is left in
        // place the same way.
        match mark_handover_collected(std::path::Path::new(handover_path), &spawn.run_id) {
            Ok(MarkCollectedOutcome::Marked) | Ok(MarkCollectedOutcome::Gone) => {}
            Ok(MarkCollectedOutcome::NotCompleted) => {
                eprintln!(
                    "collect: {}: handover no longer completed before the collect mark; leaving the file in place",
                    entry.package
                );
            }
            Err(e) => {
                eprintln!(
                    "collect: {}: cannot mark handover collected: {e}",
                    entry.package
                );
                report.save_failed = true;
            }
        }
    }
    Ok(routed)
}

/// Record one collected run's spawn-to-collect dwell (queue dwell
/// plus the run, from the spawn record). Called only from
/// `route_and_clear_spawn`, once per retained clear — every collect
/// path that clears a spawn flows through there, so the dwell
/// records once per run on the normal route, the None-completion
/// route, and the crash handoff alike, including a routing failure
/// after mutation (the clear is retained for the rescue to persist,
/// so the run is collected, never re-collected), and never on a
/// cap-stopped or rolled-back collect. Reclaim and reconcile clear
/// spawns outside collect (the run is abandoned, not collected),
/// and the dispatcher rollback clears a spawn that never landed
/// on disk after an outcome-save failure — none of them records a
/// dwell, by design. The `now` is the collection timestamp, read
/// fresh at the recording point: the sample ends when the run is
/// collected, not when the pipeline started, so discovery and delta
/// watch between pipeline start and collection count toward the
/// dwell. (A rescue that fails to persist a mutated clear lets the
/// next cycle re-collect the same run, so one run can record twice
/// — a save-failure pathology, not a second run.) The
/// seconds-to-ms conversion is checked: an unrepresentable duration
/// skips the recording and logs once; the routing stands.
fn record_spawn_to_collect(metrics: &Metrics, spawn: &SpawnRecord, package: &str, now: u64) {
    if let Ok(started) = spawn.started_at.parse::<u64>() {
        if now >= started {
            match now
                .checked_sub(started)
                .and_then(|secs| secs.checked_mul(1000))
            {
                Some(duration_ms) => {
                    metrics.record_observation(STAGE_SPAWN_TO_COLLECT, duration_ms, now);
                }
                None => {
                    eprintln!(
                        "collect: {package}: spawn_to_collect duration overflows milliseconds; skipping"
                    );
                }
            }
        }
    }
}

/// Record one collected run's worker-run timing (spawn to
/// completion, from the completion file's timestamps). Called only
/// once the spawn cleared, so a cap-stopped collect that
/// re-collects the same run next cycle never records it twice:
/// on the success path from the caller, after the routing save
/// lands, and on a routing failure after mutation from
/// `route_and_clear_spawn`, where the retained clear makes the run
/// uncollectable — either way exactly once per run.
/// The seconds-to-ms conversion is checked: a completion's
/// timestamps are only validated nonzero and ordered, so a
/// far-future `finished_at` would otherwise wrap the product past
/// `u64::MAX`. An unrepresentable duration skips the recording and
/// logs once; an out-of-order or zero-start completion is skipped
/// silently; the filing stands.
fn record_collected_run(
    metrics: Option<&Metrics>,
    completion: &CompletionFile,
    entry: &QueueEntry,
    now: u64,
) {
    let Some(metrics) = metrics else {
        return;
    };
    if completion.started_at > 0 && completion.finished_at >= completion.started_at {
        match completion
            .finished_at
            .checked_sub(completion.started_at)
            .and_then(|secs| secs.checked_mul(1000))
        {
            Some(duration_ms) => {
                metrics.record_observation(STAGE_WORKER_RUN, duration_ms, now);
            }
            None => {
                eprintln!(
                    "collect: {}: worker_run duration overflows milliseconds ({}-{}s); skipping",
                    entry.package, completion.finished_at, completion.started_at
                );
            }
        }
    }
}

/// Route one collected outcome: the cap pre-check, the
/// spawn-clearing route, and the metered-spend commit, shared by
/// the opencode and Muse collectors — the two backends differ
/// only in how the outcome was produced, never in what routing
/// does with it. Returns `Ok(true)` when the spawn
/// was cleared (routed) and `Ok(false)` when the entry stays
/// parked with its spawn (cap-stopped). `completion` is the
/// opencode completion, or the converted Muse one; `None` when
/// the outcome carries no completion to meter (a merge-Escalated
/// Muse outcome without a converted completion) — the metered
/// block is skipped, the routing stands. The run timings record
/// once per run, after the routing save landed: a cap-stopped
/// collect re-collects the same run next cycle, so recording in
/// `Worker::collect` would count one execution once per capped
/// cycle. The worker run records here, from the completion, once
/// the routing save lands — except on a routing failure after
/// mutation, where the retained clear records it inside
/// `route_and_clear_spawn` instead (the caller exits on the error
/// before reaching here); the spawn-to-collect dwell records in
/// `route_and_clear_spawn` on the clear, so the None-completion
/// path records it too.
#[allow(clippy::too_many_arguments)]
fn route_collected_outcome(
    queue: &mut Queue,
    router: &CollectRouter<'_>,
    observer: &mut Option<&mut Observer>,
    entry: &QueueEntry,
    outcome: WorkerOutcome,
    completion: Option<&CompletionFile>,
    report: &mut DispatchReport,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    now: u64,
    metrics: Option<&Metrics>,
) -> Result<bool, String> {
    // Cap pre-check: a filing needs an SR slot, and the cap
    // is spent — cap-stop the entry instead of routing it.
    // Routing would reserve, fail, and abort the whole
    // collect (spawn uncleared, spend already recorded). The
    // entry stays parked with its spawn and a heartbeat, so
    // reclaim does not clear it and requeue it while the
    // filing waits for the cap to reset; the next cycle
    // collects it again. Non-filing outcomes need no slot and
    // route normally. A held testing filing never consumes a
    // slot, so it is never cap-stopped (see dispatch).
    if matches!(outcome, WorkerOutcome::ReadyToFile { .. })
        && queue.no_sr_slot_left(config.daily_sr_cap)
        && Queue::sr_bound(entry)
        && !entry.testing_hold_applies(testing)
    {
        report.count_cap_stopped(ForgeKind::Obs.as_str(), &entry.instance);
        report.outcomes.push(DispatchEntryOutcome {
            package: entry.package.clone(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: entry.instance.clone(),
            outcome: "cap-stopped".to_string(),
            reason: DAILY_SR_CAP_REASON.to_string(),
            sr_id: None,
            forward: false,
        });
        // Heartbeat before the decision save, so the save
        // persists it: no filing is recorded on this path
        // (routing is skipped), so nothing cleared the lock —
        // the heartbeat is the operative protection, not a
        // no-op: without it reclaim (later this run) would
        // clear the spawn and requeue the entry while the
        // filing waits for the cap.
        if let Err(e) = queue.heartbeat_entry_for(
            &entry.package,
            &entry.instance,
            None,
            HandoffProgress::default(),
            now,
            dry_run,
        ) {
            eprintln!(
                "collect: {}: heartbeat for cap-stopped entry failed: {e}",
                entry.package
            );
        }
        // A failed recording must not abort the whole collect:
        // the entry stays parked with its spawn and a
        // heartbeat, so the next cycle retries it — one entry's
        // disk error must not strand every entry behind it in
        // snapshot order. The failure still rides the report's
        // `save_failed` to the cycle-end rescue save (see
        // `finish_cycle`): without it the flush shortcut would
        // report clean and the next reload would drop the
        // cap-stop decision the heartbeat exists to protect.
        if let Err(e) = record_dispatch_outcome(
            queue,
            dry_run,
            report.outcomes.last().expect("outcome just pushed"),
        ) {
            eprintln!(
                "collect: {}: recording the cap-stop failed: {e}; continuing with the next entry",
                entry.package
            );
            report.save_failed = true;
        }
        return Ok(false);
    }
    // Clear the spawn before routing (see
    // `route_and_clear_spawn`): the routing save inside
    // route() then lands the routed + cleared state in one
    // save, so a crash or save failure can never leave a
    // routed-but-spawned entry behind for the next cycle to
    // re-collect.
    route_and_clear_spawn(
        queue,
        router,
        observer,
        entry,
        outcome,
        completion,
        &mut *report,
        dry_run,
        metrics,
    )
    .map_err(|e| format!("collect: {}: routing failed: {e}", entry.package))?;
    // A merge-Escalated outcome without a converted
    // completion carries no tokens to commit: routing
    // already happened above, so the spawn is cleared
    // either way.
    let Some(completion) = completion else {
        return Ok(true);
    };
    // The worker run, recorded once the routing save landed the
    // routed + cleared entry: the spawn is gone, so no later
    // cycle re-collects this run and re-records it — the same
    // once-per-run rule as the metered spend below. (The
    // spawn-to-collect dwell already recorded in
    // `route_and_clear_spawn`, on the clear.)
    // The worker-run observation is stamped at collection, like the
    // dwell: the duration comes from the completion's timestamps,
    // but the observation time is when the run was collected, not
    // when the pipeline started. The `now` param stays the decision
    // clock (cap-stop heartbeat above).
    record_collected_run(metrics, completion, entry, now_unix());
    // Metered spend, from the completion file, recorded only
    // once the routing save landed the routed + cleared entry:
    // the dispatch estimate already stands, so only the
    // overshoot over it is recorded as ledger spend (see
    // `record_attributed`), and a re-collection must never
    // record the same overshoot twice. The attribution row
    // carries the run's full metered split, with the
    // cache/fresh split kept, under the package, the step the
    // run last reported (its final step — the completion spans
    // the whole run), and the spawn's backend. The ledger input
    // folds cache reads and writes into the input count at the
    // input price. A failed record logs loudly and the estimate
    // stands — accounting never blocks a filing. No observer
    // or no tokens: nothing to commit. The overshoot is priced
    // at the model the estimate was committed at, never the
    // agent-reported model from the completion.
    if completion.has_tokens() {
        if let Some(observer) = observer.as_deref_mut() {
            let model = observer.action_unit_model().to_string();
            let step = entry
                .lock
                .as_ref()
                .and_then(|lock| lock.step.clone())
                .unwrap_or_else(|| "worker".to_string());
            let backend = entry
                .spawn_record
                .as_ref()
                .map(|spawn| spawn.backend.as_str())
                .unwrap_or("opencode");
            let split = completion.to_token_split();
            if let Err(e) =
                observer.record_attributed(&entry.package, &step, backend, &model, split, dry_run)
            {
                eprintln!(
                    "collect: {}: metered spend not recorded: {e}; the estimate stands",
                    entry.package
                );
            }
        }
    }
    Ok(true)
}
/// Route one collected outcome and clear the spawn record before
/// the routing save lands, so the routed + cleared state persists
/// in a single save: a crash or save failure between the route
/// save and a later clear save used to leave a routed-but-spawned
/// entry behind, and re-collecting it rebuilt the crash handoff
/// with attempt+1 and escalated instead of parking stuck. The
/// router never reads the queue's spawn record (it routes the
/// snapshot entry), so clearing first changes nothing it sees.
/// On a routing failure the spawn rolls back only when routing
/// failed before mutating — a Started/Planned/AuthRejected-style
/// early error, where the stored entry is unchanged: the route
/// never landed, so the entry must stay collectable next cycle.
/// When routing mutated the entry and then its save failed, the
/// in-memory entry is already routed; restoring the spawn would
/// re-create routed+spawned, and the cycle-end rescue would
/// persist it for the next collect to re-collect (duplicate
/// decision, attempt bump via fingerprint match, and — for a
/// ReadyToFile outcome — a second cap reservation). The one-shot
/// path has no rescue save: it aborts without saving, so disk
/// keeps the unrouted+spawned state for a clean retry. A
/// non-save failure after a mutation — the cap reservation
/// failing after the verdict recorded — likewise keeps the
/// cleared spawn: the entry carries a verdict but no filing, and
/// the next dispatch drives it, not the next collect. The
/// rollback decision compares the stored entry against its
/// post-clear snapshot, so it holds whatever the failure was, not
/// just the outcome being routed: the spawn record and
/// `updated_at` are excluded, since the clear itself takes the
/// spawn and stamps the time. Comparing against the pre-clear
/// snapshot would misread the clear itself as a routing
/// mutation: the clear also takes `revoked_at`, so with a
/// persisted revocation timestamp a router error before any
/// mutation looked like a routed change and lost the spawn.
/// The rollback restores the spawn together with the original
/// `revoked_at` (see `Queue::restore_spawn_for`):
/// `record_spawn_for` alone clears it, which would restart the
/// attestation window instead of keeping its deadline.
/// Both available timing samples record
/// here, once per retained clear: the spawn-to-collect dwell, and
/// the worker run when the collect carries a completion (the crash
/// handoff has none, and a merge-Escalated outcome without a
/// converted completion likewise carries no run to time). Every
/// collect path that clears a spawn flows through this function,
/// so each sample records once per run on the normal route, the
/// None-completion route, and the crash handoff alike — including
/// a routing failure after mutation, which keeps the spawn cleared
/// for the rescue to persist — and never on a cap-stopped collect
/// (which returns before this function runs) or a rolled-back one
/// (the spawn is restored, so the next cycle re-collects the run
/// and records then). The metered spend never records here: it
/// commits only in the caller, after the routing save lands. The
/// samples end at collection: the dwell reads a fresh timestamp
/// at the recording point, not the pipeline-start clock the caller
/// passes for its decisions, so discovery and delta watch between
/// pipeline start and collection count toward the run's dwell.
#[allow(clippy::too_many_arguments)]
fn route_and_clear_spawn(
    queue: &mut Queue,
    router: &CollectRouter<'_>,
    observer: &Option<&mut Observer>,
    entry: &QueueEntry,
    outcome: WorkerOutcome,
    completion: Option<&CompletionFile>,
    report: &mut DispatchReport,
    dry_run: &DryRun,
    metrics: Option<&Metrics>,
) -> Result<(), QueueError> {
    let spawn = entry.spawn_record.clone();
    let revoked_at = entry.revoked_at.clone();
    queue.clear_spawn_for(&entry.package, &entry.instance, dry_run)?;
    // The baseline is the post-clear state: the clear itself
    // takes the spawn and the revocation timestamp, so a
    // pre-clear snapshot would read the clear as a mutation.
    let cleared = queue.find_for(&entry.package, &entry.instance).cloned();
    if let Err(e) = router.route(queue, observer, entry, outcome, report) {
        let mutated = match (&cleared, queue.find_for(&entry.package, &entry.instance)) {
            (Some(baseline), Some(after)) => {
                let mut baseline = baseline.clone();
                let mut after = after.clone();
                baseline.spawn_record = None;
                after.spawn_record = None;
                baseline.updated_at = after.updated_at.clone();
                baseline != after
            }
            // The entry vanished mid-route: nothing to compare
            // against, so keep the cleared spawn rather than
            // restoring one onto an entry that no longer exists.
            _ => true,
        };
        if mutated {
            eprintln!(
                "collect: {}: routing failed after mutating the entry; keeping the cleared spawn so the rescue persists the routed state: {e}",
                entry.package
            );
            // The clear is retained, so this run is collected and
            // never re-collected: count both available samples
            // once, like the success path below — the caller exits
            // on this error before its own worker-run recording,
            // and the cleared spawn cannot be collected again.
            // (The rollback arm restores the spawn instead, so it
            // records nothing — the next cycle re-collects the run
            // and records then.) The metered spend stays
            // uncommitted: it records only in the caller, after
            // the routing save lands.
            if let (Some(metrics), Some(spawn)) = (metrics, &spawn) {
                record_spawn_to_collect(metrics, spawn, &entry.package, now_unix());
            }
            if let Some(completion) = completion {
                record_collected_run(metrics, completion, entry, now_unix());
            }
        } else if let Some(spawn) = spawn {
            if let Err(rollback) =
                queue.restore_spawn_for(&entry.package, &entry.instance, spawn, revoked_at, dry_run)
            {
                eprintln!(
                    "collect: {}: could not roll back the spawn record after a routing failure: {rollback}",
                    entry.package
                );
            }
        }
        return Err(e);
    }
    // The clear landed: the routing save persisted the routed +
    // cleared entry, so no later cycle re-collects this run — the
    // dwell records once, here, for every collect clearing path.
    // The sample ends at collection, not at the pipeline-start
    // clock: the timestamp is read fresh, per entry, so the
    // discovery and delta watch before this collect count toward
    // the dwell.
    if let (Some(metrics), Some(spawn)) = (metrics, &spawn) {
        record_spawn_to_collect(metrics, spawn, &entry.package, now_unix());
    }
    Ok(())
}

/// The crash path: synthesise the `Stuck` handoff for a run that
/// died without attesting its steps and route it like dispatch
/// does, with the spawn cleared before routing (see
/// `route_and_clear_spawn`). The step is the lock's step, or
/// "branch" when the run died before the lock recorded one; the
/// unknown is the stable crash reason; the evidence pointer is
/// the agent log in the per-run workdir. The spawn-to-collect
/// dwell records in `route_and_clear_spawn` on the clear, so a
/// crash counts once like any other collected run.
#[allow(clippy::too_many_arguments)]
fn route_crash_handoff(
    queue: &mut Queue,
    router: &CollectRouter<'_>,
    observer: &Option<&mut Observer>,
    report: &mut DispatchReport,
    entry: &QueueEntry,
    workdir: &str,
    reason: &str,
    dry_run: &DryRun,
    metrics: Option<&Metrics>,
) -> Result<(), String> {
    let step = entry
        .lock
        .as_ref()
        .and_then(|lock| lock.step.clone())
        .unwrap_or_else(|| "branch".to_string());
    // Log the full reason loudly: the handoff below keeps only
    // the stable class, and the detail lives nowhere else but
    // the agent log the evidence pointer names.
    eprintln!("collect: {}: crash: {reason}", entry.package);
    // The fingerprint is step + unknown, so the unknown must be
    // stable across cycles: the full reason embeds the run id and
    // the workdir path, and a fresh fingerprint per cycle means
    // the per-fingerprint respawn cap never trips — a persistently
    // bad completion loops stuck/pending instead of escalating.
    let unknown = stable_crash_unknown(reason);
    let handoff = HandoffRecord::from_entry(
        entry,
        HandoffKind::Llm,
        &step,
        Vec::new(),
        &unknown,
        &format!("{workdir}/{LOG_FILE}"),
        None,
    );
    route_and_clear_spawn(
        queue,
        router,
        observer,
        entry,
        WorkerOutcome::Stuck { handoff },
        None,
        report,
        dry_run,
        metrics,
    )
    .map_err(|e| format!("collect: {}: crash routing failed: {e}", entry.package))?;
    // No per-entry save here: the routing save inside route()
    // already landed the routed + cleared entry, and the
    // end-of-collect save persists the batch — a redundant save
    // could spuriously abort a fully-landed entry.
    Ok(())
}

/// The stable crash class for a crash reason: the completion-file
/// reasons embed the run id and the workdir path in their detail,
/// so the raw reason is a fresh fingerprint every cycle. The class
/// keeps the respawn cap honest — the same bad completion is the
/// same unknown again — while the full reason is logged (see
/// `route_crash_handoff`) and the evidence pointer names the log
/// that holds it. The running/exited reasons are already stable
/// (a fixed phrase, an exit code), so they pass through.
fn stable_crash_unknown(reason: &str) -> String {
    if reason.starts_with("completion file invalid:") {
        "completion file invalid".to_string()
    } else if reason.starts_with("completion file unreadable:") {
        "completion file unreadable".to_string()
    } else if reason.starts_with("verdict file unreadable:") {
        "verdict file unreadable".to_string()
    } else if reason.starts_with("handover file unreadable:") {
        "handover file unreadable".to_string()
    } else if reason.starts_with("handover run id mismatch:") {
        "handover run id mismatch".to_string()
    } else if reason.starts_with("handover state is completed but the verdict sidecar is missing") {
        // A constant today, pinned by the missing-sidecar test:
        // the prefix mapping keeps the class stable if detail
        // is ever appended to the reason.
        "handover state is completed but the verdict sidecar is missing".to_string()
    } else {
        reason.to_string()
    }
}

/// Fold a collect report into the dispatch report: the collect
/// ran before dispatch, so its filings and escalations count in
/// the run's totals and the stdout JSON. No cap_remaining update:
/// the dispatcher's value already accounts for the slots collect
/// reserved before dispatch.
fn fold_collect_report(
    report: &mut crate::dispatcher::DispatchReport,
    collect: crate::dispatcher::DispatchReport,
) {
    report.dispatched += collect.dispatched;
    report.filed += collect.filed;
    report.planned += collect.planned;
    report.skipped += collect.skipped;
    report.cap_stopped += collect.cap_stopped;
    report.escalated += collect.escalated;
    report.stuck += collect.stuck;
    report.parked += collect.parked;
    report.held += collect.held;
    // The collect's save failures ride the flag like discovery's
    // and the delta watch's do (see `run_pipeline_once`): a
    // heartbeat or cap-stop save that never landed must take the
    // cycle-end rescue path, not the flush shortcut.
    report.save_failed |= collect.save_failed;
    // Merge the collect's per-forge counts the same way the
    // submitter's fold does, so the folded map sums equal the
    // folded totals: a collect that skips or cap-stops entries
    // must show in the per-forge breakdown, not just the totals.
    for (key, counts) in &collect.dispatch_by_forge {
        let slot = report.dispatch_by_forge.entry(key.clone()).or_default();
        slot.dispatched += counts.dispatched;
        slot.skipped += counts.skipped;
        slot.cap_stopped += counts.cap_stopped;
    }
    report.outcomes.extend(collect.outcomes);
}

/// The default claim window for a handover backend: 2 watcher
/// cycles at the 10-minute watcher cadence (design §1e/§6). A
/// handover still `requested` past it, with no fresh watcher
/// liveness signal, means the watcher never claimed it — the
/// backend is down. The configured per-backend window
/// (`AgentSettings::claim_window_secs`) is what the check reads;
/// this is the default it falls back to. Test-only: the name
/// the tests below use for the default window.
#[cfg(test)]
const MUSE_CLAIM_WINDOW_SECS: u64 = crate::config::DEFAULT_CLAIM_WINDOW_SECS;

/// Whether a handover backend is down for this run: a live
/// spawn whose handover file is still `requested` past the
/// claim window — the watcher never claimed it — with no fresh
/// watcher liveness signal for the backend. Only live spawns
/// count (an entry parked `in_progress`/`pending` with a
/// spawn record): an orphan file with no parked entry behind it
/// is reclaim/watcher cleanup's business, not a backend signal.
/// A claimed run reads as nothing: the watcher renames the file
/// to `.claimed.json` on claim, so the recorded path is gone —
/// the missing file is skipped silently. A file that exists but
/// is unreadable, or a `created_at` that does not parse, is not
/// evidence either — the run itself is handled by the
/// reclaim/escalation paths — so it is skipped (loudly) instead
/// of declaring the backend down.
/// A fresh liveness signal clears the check outright: a live
/// watcher with no free slot claims nothing because it is
/// queuing internally, so an unclaimed handover is a full
/// watcher, not a dead one, and the item stays `requested`
/// with no fallback. A stale or absent signal keeps the age
/// rule, so a watcher that never adopted the signal is still
/// detected as down exactly as before. The backend names which
/// spawn records to watch — a Muse handover says nothing about
/// the external watcher, and the reverse — and the liveness
/// file is per backend too, so one backend's signal never
/// clears another's.
fn handover_backend_down(
    queue: &Queue,
    now: u64,
    backend: AgentBackend,
    claim_window_secs: u64,
) -> bool {
    // A fresh liveness signal for this backend means the watcher
    // is alive: whatever the unclaimed handovers say about
    // queueing, they say nothing about the backend being down.
    // A data-dir failure reads as no signal — the age rule below
    // decides, loudly as before, instead of the check failing
    // the dispatch.
    match queue.data_dir() {
        Ok(dir) => {
            if crate::handover::watcher_liveness_fresh(
                &dir.join("handover"),
                backend,
                now,
                claim_window_secs,
            ) {
                return false;
            }
        }
        Err(e) => {
            eprintln!(
                "{} backend check: cannot resolve queue data dir ({e}); falling back to the handover-age rule",
                backend.as_str()
            );
        }
    }
    for entry in queue.entries() {
        if entry.status != "in_progress" && entry.status != "pending" {
            continue;
        }
        let Some(spawn) = &entry.spawn_record else {
            continue;
        };
        if spawn.backend != backend {
            continue;
        }
        let Some(path) = spawn.handover_path.as_deref() else {
            continue;
        };
        let handover = match HandoverFile::read_from(std::path::Path::new(path)) {
            Ok(handover) => handover,
            // Claimed, archived, or removed: the watcher is working
            // (or reclaim cleaned up) — not a down signal. No
            // `exists()` probe first: a rename landing between the
            // probe and the read would log a spurious unreadable
            // line for a file that is simply gone.
            Err(WorkdirReadError::NotFound(_)) => continue,
            Err(e) => {
                eprintln!(
                    "{} backend check: handover file {path} unreadable ({e}); not outage evidence",
                    backend.as_str()
                );
                continue;
            }
        };
        if handover.state != HANDOVER_STATE_REQUESTED {
            continue;
        }
        let created = match crate::version::parse_rfc3339_to_epoch(&handover.created_at) {
            Some(created) => created,
            None => {
                eprintln!(
                    "{} backend check: handover file {path} has unparsable created_at; not outage evidence",
                    backend.as_str()
                );
                continue;
            }
        };
        let age = now.saturating_sub(created.max(0) as u64);
        if age >= claim_window_secs {
            return true;
        }
    }
    false
}

/// Whether a handover grader names this run: the grader is
/// `{identity}:{run_id}`, so the run part after the last colon
/// must be this run's id and the identity part must be
/// non-empty. The identity itself is the dispatcher's — the
/// collect step does not re-derive it from config — so the
/// check binds the file to the run, not to a prefix: a grader
/// naming another run fails even when the sidecar matches it.
fn handover_grader_names_run(grader: &str, run_id: &str) -> bool {
    match grader.rsplit_once(':') {
        Some((identity, run)) => !identity.is_empty() && run == run_id,
        None => false,
    }
}

/// The executor the dispatcher drives: the `agent:` section's
/// backend picks it, with fallback on backend-down (design
/// §1e/§8).
/// `opencode` (the default) runs the worker container, as
/// before; a declared LLM outage never reroutes it — the
/// dispatcher's probe mode is the established outage path.
/// `muse` hands the item to the Muse backend through a handover
/// file; when the Muse backend is down (a live handover still
/// `requested` past the claim window with no fresh watcher
/// liveness signal) it falls back to opencode
/// when that path is configured and not itself down, and
/// otherwise keeps the dry-run executor: live mode refuses and
/// the entry escalates instead of piling another handover onto
/// a dead backend. `auto` prefers the configured primary,
/// opencode, and falls back to Muse when the opencode backend
/// is down (a declared LLM outage); when Muse is down too it
/// refuses like the unconfigured case. No `agent:` section keeps
/// the dry-run executor: live mode keeps refusing, dry-run logs
/// the detailed would-do plan.
/// The choice is by backend, never by dry-run: in dry-run the
/// live executors log their would-do plan and return Planned,
/// like the dry-run executor. The collect worker keeps its own
/// dry-run executor (see `run_pipeline_once`): collect routes
/// finished runs, it never executes update steps.
/// The outage flag is backend-agnostic today: a declared outage
/// is read as "the opencode primary is down" under `auto`, and
/// as "do not fall back to opencode" under `muse`. A Muse-side
/// failure tripping the flag would misdirect the `auto`
/// fallback at the next cycle; per-backend outage state is a
/// separate design question, not this leaf.
/// A `current_dir()` failure (bare queue filename, deleted cwd)
/// returns an error instead of an executor: the pipeline refuses
/// this dispatch and the daemon continues next cycle, instead of
/// the daemon unwinding out of the dispatch (see `Queue::data_dir`).
fn executor_for_dispatch(
    config: &Config,
    queue: &Queue,
    now: u64,
) -> Result<Box<dyn UpdateExecutor>, String> {
    let Some(agent) = &config.agent else {
        return Ok(Box::new(DryRunExecutor));
    };
    // The handover checks read handover files, so they run
    // only when the selected backend can fall back to or from a
    // handover backend.
    let handover_down =
        |backend| handover_backend_down(queue, now, backend, agent.claim_window_secs(backend));
    let opencode_down = queue.llm_backend_outage().is_some();
    match agent.backend {
        AgentBackend::Opencode => Ok(opencode_executor(agent)),
        AgentBackend::Muse => {
            if !handover_down(AgentBackend::Muse) {
                Ok(Box::new(HandoverExecutor::new(
                    handover_data_dir(queue)?,
                    Some(agent.clone()),
                    AgentBackend::Muse,
                    config.path.clone(),
                    queue.path().to_string(),
                )))
            } else if agent.opencode_configured() && !opencode_down {
                Ok(opencode_executor(agent))
            } else {
                Ok(Box::new(DryRunExecutor))
            }
        }
        AgentBackend::External => {
            // The daemon never spawns the external watcher — it
            // hands the item over through a handover file, and
            // the watcher claims it. When the watcher is down
            // (a live handover still `requested` past the claim
            // window with no fresh watcher liveness signal) the
            // item falls back to opencode when that path is
            // configured, exactly like the Muse arm.
            if !handover_down(AgentBackend::External) {
                Ok(Box::new(HandoverExecutor::new(
                    handover_data_dir(queue)?,
                    Some(agent.clone()),
                    AgentBackend::External,
                    config.path.clone(),
                    queue.path().to_string(),
                )))
            } else if agent.opencode_configured() && !opencode_down {
                Ok(opencode_executor(agent))
            } else {
                Ok(Box::new(DryRunExecutor))
            }
        }
        AgentBackend::Auto => {
            if !opencode_down {
                Ok(opencode_executor(agent))
            } else if !handover_down(AgentBackend::Muse) {
                Ok(Box::new(HandoverExecutor::new(
                    handover_data_dir(queue)?,
                    Some(agent.clone()),
                    AgentBackend::Muse,
                    config.path.clone(),
                    queue.path().to_string(),
                )))
            } else {
                Ok(Box::new(DryRunExecutor))
            }
        }
    }
}

/// The opencode executor for a resolved backend: the opencode
/// spawner serves `backend: opencode` alone, so it is handed
/// the resolved backend, not the
/// configured one — `auto` (or a `muse` fallback) resolves to
/// opencode here, and the clone carries Opencode. For a
/// configured `opencode` the clone is identical.
fn opencode_executor(agent: &AgentSettings) -> Box<dyn UpdateExecutor> {
    let mut agent = agent.clone();
    agent.backend = AgentBackend::Opencode;
    Box::new(LiveExecutor::with_podman(Some(agent)))
}

/// Run one full pipeline pass over `queue` with `config`.
///
/// The clients (`geectl_http`, `obs`, `factory`, `watcher`) are
/// built once by the caller and shared across passes; `packages`
/// scopes the watcher (`None` means the config's packages, or the
/// broad Factory default). `observer` is the daemon's budget
/// observer (`Some`) or `None` on the one-shot path: with one, each
/// dispatched action unit reserves budget before the worker runs and
/// commits its estimated spend after the outcome (see
/// `crate::dispatcher`). The review stages run before the
/// `report_only` return, like the one-shot path: the stage flags
/// gate the queue's actions, `dry_run` gates whether they write,
/// and `report_only` suppresses the acting stages (no comments
/// posted, no changes requested) as well as the dispatcher (no
/// submit requests filed).
/// The filing instance's alias: the first enumerated instance
/// whose URL is the URL the pipeline files to (the effective
/// OBS URL). The first match wins when two scan entries share
/// a URL (the two defaults). None when no enumerated instance
/// matches: the run files through the pipeline's own (default)
/// client, and the gate scopes to nothing.
fn filing_alias_for(instances: &[Instance], filing_url: &str) -> Option<String> {
    instances
        .iter()
        .find(|instance| geectl::auth::same_api_url(&instance.url, filing_url).unwrap_or(false))
        .map(|instance| instance.alias.clone())
}

#[allow(clippy::too_many_arguments)]
pub fn run_pipeline_once(
    geectl_http: &geectl::http::UreqClient,
    http: &dyn crate::http::HttpClient,
    obs: &geectl::obs::ObsClient,
    factory: &FactoryClient,
    watcher: &Watcher,
    config: &Config,
    queue: &mut Queue,
    packages: Option<&[String]>,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    testing: &Testing,
    mut observer: Option<&mut Observer>,
    down_set: DownSet,
    metrics: &Metrics,
    // `scope_git_failures` carries the `--maintainer` scope's
    // failed git-maintainership reads (the main path resolves
    // that scope before the run); the daemon passes none.
    // Merged into the coverage after the sweep, with the poll
    // scope's own failures.
    scope_git_failures: &[crate::hygiene::GitScopeFailure],
) -> Result<PipelineReport, String> {
    // The Gitea client for the maintenance Gitea arm is built
    // here, before the maintained resolution and discovery: the
    // maintained scope reads `_maintainership.json` through it,
    // and own filings are keyed by the instance they were filed
    // to, so the Gitea URL must be known before the filings are
    // computed. "" when no client is configured — the Gitea arm
    // then stays unavailable, and an own Gitea filing keyed to
    // "" matches nothing.
    let pool_host = (!config.maintenance_gitea_host.is_empty())
        .then_some(config.maintenance_gitea_host.as_str());
    let MaintenanceGiteaSelection {
        client,
        error: gitea_error,
    } = maintenance_gitea_client(geectl_http, pool_host);
    let (maintenance_gitea_alias, gitea_client) = match client {
        Some((alias, client)) => (Some(alias), Some(client)),
        None => (None, None),
    };
    let gitea_url = gitea_client
        .as_ref()
        .map(|c| c.base_url().to_string())
        .unwrap_or_default();
    // The maintained-only default resolves once per pass, before
    // any candidate list is built: one membership list, never one
    // read per package. `None` keeps the explicit scopes and the
    // broad default exactly as they were.
    let scope = resolve_poll_maintained_packages_for_obs(
        factory,
        obs,
        gitea_client.as_ref(),
        gitea_error.as_deref(),
        config,
        packages,
    )?;
    let maintained = scope.maintained.as_ref();

    let (entries, mut coverage) = match packages {
        Some(list) => {
            let in_scope: Vec<&str> = list
                .iter()
                .map(|s| s.as_str())
                .filter(|p| config.watched(p))
                .collect();
            watcher.check_packages(&in_scope, &config.package_overrides)
        }
        None => {
            if !config.packages.is_empty() {
                let in_scope: Vec<&str> = config
                    .packages
                    .iter()
                    .map(|s| s.as_str())
                    .filter(|p| config.watched(p))
                    .collect();
                watcher.check_packages(&in_scope, &config.package_overrides)
            } else {
                // Maintained-only default: the packages the acting
                // user maintains, intersected with Factory — or all
                // of Factory except the exclusions when
                // `watch_all_packages` restores the broad default
                // (then `maintained` is `None` and the filter is a
                // no-op). The Factory list still decides the order.
                // It is the list the scope resolution already
                // fetched when the pass is maintained-scoped — one
                // Factory read per pass. The broad default resolves
                // no scope, so it fetches here, as before.
                let fetched;
                let all = match &scope.factory_packages {
                    Some(all) => all,
                    None => {
                        fetched = match factory.list_packages() {
                            Ok(all) => all,
                            Err(e) => {
                                return Err(format!("cannot list Factory packages: {e}"));
                            }
                        };
                        &fetched
                    }
                };
                let candidates: Vec<&str> = all.iter().map(|s| s.as_str()).collect();
                let in_scope = poll_in_scope(&candidates, config, maintained);
                watcher.check_packages(&in_scope, &config.package_overrides)
            }
        }
    };

    // The git leg's failures degrade the coverage: the scope is
    // partial, never empty — the OBS packages still resolved, so
    // the sweep ran; the verdict only says the git leg did not.
    // The `--maintainer` scope's own failures ride in
    // `scope_git_failures` (the main path resolves that scope
    // before the run); the daemon passes none.
    coverage.merge_git_scope_failures(&scope.git_failures);
    coverage.merge_git_scope_failures(scope_git_failures);

    // The exclusions apply even to the full-Factory list, and the
    // maintained-only default applies to the entries too: the
    // watcher must not hand the queue a package the scope pass
    // did not admit.
    let entries: Vec<_> = entries
        .into_iter()
        .filter(|e| config.watched(&e.package))
        .filter(|e| maintained.is_none_or(|m| m.contains(&e.package)))
        .collect();

    // Feed the watcher entries into the queue. In dry-run the queue
    // evaluates the dedup rules and prints the decision for each candidate
    // (would-enqueue / would-skip + reason) and persists nothing; in live
    // mode it enqueues and the state file is written (via the dry-run
    // guard in `Queue::save`) — unless the loop below fails loudly on
    // an auth rejection, which returns before `save`; the next run
    // re-derives the entries that were dropped.
    for entry in &entries {
        let package = entry.package.as_str();
        // The devel-version check is a public-API read: on error, log
        // loudly and skip that check (fail-open for this check only —
        // a transient hiccup must not drop the package).
        let devel_version = |pkg: &str| match obs.devel_version(pkg) {
            Ok(version) => version,
            Err(e) => {
                eprintln!("warning: devel version check failed for {pkg}: {e}");
                None
            }
        };
        // The open-SR check is fail-closed for a non-auth failure:
        // `Queue::add` skips the package instead of queueing it on an
        // unchecked dedup. Without OBS credentials geectl refuses the
        // check before any request (a MissingCredentials refusal
        // naming its own `GEECTL_OBS_*` variables, which freshcrab
        // reads too),
        // so without them an error here is the normal no-credentials
        // case, and skipping is the safe answer until credentials are
        // provided. An auth failure (rotated or expired credentials)
        // is different: it would strike every candidate, so
        // `Queue::add` returns it as an error and the run fails
        // loudly below instead of exiting 0 with an empty batch.
        // The refusal is `MissingCredentials`: the search refuses without auth
        // after building its URL, and a Bearer token is auth — no username
        // is involved (geectl `has_auth` accepts Basic and Bearer alike).
        // The error passes through verbatim.
        let has_open_sr = |pkg: &str| obs.has_open_sr(pkg);
        // The devel-package lookup names the renamed target for the
        // open-SR check: the submit request targets the devel
        // project under the devel name, so the Factory name misses
        // an open SR for a renamed target. A failed lookup falls
        // back to the Factory name (fail-open, like the
        // devel-version check above): the check still runs, just
        // under the old name.
        let devel_package = |pkg: &str| match obs.devel_project(FACTORY_PROJECT, pkg) {
            Ok(Some(record)) => Some(record.package),
            Ok(None) => None,
            Err(e) => {
                eprintln!("warning: devel package lookup failed for {pkg}: {e}");
                None
            }
        };
        if let Err(e) = queue.add(
            QueueEntry::new(
                package,
                &entry.factory_version,
                &entry.upstream_version,
                &entry.source,
                &entry.target,
                entry.kind,
            ),
            DedupChecks {
                devel_version: Some(&devel_version),
                devel_package: Some(&devel_package),
                has_open_sr: Some(&has_open_sr),
            },
            dry_run,
        ) {
            // `Queue::add` only propagates auth rejections (every other
            // check failure is a fail-closed skip inside `add`).
            return Err(format!(
                "OBS authentication rejected ({e}); stopping — check {OBS_CREDENTIAL_SOURCES}"
            ));
        }
    }
    if let Err(e) = queue.save(dry_run) {
        return Err(e.to_string());
    }

    // Updater discovery: apply the
    // sweep's per-source states to the store. A partial sweep
    // degrades with warnings and the verdict, never a silent exit 0.
    record_coverage_states(queue, &coverage, dry_run);
    for warning in &coverage.warnings {
        eprintln!("updater discovery: {warning}");
    }
    // Override notes are stderr-visible in every mode, not only in
    // the report-only feed: a dispatcher run prints no feed, so
    // without this a skip would be silent there.
    for note in &coverage.notes {
        eprintln!(
            "updater discovery: override {} for {}: {}",
            note.override_applied, note.package, note.reason
        );
    }
    match &coverage.verdict {
        crate::discovery::CoverageVerdict::Complete => {
            eprintln!(
                "updater discovery: coverage Complete, {} package(s) checked",
                coverage.checked
            );
        }
        crate::discovery::CoverageVerdict::CompleteExceptDeliberate(skips) => {
            eprintln!(
                "updater discovery: coverage Complete except deliberate skips: {}",
                skips.join(", ")
            );
        }
        crate::discovery::CoverageVerdict::Partial { lost, undetermined } => {
            eprintln!(
                "updater discovery: coverage Partial, {} package(s) checked, lost sources: {}, undetermined packages: {}",
                coverage.checked,
                lost.join(", "),
                undetermined.join(", ")
            );
        }
    }

    // The review queue discovers submissions across all configured
    // instances on every run (report-only: it reads and records,
    // posts nothing). It runs after the update queue is saved, so
    // the own filings it matches against are current. Own filings
    // are keyed by the filing instance (the effective OBS URL the
    // pipeline files to, and the maintenance Gitea instance URL)
    // plus the filing id, so the same number on another instance
    // is never treated as freshcrab's own. The review queue reads
    // through geectl's pull-request surface with geectl's own
    // credentials (GEECTL_*). A discovery failure is logged loudly
    // and the run continues: the review records live in the same
    // store as the update queue, so a corrupt store fails the run
    // at open, but
    // a discovery failure or a malformed geectl config must not
    // break the update pipeline or its stdout JSON.
    // The filing URL and the instance-URL map load together,
    // so the map can never disagree with the URL across two
    // reads; a failed load keys nothing (see `own_filings`).
    let (filing_url, instance_urls) = effective_obs_url_and_instances().unwrap_or_else(|e| {
        eprintln!(
            "review queue: cannot read the effective OBS URL ({e}); own filings will not match"
        );
        (String::new(), Default::default())
    });
    let own_filings = own_filings(queue.entries(), &filing_url, &instance_urls, &gitea_url);
    // One freshness token for this run, shared by the signal
    // refresh and the classification: only snapshots this run
    // refreshed are classified, so a failed refresh never hands
    // an old clean snapshot to the ruleset.
    let freshness = freshness_token();
    // One clock reading for the acting stages: the daemon core
    // dispatches from `actionable_prioritized(config, now)`, so
    // both stages share the same `now`.
    let now = now_unix();
    // One action budget for this run, shared by the comment and
    // request-changes stages: the per-run and per-day caps bound
    // both stages together, with pacing between posts. The caps
    // come from config, not constants.
    let action_budget = ActionBudget::from_config(config);
    // The review queue's unresolved devel names, for the gate
    // record: discovery runs before reviewer discovery, so its
    // report hands them over here.
    let mut queue_unresolved_devel_packages: Vec<String> = Vec::new();
    let discovery_timer = metrics.timer(STAGE_REVIEW_DISCOVERY);
    match discover(
        config,
        &own_filings,
        geectl_http,
        http,
        &mut *queue,
        dry_run,
        &filing_url,
    ) {
        Ok(report) => {
            queue_unresolved_devel_packages = report.unresolved_devel_packages.clone();
            let scanned = report.instances.iter().filter(|i| !i.skipped).count();
            eprintln!(
                "review queue: {scanned} instance arm(s) scanned, {} discovered, {} new, {} updated, {} terminal, {} unresolved",
                report.discovered,
                report.new_records,
                report.updated_records,
                report.terminal_marked,
                report.unresolved
            );
            for (alias, reason) in &report.unscannable {
                eprintln!(
                    "review queue: instance {} unscannable: {}",
                    strip_newlines(alias),
                    strip_newlines(reason)
                );
            }
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} search failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue discovery failed: {e}");
        }
    }
    drop(discovery_timer);

    // Reviewer discovery: the OBS and
    // Gitea legs over the same instances the review queue just
    // scanned, resolving the acting identity per instance. The
    // buckets are recorded in the store, so a partial read is
    // durable state and the dispatch gate reads them from there.
    // A discovery failure is logged loudly and the run continues,
    // like the review queue steps above: the buckets inform the
    // gate, they never break the update pipeline.
    // One instance enumeration for this run, shared by reviewer
    // discovery and the delta watch below: enumerating twice reads
    // the geectl config twice, and the two reads can disagree.
    // On failure both stages log loudly and continue with no
    // instances, like before.
    let instance_scan = enumerate_instances();
    // The GitHub/GitLab sources for reviewer discovery, built
    // from the config's forges entries and the environment tokens
    // (see `github_discovery_sources`): one source per configured
    // host, so they live in this scope and the discovery call
    // below borrows them.
    let github = github_discovery_sources(http, config);
    let gitlab = gitlab_discovery_sources(http, config);
    let reviewer_discovery_timer = metrics.timer(STAGE_REVIEWER_DISCOVERY);
    let ReviewerDiscoveryRun {
        identities,
        fresh: fresh_discovery,
        save_failed: discovery_save_failed,
        listed_before,
        devel: devel_resolutions,
    } = match &instance_scan {
        Ok(scan) => run_reviewer_discovery(
            geectl_http,
            &github,
            &gitlab,
            &mut *queue,
            dry_run,
            scan.clone(),
            &filing_url,
            &queue_unresolved_devel_packages,
        ),
        Err(e) => {
            eprintln!("reviewer discovery: cannot enumerate instances: {e}");
            ReviewerDiscoveryRun::empty()
        }
    };
    drop(reviewer_discovery_timer);

    // The review queue reads the signal snapshot for every
    // non-terminal record on every run (step 2, report-only: it
    // reads and records, posts nothing). It runs after discovery,
    // so the records it refreshes are current. A refresh failure
    // is logged loudly and the run continues, like discovery: the
    // review records share the update queue's store and must not
    // break the update pipeline or its stdout JSON.
    // Which refresh legs failed, for the delta watch: a failure
    // skips only that instance's leg, per instance — the healthy
    // instances' entries still refresh, the failed instance's old
    // entries carry forward, and no RESOLVE line is fabricated for
    // what the run could not read.
    let mut refresh_failed_obs: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut refresh_failed_gitea: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let signals_timer = metrics.timer(STAGE_REVIEW_SIGNALS);
    match refresh_signals(
        config,
        &own_filings,
        geectl_http,
        &mut *queue,
        dry_run,
        &freshness,
        now,
        &filing_url,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: signals refreshed for {} records, {} with failed reads, {} skipped (out of scope)",
                report.refreshed, report.failed, report.skipped_out_of_scope
            );
            if !report.unresolved_devel_packages.is_empty() {
                eprintln!(
                    "review queue: devel name unresolved for {}; the refresh scope may have skipped their records",
                    report
                        .unresolved_devel_packages
                        .iter()
                        .map(|name| strip_newlines(name))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            for instance in &report.instances {
                if instance.error.is_some() && !instance.skipped {
                    match instance.backend.as_str() {
                        "obs" => {
                            refresh_failed_obs.insert(instance.alias.clone());
                        }
                        "gitea" => {
                            refresh_failed_gitea.insert(instance.alias.clone());
                        }
                        _ => {}
                    }
                }
            }
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} refresh failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue signal refresh failed: {e}");
        }
    }
    drop(signals_timer);

    // Delta watch: diff the review
    // records against the stored submission baseline and log NEW,
    // state-change and RESOLVE lines. A failure is logged loudly
    // and the run continues, like the review queue steps above.
    // Per-instance OBS clients for the watch's final-state reads:
    // an outgoing SR's final state is read on the instance it
    // lives on, never on the filing instance's client.
    let mut delta_obs: std::collections::HashMap<String, (String, geectl::obs::ObsClient<'_>)> =
        std::collections::HashMap::new();
    // The filing instance's alias: the enumerated instance whose
    // URL is the effective OBS URL the pipeline files to. The
    // dispatch gate needs it to scope the reviewer-role
    // self-filter to the filing instance (see `gate_input`).
    let mut filing_alias: Option<String> = None;
    match &instance_scan {
        Ok(scan) => {
            filing_alias = filing_alias_for(&scan.instances, &filing_url);
            for instance in &scan.instances {
                let obs_arm = instance_clients(geectl_http, instance).obs;
                if let Some(obs_arm) = obs_arm {
                    // One OBS client per alias: the enumeration
                    // rejects an alias naming two OBS URLs, so at
                    // most one entry per alias carries an OBS
                    // client — the two defaults share the alias
                    // but only one carries OBS credentials. The
                    // first entry in scan order wins as the
                    // backstop, matching how `filing_alias` above
                    // takes the first URL match, and the gate's
                    // per-instance reads stay on the instance the
                    // alias names.
                    delta_obs
                        .entry(instance.alias.clone())
                        .or_insert((instance.url.clone(), obs_arm));
                }
            }
        }
        Err(e) => {
            eprintln!("delta watch: cannot enumerate instances for final-state reads: {e}");
        }
    }
    let delta_watch_timer = metrics.timer(STAGE_DELTA_WATCH);
    let delta_save_failed = run_delta_watch(
        &mut *queue,
        &identities,
        &refresh_failed_obs,
        &refresh_failed_gitea,
        &delta_obs,
        dry_run,
    );
    drop(delta_watch_timer);
    // A failed reviewer-discovery or delta-watch save leaves an
    // in-memory mutation the file lacks: the cycle-end flush
    // shortcut would report clean and the next cycle's reload
    // would drop it, so the failure rides the report to the
    // cycle-end save (see `finish_cycle`).
    let save_failed = discovery_save_failed || delta_save_failed;

    // The review queue classifies every snapshot against the
    // ruleset (step 3, report-only: it records the tier and the
    // decided action; it posts nothing). It runs after the signal
    // refresh, so the snapshots it classifies are current. A
    // ruleset that fails to load refuses the run: the failure is
    // logged loudly and the run classifies nothing (the
    // classification is skipped, not defaulted). Like discovery
    // and refresh, a classification failure must not break the
    // update pipeline or its stdout JSON.
    let classify_timer = metrics.timer(STAGE_REVIEW_CLASSIFY);
    match classify_records(review_ruleset_path, &mut *queue, dry_run, Some(&freshness)) {
        Ok(report) => {
            eprintln!(
                "review queue: classified {} records ({} auto, {} mid, {} human; {} skipped: {} terminal, {} escalated, {} without snapshot, {} no longer open, {} not refreshed this run)",
                report.classified,
                report.auto,
                report.mid,
                report.human,
                report.skipped_terminal
                    + report.skipped_escalated
                    + report.skipped_no_snapshot
                    + report.skipped_not_open
                    + report.skipped_not_refreshed,
                report.skipped_terminal,
                report.skipped_escalated,
                report.skipped_no_snapshot,
                report.skipped_not_open,
                report.skipped_not_refreshed
            );
        }
        Err(e) => {
            eprintln!("review queue classification failed: {e}");
        }
    }
    drop(classify_timer);

    // The daemon reviewer stage: once per run,
    // after classification, record the verdict grades staged on
    // review records (see `PendingGrade`). It runs after
    // classification, so the records it records on are current,
    // and before the hotfix-arrival notifications, so a newly
    // recorded FIXABLE notifies in the same run. A ruleset that
    // fails to load fails the stage, like classification: the
    // error is returned, the caller logs it loudly, the grades
    // stay staged, and the run continues, like the other review
    // stages.
    let reviewer_verdict_timer = metrics.timer(STAGE_REVIEWER_VERDICT);
    match record_pending_verdicts(&mut *queue, dry_run, review_ruleset_path) {
        Ok(report) => {
            if report.pending > 0 {
                eprintln!(
                    "review queue: {} pending verdict grade(s): {} recorded, {} escalated, {} refused, {} deferred, {} not found",
                    report.pending,
                    report.recorded,
                    report.escalated,
                    report.refused,
                    report.deferred,
                    report.not_found
                );
            }
        }
        Err(e) => {
            eprintln!("review queue verdict recording failed: {e}");
        }
    }
    drop(reviewer_verdict_timer);

    // The fix-work router: a FIXABLE record's fix
    // is dispatched through the LLM handoff and queued as a
    // Hotfix update entry, so the dispatcher takes it before
    // Routine work in the same run. It runs after the verdict
    // stage, so the records it routes on are current. A routing
    // failure is logged loudly and the run continues, like the
    // other review stages: the record stays FIXABLE for the next
    // cycle.
    if let Err(e) = route_hotfix_fix_work(&mut *queue, dry_run) {
        eprintln!("review queue fix-work routing failed: {e}");
    }

    // The cooldown-expired notifications: once per
    // run, after classification, notify for every self-owned
    // submission whose 24-hour cooldown has expired and that
    // has not been notified for this cooldown period yet. A
    // failure is logged loudly and the run continues, like the
    // other review stages.
    match notify_expired_cooldowns(&mut *queue, dry_run, now) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {notified} expired cooldown notification(s) (dry run)"
                    );
                } else {
                    eprintln!("review queue: recorded {notified} expired cooldown notification(s)");
                }
            }
        }
        Err(e) => {
            eprintln!("review queue cooldown notification failed: {e}");
        }
    }

    // The hotfix-arrival notifications: once per
    // run, after classification, notify for every hotfix
    // arrival not yet notified. A failure is logged loudly and
    // the run continues, like the other review stages.
    match notify_hotfix_arrivals(&mut *queue, dry_run) {
        Ok(notified) => {
            if notified > 0 {
                if dry_run.enabled() {
                    eprintln!("review queue: would record {notified} hotfix arrival notification(s) (dry run)");
                } else {
                    eprintln!("review queue: recorded {notified} hotfix arrival notification(s)");
                }
            }
        }
        Err(e) => {
            eprintln!("review queue hotfix notification failed: {e}");
        }
    }

    // The human handoff (step 4): each run lists the human-tier
    // items with ref, tier, signal snapshot, ruleset version, and
    // the exact question for the human. The report is the handoff;
    // the human acts through the geectl `pull-request` CLI or the
    // web UI. A failure to read the handoff is logged loudly and
    // the run continues.
    match human_handoff_report(queue) {
        Ok(items) => {
            for item in &items {
                let snapshot = item.signal_snapshot.as_ref().map_or_else(
                    || "no snapshot".to_string(),
                    |snapshot| snapshot.to_string(),
                );
                eprintln!(
                    "review queue: human tier: {} {} tier={} ruleset={} question: {} snapshot: {}",
                    item.instance,
                    item.reference,
                    item.tier,
                    item.ruleset_version.as_deref().unwrap_or("none"),
                    item.question,
                    snapshot
                );
            }
        }
        Err(e) => {
            eprintln!("review queue handoff report failed: {e}");
        }
    }

    // Lock recovery, once per pipeline run: stale locks in both
    // stores are reclaimed here, before the acting stages and
    // before the dispatcher's `in_progress` reset — the four
    // review arms used to run this prologue per instance, and the
    // dispatcher ran its own copy, so the first arm had already
    // reclaimed everything the rest re-scanned for. The daemon's
    // cycle runs this pipeline once per cycle, and the one-shot
    // path runs the same pipeline, so one pass covers both. A
    // reclaim failure is fatal: the run must not act on locks
    // nobody holds.
    // A run starts with no cap slot reserved: the daemon reuses
    // one Queue across cycles, so a reservation that survived its
    // run (a dispatch error, a deferred filing) must not shrink
    // the next run's cap until restart — a run's reservations
    // never outlive the run (see `Queue::reset_sr_reservations`).
    // It resets here, before collect, not at dispatch start:
    // collect reserves slots for its filings, and dispatch must
    // account for them instead of resetting them away.
    queue.reset_sr_reservations();
    // Collect finished live-executor runs before reclaim: a
    // collected entry's lock clears with its routing, so reclaim
    // must never see it first. Dry-run and report-only leave
    // parked runs alone — collect files and escalates, so it acts
    // only in live mode. The collect report folds into the
    // dispatch report after dispatch, below.
    // The dispatch gateway for this run: one resolver for
    // collect, execute, gate, and file, built from the delta
    // watch's enumeration. With no scannable instances the
    // gateway is the single default client; the resolver still
    // fails closed for a tagged entry, so an empty scan never
    // silently routes tagged work through the default client.
    let gateway = if delta_obs.is_empty() {
        let mut gateway =
            crate::obs_gateway::GeectlObsGateway::new(obs).with_obs_url(filing_url.clone());
        if let Some(gitea) = gitea_client.as_ref() {
            gateway = gateway.with_gitea(gitea);
        }
        gateway
    } else {
        crate::obs_gateway::GeectlObsGateway::from_instance_clients(
            obs,
            delta_obs
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), client)),
            filing_alias.clone(),
            gitea_client.as_ref(),
        )
        .with_obs_url(filing_url.clone())
    };
    let collect_report = if dry_run.live() && !config.report_only {
        // The collect worker keeps the dry-run executor: collect
        // routes finished runs (`worker.collect`), it never
        // executes update steps, so the executor selection is
        // the dispatch site only.
        let collect_executor = DryRunExecutor;
        // Collect routes through the dispatch gateway: a
        // collected run files on its entry's instance, never
        // through the default client.
        let collect_worker =
            Worker::new(&gateway, &collect_executor, &config.home_project, dry_run)
                .with_metrics(metrics);
        let collect = {
            let _collect_timer = metrics.timer(STAGE_COLLECT);
            collect_finished_runs(
                &mut *queue,
                &mut observer,
                config,
                dry_run,
                testing.enabled(),
                &collect_worker,
                &PodmanInspector,
                now,
            )
            .map_err(|e| format!("error: collect failed: {e}"))?
        };
        let ready = collect
            .outcomes
            .iter()
            .filter(|o| o.outcome == "pending-filing")
            .count();
        if ready > 0 || collect.escalated > 0 || collect.stuck > 0 {
            eprintln!(
                "collected {} finished run(s), {} ready to file, {} escalated, {} stuck",
                ready + collect.escalated + collect.stuck,
                ready,
                collect.escalated,
                collect.stuck
            );
        }
        Some(collect)
    } else {
        None
    };

    // The claim window is the configured per-backend window,
    // the same one backend selection reads: a watcher that touched
    // its marker inside it is live, so the reclaim preserves the
    // request it is about to claim instead of revoking it.
    let claim_window = |backend: AgentBackend| {
        config
            .agent
            .as_ref()
            .map(|agent| agent.claim_window_secs(backend))
            .unwrap_or(crate::config::DEFAULT_CLAIM_WINDOW_SECS)
    };
    let reclaim_timer = metrics.timer(STAGE_RECLAIM);
    let reclaim = reclaim_for_cycle(queue, now, dry_run, &PodmanInspector, &claim_window)?;
    drop(reclaim_timer);
    if dry_run.live() && (reclaim.queue_requeued > 0 || reclaim.queue_parked > 0) {
        eprintln!(
            "reclaimed {} stale locks ({} requeued, {} parked with unreconciled intent)",
            reclaim.queue_requeued + reclaim.queue_parked,
            reclaim.queue_requeued,
            reclaim.queue_parked
        );
    }
    if dry_run.live() && reclaim.queue_content_silence > 0 {
        eprintln!(
            "escalated {} locks with content unchanged for the reclaim window while heartbeating",
            reclaim.queue_content_silence
        );
    }
    if dry_run.live() && (reclaim.review_requeued > 0 || reclaim.review_parked > 0) {
        eprintln!(
            "reclaimed {} stale record locks ({} requeued, {} parked with unreconciled intent)",
            reclaim.review_requeued + reclaim.review_parked,
            reclaim.review_requeued,
            reclaim.review_parked
        );
    }
    if dry_run.live() && reclaim.review_content_silence > 0 {
        eprintln!(
            "escalated {} record locks with content unchanged for the reclaim window while heartbeating",
            reclaim.review_content_silence
        );
    }

    // The review queue posts triage comments (step 5,
    // comment-only stage): records whose decided action is
    // `comment`, through geectl's pull-request comment call. The
    // stage is off by default and runs only on its explicit
    // go-ahead (`review_comment_stage`); the driver refuses a
    // misordered stage. Like discovery, refresh, and classify,
    // this runs before the `report_only` return below — but
    // `report_only` suppresses it: the stage flags gate whether
    // it acts, `dry_run` gates whether it writes, and
    // `report_only` stops it from posting at all. A failure is
    // logged loudly and the run continues.
    if config.report_only && config.review_comment_stage {
        eprintln!("review queue: comment stage skipped: report_only suppresses reviewer writes");
    }
    // The timer exists only when the stage is ready: a suppressed
    // stage records nothing, not a near-zero observation.
    let comment_timer = crate::review_queue::review_stage_ready(config, ReviewStage::Comment)
        .unwrap_or(false)
        .then(|| metrics.timer(STAGE_REVIEW_COMMENT));
    match post_comments(
        config,
        &own_filings,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: comments posted for {} records, {} already posted, {} adopted from the server, {} planned (dry-run), {} skipped, {} not refreshed, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.posted,
                report.skipped_unchanged,
                report.skipped_adopted,
                report.planned,
                report.skipped,
                report.skipped_not_refreshed,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::Comment)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} comment failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue comment stage failed: {e}");
        }
    }
    drop(comment_timer);

    // The review queue requests changes (step 6, reject stage):
    // records whose decided action is `request-changes`, through
    // geectl's pull-request request-changes call. The stage is off
    // by default and runs only on its explicit go-ahead
    // (`review_request_changes_stage`, which needs the comment
    // stage on); the driver refuses a misordered stage. Like the
    // comment stage, this runs before the `report_only` return
    // below — but `report_only` suppresses it: the stage flags
    // gate whether it acts, `dry_run` gates whether it writes,
    // and `report_only` stops it from requesting changes at all.
    // A failure is logged loudly and the run continues.
    // The skip log fires only when the stage is otherwise ready:
    // the ordering check runs before the `report_only` check, so
    // a misordered stage (request-changes on, comment off) errors
    // in `request_changes` below instead of logging a skip it
    // never took. The comment stage needs no such gate: its
    // readiness can never Err (`earlier_on` is hardcoded true).
    if config.report_only
        && config.review_request_changes_stage
        && review_stage_ready(config, ReviewStage::RequestChanges).is_ok()
    {
        eprintln!(
            "review queue: request-changes stage skipped: report_only suppresses reviewer writes"
        );
    }
    let request_changes_timer =
        crate::review_queue::review_stage_ready(config, ReviewStage::RequestChanges)
            .unwrap_or(false)
            .then(|| metrics.timer(STAGE_REVIEW_REQUEST_CHANGES));
    match request_changes(
        config,
        &own_filings,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: changes requested for {} records, {} already requested, {} already changes-requested on the server, {} planned (dry-run), {} skipped, {} not refreshed, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.requested,
                report.skipped_unchanged,
                report.skipped_already_requested,
                report.planned,
                report.skipped,
                report.skipped_not_refreshed,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::RequestChanges)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} request-changes failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue request-changes stage failed: {e}");
        }
    }
    drop(request_changes_timer);

    // The review queue starts trivial-fix grace periods (step 7,
    // accept stage): records whose decided action is
    // `accept-trivial`, through geectl's pull-request comment
    // call. The stage is off by default and runs only on its
    // explicit go-ahead (`review_accept_stage`, which needs the
    // comment and request-changes stages on); the driver refuses
    // a misordered stage. Like the comment stage, this runs
    // before the `report_only` return below — but `report_only`
    // suppresses it: the stage flags gate whether it acts,
    // `dry_run` gates whether it writes, and `report_only` stops
    // it from posting at all. A failure is logged loudly and the
    // run continues. The skip log fires only when the stage is
    // otherwise ready: the ordering check runs before the
    // `report_only` check, so a misordered stage errors in
    // `act_accept_trivial` below instead of logging a skip it
    // never took.
    if config.report_only
        && config.review_accept_stage
        && review_stage_ready(config, ReviewStage::Accept).is_ok()
    {
        eprintln!("review queue: accept stage skipped: report_only suppresses reviewer writes");
    }
    let trivial_timer = crate::review_queue::review_stage_ready(config, ReviewStage::Accept)
        .unwrap_or(false)
        .then(|| metrics.timer(STAGE_REVIEW_TRIVIAL));
    match act_accept_trivial(
        config,
        &own_filings,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: grace periods started for {} records, {} comments posted, {} already posted, {} adopted from the server, {} escalated (tier unresolvable), {} planned (dry-run), {} skipped, {} not refreshed, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.graces_started,
                report.posted,
                report.skipped_unchanged,
                report.skipped_adopted,
                report.escalated,
                report.planned,
                report.skipped,
                report.skipped_not_refreshed,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::Accept)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} accept failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue accept stage failed: {e}");
        }
    }
    drop(trivial_timer);

    // The follow-up stage (stage 7b): acts on records whose
    // trivial-fix grace expired, after a human approved the exact
    // reviewed revision — through geectl's working-copy `commit`.
    // Like the accept stage, this runs before the `report_only`
    // return below — but `report_only` suppresses it: the stage
    // flags gate whether it acts, `dry_run` gates whether it
    // writes, and `report_only` stops it from writing at all. A
    // failure is logged loudly and the run continues. The skip
    // log fires only when the stage is otherwise ready: the
    // ordering check runs before the `report_only` check, so a
    // misordered stage errors in `act_follow_up` below instead
    // of logging a skip it never took.
    if config.report_only
        && config.review_follow_up_stage
        && review_stage_ready(config, ReviewStage::FollowUp).is_ok()
    {
        eprintln!("review queue: follow-up stage skipped: report_only suppresses reviewer writes");
    }
    let followup_timer = crate::review_queue::review_stage_ready(config, ReviewStage::FollowUp)
        .unwrap_or(false)
        .then(|| metrics.timer(STAGE_REVIEW_FOLLOWUP));
    match act_follow_up(
        config,
        &own_filings,
        geectl_http,
        &mut *queue,
        review_ruleset_path,
        dry_run,
        &action_budget,
        Some(&freshness),
        now,
    ) {
        Ok(report) => {
            eprintln!(
                "review queue: follow-up writes landed for {} records, {} already followed up, {} awaiting approval, {} planned (dry-run), {} skipped, {} not refreshed, {} escalated, {} cap-stopped, {} canary-stopped, {} failed {})",
                report.followed_up,
                report.skipped_unchanged,
                report.awaiting_approval,
                report.planned,
                report.skipped,
                report.skipped_not_refreshed,
                report.escalated,
                report.cap_stopped,
                report.canary_stopped,
                report.failed,
                cap_tail(&action_budget, ReviewActionKind::FollowUp)
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} follow-up failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue follow-up stage failed: {e}");
        }
    }
    drop(followup_timer);

    // The reconcile pass: parked records whose
    // follow-up intent is unreconciled get a server re-read before
    // dispatch, so a landed write records and clears instead of
    // waiting on a human, and a provably absent write requeues.
    // The pass only reads; it writes nothing to the forge. A
    // failure is logged loudly and the run continues.
    if config.report_only
        && config.review_follow_up_stage
        && review_stage_ready(config, ReviewStage::FollowUp).is_ok()
    {
        eprintln!("review queue: reconcile stage skipped: report_only suppresses reviewer writes");
    }
    let reconcile_timer = crate::review_queue::review_stage_ready(config, ReviewStage::FollowUp)
        .unwrap_or(false)
        .then(|| metrics.timer(STAGE_RECONCILE));
    match reconcile_parked(config, &own_filings, geectl_http, &mut *queue, dry_run) {
        Ok(report) => {
            eprintln!(
                "review queue: parked records reconciled: {} landed, {} requeued, {} inconclusive, {} skipped (forge down), {} planned (dry-run)",
                report.landed,
                report.requeued,
                report.inconclusive,
                report.skipped_down,
                report.planned
            );
            for instance in &report.instances {
                if let Some(error) = &instance.error {
                    if instance.skipped {
                        eprintln!(
                            "review queue: {} {} skipped: {error}",
                            instance.alias, instance.backend
                        );
                    } else {
                        eprintln!(
                            "review queue: {} {} reconcile failed: {error}",
                            instance.alias, instance.backend
                        );
                    }
                }
            }
        }
        Err(e) => {
            eprintln!("review queue reconcile stage failed: {e}");
        }
    }
    drop(reconcile_timer);

    // Report-only gates the dispatcher and the acting review
    // stages: the watcher above has already enqueued, and in live
    // mode the queue state file was already written (the queue is
    // the watcher's staging state, not a filing). `dry_run` is the
    // flag that prevents all writes.
    if config.report_only {
        // The stdout JSON is the versioned feed envelope, not the
        // bare entries array: the coverage verdict rides the feed
        // so a partial sweep is visible in the output, not only on
        // stderr (see `crate::feed::FeedReport` and
        // `docs/report-only-feed.md`).
        let feed = crate::feed::FeedReport::report_only(entries, &coverage, save_failed);
        let json = serde_json::to_string_pretty(&feed)
            .map_err(|e| format!("cannot serialize report-only feed: {e}"))?;
        return Ok(PipelineReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            stuck: 0,
            parked: 0,
            held: 0,
            dispatch_by_forge: std::collections::BTreeMap::new(),
            save_failed,
            stdout_json: json,
        });
    }

    // The dispatcher drives the queued entries through the worker and
    // files submit requests to the devel projects. Dry-run (default
    // true) still applies: the worker logs the plan and the exact SR
    // payload and files nothing. The executor is the backend the
    // `agent:` section selects (`opencode` runs the worker
    // container, `muse` hands over through a handover file, `auto`
    // prefers opencode with fallback on backend-down) — and in live
    // mode without an `agent:` section, or with both backends down,
    // the entries refuse and escalate instead of filing (see
    // `executor_for_dispatch`).
    let executor = executor_for_dispatch(config, queue, now)?;
    // The worker drives OBS through the gateway (geectl behind it);
    // the Factory collector keeps the raw ObsClient (its public
    // reads are geectl calls, not freshcrab OBS logic). The gateway
    // also carries the Gitea client for the maintenance Gitea arm
    // (built above, before discovery, so own filings can key Gitea
    // filings by its URL); none configured means the Gitea arm
    // fails closed (see `maintenance_gitea_client`).
    // The dispatch gateway routes each filing through its entry's
    // instance client (one view per scannable instance from the
    // delta watch above); an instance with no client escalates
    // the filing instead of filing through the default client's
    // credentials. The Gitea client attaches to the default
    // instance's view only. With no scannable instances the
    // gateway is the single default client, and a tagged entry
    // fails closed instead of routing through it. The gateway
    // was built before collect above, so both halves resolve
    // through the same views.
    let worker = Worker::new(&gateway, executor.as_ref(), &config.home_project, dry_run)
        .with_metrics(metrics);
    // The dispatch gate reads the
    // store's review records plus live OBS reads. The reviewer
    // record is this run's fresh one when discovery produced
    // one: a dry run never persists it, so the stored record
    // would hand the gate the previous run's buckets. The fresh
    // record does not change mid-run.
    // The gate reads open OBS requests on the instance they live
    // on: the per-instance clients come from the delta watch's
    // enumeration, which covers the same instances discovery just
    // scanned. An instance with no client fails the gate closed
    // for its records (see `gate_input`), never reads on the
    // filing instance's client.
    let gate_instance_obs: std::collections::HashMap<String, &geectl::obs::ObsClient<'_>> =
        delta_obs
            .iter()
            .map(|(alias, (_url, obs))| (alias.clone(), obs))
            .collect();
    // The submitter runs after dispatch, on the same run: it files
    // on the filing instance, so the alias is cloned here before
    // the gate source takes it. Each filing and forward judges
    // under its own instance view's login — the submitter takes
    // no login argument, so no login can leak across instances.
    let submitter_filing_instance = filing_alias.clone();
    let gate_source = PipelineGateSource::new(
        obs,
        identities,
        discovery_for_gate(fresh_discovery),
        gate_instance_obs,
        filing_alias.clone(),
    )
    .with_listed_unknowns(listed_before)
    .with_devel_resolutions(devel_resolutions);
    let dispatcher = Dispatcher::new(&worker, config, dry_run, testing.enabled(), &gate_source)
        .with_down_set(down_set)
        .with_maintenance_gitea_alias(maintenance_gitea_alias)
        .with_filing_alias(filing_alias);
    let mut report = {
        let _dispatch_timer = metrics.timer(STAGE_DISPATCH);
        dispatcher
            .dispatch(&mut *queue, observer)
            .map_err(|e| format!("error: dispatch failed: {e}"))?
    };

    // Fold the collect report in: the collect ran before
    // dispatch, so its filings and escalations count in the run's
    // totals and the stdout JSON.
    if let Some(collect) = collect_report {
        fold_collect_report(&mut report, collect);
    }
    // The submitter queue: file the pending direct
    // filings the worker recorded, and evaluate the forward rules on
    // the review records. It runs after dispatch, and its counts fold
    // into the dispatch report before anything prints it.
    // The submitter fails the run loudly on an auth failure or
    // a failed queue save: a partial report must not fold into an
    // Ok pipeline report with a green exit.
    let submitter_report = crate::submitter::run_submitter(
        &mut *queue,
        &gateway,
        config,
        submitter_filing_instance.as_deref(),
        dry_run,
        testing.enabled(),
    )
    .map_err(|e| format!("error: submitter failed: {e}"))?;
    fold_submitter_report(
        &mut report,
        &submitter_report,
        queue.cap_remaining(config.daily_sr_cap),
    );
    // The submitter recorded notifications after the dispatcher's
    // end-of-dispatch flush: flush them now. No save here — the
    // submitter saves every mutation itself (the direct phase
    // saves its outcomes, every forward mutation saves its
    // reviews, a filed forward saves the queue), so a second save
    // would persist nothing.
    queue.notifier().flush(dry_run);
    eprintln!(
        "dispatched {} package(s), filed {} SR(s), {} planned, {} skipped, {} cap-stopped, {} escalated, {} stuck, {} parked, {} held",
        report.dispatched,
        report.filed,
        report.planned,
        report.skipped,
        report.cap_stopped,
        report.escalated,
        report.stuck,
        report.parked,
        report.held
    );
    eprintln!(
        "submitter: filed {} direct + {} forward(s), {} planned, {} skipped, {} cap-stopped, {} held",
        submitter_report.direct_filed,
        submitter_report.forwards_filed,
        submitter_report.direct_planned + submitter_report.forwards_planned,
        submitter_report.direct_skipped + submitter_report.forwards_skipped,
        submitter_report.direct_cap_stopped + submitter_report.forwards_cap_stopped,
        submitter_report.direct_held + submitter_report.forwards_held
    );
    // The one-shot path prints this report and fails the run
    // on a save failure: the flag rides the stdout JSON so a
    // failed discovery, delta-watch, or collect save is visible,
    // not silent. The fold above already OR'd the collect's flag
    // in, so this ORs the discovery/delta flag without clobbering
    // it.
    report.save_failed |= save_failed;
    let json = serde_json::to_string_pretty(&report)
        .map_err(|e| format!("cannot serialize dispatch report: {e}"))?;
    Ok(PipelineReport {
        dispatched: report.dispatched,
        filed: report.filed,
        planned: report.planned,
        skipped: report.skipped,
        cap_stopped: report.cap_stopped,
        escalated: report.escalated,
        stuck: report.stuck,
        parked: report.parked,
        held: report.held,
        dispatch_by_forge: report.dispatch_by_forge,
        save_failed: report.save_failed,
        stdout_json: json,
    })
}

/// The acting identities reviewer discovery resolved per
/// instance: `(obs_login, gitea_login)`. Either side is None when
/// that arm has no credentials or its identity read failed.
pub type InstanceIdentities = std::collections::HashMap<String, (Option<String>, Option<String>)>;

/// A run's devel resolutions, per (instance alias, package): the
/// resolved (devel project, devel package), or None when the
/// package has no devel project.
type DevelCache = std::collections::HashMap<(String, String), Option<(String, String)>>;

/// Project-meta reads for an instance with no OBS arm:
/// every read fails, so reviewer discovery's detail lookups read
/// UNKNOWN instead of inventing a maintainer set. The OBS leg
/// itself already reads UNKNOWN without its arm; this stub only
/// covers the Gitea leg's meta-dependent detail reads.
struct NoMeta;

impl ProjectMetaRead for NoMeta {
    fn project_maintainers(
        &self,
        _project: &str,
        _memberships: &GroupMembershipCache,
    ) -> Result<std::collections::BTreeSet<String>, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: project meta unavailable",
        ))
    }

    fn project_has_scmsync(&self, _project: &str) -> Result<bool, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: project meta unavailable",
        ))
    }

    fn reviewers(&self, _project: &str, _package: &str) -> Result<Vec<String>, GeectlError> {
        Err(GeectlError::new(
            ErrorKind::ServerError,
            "no OBS arm on this instance: project meta unavailable",
        ))
    }
}

/// The stored form of one leg outcome at the persistence
/// boundary: the typed outcome, with the unknown reason's
/// newlines stripped so a hostile reason cannot forge lines in
/// the persisted record.
fn stored_leg(outcome: &LegOutcome) -> LegOutcome {
    match outcome {
        LegOutcome::Unknown(reason) => LegOutcome::Unknown(strip_newlines(reason)),
        leg => leg.clone(),
    }
}

/// The stored bucket items for a leg's summaries: the reference
/// plus the target package the gate matches on. The package comes
/// from the forge's split (`crate::ident::split_repository`): a
/// last-segment parse would store `c` for a retargeted `a/b/c`
/// target, and the gate would match it to the wrong package. An
/// unparsable target stores `""` — the existing fail-closed
/// encoding, which the gate matches to every package (see
/// `gate_input`), so an item whose target cannot be read never
/// files over silently.
fn bucket_items(
    forge: ForgeKind,
    summaries: &[geectl::pull_request::PullRequestSummary],
) -> Vec<ReviewerDiscoveryBucketItem> {
    summaries
        .iter()
        .map(|summary| ReviewerDiscoveryBucketItem {
            reference: summary.reference.to_string(),
            package: package_of_target(forge, &summary.target.repository).to_string(),
        })
        .collect()
}

/// The stored bucket items for a GitHub/GitLab leg's rows: the
/// reference plus the target package the gate matches on. The
/// package comes from the forge's split
/// (`crate::ident::split_repository`): a GitLab project path is
/// nested (`group/sub/project`), and the strict split would store
/// `""` for it — matching every package — instead of its project.
/// An unparsable target stores `""` — the existing fail-closed
/// encoding, which the gate matches to every package, so an item
/// whose target cannot be read never files over silently.
fn review_bucket_items(forge: ForgeKind, rows: &[ReviewRow]) -> Vec<ReviewerDiscoveryBucketItem> {
    rows.iter()
        .map(|row| ReviewerDiscoveryBucketItem {
            reference: row.reference.clone(),
            package: package_of_target(forge, &row.target).to_string(),
        })
        .collect()
}

/// An explicit unknown reviewer-discovery entry for an instance
/// this run could not scan: empty buckets, all four legs UNKNOWN,
/// and the reason in `unknown_items`, so the dispatch gate fails
/// closed on it instead of reading the previous run's buckets —
/// or an empty list — as current.
fn unknown_discovery_instance(alias: &str, reason: &str) -> ReviewerDiscoveryInstance {
    // The alias is the stored key and stays as-is; the reason and
    // the rendered warning are stripped, so a hostile scan reason
    // cannot forge lines in the persisted record.
    let reason = strip_newlines(reason);
    ReviewerDiscoveryInstance {
        alias: alias.to_string(),
        user: String::new(),
        obs_leg: LegOutcome::Unknown(reason.to_string()),
        gitea_leg: LegOutcome::Unknown(reason.to_string()),
        github_leg: LegOutcome::Unknown(reason.to_string()),
        gitlab_leg: LegOutcome::Unknown(reason.to_string()),
        unknown_items: vec![StoredUnknownItem {
            handle: String::new(),
            reason: reason.to_string(),
        }],
        warnings: vec![format!(
            "reviewer discovery: {} skipped: {reason}",
            strip_newlines(alias)
        )],
        ..Default::default()
    }
}

/// Run reviewer discovery over every
/// enumerated instance and record the outcome in the store. The
/// legs are scoped to the queued packages (see
/// [`queued_package_set`]): the scope decision is made in
/// `classify_*` after the detail fetch (the `show`), on the
/// fetched detail target — the summary target may predate a
/// retarget, so only fresh data can drop a row. An out-of-scope
/// row still costs its detail read; scoping saves the follow-up
/// reads and the classification, not the show. The budgets are
/// derived from the queued-set size (see
/// [`scoped_discovery_budgets`]): ten rows per queued name (at
/// least the unscoped 50) and eight detail reads per kept row in
/// total — never uncapped, because the search still returns every
/// open row on the instance and fetching the detail for each of
/// them would exhaust rate limits and stall dispatch. The set is
/// always built — Factory names at minimum — so the pipeline no
/// longer runs unscoped: a package whose devel name could not be
/// resolved is listed in the record instead, and the gate fails
/// that package closed on its own. (The discovery API still
/// accepts an unscoped `None` from other callers; its fixed
/// budgets are 50 kept rows and 10 detail reads per instance.)
/// A leg dropping an in-scope row at its cap reads `Truncated`
/// and warns loudly, never silently drops rows.
/// Returns the acting identity per instance for the delta watch
/// and the dispatch gate. Scan entries sharing an alias merge
/// into one record (see [`run_reviewer_discovery_with`]): the
/// two defaults are one logical instance, not two. The scan is
/// enumerated once per run by the caller and shared with the
/// delta watch, so the two stages never disagree; tests drive it
/// through [`run_reviewer_discovery_with`] without the geectl
/// config file. Also returns this run's fresh record, for the
/// dispatch gate: a dry run never persists it, so the gate reads
/// it from here, not the store.
/// `github` / `gitlab` are the direct sources the caller built
/// from the config's forges entries — one per configured host
/// (empty when the forge is not configured: the legs stay at
/// their default `Known`, it is not an arm of this deployment).
/// A listed forge without a token still builds: its poll reads
/// `NotConfigured` and the leg reads UNKNOWN, never "nothing
/// pending".
/// What one reviewer-discovery run produced, for the dispatch
/// gate: the acting identities, the fresh record (or None when
/// discovery produced none), whether the save failed, the
/// durable unknown-items list's (alias, key) pairs as of
/// BEFORE this run's discovery, and the filing-instance devel
/// resolutions the
/// scope read. The gate reads the pre-run list snapshot, never
/// the post-merge list, so a fresh stable unknown fails once
/// and is exempt from the next run on; the gate reuses the devel
/// resolutions instead of re-reading each queued package's devel
/// name on the filing instance.
struct ReviewerDiscoveryRun {
    identities: InstanceIdentities,
    fresh: Option<ReviewerDiscoveryRecord>,
    save_failed: bool,
    listed_before: std::collections::BTreeSet<(String, String)>,
    devel: std::collections::BTreeMap<String, Option<(String, String)>>,
}

impl ReviewerDiscoveryRun {
    /// An empty run: no identities, no record, nothing listed,
    /// no resolutions — what a failed enumeration returns.
    fn empty() -> Self {
        ReviewerDiscoveryRun {
            identities: InstanceIdentities::new(),
            fresh: None,
            save_failed: false,
            listed_before: std::collections::BTreeSet::new(),
            devel: std::collections::BTreeMap::new(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_reviewer_discovery(
    geectl_http: &dyn geectl::http::HttpClient,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut Queue,
    dry_run: &DryRun,
    scan: crate::review_queue::InstanceScan,
    filing_url: &str,
    queue_unresolved_devel_packages: &[String],
) -> ReviewerDiscoveryRun {
    run_reviewer_discovery_with(
        geectl_http,
        github,
        gitlab,
        queue,
        dry_run,
        scan,
        filing_url,
        queue_unresolved_devel_packages,
    )
}

/// The reviewer-discovery record the dispatch gate reads: this
/// run's fresh record, and nothing else. A dry run never persists
/// the fresh record, so the gate reads it from here, not the store
/// — and when discovery produced no fresh record (it failed this
/// run), the stored record is stale, never current: presenting it
/// as current would let the gate PROCEED on the previous run's
/// buckets after a total discovery failure. The gate fails closed
/// on None instead (see `gate_input`).
fn discovery_for_gate(fresh: Option<ReviewerDiscoveryRecord>) -> Option<ReviewerDiscoveryRecord> {
    fresh
}

/// The queued packages reviewer discovery is scoped to, plus the
/// filing-instance devel resolutions the scope read: the gate
/// reuses these instead of re-reading each queued package's devel
/// name on the filing instance (see `PipelineGateSource`).
/// `names` is the Factory name of every pending or in_progress
/// entry plus its devel package name; `unresolved` names the
/// queued packages whose devel name could not be resolved;
/// `devel` maps a Factory package name to its (devel project,
/// devel package) on the filing instance, for every package
/// whose devel name resolved.
struct QueuedPackageScope {
    names: std::collections::BTreeSet<String>,
    unresolved: Vec<String>,
    /// Factory package name -> its resolved devel (project,
    /// package), or None when Factory records no devel for it:
    /// a stable fact within the run, so the gate reuses it
    /// instead of re-reading the Factory meta for a package
    /// that has no devel project. Only a failed read stays
    /// unrecorded — it may be transient, so the gate retries.
    devel: std::collections::BTreeMap<String, Option<(String, String)>>,
}

/// The queued packages reviewer discovery is scoped to: the
/// Factory name of every pending or in_progress entry plus its
/// devel package name, resolved against the filing instance's
/// OBS. In_progress entries count because the dispatcher
/// resets stranded ones back to pending after discovery and
/// dispatches them in the same run: a scope built from pending()
/// alone would drop their contributor rows and let the gate
/// PROCEED over them.
/// The devel name matters because a contributor item for a queued
/// package targets the devel package, not the Factory name — a
/// filter on Factory names alone would drop it and let the gate
/// file over a contributor's submission. Returns the set plus the
/// queued names whose devel name could not be resolved: a
/// persistent devel failure fails closed only for the affected
/// package(s) — their names are recorded in the discovery record
/// and the gate CheckFaileds them — instead of discarding the
/// whole set and running unscoped, which truncates fail-closed on
/// busy instances and blocks every filing. A package with no
/// devel project contributes only its Factory name (there is no
/// devel name to miss), and a package with no default OBS client
/// contributes only its Factory name and is listed as unresolved.
/// An empty queue scopes to the empty set: no queued package
/// matches, so only rows with no parsable target (kept by design)
/// are classified.
fn queued_package_set(
    geectl_http: &dyn geectl::http::HttpClient,
    queue: &Queue,
    scan: &crate::review_queue::InstanceScan,
    filing_url: &str,
) -> QueuedPackageScope {
    // Pending entries plus in_progress ones: the dispatcher
    // resets stranded in_progress back to pending after discovery
    // and dispatches them in the same run. The set only widens the
    // filter, so including in_progress packages drops fewer rows —
    // the safe direction.
    let mut packages: std::collections::BTreeSet<String> = queue
        .entries()
        .iter()
        .filter(|entry| entry.status == "pending" || entry.status == "in_progress")
        .map(|entry| entry.package.clone())
        .collect();
    let mut devel: std::collections::BTreeMap<String, Option<(String, String)>> =
        std::collections::BTreeMap::new();
    if packages.is_empty() {
        return QueuedPackageScope {
            names: packages,
            unresolved: Vec::new(),
            devel,
        };
    }
    // The filing instance is where devel projects are resolved
    // (see `filing_obs_instance`, shared with the review queue's
    // admission set): the URL match first, the default alias as
    // fallback. Without either, every package is unresolved: the
    // set keeps only the Factory names, and the gate fails each
    // package closed on its own name instead of running unscoped.
    let mut unresolved: Vec<String> = Vec::new();
    let Some(default) = filing_obs_instance(scan, filing_url) else {
        unresolved.extend(packages.iter().cloned());
        return QueuedPackageScope {
            names: packages,
            unresolved,
            devel,
        };
    };
    let clients = instance_clients(geectl_http, default);
    let Some(obs) = clients.obs else {
        unresolved.extend(packages.iter().cloned());
        return QueuedPackageScope {
            names: packages,
            unresolved,
            devel,
        };
    };
    for package in packages.clone() {
        // A single flaky devel read must not discard the whole
        // scope set: retry transient errors first. A package whose
        // devel name still cannot be resolved contributes only
        // its Factory name and is listed as unresolved — a
        // contributor item targeting the unknown devel name would
        // otherwise be silently dropped, so the gate fails that
        // package closed instead of filing over it.
        match devel_project_with_retry(&obs, FACTORY_PROJECT, &package) {
            Ok(Some(record)) => {
                devel.insert(
                    package.clone(),
                    Some((record.project.clone(), record.package.clone())),
                );
                packages.insert(record.package);
            }
            Ok(None) => {
                devel.insert(package.clone(), None);
            }
            Err(_) => unresolved.push(package),
        }
    }
    QueuedPackageScope {
        names: packages,
        unresolved,
        devel,
    }
}

/// True when a geectl error is transient: retrying may succeed.
/// Resolve one package's devel project, retrying transient forge
/// errors up to three attempts, with a short backoff between
/// attempts: a 429 (mapped to ServerError by geectl) retried at
/// once only deepens the rate limit, and a flaky 500 needs a beat
/// to recover. The successful names are kept as
/// the loop goes, so a failure late in the set does not discard
/// the names already resolved — only the fallback to unscoped
/// discovery discards them, after the retries.
fn devel_project_with_retry(
    obs: &geectl::obs::ObsClient,
    project: &str,
    package: &str,
) -> Result<Option<DevelRecord>, GeectlError> {
    devel_project_with_retry_with_sleeper(obs, project, package, &mut std::thread::sleep)
}

/// The same lookup with an injected sleeper: tests pass a no-wait
/// sleeper so exhausting the retries does not sleep through the
/// 100/200 ms backoff in real time.
fn devel_project_with_retry_with_sleeper(
    obs: &geectl::obs::ObsClient,
    project: &str,
    package: &str,
    sleep: &mut dyn FnMut(std::time::Duration),
) -> Result<Option<DevelRecord>, GeectlError> {
    crate::obs_gateway::retry_transient_with_sleeper(|| obs.devel_project(project, package), sleep)
}

/// The discovery budgets for a scoped run over `set_len` queued
/// package names: the row cap allows ten rows per name (at least
/// the unscoped 50), and the detail budget allows eight reads per
/// kept row in total, shared across all four legs (two per row per
/// leg on average; the GitHub/GitLab legs spend 0-1 reads per row).
/// The budgets are derived from the queued set size, never
/// uncapped: the reviewer-filtered list can still hold many rows
/// per name, and fetching the detail for each of them would
/// exhaust rate limits and stall dispatch.
fn scoped_discovery_budgets(set_len: usize) -> (usize, usize) {
    let rows = set_len.saturating_mul(10).max(50);
    (rows, rows.saturating_mul(8))
}

/// One direct source's polled rows for this run, shared across
/// alias groups: the listing, or its failure, and whether the
/// poll truncated (the list may omit open items).
struct PolledForgeRows {
    rows: Result<Vec<ReviewRow>, String>,
    truncated: bool,
}

/// Poll one direct source for this run's reviewer-discovery rows,
/// capped at the discovery row cap: the poll fetches at most the
/// rows the legs can keep. The rows are `ReviewRow`s built from
/// the polled items, so the classifiers read the asks off the
/// list instead of a per-row detail read — and the poll itself is
/// listing-only (`poll_listing`): discovery never reads a review
/// or check state, so it must not spend the detail budget on
/// enrichment. `None` when the forge is not configured: the
/// caller skips the arm and the leg stays `Known`. A poll failure
/// is kept as the listing error — the leg reads UNKNOWN from it,
/// never an empty list — and is logged loudly here, once per run:
/// the leg's own no-identity reason does not name why the poll
/// failed.
/// Poll one forge's rows for the reviewer-discovery legs, in
/// `scope`. The GitHub scope names the in-scope repos: the poll
/// admits only those before any fetch, so an out-of-scope repo
/// never spends page budget (its repos are known before fetch).
/// The GitLab scope stays broad: its targets arrive per row from
/// an instance-wide list, so its scope is checked per row in the
/// poll and per item in the legs instead.
fn poll_forge_rows<S: ForgeSource>(
    source: Option<&S>,
    scope: PollScope,
) -> Option<PolledForgeRows> {
    let source = source?;
    let polled = match source.poll_listing(&scope) {
        Ok(page) => PolledForgeRows {
            rows: Ok(page.items.iter().map(ReviewRow::from).collect()),
            truncated: page.truncated,
        },
        Err(error) => PolledForgeRows {
            rows: Err(error.to_string()),
            truncated: false,
        },
    };
    if let Err(reason) = &polled.rows {
        eprintln!(
            "reviewer discovery: {} poll failed: {reason}",
            source.kind().as_str()
        );
    }
    Some(polled)
}

/// The GitHub sources reviewer discovery polls, when the config
/// lists GitHub forges: one source per configured host — a host
/// spelled twice in forges polls once, first spelling wins — on
/// its instance host, over that host's `github_repos` list. Empty
/// when no GitHub forge is configured: the legs stay at their
/// default `Known`, it is not an arm of this deployment. A listed
/// forge without a token still builds: its poll reads
/// `NotConfigured` and the leg reads UNKNOWN, never "nothing
/// pending".
fn github_discovery_sources<'a>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
) -> Vec<GitHubSource<'a>> {
    github_discovery_sources_with(http, config, &env_token)
}

/// One generic discovery-source builder: the GitHub and GitLab
/// builders are the same loop — one source per configured host,
/// first spelling wins, the host's own token variable — differing
/// only in the forge name, the token base, the default host, the
/// host normalizer, and the constructor. A host spelled twice in
/// `forges` (github:GHE.EXAMPLE.COM plus github:ghe.example.com/)
/// builds once: a doubled source would poll the host twice,
/// classify its rows twice, and spend the shared detail budget
/// twice.
fn discovery_sources_with<'a, S>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
    forge: ForgeKind,
    token_base: &str,
    default_host: &str,
    build: impl Fn(&'a dyn crate::http::HttpClient, &str, &str, Option<String>) -> S,
) -> Vec<S> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut sources = Vec::new();
    for entry in config
        .forges
        .iter()
        .filter(|entry| entry.forge == forge.as_str())
    {
        let host = forge.normalize_host(&entry.instance);
        if !seen.insert(host.clone()) {
            continue;
        }
        let var = crate::sources::token_var_for_host(token_base, default_host, &host);
        let token = read(&var);
        sources.push(build(http, &entry.instance, &host, token));
    }
    sources
}

/// The injectable half of `github_discovery_sources`: `read` is the
/// token reader — production passes the process environment — so
/// tests pin the per-host variable with a canned map instead of
/// the process environment. The token is the host's own variable:
/// the plain variable on the default host, the host-suffixed
/// variable otherwise — the same variable the daemon poll and the
/// credential reference read, so a second host never polls on the
/// plain token.
fn github_discovery_sources_with<'a>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<GitHubSource<'a>> {
    discovery_sources_with(
        http,
        config,
        read,
        ForgeKind::GitHub,
        "GITHUB_TOKEN",
        crate::sources::github::DEFAULT_HOST,
        |http, instance, host, token| {
            GitHubSource::new(http, instance, config.github_repos_for_host(host), token)
        },
    )
}

/// The GitLab sources reviewer discovery polls, when the config
/// lists GitLab forges: one source per configured host — a host
/// spelled twice in forges polls once, first spelling wins — on
/// its instance host. Empty when no GitLab forge is configured,
/// and a listed forge without a token still builds, like GitHub.
fn gitlab_discovery_sources<'a>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
) -> Vec<GitLabSource<'a>> {
    gitlab_discovery_sources_with(http, config, &env_token)
}

/// The injectable half of `gitlab_discovery_sources`: `read` is the
/// token reader — production passes the process environment — so
/// tests pin the per-host variable with a canned map instead of
/// the process environment. The token is the host's own variable,
/// as for GitHub above.
fn gitlab_discovery_sources_with<'a>(
    http: &'a dyn crate::http::HttpClient,
    config: &Config,
    read: &dyn Fn(&str) -> Option<String>,
) -> Vec<GitLabSource<'a>> {
    discovery_sources_with(
        http,
        config,
        read,
        ForgeKind::GitLab,
        "GITLAB_TOKEN",
        crate::sources::gitlab::DEFAULT_HOST,
        |http, instance, _host, token| GitLabSource::new(http, instance, token),
    )
}

/// The repos a hoisted GitHub scope admits: the configured repos
/// whose package is queued. A malformed entry (no slash, so no
/// package name) is kept: it names no package, so it cannot be
/// proven out of scope — the same unparsable-target rule as
/// `in_scope` in `src/discovery.rs`.
fn github_scope_repositories(
    repos: &[String],
    packages: &std::collections::BTreeSet<String>,
) -> Vec<String> {
    repos
        .iter()
        .filter(|repo| {
            let package = package_of_target(ForgeKind::GitHub, repo);
            package.is_empty() || packages.contains(package)
        })
        .cloned()
        .collect()
}

/// One poll pass over a direct forge's hosts: the GitHub and
/// GitLab polls are the same map — each host's source polls its
/// own rows under its own scope — so the source list, the host
/// reader, and the scope are the only things that differ. Empty
/// when the group list is empty: no groups means no discovery
/// run at all.
fn poll_direct_forge_hosts<S: ForgeSource>(
    sources: &[S],
    groups_empty: bool,
    host: impl Fn(&S) -> &str,
    scope: impl Fn(&S) -> PollScope,
) -> Vec<(String, PolledForgeRows)> {
    if groups_empty {
        return Vec::new();
    }
    sources
        .iter()
        .map(|source| {
            (
                host(source).to_string(),
                poll_forge_rows(Some(source), scope(source)).expect("a built source always polls"),
            )
        })
        .collect()
}

/// The primary host, whose legs stay the run's single leg fields:
/// the default host when one is configured, else the first
/// configured host. The legs stay put when the primary is the
/// host the first-entry-only source read — the default host listed
/// first for its forge, or the first entry for the forge when no
/// default host is configured.
fn primary_direct_forge_host<S>(
    sources: &[S],
    default_host: &str,
    host: impl Fn(&S) -> &str,
) -> Option<String> {
    sources
        .iter()
        .find(|source| host(source) == default_host)
        .or_else(|| sources.first())
        .map(|source| host(source).to_string())
}

/// One per-host direct-source leg driver: the GitHub and GitLab
/// arms are the same loop — find the host's source, classify its
/// polled rows through `discover_leg`, upgrade a truncated Known
/// leg, fold the unknown items and warnings into the run, bucket
/// the rows, and promote the primary host's leg onto the run. The
/// arms differ only in the forge, the identity accessor, and the
/// classifier, so those are parameters; `host_of` reads a source's
/// host, which the `ForgeSource` trait does not carry.
#[allow(clippy::too_many_arguments)]
fn run_direct_forge_legs<S, H, I, C>(
    forge: ForgeKind,
    display: &str,
    polls: &[(String, PolledForgeRows)],
    sources: &[S],
    primary: &Option<String>,
    row_limit: usize,
    packages: &std::collections::BTreeSet<String>,
    discovery: &mut ReviewerDiscovery,
    legs: &mut std::collections::BTreeMap<String, LegOutcome>,
    buckets: &mut std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
    host_of: H,
    identity: I,
    mut classify: C,
) where
    H: Fn(&S) -> &str,
    I: Fn(&S) -> Option<String>,
    C: FnMut(&S, &str, &ReviewRow, &mut ReviewerDiscovery),
{
    for (host, polled) in polls {
        let Some(source) = sources.iter().find(|source| host_of(source) == host) else {
            continue;
        };
        let host_user = identity(source);
        let mut leg_discovery = ReviewerDiscovery::default();
        let mut leg = discover_leg(
            || polled.rows.clone(),
            forge.as_str(),
            display,
            Some(host.as_str()),
            host_user.as_deref(),
            row_limit,
            Some(packages),
            forge,
            &mut leg_discovery,
            &mut |acting_user, row, leg_discovery| {
                classify(source, acting_user, row, leg_discovery);
            },
        );
        if polled.truncated && matches!(leg, LegOutcome::Known) {
            let shown = polled.rows.as_ref().map(|rows| rows.len()).unwrap_or(0);
            leg = LegOutcome::Truncated { shown };
            leg_discovery.warnings.push(format!(
                "WARNING: {} reviewer-discovery leg truncated on {}: poll truncated: more items may exist",
                forge.as_str(),
                strip_newlines(host)
            ));
        }
        // The per-host unknown items, warnings and seen handles
        // join the group's own: completeness is judged on the run
        // as a whole, the daemon surfaces every host's warning,
        // and the durable unknown-items list prunes against every
        // host's seen rows — a per-host seen set dropped here
        // would leave its listed unknowns unprunable.
        discovery
            .unknown_items
            .append(&mut leg_discovery.unknown_items);
        discovery.warnings.append(&mut leg_discovery.warnings);
        discovery
            .seen_handles
            .append(&mut leg_discovery.seen_handles);
        let bucket_items = review_bucket_items(forge, leg_discovery.bucket_rows_for(forge));
        if Some(host) == primary.as_ref() {
            discovery.set_leg_for(forge, leg.clone());
            let rows = leg_discovery.take_bucket_rows_for(forge);
            discovery.set_bucket_rows_for(forge, rows);
        }
        legs.insert(strip_newlines(host), stored_leg(&leg));
        buckets.insert(strip_newlines(host), bucket_items);
    }
}

#[allow(clippy::too_many_arguments)]
fn run_reviewer_discovery_with(
    geectl_http: &dyn geectl::http::HttpClient,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut Queue,
    dry_run: &DryRun,
    scan: crate::review_queue::InstanceScan,
    filing_url: &str,
    queue_unresolved_devel_packages: &[String],
) -> ReviewerDiscoveryRun {
    // The listed-unknown keys as of BEFORE this run's discovery:
    // the run merges its fresh unknowns into the queue below, so a
    // snapshot taken after would already list them and the gate
    // would never fail a fresh unknown closed. The gate reads this
    // snapshot, so a fresh stable unknown fails once and is exempt
    // from the next run on; a transient unknown is never listed
    // and keeps failing until it is reclassified.
    // (alias, key) pairs: the key string alone collides
    // across instances when aliases contain `:` (see
    // `UnknownItemRecord`), so the gate compares the owner
    // exactly instead of matching bare keys.
    let listed_before: std::collections::BTreeSet<(String, String)> = queue
        .unknown_items()
        .iter()
        .map(|item| (item.alias.clone(), item.key.clone()))
        .collect();
    let mut identities = InstanceIdentities::new();
    let mut instances = Vec::new();
    // Scope the legs to the queued packages (Factory name plus
    // devel name): on a busy instance the open set holds far more
    // requests than the fixed budgets cover, so the legs truncate
    // and the gate fails closed on every package, every run,
    // forever. Scoped, the queue bounds the work — but the budgets
    // are derived from the queued set size, never uncapped: the
    // search returns the reviewer's queue, and fetching the detail
    // (show plus maintainer and team reads) for each of them would
    // exhaust rate limits and stall dispatch. Each queued name can
    // draw several open
    // requests, so the row cap allows ten rows per name (at
    // least the unscoped 50); the detail budget allows eight
    // reads per kept row in total, shared across all four legs.
    // A leg dropping
    // any row at its cap still reads Truncated and warns loudly,
    // never silently drops rows: a dropped tail row is unproven,
    // its summary may predate a retarget into scope. Unscoped
    // (the set could not be built), the fixed 50-row / 10-lookup
    // budgets apply as before.
    let QueuedPackageScope {
        names: packages,
        unresolved: mut unresolved_devel_packages,
        devel,
    } = queued_package_set(geectl_http, queue, &scan, filing_url);
    // The review queue resolves the same devel names against the
    // same filing instance for admission (see
    // `queued_repositories`): a package unresolved there is
    // unresolved for the gate even when this path's own read
    // succeeded — the two resolutions retry differently, so a
    // flaky read can fail on one and succeed on the other, and a
    // success here does not prove the queue admitted the
    // submission. The record carries the union, so the gate
    // fails each affected package closed.
    for name in queue_unresolved_devel_packages {
        if !unresolved_devel_packages.contains(name) {
            unresolved_devel_packages.push(name.clone());
        }
    }
    unresolved_devel_packages.sort();
    if !unresolved_devel_packages.is_empty() {
        eprintln!(
            "reviewer discovery: devel name unresolved for {}; the gate fails those packages closed",
            unresolved_devel_packages
                .iter()
                .map(|name| strip_newlines(name))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let (row_limit, max_detail_lookups) = scoped_discovery_budgets(packages.len());
    // One logical instance per alias: the default scan yields two
    // entries both aliased `default` (the OBS default URL and the
    // Gitea default URL, deduped by URL only), and two entries
    // sharing an alias must not collide in the alias-keyed maps.
    // Alias is documented as not-identity, so the entries merge
    // by alias: the OBS leg runs on the entry carrying OBS
    // credentials, the Gitea leg on the entry carrying Gitea
    // credentials, and the merged record carries all four legs.
    // Without the merge the second entry's identity overwrites
    // the first in `identities`, and the gate's filing filter
    // matches both records — each UNKNOWN on its missing arm —
    // so every package fails closed in the default dual-forge
    // config and dispatch skips everything.
    let mut groups: Vec<(String, Vec<&crate::review_queue::Instance>)> = Vec::new();
    for instance in &scan.instances {
        match groups
            .iter_mut()
            .find(|(alias, _)| alias == &instance.alias)
        {
            Some((_, members)) => members.push(instance),
            None => groups.push((instance.alias.clone(), vec![instance])),
        }
    }
    // The GitHub/GitLab arms poll once per host per run, not once
    // per alias group: every group classifies each host's rows,
    // and the GitHub team membership cache is shared across
    // groups. No poll when there is no group to classify for.
    // Each host's poll knows its repos before fetching, and the
    // packages scope is computed before the poll: repos whose name
    // is outside the queued set are named out of the poll's scope,
    // so an out-of-scope repo is never read — its pages stay in
    // the shared budget for the repos that are in scope. The legs
    // still check scope per row: the GitLab list cannot be
    // pre-filtered, and the shared leg driver applies the same
    // check to every arm. An empty filter leaves the poll broad
    // (a scope naming no repository admits every repository), so
    // a run with no queued package in any configured repo polls
    // as before and the legs drop the rows per item.
    // The row cap bounds each host's listing the way it bounds
    // each leg today; the detail budget is the one shared budget
    // — the `lookups` counter in the group loop below spans
    // hosts, so a host cannot spend past it and leave a later
    // host unproven.
    let github_polls: Vec<(String, PolledForgeRows)> = poll_direct_forge_hosts(
        github,
        groups.is_empty(),
        |source| source.host(),
        |source| PollScope {
            repositories: github_scope_repositories(source.repos(), &packages),
            limit: Some(row_limit),
            admit_none: false,
        },
    );
    let gitlab_polls: Vec<(String, PolledForgeRows)> = poll_direct_forge_hosts(
        gitlab,
        groups.is_empty(),
        |source| source.host(),
        |_source| PollScope {
            repositories: Vec::new(),
            limit: Some(row_limit),
            admit_none: false,
        },
    );
    // The single leg fields stay the primary host's legs: the
    // default host when one is configured, else the first
    // configured host. The legs stay put when the primary is
    // the host the first-entry-only source read — the default
    // host listed first for its forge, or the first entry for
    // the forge when no default host is configured.
    let github_primary =
        primary_direct_forge_host(github, crate::sources::github::DEFAULT_HOST, |source| {
            source.host()
        });
    let gitlab_primary =
        primary_direct_forge_host(gitlab, crate::sources::gitlab::DEFAULT_HOST, |source| {
            source.host()
        });
    for (alias, members) in &groups {
        // One client per arm, and one acting login per arm: the
        // OBS leg drops the OBS identity's own items, the Gitea
        // leg the Gitea identity's — a single login for both legs
        // misattributes split logins. An arm without credentials
        // is not a failure — its leg reads UNKNOWN from the search
        // error, never "nothing pending". Each arm is built from
        // the first member carrying credentials for it, so the OBS
        // leg reads on the OBS URL and the Gitea leg on the Gitea
        // URL, never both on one entry's URL. The GitHub/GitLab
        // arms are not built from members: their sources are
        // single-instance for the run, and their identities come
        // from the sources' identity reads (the poll that listed
        // this run's rows).
        let mut obs = None;
        let mut gitea = None;
        for entry in members {
            let clients = instance_clients(geectl_http, entry);
            if obs.is_none() {
                obs = clients.obs;
            }
            if gitea.is_none() {
                gitea = clients.gitea;
            }
            if obs.is_some() && gitea.is_some() {
                break;
            }
        }
        let obs_client = PullRequestClient::new(obs.as_ref(), None);
        let gitea_client = PullRequestClient::new(None, gitea.as_ref());
        let obs_user = members
            .iter()
            .find(|entry| entry.obs_credentials.is_some())
            .and_then(|entry| acting_login(&obs_client, PullRequestBackend::Obs, entry));
        let gitea_user = members
            .iter()
            .find(|entry| entry.gitea_credentials.is_some())
            .and_then(|entry| acting_login(&gitea_client, PullRequestBackend::Gitea, entry));
        let github_user = github.iter().find_map(|source| source.identity_login());
        let gitlab_user = gitlab.iter().find_map(|source| source.identity_username());
        identities.insert(alias.clone(), (obs_user.clone(), gitea_user.clone()));
        let Some(user) = obs_user
            .clone()
            .or(gitea_user.clone())
            .or(github_user.clone())
            .or(gitlab_user.clone())
        else {
            // No acting identity: own items cannot be dropped, so
            // the buckets would be meaningless — record the miss
            // loudly and skip the instance, never an empty list.
            // The miss is recorded as an explicit unknown entry:
            // dropping the instance would leave the previous run's
            // buckets standing as if they were current.
            eprintln!(
                "reviewer discovery: {} skipped: no acting identity on any arm",
                strip_newlines(alias)
            );
            instances.push(unknown_discovery_instance(
                alias,
                "no acting identity on any arm",
            ));
            continue;
        };
        let no_meta = NoMeta;
        let meta: &dyn ProjectMetaRead = match &obs {
            Some(obs) => obs,
            None => &no_meta,
        };
        // One detail budget across all four legs: the GitHub
        // classifier's team-membership reads draw from the same
        // counter the OBS/Gitea classifiers do, so the run never
        // spends past the derived budget on any leg.
        let mut lookups = 0usize;
        let mut discovery: ReviewerDiscovery = reviewer_discovery_split(
            &obs_client,
            &gitea_client,
            meta,
            obs_user.as_deref(),
            gitea_user.as_deref(),
            row_limit,
            max_detail_lookups,
            &mut lookups,
            Some(&packages),
        );
        // The GitHub/GitLab arms run alongside the OBS/Gitea arms
        // on the same shared budget, over the rows polled once
        // per host for the run. A forge with no source is not an
        // arm of this deployment: its leg stays at the default
        // `Known`, it is never read as a failure. A listed forge
        // whose poll failed has no identity, so its leg reads
        // UNKNOWN from the driver, never an empty list — the poll
        // failure itself was already logged loudly when it was
        // polled. A truncated poll reads `Truncated`, never a
        // complete list the poll never saw.
        // One arm per configured GitHub host: each host's rows
        // classify against that host's repos and identity. The
        // primary host's leg and buckets stay on the single
        // fields so existing consumers do not move; every host's
        // leg and buckets also land on the per-host maps below.
        let mut github_legs: std::collections::BTreeMap<String, LegOutcome> =
            std::collections::BTreeMap::new();
        let mut github_buckets: std::collections::BTreeMap<
            String,
            Vec<ReviewerDiscoveryBucketItem>,
        > = std::collections::BTreeMap::new();
        run_direct_forge_legs(
            ForgeKind::GitHub,
            "GitHub",
            &github_polls,
            github,
            &github_primary,
            row_limit,
            &packages,
            &mut discovery,
            &mut github_legs,
            &mut github_buckets,
            |source| source.host(),
            |source| source.identity_login(),
            |source, acting_user, row, leg_discovery| {
                classify_github(
                    source,
                    acting_user,
                    row,
                    &mut lookups,
                    max_detail_lookups,
                    Some(&packages),
                    leg_discovery,
                );
            },
        );
        // One arm per configured GitLab host, as for GitHub above.
        let mut gitlab_legs: std::collections::BTreeMap<String, LegOutcome> =
            std::collections::BTreeMap::new();
        let mut gitlab_buckets: std::collections::BTreeMap<
            String,
            Vec<ReviewerDiscoveryBucketItem>,
        > = std::collections::BTreeMap::new();
        run_direct_forge_legs(
            ForgeKind::GitLab,
            "GitLab",
            &gitlab_polls,
            gitlab,
            &gitlab_primary,
            row_limit,
            &packages,
            &mut discovery,
            &mut gitlab_legs,
            &mut gitlab_buckets,
            |source| source.host(),
            |source| source.identity_username(),
            |_source, acting_user, row, leg_discovery| {
                classify_gitlab(acting_user, row, Some(&packages), leg_discovery);
            },
        );
        discovery.user = user.clone();
        // Merge this run's unknowns into the durable list: only
        // stably unclassifiable items list; a listed item is a
        // known-unknown, never retried blindly, and exempt at the
        // gate only while its current reason stays stable. The
        // merge runs before the record save below, so the list
        // persists in the same save. Retirement reads the poll's
        // completeness for this instance: every leg Known,
        // including every per-host leg — only a complete poll
        // proves a listed item closed (see
        // `Queue::merge_unknown_items`).
        let poll_complete = discovery.obs_leg.is_known()
            && discovery.gitea_leg.is_known()
            && discovery.github_leg.is_known()
            && discovery.gitlab_leg.is_known()
            && github_legs.values().all(|leg| leg.is_known())
            && gitlab_legs.values().all(|leg| leg.is_known());
        let (added, removed) = queue.merge_unknown_items(
            alias,
            &discovery.unknown_items,
            &discovery.seen_handles,
            poll_complete,
            &now_iso(),
            dry_run,
        );
        if added > 0 || removed > 0 {
            eprintln!(
                "reviewer discovery: {} unknown items list: {} added, {} removed",
                strip_newlines(alias),
                added,
                removed
            );
        }
        // The stored record is the single completeness judgment:
        // the four legs and the per-host maps are typed outcomes,
        // so `is_complete` over the record sees a secondary host
        // fail the way it sees a primary leg fail — no second
        // judgment from string spellings.
        let record = ReviewerDiscoveryInstance {
            alias: alias.clone(),
            user,
            obs_leg: stored_leg(&discovery.obs_leg),
            gitea_leg: stored_leg(&discovery.gitea_leg),
            github_leg: stored_leg(&discovery.github_leg),
            gitlab_leg: stored_leg(&discovery.gitlab_leg),
            bucket_a: bucket_items(ForgeKind::Obs, &discovery.bucket_a),
            bucket_b: bucket_items(ForgeKind::Obs, &discovery.bucket_b),
            bucket_c: bucket_items(ForgeKind::Gitea, &discovery.bucket_c),
            bucket_github: review_bucket_items(ForgeKind::GitHub, &discovery.bucket_github),
            bucket_gitlab: review_bucket_items(ForgeKind::GitLab, &discovery.bucket_gitlab),
            github_legs,
            gitlab_legs,
            bucket_github_by_host: github_buckets,
            bucket_gitlab_by_host: gitlab_buckets,
            unknown_items: discovery
                .unknown_items
                .iter()
                .map(|item| StoredUnknownItem {
                    handle: strip_newlines(&item.handle),
                    reason: strip_newlines(&item.reason),
                })
                .collect(),
            warnings: discovery
                .warnings
                .iter()
                .map(|warning| strip_newlines(warning))
                .collect(),
        };
        let complete = record.is_complete();
        // The warnings already carry their own `WARNING: `
        // prefix — no second one — and the leg reasons are
        // forge-influenced, so every line is stripped.
        for warning in &discovery.warnings {
            eprintln!(
                "reviewer discovery: {} {}",
                strip_newlines(alias),
                strip_newlines(warning)
            );
        }
        for item in &discovery.unknown_items {
            eprintln!(
                "reviewer discovery: {} unknown item {}: {}",
                strip_newlines(alias),
                strip_newlines(&item.handle),
                strip_newlines(&item.reason)
            );
        }
        eprintln!(
            "reviewer discovery: {} obs={} gitea={} github={} gitlab={} buckets A={} B={} C={} github={} gitlab={} unknown={} complete={complete}",
            strip_newlines(alias),
            strip_newlines(&discovery.obs_leg.to_string()),
            strip_newlines(&discovery.gitea_leg.to_string()),
            strip_newlines(&discovery.github_leg.to_string()),
            strip_newlines(&discovery.gitlab_leg.to_string()),
            discovery.bucket_a.len(),
            discovery.bucket_b.len(),
            discovery.bucket_c.len(),
            discovery.bucket_github.len(),
            discovery.bucket_gitlab.len(),
            discovery.unknown_items.len(),
        );
        if !complete {
            eprintln!(
                "reviewer discovery: {} incomplete: nothing pending cannot be read from this run",
                strip_newlines(alias)
            );
        }
        instances.push(record);
    }
    for (alias, reason) in &scan.unscannable {
        eprintln!(
            "reviewer discovery: instance {} unscannable: {}",
            strip_newlines(alias),
            strip_newlines(reason)
        );
        // An unscannable entry for an alias the merged record
        // already covers folds into that record's warnings
        // instead of a second record for the same alias: the
        // gate's filing filter matches by alias, so a duplicate
        // record would fail the same instance closed twice — and
        // a misconfigured arm on one URL must not hide the other
        // URL's known legs. The folded reason keeps the
        // misconfiguration loud; the record's own UNKNOWN leg
        // already fails the gate closed for it.
        match instances
            .iter_mut()
            .find(|instance| instance.alias == *alias)
        {
            Some(record) => record.warnings.push(format!(
                "reviewer discovery: {} unscannable: {}",
                strip_newlines(alias),
                strip_newlines(reason)
            )),
            None => instances.push(unknown_discovery_instance(
                alias,
                &format!("unscannable: {}", strip_newlines(reason)),
            )),
        }
    }
    // The filing instance's URL and the alias its unknown leg
    // takes when no enumerated instance matches it. The
    // carry-forward below must not duplicate the synthetic leg,
    // so the alias is computed here, before it. When the filing
    // URL is production the alias stays "production", the shape
    // the gate has always scoped in; otherwise the filing
    // instance IS the default, at the effective URL.
    let synthetic_filing_alias =
        filing_alias_for(&scan.instances, filing_url).unwrap_or_else(|| {
            if geectl::auth::same_api_url(filing_url, geectl::obs::OBS_API_BASE).unwrap_or(false) {
                "production".to_string()
            } else {
                "default".to_string()
            }
        });
    // Instances the previous run recorded but this scan no longer
    // contains were removed from the config: their records are
    // orphaned, so the fresh record carries them as UNKNOWN
    // instead of dropping them — the gate must read their absence
    // as "unread", never as "nothing pending", and their
    // last-known buckets are discarded, never carried. An alias
    // the current scan already covers (scanned or unscannable)
    // keeps its fresh entry; the synthetic filing alias is
    // owned by the filing fallback below, never carried
    // forward. The entry goes away once no non-terminal record
    // names the alias: with nothing left to guard, it must not
    // fail the gate closed forever for an instance the operator
    // already cleared.
    if let Some(previous) = queue.reviewer_discovery() {
        for instance in &previous.instances {
            if instance.alias == "production" || instance.alias == synthetic_filing_alias {
                continue;
            }
            if instances.iter().any(|i| i.alias == instance.alias) {
                continue;
            }
            if !queue
                .reviews()
                .iter()
                .any(|r| r.instance == instance.alias && r.status != "terminal")
            {
                continue;
            }
            eprintln!(
                "reviewer discovery: instance {} removed from the config: its records are orphaned, last-known buckets discarded",
                strip_newlines(&instance.alias)
            );
            instances.push(unknown_discovery_instance(
                &instance.alias,
                "instance removed from the config: its records are orphaned and their last-known buckets are discarded",
            ));
        }
    }
    // The filing leg: the pipeline files to the effective OBS
    // URL, so the gate must read the filing instance's reviewer
    // state before it proceeds on a filing. When no enumerated
    // instance matches the filing URL — the default carries no
    // usable credentials, or no OBS instance is configured at
    // all — there is no filing leg in the record, and the gate
    // would read the other instances' buckets as if they covered
    // the filing, proceeding over contributor rows it never saw.
    // Record the filing instance as unknown instead, the same
    // shape as an unscannable instance: the gate fails closed on
    // its UNKNOWN leg, never silently proceeds on another
    // instance's state. A scan instance already aliased like the
    // synthetic leg (a mislabeled staging instance) keeps its own
    // record — this pushes a second one, and a duplicate fails
    // the same instance closed twice, which is the safe direction.
    if filing_alias_for(&scan.instances, filing_url).is_none() {
        let reason = if geectl::auth::same_api_url(filing_url, geectl::obs::OBS_API_BASE)
            .unwrap_or(false)
        {
            "no production OBS instance in the geectl config: reviewer state there was never read"
                .to_string()
        } else {
            format!(
                "no OBS instance matches the effective OBS URL {filing_url}: reviewer state there was never read"
            )
        };
        instances.push(unknown_discovery_instance(&synthetic_filing_alias, &reason));
    }
    // The fresh record, for the dispatch gate: a dry run never
    // persists it, so the gate reads it from here, not the store.
    let fresh = if instances.is_empty() {
        None
    } else {
        Some(ReviewerDiscoveryRecord {
            recorded_at: now_iso(),
            instances,
            unresolved_devel_packages,
        })
    };
    // A failed save leaves the fresh record in memory only: the
    // flag rides the return to the cycle-end save, so the flush
    // shortcut cannot drop it on the next cycle's reload.
    let mut save_failed = false;
    if let Some(record) = &fresh {
        queue.record_reviewer_discovery(record.clone(), dry_run);
        if let Err(e) = queue.save(dry_run) {
            eprintln!("reviewer discovery: cannot save queue: {e}");
            save_failed = true;
        }
    }
    ReviewerDiscoveryRun {
        identities,
        fresh,
        save_failed,
        listed_before,
        devel,
    }
}

/// The project half of a target repository, from the forge's
/// split (`crate::ident::split_repository`): a first-segment read
/// would disagree with the last-segment package on a multi-slash
/// repo (`a/b/c` reads project `a`, package `c`), so an
/// unparsable target reads as no project at all. Every caller
/// compares against a real project name, which is never empty, so
/// `""` keeps the fail-closed direction at each site.
fn target_project(forge: ForgeKind, repository: &str) -> &str {
    split_repository(forge, repository)
        .map(|(project, _)| project)
        .unwrap_or("")
}

/// The submission-baseline key for a review record: the instance
/// plus the handle (`<alias>::<reference>`), so the same `obs:<id>`
/// on two instances is two entries, never one colliding row — the
/// handle carries no host. The separator is `::`, so neither an
/// instance alias nor a handle may contain it: a `::` in either
/// half would misparse in `baseline_instance` / `baseline_display`
/// and attribute the entry to the wrong instance, so this returns
/// None for such a record instead of keying it. It never asserts:
/// stored data is untrusted input — a stale queue file (from
/// before enumeration rejected `::` aliases) or a hand edit can
/// carry `::` in either half, and an assert would crash the
/// daemon loop on every cycle. Callers skip-and-warn the record
/// instead (see `run_delta_watch`); load drops such records in
/// `repair_review_records`.
fn baseline_key(instance: &str, reference: &str) -> Option<String> {
    if instance.contains("::") || reference.contains("::") {
        return None;
    }
    Some(format!("{instance}::{reference}"))
}

/// The handle a baseline key displays as: the reference half. A
/// key without the separator is a pre-fix baseline entry and
/// displays as-is.
fn baseline_display(key: &str) -> &str {
    key.split_once("::")
        .map(|(_, reference)| reference)
        .unwrap_or(key)
}

/// The instance a baseline handle belongs to: the `::` prefix.
/// A bare key (a pre-fix baseline entry) has none.
fn baseline_instance(handle: &str) -> Option<&str> {
    handle.split_once("::").map(|(instance, _)| instance)
}

/// Whether a prs-leg key is unknown this run: its instance's
/// refresh failed or its Gitea identity is unresolved. A bare key
/// counts as unknown whenever any instance is unknown — it may
/// belong to one of them, so it is kept, never resolved away.
fn prs_key_unknown(
    handle: &str,
    refresh_failed_gitea: &std::collections::HashSet<String>,
    prs_identity_unknown: &std::collections::HashSet<String>,
) -> bool {
    match baseline_instance(handle) {
        Some(instance) => {
            refresh_failed_gitea.contains(instance) || prs_identity_unknown.contains(instance)
        }
        None => !refresh_failed_gitea.is_empty() || !prs_identity_unknown.is_empty(),
    }
}

/// Whether an OBS-leg key is unknown this run: its instance's
/// refresh failed. A bare key counts as unknown whenever any
/// instance is unknown — it may belong to one of them, so it is
/// kept, never resolved away.
fn obs_key_unknown(handle: &str, refresh_failed_obs: &std::collections::HashSet<String>) -> bool {
    match baseline_instance(handle) {
        Some(instance) => refresh_failed_obs.contains(instance),
        None => !refresh_failed_obs.is_empty(),
    }
}

/// Whether a baseline key belongs to a deferred instance: the
/// instance's leg was unreadable when the baseline was
/// established, so its keys were never adopted and the first run
/// that can read them takes them as the baseline, silently. A
/// bare key counts as deferred whenever any instance is
/// deferred — it may belong to one of them, so it is adopted,
/// never logged as NEW.
fn key_deferred(handle: &str, deferred: &std::collections::BTreeSet<String>) -> bool {
    match baseline_instance(handle) {
        Some(instance) => deferred.contains(instance),
        None => !deferred.is_empty(),
    }
}

// Whether a baseline handle is an explicitly tracked filing: some
// queue entry carries `filed_filing` evidence for this (instance,
// request id) (#766, plusky CR 6386493844). Only a keyed OBS
// handle can match: a bare key or a Gitea reference names no
// filing, so it stays unknown — an unknown pre-baseline request
// keeps the deferred skip, while a tracked filing earns the
// final-state read its absence from a healthy listing implies.
fn baseline_tracked_filing(queue: &Queue, handle: &str) -> bool {
    let Some((instance, reference)) = handle.split_once("::") else {
        return false;
    };
    let Some(sr_id) = reference.strip_prefix("obs:") else {
        return false;
    };
    queue.entries().iter().any(|entry| {
        entry
            .filed_filing
            .as_ref()
            .is_some_and(|filed| filed.instance == instance && filed.sr_id == sr_id)
    })
}

// Whether a previous baseline key belongs to an open record
// skipped for lack of a binding: its old entry carries forward
// at the save, so the diff must skip it like an unknown or
// deferred key — never read as RESOLVE. A bare previous key
// matches a skipped key by its reference half (it may belong to
// that instance, so it is kept, never resolved away); a keyed
// previous key matches only its own instance.
fn key_skipped(handle: &str, skipped_keys: &[String]) -> bool {
    let (handle_instance, handle_reference) = match handle.split_once("::") {
        Some((instance, reference)) => (Some(instance), reference),
        None => (None, handle),
    };
    skipped_keys.iter().any(|key| {
        let (skipped_instance, skipped_reference) = match key.split_once("::") {
            Some((instance, reference)) => (instance, reference),
            None => ("", key.as_str()),
        };
        skipped_reference == handle_reference
            && (handle_instance.is_none() || handle_instance == Some(skipped_instance))
    })
}

/// Look a current handle up in a previous baseline: a keyed
/// lookup first, else the bare reference half (a pre-fix baseline
/// stored bare keys, and the first run after the fix must not log
/// them as NEW).
fn baseline_previous<'a>(
    previous: &'a std::collections::BTreeMap<String, String>,
    handle: &str,
) -> Option<&'a String> {
    baseline_previous_entry(previous, handle).map(|(_, state)| state)
}

/// The same lookup, keeping the previous key: the caller re-inserts
/// under the old key, so a bare entry survives verbatim.
fn baseline_previous_entry<'a>(
    previous: &'a std::collections::BTreeMap<String, String>,
    handle: &str,
) -> Option<(&'a String, &'a String)> {
    previous.get_key_value(handle).or_else(|| {
        handle
            .split_once("::")
            .and_then(|(_, reference)| previous.get_key_value(reference))
    })
}

/// Whether a previous key is still present in the current map: an
/// exact match, else a bare previous key matches any current key
/// with the same reference half.
fn baseline_still_present(
    current: &std::collections::BTreeMap<String, String>,
    previous_key: &str,
) -> bool {
    if current.contains_key(previous_key) {
        return true;
    }
    current
        .keys()
        .any(|key| key.split_once("::").map(|(_, reference)| reference) == Some(previous_key))
}

/// Whether a baseline handle targets a maintenance project: the
/// exact key first, else — for a bare previous key only — any key
/// with the same reference half.
fn baseline_maintenance(
    maintenance: &std::collections::HashMap<String, bool>,
    handle: &str,
) -> bool {
    if let Some(maintenance) = maintenance.get(handle) {
        return *maintenance;
    }
    if baseline_instance(handle).is_some() {
        return false;
    }
    maintenance.iter().any(|(key, maintenance)| {
        *maintenance && key.split_once("::").map(|(_, reference)| reference) == Some(handle)
    })
}

/// Diff the review records against the stored submission baseline
/// and log NEW, state-change and RESOLVE lines.
///
/// The legs are the stored record states, not the forge: the
/// daemon diffs queue-item states in the store on its loop. A
/// failed refresh skips only that instance's leg, per instance:
/// the healthy instances' entries still refresh, the failed
/// instance's old entries carry forward, and no RESOLVE line is
/// fabricated for what the run could not read. The Gitea leg
/// skips the same way for an unresolved identity. A first run
/// establishes the healthy legs and records the unreadable
/// instances as deferred, instead of refusing entirely: the
/// first run that can read them adopts their keys silently.
/// Maintenance items aggregate into one counted log line; the
/// baseline itself stays per-handle, so a state change in one
/// maintenance item still resolves it. A resolved maintenance
/// item still reads its final state, silently — the aggregated
/// line is the only log line — so a declined maintenance filing
/// of ours is recorded like any other incoming resolve (#766).
/// A first run establishes
/// the baseline without emitting NEW lines for everything it
/// already holds. Returns true when a baseline save failed: the
/// baseline is in memory only, so the caller must take the rescue
/// save instead of the flush shortcut.
/// Record a declined own devel filing on the queue entry (#731):
/// the delta watch resolved an incoming OBS SR whose final state
/// is Declined, with a submit action targeting a non-Factory
/// project (a devel filing, not a forward). Each such action's
/// package gets the decline recorded through
/// `Queue::record_declined_filing`; a forward (Factory target)
/// or a request with no devel submit action records nothing.
/// The originating OBS instance rides along (#766): the queue
/// matches the decline against the filing evidence for that
/// instance, so equal numeric ids on two instances are two
/// filings.
/// Attribution: when the acting login is resolved, the decline
/// is ours only when the request creator is the acting user —
/// a foreign decline records nothing. When no login resolves
/// (OBS bearer yields none in `review_queue::acting_login`),
/// the creator check cannot run — but the queue's own filing
/// evidence is the attribution instead: `record_declined_filing`
/// matches (instance, request id, filed package) recorded when
/// we filed, so a tracked filing's decline is recorded without
/// a login, and a foreign decline (no filed evidence) records
/// nothing. Never guess from the package alone.
/// Returns false when the terminal outcome is not resolved and
/// the caller must retain the baseline handle for a later run:
/// the decline was observed but could not be recorded (a record
/// error, or a tracked filing whose entry is busy — in progress —
/// so no entry could record it right now). Every other case
/// resolves the handle — a non-decline, a foreign decline, a
/// non-devel action, or a decline with no filed evidence to
/// record against.
fn record_declined_devel_filing(
    queue: &mut Queue,
    request: &geectl::obs::Request,
    instance: &str,
    acting_login: Option<&str>,
    dry_run: &DryRun,
) -> bool {
    if request.state.name != geectl::obs::RequestState::Declined {
        return true;
    }
    if let Some(acting) = acting_login {
        if request.creator != acting {
            return true;
        }
    }
    // A decline with no recordable entry still resolves the handle
    // away — unless it is a tracked filing's on an entry in
    // progress: the decline is unrecordable right now but not
    // foreign, and the entry settles into a recordable state.
    // Retain those handles; a later run re-reads them once the
    // entry settles. An escalated entry never settles back on its
    // own, so its handle resolves — retaining it would re-read a
    // decline that can never record. A decline with no filed
    // evidence at all is not ours to park, so it resolves like a
    // foreign one.
    let sr_id = request.id.to_string();
    let mut unresolved = false;
    for action in &request.actions {
        let geectl::obs::RequestAction::Submit {
            source_package,
            target_project: Some(target),
            ..
        } = action
        else {
            continue;
        };
        if target == FACTORY_PROJECT {
            continue;
        }
        match queue.record_declined_filing(
            source_package,
            instance,
            &sr_id,
            &request.state.who,
            &request.state.comment,
            dry_run,
        ) {
            Ok(true) => {}
            Ok(false) => {
                if queue.has_filed_filing_in_progress(instance, &sr_id, source_package) {
                    unresolved = true;
                }
            }
            Err(e) => {
                eprintln!(
                    "delta watch: cannot record declined filing obs:{} for {}: {e}",
                    request.id,
                    strip_newlines(source_package)
                );
                // The outcome is unknown, not resolved: the decline
                // was observed but not recorded, so the handle is
                // retained for a later run instead of consumed (#766).
                return false;
            }
        }
    }
    !unresolved
}

fn run_delta_watch(
    queue: &mut Queue,
    identities: &InstanceIdentities,
    refresh_failed_obs: &std::collections::HashSet<String>,
    refresh_failed_gitea: &std::collections::HashSet<String>,
    instance_obs: &std::collections::HashMap<String, (String, geectl::obs::ObsClient<'_>)>,
    dry_run: &DryRun,
) -> bool {
    // A failed baseline save leaves the baseline in memory only:
    // the flag rides the return to the cycle-end save, so the
    // flush shortcut cannot drop it on the next cycle's reload.
    let mut save_failed = false;
    let mut outgoing: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut incoming: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut prs: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    // Whether each incoming handle targets a maintenance project,
    // for the aggregated log line.
    let mut maintenance: std::collections::HashMap<String, bool> = std::collections::HashMap::new();
    // The instances whose Gitea identity is unresolved this run:
    // the prs leg is unknown for those instances, never empty —
    // see the gitea arm below.
    let mut prs_identity_unknown: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    let mut skipped_no_binding = 0usize;
    // The baseline keys of open records skipped for lack of a
    // binding: their old entries carry forward at the save, so a
    // record the run could not classify is not resolved away.
    let mut skipped_keys: Vec<String> = Vec::new();
    for record in queue.reviews() {
        // A stored record whose instance or reference contains the
        // separator cannot key a baseline entry at all. Skip it
        // with a warning, like the legacy paths skip what they
        // cannot classify — never panic on stored data. The load
        // repair drops such records, so this fires only for a
        // record that appeared after load; an open record's bare
        // reference keeps a bare old baseline entry at the save
        // (a keyed old entry resolves away — its instance no
        // longer matches — which cleans the stale entry up), while
        // a terminal record's entry resolves away as usual.
        let Some(key) = baseline_key(&record.instance, &record.reference) else {
            eprintln!(
                "delta watch: skipping record with '::' in instance or reference: {} / {}",
                strip_newlines(&record.instance),
                strip_newlines(&record.reference)
            );
            if record.status != "terminal" {
                skipped_keys.push(record.reference.clone());
            }
            continue;
        };
        // Maintenance-ness is recorded for terminal records too:
        // a RESOLVE for a maintenance item aggregates into the
        // counted line instead of printing per-item, and the
        // record is still in the store when it resolves
        // (terminal records prune only after 90 days).
        if let Some(binding) = &record.binding {
            if record.backend.as_str() == "obs"
                && target_project(ForgeKind::Obs, &binding.target_repository) != FACTORY_PROJECT
            {
                maintenance.insert(
                    key.clone(),
                    is_maintenance_target(&binding.target_repository),
                );
            }
        }
        if record.status == "terminal" {
            continue;
        }
        let Some(binding) = &record.binding else {
            skipped_no_binding += 1;
            skipped_keys.push(key);
            continue;
        };
        match record.backend.as_str() {
            "obs" => {
                // A failed refresh for this instance skips only
                // its records: the healthy instances' requests
                // still refresh, and the failed instance's old
                // entries are kept at the save.
                if refresh_failed_obs.contains(&record.instance) {
                    continue;
                }
                if target_project(ForgeKind::Obs, &binding.target_repository) == FACTORY_PROJECT {
                    outgoing.insert(key, record.status.clone());
                } else {
                    incoming.insert(key, record.status.clone());
                }
            }
            "gitea" => {
                // A failed refresh for this instance skips only
                // its records: the healthy instances' pull
                // requests still refresh, and the failed
                // instance's old entries are kept at the save.
                if refresh_failed_gitea.contains(&record.instance) {
                    continue;
                }
                // No resolved Gitea identity for this instance:
                // the prs leg is unknown for it, never empty.
                // Treating it as empty would fabricate a RESOLVE
                // line for every previously seen pull request
                // from the instance and overwrite the baseline
                // with the empty set — the same loss the
                // refresh-failure guard exists to prevent.
                let Some((_, gitea_user)) = identities.get(&record.instance) else {
                    prs_identity_unknown.insert(record.instance.clone());
                    continue;
                };
                if gitea_user.is_none() {
                    prs_identity_unknown.insert(record.instance.clone());
                    continue;
                }
                if gitea_user.as_deref() == Some(record.author.as_str()) {
                    prs.insert(key, record.status.clone());
                }
            }
            _ => {}
        }
    }
    if skipped_no_binding > 0 {
        eprintln!(
            "delta watch: {skipped_no_binding} open record(s) without a binding skipped (no target to classify)"
        );
    }
    if !refresh_failed_obs.is_empty() {
        let mut failed: Vec<String> = refresh_failed_obs
            .iter()
            .map(|name| strip_newlines(name))
            .collect();
        failed.sort_unstable();
        eprintln!(
            "delta watch: OBS leg failed on {} this run; submission baseline kept for those instances",
            failed.join(", ")
        );
    }
    if !refresh_failed_gitea.is_empty() {
        let mut failed: Vec<String> = refresh_failed_gitea
            .iter()
            .map(|name| strip_newlines(name))
            .collect();
        failed.sort_unstable();
        eprintln!(
            "delta watch: Gitea leg failed on {} this run; pull-request baseline kept for those instances",
            failed.join(", ")
        );
    }
    if !prs_identity_unknown.is_empty() {
        let mut unknown: Vec<String> = prs_identity_unknown
            .iter()
            .map(|name| strip_newlines(name))
            .collect();
        unknown.sort_unstable();
        eprintln!(
            "delta watch: Gitea identity unresolved on {} this run; pull-request baseline kept for those instances",
            unknown.join(", ")
        );
    }
    let Some(old) = queue.submission_baseline().cloned() else {
        // Establish the healthy legs now; the unreadable ones are
        // recorded as deferred, not refused: their keys were never
        // adopted, so the first run that can read them adopts them
        // silently instead of logging every pre-existing item as
        // NEW. A leg that fails after establishment keeps its old
        // entries through the per-instance carry-forward below,
        // never by re-entering the deferred sets.
        let deferred_obs: std::collections::BTreeSet<String> =
            refresh_failed_obs.iter().cloned().collect();
        let mut deferred_prs: std::collections::BTreeSet<String> =
            refresh_failed_gitea.iter().cloned().collect();
        deferred_prs.extend(prs_identity_unknown.iter().cloned());
        let mut detail = format!(
            "{} outgoing, {} incoming, {} prs",
            outgoing.len(),
            incoming.len(),
            prs.len()
        );
        if !deferred_obs.is_empty() {
            let mut deferred: Vec<String> = deferred_obs
                .iter()
                .map(|name| strip_newlines(name))
                .collect();
            deferred.sort_unstable();
            detail.push_str(&format!("; OBS deferred on {}", deferred.join(", ")));
        }
        if !deferred_prs.is_empty() {
            let mut deferred: Vec<String> = deferred_prs
                .iter()
                .map(|name| strip_newlines(name))
                .collect();
            deferred.sort_unstable();
            detail.push_str(&format!("; prs deferred on {}", deferred.join(", ")));
        }
        if dry_run.live() {
            eprintln!("delta watch: baseline established: {detail}");
        } else {
            dry_run.note(&format!("would establish delta-watch baseline: {detail}"));
        }
        queue.set_submission_baseline(
            SubmissionBaseline {
                outgoing,
                incoming,
                prs,
                deferred_obs,
                deferred_prs,
                unresolved_obs: std::collections::BTreeSet::new(),
                updated_at: now_iso(),
            },
            dry_run,
        );
        if let Err(e) = queue.save(dry_run) {
            eprintln!("delta watch: cannot save queue: {e}");
            save_failed = true;
        }
        return save_failed;
    };
    // NEW and state changes per leg; maintenance items count into
    // one line instead of one line each.
    let mut maintenance_changed = 0usize;
    // A resolved maintenance handle and its display text: the
    // aggregate prints after the final-state reads, so a handle
    // whose read failed — or whose detail is still open — is
    // retained, not closed, and must not be counted (#766).
    let mut maintenance_resolved: Vec<(String, String)> = Vec::new();
    // Resolved OBS handles whose final state is read live: the
    // outgoing leg (as before) and the incoming leg (#731 — a
    // declined devel filing is an incoming resolve, and its
    // outcome is otherwise never read). Each entry carries its
    // leg, so the log line names it.
    // Each entry carries its baseline handle: a final-state
    // read that fails — or reports the request still open —
    // retains the handle, so the next cycle retries it instead
    // of resolving it away for good (#766).
    let mut resolve_final: Vec<(String, u64, &'static str, String)> = Vec::new();
    for (leg, current, previous) in [
        ("outgoing", &outgoing, &old.outgoing),
        ("incoming", &incoming, &old.incoming),
        ("prs", &prs, &old.prs),
    ] {
        for (handle, state) in current {
            // A failed, identity-unknown or deferred instance
            // keeps its old entries: its keys skip the diff,
            // never read as NEW or as a state change.
            let unknown = match leg {
                "prs" => {
                    prs_key_unknown(handle, refresh_failed_gitea, &prs_identity_unknown)
                        || key_deferred(handle, &old.deferred_prs)
                }
                _ => {
                    obs_key_unknown(handle, refresh_failed_obs)
                        || key_deferred(handle, &old.deferred_obs)
                }
            };
            if unknown {
                continue;
            }
            match baseline_previous(previous, handle) {
                None => {
                    if leg == "incoming" && baseline_maintenance(&maintenance, handle) {
                        maintenance_changed += 1;
                    } else {
                        eprintln!(
                            "delta watch: NEW {leg} {}: {}",
                            strip_newlines(baseline_display(handle)),
                            strip_newlines(state)
                        );
                    }
                }
                Some(old_state) if old_state != state => {
                    if leg == "incoming" && baseline_maintenance(&maintenance, handle) {
                        maintenance_changed += 1;
                    } else {
                        eprintln!(
                            "delta watch: {leg} {}: {} -> {}",
                            strip_newlines(baseline_display(handle)),
                            strip_newlines(old_state),
                            strip_newlines(state)
                        );
                    }
                }
                _ => {}
            }
        }
        for handle in previous.keys() {
            // A failed, identity-unknown or deferred instance
            // keeps its old entries: its keys skip the diff,
            // never read as RESOLVE — except an explicitly
            // tracked filing (#766, plusky CR 6386493844): a
            // filing recorded while its instance was deferred
            // is known, not a pre-baseline unknown, so its
            // absence from a healthy listing resolves it
            // through the final-state read below instead of
            // dropping it with the deferral unread.
            let unknown = match leg {
                "prs" => {
                    prs_key_unknown(handle, refresh_failed_gitea, &prs_identity_unknown)
                        || key_deferred(handle, &old.deferred_prs)
                }
                _ => {
                    obs_key_unknown(handle, refresh_failed_obs)
                        || (key_deferred(handle, &old.deferred_obs)
                            && !baseline_tracked_filing(queue, handle))
                }
            };
            if unknown {
                continue;
            }
            // An open record skipped for lack of a binding keeps
            // its old entry at the save: the diff skips it like an
            // unknown or deferred key, never a false RESOLVE (and
            // never a bogus outgoing final-state read).
            if key_skipped(handle, &skipped_keys) {
                continue;
            }
            if !baseline_still_present(current, handle) {
                // A resolved maintenance item aggregates into the
                // counted line (the skill protocol's INCOMING
                // MAINTENANCE closed line), never a per-item
                // RESOLVE that reads like a review to-do — but
                // its outcome is still read below: a maintenance
                // filing of ours that was declined must record
                // the decline like any other incoming resolve
                // (#766); the read itself stays silent, the
                // aggregated line is the only log line.
                if leg == "incoming" && baseline_maintenance(&maintenance, handle) {
                    maintenance_resolved
                        .push((handle.clone(), strip_newlines(baseline_display(handle))));
                } else {
                    eprintln!(
                        "delta watch: RESOLVE {leg} {}",
                        strip_newlines(baseline_display(handle))
                    );
                }
                if leg == "outgoing" || leg == "incoming" {
                    // The instance rides in the key: a pre-fix
                    // baseline entry has no separator and yields
                    // no final-state read (its plain RESOLVE line
                    // above still prints; a maintenance resolve
                    // prints only the aggregated line).
                    if let Some((instance, rest)) = handle.split_once("::") {
                        if let Some(id) = rest
                            .strip_prefix("obs:")
                            .and_then(|rest| rest.parse::<u64>().ok())
                        {
                            resolve_final.push((instance.to_string(), id, leg, handle.clone()));
                        }
                    }
                }
            }
        }
    }
    if maintenance_changed > 0 {
        eprintln!("delta watch: incoming maintenance: {maintenance_changed} new/changed item(s)");
    }
    // Outgoing RESOLVE lines carry the final state, read live: an
    // accepted request names its acceptor, a declined one its
    // decliner, so the log says what happened, not just that the
    // request left the open list. Each id is read on the instance
    // it lives on: the same number on another instance is another
    // request, and reading it on the filing instance's client
    // would report the wrong request's outcome. An instance with
    // no OBS client this run gets no final-state read — its plain
    // RESOLVE line above already printed.
    // Final-state reads whose outcome is still unknown this run,
    // as (leg, handle): a failed fetch, no client, or a detail
    // that still reports an open state. Their handles are
    // retained and their filings deferred until resolved (#766).
    let mut failed_final: Vec<(&'static str, String)> = Vec::new();
    if !resolve_final.is_empty() {
        // One pending final-state read: the request id, its leg,
        // and its baseline handle — the handle rides along so a
        // failed read retains the exact key, never a
        // reconstruction (#766).
        type PendingFinalRead = (u64, &'static str, String);
        let mut by_instance: Vec<(String, Vec<PendingFinalRead>)> = Vec::new();
        for (instance, id, leg, handle) in &resolve_final {
            match by_instance.iter_mut().find(|(alias, _)| alias == instance) {
                Some((_, ids)) => ids.push((*id, leg, handle.clone())),
                None => by_instance.push((instance.clone(), vec![(*id, leg, handle.clone())])),
            }
        }
        for (instance, ids) in by_instance {
            let Some((_, client_obs)) = instance_obs.get(&instance) else {
                eprintln!(
                    "delta watch: no OBS client for instance {}; final states unread",
                    strip_newlines(&instance)
                );
                // No client is a failed read, not a resolve: the
                // outcomes are unknown, so the handles are retained
                // and their filings deferred like a failed fetch
                // (#766) — dropping them would lose the
                // disappearance the same way.
                for (_, leg, handle) in &ids {
                    failed_final.push((leg, handle.clone()));
                }
                continue;
            };
            let client = PullRequestClient::new(Some(client_obs), None);
            let only_ids: Vec<u64> = ids.iter().map(|(id, _, _)| *id).collect();
            // The fetch preserves input order, so zipping pairs
            // each result with its leg and handle.
            for ((id, leg, handle), (_, result)) in
                ids.iter().zip(fetch_final_requests(&client, &only_ids))
            {
                // A maintenance resolve reads silently: its
                // closure is already in the aggregated line,
                // never a per-item RESOLVE — but a decline is
                // still recorded below (#766).
                let silent = *leg == "incoming" && baseline_maintenance(&maintenance, handle);
                match result {
                    Ok(request) => {
                        // A still-open detail is not a resolution:
                        // the request left the open listing, but the
                        // listing omitted it — it is still awaiting
                        // a decision. Treat it like a failed read:
                        // retain the handle and defer the matching
                        // filing until a terminal state is read
                        // (#766). Resolving it away here would lose
                        // the outcome if the request is declined
                        // before the next listing, leaving nothing
                        // to poll. `is_open` is the library's own
                        // spelling, so a new open state lands here
                        // with the enum instead of a copied match.
                        if request.state.name.is_open() {
                            if !silent {
                                eprintln!(
                                    "delta watch: RESOLVE {leg} obs:{id}: still open \
                                     ({}); outcome unread, handle retained",
                                    strip_newlines(request.state.name.as_str())
                                );
                            }
                            failed_final.push((leg, handle.clone()));
                        } else {
                            if !silent {
                                let rendered = render_final_state(&request);
                                eprintln!(
                                    "delta watch: RESOLVE {leg} obs:{id}: {}",
                                    strip_newlines(&rendered)
                                );
                            }
                            if *leg == "incoming" {
                                // An unrecorded decline retains its
                                // handle: the outcome is unresolved
                                // until the decline is recorded, so
                                // a later run retries it instead of
                                // resolving it away for good (#766).
                                if !record_declined_devel_filing(
                                    queue,
                                    &request,
                                    &instance,
                                    identities
                                        .get(&instance)
                                        .and_then(|(obs, _)| obs.as_deref()),
                                    dry_run,
                                ) {
                                    failed_final.push((leg, handle.clone()));
                                }
                            }
                        }
                    }
                    Err(error) => {
                        if !silent {
                            eprintln!(
                                "delta watch: RESOLVE {leg} obs:{id}: final state unknown: {}",
                                strip_newlines(&error.to_string())
                            );
                        }
                        // The outcome is unknown, not resolved:
                        // retain the handle and defer the matching
                        // filing until a later run reads it (#766).
                        failed_final.push((leg, handle.clone()));
                    }
                }
            }
        }
    }
    // The maintenance aggregate prints after the final-state
    // reads, not with the diff: a maintenance handle whose read
    // failed — or whose detail is still open — is retained and
    // its filing deferred, so counting it closed would
    // contradict the persisted state (#766). Only handles whose
    // outcome was actually read are listed; if none resolved,
    // no line prints at all.
    let maintenance_closed: Vec<&str> = maintenance_resolved
        .iter()
        .filter(|(handle, _)| {
            !failed_final
                .iter()
                .any(|(leg, failed)| *leg == "incoming" && failed == handle)
        })
        .map(|(_, display)| display.as_str())
        .collect();
    if !maintenance_closed.is_empty() {
        eprintln!(
            "delta watch: incoming maintenance: {} closed ({})",
            maintenance_closed.len(),
            maintenance_closed.join(", ")
        );
    }
    // The baseline save merges per instance: a failed or
    // identity-unknown Gitea instance keeps its old pull-request
    // entries (under their original keys, bare or keyed), a
    // failed OBS instance keeps its old outgoing and incoming
    // entries the same way, and records skipped for lack of a
    // binding keep theirs on every leg — the fresh maps hold only
    // what this run could read, never an empty set for what it
    // could not.
    let mut new_prs = prs;
    for (handle, state) in &old.prs {
        if prs_key_unknown(handle, refresh_failed_gitea, &prs_identity_unknown) {
            new_prs.insert(handle.clone(), state.clone());
        }
    }
    let mut new_outgoing = outgoing;
    let mut new_incoming = incoming;
    for (handle, state) in &old.outgoing {
        if obs_key_unknown(handle, refresh_failed_obs) {
            new_outgoing.insert(handle.clone(), state.clone());
        }
    }
    for (handle, state) in &old.incoming {
        if obs_key_unknown(handle, refresh_failed_obs) {
            new_incoming.insert(handle.clone(), state.clone());
        }
    }
    for key in &skipped_keys {
        if let Some((old_key, state)) = baseline_previous_entry(&old.outgoing, key) {
            new_outgoing.insert(old_key.to_string(), state.clone());
        }
        if let Some((old_key, state)) = baseline_previous_entry(&old.incoming, key) {
            new_incoming.insert(old_key.to_string(), state.clone());
        }
        if let Some((old_key, state)) = baseline_previous_entry(&old.prs, key) {
            new_prs.insert(old_key.to_string(), state.clone());
        }
    }
    // A final-state read whose outcome is still unknown leaves
    // its handle in the baseline: the request left the open
    // list, but its outcome is unknown — it may have been
    // declined, or it may still be open behind a listing gap.
    // Dropping the handle would lose the disappearance, so the
    // next cycle would have nothing to retry and the same
    // version could file blind (#766).
    for (leg, handle) in &failed_final {
        match *leg {
            "outgoing" => {
                if let Some(state) = old.outgoing.get(handle) {
                    new_outgoing.insert(handle.clone(), state.clone());
                }
            }
            _ => {
                if let Some(state) = old.incoming.get(handle) {
                    new_incoming.insert(handle.clone(), state.clone());
                }
            }
        }
    }
    // The unresolved set carries forward every old handle still
    // present in the new baseline (a listing failure or skipped
    // key keeps the outcome unknown too), plus this run's failed
    // reads, plus tracked filings retained on a failed arm (their
    // handles never reached the diff, so neither the
    // carry-forward nor the failed reads see them). A handle
    // drops out only when its outcome is read: the read removes
    // it from the baseline maps, so it leaves the set with it.
    let mut new_unresolved_obs: std::collections::BTreeSet<String> = old
        .unresolved_obs
        .iter()
        .filter(|handle| new_outgoing.contains_key(*handle) || new_incoming.contains_key(*handle))
        .cloned()
        .collect();
    for (_, handle) in &failed_final {
        new_unresolved_obs.insert(handle.clone());
    }
    // A tracked filing on a failed arm is unresolved too (#766,
    // plusky CR 6390591889): the diff skipped its handle and the
    // save retained it, but it reached neither `failed_final`
    // nor the carry-forward above, so the dispatcher and the
    // submitter would see a known outcome and re-file the same
    // version blind. Mark it unresolved until a healthy read
    // establishes its state: the next healthy cycle reads its
    // outcome — a terminal read resolves it away with the
    // handle, a still-open detail keeps it through
    // `failed_final`. Only explicitly tracked filings: an
    // untracked handle names no filing the gates consult. A
    // record skipped for lack of a binding counts as unknown
    // here too: its open status is stale — no listing was read
    // on the failed arm — and the binding refills on a healthy
    // cycle, so the handle resolves through the normal read
    // then instead of stranding the filing. The fresh maps hold
    // nothing for a failed instance, so every handle in the new
    // baseline on that arm was retained at the save.
    let failed_arm_tracked: Vec<String> = new_outgoing
        .keys()
        .chain(new_incoming.keys())
        .filter(|handle| {
            obs_key_unknown(handle, refresh_failed_obs) && baseline_tracked_filing(queue, handle)
        })
        .cloned()
        .collect();
    for handle in failed_arm_tracked {
        new_unresolved_obs.insert(handle);
    }
    // The new deferred sets are the old ones minus the instances
    // whose leg read this run (OBS: not in `refresh_failed_obs`;
    // prs: not failed and identity resolved — a healthy run adopts
    // their keys silently in the diff above, so they drop out
    // here). A leg that fails after establishment never enters the
    // sets: its old entries carry forward through the per-instance
    // merge above instead.
    let new_deferred_obs: std::collections::BTreeSet<String> = old
        .deferred_obs
        .iter()
        .filter(|instance| refresh_failed_obs.contains(*instance))
        .cloned()
        .collect();
    let new_deferred_prs: std::collections::BTreeSet<String> = old
        .deferred_prs
        .iter()
        .filter(|instance| {
            refresh_failed_gitea.contains(*instance) || prs_identity_unknown.contains(*instance)
        })
        .cloned()
        .collect();
    queue.set_submission_baseline(
        SubmissionBaseline {
            outgoing: new_outgoing,
            incoming: new_incoming,
            prs: new_prs,
            deferred_obs: new_deferred_obs,
            deferred_prs: new_deferred_prs,
            unresolved_obs: new_unresolved_obs,
            updated_at: now_iso(),
        },
        dry_run,
    );
    if let Err(e) = queue.save(dry_run) {
        eprintln!("delta watch: cannot save queue: {e}");
        save_failed = true;
    }
    save_failed
}

/// The production dispatch-gate source:
/// gate inputs built from the store's review records plus live
/// OBS reads, all through geectl. The reviewer-discovery record
/// supplies the contributor buckets; the acting login for an
/// instance is that instance's own client credentials, resolved
/// per entry like the gateway resolves a filing.
struct PipelineGateSource<'h, 'o> {
    obs: &'o geectl::obs::ObsClient<'h>,
    identities: InstanceIdentities,
    reviewer_discovery: Option<ReviewerDiscoveryRecord>,
    /// The durable unknown-items list's (alias, key) pairs, for
    /// the gate's listed-unknown exemption: an unknown item
    /// whose (alias, key) is listed is a recorded known-unknown,
    /// exempt only while this run's reason for it is stable — a
    /// listed item failing for a transient reason still fails
    /// the gate. The pair, not the bare key: the key string
    /// alone collides across instances when aliases contain `:`
    /// (see `UnknownItemRecord`), so a bare-key match would
    /// exempt another instance's item. Empty unless the caller
    /// sets it (see `with_listed_unknowns`).
    listed_unknowns: std::collections::BTreeSet<(String, String)>,
    /// The filing-instance devel resolutions the discovery scope
    /// read this run: Factory package name -> (devel project,
    /// devel package). The gate reuses them instead of re-reading
    /// each queued package's devel name (see `devel_project`).
    /// Empty unless the caller sets it (see
    /// `with_devel_resolutions`).
    devel_resolutions: std::collections::BTreeMap<String, Option<(String, String)>>,
    /// The devel resolutions this run already read, per (instance
    /// alias, package): the gate reads each (instance, package)
    /// devel name at most once per run. Failed reads are never
    /// cached, so a transient failure retries on the next gate
    /// call.
    devel_cache: std::cell::RefCell<DevelCache>,
    /// One OBS client per instance: the same numeric request id
    /// on two instances is two requests, and reading both on the
    /// filing instance's client misjudges the second. The map
    /// also resolves the gate's other reads (devel project,
    /// versions, reviewers) per entry: the entry's instance
    /// client, the filing instance's client for an untagged
    /// entry, the pipeline's own `obs` client only when no
    /// filing instance is known.
    instance_obs: std::collections::HashMap<String, &'o geectl::obs::ObsClient<'h>>,
    /// The filing instance's alias, for the reviewer-role
    /// self-filter: only the filing instance's acting identity
    /// proves a role holder is self. None when the run could not
    /// match the filing URL to an enumerated instance.
    filing_alias: Option<String>,
}

/// The Basic username an OBS client authenticates as, if any:
/// Bearer-only and anonymous clients name no login.
fn username_of_obs_client(client: &geectl::obs::ObsClient<'_>) -> Option<String> {
    match client.credentials() {
        geectl::auth::Credentials::Basic { username, .. } => Some(username.clone()),
        _ => None,
    }
}

/// The maintained-packages lookup failed: a static message, so
/// the lookup's own error — which can name the login through the
/// OBS search URL it carries — never surfaces in a log.
const MAINTAINED_PACKAGES_LOOKUP_FAILED: &str = "cannot list maintained packages";

/// The login for the maintained-only poll scope, or `None`
/// when the pass is not maintained-scoped: the shared gate
/// for the maintained resolution, so the OBS-only and the
/// OBS+git resolutions validate the same way. An explicit
/// scope (a CLI package list, a non-empty configured
/// `packages` list) or `watch_all_packages` (the broad
/// Factory default) resolves to `None` without touching OBS.
/// A missing or invalid login fails the pass: a failed scope
/// read must not scope the poll to nothing or to everything.
/// The login is validated against the server login shape and
/// never goes into an error — a credential, and the error is
/// logged.
fn poll_maintained_login(
    config: &Config,
    packages: Option<&[String]>,
    login: Option<&str>,
) -> Result<Option<String>, String> {
    if packages.is_some() || !config.packages.is_empty() || config.watch_all_packages {
        return Ok(None);
    }
    let Some(login) = login.filter(|v| !v.trim().is_empty()) else {
        return Err(
            "missing OBS credentials for the maintained-only poll default: set watch_all_packages: true to scan all of Factory, or run with OBS Basic credentials"
                .to_string(),
        );
    };
    let login = login.trim();
    if !geectl::obs_name::valid_obs_login(login) {
        return Err("invalid GEECTL_OBS_USERNAME: expected a valid OBS username".to_string());
    }
    Ok(Some(login.to_string()))
}

/// The maintained-only poll scope for one pass, with the git
/// leg: the maintained set, the failed git-maintainership
/// reads, and the Factory list the scope fetched. `None` for
/// the set means the pass is not maintained-scoped: then the
/// failures are empty and no Factory list was fetched. A
/// failed OBS lookup resolves to the static
/// [`MAINTAINED_PACKAGES_LOOKUP_FAILED`]: the lookup's own
/// error can name the login (the OBS search URL carries it)
/// and the error is logged, so it never surfaces. A failed
/// Factory list passes through — it names no login. The git
/// leg never fails the resolution: its failures ride in
/// `git_failures` for the coverage merge (see
/// `WatchCoverage::merge_git_scope_failures`).
#[derive(Debug)]
struct PollMaintainedScope {
    maintained: Option<BTreeSet<String>>,
    git_failures: Vec<crate::hygiene::GitScopeFailure>,
    factory_packages: Option<Vec<String>>,
}

/// The same resolution with the maintained packages listed
/// from OBS ∪ git for the authenticated user: the login comes
/// from the OBS client's credentials, never from the
/// environment, so the resolution stays hermetic — the daemon
/// and the CLI commands pass the client they already built.
/// The Factory list the scope fetched is returned so the
/// candidate build reuses it — one Factory read per pass.
/// `gitea` None (no Gitea client) records one leg-level git
/// failure the same way. Pass the client-build error as
/// `gitea_error` when the caller could not build a client, so
/// the failure names the build error instead of the missing
/// token — the same threading as the CLI `--maintainer` path.
fn resolve_poll_maintained_packages_for_obs(
    factory: &FactoryClient<'_>,
    obs: &geectl::obs::ObsClient<'_>,
    gitea: Option<&geectl::gitea::GiteaClient<'_>>,
    gitea_error: Option<&str>,
    config: &Config,
    packages: Option<&[String]>,
) -> Result<PollMaintainedScope, String> {
    let Some(login) =
        poll_maintained_login(config, packages, username_of_obs_client(obs).as_deref())?
    else {
        return Ok(PollMaintainedScope {
            maintained: None,
            git_failures: vec![],
            factory_packages: None,
        });
    };
    // The scope is OBS ∪ git, intersected with Factory (see
    // `crate::feed::resolve_maintainer_scope`). A failed OBS
    // lookup maps to the static failure; a failed Factory list
    // passes through (it names no login).
    // The selection's build error rides as `gitea_error`: a
    // configured token whose client failed to build is a
    // configuration error, not a missing token — the leg-level
    // failure names it. A genuinely absent client keeps the
    // no-token wording.
    let (scope, all) =
        crate::feed::resolve_maintainer_scope(factory, obs, gitea, gitea_error, &login).map_err(
            |e| {
                if e == "maintainer scope lookup failed" {
                    MAINTAINED_PACKAGES_LOOKUP_FAILED.to_string()
                } else {
                    e
                }
            },
        )?;
    Ok(PollMaintainedScope {
        maintained: Some(scope.packages.into_iter().collect()),
        git_failures: scope.git_failures,
        factory_packages: Some(all),
    })
}

/// The candidate packages for one poll pass, in list order:
/// the configured scope (`Config::watched`, so the exclusions
/// always win) plus the maintained-only default when
/// `maintained` is `Some` (an empty `packages` list with
/// `watch_all_packages` off). `None` leaves the candidate
/// list as the configured scope alone: an explicit list, or
/// the broad default.
fn poll_in_scope<'a>(
    candidates: &[&'a str],
    config: &Config,
    maintained: Option<&BTreeSet<String>>,
) -> Vec<&'a str> {
    candidates
        .iter()
        .copied()
        .filter(|&p| config.watched(p))
        .filter(|&p| maintained.is_none_or(|m| m.contains(p)))
        .collect()
}

impl<'h, 'o> PipelineGateSource<'h, 'o> {
    fn new(
        obs: &'o geectl::obs::ObsClient<'h>,
        identities: InstanceIdentities,
        reviewer_discovery: Option<ReviewerDiscoveryRecord>,
        instance_obs: std::collections::HashMap<String, &'o geectl::obs::ObsClient<'h>>,
        filing_alias: Option<String>,
    ) -> Self {
        if reviewer_discovery.is_none() {
            eprintln!(
                "dispatch gate: no reviewer-discovery record: contributor items cannot be matched, other-authored items read as foreign"
            );
        }
        PipelineGateSource {
            obs,
            identities,
            reviewer_discovery,
            listed_unknowns: std::collections::BTreeSet::new(),
            devel_resolutions: std::collections::BTreeMap::new(),
            devel_cache: std::cell::RefCell::new(std::collections::HashMap::new()),
            instance_obs,
            filing_alias,
        }
    }

    /// The durable unknown-items list's (alias, key) pairs, for
    /// the gate's listed-unknown exemption (see
    /// `listed_unknowns`).
    fn with_listed_unknowns(
        mut self,
        listed_unknowns: std::collections::BTreeSet<(String, String)>,
    ) -> Self {
        self.listed_unknowns = listed_unknowns;
        self
    }

    /// The filing-instance devel resolutions, for the gate's
    /// devel reuse (see `devel_resolutions`).
    fn with_devel_resolutions(
        mut self,
        devel_resolutions: std::collections::BTreeMap<String, Option<(String, String)>>,
    ) -> Self {
        self.devel_resolutions = devel_resolutions;
        self
    }

    /// The devel (project, package) for one entry's package: the
    /// filing-instance resolution the discovery scope already read
    /// when the entry files on the filing instance, else the
    /// per-run cache for the entry's instance, else one forge read
    /// (cached for the run). A queued package's devel name is one
    /// fact per (instance, package) per run — the scope, the gate
    /// and a repeated gate evaluation never read it twice. A
    /// package the scope could not resolve still reads here: the
    /// scope's failure may be transient, so a map miss falls
    /// through to the read instead of failing the gate closed.
    /// A failed read is never cached: only `Ok` results land in
    /// the cache.
    fn devel_project(
        &self,
        entry: &QueueEntry,
        package: &str,
        obs: &geectl::obs::ObsClient<'_>,
    ) -> Result<Option<(String, String)>, geectl::error::GeectlError> {
        let alias = if entry.instance.is_empty() {
            self.filing_alias.clone().unwrap_or_default()
        } else {
            entry.instance.clone()
        };
        if Some(alias.as_str()) == self.filing_alias.as_deref() {
            if let Some(resolved) = self.devel_resolutions.get(package) {
                return Ok(resolved.clone());
            }
        }
        if let Some(cached) = self
            .devel_cache
            .borrow()
            .get(&(alias.clone(), package.to_string()))
        {
            return Ok(cached.clone());
        }
        let resolved = obs
            .devel_project(FACTORY_PROJECT, package)
            .map(|record| record.map(|r| (r.project, r.package)))?;
        self.devel_cache
            .borrow_mut()
            .insert((alias, package.to_string()), resolved.clone());
        Ok(resolved)
    }

    /// The OBS client for one entry's preflight reads, resolved
    /// the way the gateway resolves a filing: the entry's
    /// instance client; for an untagged entry the filing
    /// instance's client when one is known, else the pipeline's
    /// own (default) client. A tagged entry with no client is an
    /// error: the gate fails closed for that entry instead of
    /// reading on the default client.
    fn obs_for_entry(&self, entry: &QueueEntry) -> Result<&'o geectl::obs::ObsClient<'h>, String> {
        if entry.instance.is_empty() {
            if let Some(alias) = &self.filing_alias {
                if let Some(client) = self.instance_obs.get(alias) {
                    return Ok(client);
                }
            }
            return Ok(self.obs);
        }
        match self.instance_obs.get(&entry.instance) {
            Some(client) => Ok(client),
            None => Err(format!(
                "cannot read gate inputs for {}: no OBS client for instance {:?}",
                entry.package, entry.instance
            )),
        }
    }

    /// The acting login for an instance: the Basic username its
    /// own client authenticates as. The default instance falls
    /// back to the pipeline's own client; any other instance
    /// without a client has no login, so its records read as
    /// foreign, never as the default user's.
    fn client_username(&self, instance: &str) -> Option<String> {
        if let Some(client) = self.instance_obs.get(instance) {
            return username_of_obs_client(client);
        }
        if instance.is_empty() || Some(instance) == self.filing_alias.as_deref() {
            return username_of_obs_client(self.obs);
        }
        None
    }

    /// Whether a discovery record instance is in scope for the
    /// gate: the entry's own instance when tagged, the filing
    /// instance when the entry is unlabeled, every instance when
    /// neither is known. Only the entry instance's buckets count
    /// — a contributor item or an outage on another instance is
    /// that instance's state, not this entry's, and must not
    /// INCOMING-gate a filing on the first. The synthetic unknown
    /// filing leg needs no special case: it exists only when no
    /// enumerated instance matches the filing URL, and then the
    /// filing alias is unknown too, so scope is already
    /// everything.
    fn instance_in_gate_scope(&self, entry: &QueueEntry, alias: &str) -> bool {
        let scope = if entry.instance.is_empty() {
            self.filing_alias.as_deref()
        } else {
            Some(entry.instance.as_str())
        };
        match scope {
            None => true,
            Some(scope) => alias == scope,
        }
    }
}

impl GateSource for PipelineGateSource<'_, '_> {
    fn gate_input(
        &self,
        queue: &Queue,
        package: &str,
        entry: &QueueEntry,
    ) -> Result<GateInput, GateError> {
        let mut input_errors: Vec<String> = Vec::new();
        // A reviewer-discovery record is required: without it the
        // contributor buckets are unknown, so the gate would PROCEED
        // where a partial record would CheckFailed — a total
        // discovery failure must fail closed, never read as "nothing
        // pending". (A stale stored record is never substituted:
        // `discovery_for_gate` returns the fresh record only.)
        if self.reviewer_discovery.is_none() {
            input_errors.push(
                "reviewer discovery: no record: contributor items cannot be matched".to_string(),
            );
        }
        // The acting OBS identity, per instance: a login on one
        // instance never proves authorship on another. When
        // discovery resolved no identity for an instance, the
        // pipeline's own credentials name its user there; an
        // instance discovery never saw has no identity at all, so
        // its records read as foreign, never own.
        let obs_user_for = |instance: &str| -> Option<String> {
            match self.identities.get(instance) {
                Some((Some(user), _)) => Some(user.clone()),
                Some((None, _)) => self.client_username(instance),
                None => None,
            }
        };
        // The OBS client for this entry's preflight reads,
        // resolved the way the gateway resolves a filing (see
        // `obs_for_entry`): a tagged entry with no client fails
        // the gate closed for that entry instead of reading on
        // the default client.
        let obs = match self.obs_for_entry(entry) {
            Ok(obs) => obs,
            Err(message) => {
                input_errors.push(message);
                return Ok(GateInput {
                    package: package.to_string(),
                    input_errors,
                    ..GateInput::default()
                });
            }
        };
        // Without a devel project there is nothing to gate
        // against: the worker escalates NoDevelProject, so the
        // gate must not CHECK-FAILED a package that simply has no
        // devel project. A failed lookup is different: the gate
        // cannot read its inputs, so it fails closed.
        let (devel_project, devel_package) = match self.devel_project(entry, package, obs) {
            Ok(Some((project, devel_package))) => (project, devel_package),
            Ok(None) => {
                return Ok(GateInput {
                    package: package.to_string(),
                    devel_scmsync: Some(false),
                    input_errors,
                    ..GateInput::default()
                });
            }
            Err(e) => {
                // An auth failure aborts the run: rotated
                // credentials must not gate/skip every package
                // with a green exit (see `GateError::Auth`).
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!("devel project lookup failed: {e}")));
                }
                // Chain the devel error after the discovery error
                // pushed above: a fresh GateInput here would drop
                // it, and CheckFailed would keep only the devel
                // half of the context.
                input_errors.push(format!("devel project lookup failed: {e}"));
                return Ok(GateInput {
                    package: package.to_string(),
                    input_errors,
                    ..GateInput::default()
                });
            }
        };
        // Landed: devel already at the entry's upstream version.
        // The Factory version is the old one in the normal
        // pre-update state (devel == Factory == old), so comparing
        // against it would STOP every package; an already-landed
        // new devel would read as not landed instead. The version
        // comes from the spec read below, not a second devel
        // lookup: the devel resolution is already known here, so
        // re-reading it through `devel_version` would re-fetch
        // the Factory meta the scope already resolved. The version
        // is the canonical macro-expanded read: a `Version:
        // %{version}` resolves against the spec's own `%define`,
        // where geectl's `devel_version` read the literal macro
        // reference — the expanded version is the one the gate
        // judges landed on.
        let spec_file = format!("{devel_package}.spec");
        let spec = match obs.cat(&devel_project, &devel_package, &spec_file, None) {
            Ok(spec) => Some(spec),
            // A 404 is a fact (the package is not in devel yet),
            // never an error — like the .changes read below: a
            // new package proceeds to the worker instead of
            // blocking dispatch on an input error.
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!(
                        "cannot read {devel_project}/{devel_package}/{spec_file}: {e}"
                    )));
                }
                input_errors.push(format!(
                    "cannot read {devel_project}/{devel_package}/{spec_file}: {e}"
                ));
                None
            }
        };
        let landed = spec.as_deref().and_then(parse_spec_version).as_deref()
            == Some(entry.upstream_version.as_str());
        // .changes readability (preflight check 1): a failed read
        // fails the gate closed; a 404 is a fact (the package is
        // not in devel yet), never an error.
        let changes_file = format!("{devel_package}.changes");
        match obs.cat(&devel_project, &devel_package, &changes_file, None) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!(
                        "cannot read {devel_project}/{devel_package}/{changes_file}: {e}"
                    )));
                }
                input_errors.push(format!(
                    "cannot read {devel_project}/{devel_package}/{changes_file}: {e}"
                ));
            }
        }
        // Scmsync + reviewer role (preflight checks 4-5).
        let devel_scmsync = match obs.project_has_scmsync(&devel_project) {
            Ok(has) => Some(has),
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!("scmsync lookup failed: {e}")));
                }
                input_errors.push(format!("scmsync lookup failed: {e}"));
                None
            }
        };
        // The reviewer role is read on the entry's instance
        // (`obs`, the per-entry client resolved above via
        // `obs_for_entry`), so only the entry instance's acting
        // identity filters it: a login that is the user on another
        // instance never proves the holder is self here. An
        // unlabeled entry reads the filing instance. The fallback
        // is the entry client's own username (the pipeline's OBS
        // credentials), so it is an entry-instance identity too.
        let mut filing_users: Vec<String> = Vec::new();
        let self_alias = if entry.instance.is_empty() {
            self.filing_alias.as_deref()
        } else {
            Some(entry.instance.as_str())
        };
        if let Some(alias) = self_alias {
            if let Some(user) = obs_user_for(alias) {
                filing_users.push(user);
            }
        }
        let reviewer_role = match obs.reviewers(&devel_project, &devel_package) {
            Ok(holders) => {
                let others: Vec<&str> = holders
                    .iter()
                    .map(String::as_str)
                    .filter(|holder| !filing_users.iter().any(|user| user == holder))
                    .collect();
                if others.is_empty() {
                    ReviewerRoleRead::None
                } else {
                    ReviewerRoleRead::Present(others.join(", "))
                }
            }
            Err(e) => {
                if e.kind() == ErrorKind::AuthFailed {
                    return Err(GateError::Auth(format!("reviewer lookup failed: {e}")));
                }
                ReviewerRoleRead::Unknown(e.to_string())
            }
        };
        // A partial discovery never reads as complete: empty
        // buckets from an UNKNOWN or truncated leg — or with
        // unreadable items — are not "nothing pending". The same
        // fail-closed conditions as `ReviewerDiscovery::check_complete`,
        // over the stored record's leg strings. Listed unknowns are
        // the exception: a listed item is a recorded known-unknown,
        // so it does not fail the gate — but only when this run's
        // reason is stable (see below); a transient reason keeps
        // failing until the item is reclassified. Only unlisted or
        // transiently unknown items fail closed.
        // This applies only on the
        // filing instance, when it is known: partiality on another
        // instance means that instance's buckets are incomplete,
        // not this package's filing state — a second instance's
        // outage must not gate every package filed on the first.
        // The filing instance is the one the SR goes to, so its
        // buckets are the ones that must be whole. When the filing
        // instance is unknown (`filing_alias` None) there is no
        // instance to scope to, so every instance fails closed as
        // before. Partiality on a non-filing instance is still
        // logged loudly once per run by reviewer discovery itself
        // ("incomplete: nothing pending cannot be read from this
        // run") and by the watcher coverage verdict — it is not
        // silent, it just does not block this filing.
        if let Some(record) = &self.reviewer_discovery {
            // A package whose devel name could not be resolved
            // this run fails closed on its own: the scope may have
            // dropped its contributor rows, so the gate must not
            // PROCEED over them — but only that package waits, not
            // the whole batch.
            if record
                .unresolved_devel_packages
                .iter()
                .any(|name| name == package)
            {
                input_errors.push(format!(
                    "reviewer discovery: devel name for {package} could not be resolved: the scope may have dropped its contributor rows"
                ));
            }
            for instance in &record.instances {
                if !self.instance_in_gate_scope(entry, &instance.alias) {
                    continue;
                }
                // Listed unknowns are known-unknowns: recorded on
                // the durable list, never acted upon, and not a
                // gate failure — but only when this run's reason
                // is stable. The list holds stably unclassifiable
                // items only (see `Queue::merge_unknown_items`);
                // an item listed for a stable reason that this run
                // fails transiently is not exempt — the transient
                // read may succeed next run, so it keeps failing
                // until the item is reclassified. Only unlisted or
                // transiently unknown items fail closed. The match
                // is on the owning alias plus the structured handle
                // and reason, never a parsed string; the list keys
                // on (alias, key) with the key built by
                // `UnknownItemRecord::key_for`, so the pair stays
                // exact even when aliases contain `:`.
                let unlisted: Vec<&StoredUnknownItem> = instance
                    .unknown_items
                    .iter()
                    .filter(|item| {
                        !(UnknownItem::reason_is_stable(&item.reason)
                            && self.listed_unknowns.contains(&(
                                instance.alias.clone(),
                                UnknownItemRecord::key_for(&instance.alias, &item.handle),
                            )))
                    })
                    .collect();
                if !unlisted.is_empty() {
                    input_errors.push(format!(
                        "reviewer discovery: {} unknown item(s) on instance {}, first {}",
                        unlisted.len(),
                        instance.alias,
                        unlisted[0].render()
                    ));
                }
                for (leg, outcome) in [
                    ("obs", &instance.obs_leg),
                    ("gitea", &instance.gitea_leg),
                    ("github", &instance.github_leg),
                    ("gitlab", &instance.gitlab_leg),
                ] {
                    if !outcome.is_known() {
                        input_errors.push(format!(
                            "reviewer discovery: {leg} leg not known on instance {}: {outcome}",
                            instance.alias
                        ));
                    }
                }
                for (forge, legs) in [
                    ("github", &instance.github_legs),
                    ("gitlab", &instance.gitlab_legs),
                ] {
                    for (host, leg) in legs {
                        if !leg.is_known() {
                            input_errors.push(format!(
                                "reviewer discovery: {forge} leg not known on host {host} on instance {}: {leg}",
                                instance.alias
                            ));
                        }
                    }
                }
            }
        }
        // Contributor items for this package, from the
        // reviewer-discovery record's buckets A, B, C, GitHub and
        // GitLab: a bucket-C Gitea PR is a contributor's submission
        // on a scmsync devel repo awaiting the user's review, and a
        // GitHub or GitLab bucket item is a contributor's submission
        // on that forge awaiting the user's review, so they gate
        // INCOMING like the OBS buckets do. A bucket item
        // names its devel package, so it matches the Factory name
        // or the devel name: comparing to the Factory name only
        // misses renamed devel packages. Only the filing
        // instance's buckets count — a contributor item on
        // another instance is that instance's state, not this
        // filing's, and must not INCOMING-gate a filing on the
        // first. When the filing instance is unknown (None)
        // there is nothing to scope to, so every instance reads
        // as before.
        let mut contributor: Vec<String> = self
            .reviewer_discovery
            .as_ref()
            .map(|record| {
                record
                    .instances
                    .iter()
                    .filter(|instance| self.instance_in_gate_scope(entry, &instance.alias))
                    .flat_map(|instance| {
                        instance
                            .bucket_a
                            .iter()
                            .chain(instance.bucket_b.iter())
                            .chain(instance.bucket_c.iter())
                            .chain(instance.bucket_github.iter())
                            .chain(instance.bucket_gitlab.iter())
                            // The per-host maps carry every host
                            // including the primary, so a contributor
                            // item bucketed solely on a secondary
                            // host gates here too. The single fields
                            // stay chained: a queue file written
                            // before the maps existed loads with
                            // empty maps, and its items still gate.
                            .chain(
                                instance
                                    .bucket_github_by_host
                                    .values()
                                    .flat_map(|items| items.iter()),
                            )
                            .chain(
                                instance
                                    .bucket_gitlab_by_host
                                    .values()
                                    .flat_map(|items| items.iter()),
                            )
                            // An empty package cannot be proven
                            // irrelevant: the target was unparsable,
                            // so the item matches (fails closed) —
                            // filing over it would submit on top of
                            // an unknown in-flight update.
                            .filter(|item| {
                                item.package.is_empty()
                                    || item.package == package
                                    || item.package == devel_package
                            })
                            .map(|item| item.reference.clone())
                    })
                    .collect()
            })
            .unwrap_or_default();
        // A primary-host item sits in both its single field and
        // its per-host map entry: list each reference once, so
        // the INCOMING reason names it a single time.
        {
            let mut seen = std::collections::HashSet::new();
            contributor.retain(|reference| seen.insert(reference.clone()));
        }
        // The open records for this package, partitioned by target
        // and author. Only the filing instance's records count:
        // a record on another instance is that instance's state,
        // not this filing's — it must not STOP/INCOMING-gate a
        // filing on the first, and its unreadable identity must
        // not CheckFailed every filing. When the filing instance
        // is unknown (None) there is nothing to scope to, so
        // every record reads as before. Submit actions only: the
        // raw request must carry exactly one submit action — a
        // set_bugowner, add_role or delete request moves no code
        // and is not an update in flight. An unreadable request
        // fails the gate closed.
        let mut outgoing = Vec::new();
        let mut own_incoming = Vec::new();
        let mut own_prs = Vec::new();
        let mut sweep_blocking = Vec::new();
        let mut foreign_in_flight = Vec::new();
        let mut stranded_forward = false;
        // Instances whose Gitea identity could not be proven, so
        // the unresolvable-identity error is reported once each.
        let mut gitea_identity_unproven: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for record in queue.reviews() {
            if record.status == "terminal" {
                continue;
            }
            if !self.instance_in_gate_scope(entry, &record.instance) {
                continue;
            }
            let Some(binding) = &record.binding else {
                continue;
            };
            // The target names the devel package when the devel
            // package is renamed, so a record matches the Factory
            // name or the devel name: filtering on the Factory
            // name only drops renamed in-flight submissions.
            // A target naming no package cannot be classified:
            // it fails the gate closed instead of being silently
            // skipped — filing over a record the gate cannot read
            // would submit on top of an unknown in-flight update.
            let Some((_, target)) = split_repository(
                forge_of_backend(&record.backend),
                &binding.target_repository,
            ) else {
                input_errors.push(format!(
                    "unparsable target repository for review record {}: {:?}",
                    record.reference, binding.target_repository
                ));
                continue;
            };
            if target != package && target != devel_package.as_str() {
                continue;
            }
            // A DUE forward verdict on a matching record means the
            // devel update is stranded: the submitter evaluated it
            // as due to forward, so the gate reports it instead of
            // letting the dispatcher file over it.
            if record
                .forward_verdict
                .as_deref()
                .and_then(ForwardVerdict::parse)
                .is_some_and(|v| v.is_due())
            {
                stranded_forward = true;
            }
            match record.backend.as_str() {
                "obs" => {
                    let id = match record
                        .reference
                        .strip_prefix("obs:")
                        .and_then(|rest| rest.parse::<u64>().ok())
                    {
                        Some(id) => id,
                        None => {
                            input_errors
                                .push(format!("malformed OBS reference: {}", record.reference));
                            continue;
                        }
                    };
                    // The request is read on the instance it lives
                    // on: the same numeric id on another instance is
                    // another request, and the filing instance's
                    // client would report the wrong request's shape.
                    // No client for the instance fails closed: the
                    // record cannot be judged, so the gate cannot
                    // PROCEED past it.
                    let Some(instance_obs) = self.instance_obs.get(&record.instance) else {
                        input_errors.push(format!(
                            "cannot read obs:{id}: no OBS client for instance {}",
                            record.instance
                        ));
                        continue;
                    };
                    let client = PullRequestClient::new(Some(*instance_obs), None);
                    match client.obs_request(id) {
                        Ok(request) => {
                            let types: Vec<&str> = request
                                .actions
                                .iter()
                                .map(|action| action.type_name())
                                .collect();
                            // Anything but exactly one submit action
                            // is unknown, never classified from the
                            // first action's endpoints: fail closed
                            // like the review queue's signal read
                            // does, instead of silently skipping the
                            // record and filing over it.
                            if !(request.actions.len() == 1 && types.first() == Some(&"submit")) {
                                input_errors.push(format!(
                                    "obs:{id} carries {} action(s) ({}); only a single submit action is supported",
                                    request.actions.len(),
                                    types.join(", ")
                                ));
                                continue;
                            }
                        }
                        Err(e) => {
                            if e.kind() == ErrorKind::AuthFailed {
                                return Err(GateError::Auth(format!("cannot read obs:{id}: {e}")));
                            }
                            input_errors.push(format!("cannot read obs:{id}: {e}"));
                            continue;
                        }
                    }
                    let is_own = obs_user_for(&record.instance)
                        .as_deref()
                        .is_some_and(|user| user == record.author.as_str());
                    if target_project(ForgeKind::Obs, &binding.target_repository) == FACTORY_PROJECT
                    {
                        outgoing.push(record.reference.clone());
                    } else if is_own {
                        own_incoming.push(record.reference.clone());
                    } else if target_project(ForgeKind::Obs, &binding.target_repository)
                        == devel_project
                    {
                        if !contributor.contains(&record.reference) {
                            foreign_in_flight.push(record.reference.clone());
                        }
                    } else {
                        sweep_blocking.push(record.reference.clone());
                    }
                }
                "gitea" => {
                    // Ownership is proven per instance only: a
                    // login on another instance never proves this
                    // record is the user's own. When the instance
                    // has no resolved Gitea identity and the devel
                    // project is scmsync-backed, ownership cannot
                    // be proven at all, so the gate fails closed
                    // instead of letting the PR pass as PROCEED.
                    match self
                        .identities
                        .get(&record.instance)
                        .and_then(|(_, gitea)| gitea.clone())
                    {
                        Some(user) => {
                            // The Gitea PR leg runs only on a
                            // scmsync devel project: with no
                            // scmsync the list stays empty, or the
                            // gate would error on its own input.
                            if user == record.author && devel_scmsync == Some(true) {
                                own_prs.push(record.reference.clone());
                            }
                        }
                        None => {
                            if devel_scmsync == Some(true)
                                && gitea_identity_unproven.insert(record.instance.clone())
                            {
                                input_errors.push(format!(
                                    "cannot prove Gitea ownership for instance {}: no resolved Gitea identity (scmsync devel: own PRs unreadable)",
                                    record.instance
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(GateInput {
            package: package.to_string(),
            outgoing,
            own_incoming,
            own_prs,
            sweep_blocking,
            contributor_incoming: contributor,
            foreign_in_flight,
            landed,
            // The submitter queue evaluates the forward verdict
            // per run and records it on the review record
            // (`ReviewRecord::forward_verdict`); a DUE verdict on
            // a matching record means the devel update is stranded
            // for forwarding.
            stranded_forward,
            devel_scmsync,
            reviewer_role,
            input_errors,
        })
    }

    fn build_results(&self, entry: &QueueEntry) -> Result<(BuildResults, String), GeectlError> {
        // The devel read runs on the entry's own OBS client: a
        // tagged entry with no client fails the wait closed for
        // that entry instead of judging another instance's builds.
        // The dispatcher records the failure as a skip, never a
        // proceed.
        let obs = self
            .obs_for_entry(entry)
            .map_err(|message| GeectlError::new(ErrorKind::ConfigError, message))?;
        // The same devel resolution the gate input reads: the
        // scope's map or the per-run cache, never a second
        // Factory-meta read for the same (instance, package).
        let devel = self.devel_project(entry, &entry.package, obs)?;
        let Some((devel_project, devel_package)) = devel else {
            // No devel project: nothing builds there. An empty
            // matrix reads NoAnswer, so the dispatcher proceeds to
            // the worker, which escalates NoDevelProject.
            return Ok((
                BuildResults {
                    state: None,
                    results: Vec::new(),
                },
                entry.package.to_string(),
            ));
        };
        // The matrix is queried by the devel package name, and the
        // judge runs on it too: the devel name can differ from the
        // Factory name, and a package-filtered read omits a
        // never-scheduled name, so querying (or judging) on the
        // Factory name would read NoAnswer for a renamed devel
        // package and file on a failed build.
        let client = PullRequestClient::new(Some(obs), None);
        let results = client.build_results(&devel_project, &devel_package)?;
        Ok((results, devel_package))
    }
}

#[cfg(test)]
mod delta_watch_tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::review_queue::{ReviewBinding, ReviewRecord};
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
        let packages: std::collections::BTreeSet<String> =
            ["queued".to_string(), "other".to_string()]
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
    fn scoped_discovery_budgets_stay_bounded() {
        // The bound derives from the queued set size, never
        // uncapped: a busy instance's search returns every open
        // row, so the row cap and the detail budget must both
        // follow from the set — ten rows per name (at least the
        // unscoped 50), eight detail reads per kept row.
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
        // The kept baseline is verbatim: the pre-fix bare key is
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "test".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http_api,
            "https://api.opensuse.org",
            creds.clone(),
        )
        .unwrap();
        let obs_other = geectl::obs::ObsClient::with_base_and_credentials(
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "test".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
    /// instances is two filings (#766).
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
            FakeHttpClient::new()
                .with("https://api.example.org/request/1400001?withhistory=1", xml),
        ));
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "secret".to_string(),
        };
        let obs_other = geectl::obs::ObsClient::with_base_and_credentials(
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
    /// different filing and touches nothing (#766, F9).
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
            FakeHttpClient::new()
                .with("https://api.example.org/request/1400001?withhistory=1", xml),
        ));
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "secret".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http_api,
            "https://api.opensuse.org",
            creds.clone(),
        )
        .unwrap();
        let obs_other = geectl::obs::ObsClient::with_base_and_credentials(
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

    /// A fast decline still bypasses the final-state read (#766,
    /// plusky CR2): the filing lands after the delta watch took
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "secret".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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

    /// A declined tracked SR with no resolved acting login (#766,
    /// plusky CR 2026-12-17T09:17:55Z): OBS bearer yields no login
    /// in `review_queue::acting_login`, so the creator check cannot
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        // Bearer credentials, like the production instance: they
        // yield no acting login, so the identities map carries
        // none for this instance.
        let creds = Credentials::Bearer {
            token: "test-token".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
            http.gets(),
            vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
        );
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        let declined = entry.declined_filing.as_ref().unwrap();
        assert_eq!(declined.sr_id, "1400001");
        assert_eq!(declined.decliner, "carol");
        assert_eq!(declined.comment, "please fix the spec");
        assert_eq!(declined.upstream_version, "2.0");
        assert!(!queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
            http.gets(),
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
    /// nothing (#766, plusky CR 2026-12-17T09:17:55Z): without a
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
        let creds = Credentials::Bearer {
            token: "test-token".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
            http.gets(),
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
            http.gets(),
            vec!["https://api.opensuse.org/request/1400002?withhistory=1".to_string()]
        );
        drop(queue);
        let _ = std::fs::remove_file(&path);
    }

    /// A declined tracked SR whose entry is in progress (#766,
    /// OCR on 4b17b05): `record_declined_filing` matches only
    /// done/pending/blocked entries, so the decline is unrecordable
    /// while a worker holds the entry — but the handle must not
    /// resolve away, or the worker's completion re-files the same
    /// version blind. The handle is retained (and the filing
    /// deferred) until the entry settles, and the next poll records
    /// the decline once.
    #[test]
    fn delta_watch_retains_declined_tracked_filing_while_entry_in_progress() {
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        let creds = Credentials::Bearer {
            token: "test-token".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
            http.gets(),
            vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
        );
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.declined_filing, None);
        let baseline = queue.submission_baseline().unwrap();
        assert!(baseline.incoming.contains_key("api::obs:1400001"));
        assert!(baseline.filing_unresolved("api", "1400001"));
        // The worker finishes and the entry settles to pending:
        // the next poll re-reads the decline and records it once.
        queue
            .set_status_for("foo", "", "pending", &dry_run)
            .unwrap();
        run_delta_watch(
            &mut queue,
            &identities,
            &std::collections::HashSet::new(),
            &std::collections::HashSet::new(),
            &instance_obs,
            &dry_run,
        );
        assert_eq!(
            http.gets(),
            vec![
                "https://api.opensuse.org/request/1400001?withhistory=1".to_string(),
                "https://api.opensuse.org/request/1400001?withhistory=1".to_string(),
            ]
        );
        let entry = queue.find("foo").unwrap();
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
        assert!(!queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
        drop(queue);
        let _ = std::fs::remove_file(&path);
    }

    /// A declined tracked SR whose entry is already escalated
    /// (#766, OCR on d2be2d2): the entry has settled terminally,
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        assert!(queue
            .find("foo")
            .unwrap()
            .filed_filing
            .as_ref()
            .is_some_and(|f| f.sr_id == "1400001"));
        let xml = "<request id=\"1400001\" creator=\"freshcrab\"><action type=\"submit\"><source package=\"foo\" project=\"home:freshcrab\" /><target package=\"foo\" project=\"devel:foo\" /></action><state name=\"declined\" when=\"2010-12-27T01:36:29\" who=\"carol\"><comment>please fix the spec</comment></state></request>";
        let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new().with(
            "https://api.opensuse.org/request/1400001?withhistory=1",
            xml,
        )));
        // Bearer credentials: the identities map below carries the
        // acting login explicitly; the fake records Bearer reads
        // as plain GETs.
        let creds = Credentials::Bearer {
            token: "test-token".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
            http.gets(),
            vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
        );
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.declined_filing, None);
        assert!(!queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
        assert!(!queue
            .submission_baseline()
            .unwrap()
            .filing_unresolved("api", "1400001"));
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
            http.gets(),
            vec!["https://api.opensuse.org/request/1400001?withhistory=1".to_string()]
        );
        drop(queue);
        let _ = std::fs::remove_file(&path);
    }

    /// A filing recorded while its instance is in deferred_obs
    /// is skipped on the first healthy poll (#766, plusky CR
    /// 6386493844): the baseline rebuild drops it and clears the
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "test".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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

    /// The other half of the distinction (#766, plusky CR
    /// 6386493844): an unknown pre-baseline request for a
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "test".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
    /// record, the states match, and no final-state read happens
    /// (#766, plusky CR2).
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "secret".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
        let entry = queue.find("foo").unwrap();
        assert_eq!(entry.status, "done");
        assert_eq!(entry.declined_filing, None);
        drop(queue);
        let _ = std::fs::remove_file(&path);
    }

    /// A slow-declined maintenance SR still gets its final-state
    /// read (#766, re-OCR): it was listed open, so the baseline
    /// adopted it, and the record went terminal with its binding
    /// kept — but the aggregate branch used to `continue` before
    /// the read, so the decline was never recorded and the entry
    /// re-filed the same version blind. The read is silent (the
    /// aggregated line is the only log line); the decline records
    /// and the entry escalates like any other incoming resolve.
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
        let creds = Credentials::Basic {
            username: "freshcrab".to_string(),
            password: "secret".to_string(),
        };
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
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
    /// and the version is never re-filed (#766).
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "<redacted>".to_string(),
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "<redacted>".to_string(),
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

    /// A still-open detail is not a resolution (#766, plusky
    /// CR3): the listing omits the SR while its detail reports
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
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
    /// tracked filing unresolved (#766, plusky CR 6390591889):
    /// the diff skips the handle and the save retains it, but
    /// neither the carry-forward nor the failed reads see it —
    /// with an empty unresolved set the dispatcher and the
    /// submitter would re-file the same version blind. The
    /// failed arm marks the tracked handle unresolved, so the
    /// pending filing submits nothing; the next healthy poll
    /// reads the decline and escalates exactly once.
    /// Drive a real submission attempt against the entry's pending
    /// filing and assert the submitter defers it (#766, OCR nit
    /// on 061a9ee): the three failed-refresh tests used to assert
    /// only `filing_unresolved` and claim the pending filing
    /// submits nothing — the predicate, not the gated behaviour.
    /// The skip precedes the stamp re-check, so the filing's tree
    /// is never consulted and no gate stamp is needed; the gateway
    /// hook proves no submission attempt reaches the server.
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
            ..Config::default()
        };
        let report =
            crate::submitter::run_submitter(queue, &gateway, &config, None, dry_run, false)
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Bearer {
                token: "tok".to_string(),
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
    /// arm too (#766, plusky CR 6390591889, OCR on 215d650):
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Bearer {
                token: "tok".to_string(),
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
    /// from filing time (#766, plusky CR 6390591889, OCR on
    /// d95d652): the baseline is established with the instance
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Bearer {
                token: "tok".to_string(),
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
    /// its handle (#766, OCR nit on 061a9ee): `mark_filed_for`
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
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400001"));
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Bearer {
                token: "test-token".to_string(),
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

    /// A filing whose alias cannot be resolved records no baseline
    /// handle — and that is the bound, not the gap (#766, OCR nit
    /// on 061a9ee): no instance names the filing, so no handle can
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
    /// this test pins the tracking side of the bound.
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
        // The filing alias is unresolvable: no handle is recorded
        // and no baseline is established — there is no instance
        // to track the filing under.
        queue
            .mark_filed_for("foo", "", "1400001", "", "foo", &dry_run)
            .unwrap();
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
        queue
            .mark_filed_for("foo", "", "1400002", "api", "foo", &dry_run)
            .unwrap();
        assert!(queue
            .submission_baseline()
            .unwrap()
            .incoming
            .contains_key("api::obs:1400002"));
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

    /// The still-open retention covers the outgoing leg too
    /// (#766, OCR on the CR3 fix): a forward to Factory whose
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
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
    /// like any other incoming resolve (#766, OCR on the CR3
    /// fix): the listing omits it while its detail reports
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "test".to_string(),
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
    /// decline escalates exactly once when the client returns
    /// (#766).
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
        let instance_obs: std::collections::HashMap<String, (String, geectl::obs::ObsClient<'_>)> =
            std::collections::HashMap::new();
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
        let obs_api = geectl::obs::ObsClient::with_base_and_credentials(
            http,
            "https://api.opensuse.org",
            Credentials::Basic {
                username: "freshcrab".to_string(),
                password: "<redacted>".to_string(),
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
        for (instance, reference) in [("api", "gitea:devel/foo#1"), ("other", "gitea:devel/foo#2")]
        {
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

    /// The bare-key migration helpers: a pre-fix baseline stores
    /// bare keys, and the first run after the fix must match them
    /// to the keyed handles instead of logging NEW + RESOLVE.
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
        let mut current = BTreeMap::new();
        current.insert("api::obs:42".to_string(), "open".to_string());
        assert!(baseline_still_present(&current, "obs:42"));
        assert!(baseline_still_present(&current, "api::obs:42"));
        assert!(!baseline_still_present(&current, "obs:43"));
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
}

#[cfg(test)]
mod discovery_tests {
    use super::*;
    use crate::discovery::{CoverageVerdict, PackageCoverage, SourceState};
    use crate::http::FakeHttpClient;
    use crate::queue::UpdateKind;
    use crate::review_queue::{Instance, InstanceScan, ReviewRecord};
    use crate::target::Target;
    use geectl::auth::Credentials;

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
            "{}/freshcrab-test-pipeline-discovery-{}-{:?}-{n}-{nanos}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id(),
            std::thread::current().id()
        )
    }

    /// A scan with one instance that has no credentials on either
    /// arm (skipped: no acting identity) and one unscannable
    /// instance: neither can produce buckets this run.
    fn unscannable_scan() -> InstanceScan {
        InstanceScan {
            instances: vec![Instance {
                alias: "api".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: vec![(
                "other".to_string(),
                "no OBS credentials and no Gitea token configured for this instance".to_string(),
            )],
        }
    }

    #[test]
    fn skipped_instances_are_recorded_as_unknown_not_dropped() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        let http = FakeHttpClient::new();
        let ReviewerDiscoveryRun {
            identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        // No acting identity on any arm: the map still names
        // the instance, with nothing resolved.
        assert_eq!(identities.get("api"), Some(&(None, None)));
        // The fresh record is returned for the dispatch gate,
        // whether or not the run persisted it.
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 2);
        // The record is stored, with an explicit unknown entry per
        // skipped instance — not the previous run's buckets, and
        // not a dropped instance the gate would read as empty.
        let record = queue.reviewer_discovery().expect("discovery record stored");
        assert_eq!(record.instances.len(), 2);
        for instance in &record.instances {
            assert!(!instance.is_complete(), "{} reads complete", instance.alias);
            assert!(instance.bucket_a.is_empty());
            assert!(instance.bucket_b.is_empty());
            assert!(instance.bucket_c.is_empty());
            assert!(instance.bucket_github.is_empty());
            assert!(instance.bucket_gitlab.is_empty());
            assert!(!instance.unknown_items.is_empty());
            assert!(matches!(instance.obs_leg, LegOutcome::Unknown(_)));
            assert!(matches!(instance.gitea_leg, LegOutcome::Unknown(_)));
            assert!(matches!(instance.github_leg, LegOutcome::Unknown(_)));
            assert!(matches!(instance.gitlab_leg, LegOutcome::Unknown(_)));
        }
        // The counterfactual: without the unknown entries the run
        // records nothing, and the gate keeps reading the previous
        // run's stored record as if it were current.
        assert!(record
            .instances
            .iter()
            .any(|instance| instance.alias == "api"));
        assert!(record
            .instances
            .iter()
            .any(|instance| instance.alias == "other"));
    }

    /// A previous discovery record naming one complete instance
    /// with a bucketed row, for the removed-instance
    /// carry-forward tests.
    fn previous_record_with(alias: &str) -> ReviewerDiscoveryRecord {
        ReviewerDiscoveryRecord {
            recorded_at: "2026-12-10T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: alias.to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                github_leg: LegOutcome::Known,
                gitlab_leg: LegOutcome::Known,
                bucket_a: vec![ReviewerDiscoveryBucketItem {
                    reference: "obs:42".to_string(),
                    package: "foo".to_string(),
                }],
                ..Default::default()
            }],
            unresolved_devel_packages: Vec::new(),
        }
    }

    #[test]
    fn removed_instance_is_carried_forward_as_unknown_not_dropped() {
        // An instance the previous run recorded but this scan no
        // longer contains was removed from the config: the fresh
        // record carries it as UNKNOWN — empty buckets, incomplete,
        // the removal named in every leg — so the gate reads its
        // absence as "unread", never as "nothing pending", and its
        // last-known buckets are discarded, never carried.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        queue.record_reviewer_discovery(previous_record_with("gone"), &dry_run);
        queue.reviews_mut().push(ReviewRecord::new(
            "obs:42",
            "gone",
            "obs",
            "Some title",
            "author",
            None,
        ));
        let http = FakeHttpClient::new();
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        let gone = fresh
            .instances
            .iter()
            .find(|instance| instance.alias == "gone")
            .expect("removed instance carried forward in the record");
        assert!(!gone.is_complete(), "removed instance reads complete");
        assert!(gone.bucket_a.is_empty(), "last-known buckets discarded");
        assert!(gone.bucket_b.is_empty());
        assert!(gone.bucket_c.is_empty());
        assert!(gone.bucket_github.is_empty());
        assert!(gone.bucket_gitlab.is_empty());
        assert!(!gone.unknown_items.is_empty());
        assert!(matches!(gone.obs_leg, LegOutcome::Unknown(_)));
        assert!(matches!(gone.gitea_leg, LegOutcome::Unknown(_)));
        assert!(matches!(gone.github_leg, LegOutcome::Unknown(_)));
        assert!(matches!(gone.gitlab_leg, LegOutcome::Unknown(_)));
        assert!(
            gone.obs_leg.to_string().contains("removed from the config"),
            "removal named in the leg: {}",
            gone.obs_leg
        );
        // The counterfactual: without the carried entry the run
        // records nothing for the removed instance, and the gate
        // keeps reading the previous run's stored buckets as if
        // they were current.
        let record = queue.reviewer_discovery().expect("discovery record stored");
        assert!(record
            .instances
            .iter()
            .any(|instance| instance.alias == "gone"));
    }

    #[test]
    fn removed_instance_entry_goes_away_when_no_records_remain() {
        // The UNKNOWN entry guards orphaned records: once the
        // operator clears the last record for the instance, the
        // entry goes with it instead of failing the gate closed
        // forever for an instance with nothing left to guard.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        queue.record_reviewer_discovery(previous_record_with("gone"), &dry_run);
        let http = FakeHttpClient::new();
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        assert!(
            fresh
                .instances
                .iter()
                .all(|instance| instance.alias != "gone"),
            "no records left, so no UNKNOWN entry for the removed instance"
        );
    }

    #[test]
    fn unscannable_reason_is_stripped_in_the_persisted_record() {
        // A hostile unscannable alias/reason must not forge lines
        // in the persisted discovery record: the legs, items, and
        // warnings read stripped, while the stored alias key stays
        // as-is.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: Vec::new(),
            unscannable: vec![(
                "other\ninjected".to_string(),
                "no creds\nforged line".to_string(),
            )],
        };
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            scan,
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        // No production instance in the scan: the record also
        // carries the synthetic filing instance (see
        // `discovery_record_carries_the_staging_default_not_a_synthetic_production`).
        assert_eq!(fresh.instances.len(), 2);
        let instance = fresh
            .instances
            .iter()
            .find(|instance| instance.alias == "other\ninjected")
            .expect("unscannable instance in the record");
        let production = fresh
            .instances
            .iter()
            .find(|instance| instance.alias == "production")
            .expect("synthetic production instance in the record");
        assert!(!production.is_complete());
        assert!(matches!(production.obs_leg, LegOutcome::Unknown(_)));
        assert!(matches!(production.gitea_leg, LegOutcome::Unknown(_)));
        assert!(matches!(production.github_leg, LegOutcome::Unknown(_)));
        assert!(matches!(production.gitlab_leg, LegOutcome::Unknown(_)));
        assert!(!production.obs_leg.to_string().contains('\n'));
        assert!(!production.gitea_leg.to_string().contains('\n'));
        assert!(!production.github_leg.to_string().contains('\n'));
        assert!(!production.gitlab_leg.to_string().contains('\n'));
        assert!(!instance.obs_leg.to_string().contains('\n'));
        assert!(!instance.gitea_leg.to_string().contains('\n'));
        assert!(!instance.github_leg.to_string().contains('\n'));
        assert!(!instance.gitlab_leg.to_string().contains('\n'));
        assert!(instance.obs_leg.to_string().contains("no credsforged line"));
        assert!(instance
            .unknown_items
            .iter()
            .all(|item| !item.render().contains('\n')));
        assert!(instance
            .warnings
            .iter()
            .all(|warning| !warning.contains('\n')));
    }

    /// A dry run never persists the fresh record, so the gate
    /// cannot read it from the store: the run returns it, and the
    /// store holds nothing.
    #[test]
    fn dry_run_returns_the_fresh_record_for_gate_use() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(true);
        let http = FakeHttpClient::new();
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "dry-run discovery save succeeds");
        assert!(queue.reviewer_discovery().is_none());
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 2);
        assert!(fresh
            .instances
            .iter()
            .all(|instance| !instance.is_complete()));
    }

    fn gitea_instance(alias: &str, url: &str) -> Instance {
        Instance {
            alias: alias.to_string(),
            alias_configured: false,
            url: url.to_string(),
            obs_credentials: None,
            gitea_credentials: Some(Credentials::Bearer {
                token: "test-token".to_string(),
            }),
            obs_error: None,
            gitea_error: None,
        }
    }

    fn obs_only_instance(alias: &str, url: &str) -> Instance {
        Instance {
            alias: alias.to_string(),
            alias_configured: false,
            url: url.to_string(),
            obs_credentials: Some(Credentials::Basic {
                username: "scarabeusiv".to_string(),
                password: "test-password".to_string(),
            }),
            gitea_credentials: None,
            obs_error: None,
            gitea_error: None,
        }
    }

    #[test]
    fn maintenance_gitea_client_selects_the_one_buildable_instance() {
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                obs_only_instance("default", "https://api.opensuse.org"),
                gitea_instance("default", "https://src.opensuse.org"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.error.is_none(), "error: {:?}", selection.error);
        let (alias, client) = selection.client.expect("one buildable Gitea instance");
        assert_eq!(alias, "default");
        assert_eq!(client.base_url(), "https://src.opensuse.org");
    }

    #[test]
    fn maintenance_gitea_client_is_none_without_a_gitea_instance() {
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![obs_only_instance("default", "https://api.opensuse.org")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        // No Gitea instance at all is a missing token, not a
        // configuration error: the leg reports the no-token
        // wording.
        assert!(selection.error.is_none());
    }

    #[test]
    fn maintenance_gitea_client_fails_closed_on_two_buildable_instances() {
        // Two buildable Gitea instances: picking the first would
        // silently file to whichever sorts first, and the pool host
        // is the selection that matters — refuse rather than guess.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("default", "https://src.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        // Several buildable instances with no name is a
        // configuration error: the leg names the refusal.
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("maintenance_gitea_host")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_selects_the_named_pool_host() {
        // Two buildable Gitea instances: the named pool host wins,
        // the other is ignored — no guessing, no first-sorted pick.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("default", "https://src.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("other"));
        assert!(selection.error.is_none(), "error: {:?}", selection.error);
        let (alias, client) = selection.client.expect("named pool host is buildable");
        assert_eq!(alias, "other");
        assert_eq!(client.base_url(), "https://gitea.example.com");
    }

    #[test]
    fn maintenance_gitea_client_matches_the_pool_host_case_insensitively() {
        // A miscased maintenance_gitea_host still selects the
        // instance: the alias match is case-insensitive, since
        // config validation only rejects whitespace.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("default", "https://src.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("OTHER"));
        assert!(selection.error.is_none(), "error: {:?}", selection.error);
        let (alias, client) = selection
            .client
            .expect("miscased pool host still matches the instance");
        assert_eq!(alias, "other");
        assert_eq!(client.base_url(), "https://gitea.example.com");
    }

    #[test]
    fn maintenance_gitea_client_refuses_a_pool_host_without_gitea_credentials() {
        // The pool host names an instance that carries no Gitea
        // credentials: it is not buildable, so the arm refuses
        // rather than falling back to the buildable instance.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                obs_only_instance("pool", "https://api.opensuse.org"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("pool"));
        assert!(selection.client.is_none());
        // The named instance carries no token: a missing token,
        // not a configuration error.
        assert!(selection.error.is_none());
    }

    #[test]
    fn maintenance_gitea_client_refuses_an_unknown_pool_host() {
        // The pool host names no configured instance at all: the
        // arm refuses rather than falling back to the buildable one.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![gitea_instance("other", "https://gitea.example.com")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("missing"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("matches no configured instance")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_refuses_a_pool_host_whose_client_fails_to_build() {
        // The pool host names an instance whose Gitea URL is not
        // a bare base, so no client builds for it: the arm refuses
        // rather than falling back to the buildable instance.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![
                gitea_instance("bad", "not-a-url"),
                gitea_instance("other", "https://gitea.example.com"),
            ],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("bad"));
        assert!(selection.client.is_none());
        // A client that would not build is a configuration
        // error, not a missing token.
        assert!(
            selection.error.is_some(),
            "a build failure must carry its reason"
        );
    }

    #[test]
    fn maintenance_gitea_client_names_an_unusable_token_on_the_named_pool_host() {
        // The pool host names an instance whose Gitea token is
        // misconfigured: the selection refuses, and the reason
        // names the token problem instead of reading as no token.
        let http = FakeHttpClient::new();
        let mut broken = gitea_instance("bad", "https://gitea.example.com");
        broken.gitea_credentials = None;
        broken.gitea_error = Some("token file unreadable".to_string());
        let scan = InstanceScan {
            instances: vec![broken, gitea_instance("other", "https://other.example.com")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("bad"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("token file unreadable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_names_failed_builds_without_a_pool_host() {
        // No pool host named and the only Gitea instance would
        // not build: a configuration error, not a missing token.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![gitea_instance("bad", "not-a-url")],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("failed to build a client")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_names_an_unusable_token_without_a_pool_host() {
        // No pool host named and the sole Gitea instance's token
        // is unusable: a configuration error, not a missing
        // token. No repository lookup runs here.
        let http = FakeHttpClient::new();
        let mut broken = gitea_instance("bad", "https://gitea.example.com");
        broken.gitea_credentials = None;
        broken.gitea_error = Some("token file unreadable".to_string());
        let scan = InstanceScan {
            instances: vec![broken],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("token file unreadable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_names_an_unusable_token_on_the_sole_named_pool_host() {
        // The pool host names the sole instance and its token is
        // unusable: the named path preserves the reason too. No
        // repository lookup runs here.
        let http = FakeHttpClient::new();
        let mut broken = gitea_instance("bad", "https://gitea.example.com");
        broken.gitea_credentials = None;
        broken.gitea_error = Some("token file unreadable".to_string());
        let scan = InstanceScan {
            instances: vec![broken],
            unscannable: Vec::new(),
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("bad"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("token file unreadable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_preserves_unscannable_token_reason() {
        // A Gitea-only instance with an unusable token and no OBS
        // credentials lands in scan.unscannable, not
        // scan.instances — the selection must still carry its
        // diagnostic instead of reporting a missing token.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![obs_only_instance("default", "https://api.opensuse.org")],
            unscannable: vec![(
                "gitea-only".to_string(),
                "Gitea token unusable: token file unreadable".to_string(),
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Gitea token unusable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_preserves_unscannable_reason_from_enumeration() {
        // The actual enumeration path: a Gitea-only instance
        // whose token is unusable and which carries no OBS
        // credentials lands in scan.unscannable — the selection
        // carries that diagnostic through, not a missing token.
        let http = FakeHttpClient::new();
        let file_config = geectl::config::Config {
            instances: vec![(
                "gitea-only".to_string(),
                "https://src.opensuse.org".to_string(),
            )],
            ..geectl::config::Config::default()
        };
        let scan = crate::review_queue::enumerate_instances_with(
            &file_config,
            "https://api.opensuse.org",
            "https://src.opensuse.org",
            &|_| Ok(Credentials::None),
            &|_| {
                Err(GeectlError::new(
                    ErrorKind::ConfigError,
                    "token file unreadable".to_string(),
                ))
            },
        );
        assert!(
            scan.unscannable
                .iter()
                .any(|(_, reason)| reason.contains("Gitea token unusable")),
            "scan: {scan:?}"
        );
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Gitea token unusable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_reports_unscannable_pool_host_reason() {
        // The pool host names an unscannable instance: the
        // selection carries its diagnostic instead of reading as
        // an unknown host.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![gitea_instance("other", "https://gitea.example.com")],
            unscannable: vec![(
                "pool".to_string(),
                "Gitea token unusable: token file unreadable".to_string(),
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, Some("pool"));
        assert!(selection.client.is_none());
        assert!(
            selection
                .error
                .as_deref()
                .is_some_and(|e| e.contains("Gitea token unusable")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_reports_unscannable_instance_without_credentials() {
        // The only configured instance is unscannable with no
        // credentials anywhere: the diagnostic names the instance
        // instead of reading as no Gitea instance configured.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![],
            unscannable: vec![(
                "only".to_string(),
                "no OBS credentials and no Gitea token configured for this instance".to_string(),
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        assert!(
            selection.error.as_deref().is_some_and(|e| e
                .contains("no OBS credentials and no Gitea token configured for this instance")),
            "error: {:?}",
            selection.error
        );
    }

    #[test]
    fn maintenance_gitea_client_sanitizes_unscannable_reason() {
        // The carried diagnostic is sanitized before it is logged
        // or returned: a reason carrying newlines must not inject
        // extra log lines.
        let http = FakeHttpClient::new();
        let scan = InstanceScan {
            instances: vec![],
            unscannable: vec![(
                "gitea-only\nINJECTED".to_string(),
                "Gitea token unusable: bad\nINJECTED".to_string(),
            )],
        };
        let selection = select_maintenance_gitea_client(&scan, &http, None);
        assert!(selection.client.is_none());
        let error = selection.error.expect("unscannable reason is carried");
        assert!(!error.contains('\n'), "error: {error:?}");
        assert!(
            error.contains("Gitea token unusable: badINJECTED"),
            "error: {error:?}"
        );
    }

    #[test]
    fn discovery_record_carries_the_staging_default_not_a_synthetic_production() {
        // A custom `obs_url` points the default instance at
        // staging, and the pipeline files there too: the record
        // carries the staging default's real legs, and no
        // synthetic unknown production instance — the gate reads
        // the staging buckets as the filing's own state, not as
        // a production filing it never saw.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        let http = FakeHttpClient::new()
            .with(
                "https://staging.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://staging.opensuse.org/group",
                "<directory count=\"0\"></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeusiv\"}",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                "[]",
            );
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://staging.opensuse.org".to_string(),
                    obs_credentials: Some(Credentials::Basic {
                        username: "scarabeusiv".to_string(),
                        password: "test-password".to_string(),
                    }),
                    gitea_credentials: None,
                    obs_error: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://src.opensuse.org".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "test-token".to_string(),
                    }),
                    obs_error: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let ReviewerDiscoveryRun {
            identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            scan,
            "https://staging.opensuse.org",
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        // The staging OBS identity and the Gitea identity merge
        // under the default alias, as in the production config.
        assert_eq!(
            identities.get("default"),
            Some(&(
                Some("scarabeusiv".to_string()),
                Some("scarabeusiv".to_string())
            ))
        );
        let fresh = fresh.expect("fresh discovery record returned");
        // The staging instance reads Known on both legs, and the
        // record carries no synthetic production instance: the
        // pipeline files to the staging default, so its real legs
        // ARE the filing's state — a phantom production leg would
        // fail every package closed on state the filing never
        // needed.
        assert_eq!(fresh.instances.len(), 1);
        let staging = fresh
            .instances
            .iter()
            .find(|instance| instance.alias == "default")
            .expect("staging instance in the record");
        assert_eq!(staging.obs_leg, LegOutcome::Known);
        assert_eq!(staging.gitea_leg, LegOutcome::Known);
        assert!(staging.is_complete());
        assert!(
            fresh
                .instances
                .iter()
                .all(|instance| instance.alias != "production"),
            "no synthetic production instance in the record"
        );
    }

    /// The gate reads this run's fresh record when discovery
    /// produced one, and nothing when it did not: a stale stored
    /// record is never presented as current after a total
    /// discovery failure — the gate fails closed on None instead.
    #[test]
    fn duplicate_default_aliases_merge_into_one_discovery_record() {
        // The default scan yields two entries both aliased
        // `default` (OBS default + Gitea default URLs, dedup by
        // URL only): they merge into one discovery record
        // carrying both legs, the identities merge instead of
        // overwriting, and the gate sees one complete record —
        // not two UNKNOWN-legged records that fail every package
        // closed in the default dual-forge config.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/group",
                "<directory count=\"0\"></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeusiv\"}",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                "[]",
            );
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: Some(Credentials::Basic {
                        username: "scarabeusiv".to_string(),
                        password: "secret".to_string(),
                    }),
                    gitea_credentials: None,
                    obs_error: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://src.opensuse.org".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".to_string(),
                    }),
                    obs_error: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let ReviewerDiscoveryRun {
            identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            scan,
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        // The OBS identity survives the merge: without it the
        // second entry overwrote the first and the map read
        // (None, Some(..)) — the OBS identity lost.
        assert_eq!(
            identities.get("default"),
            Some(&(
                Some("scarabeusiv".to_string()),
                Some("scarabeusiv".to_string())
            ))
        );
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 1);
        let instance = &fresh.instances[0];
        assert_eq!(instance.alias, "default");
        assert_eq!(instance.obs_leg, LegOutcome::Known);
        assert_eq!(instance.gitea_leg, LegOutcome::Known);
        assert!(instance.is_complete());
    }

    /// The geectl HTTP fake for a default dual-forge scan: the OBS
    /// search finds nothing, the Gitea identity read and search
    /// find nothing. The OBS/Gitea legs read Known on it.
    fn geectl_http_empty() -> FakeHttpClient {
        FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/group",
                "<directory count=\"0\"></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeusiv\"}",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                "[]",
            )
    }

    /// A scan with the default OBS and Gitea instances merged under
    /// the `default` alias, as in the production config.
    fn default_dual_scan() -> InstanceScan {
        InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: Some(Credentials::Basic {
                        username: "scarabeusiv".to_string(),
                        password: "secret".to_string(),
                    }),
                    gitea_credentials: None,
                    obs_error: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://src.opensuse.org".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".to_string(),
                    }),
                    obs_error: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        }
    }

    /// Queue `packages` as pending entries, so the discovery scope
    /// covers them: a row is in scope when its target package is
    /// one of these names.
    fn queue_pending(queue: &mut Queue, packages: &[&str]) {
        let dry_run = DryRun::new(false);
        for package in packages {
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
                    &dry_run,
                )
                .unwrap();
        }
    }

    /// The forge HTTP fake for the GitHub/GitLab arms: the identity
    /// reads name `octocat`, the GitHub list carries a direct ask,
    /// a team ask and the identity's own item in `geckonia/freshcrab`
    /// plus an out-of-scope direct ask in `geckonia/geectl`, and
    /// the GitLab list carries a direct reviewer ask, an assignee
    /// ask and the identity's own item in `group/project`.
    fn forge_http_with_rows() -> FakeHttpClient {
        FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                r#"[
                    {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []},
                    {"number": 13, "state": "open", "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": [{"slug": "reviewers"}]},
                    {"number": 14, "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [{"login": "carol"}], "requested_teams": []}
                ]"#,
            )
            .with(
                "https://api.github.com/repos/geckonia/geectl/pulls?state=open&per_page=51",
                r#"[
                    {"number": 21, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
                ]"#,
            )
            .with(
                "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat",
                "{\"state\": \"active\"}",
            )
            .with(
                "https://gitlab.example.com/api/v4/user",
                "{\"username\": \"octocat\"}",
            )
            .with(
                "https://gitlab.example.com/api/v4/merge_requests?state=opened&scope=all&per_page=51",
                r#"[
                    {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [{"username": "octocat"}], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
                    {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [{"username": "octocat"}], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}},
                    {"iid": 9, "project_id": 42, "title": "third", "state": "opened", "author": {"username": "octocat"}, "assignees": [], "reviewers": [{"username": "carol"}], "references": {"short": "!9", "relative": "!9", "full": "group/project!9"}}
                ]"#,
            )
    }

    #[test]
    fn discovery_poll_reads_no_detail() {
        // Reviewer discovery classifies rows off the list alone:
        // the poll it drives must fetch no review or check-run
        // URL, so the enrichment page budget is untouched — and
        // the rows still carry the listing's asks.
        let http = FakeHttpClient::new()
            .with("https://api.github.com/user", r#"{"login": "octocat"}"#)
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=100",
                r#"[
            {"number": 12, "title": "fix the thing", "state": "open", "head": {"sha": "aaa1111"}, "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "carol"}], "requested_teams": [{"slug": "reviewers"}]},
            {"number": 13, "title": "another", "state": "open", "head": {"sha": "bbb2222"}, "user": {"login": "dave"}, "assignees": [], "requested_reviewers": [], "requested_teams": []}
        ]"#,
            );
        let source = GitHubSource::new(
            &http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("tok-secret".to_string()),
        );
        let polled = poll_forge_rows(
            Some(&source),
            PollScope {
                repositories: vec!["geckonia/freshcrab".to_string()],
                limit: None,
                admit_none: false,
            },
        )
        .unwrap();
        assert!(!polled.truncated);
        let rows = polled.rows.expect("poll rows");
        assert_eq!(rows.len(), 2);
        let first = rows
            .iter()
            .find(|row| row.reference.ends_with("#12"))
            .unwrap();
        assert_eq!(first.asked_direct, vec!["carol".to_string()]);
        assert_eq!(first.asked_teams, vec!["reviewers".to_string()]);
        assert!(
            http.bearer_gets()
                .iter()
                .all(|url| !url.contains("/reviews") && !url.contains("/check-runs")),
            "discovery poll spent detail budget: {:?}",
            http.bearer_gets()
        );
    }

    #[test]
    fn github_discovery_source_reads_the_per_host_token() {
        // A second host reads its own variable, never the plain
        // token — the plain token serves the default host only.
        // The host also reads its own repo list: the default list
        // never serves a second host.
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "ghe.example.com".to_string(),
            }],
            github_repos: vec!["geckonia/freshcrab".to_string()],
            github_repos_by_host: [(
                "ghe.example.com".to_string(),
                vec!["geckonia/freshcrab".to_string()],
            )]
            .into_iter()
            .collect(),
            ..Config::default()
        };
        let read = |name: &str| {
            [("GITHUB_TOKEN_GHE_EXAMPLE_COM", "per-host-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(source.is_configured());
        // Only the plain token set: the second host carries no
        // token, so the source builds unconfigured.
        let read = |name: &str| {
            [("GITHUB_TOKEN", "plain-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(!source.is_configured());
    }

    #[test]
    fn github_discovery_source_reads_the_per_host_repo_list() {
        // A second host reads its own suffixed list, never the
        // default list; a host with no list builds unconfigured,
        // even when the default list is set.
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "ghe.example.com".to_string(),
            }],
            github_repos: vec!["geckonia/freshcrab".to_string()],
            github_repos_by_host: [(
                "ghe.example.com".to_string(),
                vec!["geckonia/other".to_string()],
            )]
            .into_iter()
            .collect(),
            ..Config::default()
        };
        let read = |name: &str| {
            [("GITHUB_TOKEN_GHE_EXAMPLE_COM", "per-host-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(source.is_configured());
        assert_eq!(source.repos(), ["geckonia/other"]);
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "ghe.example.com".to_string(),
            }],
            github_repos: vec!["geckonia/freshcrab".to_string()],
            ..Config::default()
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(!source.is_configured());
    }

    #[test]
    fn github_discovery_source_reads_the_plain_token_on_the_default_host() {
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "github".to_string(),
                instance: "github.com".to_string(),
            }],
            github_repos: vec!["geckonia/freshcrab".to_string()],
            ..Config::default()
        };
        let read = |name: &str| {
            [("GITHUB_TOKEN", "plain-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(source.is_configured());
    }

    #[test]
    fn gitlab_discovery_source_reads_the_per_host_token() {
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "gitlab".to_string(),
                instance: "gitlab.example.org".to_string(),
            }],
            ..Config::default()
        };
        let read = |name: &str| {
            [("GITLAB_TOKEN_GITLAB_EXAMPLE_ORG", "per-host-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = gitlab_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(source.is_configured());
        let read = |name: &str| {
            [("GITLAB_TOKEN", "plain-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = gitlab_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(!source.is_configured());
    }

    #[test]
    fn gitlab_discovery_source_reads_the_plain_token_on_the_default_host() {
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![crate::config::ForgeEntry {
                forge: "gitlab".to_string(),
                instance: "gitlab.com".to_string(),
            }],
            ..Config::default()
        };
        let read = |name: &str| {
            [("GITLAB_TOKEN", "plain-token")]
                .iter()
                .find(|(var, _)| *var == name)
                .map(|(_, value)| value.to_string())
        };
        let sources = gitlab_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        let source = &sources[0];
        assert!(source.is_configured());
    }

    #[test]
    fn gitlab_discovery_sources_dedupe_a_host_spelled_twice() {
        // Same host spelled twice (gitlab:GITLAB.EXAMPLE.ORG plus
        // gitlab:gitlab.example.org/): one source, first spelling
        // wins, as for GitHub above.
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![
                crate::config::ForgeEntry {
                    forge: "gitlab".to_string(),
                    instance: "GITLAB.EXAMPLE.ORG".to_string(),
                },
                crate::config::ForgeEntry {
                    forge: "gitlab".to_string(),
                    instance: "gitlab.example.org/".to_string(),
                },
            ],
            ..Config::default()
        };
        let read = |name: &str| match name {
            "GITLAB_TOKEN_GITLAB_EXAMPLE_ORG" => Some("per-host-token".to_string()),
            _ => None,
        };
        let sources = gitlab_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        assert!(sources[0].is_configured());
        assert_eq!(sources[0].host(), "gitlab.example.org");
    }

    #[test]
    fn github_discovery_sources_build_one_source_per_configured_host() {
        // Two `github` forges entries build two sources, each on
        // its own host's token and repo list — the first-entry-only
        // source is gone.
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![
                crate::config::ForgeEntry {
                    forge: "github".to_string(),
                    instance: "github.com".to_string(),
                },
                crate::config::ForgeEntry {
                    forge: "github".to_string(),
                    instance: "ghe.example.com".to_string(),
                },
            ],
            github_repos: vec!["geckonia/freshcrab".to_string()],
            github_repos_by_host: [(
                "ghe.example.com".to_string(),
                vec!["geckonia/other".to_string()],
            )]
            .into_iter()
            .collect(),
            ..Config::default()
        };
        let read = |name: &str| match name {
            "GITHUB_TOKEN" => Some("plain-token".to_string()),
            "GITHUB_TOKEN_GHE_EXAMPLE_COM" => Some("per-host-token".to_string()),
            _ => None,
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 2);
        assert!(sources[0].is_configured());
        assert_eq!(sources[0].host(), "github.com");
        assert_eq!(sources[0].repos(), ["geckonia/freshcrab"]);
        assert!(sources[1].is_configured());
        assert_eq!(sources[1].host(), "ghe.example.com");
        assert_eq!(sources[1].repos(), ["geckonia/other"]);
    }

    #[test]
    fn github_discovery_sources_dedupe_a_host_spelled_twice() {
        // The config layer allows the same host spelled twice
        // (github:GHE.EXAMPLE.COM plus github:ghe.example.com/):
        // discovery polls the host once, first spelling wins, so a
        // doubled entry never spends the shared detail budget twice.
        let http = FakeHttpClient::new();
        let config = Config {
            forges: vec![
                crate::config::ForgeEntry {
                    forge: "github".to_string(),
                    instance: "GHE.EXAMPLE.COM".to_string(),
                },
                crate::config::ForgeEntry {
                    forge: "github".to_string(),
                    instance: "ghe.example.com/".to_string(),
                },
            ],
            github_repos: vec!["geckonia/freshcrab".to_string()],
            github_repos_by_host: [(
                "ghe.example.com".to_string(),
                vec!["geckonia/other".to_string()],
            )]
            .into_iter()
            .collect(),
            ..Config::default()
        };
        let read = |name: &str| match name {
            "GITHUB_TOKEN_GHE_EXAMPLE_COM" => Some("per-host-token".to_string()),
            _ => None,
        };
        let sources = github_discovery_sources_with(&http, &config, &read);
        assert_eq!(sources.len(), 1);
        assert!(sources[0].is_configured());
        assert_eq!(sources[0].host(), "ghe.example.com");
        assert_eq!(sources[0].repos(), ["geckonia/other"]);
    }

    #[test]
    fn discovery_github_hosts_bucket_independently() {
        // Two GitHub hosts, each with its own rows and identity:
        // each host's rows bucket on that host only, the per-host
        // maps carry both legs, and the single fields stay the
        // default host's legs and buckets.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab", "other"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let forge_http = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://ghe.example.com/api/v3/user",
                "{\"login\": \"enterprise-user\"}",
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                r#"[
                    {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []},
                    {"number": 14, "state": "open", "user": {"login": "octocat"}, "assignees": [], "requested_reviewers": [{"login": "carol"}], "requested_teams": []}
                ]"#,
            )
            .with(
                "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
                r#"[
                    {"number": 5, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "enterprise-user"}], "requested_teams": []},
                    {"number": 6, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
                ]"#,
            );
        let github_default = GitHubSource::new(
            &forge_http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let github_enterprise = GitHubSource::new(
            &forge_http,
            "ghe.example.com",
            &["geckonia/other".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github_default, github_enterprise],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 1);
        let instance = &fresh.instances[0];
        assert_eq!(instance.github_leg, LegOutcome::Known);
        assert!(instance.is_complete());
        // The single fields stay the default host's: the direct
        // ask on github.com buckets there, and the enterprise
        // host's rows never land on them.
        assert_eq!(instance.bucket_github.len(), 1);
        assert_eq!(
            instance.bucket_github[0].reference,
            "github:geckonia/freshcrab#12"
        );
        // Each host's leg and buckets land on the per-host maps.
        assert_eq!(
            instance.github_legs.get("github.com"),
            Some(&LegOutcome::Known)
        );
        assert_eq!(
            instance.github_legs.get("ghe.example.com"),
            Some(&LegOutcome::Known)
        );
        assert_eq!(
            instance
                .bucket_github_by_host
                .get("github.com")
                .map(|items| items.len()),
            Some(1)
        );
        assert_eq!(
            instance
                .bucket_github_by_host
                .get("ghe.example.com")
                .map(|items| items
                    .iter()
                    .map(|item| item.reference.clone())
                    .collect::<Vec<_>>()),
            Some(vec!["github:geckonia/other#5".to_string()])
        );
        // The ask to the wrong identity for its host never
        // buckets anywhere: the octocat ask on the enterprise
        // host is not the enterprise identity's.
        assert!(!instance
            .bucket_github_by_host
            .values()
            .flatten()
            .any(|item| item.reference == "github:geckonia/other#6"));
        // The identity's own item drops on its own host.
        assert!(!instance
            .bucket_github_by_host
            .values()
            .flatten()
            .any(|item| item.reference == "github:geckonia/freshcrab#14"));
    }

    #[test]
    fn discovery_secondary_github_poll_failure_fails_the_gate() {
        // A secondary host's poll failure must fail the gate: the
        // primary host's leg stays Known, but the run is
        // incomplete — previously any GitHub failure failed the
        // leg, and per-host discovery must not let a secondary
        // host's outage pass as complete.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab", "other"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let forge_http = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://ghe.example.com/api/v3/user",
                "{\"login\": \"enterprise-user\"}",
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                r#"[
                    {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
                ]"#,
            )
            .with_status(
                "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
                500,
                "server error",
            );
        let github_default = GitHubSource::new(
            &forge_http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let github_enterprise = GitHubSource::new(
            &forge_http,
            "ghe.example.com",
            &["geckonia/other".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github_default, github_enterprise],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        let instance = &fresh.instances[0];
        // The primary host's leg stays Known; the secondary
        // host's leg reads UNKNOWN from the failed poll.
        assert_eq!(instance.github_leg, LegOutcome::Known);
        assert!(
            instance
                .github_legs
                .get("ghe.example.com")
                .is_some_and(|leg| matches!(leg, LegOutcome::Unknown(_))),
            "secondary leg: {:?}",
            instance.github_legs.get("ghe.example.com")
        );
        assert!(!instance.is_complete());
        assert!(
            instance
                .warnings
                .iter()
                .any(|warning| warning.contains("UNKNOWN")),
            "warnings: {:?}",
            instance.warnings
        );
    }

    #[test]
    fn discovery_secondary_github_truncation_fails_the_gate() {
        // A secondary host's truncated poll must fail the gate:
        // the primary host's leg stays Known, but the run is
        // incomplete — the secondary host's list may omit open
        // items, so "nothing pending" cannot be read from it.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab", "other"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let pulls: Vec<String> = (1..=51)
            .map(|number| {
                format!(
                    r#"{{"number": {number}, "state": "open", "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [{{"login": "enterprise-user"}}], "requested_teams": []}}"#
                )
            })
            .collect();
        let forge_http = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://ghe.example.com/api/v3/user",
                "{\"login\": \"enterprise-user\"}",
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                r#"[
                    {"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [{"login": "octocat"}], "requested_teams": []}
                ]"#,
            )
            .with(
                "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
                &format!("[{}]", pulls.join(",")),
            );
        let github_default = GitHubSource::new(
            &forge_http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let github_enterprise = GitHubSource::new(
            &forge_http,
            "ghe.example.com",
            &["geckonia/other".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github_default, github_enterprise],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        let instance = &fresh.instances[0];
        // The primary host's leg stays Known; the secondary
        // host's leg reads Truncated from the capped poll.
        assert_eq!(instance.github_leg, LegOutcome::Known);
        assert_eq!(
            instance.github_legs.get("ghe.example.com"),
            Some(&LegOutcome::Truncated { shown: 50 })
        );
        assert!(!instance.is_complete());
        // The truncation warning names the host it came from:
        // the primary host's poll was fine, so a host-less
        // warning could not say which leg truncated.
        assert!(instance
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("ghe.example.com")));
    }

    #[test]
    fn discovery_detail_budget_spans_github_hosts() {
        // The detail budget is one budget for the deployment, not
        // one per host: the first host's team re-verifications
        // spend from the same counter the second host reads, so
        // the second host's rows go UNKNOWN once the budget is
        // gone instead of each host getting a fresh budget. Two
        // queued packages set the floor budget at 400 lookups
        // (50 rows x 8); the first host spends 201, the second
        // host's 201st check lands past it.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab", "other"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let teams_a: Vec<String> = (0..201)
            .map(|i| format!("{{\"slug\": \"team-a-{i}\"}}"))
            .collect();
        let teams_b: Vec<String> = (0..201)
            .map(|i| format!("{{\"slug\": \"team-b-{i}\"}}"))
            .collect();
        let rows_a = format!(
            r#"[{{"number": 30, "state": "open", "user": {{"login": "alice"}}, "assignees": [], "requested_reviewers": [], "requested_teams": [{}]}}]"#,
            teams_a.join(",")
        );
        let rows_b = format!(
            r#"[{{"number": 31, "state": "open", "user": {{"login": "alice"}}, "assignees": [], "requested_reviewers": [], "requested_teams": [{}]}}]"#,
            teams_b.join(",")
        );
        let mut forge_http = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://ghe.example.com/api/v3/user",
                "{\"login\": \"octocat\"}",
            )
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                &rows_a,
            )
            .with(
                "https://ghe.example.com/api/v3/repos/geckonia/other/pulls?state=open&per_page=51",
                &rows_b,
            );
        for i in 0..201 {
            forge_http = forge_http.with(
                &format!(
                    "https://api.github.com/orgs/geckonia/teams/team-a-{i}/memberships/octocat"
                ),
                "{\"state\": \"pending\"}",
            );
            forge_http = forge_http.with(
                &format!("https://ghe.example.com/api/v3/orgs/geckonia/teams/team-b-{i}/memberships/octocat"),
                "{\"state\": \"pending\"}",
            );
        }
        let github_default = GitHubSource::new(
            &forge_http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let github_enterprise = GitHubSource::new(
            &forge_http,
            "ghe.example.com",
            &["geckonia/other".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github_default, github_enterprise],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        let instance = &fresh.instances[0];
        // Both legs are known — the budget cut hits items, never
        // the legs — but the run is incomplete: the second host's
        // row went UNKNOWN on the shared budget.
        assert_eq!(instance.github_leg, LegOutcome::Known);
        assert_eq!(
            instance.github_legs.get("github.com"),
            Some(&LegOutcome::Known)
        );
        assert_eq!(
            instance.github_legs.get("ghe.example.com"),
            Some(&LegOutcome::Known)
        );
        assert!(!instance.is_complete());
        assert_eq!(instance.unknown_items.len(), 1);
        assert!(instance.unknown_items[0]
            .render()
            .starts_with("github:ghe.example.com:geckonia/other#31: detail budget reached"));
        // The first host's row spent its 201 checks inside the
        // budget and reads no unknown item of its own.
        assert!(!instance.unknown_items.iter().any(|item| {
            item.render()
                .starts_with("github:github.com:geckonia/freshcrab#30")
        }));
    }

    #[test]
    fn listed_unknown_snapshot_predates_the_run_and_github_reclassification_prunes() {
        // The gate's listed set is the list as of BEFORE this run's
        // discovery: a fresh unknown fails once and is exempt from
        // the next run on. And a per-host seen set that never
        // reaches the group's discovery would leave its listed
        // unknowns unprunable: a GitHub row reclassified on a
        // fresh read must leave the list. Run 1's unknown is a
        // stably unverifiable team ask (no slug): a transient read
        // failure never lists, so it could not seed the listing
        // run 2 prunes.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        // Run 1's row asks a team with no slug: stably
        // unverifiable, so the unknown lists. Run 2's row asks
        // the real team and the membership read succeeds, so
        // the row buckets and the listing prunes.
        let rows_run1 = r#"[{"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": [{"slug": ""}]}]"#;
        let rows_run2 = r#"[{"number": 12, "state": "open", "user": {"login": "alice"}, "assignees": [], "requested_reviewers": [], "requested_teams": [{"slug": "reviewers"}]}]"#;
        let key = "default:github:github.com:geckonia/freshcrab#12".to_string();
        // Run 1: the team ask carries no slug, so the row
        // reads UNKNOWN for a stable reason and lists.
        let forge_http_run1 = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                rows_run1,
            );
        let github_run1 = GitHubSource::new(
            &forge_http_run1,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            listed_before,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github_run1],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        assert!(
            !listed_before.contains(&("default".to_string(), key.clone())),
            "the snapshot predates the run: a fresh unknown is not listed yet"
        );
        assert_eq!(fresh.instances[0].unknown_items.len(), 1);
        assert!(fresh.instances[0].unknown_items[0].render().starts_with(
            "github:github.com:geckonia/freshcrab#12: team review carries no team slug: membership cannot be verified"
        ));
        assert_eq!(queue.unknown_items().len(), 1);
        assert_eq!(queue.unknown_items()[0].key, key);
        // Run 2: the membership read succeeds, so the row buckets
        // and the listing prunes.
        let forge_http_run2 = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                rows_run2,
            )
            .with(
                "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat",
                "{\"state\": \"active\"}",
            );
        let github_run2 = GitHubSource::new(
            &forge_http_run2,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            listed_before,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github_run2],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        assert!(
            listed_before.contains(&("default".to_string(), key.clone())),
            "the run-2 snapshot carries the run-1 listing"
        );
        assert!(
            queue.unknown_items().is_empty(),
            "the reclassified row leaves the list"
        );
        let fresh = fresh.expect("fresh discovery record returned");
        assert!(fresh.instances[0].unknown_items.is_empty());
        assert_eq!(fresh.instances[0].bucket_github.len(), 1);
        assert_eq!(
            fresh.instances[0].bucket_github[0].reference,
            "github:geckonia/freshcrab#12"
        );
    }

    #[test]
    fn discovery_gitlab_hosts_bucket_independently() {
        // Two GitLab hosts, each with its own identity: each
        // host's rows bucket on that host only. The default
        // host's leg and buckets stay on the single fields,
        // while the per-host maps carry both legs.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["project"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let forge_http = FakeHttpClient::new()
            .with(
                "https://gitlab.com/api/v4/user",
                "{\"username\": \"alice\"}",
            )
            .with(
                "https://gitlab.example.org/api/v4/user",
                "{\"username\": \"bob\"}",
            )
            .with(
                "https://gitlab.com/api/v4/merge_requests?state=opened&scope=all&per_page=51",
                r#"[
                    {"iid": 7, "project_id": 42, "title": "fix the thing", "state": "opened", "author": {"username": "carol"}, "assignees": [], "reviewers": [{"username": "alice"}], "references": {"short": "!7", "relative": "!7", "full": "group/project!7"}},
                    {"iid": 9, "project_id": 42, "title": "own item", "state": "opened", "author": {"username": "alice"}, "assignees": [], "reviewers": [{"username": "carol"}], "references": {"short": "!9", "relative": "!9", "full": "group/project!9"}}
                ]"#,
            )
            .with(
                "https://gitlab.example.org/api/v4/merge_requests?state=opened&scope=all&per_page=51",
                r#"[
                    {"iid": 8, "project_id": 42, "title": "another", "state": "opened", "author": {"username": "dave"}, "assignees": [{"username": "bob"}], "reviewers": [], "references": {"short": "!8", "relative": "!8", "full": "group/project!8"}}
                ]"#,
            );
        let gitlab_first =
            GitLabSource::new(&forge_http, "gitlab.com", Some("test-token".to_string()));
        let gitlab_second = GitLabSource::new(
            &forge_http,
            "gitlab.example.org",
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[gitlab_first, gitlab_second],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        let instance = &fresh.instances[0];
        assert_eq!(instance.gitlab_leg, LegOutcome::Known);
        assert!(instance.is_complete());
        // The single fields stay the default host's buckets.
        assert_eq!(instance.bucket_gitlab.len(), 1);
        assert_eq!(
            instance.bucket_gitlab[0].reference,
            "gitlab:group/project!7"
        );
        assert_eq!(
            instance.gitlab_legs.get("gitlab.com"),
            Some(&LegOutcome::Known)
        );
        assert_eq!(
            instance.gitlab_legs.get("gitlab.example.org"),
            Some(&LegOutcome::Known)
        );
        assert_eq!(
            instance
                .bucket_gitlab_by_host
                .get("gitlab.com")
                .map(|items| items
                    .iter()
                    .map(|item| item.reference.clone())
                    .collect::<Vec<_>>()),
            Some(vec!["gitlab:group/project!7".to_string()])
        );
        assert_eq!(
            instance
                .bucket_gitlab_by_host
                .get("gitlab.example.org")
                .map(|items| items
                    .iter()
                    .map(|item| item.reference.clone())
                    .collect::<Vec<_>>()),
            Some(vec!["gitlab:group/project!8".to_string()])
        );
    }

    #[test]
    fn github_and_gitlab_arms_run_alongside_obs_and_gitea() {
        // The GitHub/GitLab arms run in the same per-alias record
        // as the OBS/Gitea arms, with per-leg identity from the
        // sources' identity reads (`octocat` on both forges) and
        // the queued packages as their scope.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab", "project"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let forge_http = forge_http_with_rows();
        let github = GitHubSource::new(
            &forge_http,
            "github.com",
            &[
                "geckonia/freshcrab".to_string(),
                "geckonia/geectl".to_string(),
            ],
            Some("test-token".to_string()),
        );
        let gitlab = GitLabSource::new(
            &forge_http,
            "gitlab.example.com",
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github],
            &[gitlab],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        assert_eq!(
            identities.get("default"),
            Some(&(
                Some("scarabeusiv".to_string()),
                Some("scarabeusiv".to_string())
            ))
        );
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 1);
        let instance = &fresh.instances[0];
        assert_eq!(instance.alias, "default");
        assert_eq!(instance.user, "scarabeusiv");
        assert_eq!(instance.obs_leg, LegOutcome::Known);
        assert_eq!(instance.gitea_leg, LegOutcome::Known);
        assert_eq!(instance.github_leg, LegOutcome::Known);
        assert_eq!(instance.gitlab_leg, LegOutcome::Known);
        assert!(instance.is_complete());
        assert!(instance.unknown_items.is_empty());
        assert!(instance.warnings.is_empty());
        assert!(instance.bucket_a.is_empty());
        assert!(instance.bucket_b.is_empty());
        assert!(instance.bucket_c.is_empty());
        // The direct ask and the team ask (re-verified through
        // membership) bucket; the identity's own item drops, and
        // the out-of-scope `geectl` ask drops on scope.
        assert_eq!(instance.bucket_github.len(), 2);
        assert_eq!(
            instance
                .bucket_github
                .iter()
                .map(|item| item.reference.clone())
                .collect::<Vec<_>>(),
            vec![
                "github:geckonia/freshcrab#12".to_string(),
                "github:geckonia/freshcrab#13".to_string(),
            ]
        );
        assert!(instance
            .bucket_github
            .iter()
            .all(|item| item.package == "freshcrab"));
        // The out-of-scope `geectl` repo was never read: the
        // packages scope is hoisted to the poll, so its list was
        // not requested at all — the ask drops before fetch, not
        // in the classifier.
        assert!(!forge_http
            .bearer_gets()
            .iter()
            .any(|url| url.contains("geckonia/geectl")));
        // The direct reviewer ask and the assignee ask bucket;
        // the identity's own item drops.
        assert_eq!(instance.bucket_gitlab.len(), 2);
        assert_eq!(
            instance
                .bucket_gitlab
                .iter()
                .map(|item| item.reference.clone())
                .collect::<Vec<_>>(),
            vec![
                "gitlab:group/project!7".to_string(),
                "gitlab:group/project!8".to_string(),
            ]
        );
        assert!(instance
            .bucket_gitlab
            .iter()
            .all(|item| item.package == "project"));
        // The record is stored with the new legs and buckets.
        let record = queue.reviewer_discovery().expect("discovery record stored");
        assert_eq!(record.instances[0].bucket_github.len(), 2);
        assert_eq!(record.instances[0].bucket_gitlab.len(), 2);
    }

    #[test]
    fn github_leg_without_identity_reads_unknown_and_gitlab_stays_known() {
        // A listed GitHub forge without a token has no identity:
        // its leg reads UNKNOWN, never an empty list — and the run
        // is incomplete, so the gate fails closed on it. A forge
        // with no source at all is not an arm of this deployment:
        // its leg stays at the default Known.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let forge_http = FakeHttpClient::new();
        let github = GitHubSource::new(
            &forge_http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            None,
        );
        let ReviewerDiscoveryRun {
            identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        assert_eq!(
            identities.get("default"),
            Some(&(
                Some("scarabeusiv".to_string()),
                Some("scarabeusiv".to_string())
            ))
        );
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 1);
        let instance = &fresh.instances[0];
        assert_eq!(instance.obs_leg, LegOutcome::Known);
        assert_eq!(instance.gitea_leg, LegOutcome::Known);
        assert!(matches!(instance.github_leg, LegOutcome::Unknown(_)));
        assert_eq!(instance.gitlab_leg, LegOutcome::Known);
        assert!(!instance.is_complete());
        assert!(instance.bucket_github.is_empty());
        assert!(instance.bucket_gitlab.is_empty());
        assert!(instance
            .warnings
            .iter()
            .any(|warning| warning.contains("GitHub")));
    }

    #[test]
    fn github_poll_truncation_reads_truncated_not_known() {
        // More open pull requests than the row cap: the poll
        // truncates, so the leg reads Truncated — never a complete
        // list the poll never saw — and the run is incomplete.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab"]);
        let dry_run = DryRun::new(false);
        let http = geectl_http_empty();
        let pulls: Vec<String> = (1..=51)
            .map(|number| {
                format!(
                    r#"{{"number": {number}, "state": "open", "user": {{"login": "author{number}"}}, "assignees": [], "requested_reviewers": [{{"login": "octocat"}}], "requested_teams": []}}"#
                )
            })
            .collect();
        let forge_http = FakeHttpClient::new()
            .with("https://api.github.com/user", "{\"login\": \"octocat\"}")
            .with(
                "https://api.github.com/repos/geckonia/freshcrab/pulls?state=open&per_page=51",
                &format!("[{}]", pulls.join(",")),
            );
        let github = GitHubSource::new(
            &forge_http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("test-token".to_string()),
        );
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github],
            &[],
            &mut queue,
            &dry_run,
            default_dual_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 1);
        let instance = &fresh.instances[0];
        assert_eq!(instance.github_leg, LegOutcome::Truncated { shown: 50 });
        assert_eq!(instance.gitlab_leg, LegOutcome::Known);
        assert!(!instance.is_complete());
        assert_eq!(instance.bucket_github.len(), 50);
        assert!(instance
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("github.com")));
    }

    #[test]
    fn github_and_gitlab_arms_run_in_every_alias_group() {
        // Instance grouping is by alias: the single-instance
        // GitHub/GitLab arms run in every alias group, so each
        // group's record carries their legs and buckets, while
        // the OBS/Gitea legs stay per-group.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue_pending(&mut queue, &["freshcrab", "project"]);
        let dry_run = DryRun::new(false);
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/request?match=review%5B%40by_user%3D%27scarabeusiv%27%20and%20%40state%3D%27new%27%5D%20and%20state%5B%40name%3D%27new%27%20or%20%40name%3D%27review%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/group",
                "<directory count=\"0\"></directory>",
            )
            .with(
                "https://src.opensuse.org/api/v1/user",
                "{\"login\": \"scarabeusiv\"}",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                "[]",
            )
            .with(
                "https://gitea.example.com/api/v1/user",
                "{\"login\": \"scarabeusiv\"}",
            )
            .with(
                "https://gitea.example.com/api/v1/repos/issues/search?type=pulls&state=open&review_requested=true&page=1&limit=50",
                "[]",
            );
        let forge_http = forge_http_with_rows();
        let github = GitHubSource::new(
            &forge_http,
            "github.com",
            &[
                "geckonia/freshcrab".to_string(),
                "geckonia/geectl".to_string(),
            ],
            Some("test-token".to_string()),
        );
        let gitlab = GitLabSource::new(
            &forge_http,
            "gitlab.example.com",
            Some("test-token".to_string()),
        );
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: Some(Credentials::Basic {
                        username: "scarabeusiv".to_string(),
                        password: "secret".to_string(),
                    }),
                    gitea_credentials: None,
                    obs_error: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://src.opensuse.org".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".to_string(),
                    }),
                    obs_error: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "other".to_string(),
                    alias_configured: false,
                    url: "https://gitea.example.com".to_string(),
                    obs_credentials: None,
                    gitea_credentials: Some(Credentials::Bearer {
                        token: "token".to_string(),
                    }),
                    obs_error: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[github],
            &[gitlab],
            &mut queue,
            &dry_run,
            scan,
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healthy-path discovery save succeeds");
        let fresh = fresh.expect("fresh discovery record returned");
        assert_eq!(fresh.instances.len(), 2);
        for instance in &fresh.instances {
            assert_eq!(instance.github_leg, LegOutcome::Known);
            assert_eq!(instance.gitlab_leg, LegOutcome::Known);
            assert_eq!(instance.bucket_github.len(), 2);
            assert_eq!(instance.bucket_gitlab.len(), 2);
        }
        let default = fresh
            .instances
            .iter()
            .find(|instance| instance.alias == "default")
            .expect("default instance in the record");
        assert_eq!(default.obs_leg, LegOutcome::Known);
        assert_eq!(default.gitea_leg, LegOutcome::Known);
        assert!(default.is_complete());
        let other = fresh
            .instances
            .iter()
            .find(|instance| instance.alias == "other")
            .expect("other instance in the record");
        // The other group has no OBS arm, so its OBS leg reads
        // UNKNOWN and the group is incomplete — while its
        // GitHub/GitLab arms still ran.
        assert!(matches!(other.obs_leg, LegOutcome::Unknown(_)));
        assert_eq!(other.gitea_leg, LegOutcome::Known);
        assert!(!other.is_complete());
    }

    #[test]
    fn discovery_for_gate_uses_only_the_fresh_record() {
        let fresh = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-03T00:00:00Z".to_string(),
            instances: Vec::new(),
        };
        assert_eq!(
            discovery_for_gate(Some(fresh.clone())).unwrap().recorded_at,
            "2026-12-03T00:00:00Z"
        );
        assert!(discovery_for_gate(None).is_none());
    }

    #[test]
    fn coverage_states_record_for_every_covered_entry() {
        let _clock = crate::observer::PinnedToday::pin();
        // The filing date lives in `filed_at`, which no store
        // write touches, so the sweep records states for every
        // entry it covers — including a `done` one — without
        // re-dating its filing. The caller-side status guard that
        // used to skip `done` entries (the SR-cap livelock guard)
        // is deleted with the fix.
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
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        queue
            .add(
                QueueEntry::new(
                    "bar",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        // foo filed its SR yesterday: `done` with an id and an old
        // stamp. bar is still pending.
        queue.mark_filed("foo", "1400001", &dry_run).unwrap();
        queue.save(&dry_run).unwrap();
        drop(queue);
        let yesterday = (now_unix() - 86400).to_string();
        let yesterday_day = yesterday.parse::<u64>().unwrap() / 86_400;
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        for entry in value["entries"].as_array_mut().expect("entries array") {
            if entry["package"] == "foo" {
                entry["updated_at"] = serde_json::Value::String(yesterday.clone());
                entry["filed_at"] = serde_json::Value::String(yesterday.clone());
            }
        }
        std::fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
        let mut queue = Queue::open(&path).unwrap();
        assert_eq!(queue.find("foo").unwrap().status, "done");
        assert_eq!(queue.find("bar").unwrap().status, "pending");
        // Yesterday's filing counts for yesterday, not today.
        assert_eq!(queue.srs_filed_today(), 0);
        assert_eq!(queue.srs_filed_on_day(yesterday_day), 1);
        let coverage = WatchCoverage {
            checked: 2,
            packages: vec![
                PackageCoverage {
                    package: "foo".to_string(),
                    sources: vec![("repology".to_string(), SourceState::Ok)],
                    lost: Vec::new(),
                },
                PackageCoverage {
                    package: "bar".to_string(),
                    sources: vec![("repology".to_string(), SourceState::Ok)],
                    lost: Vec::new(),
                },
            ],
            warnings: Vec::new(),
            failed: Vec::new(),
            verdict: CoverageVerdict::Complete,
            notes: Vec::new(),
        };
        record_coverage_states(&mut queue, &coverage, &dry_run);
        // The done entry records the sweep's states like any other
        // covered entry, and its filing stays filed yesterday: the
        // state write bumps `updated_at` but never `filed_at`.
        assert_eq!(
            queue.find("foo").unwrap().source_states.get("repology"),
            Some(&SourceState::Ok)
        );
        assert_eq!(queue.srs_filed_today(), 0);
        assert_eq!(queue.srs_filed_on_day(yesterday_day), 1);
        // The pending entry records the sweep's states.
        assert_eq!(
            queue.find("bar").unwrap().source_states.get("repology"),
            Some(&SourceState::Ok)
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queued_package_set_covers_factory_and_devel_names() {
        // The discovery scope is the Factory name of every pending
        // entry plus its devel package name: a contributor item
        // for a renamed devel package targets the devel name, so
        // a Factory-only set would drop it. `bar` has no devel
        // project, so it contributes only its Factory name.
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
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        queue
            .add(
                QueueEntry::new(
                    "bar",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Factory/bar/_meta",
                404,
                "not found",
            );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Basic {
                    username: "scarabeusiv".to_string(),
                    password: "secret".to_string(),
                }),
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let QueuedPackageScope {
            names: set,
            unresolved,
            ..
        } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
        assert!(unresolved.is_empty());
        assert_eq!(
            set,
            [
                "bar".to_string(),
                "foo".to_string(),
                "foo-renamed".to_string()
            ]
            .into_iter()
            .collect()
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queued_package_set_covers_in_progress_entries() {
        // An entry stranded in in_progress is reset to pending by
        // the dispatcher after discovery and dispatched in the same
        // run, so its packages must already be in the scope set:
        // a scope built from pending() alone would drop its
        // contributor rows.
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
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        queue.set_status("foo", "in_progress", &dry_run).unwrap();
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
        );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Basic {
                    username: "scarabeusiv".to_string(),
                    password: "secret".to_string(),
                }),
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let QueuedPackageScope {
            names: set,
            unresolved,
            ..
        } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
        assert!(unresolved.is_empty());
        assert_eq!(
            set,
            ["foo".to_string(), "foo-renamed".to_string()]
                .into_iter()
                .collect()
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queued_package_set_keeps_the_set_and_lists_the_failed_package() {
        // A devel lookup that fails (not a 404 — a real error)
        // leaves that package's devel name unknown, so the set
        // keeps the Factory name and lists the package as
        // unresolved: the gate fails only that package closed
        // instead of discarding the whole scope and running
        // unscoped over every queued package.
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
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        let http = FakeHttpClient::new().with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            500,
            "boom",
        );
        let scan = InstanceScan {
            instances: vec![Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: Some(Credentials::Basic {
                    username: "scarabeusiv".to_string(),
                    password: "secret".to_string(),
                }),
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            }],
            unscannable: Vec::new(),
        };
        let QueuedPackageScope {
            names: set,
            unresolved,
            ..
        } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
        assert_eq!(set, ["foo".to_string()].into_iter().collect());
        assert_eq!(unresolved, vec!["foo".to_string()]);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queued_package_set_uses_the_named_alias_shadowing_the_default_url() {
        // Enumeration dedups by URL keeping the named alias, so
        // when a named alias shadows the production URL there is
        // no entry with alias "default" carrying OBS credentials
        // — an alias-only lookup would leave every package
        // unresolved. The match is by production URL, so the
        // shadowing instance resolves the devel name.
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
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
        );
        let scan = InstanceScan {
            instances: vec![
                Instance {
                    alias: "default".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: None,
                    gitea_credentials: None,
                    obs_error: None,
                    gitea_error: None,
                },
                Instance {
                    alias: "api".to_string(),
                    alias_configured: false,
                    url: "https://api.opensuse.org".to_string(),
                    obs_credentials: Some(Credentials::Basic {
                        username: "scarabeusiv".to_string(),
                        password: "secret".to_string(),
                    }),
                    gitea_credentials: None,
                    obs_error: None,
                    gitea_error: None,
                },
            ],
            unscannable: Vec::new(),
        };
        let QueuedPackageScope {
            names: set,
            unresolved,
            ..
        } = queued_package_set(&http, &queue, &scan, geectl::obs::OBS_API_BASE);
        assert!(unresolved.is_empty());
        assert_eq!(
            set,
            ["foo".to_string(), "foo-renamed".to_string()]
                .into_iter()
                .collect()
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reviewer_discovery_save_failure_is_reported() {
        // A failed discovery save leaves the fresh record in
        // memory only: the flag rides the return to the cycle-end
        // save, so the flush shortcut cannot drop it on the next
        // cycle's reload. Break the save by turning the queue
        // path into a directory, as the daemon rescue tests do.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let dry_run = DryRun::new(false);
        queue.save(&dry_run).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        let http = FakeHttpClient::new();
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(save_failed, "failed discovery save is reported");
        assert!(
            fresh.is_some(),
            "fresh record returned despite the failed save"
        );
        assert!(
            queue.reviewer_discovery().is_some(),
            "fresh record stays in memory after the failed save"
        );
        // The path heals: the next run saves cleanly and the
        // reload keeps the record — the rescue save the flag
        // forces lands the mutation instead of dropping it.
        std::fs::remove_dir(&path).unwrap();
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh: _fresh,
            save_failed,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &[],
        );
        assert!(!save_failed, "healed-path discovery save succeeds");
        queue.load().unwrap();
        assert!(
            queue.reviewer_discovery().is_some(),
            "rescue save lands the record for the next cycle"
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reviewer_discovery_record_carries_the_review_queues_unresolved_devel_names() {
        // The review queue resolves the same devel names against
        // the same filing instance for admission: a package it
        // could not resolve is unresolved for the gate even when
        // this path's own read succeeded, so the record carries
        // the union of both paths' unresolved names. The scan
        // here carries no OBS credentials, so this path leaves
        // `foo` unresolved too — the union is both names, sorted.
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
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run,
            )
            .unwrap();
        queue.save(&dry_run).unwrap();
        let http = FakeHttpClient::new();
        let ReviewerDiscoveryRun {
            identities: _identities,
            fresh,
            save_failed: _save_failed,
            listed_before: _listed_before,
            ..
        } = run_reviewer_discovery_with(
            &http,
            &[],
            &[],
            &mut queue,
            &dry_run,
            unscannable_scan(),
            geectl::obs::OBS_API_BASE,
            &["bar".to_string()],
        );
        let record = fresh.expect("a fresh record is returned");
        assert_eq!(
            record.unresolved_devel_packages,
            vec!["bar".to_string(), "foo".to_string()]
        );
        assert_eq!(
            queue
                .reviewer_discovery()
                .expect("the record is stored")
                .unresolved_devel_packages,
            vec!["bar".to_string(), "foo".to_string()]
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use crate::discovery::{dispatch_gate, GateKind};
    use crate::http::FakeHttpClient;
    use crate::queue::UpdateKind;
    use crate::review_queue::{ReviewBinding, ReviewRecord};
    use crate::target::Target;
    use crate::waits::{judge_build, BuildWaitVerdict};
    use geectl::auth::Credentials;
    use std::collections::BTreeSet;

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
            "{}/freshcrab-test-pipeline-gate-{}-{:?}-{n}-{nanos}.json",
            crate::test_support::test_tmp_root().display(),
            std::process::id(),
            std::thread::current().id()
        )
    }

    #[test]
    fn fold_submitter_report_counts_filings_in_the_stdout_json() {
        // The dispatcher files nothing anymore: the stdout JSON
        // must carry the submitter's filings, not filed: 0 with
        // the start-of-run cap remaining.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 2,
            filed: 0,
            planned: 1,
            skipped: 1,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 1,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 2,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "pending-filing".to_string(),
                    reason: "submit request ready to file".to_string(),
                    sr_id: None,
                    forward: false,
                },
                crate::dispatcher::DispatchEntryOutcome {
                    package: "bar".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "pending-filing".to_string(),
                    reason: "submit request ready to file".to_string(),
                    sr_id: None,
                    forward: false,
                },
            ],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 1,
            direct_held: 0,
            forwards_evaluated: 1,
            forwards_filed: 1,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::from([("obs/default".to_string(), 1)]),
            outcomes: vec![
                crate::submitter::SubmitterEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "filed".to_string(),
                    reason: "1400001".to_string(),
                    sr_id: Some("1400001".to_string()),
                    forward: false,
                },
                crate::submitter::SubmitterEntryOutcome {
                    package: "bar".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "escalated".to_string(),
                    reason: "submit request already open for bar".to_string(),
                    sr_id: None,
                    forward: false,
                },
                crate::submitter::SubmitterEntryOutcome {
                    package: "baz".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "filed".to_string(),
                    reason: "1400002".to_string(),
                    sr_id: Some("1400002".to_string()),
                    forward: true,
                },
            ],
            direct_waiting_nits: 0,
            escalated: 1,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        assert_eq!(report.dispatched, 2);
        assert_eq!(report.filed, 2);
        assert_eq!(report.planned, 1);
        assert_eq!(report.skipped, 2);
        // The per-forge map follows the totals through the fold.
        assert_eq!(
            report
                .dispatch_by_forge
                .values()
                .map(|c| c.skipped)
                .sum::<usize>(),
            2
        );
        assert_eq!(
            report
                .dispatch_by_forge
                .values()
                .map(|c| c.dispatched)
                .sum::<usize>(),
            2
        );
        assert_eq!(report.escalated, 1);
        // The fold carries the stuck count through: a parked entry
        // is neither filed nor escalated, so the fold must not
        // drop it or count it twice.
        assert_eq!(report.stuck, 1);
        assert_eq!(report.cap_remaining, Some(7));
        // A direct filing replaces the dispatcher's pending-filing
        // outcome for the same package; a forward filing appends.
        assert_eq!(report.outcomes.len(), 3);
        let foo = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo")
            .expect("foo outcome");
        assert_eq!(foo.outcome, "filed");
        assert_eq!(foo.sr_id.as_deref(), Some("1400001"));
        let bar = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "bar")
            .expect("bar outcome");
        assert_eq!(bar.outcome, "escalated");
        let baz = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "baz")
            .expect("baz outcome");
        assert_eq!(baz.outcome, "filed");
        assert_eq!(baz.sr_id.as_deref(), Some("1400002"));
        assert!(
            baz.forward,
            "the forward filing keeps its marker through the fold"
        );
        let json = serde_json::to_string(&report).expect("serialize");
        assert!(json.contains("\"filed\":2"), "{json}");
        assert!(json.contains("\"cap_remaining\":7"), "{json}");
        assert!(json.contains("\"sr_id\":\"1400001\""), "{json}");
    }

    #[test]
    fn fold_submitter_report_replaces_only_the_same_leg_row() {
        // One package with a dispatcher row on two legs: the
        // submitter's filing for one leg must replace that leg's
        // row and take back that leg's count — matching by package
        // only replaces the first row and takes back the wrong
        // leg's skipped count, so the per-forge map attributes
        // the remaining skip to the filed leg.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 2,
            filed: 0,
            planned: 0,
            skipped: 2,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([
                (
                    "obs/instance-a".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 1,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
                (
                    "obs/instance-b".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 1,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
            ]),
            outcomes: vec![
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "instance-a".to_string(),
                    outcome: "skipped".to_string(),
                    reason: "cap stop".to_string(),
                    sr_id: None,
                    forward: false,
                },
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "instance-b".to_string(),
                    outcome: "skipped".to_string(),
                    reason: "cap stop".to_string(),
                    sr_id: None,
                    forward: false,
                },
            ],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-b".to_string(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        assert_eq!(report.skipped, 1);
        assert_eq!(report.filed, 1);
        // The instance-a skip survives: its row and its count.
        let a = report
            .outcomes
            .iter()
            .find(|outcome| outcome.instance == "instance-a")
            .expect("instance-a outcome");
        assert_eq!(a.outcome, "skipped");
        assert_eq!(
            report
                .dispatch_by_forge
                .get("obs/instance-a")
                .expect("obs/instance-a counts")
                .skipped,
            1
        );
        assert_eq!(
            report
                .dispatch_by_forge
                .get("obs/instance-b")
                .expect("obs/instance-b counts")
                .skipped,
            0
        );
        let b = report
            .outcomes
            .iter()
            .find(|outcome| outcome.instance == "instance-b")
            .expect("instance-b outcome");
        assert_eq!(b.outcome, "filed");
        assert_eq!(b.sr_id.as_deref(), Some("1400001"));
    }

    #[test]
    fn fold_submitter_report_fallback_never_takes_another_legs_count() {
        // One package with a dispatcher row on two legs: the
        // submitter's filing for a third leg matches neither row,
        // so the package-only fallback must not take back the
        // first row's count — the outcome appends instead, and
        // both legs keep their rows and their counts.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 2,
            filed: 0,
            planned: 0,
            skipped: 2,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([
                (
                    "obs/instance-a".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 1,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
                (
                    "obs/instance-b".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 1,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
            ]),
            outcomes: vec![
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "instance-a".to_string(),
                    outcome: "skipped".to_string(),
                    reason: "cap stop".to_string(),
                    sr_id: None,
                    forward: false,
                },
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "instance-b".to_string(),
                    outcome: "skipped".to_string(),
                    reason: "cap stop".to_string(),
                    sr_id: None,
                    forward: false,
                },
            ],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-c".to_string(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        // Both dispatcher skips survive: their rows and counts.
        assert_eq!(report.skipped, 2);
        assert_eq!(report.filed, 1);
        assert_eq!(report.outcomes.len(), 3);
        assert_eq!(
            report
                .dispatch_by_forge
                .get("obs/instance-a")
                .expect("obs/instance-a counts")
                .skipped,
            1
        );
        assert_eq!(
            report
                .dispatch_by_forge
                .get("obs/instance-b")
                .expect("obs/instance-b counts")
                .skipped,
            1
        );
        let filed = report
            .outcomes
            .iter()
            .find(|outcome| outcome.outcome == "filed")
            .expect("filed outcome");
        assert_eq!(filed.instance, "instance-c");
        assert_eq!(filed.sr_id.as_deref(), Some("1400001"));
    }

    #[test]
    fn fold_submitter_report_legless_outcome_supersedes_the_packages_only_row() {
        // One package with a single dispatcher row: a legless
        // outcome still supersedes that row — it carries no leg
        // key, so there is no other leg it could belong to.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 1,
            filed: 0,
            planned: 0,
            skipped: 1,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/instance-a".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: String::new(),
                instance: String::new(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        assert_eq!(report.skipped, 0);
        assert_eq!(report.filed, 1);
        assert_eq!(report.outcomes.len(), 1);
        let filed = &report.outcomes[0];
        assert_eq!(filed.outcome, "filed");
        assert_eq!(filed.sr_id.as_deref(), Some("1400001"));
        // The leg's dispatched count stays: the entry was handed
        // to the worker, only its skip was taken back.
        let counts = report
            .dispatch_by_forge
            .get("obs/instance-a")
            .expect("obs/instance-a counts");
        assert_eq!(counts.skipped, 0);
        assert_eq!(counts.dispatched, 1);
    }

    #[test]
    fn fold_submitter_report_legged_outcome_with_one_row_appends() {
        // One package with a single dispatcher row: the
        // submitter's filing for another leg must not supersede
        // that row — the row is a real event on another leg, so
        // the outcome appends and both rows keep their counts.
        // A second same-package filing would otherwise take back
        // the filed count and undercount two filings to one row.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 1,
            filed: 0,
            planned: 0,
            skipped: 1,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/instance-a".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-b".to_string(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        // The instance-a skip survives: its row and its count.
        assert_eq!(report.skipped, 1);
        assert_eq!(report.filed, 1);
        assert_eq!(report.outcomes.len(), 2);
        let skipped = report
            .outcomes
            .iter()
            .find(|outcome| outcome.instance == "instance-a")
            .expect("instance-a outcome");
        assert_eq!(skipped.outcome, "skipped");
        assert_eq!(
            report
                .dispatch_by_forge
                .get("obs/instance-a")
                .expect("obs/instance-a counts")
                .skipped,
            1
        );
        let filed = report
            .outcomes
            .iter()
            .find(|outcome| outcome.instance == "instance-b")
            .expect("instance-b outcome");
        assert_eq!(filed.outcome, "filed");
        assert_eq!(filed.sr_id.as_deref(), Some("1400001"));
        // A second same-package filing for a third leg appends
        // too: two filings count as two, and the instance-a skip
        // survives both folds instead of being taken back twice.
        let second = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-c".to_string(),
                outcome: "filed".to_string(),
                reason: "1400002".to_string(),
                sr_id: Some("1400002".to_string()),
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &second, Some(7));
        assert_eq!(report.skipped, 1);
        assert_eq!(report.filed, 2);
        assert_eq!(report.outcomes.len(), 3);
        let skipped = report
            .outcomes
            .iter()
            .find(|outcome| outcome.instance == "instance-a")
            .expect("instance-a outcome");
        assert_eq!(skipped.outcome, "skipped");
        let second_filed = report
            .outcomes
            .iter()
            .find(|outcome| outcome.instance == "instance-c")
            .expect("instance-c outcome");
        assert_eq!(second_filed.outcome, "filed");
        assert_eq!(second_filed.sr_id.as_deref(), Some("1400002"));
    }

    #[test]
    fn fold_submitter_report_legless_outcome_with_two_rows_appends() {
        // An outcome that carries no leg key still supersedes the
        // dispatcher's row for its package when that row is the
        // only one — with rows on two legs the outcome appends
        // instead of guessing which row it supersedes.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 2,
            filed: 0,
            planned: 0,
            skipped: 2,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([
                (
                    "obs/instance-a".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 1,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
                (
                    "obs/instance-b".to_string(),
                    crate::dispatcher::ForgeDispatchCounts {
                        dispatched: 1,
                        skipped: 1,
                        cap_stopped: 0,
                    },
                ),
            ]),
            outcomes: vec![
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "instance-a".to_string(),
                    outcome: "skipped".to_string(),
                    reason: "cap stop".to_string(),
                    sr_id: None,
                    forward: false,
                },
                crate::dispatcher::DispatchEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "instance-b".to_string(),
                    outcome: "skipped".to_string(),
                    reason: "cap stop".to_string(),
                    sr_id: None,
                    forward: false,
                },
            ],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: String::new(),
                instance: String::new(),
                outcome: "filed".to_string(),
                reason: "1400001".to_string(),
                sr_id: Some("1400001".to_string()),
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        // Both dispatcher skips survive: the legless outcome
        // guesses no row.
        assert_eq!(report.skipped, 2);
        assert_eq!(report.filed, 1);
        assert_eq!(report.outcomes.len(), 3);
    }

    #[test]
    fn fold_submitter_report_prunes_a_zero_count_per_forge_entry() {
        // A superseded skip takes its count back with its row: when
        // that was the leg's only count, the per-forge entry goes
        // away instead of lingering as `dispatched 0 skipped 0` —
        // a zero entry would render counts where both the log line
        // and the status view have a none branch for an empty map.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 1,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/instance-a".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 0,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "skipped".to_string(),
                reason: "cap stop".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 1,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "instance-a".to_string(),
                outcome: "held".to_string(),
                reason: "testing".to_string(),
                sr_id: None,
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        assert_eq!(report.skipped, 0);
        assert_eq!(report.held, 1);
        assert!(
            !report.dispatch_by_forge.contains_key("obs/instance-a"),
            "zero-count entry lingers: {:?}",
            report.dispatch_by_forge
        );
        // The map sums still equal the totals: nothing counted
        // twice, nothing lost with the pruned entry.
        assert_eq!(
            report
                .dispatch_by_forge
                .values()
                .map(|counts| counts.skipped)
                .sum::<usize>(),
            report.skipped
        );
    }

    #[test]
    fn fold_submitter_report_counts_held_filings() {
        // A held filing replaces the dispatcher's pending-filing
        // outcome for the same package and counts once, in held.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 1,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 0,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "pending-filing".to_string(),
                reason: "submit request ready to file".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 1,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "held".to_string(),
                reason: "testing mode: filing held for human review".to_string(),
                sr_id: None,
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(10));
        assert_eq!(report.held, 1);
        assert_eq!(report.filed, 0);
        assert_eq!(report.cap_remaining, Some(10));
        assert_eq!(report.outcomes.len(), 1);
        let foo = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo")
            .expect("foo outcome");
        assert_eq!(foo.outcome, "held");
        assert_eq!(foo.sr_id, None);
    }

    #[test]
    fn fold_submitter_report_counts_waiting_nits_as_stuck() {
        // A GO-with-nits filing parked for the fix loop
        // replaces the dispatcher's pending-filing outcome for the
        // same package and counts once, in stuck.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 1,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 0,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "pending-filing".to_string(),
                reason: "submit request ready to file".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "stuck".to_string(),
                reason: "OCR GO carries 1 nit for foo".to_string(),
                sr_id: None,
                forward: false,
            }],
            direct_waiting_nits: 1,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(10));
        assert_eq!(report.stuck, 1);
        assert_eq!(report.filed, 0);
        assert_eq!(report.cap_remaining, Some(10));
        assert_eq!(report.outcomes.len(), 1);
        let foo = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo")
            .expect("foo outcome");
        assert_eq!(foo.outcome, "stuck");
        assert_eq!(foo.sr_id, None);
    }

    #[test]
    fn fold_submitter_report_counts_held_forwards() {
        // A held forward is appended as a forward row (never
        // replacing a dispatch row for the package) and counts in
        // held alongside the held direct filings.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 1,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 0,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "pending-filing".to_string(),
                reason: "submit request ready to file".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 1,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "bar".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "held".to_string(),
                reason: "testing mode: forward held for human review".to_string(),
                sr_id: None,
                forward: true,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(10));
        assert_eq!(report.held, 1);
        assert_eq!(report.outcomes.len(), 2);
        let bar = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "bar")
            .expect("bar outcome");
        assert_eq!(bar.outcome, "held");
        assert!(
            bar.forward,
            "the held forward keeps its marker through the fold"
        );
        // The direct row is untouched: a forward never replaces it.
        let foo = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo")
            .expect("foo outcome");
        assert_eq!(foo.outcome, "pending-filing");
        assert!(!foo.forward);
    }

    #[test]
    fn fold_submitter_report_counts_a_cap_skip_then_hold_once() {
        // A package the dispatcher cap-skipped and the submitter
        // then held (a stale pending filing on a testing-marked
        // entry) counts once, in held: the held row supersedes the
        // skipped row, so the skipped count goes back too.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 1,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(0),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 0,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "skipped".to_string(),
                reason: "daily SR cap reached".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 1,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "held".to_string(),
                reason: "testing mode: filing held for human review".to_string(),
                sr_id: None,
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(0));
        assert_eq!(report.skipped, 0);
        // The superseded skipped row's count leaves the map with it.
        assert_eq!(
            report
                .dispatch_by_forge
                .values()
                .map(|c| c.skipped)
                .sum::<usize>(),
            0
        );
        assert_eq!(report.held, 1);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "held");
    }

    #[test]
    fn dispatch_report_stdout_json_carries_a_failed_save() {
        // A failed discovery or delta-watch save rides the
        // stdout JSON: the one-shot path fails the run on it, so
        // the flag must be in the printed report.
        let report = crate::dispatcher::DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: true,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(0),
            dispatch_by_forge: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
        };
        let json = serde_json::to_string(&report).expect("serialize");
        assert!(json.contains("\"save_failed\":true"), "{json}");
    }

    #[test]
    fn fold_submitter_report_counts_a_backoff_skip_once() {
        // The dispatcher skips a backoff entry pre-worker and the
        // submitter skips its pending filing again: one event, one
        // row — the folded skipped count must be 1, not 2.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 1,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 0,
                    skipped: 1,
                    cap_stopped: 0,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "skipped".to_string(),
                reason: "retry backoff until 1799999999".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 1,
            direct_held: 0,
            forwards_evaluated: 0,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::from([("obs/default".to_string(), 1)]),
            outcomes: vec![crate::submitter::SubmitterEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "skipped".to_string(),
                reason: "retry backoff until 1799999999".to_string(),
                sr_id: None,
                forward: false,
            }],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(10));
        assert_eq!(report.skipped, 1);
        // One event, one row, one per-forge count.
        assert_eq!(
            report
                .dispatch_by_forge
                .values()
                .map(|c| c.skipped)
                .sum::<usize>(),
            1
        );
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].outcome, "skipped");
    }

    #[test]
    fn fold_submitter_report_splits_cap_stops_out_of_skipped() {
        // Cap stops are counted apart from `skipped` in the totals:
        // a `jq` consumer of the stdout JSON must see cap
        // exhaustion, not a skip. Both stages record the direct cap
        // stop as a `cap-stopped` row now, and the fold counts it
        // once via the take-back.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 1,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 1,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(0),
            dispatch_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                crate::dispatcher::ForgeDispatchCounts {
                    dispatched: 1,
                    skipped: 0,
                    cap_stopped: 1,
                },
            )]),
            outcomes: vec![crate::dispatcher::DispatchEntryOutcome {
                package: "foo".to_string(),
                forge: "obs".to_string(),
                instance: "default".to_string(),
                outcome: "cap-stopped".to_string(),
                reason: "daily SR cap reached".to_string(),
                sr_id: None,
                forward: false,
            }],
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 0,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 2,
            forwards_filed: 0,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 1,
            cap_stopped_by_forge: std::collections::BTreeMap::from([(
                "obs/default".to_string(),
                3,
            )]),
            forwards_cap_stopped: 2,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![
                crate::submitter::SubmitterEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "cap-stopped".to_string(),
                    reason: "daily SR cap reached".to_string(),
                    sr_id: None,
                    forward: false,
                },
                crate::submitter::SubmitterEntryOutcome {
                    package: "bar".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "cap-stopped".to_string(),
                    reason: "daily SR cap reached".to_string(),
                    sr_id: None,
                    forward: true,
                },
                crate::submitter::SubmitterEntryOutcome {
                    package: "baz".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "cap-stopped".to_string(),
                    reason: "daily SR cap reached".to_string(),
                    sr_id: None,
                    forward: true,
                },
            ],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(0));
        // The direct cap stop is the same event both stages
        // recorded, so it counts once; the two forward cap stops
        // count apart from skipped. Nothing is a skip anymore.
        assert_eq!(report.skipped, 0);
        assert_eq!(report.cap_stopped, 3);
        assert_eq!(report.cap_remaining, Some(0));
        assert_eq!(report.outcomes.len(), 3);
        assert_eq!(
            report
                .dispatch_by_forge
                .get("obs/default")
                .expect("obs/default counts")
                .cap_stopped,
            3,
            "per-forge cap-stopped sum must equal the cap-stopped total"
        );
        let json = serde_json::to_string(&report).expect("serialize");
        assert!(json.contains("\"cap_stopped\":3"), "{json}");
        assert!(json.contains("\"skipped\":0"), "{json}");
    }

    #[test]
    fn fold_submitter_report_keeps_a_forward_row_beside_a_direct_row() {
        // A package with both a direct filing and a forward filing,
        // the forward listed first: the direct outcome must replace
        // the dispatcher's row for the package (none here — the
        // pending filing survived from an earlier run), never the
        // forward row, or the forward marker is dropped with it.
        // The fold upholds "forward appended, never replacing"
        // whatever order the submitter listed the outcomes in.
        let mut report = crate::dispatcher::DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: Some(10),
            dispatch_by_forge: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
        };
        let submitter = crate::submitter::SubmitterReport {
            direct_filed: 1,
            direct_planned: 0,
            direct_skipped: 0,
            direct_held: 0,
            forwards_evaluated: 1,
            forwards_filed: 1,
            forwards_planned: 0,
            forwards_skipped: 0,
            direct_cap_stopped: 0,
            cap_stopped_by_forge: std::collections::BTreeMap::new(),
            forwards_cap_stopped: 0,
            forwards_held: 0,
            skipped_by_forge: std::collections::BTreeMap::new(),
            outcomes: vec![
                crate::submitter::SubmitterEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "filed".to_string(),
                    reason: "1400002".to_string(),
                    sr_id: Some("1400002".to_string()),
                    forward: true,
                },
                crate::submitter::SubmitterEntryOutcome {
                    package: "foo".to_string(),
                    forge: "obs".to_string(),
                    instance: "default".to_string(),
                    outcome: "filed".to_string(),
                    reason: "1400001".to_string(),
                    sr_id: Some("1400001".to_string()),
                    forward: false,
                },
            ],
            direct_waiting_nits: 0,
            escalated: 0,
        };
        fold_submitter_report(&mut report, &submitter, Some(7));
        assert_eq!(report.filed, 2);
        assert_eq!(report.outcomes.len(), 2);
        let direct = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo" && !outcome.forward)
            .expect("direct row");
        assert_eq!(direct.outcome, "filed");
        assert_eq!(direct.sr_id.as_deref(), Some("1400001"));
        let forward = report
            .outcomes
            .iter()
            .find(|outcome| outcome.package == "foo" && outcome.forward)
            .expect("forward row keeps its marker through the fold");
        assert_eq!(forward.outcome, "filed");
        assert_eq!(forward.sr_id.as_deref(), Some("1400002"));
    }

    /// An OBS client over canned reads for package `foo`: devel
    /// `devel:foo/foo` at Version 1.0, a scmsync devel project,
    /// and no reviewer role.
    fn gate_obs() -> &'static geectl::obs::ObsClient<'static> {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(crate::test_support::test_obs_client(http)))
    }

    /// An OBS client over canned reads for Factory package `foo`
    /// whose package has no devel project: the `_meta` carries no
    /// `<devel>` element, so the devel lookup reads `Ok(None)`.
    fn no_devel_gate_obs() -> &'static geectl::obs::ObsClient<'static> {
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title></package>",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(crate::test_support::test_obs_client(http)))
    }

    /// An OBS client whose devel lookup fails: the `_meta` read
    /// answers 500, so the devel lookup reads `Err`.
    fn broken_gate_obs() -> &'static geectl::obs::ObsClient<'static> {
        let http = FakeHttpClient::new().with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
            500,
            "boom",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(crate::test_support::test_obs_client(http)))
    }

    /// An HTTP client whose `_meta` read fails with a transient
    /// error for the first `failures` calls, then answers the
    /// canned devel meta: the devel retry's test double.
    struct FlakyMetaHttp {
        calls: std::sync::Mutex<usize>,
        failures: usize,
    }

    impl geectl::http::HttpClient for FlakyMetaHttp {
        fn get(&self, _url: &str) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn get_with(
            &self,
            _url: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            let mut calls = self.calls.lock().unwrap();
            *calls += 1;
            if *calls <= self.failures {
                return Err(GeectlError::new(ErrorKind::NetworkError, "flaky 500"));
            }
            Ok("<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:foo\" package=\"foo\"/></package>".to_string())
        }

        // The write methods are never called by the devel read
        // path; they fail like `get` so a misuse reads as a
        // network error, never a silent success.
        fn post(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn post_json(&self, _url: &str, _body: &str) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn post_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn put_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn patch_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn post_text(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn put(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn put_file(
            &self,
            _url: &str,
            _path: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn delete(
            &self,
            _url: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }

        fn delete_json_with(
            &self,
            _url: &str,
            _body: &str,
            _credentials: &geectl::auth::Credentials,
        ) -> Result<String, GeectlError> {
            Err(GeectlError::new(ErrorKind::NetworkError, "flaky"))
        }
    }

    #[test]
    fn devel_lookup_retries_a_transient_failure() {
        // The first `_meta` read fails with a transient error;
        // the retry succeeds and the devel pair resolves.
        let http = FlakyMetaHttp {
            calls: std::sync::Mutex::new(0),
            failures: 1,
        };
        let http: &'static FlakyMetaHttp = Box::leak(Box::new(http));
        let obs = crate::test_support::test_obs_client(http);
        let found =
            devel_project_with_retry_with_sleeper(&obs, "openSUSE:Factory", "foo", &mut |_| {})
                .unwrap();
        assert_eq!(
            found,
            Some(geectl::obs::DevelRecord {
                project: "devel:foo".to_string(),
                package: "foo".to_string(),
                source: geectl::obs::DevelSource::ObsMeta,
            })
        );
        assert_eq!(*http.calls.lock().unwrap(), 2);
    }

    #[test]
    fn devel_lookup_gives_up_after_three_transient_failures() {
        // Three transient failures exhaust the retries: the
        // lookup errors and the caller falls back to unscoped
        // discovery, instead of retrying forever. The sleeper is a
        // no-op: the three failures are real, only the 100/200 ms
        // backoffs are skipped.
        let http = FlakyMetaHttp {
            calls: std::sync::Mutex::new(0),
            failures: 3,
        };
        let http: &'static FlakyMetaHttp = Box::leak(Box::new(http));
        let obs = crate::test_support::test_obs_client(http);
        assert!(devel_project_with_retry_with_sleeper(
            &obs,
            "openSUSE:Factory",
            "foo",
            &mut |_| {}
        )
        .is_err());
        assert_eq!(*http.calls.lock().unwrap(), 3);
    }

    fn discovery_record(bucket_c: Vec<ReviewerDiscoveryBucketItem>) -> ReviewerDiscoveryRecord {
        discovery_record_buckets(Vec::new(), Vec::new(), bucket_c, Vec::new(), Vec::new())
    }

    fn discovery_record_buckets(
        bucket_a: Vec<ReviewerDiscoveryBucketItem>,
        bucket_b: Vec<ReviewerDiscoveryBucketItem>,
        bucket_c: Vec<ReviewerDiscoveryBucketItem>,
        bucket_github: Vec<ReviewerDiscoveryBucketItem>,
        bucket_gitlab: Vec<ReviewerDiscoveryBucketItem>,
    ) -> ReviewerDiscoveryRecord {
        ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                bucket_a,
                bucket_b,
                bucket_c,
                bucket_github,
                bucket_gitlab,
                ..Default::default()
            }],
        }
    }

    fn discovery_record_buckets_by_host(
        bucket_github_by_host: std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
        bucket_gitlab_by_host: std::collections::BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
    ) -> ReviewerDiscoveryRecord {
        ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                bucket_github_by_host,
                bucket_gitlab_by_host,
                ..Default::default()
            }],
        }
    }

    /// A credentialed OBS client over the `gate_obs` canned reads
    /// plus canned raw-request reads: `show_request` refuses
    /// unauthenticated calls before any request, so the record
    /// reads need Basic credentials. Each `(id, xml)` pair cans
    /// `GET /request/{id}?withhistory=1`.
    fn gate_obs_with_requests(
        requests: &[(&str, &str)],
    ) -> &'static geectl::obs::ObsClient<'static> {
        let mut http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            );
        for (id, xml) in requests {
            http = http.with(
                &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
                xml,
            );
        }
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(
            geectl::obs::ObsClient::with_credentials(
                http,
                Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "test".to_string(),
                },
            )
            .unwrap(),
        ))
    }

    /// A credentialed OBS client over the renamed-devel canned
    /// reads (Factory `foo` → devel `devel:foo/foo-renamed` at
    /// Version 1.0, scmsync devel project) plus canned raw-request
    /// reads, as [`gate_obs_with_requests`].
    fn renamed_gate_obs_full(
        requests: &[(&str, &str)],
    ) -> &'static geectl::obs::ObsClient<'static> {
        let mut http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo-renamed/foo-renamed.spec",
                "Name: foo-renamed\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo-renamed/foo-renamed.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo-renamed/_meta",
                "<package name=\"foo-renamed\" project=\"devel:foo\"><title>foo-renamed</title></package>",
            );
        for (id, xml) in requests {
            http = http.with(
                &format!("https://api.opensuse.org/request/{id}?withhistory=1"),
                xml,
            );
        }
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(
            geectl::obs::ObsClient::with_credentials(
                http,
                Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "test".to_string(),
                },
            )
            .unwrap(),
        ))
    }

    /// A raw single-submit OBS request, as `obs_request` returns
    /// it: one submit action from `source` to `target`.
    fn single_submit_request(id: u64, creator: &str, source: &str, target: &str) -> String {
        format!(
            "<request id=\"{id}\" creator=\"{creator}\"><action type=\"submit\"><source package=\"foo\" project=\"{source}\" /><target package=\"foo\" project=\"{target}\" /></action><state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"{creator}\" /></request>"
        )
    }

    /// A raw OBS request with a submit action plus a second
    /// (delete) action: not a clean update in flight.
    fn multi_action_request() -> String {
        "<request id=\"125\" creator=\"alice\"><action type=\"submit\"><source package=\"foo\" project=\"home:alice\" /><target package=\"foo\" project=\"devel:foo\" /></action><action type=\"delete\"><target project=\"deleteme\" /></action><state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>"
            .to_string()
    }

    fn obs_record(reference: &str, instance: &str, author: &str, target: &str) -> ReviewRecord {
        ReviewRecord::new(
            reference,
            instance,
            "obs",
            "update foo",
            author,
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                target_repository: target.to_string(),
                ..Default::default()
            }),
        )
    }

    fn gitea_record(reference: &str, instance: &str, author: &str, target: &str) -> ReviewRecord {
        ReviewRecord::new(
            reference,
            instance,
            "gitea",
            "contributor fix",
            author,
            Some(ReviewBinding {
                source_repository: "home:alice/foo".to_string(),
                target_repository: target.to_string(),
                ..Default::default()
            }),
        )
    }

    /// A complete discovery record with no instances: discovery
    /// ran and found nothing pending anywhere.
    fn empty_discovery_record() -> ReviewerDiscoveryRecord {
        ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: Vec::new(),
        }
    }

    fn gate_entry(factory: &str, upstream: &str) -> QueueEntry {
        QueueEntry::new(
            "foo",
            factory,
            upstream,
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        )
    }

    #[test]
    fn gate_input_returns_auth_error_when_the_forge_rejects_credentials() {
        // Rotated credentials must abort the run, never gate/skip
        // every package with a green exit: an AuthFailed forge
        // read returns `GateError::Auth` instead of an input
        // error. The counterfactual is the 500 client above — a
        // non-auth failure still returns Ok with the devel error
        // chained into `input_errors`, so the gate CheckFaileds
        // the one package and the batch continues. The read that
        // proves it is the per-record request read: it runs on the
        // instance's credentialed client, so a 401 there is an
        // auth rejection, while the devel lookup is a public read
        // whose 401 is only a network error.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(obs_record(
            "obs:42",
            "api",
            "scarabeusiv",
            "openSUSE:Factory/foo",
        ));
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            )
            .with_status(
                "https://api.opensuse.org/request/42?withhistory=1",
                401,
                "unauthorized",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs: &'static geectl::obs::ObsClient<'static> = Box::leak(Box::new(
            geectl::obs::ObsClient::with_credentials(
                http,
                Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "test".to_string(),
                },
            )
            .unwrap(),
        ));
        let mut identities = InstanceIdentities::new();
        identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("api".to_string(), obs);
        let source = PipelineGateSource::new(
            obs,
            identities,
            Some(empty_discovery_record()),
            instance_obs,
            None,
        );
        let err = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap_err();
        assert!(
            err.is_auth(),
            "an auth failure must return GateError::Auth, got: {err}"
        );
    }

    #[test]
    fn gate_input_keeps_the_discovery_error_on_early_devel_returns() {
        // Reviewer discovery failed this run (no record) and the
        // devel lookup returns early: the discovery error pushed
        // above must survive in `input_errors` on both early
        // returns, so CheckFailed keeps full context instead of
        // only the devel half.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        // No devel project: the Ok(None) arm.
        let source = PipelineGateSource::new(
            no_devel_gate_obs(),
            InstanceIdentities::new(),
            None,
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("reviewer discovery: no record")),
            "input_errors was: {:?}",
            input.input_errors
        );
        // Devel lookup fails: the Err arm chains both errors.
        let source = PipelineGateSource::new(
            broken_gate_obs(),
            InstanceIdentities::new(),
            None,
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("reviewer discovery: no record")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("devel project lookup failed")),
            "input_errors was: {:?}",
            input.input_errors
        );
    }

    #[test]
    fn gate_reads_the_merged_default_record_not_the_split_pair() {
        // The merged discovery record for the default dual-forge
        // config is one `default` instance with both legs known:
        // the gate scoped to filing alias `default` finds no
        // discovery error and can proceed. The counterfactual is
        // the pre-merge shape — two `default` records, each
        // UNKNOWN on its missing arm — which fails every package
        // closed on the pair.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let merged = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-04T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            }],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(merged),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            !input
                .input_errors
                .iter()
                .any(|e| e.contains("reviewer discovery")),
            "input_errors was: {:?}",
            input.input_errors
        );
        // The counterfactual: the split pair fails closed.
        let split = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-04T00:00:00Z".to_string(),
            instances: vec![
                ReviewerDiscoveryInstance {
                    alias: "default".to_string(),
                    user: "scarabeusiv".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Unknown(
                        "no acting identity on the Gitea arm".to_string(),
                    ),
                    ..Default::default()
                },
                ReviewerDiscoveryInstance {
                    alias: "default".to_string(),
                    user: "scarabeusiv".to_string(),
                    obs_leg: LegOutcome::Unknown("no acting identity on the OBS arm".to_string()),
                    gitea_leg: LegOutcome::Known,
                    ..Default::default()
                },
            ],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(split),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("reviewer discovery: gitea leg not known on instance default")),
            "input_errors was: {:?}",
            input.input_errors
        );
    }

    #[test]
    fn gate_input_passes_listed_unknown_items_and_fails_unlisted_ones() {
        // A listed unknown with a stable reason is a recorded
        // known-unknown: it does not fail the gate. An unlisted
        // unknown still fails closed — and so does a listed
        // unknown whose reason this run is transient: the
        // transient read may succeed next run, so it keeps
        // failing until the item is reclassified. The list keys
        // on "{alias}:{handle}".
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = gate_entry("1.9", "2.0");
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-14T15:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                unknown_items: vec![
                    StoredUnknownItem {
                        handle: "obs:59129".to_string(),
                        reason: "target repository is not project/package".to_string(),
                    },
                    StoredUnknownItem {
                        handle: "obs:99999".to_string(),
                        reason: "detail budget reached".to_string(),
                    },
                ],
                ..Default::default()
            }],
        };
        // Only obs:59129 listed: the gate fails on obs:99999.
        let listed: BTreeSet<(String, String)> = [(
            "default".to_string(),
            UnknownItemRecord::key_for("default", "obs:59129"),
        )]
        .into_iter()
        .collect();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record.clone()),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        )
        .with_listed_unknowns(listed);
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("1 unknown item(s)")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert!(
            input.input_errors.iter().any(|e| e.contains("obs:99999")),
            "input_errors was: {:?}",
            input.input_errors
        );
        // Both listed: the stable obs:59129 is exempt, but the
        // transient obs:99999 still fails — listing exempts only
        // a stable reason, never a transient re-read.
        let listed: BTreeSet<(String, String)> = [
            (
                "default".to_string(),
                UnknownItemRecord::key_for("default", "obs:59129"),
            ),
            (
                "default".to_string(),
                UnknownItemRecord::key_for("default", "obs:99999"),
            ),
        ]
        .into_iter()
        .collect();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        )
        .with_listed_unknowns(listed);
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("1 unknown item(s)")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert!(
            input.input_errors.iter().any(|e| e.contains("obs:99999")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert!(
            !input.input_errors.iter().any(|e| e.contains("obs:59129")),
            "input_errors was: {:?}",
            input.input_errors
        );
    }

    #[test]
    fn gate_input_still_fails_a_failed_leg_with_listed_unknowns() {
        // The listed-unknown exemption covers unknown items only:
        // an UNKNOWN leg still fails the gate closed.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = gate_entry("1.9", "2.0");
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-14T15:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "default".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Unknown("search failed".to_string()),
                unknown_items: vec![StoredUnknownItem {
                    handle: "obs:59129".to_string(),
                    reason: "target repository is not project/package".to_string(),
                }],
                ..Default::default()
            }],
        };
        let listed: BTreeSet<(String, String)> = [(
            "default".to_string(),
            UnknownItemRecord::key_for("default", "obs:59129"),
        )]
        .into_iter()
        .collect();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        )
        .with_listed_unknowns(listed);
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("reviewer discovery: gitea leg not known on instance default")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert!(
            !input
                .input_errors
                .iter()
                .any(|e| e.contains("unknown item(s)")),
            "input_errors was: {:?}",
            input.input_errors
        );
    }

    #[test]
    fn gate_multi_slash_binding_target_fails_closed() {
        // A stored binding with a multi-slash target (`a/b/c`,
        // a hand edit or a corrupt queue file — no forge emits a
        // second slash) must fail the gate closed, not be silently
        // skipped: the loose last-segment parse read `c`, which
        // matches neither the queued package nor its devel name,
        // so the record dropped out of the in-flight check and
        // the gate filed over it. The strict split reads it as
        // unparsable, like a target naming no package at all.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue
            .reviews_mut()
            .push(obs_record("obs:1", "default", "alice", "a/b/c"));
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|error| error.contains("unparsable target repository for review record obs:1")),
            "expected the unparsable-target error, got {:?}",
            input.input_errors
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn filing_alias_for_prefers_the_filing_url_over_production() {
        // Two distinct identities: a custom default plus a
        // configured production instance. The filing alias is
        // the instance at the URL the pipeline files to — the
        // custom default when that is the effective obs_url —
        // never production by default, or untagged work, gate
        // reads, and the submitter login resolve to the wrong
        // instance's credentials.
        let instances = vec![
            Instance {
                alias: "default".to_string(),
                alias_configured: false,
                url: "https://api.suse.example".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            },
            Instance {
                alias: "production".to_string(),
                alias_configured: true,
                url: "https://api.opensuse.org".to_string(),
                obs_credentials: None,
                gitea_credentials: None,
                obs_error: None,
                gitea_error: None,
            },
        ];
        assert_eq!(
            filing_alias_for(&instances, "https://api.suse.example").as_deref(),
            Some("default")
        );
        assert_eq!(
            filing_alias_for(&instances, "https://api.opensuse.org").as_deref(),
            Some("production")
        );
        assert_eq!(
            filing_alias_for(&instances, "https://api.example.invalid").as_deref(),
            None
        );
    }

    #[test]
    fn gate_input_fails_closed_for_a_tagged_entry_with_no_client() {
        // A tagged entry whose instance has no client fails the
        // gate closed for that entry: the preflight reads must
        // never run on the default client, or the gate would
        // judge another instance's devel state as this entry's.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("default".to_string(), gate_obs());
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            instance_obs,
            Some("default".to_string()),
        );
        let mut entry = gate_entry("1.9", "2.0");
        entry.instance = "missing".to_string();
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|error| error.contains("no OBS client for instance \"missing\"")),
            "expected the missing-client error, got {:?}",
            input.input_errors
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn client_username_resolves_per_instance_logins() {
        // The acting login is each instance's own Basic username:
        // the default instance falls back to the pipeline's own
        // (default) client, and any other instance without a
        // client has no login — its records read as foreign,
        // never as the default user's.
        let http = FakeHttpClient::new();
        let root = geectl::obs::ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            geectl::auth::Credentials::Basic {
                username: "root-user".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let suse = geectl::obs::ObsClient::with_base_and_credentials(
            &http,
            "https://api.suse.example",
            geectl::auth::Credentials::Basic {
                username: "suse-user".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("suse".to_string(), &suse);
        let source = PipelineGateSource::new(
            &root,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            instance_obs,
            Some("default".to_string()),
        );
        assert_eq!(source.client_username("suse").as_deref(), Some("suse-user"));
        assert_eq!(
            source.client_username("default").as_deref(),
            Some("root-user")
        );
        assert_eq!(source.client_username("missing"), None);
    }

    #[test]
    fn gate_input_fails_closed_on_an_orphaned_filing_instance() {
        // The carried-forward UNKNOWN entry for a removed filing
        // instance fails the gate closed: the gate reads the
        // orphan as UNKNOWN, never as "nothing pending" from its
        // (discarded) buckets.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let discovery = ReviewerDiscoveryRecord {
            recorded_at: "2026-12-10T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: String::new(),
                obs_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
                gitea_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
                github_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
                gitlab_leg: LegOutcome::Unknown("instance removed from the config: its records are orphaned and their last-known buckets are discarded".to_string()),
                unknown_items: vec![StoredUnknownItem {
                    handle: String::new(),
                    reason: "instance removed from the config: its records are orphaned and their last-known buckets are discarded"
                        .to_string(),
                }],
                ..Default::default()
            }],
            unresolved_devel_packages: Vec::new(),
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|error| error.contains("leg not known on instance api")),
            "gate must fail closed on the orphaned filing instance, got {:?}",
            input.input_errors
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::CheckFailed);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn gate_input_includes_bucket_c_contributor_prs() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record(vec![ReviewerDiscoveryBucketItem {
                reference: "gitea:devel/foo#7".to_string(),
                package: "foo".to_string(),
            }])),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["gitea:devel/foo#7".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
    }

    #[test]
    fn gate_input_includes_github_contributor_items() {
        // A GitHub contributor item for the package gates INCOMING
        // like a bucket-C Gitea PR: it is a contributor's submission
        // awaiting the user's review.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record_buckets(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![ReviewerDiscoveryBucketItem {
                    reference: "github:geckonia/freshcrab#7".to_string(),
                    package: "foo".to_string(),
                }],
                Vec::new(),
            )),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["github:geckonia/freshcrab#7".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
    }

    #[test]
    fn gate_input_includes_gitlab_contributor_items() {
        // A GitLab contributor item for the package gates INCOMING
        // like a bucket-C Gitea PR: it is a contributor's submission
        // awaiting the user's review.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record_buckets(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![ReviewerDiscoveryBucketItem {
                    reference: "gitlab:group/sub/foo!7".to_string(),
                    package: "foo".to_string(),
                }],
            )),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["gitlab:group/sub/foo!7".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
    }

    #[test]
    fn gate_input_includes_secondary_host_github_contributor_items() {
        // A GitHub contributor item bucketed solely on a
        // secondary host gates INCOMING: the per-host bucket
        // maps chain into the gate, not only the primary
        // host's single field.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let mut github_by_host: std::collections::BTreeMap<
            String,
            Vec<ReviewerDiscoveryBucketItem>,
        > = std::collections::BTreeMap::new();
        github_by_host.insert(
            "ghe.example.com".to_string(),
            vec![ReviewerDiscoveryBucketItem {
                reference: "github:geckonia/other#5".to_string(),
                package: "foo".to_string(),
            }],
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record_buckets_by_host(
                github_by_host,
                std::collections::BTreeMap::new(),
            )),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["github:geckonia/other#5".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
    }

    #[test]
    fn gate_input_includes_secondary_host_gitlab_contributor_items() {
        // A GitLab contributor item bucketed solely on a
        // secondary host gates INCOMING, as for GitHub.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let mut gitlab_by_host: std::collections::BTreeMap<
            String,
            Vec<ReviewerDiscoveryBucketItem>,
        > = std::collections::BTreeMap::new();
        gitlab_by_host.insert(
            "gitlab.example.org".to_string(),
            vec![ReviewerDiscoveryBucketItem {
                reference: "gitlab:group/other!8".to_string(),
                package: "foo".to_string(),
            }],
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record_buckets_by_host(
                std::collections::BTreeMap::new(),
                gitlab_by_host,
            )),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["gitlab:group/other!8".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
    }

    #[test]
    fn gate_input_dedupes_primary_host_contributor_items() {
        // A primary-host item sits in both its single field
        // and its per-host map entry: it gates INCOMING once,
        // not twice in the reason.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let item = ReviewerDiscoveryBucketItem {
            reference: "github:geckonia/freshcrab#7".to_string(),
            package: "foo".to_string(),
        };
        let mut record = discovery_record_buckets(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![item.clone()],
            Vec::new(),
        );
        record.instances[0]
            .bucket_github_by_host
            .insert("github.com".to_string(), vec![item]);
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["github:geckonia/freshcrab#7".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
    }

    #[test]
    fn gate_input_ignores_other_package_github_gitlab_items() {
        // A GitHub or GitLab contributor item for another package
        // does not gate this filing: the package filter applies to
        // the forge buckets like it does to buckets A, B and C.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record_buckets(
                Vec::new(),
                Vec::new(),
                Vec::new(),
                vec![ReviewerDiscoveryBucketItem {
                    reference: "github:geckonia/bar#7".to_string(),
                    package: "bar".to_string(),
                }],
                vec![ReviewerDiscoveryBucketItem {
                    reference: "gitlab:group/sub/bar!7".to_string(),
                    package: "bar".to_string(),
                }],
            )),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(input.contributor_incoming.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn gate_github_gitlab_contributor_on_other_instance_does_not_gate_filing() {
        // A GitHub or GitLab contributor item on a non-filing
        // instance must not INCOMING-gate a filing on the first:
        // the instance filter applies to the forge buckets like it
        // does to buckets A, B and C.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "other".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                bucket_github: vec![ReviewerDiscoveryBucketItem {
                    reference: "github:geckonia/freshcrab#7".to_string(),
                    package: "foo".to_string(),
                }],
                bucket_gitlab: vec![ReviewerDiscoveryBucketItem {
                    reference: "gitlab:group/sub/foo!7".to_string(),
                    package: "foo".to_string(),
                }],
                ..Default::default()
            }],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.contributor_incoming.is_empty());
        assert!(input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn bucket_items_uses_the_strict_split_for_targets() {
        // A retargeted `a/b/c` target stores `""` (the fail-closed
        // encoding the gate matches to every package), never the
        // loose last segment `c` — the gate would match `c` to the
        // wrong package and file over it. A well-formed target
        // still stores its package, and a target naming no package
        // stores `""` too.
        use geectl::pull_request::{PullRequestEndpoint, PullRequestRef, PullRequestStatus};
        let summary = |reference: PullRequestRef, repository: &str| {
            geectl::pull_request::PullRequestSummary {
                reference,
                title: String::new(),
                author: String::new(),
                status: PullRequestStatus::Open,
                source: PullRequestEndpoint {
                    repository: String::new(),
                    branch: None,
                    commit: None,
                },
                target: PullRequestEndpoint {
                    repository: repository.to_string(),
                    branch: None,
                    commit: None,
                },
                action_count: 1,
            }
        };
        let items = bucket_items(
            ForgeKind::Obs,
            &[
                summary(PullRequestRef::Obs(1), "devel:foo/foo"),
                summary(PullRequestRef::Obs(2), "a/b/c"),
                summary(PullRequestRef::Obs(3), "devel:foo"),
            ],
        );
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].package, "foo");
        assert_eq!(items[1].package, "");
        assert_eq!(items[2].package, "");
    }

    #[test]
    fn review_bucket_items_reads_the_last_segment() {
        // A nested GitLab path stores its project, not the empty
        // fail-closed package the strict split would give it: the
        // gate matches the item to its project only. A two-segment
        // target reads the same as before, and an unparsable
        // target still stores "".
        let row = |target: &str| ReviewRow {
            handle: "gitlab:gitlab.example.com:42!7".to_string(),
            author: "alice".to_string(),
            target: target.to_string(),
            reference: "gitlab:group/sub/project!7".to_string(),
            status: "opened".to_string(),
            asked_direct: Vec::new(),
            asked_teams: Vec::new(),
            assignees: Vec::new(),
        };
        let items = review_bucket_items(
            ForgeKind::GitLab,
            &[
                row("group/sub/project"),
                row("geckonia/freshcrab"),
                row("not-a-target"),
            ],
        );
        assert_eq!(items.len(), 3);
        assert_eq!(items[0].package, "project");
        assert_eq!(items[1].package, "freshcrab");
        assert_eq!(items[2].package, "");
    }

    #[test]
    fn gate_input_includes_empty_package_bucket_items() {
        // A bucket item whose target was unparsable (empty package)
        // cannot be proven irrelevant, so it gates like a match:
        // filing over it would submit on top of an unknown
        // in-flight update.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(discovery_record(vec![ReviewerDiscoveryBucketItem {
                reference: "gitea:devel/foo#7".to_string(),
                package: "".to_string(),
            }])),
            std::collections::HashMap::new(),
            None,
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["gitea:devel/foo#7".to_string()]
        );
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Incoming);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    /// An OBS client over canned reads for Factory package `foo`
    /// whose devel package is renamed: devel `devel:foo/foo-renamed`
    /// with a failed build cell for the renamed name. The client
    /// carries Basic credentials: the build-results read refuses
    /// unauthenticated calls before any request.
    fn renamed_gate_obs() -> &'static geectl::obs::ObsClient<'static> {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo-renamed\"/></package>",
            )
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?package=foo-renamed",
                "<resultlist state=\"abc\"><result project=\"devel:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\" dirty=\"false\"><status package=\"foo-renamed\" code=\"failed\"/></result></resultlist>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(
            geectl::obs::ObsClient::with_credentials(
                http,
                Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "test".to_string(),
                },
            )
            .unwrap(),
        ))
    }

    #[test]
    fn build_results_judges_a_renamed_devel_package() {
        let source = PipelineGateSource::new(
            renamed_gate_obs(),
            InstanceIdentities::new(),
            None,
            std::collections::HashMap::new(),
            None,
        );
        let (results, build_package) = source.build_results(&gate_entry("1.9", "2.0")).unwrap();
        assert_eq!(build_package, "foo-renamed");
        assert_eq!(results.results.len(), 1);
        assert_eq!(results.results[0].statuses[0].package, "foo-renamed");
        assert_eq!(results.results[0].statuses[0].code, "failed");
        // Judged on the devel name the matrix settles Failed: the
        // dispatcher waits instead of filing.
        let (verdict, _) = judge_build(&results, &build_package, None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        // The counterfactual: the Factory name finds no cells in
        // the matrix and reads NoAnswer — the old behaviour, which
        // proceeded to file on the failed devel build.
        let (verdict, _) = judge_build(&results, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::NoAnswer);
    }

    #[test]
    fn gate_scope_follows_the_entry_instance() {
        // A tagged entry gates only on its own instance's buckets:
        // the filing alias scopes unlabeled entries only. The
        // counterfactual is the old shape, which scoped every
        // entry to the filing instance — another instance's
        // contributor items then INCOMING-gated a filing on the
        // first.
        let source = PipelineGateSource::new(
            renamed_gate_obs(),
            InstanceIdentities::new(),
            None,
            std::collections::HashMap::new(),
            Some("suse".to_string()),
        );
        let mut tagged = gate_entry("1.9", "2.0");
        tagged.instance = "production".to_string();
        assert!(source.instance_in_gate_scope(&tagged, "production"));
        assert!(!source.instance_in_gate_scope(&tagged, "suse"));
        let unlabeled = gate_entry("1.9", "2.0");
        assert!(source.instance_in_gate_scope(&unlabeled, "suse"));
        assert!(!source.instance_in_gate_scope(&unlabeled, "production"));
        // No filing alias and no tag: everything is in scope.
        let unscoped = PipelineGateSource::new(
            renamed_gate_obs(),
            InstanceIdentities::new(),
            None,
            std::collections::HashMap::new(),
            None,
        );
        assert!(unscoped.instance_in_gate_scope(&unlabeled, "production"));
    }

    /// Landed compares devel against the upstream version: devel
    /// at 1.0 with upstream at 1.0 already holds the update, even
    /// though Factory still sits at 1.9.
    #[test]
    fn gate_landed_compares_devel_to_upstream() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "1.0"))
            .unwrap();
        assert!(input.landed);
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::LandedStop);
    }

    /// The normal pre-update state — devel at 1.0, Factory at 1.0,
    /// upstream at 2.0 — has not landed: comparing against the
    /// Factory version would STOP every package.
    #[test]
    fn gate_not_landed_when_devel_matches_factory_only() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
            .unwrap();
        assert!(!input.landed);
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    /// A bucket item names its devel package: with a renamed
    /// devel package the item still gates INCOMING.
    #[test]
    fn gate_contributor_match_uses_devel_name_too() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let source = PipelineGateSource::new(
            renamed_gate_obs_full(&[]),
            InstanceIdentities::new(),
            Some(discovery_record(vec![ReviewerDiscoveryBucketItem {
                reference: "gitea:devel/foo#7".to_string(),
                package: "foo-renamed".to_string(),
            }])),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert_eq!(
            input.contributor_incoming,
            vec!["gitea:devel/foo#7".to_string()]
        );
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Incoming);
    }

    /// A review record targeting the renamed devel package still
    /// gates: filtering on the Factory name only drops it before
    /// any branch, and a duplicate could file over it.
    #[test]
    fn gate_review_records_match_renamed_devel_target() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(obs_record(
            "obs:123",
            "api",
            "scarabeusiv",
            "devel:foo/foo-renamed",
        ));
        let mut identities = InstanceIdentities::new();
        identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
        let request = single_submit_request(123, "scarabeusiv", "home:scarabeusiv", "devel:foo");
        let obs = renamed_gate_obs_full(&[("123", request.as_str())]);
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("api".to_string(), obs);
        let source = PipelineGateSource::new(
            obs,
            identities,
            Some(empty_discovery_record()),
            instance_obs,
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert_eq!(input.own_incoming, vec!["obs:123".to_string()]);
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
    }

    /// A request with more than one action fails the gate closed
    /// instead of being silently skipped: its shape is unknown,
    /// never "not an update in flight".
    #[test]
    fn gate_multi_action_request_fails_closed() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue
            .reviews_mut()
            .push(obs_record("obs:125", "api", "alice", "devel:foo/foo"));
        let request = multi_action_request();
        let obs = gate_obs_with_requests(&[("125", request.as_str())]);
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("api".to_string(), obs);
        let source = PipelineGateSource::new(
            obs,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            instance_obs,
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(!input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    #[test]
    fn gate_partial_discovery_on_other_instance_proceeds() {
        // Partial discovery fails closed only on the filing
        // instance: the "other" instance's unknown leg means its
        // buckets are incomplete, not this package's filing state —
        // the filing instance ("api") is whole, so the gate
        // proceeds.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![
                ReviewerDiscoveryInstance {
                    alias: "api".to_string(),
                    user: "scarabeusiv".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Known,
                    ..Default::default()
                },
                ReviewerDiscoveryInstance {
                    alias: "other".to_string(),
                    user: "scarabeusiv".to_string(),
                    obs_leg: LegOutcome::Unknown("search failed".to_string()),
                    gitea_leg: LegOutcome::Known,
                    unknown_items: vec![StoredUnknownItem {
                        handle: "obs:1".to_string(),
                        reason: "detail read failed".to_string(),
                    }],
                    ..Default::default()
                },
            ],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
            .unwrap();
        assert!(
            input.input_errors.is_empty(),
            "non-filing partiality blocked the filing: {:?}",
            input.input_errors
        );
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn gate_partial_discovery_on_filing_instance_fails_closed() {
        // The counterfactual: the same partial leg on the filing
        // instance itself still fails closed — the gate must not
        // file on unknown buckets where the SR goes.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![
                ReviewerDiscoveryInstance {
                    alias: "api".to_string(),
                    user: "scarabeusiv".to_string(),
                    obs_leg: LegOutcome::Unknown("search failed".to_string()),
                    gitea_leg: LegOutcome::Known,
                    unknown_items: vec![StoredUnknownItem {
                        handle: "obs:1".to_string(),
                        reason: "detail read failed".to_string(),
                    }],
                    ..Default::default()
                },
                ReviewerDiscoveryInstance {
                    alias: "other".to_string(),
                    user: "scarabeusiv".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Known,
                    ..Default::default()
                },
            ],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(!input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    #[test]
    fn gate_unresolved_devel_package_fails_closed_only_for_that_package() {
        // A package whose devel name could not be resolved this
        // run fails closed on its own: the scope may have dropped
        // its contributor rows. Every other package is unaffected
        // — the failure does not degrade the whole batch.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: vec!["foo".to_string()],
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                ..Default::default()
            }],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|error| error.contains("devel name for foo could not be resolved")),
            "expected the unresolved-devel error, got {:?}",
            input.input_errors
        );
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
        let other = source
            .gate_input(&queue, "bar", &gate_entry("1.9", "2.0"))
            .unwrap();
        // (The fake has no canned devel lookup for bar, so the
        // gate reports that separately — the point here is only
        // that the unresolved-devel failure does not leak onto
        // an unrelated package.)
        assert!(
            !other
                .input_errors
                .iter()
                .any(|error| error.contains("could not be resolved")),
            "an unrelated package must not inherit the failure: {:?}",
            other.input_errors
        );
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn gate_contributor_on_other_instance_does_not_gate_filing() {
        // A contributor item on a non-filing instance must not
        // INCOMING-gate a filing on the first: the gate files on
        // one instance, and the other instance's buckets are that
        // instance's state.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "other".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Known,
                gitea_leg: LegOutcome::Known,
                bucket_a: vec![ReviewerDiscoveryBucketItem {
                    reference: "obs:9".to_string(),
                    package: "foo".to_string(),
                }],
                ..Default::default()
            }],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.contributor_incoming.is_empty());
        assert!(input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn gate_review_record_on_other_instance_does_not_gate_filing() {
        // An open record on a non-filing instance must not
        // STOP-gate a filing on the first: the record is that
        // instance's state, and the gate never even reads its
        // request — no client for the other instance is needed.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue
            .reviews_mut()
            .push(obs_record("obs:124", "other", "alice", "devel:foo/foo"));
        let mut identities = InstanceIdentities::new();
        identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
        identities.insert("other".to_string(), (Some("mallory".to_string()), None));
        let source = PipelineGateSource::new(
            gate_obs(),
            identities,
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.foreign_in_flight.is_empty());
        assert!(input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn gate_gitea_identity_unproven_on_other_instance_does_not_fail_filing() {
        // An unresolved Gitea identity on a non-filing instance
        // must not CheckFailed every filing on the first: the
        // record is skipped by the instance filter before the
        // identity is ever consulted.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(gitea_record(
            "gitea:devel/foo#9",
            "other",
            "alice",
            "devel:foo/foo",
        ));
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn gate_unparsable_target_review_record_fails_closed() {
        // A review record whose target names no package cannot be
        // classified: it fails the gate closed instead of being
        // silently skipped — filing over it would submit on top
        // of an unknown in-flight update.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue
            .reviews_mut()
            .push(obs_record("obs:126", "api", "alice", "openSUSE:Factory"));
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(
            input
                .input_errors
                .iter()
                .any(|e| e.contains("unparsable target repository")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    /// The OBS identity is scoped per instance: `scarabeusiv` on
    /// `api` does not make a record by that login on `other` the
    /// user's own — it reads as foreign in flight. Observed with
    /// filing_alias None (all-instance reads): with a filing alias
    /// the other-instance record is skipped by the instance
    /// filter, not partitioned.
    #[test]
    fn gate_obs_identity_is_scoped_per_instance() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(obs_record(
            "obs:124",
            "other",
            "scarabeusiv",
            "devel:foo/foo",
        ));
        let mut identities = InstanceIdentities::new();
        identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
        identities.insert("other".to_string(), (Some("mallory".to_string()), None));
        let request = single_submit_request(124, "scarabeusiv", "home:scarabeusiv", "devel:foo");
        let obs = gate_obs_with_requests(&[("124", request.as_str())]);
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("api".to_string(), obs);
        // The record lives on `other`, so the gate reads request 124
        // on the `other` client; the one canned client stands in
        // for both instances here.
        instance_obs.insert("other".to_string(), obs);
        let source = PipelineGateSource::new(
            obs,
            identities,
            Some(empty_discovery_record()),
            instance_obs,
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.own_incoming.is_empty());
        assert_eq!(input.foreign_in_flight, vec!["obs:124".to_string()]);
    }

    #[test]
    fn gate_exempts_listed_stable_unknowns_but_not_transient_ones() {
        // A fresh unknown whose key is listed and whose reason is
        // stable is a known-unknown and does not fail the gate —
        // the reason need not be the one it listed with, only
        // stable: the item is still unclassifiable for a stable
        // reason. An unlisted unknown fails, and a listed item
        // failing transiently this run fails too — the list
        // records the stable classification, not a blanket pass.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let mut record = empty_discovery_record();
        record.instances.push(ReviewerDiscoveryInstance {
            alias: "api".to_string(),
            user: String::new(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            github_leg: LegOutcome::Known,
            gitlab_leg: LegOutcome::Known,
            unknown_items: vec![
                // Listed, but failing for a different stable
                // reason than it listed with: still exempt.
                StoredUnknownItem {
                    handle: "obs:1".to_string(),
                    reason: "unrecognized review target part: \"group foo\"".to_string(),
                },
                StoredUnknownItem {
                    handle: "obs:2".to_string(),
                    reason: "detail budget reached".to_string(),
                },
                StoredUnknownItem {
                    handle: "obs:3".to_string(),
                    reason: "target repository is not project/package".to_string(),
                },
            ],
            ..Default::default()
        });
        let listed: std::collections::BTreeSet<(String, String)> = [
            (
                "api".to_string(),
                UnknownItemRecord::key_for("api", "obs:1"),
            ),
            (
                "api".to_string(),
                UnknownItemRecord::key_for("api", "obs:2"),
            ),
        ]
        .into_iter()
        .collect();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        )
        .with_listed_unknowns(listed);
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
            .unwrap();
        assert_eq!(input.input_errors.len(), 1);
        assert!(input.input_errors[0].contains("2 unknown item(s)"));
        assert!(input.input_errors[0].contains("obs:2: detail budget reached"));
        assert!(!input.input_errors[0].contains("obs:1"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gate_exempts_listed_unknowns_only_for_the_owning_instance() {
        // Instance `a` reporting handle `b:obs:1` keys as
        // `a:b:obs:1`, while `a:b`'s listed `obs:1` keys as
        // `a%3Ab:obs:1` — the keys differ, and the exemption
        // compares the owning alias exactly besides, so `a`'s
        // item still fails the gate while `a:b`'s stays exempt.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let mut record = empty_discovery_record();
        record.instances.push(ReviewerDiscoveryInstance {
            alias: "a".to_string(),
            user: String::new(),
            obs_leg: LegOutcome::Known,
            gitea_leg: LegOutcome::Known,
            github_leg: LegOutcome::Known,
            gitlab_leg: LegOutcome::Known,
            unknown_items: vec![StoredUnknownItem {
                handle: "b:obs:1".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            ..Default::default()
        });
        let listed: std::collections::BTreeSet<(String, String)> = [(
            "a:b".to_string(),
            UnknownItemRecord::key_for("a:b", "obs:1"),
        )]
        .into_iter()
        .collect();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("a".to_string()),
        )
        .with_listed_unknowns(listed);
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.0", "2.0"))
            .unwrap();
        assert_eq!(input.input_errors.len(), 1);
        assert!(input.input_errors[0].contains("1 unknown item(s)"));
        assert!(input.input_errors[0].contains("b:obs:1"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gate_reuses_the_discovery_scope_devel_resolution() {
        // The discovery scope already resolved every queued
        // package's devel name on the filing instance this run:
        // the gate reuses that resolution instead of re-reading
        // it, and a second gate evaluation of the same
        // (instance, package) issues no second read either — the
        // per-run cache covers the explicit devel read and the
        // landed check reads the version from the spec already
        // fetched, never a second devel lookup.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = gate_entry("1.0", "2.0");
        let factory_meta = "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
        // With the scope's resolution the gate never reads the
        // Factory meta, across two evaluations.
        let mut resolutions = std::collections::BTreeMap::new();
        resolutions.insert(
            "foo".to_string(),
            Some(("devel:foo".to_string(), "foo".to_string())),
        );
        let source = PipelineGateSource::new(
            obs,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        )
        .with_devel_resolutions(resolutions);
        let _ = source.gate_input(&queue, "foo", &entry).unwrap();
        let _ = source.gate_input(&queue, "foo", &entry).unwrap();
        // The meta read is credentialed in geectl 0.4.0, so it
        // lands in authed_gets, not gets.
        assert!(!http.authed_gets().iter().any(|url| url == factory_meta));
        // Without it, the Factory meta is read once for both
        // evaluations — the per-run cache, not one read per call.
        let source = PipelineGateSource::new(
            obs,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let _ = source.gate_input(&queue, "foo", &entry).unwrap();
        let _ = source.gate_input(&queue, "foo", &entry).unwrap();
        assert_eq!(
            http.authed_gets()
                .iter()
                .filter(|url| *url == factory_meta)
                .count(),
            1
        );
        let _ = std::fs::remove_file(&path);
    }

    /// An OBS client over canned reads for Factory package `foo`
    /// whose devel spec body is the caller's: the landed check's
    /// macro-`Version:` case reads the version from this spec.
    fn gate_obs_with_spec(spec: &str) -> &'static geectl::obs::ObsClient<'static> {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                spec,
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        Box::leak(Box::new(crate::test_support::test_obs_client(http)))
    }

    #[test]
    fn gate_landed_reads_the_macro_expanded_spec_version() {
        // The landed check reads the version from the devel spec
        // through the canonical macro-expanded parser, not
        // geectl's literal read: a `Version: %{version}` resolves
        // against the spec's own `%define`, so a spec whose
        // define names the upstream version reads landed, and
        // one whose define names another version does not.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let entry = gate_entry("1.0", "2.0");
        let matching = gate_obs_with_spec("Name: foo\n%define version 2.0\nVersion: %{version}\n");
        let source = PipelineGateSource::new(
            matching,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(input.landed, "errors: {:?}", input.input_errors);
        let other = gate_obs_with_spec("Name: foo\n%define version 1.5\nVersion: %{version}\n");
        let source = PipelineGateSource::new(
            other,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source.gate_input(&queue, "foo", &entry).unwrap();
        assert!(!input.landed, "errors: {:?}", input.input_errors);
        let _ = std::fs::remove_file(&path);
    }

    /// The Gitea identity is scoped per instance: `alice` on `api`
    /// does not prove a record by that login on `other` is the
    /// user's own, and with a scmsync devel project the unproven
    /// ownership fails the gate closed instead of passing PROCEED.
    #[test]
    fn gate_gitea_identity_is_scoped_per_instance() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(gitea_record(
            "gitea:devel/foo#9",
            "other",
            "alice",
            "devel:foo/foo",
        ));
        let mut identities = InstanceIdentities::new();
        identities.insert(
            "api".to_string(),
            (Some("scarabeusiv".to_string()), Some("alice".to_string())),
        );
        let source = PipelineGateSource::new(
            gate_obs(),
            identities.clone(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.own_prs.is_empty());
        assert!(!input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
        // The same record on `api`, where `alice` is the resolved
        // Gitea identity, is own: no error, and the gate STOPs.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(gitea_record(
            "gitea:devel/foo#9",
            "api",
            "alice",
            "devel:foo/foo",
        ));
        let source = PipelineGateSource::new(
            gate_obs(),
            identities,
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(input.input_errors.is_empty());
        assert_eq!(input.own_prs, vec!["gitea:devel/foo#9".to_string()]);
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
    }

    /// A partial reviewer-discovery record fails the gate closed:
    /// empty buckets from an UNKNOWN leg with unreadable items are
    /// not "nothing pending".
    #[test]
    fn gate_partial_discovery_fails_closed() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let incomplete = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![ReviewerDiscoveryInstance {
                alias: "api".to_string(),
                user: "scarabeusiv".to_string(),
                obs_leg: LegOutcome::Unknown("search failed".to_string()),
                gitea_leg: LegOutcome::Known,
                unknown_items: vec![StoredUnknownItem {
                    handle: "obs:1".to_string(),
                    reason: "detail read failed".to_string(),
                }],
                ..Default::default()
            }],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(incomplete),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(!input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    /// The same numeric OBS request id on two instances is two
    /// requests: each is read on its own instance's client, never
    /// both on the filing instance's. The two request 42s differ in
    /// shape — a single submit on `api`, a multi-action request on
    /// `other` — so a filing-client read of both misjudges the
    /// other record as a clean single submit instead of failing
    /// it closed. Observed with filing_alias None (all-instance
    /// reads): with a filing alias the other-instance record is
    /// skipped by the instance filter.
    #[test]
    fn gate_obs_request_reads_per_instance() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue.reviews_mut().push(obs_record(
            "obs:42",
            "api",
            "scarabeusiv",
            "openSUSE:Factory/foo",
        ));
        queue
            .reviews_mut()
            .push(obs_record("obs:42", "other", "alice", "devel:foo/foo"));
        let mut identities = InstanceIdentities::new();
        identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
        identities.insert("other".to_string(), (Some("mallory".to_string()), None));
        // The filing (api) instance's request 42 is a clean single
        // submit: outgoing. The other instance's request 42 carries
        // a second action, so its record fails closed and never
        // reads as foreign in flight.
        let api_request =
            single_submit_request(42, "scarabeusiv", "home:scarabeusiv", "openSUSE:Factory");
        let other_request = multi_action_request();
        let api_obs = gate_obs_with_requests(&[("42", api_request.as_str())]);
        let other_http = FakeHttpClient::new().with(
            "https://api.example.org/request/42?withhistory=1",
            other_request.as_str(),
        );
        let other_http: &'static FakeHttpClient = Box::leak(Box::new(other_http));
        let other_obs = Box::leak(Box::new(
            geectl::obs::ObsClient::with_base_and_credentials(
                other_http,
                "https://api.example.org",
                Credentials::Basic {
                    username: "freshcrab".to_string(),
                    password: "secret".to_string(),
                },
            )
            .unwrap(),
        ));
        let mut instance_obs = std::collections::HashMap::new();
        instance_obs.insert("api".to_string(), api_obs);
        instance_obs.insert("other".to_string(), other_obs);
        let source = PipelineGateSource::new(
            api_obs,
            identities,
            Some(empty_discovery_record()),
            instance_obs,
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert_eq!(input.outgoing, vec!["obs:42".to_string()]);
        assert!(input.foreign_in_flight.is_empty());
        assert!(!input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    /// A package missing from devel (its spec 404s) is not landed
    /// and does not fail the gate: the 404 is a fact, like the
    /// spec/.changes read below it — the package proceeds to the
    /// worker instead of blocking dispatch.
    #[test]
    fn gate_new_package_missing_from_devel_proceeds() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                404,
                "not found",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><title>devel:foo</title><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let source = PipelineGateSource::new(
            obs,
            InstanceIdentities::new(),
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(!input.landed);
        assert!(input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    /// A total reviewer-discovery failure fails the gate closed:
    /// with no record the contributor buckets are unknown, so the
    /// gate cannot PROCEED — it CheckFaileds instead of reading
    /// the empty buckets as "nothing pending".
    #[test]
    fn gate_without_a_discovery_record_fails_closed() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            None,
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(!input.input_errors.is_empty());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    /// An unknown leg for the filing instance fails the gate
    /// closed: when no instance matches the filing URL, reviewer
    /// discovery records the filing instance as an unknown
    /// synthetic instance, and the gate must fail closed on it --
    /// never PROCEED over state it never read. The record here is
    /// built by hand: a real "default" leg plus an unknown
    /// "production" leg.
    #[test]
    fn gate_fails_closed_on_unknown_production_filing_instance() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![
                ReviewerDiscoveryInstance {
                    alias: "default".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Known,
                    ..Default::default()
                },
                unknown_discovery_instance(
                    "production",
                    "no production OBS instance in the geectl config: reviewer state there was never read",
                ),
            ],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            None,
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(
            input.input_errors.iter().any(|e| e.contains("production")),
            "input_errors was: {:?}",
            input.input_errors
        );
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    /// The same unknown leg, but the gate is scoped to a filing
    /// alias naming another instance: a non-filing instance's
    /// outage must not gate the filing — the gate proceeds on the
    /// filing instance's own known state, and the unknown leg's
    /// contributor rows are that instance's state, not this
    /// filing's.
    #[test]
    fn gate_proceeds_despite_an_unknown_non_filing_instance() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let record = ReviewerDiscoveryRecord {
            unresolved_devel_packages: Vec::new(),
            recorded_at: "2026-12-02T00:00:00Z".to_string(),
            instances: vec![
                ReviewerDiscoveryInstance {
                    alias: "default".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Known,
                    ..Default::default()
                },
                unknown_discovery_instance(
                    "production",
                    "no production OBS instance in the geectl config: reviewer state there was never read",
                ),
            ],
        };
        let source = PipelineGateSource::new(
            gate_obs(),
            InstanceIdentities::new(),
            Some(record),
            std::collections::HashMap::new(),
            Some("default".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        assert!(
            input.input_errors.is_empty(),
            "the non-filing production leg must not error the gate, got {:?}",
            input.input_errors
        );
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }

    /// The reviewer-role self-filter is scoped to the filing
    /// instance: a login that is the user on another instance
    /// never proves a role holder on the filing instance is self.
    #[test]
    fn gate_reviewer_role_filter_is_filing_instance_scoped() {
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let mut identities = InstanceIdentities::new();
        identities.insert("api".to_string(), (Some("scarabeusiv".to_string()), None));
        identities.insert("other".to_string(), (Some("martin".to_string()), None));
        // "martin" holds the reviewer role on the filing devel
        // project — but is the user only on `other`, so the role
        // still counts: the flattened filter would drop him.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:foo\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/foo.changes",
                "",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><person userid=\"martin\" role=\"reviewer\"/><scmsync>https://src.opensuse.org/devel:foo/foo</scmsync></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><title>foo</title></package>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let source = PipelineGateSource::new(
            obs,
            identities,
            Some(empty_discovery_record()),
            std::collections::HashMap::new(),
            Some("api".to_string()),
        );
        let input = source
            .gate_input(&queue, "foo", &gate_entry("1.9", "2.0"))
            .unwrap();
        match &input.reviewer_role {
            ReviewerRoleRead::Present(detail) => {
                assert!(detail.contains("martin"), "role detail was: {detail}");
            }
            other => panic!("reviewer role read as {other:?}, want Present(martin)"),
        }
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Proceed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AgentSettings, ModelPrice, ObserverSettings};
    use crate::handover::{HandoverFile, HandoverHeartbeat};
    use crate::obs_gateway::ObsGateway;
    use crate::queue::{
        HandoffDecision, HandoffProgress, ItemLock, PendingFiling, SpawnRecord, UpdateKind,
    };
    use crate::target::Target;
    use crate::test_support::{gateway_for_leap_foo, tmp_queue, FakeObsGateway};
    use crate::worker::{
        CompletedSteps, Execution, MuseCompletion, OcrFinding, OcrGrade, OcrVerdict,
        UpdateExecutor, UpdatePlan,
    };
    use geectl::error::{ErrorKind, GeectlError};
    use std::collections::{BTreeMap, BTreeSet, HashMap};
    fn test_dir(tag: &str) -> std::path::PathBuf {
        crate::test_support::test_tmp_fixture_dir(&format!("freshcrab-collect-{tag}")).unwrap()
    }

    fn test_config() -> Config {
        Config {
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
            }),
            ..Config::default()
        }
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

    fn leap_entry() -> QueueEntry {
        QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        )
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

    fn factory_plan() -> UpdatePlan {
        UpdatePlan {
            package: "foo".to_string(),
            instance: "default".to_string(),
            factory_version: "1.9".to_string(),
            upstream_version: "2.0".to_string(),
            source: "repology".to_string(),
            devel_project: Some("devel:languages:python".to_string()),
            devel_package: Some("foo".to_string()),
            branch_project: Some("home:scarabeus_iv".to_string()),
            kind: UpdateKind::Routine,
            target: Target::Factory,
            changes_entry: "- Update to version 2.0.".to_string(),
            description: "Update foo to 2.0.".to_string(),
            cves: Vec::new(),
            cve_regression_test: None,
        }
    }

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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
            instance: String::new(),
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
            now,
            AgentBackend::Muse,
            MUSE_CLAIM_WINDOW_SECS
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A valid `backend: muse` section: blank model, image
    /// and workdir by design — the Muse backend runs no container
    /// and prices nothing.
    fn muse_agent() -> AgentSettings {
        AgentSettings {
            command: "fake-agent".to_string(),
            model: String::new(),
            container_image: String::new(),
            workdir_root: String::new(),
            max_run_secs: 6 * 60 * 60,
            backend: AgentBackend::Muse,
            agent: None,
            grader_prefix: None,
            muse_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
            external_claim_window_secs: MUSE_CLAIM_WINDOW_SECS,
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
            now,
            AgentBackend::Muse,
            MUSE_CLAIM_WINDOW_SECS
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn muse_backend_down_live_watcher_leaves_stale_handover_requested() {
        // The #736 case: a handover still `requested` past the
        // claim window, but the watcher touched its liveness
        // file this cycle — the watcher is alive and queuing
        // internally, so the backend is not down and the item
        // stays `requested` with no fallback.
        let (dir, queue, now) = stale_muse_setup("m7-down-live-watcher", MUSE_CLAIM_WINDOW_SECS);
        crate::handover::touch_watcher_liveness(&dir.join("handover"), AgentBackend::Muse)
            .expect("touch liveness");
        assert!(!handover_backend_down(
            &queue,
            now,
            AgentBackend::Muse,
            MUSE_CLAIM_WINDOW_SECS
        ));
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
            now,
            AgentBackend::Muse,
            5 * 60
        ));
        assert!(!handover_backend_down(
            &queue,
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor =
            executor_for_dispatch(&config, &queue, now).expect("dispatch resolves an executor");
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
        let err = match executor_for_dispatch(&config, &queue, now_unix()) {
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor =
            executor_for_dispatch(&config, &queue, now).expect("dispatch resolves an executor");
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
        let executor =
            executor_for_dispatch(&config, &queue, now).expect("dispatch resolves an executor");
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
        let executor =
            executor_for_dispatch(&config, &queue, now).expect("dispatch resolves an executor");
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
        let executor =
            executor_for_dispatch(&config, &queue, now).expect("dispatch resolves an executor");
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor = executor_for_dispatch(&config, &queue, now_unix())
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
        let executor =
            executor_for_dispatch(&config, &queue, now).expect("dispatch resolves an executor");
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
            Ok(Execution::Completed(CompletedSteps::all(), test_verdict()))
        }
    }

    // The maintenance fixture, mirroring worker.rs's: the spec and
    // changes files the gate reads, and the two-file tree it stamps.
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

    fn gate_tree_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "foo.spec".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
            (
                "foo.changes".to_string(),
                "d41d8cd98f00b204e9800998ecf8427e".to_string(),
            ),
        ])
    }

    fn can_leap_branch_files(gateway: &mut FakeObsGateway) {
        gateway.source_files = Err(GeectlError::new(ErrorKind::NotFound, "no listing canned"));
        gateway.source_files_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
            ),
            gate_tree_files(),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "home:scarabeus_iv:branches:OBS_Maintained:foo".to_string(),
                "foo.openSUSE_Leap_15.6_Update".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_branch_changes_backport(),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.spec".to_string(),
            ),
            changelog_spec("1.9"),
        );
        gateway.source_file_by_key.insert(
            (
                "openSUSE:Leap:15.6:Update".to_string(),
                "foo".to_string(),
                "foo.changes".to_string(),
            ),
            changelog_target_changes(),
        );
    }

    fn leap_gateway() -> FakeObsGateway {
        let mut gateway = gateway_for_leap_foo();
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
            log_tail: vec![],
        }
    }

    /// A fake inspector: canned states per container, the list of
    /// containers it was asked to kill, and canned inspect/kill
    /// failures for the leave-parked paths.
    struct FakeInspector {
        states: std::cell::RefCell<HashMap<String, ContainerState>>,
        killed: std::cell::RefCell<Vec<String>>,
        inspect_err: std::cell::RefCell<Option<String>>,
        kill_err: std::cell::RefCell<Option<String>>,
    }

    impl FakeInspector {
        fn new() -> Self {
            FakeInspector {
                states: std::cell::RefCell::new(HashMap::new()),
                killed: std::cell::RefCell::new(Vec::new()),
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
        let dir = test_dir(tag);
        let workdir = dir.join("run-1");
        std::fs::create_dir_all(&workdir).unwrap();
        let mut queue = tmp_queue(&dir);
        let dry = DryRun::new(false);
        let gateway = leap_gateway();
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // The spawn the dispatcher would have recorded for the
        // run: preset before `run()`, which must not drop it —
        // the collect step keys on it.
        let mut entry = leap_entry();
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
        )
        .unwrap();
        // A pending filing is not a filed request: the
        // submitter counts it when it files it, so the collect
        // report's filed stays 0 — like the dispatcher's.
        assert_eq!(report.filed, 0);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.stuck, 0);
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_none());
        assert!(stored.pending_filing.is_some());
        let _ = std::fs::remove_dir_all(&dir);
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
        let gateway = leap_gateway();
        let executor = CompletedExecutor;
        let worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        // No spawn preset: run() never reads the spawn record,
        // and record_spawn_for refuses a second live spawn — the
        // Muse spawn is recorded after run() returns the filing.
        let entry = leap_entry();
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
            instance: String::new(),
            factory_version: "1.9".to_string(),
            upstream_version: "2.0".to_string(),
            target: Target::Leap {
                version: "15.6".to_string(),
            },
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
        let (tokens_input, tokens_cache_read, tokens_cache_write, tokens_out, model) = match backend
        {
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

    fn muse_collect(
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
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", dry).with_metrics(metrics);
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
        let metered =
            convert_handover_completion(&completion, verdict.clone(), AgentBackend::External)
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
            convert_handover_completion(&completion, verdict.clone(), AgentBackend::Opencode)
                .is_err()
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
    fn collect_stale_external_run_names_the_external_worker_and_repeats_with_the_same_fingerprint()
    {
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
        let mut value: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(handover_dir.join("run-1.json")).unwrap(),
        )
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
            state: &'a crate::webui::UiState,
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
        let state = crate::webui::watch_test_cycle(queue, &dir.join("queue.json"));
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
        )
        .unwrap();
        assert!(inspector.called.get());
        assert!(queue.find("bar").unwrap().spawn_record.is_some());
        assert_eq!(report.filed, 0);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.stuck, 0);
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
        let report = muse_collect(&mut queue, &dry, &mut Some(&mut observer));
        assert_eq!(report.filed, 0);
        assert_eq!(report.escalated, 0);
        assert_eq!(report.stuck, 0);
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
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
            "handover file names a grader for another run"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_merge_escalation_without_completion_records_spawn_to_collect_once() {
        // A merge-Escalated outcome without a converted completion
        // carries nothing to meter, but the spawn still clears:
        // the dwell records once from the spawn record, and no
        // worker run records — there is no completion to time.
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
        let report = muse_collect_with_metrics(&mut queue, &dry, &mut None, &metrics);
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
                std::time::SystemTime::UNIX_EPOCH
                    + std::time::Duration::from_secs(now_unix() - 3700),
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
        // The collect half of the CR8 hole: the collect path also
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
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
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_none());
        assert!(stored.pending_filing.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_muse_collect_marks_handover_collected() {
        // The daemon's own collect mark (design §2): once the
        // outcome was routed, the handover file reads
        // `collected`, so the watcher archives it and a later
        // cycle never collects the run twice.
        let (dir, mut queue, dry, workdir, completion, verdict) =
            muse_valid_setup("muse-mark-collected", "completed", true);
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        let report = muse_collect(&mut queue, &dry, &mut None);
        assert_eq!(report.stuck, 0);
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_none());
        let marked = read_muse_handover(&dir.join("handover").join("run-1.json"));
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
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_none());
        assert!(stored.pending_filing.is_some());
        let marked = read_muse_handover(&dir.join("handover").join("run-1.claimed.json"));
        assert_eq!(marked.state, HANDOVER_STATE_COLLECTED);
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
        let (dir, mut queue, dry, _workdir) = crashed_setup("exited-nonzero");
        let gateway = gateway_for_leap_foo();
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
        )
        .unwrap();
        assert_eq!(report.stuck, 1);
        assert_eq!(report.filed, 0);
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_none());
        let handoff = stored.handoff.as_ref().unwrap();
        assert!(
            handoff.unknown.contains("exited with code 1"),
            "unexpected unknown: {}",
            handoff.unknown
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_exited_nonzero_crash_records_spawn_to_collect_once() {
        // The opencode crash arm clears the spawn through the
        // same crash handoff: the dwell records once, and no
        // worker run records without a completion.
        let (dir, mut queue, dry, _workdir) = crashed_setup("exited-nonzero-metrics");
        let gateway = gateway_for_leap_foo();
        let executor = DryRunExecutor;
        let metrics = Metrics::new();
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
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
        // Plusky CR 2026-12-17T09:26:42Z: the dwell sample used to
        // end at pipeline start — the `now` read before discovery
        // and delta watch — so a run spawned at 100, with pipeline
        // start at 110 and collection at 170, reported 10 s instead
        // of 70 s. The sample now ends at collection: with the
        // spawn backdated 70 s and the decision clock passed in
        // 60 s stale (pipeline start), the dwell must read ~70 s,
        // not the 10 s the stale clock would give. The decision
        // clock itself is untouched — the crash still routes on it.
        let dir = test_dir("crash-dwell-collection-time");
        let workdir = dir.join("run-1");
        std::fs::create_dir_all(&workdir).unwrap();
        let mut queue = tmp_queue(&dir);
        let dry = DryRun::new(false);
        let gateway = gateway_for_leap_foo();
        let executor = DryRunExecutor;
        let metrics = Metrics::new();
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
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
    fn route_and_clear_spawn_rolls_back_on_routing_failure() {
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
        let dir = test_dir("route-clear-rollback");
        let workdir = dir.join("run-1");
        std::fs::create_dir_all(&workdir).unwrap();
        let mut queue = tmp_queue(&dir);
        let dry = DryRun::new(false);
        let config = test_config();
        let mut entry = leap_entry();
        entry.spawn_record = Some(SpawnRecord::new(
            "run-1",
            "c1",
            "c1",
            workdir.to_str().unwrap(),
        ));
        // A persisted revocation timestamp: the rollback must
        // restore the spawn AND the original deadline - the
        // attestation window runs from this revoke, not from a
        // fresh one (plusky CR 6389914586).
        entry.revoked_at = Some("4600".to_string());
        queue
            .add(entry.clone(), DedupChecks::none(), &dry)
            .expect("queue add");
        let router = CollectRouter::new(&config, &dry, false);
        let mut report = DispatchReport {
            dispatched: 0,
            filed: 0,
            planned: 0,
            skipped: 0,
            cap_stopped: 0,
            escalated: 0,
            save_failed: false,
            stuck: 0,
            parked: 0,
            held: 0,
            cap_remaining: None,
            dispatch_by_forge: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
        };
        let metrics = Metrics::new();
        let spawn = SpawnRecord::new("run-1", "c1", "c1", workdir.to_str().unwrap());
        // A valid completion rides along: the rollback must record
        // neither sample even when one is available — the next
        // cycle re-collects the run and records then.
        let completion = CompletionFile {
            run_id: "run-1".to_string(),
            package: "foo".to_string(),
            steps: CompletedSteps::all(),
            gate_stamp_tree: "tree".to_string(),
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
        let stored = queue.find("foo").unwrap();
        assert!(
            stored.spawn_record.is_some(),
            "a failed route must roll the spawn record back"
        );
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
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn out_of_order_completion_records_no_worker_run() {
        // The record_collected_run doc used to claim an
        // out-of-order duration logs once; it is skipped silently
        // (only the unrepresentable overflow logs). Pin the
        // recording side: no worker-run observation either way.
        let metrics = Metrics::new();
        let completion = CompletionFile {
            run_id: "run-1".to_string(),
            package: "foo".to_string(),
            steps: CompletedSteps::all(),
            gate_stamp_tree: "tree".to_string(),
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
    fn collect_crash_routed_entry_is_not_recollected() {
        // LOW 1, end to end: a crashed entry routes once (stuck,
        // attempt 1) with its spawn cleared in the same save — a
        // second collect over the reloaded queue must leave it
        // alone instead of rebuilding the crash handoff with
        // attempt+1 and escalating it to a human.
        let (dir, mut queue, dry, _workdir) = crashed_setup("crash-no-recollect");
        let gateway = gateway_for_leap_foo();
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
        // Round-3 ordering test, failure-injection variant: the
        // ordering test passes under both clear orders — the crash
        // window is the routing save itself failing. When it
        // fails, the entry is already routed in memory, so the
        // spawn must stay cleared: rolling it back would re-create
        // routed+spawned, and the rescue persist would hand the
        // next collect a duplicate decision with attempt+1. The
        // read-only queue dir fails the routing save (the atomic
        // write allocates its tmp file there).
        let (dir, mut queue, dry, _workdir) = crashed_setup("crash-save-fails");
        let gateway = gateway_for_leap_foo();
        let executor = DryRunExecutor;
        let metrics = Metrics::new();
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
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
    fn collect_route_save_failure_records_both_samples_without_spend() {
        // plusky CR 6390048537: a routing failure after mutation
        // keeps the cleared spawn (the run is collected, never
        // re-collected), so both available samples — the
        // spawn-to-collect dwell and the worker run — record once
        // on the irreversible clear, while the metered spend is
        // never committed on a failed route.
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
        let metrics = Metrics::new();
        let gateway = leap_gateway();
        let executor = DryRunExecutor;
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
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
        )
        .unwrap_err();
        assert!(err.contains("routing failed"), "unexpected error: {err}");
        // The routing mutated the entry before its save failed, so
        // the retained clear counts each available sample once —
        // the run is collected, never re-collected.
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
        // No spend on a failed route: the ledger commit stays in
        // the caller, after the routing save lands.
        assert_eq!(observer.spent_in_current_month(), (0, 0));
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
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
        let gateway = gateway_for_leap_foo();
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
        )
        .unwrap();
        assert_eq!(report.stuck, 0);
        assert_eq!(report.filed, 0);
        assert_eq!(report.escalated, 0);
        assert!(inspector.killed.borrow().is_empty());
        let stored = queue.find("foo").unwrap();
        assert!(stored.spawn_record.is_some());
        assert!(stored.lock.is_some());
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
        let gateway = gateway_for_leap_foo();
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
        let gateway = gateway_for_leap_foo();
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
        let stored = queue.find("foo").unwrap();
        assert_eq!(stored.status, "pending");
        assert!(stored.lock.is_some());
        assert!(stored.spawn_record.is_some());
        let handover =
            crate::handover::HandoverFile::read_from(&dir.join("handover").join("run-1.json"))
                .unwrap();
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
            crate::handover::HandoverFile::read_from(&dir.join("handover").join("run-1.json"))
                .unwrap();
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
            crate::handover::HandoverFile::read_from(&dir.join("handover").join("run-1.json"))
                .unwrap();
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

    fn write_muse_handover(handover_dir: &std::path::Path, run_id: &str) -> std::path::PathBuf {
        let workdir = handover_dir.join("work").join(run_id);
        std::fs::create_dir_all(&workdir).unwrap();
        let file = HandoverFile {
            run_id: run_id.to_string(),
            backend: AgentBackend::Muse,
            package: "foo".to_string(),
            instance: String::new(),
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
    fn reclaim_keeps_claimed_newly_revoked_run_worktree_target() {
        // The lifecycle race (plusky CR4): a stale takeover or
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
        // malformed file stays for the human; the escalated entry
        // keeps no live spawn.
        let (dir, mut queue, dry, handover_path) =
            muse_spawn_setup("reclaim-muse-revoke-fails", 1000);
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
        assert!(stored.spawn_record.is_none());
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
    fn reclaim_escalates_unfinished_muse_run_for_content_silence() {
        // Control for the exemption above: an unfinished run with
        // the same fresh lock and frozen content still escalates
        // — the exemption is completion-specific, not a blanket
        // Muse pass.
        let (dir, mut queue, dry, _handover_path) =
            muse_spawn_setup("reclaim-muse-silence-live", 1000);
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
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
        // High 1–2 + OCR low: a routing failure on a later entry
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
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
        )
        .unwrap_err();
        assert!(err.contains("routing failed"), "unexpected error: {err}");
        assert_eq!(observer.spent_in_current_month(), (3_500_000, 5500));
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
        )
        .unwrap();
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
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
        let mut gateway = leap_gateway();
        // The entries are tagged "first"/"second": the worker
        // resolves each through its own gateway view, so the
        // gateway carries a view per tag (a fresh helper has the
        // same canned answers as the root).
        gateway
            .by_instance
            .insert("first".to_string(), leap_gateway());
        gateway
            .by_instance
            .insert("second".to_string(), leap_gateway());
        let executor = CompletedExecutor;
        let run_worker = Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry);
        let mut entry = leap_entry();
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
        let workdir2 = dir.join("run-2");
        std::fs::create_dir_all(&workdir2).unwrap();
        let mut second = leap_entry();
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
        let mut config = test_config();
        config.daily_sr_cap = Some(1);
        let mut gateway = leap_gateway();
        // The entries are tagged "first"/"second": the worker
        // resolves each through its own gateway view, so the
        // gateway carries a view per tag (a fresh helper has the
        // same canned answers as the root).
        gateway
            .by_instance
            .insert("first".to_string(), leap_gateway());
        gateway
            .by_instance
            .insert("second".to_string(), leap_gateway());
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
        )
        .unwrap();
        assert_eq!(report.cap_stopped, 1);
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "cap-stopped"));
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

    #[test]
    fn collect_records_one_worker_run_across_capped_cycles() {
        // Two capped cycles and one release count one execution
        // once: the run timings record when the spawn clears, not
        // on every collect attempt — the cap-stopped cycles
        // re-collect the same run, and recording there would
        // count it three times.
        let (dir, mut queue, dry, workdir, completion, verdict) = muse_valid_setup_for(
            AgentBackend::Muse,
            "metrics-once-per-run",
            "completed",
            false,
        );
        write_muse_completion(&workdir, &completion);
        write_muse_verdict(&workdir, &verdict);
        let metrics = Metrics::new();
        let gateway = leap_gateway();
        let executor = DryRunExecutor;
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
        let inspector = FakeInspector::new();
        let mut config = test_config();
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
        let worker =
            Worker::new(&gateway, &executor, "home:scarabeus_iv", &dry).with_metrics(&metrics);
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
        )
        .unwrap();
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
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
        let gateway = gateway_for_leap_foo();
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
            stable_crash_unknown(
                "Muse worker still running: stale (no progress for the worker limit)"
            ),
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
        let gateway = gateway_for_leap_foo();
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
        )
        .unwrap();
        // The same unknown again is attempt 2, past the
        // respawn cap of 1 — so the repeat escalates instead of
        // parking stuck again. A fresh fingerprint per cycle
        // would have reset the attempt to 1 and parked it.
        assert_eq!(report.escalated, 1);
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
        let gateway = gateway_for_leap_foo();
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
        let gateway = gateway_for_leap_foo();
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
        let gateway = gateway_for_leap_foo();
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
        let gateway = gateway_for_leap_foo();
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
        let gateway = gateway_for_leap_foo();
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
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
        )
        .unwrap();
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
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
        let mut observer =
            Observer::initialize(&settings, queue_path.to_str().unwrap(), &dry).unwrap();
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
        )
        .unwrap();
        assert!(report
            .outcomes
            .iter()
            .any(|o| o.package == "foo" && o.outcome == "pending-filing"));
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
    fn poll_maintained_scope_explicit_cli_list_needs_no_lookup() {
        let config = Config::default();
        assert_eq!(
            poll_maintained_login(&config, Some(&["foo".to_string()]), Some("alice")).unwrap(),
            None
        );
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
    fn poll_maintained_scope_missing_login_fails_closed() {
        let config = Config::default();
        let err = poll_maintained_login(&config, None, None).unwrap_err();
        assert!(err.contains("missing OBS credentials"), "{err}");
        assert!(err.contains("watch_all_packages"), "{err}");
        let err = poll_maintained_login(&config, None, Some("   ")).unwrap_err();
        assert!(err.contains("missing OBS credentials"), "{err}");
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
        let err =
            resolve_poll_maintained_packages_for_obs(&factory, &obs, None, None, &config, None)
                .unwrap_err();
        assert_eq!(err, MAINTAINED_PACKAGES_LOOKUP_FAILED);
    }

    #[test]
    fn poll_maintained_scope_for_obs_returns_git_failures_and_the_factory_list() {
        // The maintained scope is OBS ∪ git, and the Factory
        // list the scope fetched rides along so the candidate
        // build does not fetch it twice. A failed git read
        // records a partial failure instead of failing the pass.
        // `test_obs_client` carries Basic username "test".
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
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
                token: "test-token".to_string(),
            },
        )
        .unwrap();
        let config = Config::default();
        let scope = resolve_poll_maintained_packages_for_obs(
            &factory,
            &obs,
            Some(&gitea),
            None,
            &config,
            None,
        )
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
                "https://api.opensuse.org/group",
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
}
