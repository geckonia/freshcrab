use super::*;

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
    /// A swallowed stage presented rejected credentials this
    /// run (discovery/refresh/handover instance errors): the
    /// daemon trips its auth circuit breaker on it, so the
    /// credential is not re-presented every cycle.
    pub auth_rejected: Option<String>,
    /// The discovery sweep's coverage health: the daemon
    /// publishes it so a partial sweep banners in the UI
    /// instead of living only in the log. `None` when the pass
    /// ran no sweep.
    pub coverage: Option<crate::api_dto::CoverageHealthDto>,
    /// The review classification's health: the daemon
    /// publishes it so a ruleset that fails to load banners
    /// in the UI instead of living only in the log. `None`
    /// when the pass ran no classification.
    pub review_classification: Option<crate::api_dto::ReviewClassificationHealthDto>,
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
pub(crate) fn fold_submitter_report(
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
pub(crate) fn record_coverage_states(
    queue: &mut Queue,
    coverage: &WatchCoverage,
    dry_run: &DryRun,
) {
    // The entry index prepared once: the coverage loop asks
    // per package, never re-scanning every entry per package.
    let entries = EntryIndex::prepare(queue);
    for package_coverage in &coverage.packages {
        if entries
            .get(
                queue,
                &package_coverage.target,
                &package_coverage.package,
                "",
            )
            .is_none()
        {
            continue;
        }
        for (source, state) in &package_coverage.sources {
            if let Err(e) = queue.set_source_state_for_target(
                &package_coverage.target,
                &package_coverage.package,
                "",
                source,
                *state,
                dry_run,
            ) {
                eprintln!(
                    "updater discovery: cannot record source {source} state for {}: {e}",
                    package_coverage.package
                );
            }
        }
    }
}

/// Kill the containers of reclaimable spawns and distinct
/// dispatch-intent orphans before the reclaim clears their
/// records: a live agent must never survive its lock. Only live
/// mode kills: a dry reclaim lands in the shadow preview, so it
/// kills nothing. Every container-bearing run's derived
/// container (plus its recorded id and recorded name) is
/// inspected backend-agnostically: an opencode run, or any run
/// carrying a recorded container identity. A handover or
/// no-spawn run with no recorded identity has no container to
/// inspect — a deployment without podman (the shipped image, a
/// handover-only daemon) must not defer its reclaim on an
/// inspect that cannot run. A container already gone or exited
/// needs no kill; a running container is killed, and a kill
/// that fails for any reason other than the container already
/// being gone defers the reclaim (the lock is heartbeated, so
/// `reclaim_stale` below skips the entry and the next cycle
/// retries the kill, unless the entry escalates for triage in
/// the same pass — then a human re-queues it before any retry)
/// — reclaiming anyway would orphan a live agent with no
/// record.
/// A podman outage (inspect error) defers the same way: an
/// unprovable container is treated as alive.
pub(crate) fn kill_reclaimable_spawns(
    queue: &mut Queue,
    now: u64,
    dry_run: &DryRun,
    inspector: &dyn ContainerInspector,
) {
    if !dry_run.live() || queue.is_shadow() {
        return;
    }
    for (target, package, instance, spawn) in queue.reclaimable_spawns(now) {
        if !spawn.container_bearing() {
            continue;
        }
        // Backend-agnostic identity set, like the orphan-stop
        // authority: the derived container name plus the
        // recorded id and recorded name — a record carrying a
        // container identity may still have that container
        // after a backend/config change, and a name-only or
        // renamed recorded container stands under its
        // recorded name. An invalid run id derives no
        // identity: defer, never reclaim past it.
        let Some(targets) = spawn.container_targets() else {
            eprintln!(
                "reclaim: {package}: run id {:?} is not a valid container component; deferring reclaim",
                spawn.run_id
            );
            defer_reclaim(queue, &target, &package, &instance, now, dry_run);
            continue;
        };
        for container in &targets {
            let running = match inspector.inspect(container) {
                Ok(ContainerState::Running) => true,
                Ok(_) => false,
                Err(e) => {
                    eprintln!("reclaim: {package}: podman inspect failed: {e}; deferring reclaim");
                    defer_reclaim(queue, &target, &package, &instance, now, dry_run);
                    continue;
                }
            };
            if !running {
                continue;
            }
            match inspector.kill_force(container) {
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
                    defer_reclaim(queue, &target, &package, &instance, now, dry_run);
                }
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
pub(crate) fn defer_reclaim(
    queue: &mut Queue,
    target: &crate::target::Target,
    package: &str,
    instance: &str,
    now: u64,
    dry_run: &DryRun,
) {
    if let Err(e) = queue.heartbeat_entry_for_target(
        target,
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

/// Joined direct canary verification before the OBS/Gitea
/// stage of the same kind acts: the canary window is shared
/// across every forge, so a GitHub/GitLab-held canary must
/// verify before OBS/Gitea spend past it, not after their
/// stage already paused on it. Same readiness/report-only
/// suppression as the direct stage itself — a suppressed
/// stage presents no credential.
pub(crate) fn verify_direct_canary_before_stage(
    stage_config: &Config,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut Queue,
    action_budget: &ActionBudget,
    kind: ReviewActionKind,
    stage: ReviewStage,
) {
    if stage_config.report_only || !review_stage_ready(stage_config, stage).unwrap_or(false) {
        return;
    }
    let review = ReviewQueue::new(queue);
    verify_direct_canaries(github, gitlab, &review, action_budget, kind);
}

/// Run one direct-forge (GitHub/GitLab) acting stage beside
/// its geectl counterpart, under the same stage readiness,
/// report-only suppression, ruleset, budget, and freshness.
/// A ruleset that fails to load acts on nothing.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_direct_stage(
    stage_config: &Config,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut Queue,
    review_ruleset_path: &str,
    dry_run: &DryRun,
    action_budget: &ActionBudget,
    freshness: &str,
    now: u64,
    request_changes: bool,
) {
    let stage = if request_changes {
        ReviewStage::RequestChanges
    } else {
        ReviewStage::Comment
    };
    if stage_config.report_only || !review_stage_ready(stage_config, stage).unwrap_or(false) {
        return;
    }
    let ruleset = match Ruleset::load(review_ruleset_path) {
        Ok(ruleset) => ruleset,
        Err(e) => {
            eprintln!("review queue direct stage failed: {e}");
            return;
        }
    };
    let mut review = ReviewQueue::new(queue);
    let (acted, planned, skipped, failed) = direct_stage(
        stage_config,
        github,
        gitlab,
        &mut review,
        &ruleset,
        dry_run,
        action_budget,
        Some(freshness),
        now,
        request_changes,
    );
    if let Err(e) = review.save(dry_run) {
        eprintln!("review queue: direct stage save failed: {e}");
    }
    if acted + planned + skipped + failed > 0 {
        eprintln!(
            "review queue: direct {} acted {acted}, planned {planned}, skipped {skipped}, failed {failed}",
            if request_changes {
                "request-changes"
            } else {
                "comment"
            }
        );
    }
}

/// The cap tail of a stage summary line: the kind's run/day
/// caps and the total run/day caps, formatted. The one cap tail:
/// the four stage summaries read it, so a cap wording change
/// lands once.
pub(crate) fn cap_tail(action_budget: &ActionBudget, kind: ReviewActionKind) -> String {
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
pub(crate) fn heartbeat_parked(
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
    if let Err(e) = queue.heartbeat_entry_for_target(
        &entry.target,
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
pub(crate) fn heartbeat_parked_log(
    queue: &mut Queue,
    entry: &QueueEntry,
    now: u64,
    dry_run: &DryRun,
) -> bool {
    if let Err(e) = heartbeat_parked(queue, entry, now, dry_run) {
        eprintln!(
            "collect: {}: heartbeat for parked entry failed: {e}; continuing with the next entry",
            entry.package
        );
        return true;
    }
    false
}

/// Keep a pre-routing park stamp's save failure local to its
/// entry: the stamp (cap-stopped finished, settlement
/// deferred) lands in memory before its save, and propagating
/// the error would abort collection before the entry's
/// heartbeat and outcome save — or, for a deferred settlement,
/// before every entry behind it in snapshot order. Nothing
/// has filed or routed yet, so the park stands in memory, the
/// failure rides the report's `save_failed` to the cycle-end
/// rescue save (see `finish_cycle`), and collection continues:
/// a later save in the cycle (or the rescue) persists the
/// stamp, and a crash before either re-collects the
/// un-stamped spawn next cycle.
pub(crate) fn park_stamp_save_or_log<E: std::fmt::Display>(
    report: &mut DispatchReport,
    entry: &QueueEntry,
    what: &str,
    result: Result<(), E>,
) {
    if let Err(e) = result {
        eprintln!(
            "collect: {}: {what} save failed: {e}; continuing collection",
            entry.package
        );
        report.save_failed = true;
    }
}

/// How a spawn's `started_at` stands against the run
/// backstop. An unparsable, zero, or future start cannot prove
/// the run
/// fresh, so it fails closed like an overrun — but it is
/// reported as invalid, never as a measured overrun.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SpawnStart {
    Fresh,
    OverBackstop,
    Invalid,
}

pub(crate) fn spawn_start(spawn: &SpawnRecord, now: u64, max_run_secs: u64) -> SpawnStart {
    match spawn.started_at.parse::<u64>() {
        Ok(started) if started != 0 && started <= now => {
            if now - started > max_run_secs {
                SpawnStart::OverBackstop
            } else {
                SpawnStart::Fresh
            }
        }
        _ => SpawnStart::Invalid,
    }
}

/// Why a still-running worker is being crashed: stale lock,
/// measured backstop overrun, and invalid start stay distinct
/// in the operator-facing reason.
pub(crate) fn still_running_why(stale: bool, start: SpawnStart) -> &'static str {
    match (stale, start) {
        (true, SpawnStart::OverBackstop) => "stale and over max_run_secs",
        (true, SpawnStart::Invalid) => "stale and invalid or unknown started_at",
        (true, SpawnStart::Fresh) => "stale (no progress for the worker limit)",
        (false, SpawnStart::OverBackstop) => "over max_run_secs",
        (false, SpawnStart::Invalid) => "invalid or unknown started_at",
        (false, SpawnStart::Fresh) => unreachable!(),
    }
}

/// Park an entry whose broker operation is still in
/// flight after the container stopped: defer to the next
/// collect without age escalation. Escalating past the
/// backstop (or on an invalid `started_at`) would take
/// the entry out of the collect filter, so the retry
/// would never happen and the unfinished spawn would
/// keep its concurrency slot. The heartbeat keeps
/// reclaim from clearing the spawn beside the mutation
/// still landing, at any age.
pub(crate) fn park_broker_busy(
    queue: &mut Queue,
    entry: &QueueEntry,
    report: &mut DispatchReport,
    now: u64,
    dry_run: &DryRun,
) {
    eprintln!(
        "collect: {}: broker operation still in flight after the container stopped, leaving parked for the next collect",
        entry.package
    );
    // A failed heartbeat save rides the report, like every
    // other park; parking itself clears nothing, so the
    // caller's save decision reads only actual clears.
    if heartbeat_parked_log(queue, entry, now, dry_run) {
        report.save_failed = true;
    }
}

/// Park a spawned entry whose run state cannot be proven, or
/// escalate it once the park outlives the run backstop. Inside
/// `max_run_secs` the entry heartbeats (see
/// `heartbeat_parked_log`) so reclaim does not clear the spawn
/// while the run may still mutate the branch. Past the backstop
/// — or with an unparsable `started_at`, which cannot prove the
/// run fresh — heartbeating would defer reclaim forever, so the
/// entry escalates for triage instead: the spawn record stays
/// as evidence (an escalated entry is outside the collect and
/// reclaim scopes), the lock drops with the escalation, and the
/// reason names the park class, the run, and the backstop.
/// Returns `Ok(true)` when the entry escalated. A failed
/// escalation save rides the report's `save_failed` to the
/// cycle-end rescue save, like a failed heartbeat save; a failed
/// escalation itself aborts loudly. A cancelling or cancelled
/// entry never escalates here — escalation refuses both by
/// design (cancellation's bounded handling and explicit retry
/// own them) — so past the bound it parks without a heartbeat
/// instead of aborting the whole collect on that refusal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn park_or_escalate(
    queue: &mut Queue,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    report: &mut DispatchReport,
    now: u64,
    dry_run: &DryRun,
    max_run_secs: u64,
    park_reason: &str,
) -> Result<bool, String> {
    let start = spawn_start(spawn, now, max_run_secs);
    if start == SpawnStart::Fresh {
        if heartbeat_parked_log(queue, entry, now, dry_run) {
            report.save_failed = true;
        }
        return Ok(false);
    }
    if entry.cancelling() || entry.cancelled() {
        eprintln!(
            "collect: {}: {park_reason}; cancellation owns the entry, leaving parked",
            entry.package
        );
        return Ok(false);
    }
    let bound = match start {
        SpawnStart::OverBackstop => format!("parked past max_run_secs ({max_run_secs}s)"),
        SpawnStart::Invalid => "parked with an invalid or unknown started_at".to_string(),
        SpawnStart::Fresh => unreachable!(),
    };
    let reason = format!(
        "collect {bound}: {park_reason}; \
         run {} started_at {} — verify the worker before resuming",
        spawn.run_id, spawn.started_at
    );
    eprintln!("collect: {}: {reason}", entry.package);
    queue
        .escalate_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            &reason,
            dry_run,
        )
        .map_err(|e| format!("collect: {}: park escalation failed: {e}", entry.package))?;
    report.escalated += 1;
    report.outcomes.push(DispatchEntryOutcome {
        package: entry.package.clone(),
        forge: ForgeKind::Obs.as_str().to_string(),
        instance: entry.instance.clone(),
        outcome: "escalated".to_string(),
        reason,
        sr_id: None,
        forward: false,
    });
    if let Err(e) = record_dispatch_outcome(
        queue,
        dry_run,
        report.outcomes.last().expect("outcome just pushed"),
    ) {
        eprintln!(
            "collect: {}: park escalation save failed: {e}; continuing with the next entry",
            entry.package
        );
        report.save_failed = true;
    }
    Ok(true)
}

/// Re-arm the workdir disk watchdog for a spawned
/// container collect is leaving alive: the spawn armed it,
/// but the thread died with the daemon if the container
/// outlived a restart, and collect is the first cycle
/// that sees the container again. Beside a standing
/// watchdog the arm is a registry no-op, so every collect
/// cycle may call it. An arm that cannot stand the
/// watchdog up fails closed here: the container is
/// force-killed rather than left running with an
/// unbounded workdir bind mount, and the caller parks or
/// routes the entry by its own path. Returns whether the
/// container may stand (armed, or already armed).
/// Every container identity a spawn may stand under, for
/// watchdog arming: the resolved container, or the whole
/// union target set when collect cannot resolve it whole
/// (the same set the orphan stop kills by). A handover or
/// identity-less spawn arms nothing.
pub(crate) fn spawn_container_targets(spawn: &SpawnRecord) -> Vec<String> {
    match spawn.identity_resolution() {
        IdentityResolution::Container(container) => vec![container.to_string()],
        IdentityResolution::Mixed => {
            let Some(mut targets) = crate::queue::container_identity_targets(
                &spawn.run_id,
                spawn.container_id.as_deref(),
                spawn.container_name.as_deref(),
            ) else {
                return Vec::new();
            };
            for target in &spawn.extra_container_targets {
                if !target.is_empty() && !targets.iter().any(|value| value == target) {
                    targets.push(target.clone());
                }
            }
            targets
        }
        IdentityResolution::Handover(_) | IdentityResolution::None => Vec::new(),
    }
}

pub(crate) fn rearm_workdir_watchdog(
    inspector: &dyn ContainerInspector,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    container: &str,
) -> bool {
    let name = spawn.container_name.as_deref().unwrap_or(container);
    match inspector.arm_workdir_watchdog(std::path::Path::new(&spawn.workdir), container, name) {
        Ok(_) => true,
        Err(e) => {
            eprintln!(
                "collect: {}: workdir watchdog cannot re-arm for {container} ({e}); force-killing the container rather than run it unbounded",
                entry.package
            );
            match inspector.kill_force(container) {
                Ok(()) => {}
                Err(kill_e) if reports_missing_container(&kill_e) => {}
                Err(kill_e) => eprintln!(
                    "collect: {}: force-kill of unbounded container {container} failed: {kill_e}",
                    entry.package
                ),
            }
            false
        }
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
///   container may still mutate the branch — only inside the
///   `max_run_secs` backstop; past it the park escalates for
///   triage with the spawn kept (see `park_or_escalate`, which
///   bounds every heartbeat park the same way); a running
///   container that is fresh and within its backstop: leave
///   parked.
/// - running + stale (no progress for the worker limit) or over
///   `max_run_secs`: kill, then the crash path — except in the
///   drain modes (kill switch / report-only), which never kill:
///   the entry parks bounded like the inspect-error path
///   (heartbeat inside the backstop, escalate past it); a kill failure
///   leaves the entry parked, heartbeating the lock like the
///   inspect error — bounded by the same backstop, past which
///   the park escalates instead.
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
    gate: crate::live_gate::LiveGate,
) -> Result<DispatchReport, String> {
    collect_runs(
        queue, observer, config, dry_run, testing, worker, inspector, now, false, gate,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_runs(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    worker: &Worker<'_>,
    inspector: &dyn ContainerInspector,
    now: u64,
    cancellations_only: bool,
    gate: crate::live_gate::LiveGate,
) -> Result<DispatchReport, String> {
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
    // The router judges by the binding gate, not the cycle
    // snapshot: a Live -> Testing flip before collect holds
    // the result instead of reserving an SR slot under the
    // stale live gate.
    let router = CollectRouter::new(config, dry_run, gate).with_worker(worker);
    if crate::live_gate::MayAct::resolve(config, dry_run, testing).live_run() {
        if observer.is_some()
            || (queue.retire_charge.is_none()
                && queue
                    .pending_collection
                    .as_ref()
                    .is_none_or(|p| p.tokens.is_none()))
        {
            finish_pending_collection(queue, observer, dry_run, worker.metrics())?;
        }
        if let Some(obs) = observer.as_deref_mut() {
            crate::dispatcher::finish_dispatch_charge(queue, obs, dry_run, None)
                .map_err(|e| e.to_string())?;
        }
    }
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
                && (!cancellations_only || entry.needs_cancel_collection())
                && (entry.status == "pending" || entry.status == "in_progress")
        })
        .cloned()
        .collect();
    // Entries outside the collect filter (escalated or
    // blocked with the spawn kept for triage, or a
    // non-cancelling entry in a cancellations-only pass)
    // may still stand beside a live container collect
    // never inspects: re-arm its watchdog here, or a
    // daemon restart leaves that container's workdir
    // unbounded until a human triages the entry.
    for entry in queue.entries() {
        let in_collect_filter = entry.spawn_record.is_some()
            && (!cancellations_only || entry.needs_cancel_collection())
            && (entry.status == "pending" || entry.status == "in_progress");
        if in_collect_filter {
            continue;
        }
        if let Some(spawn) = entry.union_spawn_record() {
            for target in spawn_container_targets(&spawn) {
                rearm_workdir_watchdog(inspector, entry, &spawn, &target);
            }
        }
    }
    let mut cleared_any = false;
    for entry in &spawned {
        // The union spawn: a container identity or handover
        // path only the matching intent recorded is visible
        // to collect/cancellation beside the spawn's own.
        // Collect resolves exactly one identity whole (the
        // shared resolution): a mixed union parks bounded
        // with both records standing instead of routing and
        // clearing beside a container never inspected/killed
        // or a handover never revoked — reclaim/the guard
        // resolve the union, like a refused cancellation. A
        // cancelling mixed union (compaction can union one
        // under a standing cancellation) routes to the
        // cancellation handling below instead: inspect stops
        // no single identity beside the other, so it answers
        // Uncertain, NeedsReview past the bound — never the
        // park escalation, which refuses cancelling entries.
        let spawn_owned = entry
            .union_spawn_record()
            .expect("filtered on spawn_record");
        let spawn = &spawn_owned;
        use crate::queue::CancelPhase;
        let cancellation_run = entry.needs_cancel_collection();
        if cancellation_run
            && !crate::live_gate::MayAct::resolve(config, dry_run, testing).live_run()
        {
            continue;
        }
        let mixed_identity = match spawn.identity_resolution() {
            IdentityResolution::Handover(_) => !spawn.backend.is_handover(),
            IdentityResolution::Container(_) => spawn.backend != AgentBackend::Opencode,
            IdentityResolution::Mixed => true,
            // No identity at all: the backend branches below
            // park with their specific reason.
            IdentityResolution::None => false,
        };
        if mixed_identity && !entry.cancelling() {
            eprintln!(
                "collect: {}: mixed union identity collect cannot resolve whole, leaving parked",
                entry.package
            );
            // The park leaves a possible container alive
            // unbounded unless the watchdog stands: arm
            // every identity target the union may stand
            // under, like the orphan stop resolves them.
            for target in spawn_container_targets(spawn) {
                rearm_workdir_watchdog(inspector, entry, spawn, &target);
            }
            cleared_any |= park_or_escalate(
                queue,
                entry,
                spawn,
                &mut report,
                now,
                dry_run,
                max_run_secs,
                "mixed union identity collect cannot resolve whole",
            )?;
            continue;
        }
        let escalate_cancel = if entry.cancelling() {
            if !cancellation_run {
                continue;
            }
            let overdue = entry.cancellation.as_ref().is_some_and(|c| {
                c.phase == CancelPhase::NeedsReview
                    || now.saturating_sub(c.requested_at) >= max_run_secs
            });
            let alias = if spawn.backend.is_handover() {
                worker
                    .handover_alias(&entry.instance)
                    .inspect_err(|e| {
                        eprintln!(
                            "cancel: {}: cannot resolve handover instance: {}",
                            entry.package,
                            strip_newlines(&e.to_string())
                        );
                    })
                    .ok()
            } else {
                None
            };
            // A cancelling container collect leaves alive
            // (uncertain, parked) keeps its disk bound:
            // re-arm beside the cancellation handling,
            // beside every container target the spawn may
            // stand under — a cancelling mixed union
            // resolves no single container identity, and
            // its containers stand exactly as unbounded
            // past a restart as the mixed park's.
            for target in spawn_container_targets(spawn) {
                rearm_workdir_watchdog(inspector, entry, spawn, &target);
            }
            let mut phase = cancellation::inspect(
                queue,
                entry,
                spawn,
                inspector,
                dry_run,
                overdue,
                alias.as_deref(),
            )
            .map_err(|e| format!("cancel: {e}"))?;
            if overdue && phase == CancelPhase::Uncertain {
                phase = CancelPhase::NeedsReview;
            }
            let changed = queue
                .reconcile_cancel(entry, phase, now, dry_run)
                .map_err(|e| e.to_string())?;
            cleared_any |= changed;
            if changed
                && phase == CancelPhase::Cancelled
                && let Some(alias) = alias
                && let Some(path) = &spawn.handover_path
            {
                queue.pending_receipts.push(crate::queue::PendingReceipt {
                    path: path.clone(),
                    run_id: spawn.run_id.clone(),
                    backend: spawn.backend,
                    package: entry.package.clone(),
                    instance: entry.instance.clone(),
                    alias,
                });
            }
            if changed && phase == CancelPhase::NeedsReview {
                eprintln!(
                    "cancel: {} run {}: exit unconfirmed after {max_run_secs}s; check worker and watcher before retrying",
                    entry.package, spawn.run_id
                );
            }
            match phase {
                CancelPhase::Escalated => true,
                CancelPhase::Completed | CancelPhase::Failed => false,
                _ => continue,
            }
        } else {
            cancellation_run
                && entry
                    .cancellation
                    .as_ref()
                    .is_some_and(|c| c.phase == CancelPhase::Escalated)
        };
        if escalate_cancel {
            let outcome = WorkerOutcome::Escalated {
                reason: format!(
                    "run {} stopped during cancellation; verify the outcome before resuming",
                    spawn.run_id
                ),
                handoff: None,
            };
            cleared_any |= route_and_clear_spawn(
                queue,
                &router,
                observer,
                entry,
                outcome,
                None,
                &mut report,
                dry_run,
                worker.metrics(),
            )
            .map_err(|e| format!("cancel: {}: escalation failed: {e}", entry.package))?;
            continue;
        }
        // Worker::collect resolves the filing plan on the forge. Keep the spawn and
        // terminal evidence until a normal cycle can route and settle it.
        if cancellations_only {
            continue;
        }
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
                gate,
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
            if let IdentityResolution::Container(container) = spawn.identity_resolution() {
                rearm_workdir_watchdog(inspector, entry, spawn, container);
            }
            // No collector exists for this backend yet, so the
            // entry parks — but a stale lock would let reclaim
            // clear the spawn and requeue it while the run may
            // still mutate the branch: heartbeat inside the
            // `max_run_secs` backstop, escalate past it, like the
            // inspect-error and kill-failure paths.
            cleared_any |= park_or_escalate(
                queue,
                entry,
                spawn,
                &mut report,
                now,
                dry_run,
                max_run_secs,
                "backend has no collector",
            )?;
            continue;
        }
        let IdentityResolution::Container(container) = spawn.identity_resolution() else {
            eprintln!(
                "collect: {}: spawn record carries no container id or name, leaving parked",
                entry.package
            );
            // Same hazard as the backend path above: the container
            // is unknown, so its state cannot be proven — park
            // with a heartbeat inside the backstop (escalate past
            // it) so reclaim does not clear the spawn while the
            // run may still be alive.
            cleared_any |= park_or_escalate(
                queue,
                entry,
                spawn,
                &mut report,
                now,
                dry_run,
                max_run_secs,
                "spawn record carries no container id or name",
            )?;
            continue;
        };
        let state = match inspector.inspect(container) {
            Ok(state) => state,
            Err(e) => {
                eprintln!(
                    "collect: {}: podman inspect failed: {e}, leaving parked",
                    entry.package
                );
                // State unprovable, container possibly alive
                // past a daemon restart: the watchdog re-arm
                // is what bounds its workdir meanwhile (the
                // watchdog itself tolerates the inspect
                // error and still kills on a breach).
                rearm_workdir_watchdog(inspector, entry, spawn, container);
                // The entry stays spawned with a stale lock, and
                // reclaim (later this run) would clear the spawn
                // and requeue it while the container may still
                // mutate the branch: park with a heartbeat inside
                // the backstop, escalate past it.
                cleared_any |= park_or_escalate(
                    queue,
                    entry,
                    spawn,
                    &mut report,
                    now,
                    dry_run,
                    max_run_secs,
                    "podman inspect failed",
                )?;
                continue;
            }
        };
        // The crash reason, when the run died instead of
        // finishing: `None` takes the completion path.
        let crash_reason = match state {
            ContainerState::Running => {
                // The container stands alive past this
                // collect — fresh, stale, or draining — so
                // its disk bound must stand with it: re-arm
                // the watchdog the spawn armed (a no-op
                // beside a standing one, the restart repair
                // otherwise). An arm failure force-killed
                // the container in the helper; route the
                // crash instead of parking a dead run.
                if !rearm_workdir_watchdog(inspector, entry, spawn, container) {
                    Some("container force-killed: workdir disk watchdog cannot re-arm".to_string())
                } else {
                    let stale = entry.lock.as_ref().is_some_and(|lock| lock.is_stale(now));
                    // An unparsable started_at cannot prove the run
                    // fresh: fail closed like an overrun, reported
                    // as invalid. A record our own spawner wrote
                    // always parses — a malformed one is corruption,
                    // not a fresh run.
                    let start = spawn_start(spawn, now, max_run_secs);
                    if !stale && start == SpawnStart::Fresh {
                        continue;
                    }
                    if gate.drains() {
                        // Drain collect routes finished runs only:
                        // it never kills a still-running worker. The
                        // park is bounded like every other collect
                        // park: heartbeat inside the backstop,
                        // escalate past it with the spawn kept.
                        cleared_any |= park_or_escalate(
                            queue,
                            entry,
                            spawn,
                            &mut report,
                            now,
                            dry_run,
                            max_run_secs,
                            "drain collect: worker still running",
                        )?;
                        continue;
                    }
                    let why = still_running_why(stale, start);
                    match inspector.kill_force(container) {
                        Ok(()) => Some(format!("container still running: {why}")),
                        Err(e) => {
                            eprintln!(
                                "collect: {}: podman kill failed: {e}, leaving parked",
                                entry.package
                            );
                            // The kill failed, so the container may
                            // still be alive: park with a heartbeat
                            // inside the backstop (escalate past it),
                            // like the inspect-error path above.
                            cleared_any |= park_or_escalate(
                                queue,
                                entry,
                                spawn,
                                &mut report,
                                now,
                                dry_run,
                                max_run_secs,
                                "podman kill failed",
                            )?;
                            continue;
                        }
                    }
                }
            }
            ContainerState::Exited { exit_code: 0 } | ContainerState::Gone => None,
            // A validated completion can win the race even if the kill receipt was lost.
            ContainerState::Exited { .. }
                if cancellation_run
                    && queue
                        .find_for_target(&entry.target, &entry.package, &entry.instance)
                        .and_then(|e| e.cancellation.as_ref())
                        .is_some_and(|c| c.phase == CancelPhase::Completed) =>
            {
                None
            }
            ContainerState::Exited { exit_code } => {
                Some(format!("container exited with code {exit_code}"))
            }
        };
        // A crash disposition proved this collect persists
        // on the spawn before any deferral below: broker
        // quiescence can park routing, and by the next
        // collect the container reads Gone beside whatever
        // completion file stands — the stored disposition
        // still routes the crash, never the completion. A
        // completed cancellation's validated completion wins
        // the race, like the derived reason above.
        let cancellation_completed = cancellation_run
            && queue
                .find_for_target(&entry.target, &entry.package, &entry.instance)
                .and_then(|e| e.cancellation.as_ref())
                .is_some_and(|c| c.phase == CancelPhase::Completed);
        let crash_reason = if cancellation_completed {
            None
        } else {
            crash_reason.or_else(|| spawn.crash_reason.clone())
        };
        if let Some(reason) = &crash_reason {
            cleared_any |= queue.record_spawn_crash_reason(
                &entry.target,
                &entry.package,
                &entry.instance,
                &spawn.run_id,
                reason,
                dry_run,
            );
        }
        // Filing can stay cap-held after Podman has confirmed the worker stopped.
        if dry_run.live() && !queue.is_shadow() {
            let broker_quiesced = crate::worker_broker::abandon(&spawn.run_id);
            // The container stop is confirmed, so egress cuts
            // either way: it never waits on the broker quiesce.
            crate::worker_egress::abandon(&spawn.run_id);
            if !broker_quiesced {
                // Unconfirmed: a broker mutation is still
                // executing beside the stopped container.
                // Park with the spawn record standing and
                // route nothing this cycle; the next collect
                // retries the quiesce against the same
                // registry entry instead of routing beside a
                // mutation still landing.
                park_broker_busy(queue, entry, &mut report, now, dry_run);
                continue;
            }
            crate::worker_log::stopped(&spawn.run_id);
        }
        if let Some(reason) = crash_reason {
            cleared_any |= route_crash_handoff(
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
                    cleared_any |= route_crash_handoff(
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
                    continue;
                }
            },
            Err(e) => {
                cleared_any |= route_crash_handoff(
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
                continue;
            }
        };
        reserve_grader_budget(worker, observer);
        let outcome = worker.collect(entry, queue, &completion);
        // Meter the grader spend before routing can abort:
        // the spend already happened, and the batch-end drain
        // an abort never reaches would drop it unmetered.
        drain_grader_spends(worker, observer, dry_run);
        if route_collected_outcome(
            queue,
            &router,
            observer,
            entry,
            outcome,
            Some(&completion),
            completion.has_tokens().then(|| completion.to_token_split()),
            false,
            &mut report,
            config,
            dry_run,
            gate,
            now,
            worker.metrics(),
        )? {
            cleared_any = true;
        }
    }
    // Persist the cleared spawn records (and the routings) before
    // dispatch runs: a run that aborts after collect must not
    // re-collect — and re-record the spend — on the next cycle.
    let cleanup = dry_run.live()
        && !config.kill_switch
        && (!queue.pending_marks.is_empty() || !queue.pending_receipts.is_empty());
    if cleared_any || cleanup {
        let durable = queue
            .save_with_durability(dry_run, cleanup)
            .map_err(|e| format!("collect: queue save failed: {e}"))?;
        if cleanup && !durable {
            report.save_failed = true;
            drain_grader_spends(worker, observer, dry_run);
            return Ok(report);
        }
    }
    if cleanup {
        let before = queue.pending_marks.len() + queue.pending_receipts.len();
        queue
            .pending_receipts
            .retain(|receipt| !cancellation::retire_receipt(receipt));
        queue.pending_marks.retain(|mark| {
            match mark_handover_collected(std::path::Path::new(&mark.path), &mark.run_id) {
                Ok(MarkCollectedOutcome::Marked | MarkCollectedOutcome::Gone) => false,
                Ok(MarkCollectedOutcome::NotCompleted) | Err(_) => {
                    eprintln!("collect: handover acknowledgement deferred");
                    report.save_failed = true;
                    true
                }
            }
        });
        if before != queue.pending_marks.len() + queue.pending_receipts.len() {
            queue.save(dry_run).map_err(|e| e.to_string())?;
        }
    }
    drain_grader_spends(worker, observer, dry_run);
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
pub(crate) fn escalate_revoked_finished_run(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    router: &CollectRouter<'_>,
    report: &mut DispatchReport,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    config: &Config,
    dry_run: &DryRun,
    gate: crate::live_gate::LiveGate,
    now: u64,
    metrics: Option<&Metrics>,
) -> Result<bool, String> {
    let workdir = std::path::Path::new(&spawn.workdir);
    let completion = match MuseCompletion::read_from_opt(workdir) {
        Ok(completion) => completion,
        Err(e) => {
            return route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("completion file unreadable: {e}"),
                dry_run,
                metrics,
            );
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
        return route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!("completion file invalid: {e}"),
            dry_run,
            metrics,
        );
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
        completion.has_tokens().then(|| completion.to_token_split()),
        false,
        report,
        config,
        dry_run,
        gate,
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
pub(crate) fn validate_collected_handover_completion(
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
pub(crate) fn convert_handover_completion(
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
pub(crate) fn collect_handover_entry(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    router: &CollectRouter<'_>,
    report: &mut DispatchReport,
    entry: &QueueEntry,
    spawn: &SpawnRecord,
    worker: &Worker<'_>,
    config: &Config,
    dry_run: &DryRun,
    gate: crate::live_gate::LiveGate,
    now: u64,
    max_run_secs: u64,
) -> Result<bool, String> {
    // The handover file is the run's liveness signal: the
    // watcher transitions it, the daemon reads it. No handover
    // path proves nothing, so the entry parks with a heartbeat
    // inside the backstop (escalates past it) like the opencode
    // inspect-error path — reclaim must not clear the spawn
    // while the run may still mutate the branch.
    let handover_paths = spawn.handover_paths();
    let Some(primary_handover_path) = handover_paths.first().cloned() else {
        eprintln!(
            "collect: {}: handover spawn record carries no handover path, leaving parked",
            entry.package
        );
        return park_or_escalate(
            queue,
            entry,
            spawn,
            report,
            now,
            dry_run,
            max_run_secs,
            "handover spawn record carries no handover path",
        );
    };
    // The handover is read at its live path: the watcher claims
    // by renaming, so the recorded path is gone after claim and
    // reading it directly strands every claimed run parked.
    // Absence of both variants parks without a heartbeat — the
    // run has no state to prove and will never progress, so
    // reclaim clears the spawn (see the absent arm below) — but
    // any other read failure is corruption, not absence, and
    // takes the crash path like an unreadable completion.
    // The collect gate parks a mixed union, so exactly one
    // recorded path stands here; the read still prefers a
    // file naming this run over the primary path's result,
    // which drives the absent/corrupt arms below unchanged.
    let mut chosen_path = primary_handover_path.clone();
    let mut chosen = HandoverFile::read_live(std::path::Path::new(&primary_handover_path));
    if !matches!(&chosen, Ok(handover) if handover.run_id == spawn.run_id) {
        for path in handover_paths.iter().skip(1) {
            let result = HandoverFile::read_live(std::path::Path::new(path));
            if matches!(&result, Ok(handover) if handover.run_id == spawn.run_id) {
                chosen_path = path.clone();
                chosen = result;
                break;
            }
        }
    }
    let handover_path = chosen_path.as_str();
    let mut handover = match chosen {
        Ok(handover)
            if entry.needs_cancel_collection()
                && !worker.handover_alias(&entry.instance).is_ok_and(|alias| {
                    cancellation::matches_handover(entry, spawn, &alias, &handover)
                }) =>
        {
            eprintln!(
                "collect: {}: cancellation handover identity changed, leaving parked",
                entry.package
            );
            return Ok(false);
        }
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
            return route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("handover file unreadable: {e}"),
                dry_run,
                worker.metrics(),
            );
        }
    };
    // A run-id mismatch is permanent corruption (per-run UUID
    // paths; the watcher never rewrites run_id), not a race to
    // wait out: parking it heartbeats, so reclaim never clears
    // it. Log both ids and crash with the stable unknown, so
    // the per-fingerprint respawn cap can trip.
    if handover.run_id != spawn.run_id {
        return route_crash_handoff(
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
        );
    }
    // A failed handover is the watcher's terminal stop without a
    // completion file: the crash path, per the design.
    if handover.state == HANDOVER_STATE_FAILED {
        return route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            "handover state is failed: the watcher reported a terminal stop without a completion file",
            dry_run,
            worker.metrics(),
        );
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
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &spawn.run_id,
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
                        gate,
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
                return route_crash_handoff(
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
                );
            }
            Ok(fresh) if fresh.state == HANDOVER_STATE_FAILED => {
                return route_crash_handoff(
                    queue,
                    router,
                    observer,
                    report,
                    entry,
                    &spawn.workdir,
                    "handover state is failed: the watcher reported a terminal stop without a completion file",
                    dry_run,
                    worker.metrics(),
                );
            }
            Err(HandoverReadError::Other(e)) => {
                return route_crash_handoff(
                    queue,
                    router,
                    observer,
                    report,
                    entry,
                    &spawn.workdir,
                    &format!("handover file unreadable: {e}"),
                    dry_run,
                    worker.metrics(),
                );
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
                    gate,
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
            return route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &format!("completion file unreadable: {e}"),
                dry_run,
                worker.metrics(),
            );
        }
    };
    let Some(completion) = completion else {
        // No completion yet. The watcher marked the pair complete
        // but the file is gone: fail closed on the crash path
        // instead of parking a run the watcher already attested
        // as finished.
        if handover.state == HANDOVER_STATE_COMPLETED {
            return route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                "handover state is completed but the completion file is missing",
                dry_run,
                worker.metrics(),
            );
        }
        let stale = entry.lock.as_ref().is_some_and(|lock| lock.is_stale(now));
        // An unparsable started_at cannot prove the run fresh:
        // fail closed like an overrun, reported as invalid,
        // like the opencode path.
        let start = spawn_start(spawn, now, max_run_secs);
        if !stale && start == SpawnStart::Fresh {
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
            &entry.target,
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
        let why = still_running_why(stale, start);
        // The crash reason names the backend that is still
        // running: the Muse wording is frozen (it is a handoff
        // fingerprint), and the external worker gets its own
        // name instead of inheriting it.
        let backend_name = match spawn.backend {
            AgentBackend::Muse => "Muse",
            AgentBackend::External => "external",
            other => other.as_str(),
        };
        return route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!("{backend_name} worker still running: {why}"),
            dry_run,
            worker.metrics(),
        );
    };
    // A present completion validates against the spawn and the
    // entry (shapes, timestamps, null tokens/model): a worker
    // that died without attesting takes the crash path, like the
    // opencode invalid completion.
    if let Err(e) = validate_collected_handover_completion(&completion, spawn, entry) {
        return route_crash_handoff(
            queue,
            router,
            observer,
            report,
            entry,
            &spawn.workdir,
            &format!("completion file invalid: {e}"),
            dry_run,
            worker.metrics(),
        );
    }
    // The verdict sidecar: a present but malformed sidecar fails
    // the read and the run takes the crash path — it escalates
    // fail-closed instead of filing on an unproven verdict.
    // Absent parks: the watcher spawns the delegate.
    let sidecar = match read_verdict_sidecar(workdir) {
        Ok(None) if handover.state == HANDOVER_STATE_COMPLETED => {
            Err("handover state is completed but the verdict sidecar is missing".to_string())
        }
        Ok(sidecar) => Ok(sidecar),
        Err(e) => Err(format!("verdict file unreadable: {e}")),
    };
    let sidecar = match sidecar {
        Ok(sidecar) => sidecar,
        Err(reason) => {
            if spawn.backend == AgentBackend::External && completion.has_tokens() {
                return route_collected_outcome(
                    queue,
                    router,
                    observer,
                    entry,
                    crash_outcome(entry, &spawn.workdir, &reason),
                    None,
                    Some(completion.to_token_split()),
                    handover.state == HANDOVER_STATE_COMPLETED,
                    report,
                    config,
                    dry_run,
                    gate,
                    now,
                    worker.metrics(),
                );
            }
            return route_crash_handoff(
                queue,
                router,
                observer,
                report,
                entry,
                &spawn.workdir,
                &reason,
                dry_run,
                worker.metrics(),
            );
        }
    };
    // The sidecar is only trusted once the watcher attested the
    // pair (handover state `completed`): the delegate is spawned
    // by the watcher, so a verdict present while the run is still
    // `working` may be the worker's own forgery — it parks
    // (heartbeat inside the backstop, escalation past it) until
    // the watcher marks the pair complete. The grader binding in
    // the merge is the second half of that boundary.
    if sidecar.is_some() && handover.state != HANDOVER_STATE_COMPLETED {
        eprintln!(
            "collect: {}: verdict sidecar present but handover state is {}, leaving parked until the watcher attests the pair",
            entry.package, handover.state
        );
        return park_or_escalate(
            queue,
            entry,
            spawn,
            report,
            now,
            dry_run,
            max_run_secs,
            "verdict sidecar present but unattested",
        );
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
            return park_or_escalate(
                queue,
                entry,
                spawn,
                report,
                now,
                dry_run,
                max_run_secs,
                "handover merge parked",
            );
        }
        MuseVerdictMerge::Escalated {
            reason: _,
            verdict: Some(verdict),
        } => {
            // NO-GO: convert the pair to the opencode shape and
            // let Worker::collect record the verdict and build the
            // ocr-review handoff, exactly like the opencode NO-GO.
            let converted = convert_handover_completion(&completion, verdict, spawn.backend)?;
            reserve_grader_budget(worker, observer);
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
            reserve_grader_budget(worker, observer);
            (worker.collect(entry, queue, &converted), Some(converted))
        }
    };
    // Meter the grader spend before routing can abort, like
    // the opencode collect path.
    drain_grader_spends(worker, observer, dry_run);
    let tokens = (spawn.backend == AgentBackend::External && completion.has_tokens())
        .then(|| completion.to_token_split());
    route_collected_outcome(
        queue,
        router,
        observer,
        entry,
        outcome,
        converted.as_ref(),
        tokens,
        handover.state == HANDOVER_STATE_COMPLETED,
        &mut *report,
        config,
        dry_run,
        gate,
        now,
        worker.metrics(),
    )
}

/// What one collected run's spawn-to-collect dwell decides:
/// record it, skip it silently, or skip it with one log line.
/// Pure, so the silent-vs-logged distinction is testable: the
/// end-to-end tests can only see whether a dwell observation was
/// recorded, which cannot tell a silent skip from a logged one,
/// nor the ordering guard from the checked arithmetic (an
/// out-of-order duration underflows either way). Pinning the
/// decision itself closes both gaps.
pub(crate) enum SpawnToCollectTiming {
    /// Record this many milliseconds as the dwell observation.
    Record(u64),
    /// Skip silently: an unparsable or out-of-order start.
    SkipSilently,
    /// Skip with one log line: the duration is unrepresentable.
    SkipWithLog,
}

pub(crate) fn spawn_to_collect_timing(started_at: &str, now: u64) -> SpawnToCollectTiming {
    let Ok(started) = started_at.parse::<u64>() else {
        return SpawnToCollectTiming::SkipSilently;
    };
    if now < started {
        return SpawnToCollectTiming::SkipSilently;
    }
    match now
        .checked_sub(started)
        .and_then(|secs| secs.checked_mul(1000))
    {
        Some(duration_ms) => SpawnToCollectTiming::Record(duration_ms),
        None => SpawnToCollectTiming::SkipWithLog,
    }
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
/// skips the recording and logs once; an unparsable or out-of-order
/// start is skipped silently; the routing stands.
pub(crate) fn record_spawn_to_collect(
    metrics: &Metrics,
    spawn: &SpawnRecord,
    package: &str,
    now: u64,
) {
    match spawn_to_collect_timing(&spawn.started_at, now) {
        SpawnToCollectTiming::Record(duration_ms) => {
            metrics.record_observation(STAGE_SPAWN_TO_COLLECT, duration_ms, now);
        }
        SpawnToCollectTiming::SkipWithLog => {
            eprintln!(
                "collect: {package}: spawn_to_collect duration overflows milliseconds; skipping"
            );
        }
        SpawnToCollectTiming::SkipSilently => {}
    }
}

/// What one collected run's duration decides: record it, skip it
/// silently, or skip it with one log line. Pure, so the
/// silent-vs-logged distinction is testable: the end-to-end test
/// can only see whether a worker-run observation was recorded,
/// which cannot tell a silent skip from a logged one, nor the
/// ordering guard from the checked arithmetic (an out-of-order
/// duration underflows either way). Pinning the decision itself
/// closes both gaps.
pub(crate) enum CollectedRunTiming {
    /// Record this many milliseconds as the worker-run observation.
    Record(u64),
    /// Skip silently: an out-of-order or zero-start completion.
    SkipSilently,
    /// Skip with one log line: the duration is unrepresentable.
    SkipWithLog,
}

pub(crate) fn collected_run_timing(started_at: u64, finished_at: u64) -> CollectedRunTiming {
    if started_at == 0 || finished_at < started_at {
        return CollectedRunTiming::SkipSilently;
    }
    match finished_at
        .checked_sub(started_at)
        .and_then(|secs| secs.checked_mul(1000))
    {
        Some(duration_ms) => CollectedRunTiming::Record(duration_ms),
        None => CollectedRunTiming::SkipWithLog,
    }
}

/// Record one collected run's worker-run timing (spawn to
/// completion, from the completion file's timestamps) and its
/// reported rpmcrab counters. Called only once the spawn
/// cleared, so a cap-stopped collect that re-collects the same
/// run next cycle never records either twice: on the success
/// path from the caller, after the routing save lands, and on
/// a routing failure after mutation from
/// `route_and_clear_spawn`, where the retained clear makes the
/// run uncollectable — either way exactly once per run.
/// The counters record first, before the timing decision, so
/// they count even when the timing is skipped below. The
/// timing's seconds-to-ms conversion is checked: a completion's
/// timestamps are only validated nonzero and ordered, so a
/// far-future `finished_at` would otherwise wrap the product
/// past `u64::MAX`. An unrepresentable duration skips the
/// worker-run observation and logs once; an out-of-order or
/// zero-start completion skips that observation silently; the
/// filing stands.
pub(crate) fn record_collected_run(
    metrics: Option<&Metrics>,
    completion: &CompletionFile,
    entry: &QueueEntry,
    now: u64,
) {
    record_run_metrics(
        metrics,
        (completion.started_at, completion.finished_at),
        completion.rpmcrab_metrics.as_ref(),
        &entry.package,
        now,
    );
}

pub(crate) fn record_run_metrics(
    metrics: Option<&Metrics>,
    (started, finished): (u64, u64),
    reported: Option<&crate::api_dto::RpmcrabMetricsDto>,
    package: &str,
    now: u64,
) {
    let Some(metrics) = metrics else {
        return;
    };
    if let Some(reported) = reported {
        metrics.record_rpmcrab(reported);
    }
    match collected_run_timing(started, finished) {
        CollectedRunTiming::Record(duration_ms) => {
            metrics.record_observation(STAGE_WORKER_RUN, duration_ms, now);
        }
        CollectedRunTiming::SkipWithLog => {
            eprintln!(
                "collect: {}: worker_run duration overflows milliseconds ({}-{}s); skipping",
                package, finished, started
            );
        }
        CollectedRunTiming::SkipSilently => {}
    }
}

// Atomic replacement changes the inode. Bind to the configured destination, never a queue-supplied path.
pub(crate) fn check_collection_ledger(observer: &Observer, key: &str) -> Result<(), String> {
    let Some((bound, _)) = key.split_once(':') else {
        return Err("pending collection requires the original budget ledger".into());
    };
    if !observer.ledger_matches(bound)? {
        return Err("pending collection requires the original budget ledger".into());
    }
    Ok(())
}

pub(crate) fn retire_collection_charge(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    dry: &DryRun,
) -> Result<(), String> {
    let Some(key) = &queue.retire_charge else {
        return Ok(());
    };
    let observer = observer
        .as_deref_mut()
        .ok_or("charge retirement requires budget ledger")?;
    check_collection_ledger(observer, key)?;
    observer
        .retire_charge(key, dry)
        .map_err(|e| e.to_string())?;
    queue.retire_charge = None;
    queue.save(dry).map_err(|e| e.to_string())
}

pub(crate) fn finish_pending_collection(
    queue: &mut Queue,
    observer: &mut Option<&mut Observer>,
    dry: &DryRun,
    metrics: Option<&Metrics>,
) -> Result<(), String> {
    let Some(pending) = queue.pending_collection.clone() else {
        if queue.retire_charge.is_some()
            && !queue
                .save_with_durability(dry, true)
                .map_err(|e| e.to_string())?
        {
            return Err("collection acknowledgement directory sync failed".into());
        }
        return retire_collection_charge(queue, observer, dry);
    };
    // Also fsync on identical bytes after reopening a visible but uncertain rename.
    queue.save(dry).map_err(|e| e.to_string())?;
    let spawn = &pending.spawn;
    if let Some(tokens) = pending.tokens {
        let observer = observer
            .as_deref_mut()
            .ok_or("pending collection requires budget ledger")?;
        check_collection_ledger(observer, &pending.charge_key)?;
        let pricing = match pending.pricing {
            Some(pricing) => pricing,
            None => spawn
                .dispatch_charge
                .as_ref()
                .ok_or("pending collection missing original pricing")?
                .replay_pricing(observer)?,
        };
        observer
            .record_attributed_once(
                &pending.package,
                &pending.step,
                spawn.backend.as_str(),
                &pricing,
                tokens,
                dry,
                Some(&pending.charge_key),
            )
            .map_err(|e| e.to_string())?;
        if !crate::atomic::sync_parent(observer.path()) {
            return Err("collection ledger directory sync failed".into());
        }
    }
    let marks_before = queue.pending_marks.len();
    if spawn.backend.is_handover() {
        for path in spawn.handover_paths() {
            queue.pending_marks.push(crate::queue::PendingMark {
                path,
                run_id: spawn.run_id.clone(),
            });
        }
    }
    // Retire the shared-ledger key only after this queue can no longer replay the charge.
    queue.retire_charge = pending.tokens.map(|_| pending.charge_key.clone());
    let replay = queue.pending_collection.take();
    let durable = match queue.save_with_durability(dry, true) {
        Ok(durable) => durable,
        Err(error) => {
            queue.pending_marks.truncate(marks_before);
            queue.retire_charge = None;
            queue.pending_collection = replay;
            return Err(error.to_string());
        }
    };
    // A landed acknowledgement retries only retirement in this process.
    let now = now_unix();
    if let Some(metrics) = metrics {
        record_spawn_to_collect(metrics, spawn, &pending.package, now);
    }
    if let Some(times) = pending.timestamps {
        record_run_metrics(
            metrics,
            times,
            pending.rpmcrab_metrics.as_ref(),
            &pending.package,
            now,
        );
    }
    if !durable {
        return Err("collection acknowledgement directory sync failed".into());
    }
    retire_collection_charge(queue, observer, dry)
}

/// Route one collected outcome: the cap pre-check, the
/// spawn-clearing route, and the metered-spend commit, shared by
/// the opencode and Muse collectors — the two backends differ
/// only in how the outcome was produced, never in what routing
/// does with it. Returns `Ok(true)` when the spawn
/// was cleared (routed) and `Ok(false)` when the entry stays
/// parked with its spawn (cap-stopped). A rejected verdict can
/// leave validated usage but no converted completion to time.
/// Journaled runs emit metrics on acknowledgement, not on the
/// initial clear: routing and settlement may finish in different cycles.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route_collected_outcome(
    queue: &mut Queue,
    router: &CollectRouter<'_>,
    observer: &mut Option<&mut Observer>,
    entry: &QueueEntry,
    outcome: WorkerOutcome,
    completion: Option<&CompletionFile>,
    tokens: Option<crate::observer::TokenSplit>,
    mark_handover: bool,
    report: &mut DispatchReport,
    config: &Config,
    dry_run: &DryRun,
    gate: crate::live_gate::LiveGate,
    now: u64,
    metrics: Option<&Metrics>,
) -> Result<bool, String> {
    let dispatch = entry
        .spawn_record
        .as_ref()
        .and_then(|s| s.dispatch_charge.as_deref());
    let journal = dry_run.live() && (entry.needs_cancel_collection() || tokens.is_some());
    // One-shot collection may have inherited the daemon's single settlement slot.
    if journal && (queue.pending_collection.is_some() || queue.retire_charge.is_some()) {
        park_stamp_save_or_log(
            report,
            entry,
            "settlement deferral",
            queue.defer_settlement(entry, dry_run),
        );
        return Ok(false);
    }
    let mut settlement = None;
    if let Some(split) = tokens.filter(|_| journal || dispatch.is_some()) {
        // No observer: no ledger to settle against. Defer the
        // settlement, leaving the spawn for a run that carries one.
        let Some(observer) = observer.as_deref_mut() else {
            park_stamp_save_or_log(
                report,
                entry,
                "settlement deferral",
                queue.defer_settlement(entry, dry_run),
            );
            return Ok(false);
        };
        if dispatch.is_none() {
            observer
                .ensure_live_ledger(dry_run)
                .map_err(|e| e.to_string())?;
        }
        match observer.checked_collection_pricing(split, dispatch) {
            Ok(bound) => settlement = Some(bound),
            Err(error) => {
                eprintln!("collect: {}: deferring settlement: {error}", entry.package);
                park_stamp_save_or_log(
                    report,
                    entry,
                    "settlement deferral",
                    queue.defer_settlement(entry, dry_run),
                );
                return Ok(false);
            }
        }
    }
    // Cap pre-check, filing-kind aware (an SLE
    // maintenance-obs incident needs a slot like a submit; a
    // Gitea pull request needs none): a filing needs an SR
    // slot, and the cap is spent — cap-stop the entry instead
    // of routing it.
    // Routing would reserve, fail, and abort the whole
    // collect (spawn uncleared, spend already recorded). The
    // entry stays parked with its spawn and a heartbeat, so
    // reclaim does not clear it and requeue it while the
    // filing waits for the cap to reset; the next cycle
    // collects it again. Non-filing outcomes need no slot and
    // route normally. A held testing filing never consumes a
    // slot, so it is never cap-stopped (see dispatch).
    if matches!(&outcome, WorkerOutcome::ReadyToFile { filing, .. }
        if Queue::sr_bound_filing(entry, filing))
        && !gate.drains()
        && queue.no_sr_slot_left(config.daily_sr_cap)
        && !entry.testing_hold_applies(
            crate::live_gate::LiveGate::effective(entry.stamped_mode(), gate).holds_filing(),
        )
    {
        // The ReadyToFile outcome proves the worker finished:
        // stamp the spawn so the cap park keeps its filing
        // evidence without holding a dispatcher concurrency
        // slot as a live worker.
        park_stamp_save_or_log(
            report,
            entry,
            "finished stamp for cap-stopped entry",
            queue.mark_spawn_finished(entry, dry_run),
        );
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
        if let Err(e) = queue.heartbeat_entry_for_target(
            &entry.target,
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
    let staged_mark = !journal && dry_run.live() && mark_handover;
    let marks_before = queue.pending_marks.len();
    if staged_mark {
        let spawn = entry.union_spawn_record().expect("collecting spawn");
        for path in spawn.handover_paths() {
            queue.pending_marks.push(crate::queue::PendingMark {
                path,
                run_id: spawn.run_id.clone(),
            });
        }
    }
    if journal {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let mut spawn = entry.union_spawn_record().expect("collecting spawn");
        if !mark_handover {
            // A revoked, unattested run can carry usage but must never be marked collected.
            spawn.handover_path = None;
            spawn.extra_handover_paths.clear();
        }
        let identity = serde_json::to_vec(&(
            queue.path(),
            &entry.instance,
            &entry.package,
            entry.run_generation,
            &spawn.run_id,
        ))
        .map_err(|e| e.to_string())?;
        let mut charge_key = URL_SAFE_NO_PAD.encode(Sha256::digest(identity));
        let pricing = settlement.take().map(|(ledger, pricing)| {
            charge_key = format!("{ledger}:{charge_key}");
            pricing
        });
        queue.pending_collection = Some(crate::queue::PendingCollection {
            package: entry.package.clone(),
            charge_key,
            spawn,
            step: entry
                .lock
                .as_ref()
                .and_then(|l| l.step.clone())
                .unwrap_or_else(|| "worker".into()),
            tokens,
            pricing,
            timestamps: completion.map(|c| (c.started_at, c.finished_at)),
            rpmcrab_metrics: completion.and_then(|c| c.rpmcrab_metrics.clone()),
        });
    }
    let routed = route_and_clear_spawn(
        queue,
        router,
        observer,
        entry,
        outcome,
        completion,
        &mut *report,
        dry_run,
        metrics.filter(|_| !journal),
    )
    .map_err(|e| {
        if queue
            .find_for_target(&entry.target, &entry.package, &entry.instance)
            .is_some_and(|e| e.spawn_record.is_some())
        {
            if journal {
                queue.pending_collection = None;
            } else if staged_mark {
                queue.pending_marks.truncate(marks_before);
            }
        }
        format!("collect: {}: routing failed: {e}", entry.package)
    })?;
    if !routed {
        // Broker-busy deferral: the spawn stands, so the
        // staged journal/mark for this routing unwinds and
        // the next cycle re-collects the entry whole.
        if journal {
            queue.pending_collection = None;
        } else if staged_mark {
            queue.pending_marks.truncate(marks_before);
        }
        return Ok(false);
    }
    if journal {
        finish_pending_collection(queue, observer, dry_run, metrics)?;
        return Ok(true);
    }
    if let Some(completion) = completion {
        record_collected_run(metrics, completion, entry, now_unix());
    }
    if !dry_run.live()
        && let Some((split, observer)) = tokens.zip(observer.as_deref_mut())
    {
        let pricing = settlement
            .map(|(_, pricing)| pricing)
            .unwrap_or_else(|| observer.collection_pricing(observer.action_unit_model()));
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
        if let Err(e) = observer.record_attributed_once(
            &entry.package,
            &step,
            backend,
            &pricing,
            split,
            dry_run,
            None,
        ) {
            eprintln!(
                "collect: {}: metered spend not recorded: {e}; the estimate stands",
                entry.package
            );
        }
    }
    Ok(true)
}
/// Route one collected outcome and clear the spawn record before
/// the routing save lands, so the routed + cleared state persists
/// in a single save: a crash or save failure between a route
/// save and a later clear save would leave a routed-but-spawned
/// entry behind, and re-collecting it would rebuild the crash
/// handoff with attempt+1 and escalate instead of parking stuck.
/// The router never reads the queue's spawn record (it routes the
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
/// For non-journaled runs, the timing samples and reported rpmcrab
/// counters record once per retained clear: the
/// spawn-to-collect dwell records here on the clear, and the
/// worker run and the counters record from the completion when
/// the collect carries one (the crash handoff has none, and a
/// merge-Escalated outcome without a converted completion
/// likewise carries no run to time and no counters to count) —
/// in the caller after the routing save lands on the normal
/// route, and here on a routing failure after mutation, where
/// the retained clear makes the run uncollectable and the
/// caller exits on the error. Every collect path that clears a
/// spawn flows through this function, so the dwell records
/// once per run on the normal route, the None-completion
/// route, and the crash handoff alike, and the worker run and
/// counters once per run whenever a completion is carried —
/// including that routing failure, which keeps the spawn
/// cleared for the rescue to persist — and never on a
/// cap-stopped collect (which returns before this function
/// runs) or a rolled-back one (the spawn is restored, so the
/// next cycle re-collects the run and records then). The
/// metered spend never records here: it
/// commits only in the caller, after the routing save lands. The
/// samples end at collection: the dwell reads a fresh timestamp
/// at the recording point, not the pipeline-start clock the caller
/// passes for its decisions, so discovery and delta watch between
/// pipeline start and collection count toward the run's dwell.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route_and_clear_spawn(
    queue: &mut Queue,
    router: &CollectRouter<'_>,
    observer: &Option<&mut Observer>,
    entry: &QueueEntry,
    outcome: WorkerOutcome,
    completion: Option<&CompletionFile>,
    report: &mut DispatchReport,
    dry_run: &DryRun,
    metrics: Option<&Metrics>,
) -> Result<bool, QueueError> {
    if dry_run.live() {
        crate::obs_build::finish(queue, entry, crate::queue::now_unix(), dry_run);
    }
    let original = queue
        .find_for_target(&entry.target, &entry.package, &entry.instance)
        .cloned()
        .map(|mut live| {
            // Undo staged OCR evidence without undoing a cancellation reconciled since the snapshot.
            if live.blocked_ocr.is_some() {
                live.blocked_ocr.clone_from(&entry.blocked_ocr);
                live.ocr_verdict.clone_from(&entry.ocr_verdict);
                if live.cancellation == entry.cancellation {
                    live.updated_at.clone_from(&entry.updated_at);
                }
            }
            live
        });
    let taken = match queue.take_spawn_for_route(
        &entry.target,
        &entry.package,
        &entry.instance,
        dry_run,
    )? {
        crate::queue::SpawnTake::Taken(spawn, revoked_at) => Some((*spawn, revoked_at)),
        crate::queue::SpawnTake::Absent => None,
        // A broker operation is still in flight past the
        // quiesce bound: the spawn stands, routing defers
        // to the next cycle, and the collect loop routes
        // the remaining entries instead of aborting.
        crate::queue::SpawnTake::BrokerBusy(run_id) => {
            eprintln!(
                "collect: {}: broker operation for run {run_id} still in flight; routing deferred, spawn stands",
                entry.package
            );
            return Ok(false);
        }
    };
    // The baseline is the post-clear state: the clear itself
    // takes the spawn and the revocation timestamp, so a
    // pre-clear snapshot would read the clear as a mutation.
    let cleared = queue
        .find_for_target(&entry.target, &entry.package, &entry.instance)
        .cloned();
    let result = router.route(queue, observer, entry, outcome, report);
    if let Err(e) = &result {
        let mutated = match (
            &cleared,
            queue.find_for_target(&entry.target, &entry.package, &entry.instance),
        ) {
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
            // The caller skips worker timing and tool counters on error; dwell is recorded below.
            if let Some(completion) = completion {
                record_collected_run(metrics, completion, entry, now_unix());
            }
        } else if let Some((spawn, revoked_at)) = taken {
            let run_id = spawn.run_id.clone();
            if let Err(rollback) = queue.rollback_collect_spawn(
                original.as_ref().unwrap_or(entry),
                spawn,
                revoked_at,
                dry_run,
            ) {
                crate::worker_log::finish(entry, &run_id);
                eprintln!(
                    "collect: {}: could not roll back the spawn record after a routing failure: {rollback}",
                    entry.package
                );
            }
            return result.map(|()| true);
        }
    }
    if let Some((spawn, _)) = taken {
        crate::worker_log::finish(entry, &spawn.run_id);
        if let Some(metrics) = metrics {
            record_spawn_to_collect(metrics, &spawn, &entry.package, now_unix());
        }
        queue.cleanup_spawn_target(&spawn, dry_run);
    }
    result.map(|()| true)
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
pub(crate) fn route_crash_handoff(
    queue: &mut Queue,
    router: &CollectRouter<'_>,
    observer: &Option<&mut Observer>,
    report: &mut DispatchReport,
    entry: &QueueEntry,
    workdir: &str,
    reason: &str,
    dry_run: &DryRun,
    metrics: Option<&Metrics>,
) -> Result<bool, String> {
    route_and_clear_spawn(
        queue,
        router,
        observer,
        entry,
        crash_outcome(entry, workdir, reason),
        None,
        report,
        dry_run,
        metrics,
    )
    .map_err(|e| format!("collect: {}: crash routing failed: {e}", entry.package))
}

pub(crate) fn crash_outcome(entry: &QueueEntry, workdir: &str, reason: &str) -> WorkerOutcome {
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
    let mut handoff = HandoffRecord::from_entry(
        entry,
        HandoffKind::Llm,
        &step,
        Vec::new(),
        &unknown,
        &format!("{workdir}/{LOG_FILE}"),
        None,
    );
    handoff.crash_log_run_id = entry
        .spawn_record
        .as_ref()
        .filter(|spawn| spawn.workdir == workdir)
        .map(|spawn| spawn.run_id.clone());
    WorkerOutcome::Stuck { handoff }
}

/// The stable crash class for a crash reason: the completion-file
/// reasons embed the run id and the workdir path in their detail,
/// so the raw reason is a fresh fingerprint every cycle. The class
/// keeps the respawn cap honest — the same bad completion is the
/// same unknown again — while the full reason is logged (see
/// `route_crash_handoff`) and the evidence pointer names the log
/// that holds it. The running/exited reasons are already stable
/// (a fixed phrase, an exit code), so they pass through.
pub(crate) fn stable_crash_unknown(reason: &str) -> String {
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
pub(crate) fn fold_collect_report(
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
/// cycles at the 10-minute watcher cadence. A
/// handover still `requested` past it, with no fresh watcher
/// liveness signal, means the watcher never claimed it — the
/// backend is down. The configured per-backend window
/// (`AgentSettings::claim_window_secs`) is what the check reads;
/// this is the default it falls back to. Test-only: the name
/// the tests below use for the default window.
#[cfg(test)]
pub(crate) const MUSE_CLAIM_WINDOW_SECS: u64 = crate::config::DEFAULT_CLAIM_WINDOW_SECS;

/// The review-handover dispatch directory for this store:
/// the shadow fork (`handover.dry-run`) for a shadow store,
/// never the live handover dir a live watcher claims from.
pub(crate) fn review_handover_dir(queue: &Queue) -> Result<std::path::PathBuf, String> {
    absolute_queue_dir(
        queue
            .handover_dir()
            .map_err(|e| format!("cannot resolve queue data dir: {e}"))?,
    )
}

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
pub(crate) fn handover_backend_down(
    queue: &Queue,
    dry_run: &DryRun,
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
    match queue.handover_dir_for(dry_run) {
        Some(Ok(dir)) => {
            if crate::handover::watcher_liveness_fresh(&dir, backend, now, claim_window_secs) {
                return false;
            }
        }
        Some(Err(e)) => {
            eprintln!(
                "{} backend check: cannot resolve queue data dir ({e}); falling back to the handover-age rule",
                backend.as_str()
            );
        }
        // Gate/namespace mismatch: neither fork's signal is
        // this run's; the age rule decides.
        None => {}
    }
    for entry in queue.entries() {
        if entry.status != "in_progress" && entry.status != "pending" {
            continue;
        }
        let Some(spawn) = entry.union_spawn_record() else {
            continue;
        };
        if spawn.backend != backend {
            continue;
        }
        let Some(path) = spawn
            .handover_paths()
            .into_iter()
            .find(|path| std::path::Path::new(path).exists())
        else {
            continue;
        };
        let path = path.as_str();
        let handover = match HandoverFile::read_from(std::path::Path::new(path)) {
            Ok(handover) => handover,
            // Claimed, archived, or removed: the watcher is working
            // (or reclaim cleaned up) — not a down signal. A
            // rename landing between the path pick and the read
            // reads NotFound here, never a spurious unreadable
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
pub(crate) fn handover_grader_names_run(grader: &str, run_id: &str) -> bool {
    match grader.rsplit_once(':') {
        Some((identity, run)) => !identity.is_empty() && run == run_id,
        None => false,
    }
}

/// The executor the dispatcher drives: the `agent:` section's
/// backend picks it, with fallback on backend-down.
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
#[cfg(test)]
pub(crate) fn executor_for_dispatch(
    config: &Config,
    queue: &Queue,
    dry_run: &DryRun,
    now: u64,
) -> Result<Box<dyn UpdateExecutor>, String> {
    executor_for_dispatch_with_state(config, queue, dry_run, now, &std::sync::Arc::default())
}

pub(crate) fn executor_for_dispatch_with_state(
    config: &Config,
    queue: &Queue,
    dry_run: &DryRun,
    now: u64,
    broker_state: &std::sync::Arc<crate::worker_broker::BrokerState>,
) -> Result<Box<dyn UpdateExecutor>, String> {
    let Some(agent) = &config.agent else {
        return Ok(Box::new(DryRunExecutor));
    };
    // The handover checks read handover files, so they run
    // only when the selected backend can fall back to or from a
    // handover backend.
    let handover_down = |backend| {
        handover_backend_down(
            queue,
            dry_run,
            now,
            backend,
            agent.claim_window_secs(backend),
        )
    };
    let opencode_down = queue.llm_backend_outage().is_some();
    match agent.backend {
        AgentBackend::Opencode => Ok(opencode_executor_with_state(agent, broker_state)),
        AgentBackend::Muse => {
            if !handover_down(AgentBackend::Muse) {
                Ok(Box::new(
                    HandoverExecutor::new(
                        handover_data_dir(queue)?,
                        Some(agent.clone()),
                        AgentBackend::Muse,
                        config.path.clone(),
                        queue.path().to_string(),
                    )
                    .with_shadow_store(queue.is_shadow()),
                ))
            } else if agent.opencode_configured() && !opencode_down {
                Ok(opencode_executor_with_state(agent, broker_state))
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
                Ok(Box::new(
                    HandoverExecutor::new(
                        handover_data_dir(queue)?,
                        Some(agent.clone()),
                        AgentBackend::External,
                        config.path.clone(),
                        queue.path().to_string(),
                    )
                    .with_shadow_store(queue.is_shadow()),
                ))
            } else if agent.opencode_configured() && !opencode_down {
                Ok(opencode_executor_with_state(agent, broker_state))
            } else {
                Ok(Box::new(DryRunExecutor))
            }
        }
        AgentBackend::Auto => {
            if !opencode_down {
                Ok(opencode_executor_with_state(agent, broker_state))
            } else if !handover_down(AgentBackend::Muse) {
                Ok(Box::new(
                    HandoverExecutor::new(
                        handover_data_dir(queue)?,
                        Some(agent.clone()),
                        AgentBackend::Muse,
                        config.path.clone(),
                        queue.path().to_string(),
                    )
                    .with_shadow_store(queue.is_shadow()),
                ))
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
pub(crate) fn opencode_executor_with_state(
    agent: &AgentSettings,
    broker_state: &std::sync::Arc<crate::worker_broker::BrokerState>,
) -> Box<dyn UpdateExecutor> {
    let mut agent = agent.clone();
    agent.backend = AgentBackend::Opencode;
    Box::new(LiveExecutor::with_podman(Some(agent)).with_broker_state(broker_state.clone()))
}

/// Run one full pipeline pass over `queue` with `config`.
///
/// The clients (`geectl_http`, `obs`, `factory`, `watcher`) are
/// built once by the caller and shared across passes; `packages`
/// scopes the watcher (`None` means the config's packages, or the
/// broad Factory default). `observer` is the daemon's budget
/// observer (`Some` on the daemon and one-shot paths): with one, each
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
pub(crate) fn filing_alias_for(instances: &[Instance], filing_url: &str) -> Option<String> {
    filing_instance_for(instances, filing_url).map(|instance| instance.alias.clone())
}
