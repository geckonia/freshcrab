use super::*;

/// Hours to wait before retrying a filing the server refused
/// transiently: an hour, so a transient outage does not spin the
/// filing every cycle while the cycle still moves on.
pub(crate) const RETRY_DELAY_SECS: u64 = 3600;

/// Consecutive validator refusals before the submitter escalates
/// instead of retrying: the first refusal plus two
/// hourly retries — about three hours for the packager (or the
/// LLM) to unblock the filing on its own. A deterministic refusal
/// never self-heals, so past this point a human owns it.
pub(crate) const VALIDATOR_REFUSAL_ESCALATE_AFTER: u32 = 3;

/// The re-spawn cap for the OCR fix loop: two re-spawns
/// per verdict fingerprint, then a human owns it. The
/// loop's own cap, not the dispatcher's
/// `handoff_max_respawns` (whose default is 1): a GO-with-nits
/// verdict needs its two fix attempts before it escalates.
pub(crate) const OCR_REVIEW_MAX_RESPAWNS: u32 = 2;

/// The lock owner the submitter files under: the filing lock it
/// takes before recording the filing intent.
pub(crate) const SUBMITTER_LOCK_OWNER: &str = "submitter";

/// Persist a mutated review view back into the queue store.
/// `ReviewQueue::new` clones the records, so a mutation is lost
/// unless the view is saved — every block that mutates records
/// calls this before the records go out of scope. A failed save
/// is an error, never a log line: the caller propagates it and
/// the run fails loudly instead of exiting 0 with a DUE,
/// escalation, or retry lost on disk.
pub(crate) fn save_reviews(reviews: &mut ReviewQueue, dry_run: &DryRun) -> Result<(), GeectlError> {
    reviews
        .save(dry_run)
        .map_err(|e| store_error(&format!("cannot save the review queue: {e}")))
}

/// `save_reviews` for an intent the caller POSTs behind: the
/// live directory sync must confirm before the write goes out.
pub(crate) fn save_reviews_durable(
    reviews: &mut ReviewQueue,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    reviews
        .save_durable(dry_run)
        .map_err(|e| store_error(&format!("cannot save the review queue: {e}")))
}

/// An authentication failure as a loud submitter error: the run
/// stops, nothing further files, and the message names the forge
/// and the remediation — the token is expired or rotated, so a
/// human refreshes the forge credentials and retries.
pub(crate) fn auth_error(forge: &'static str) -> GeectlError {
    GeectlError::new(
        ErrorKind::AuthFailed,
        format!(
            "submitter: authentication failed on the {forge} forge: the token is expired or rotated — refresh the {forge} credentials and retry; no filing was attempted after the failure"
        ),
    )
}

/// The submitter's counts for one run, folded into the pipeline
/// report by the caller.
#[derive(Debug, Default)]
pub struct SubmitterReport {
    pub direct_filed: usize,
    pub direct_planned: usize,
    pub direct_skipped: usize,
    /// Filings held in testing mode (work is real, nothing filed):
    /// counted apart from `direct_skipped`, so a held filing is
    /// visible in the counts instead of reading as a skip.
    pub direct_held: usize,
    pub forwards_evaluated: usize,
    pub forwards_filed: usize,
    pub forwards_planned: usize,
    pub forwards_skipped: usize,
    /// Per-forge skipped counts, keyed `"{forge}/{instance}"`:
    /// the same events the `direct_skipped` /
    /// `forwards_skipped` totals count, broken down by the (forge,
    /// instance) pair. The pipeline fold merges this into the
    /// dispatch report's per-forge map, so the folded map sums
    /// equal the folded `skipped` total.
    pub skipped_by_forge: BTreeMap<String, usize>,
    /// Direct filings stopped by the daily SR cap: counted apart
    /// from `direct_skipped`, so cap exhaustion is visible in the
    /// counts instead of folding into skips. The pipeline fold
    /// carries this into the dispatch report's `cap_stopped`
    /// (see `count_direct_cap_stopped`).
    pub direct_cap_stopped: usize,
    /// Per-forge cap-stop counts, keyed `"{forge}/{instance}"`:
    /// the same events the `direct_cap_stopped`
    /// / `forwards_cap_stopped` totals count, broken down by the
    /// (forge, instance) pair. The pipeline fold merges this into
    /// the dispatch report's per-forge map, so the folded map sums
    /// equal the folded `cap_stopped` total.
    pub cap_stopped_by_forge: BTreeMap<String, usize>,
    /// Forward candidates stopped by the daily SR cap (see
    /// `ForwardOutcome::CapStopped`): counted apart from the hour
    /// deferrals in `forwards_skipped`, so cap exhaustion is
    /// visible in the counts.
    pub forwards_cap_stopped: usize,
    /// Forward evaluations held in testing mode (work is real,
    /// nothing filed): counted apart from `forwards_skipped`, so
    /// a held forward is visible in the counts instead of
    /// vanishing into a silent return.
    pub forwards_held: usize,
    /// Per-entry outcomes, for the pipeline report: the dispatcher
    /// records every handed-off entry as `pending-filing`, so
    /// without these the stdout JSON would keep reporting filed
    /// entries as pending with no SR id.
    pub outcomes: Vec<SubmitterEntryOutcome>,
    /// Direct filings waiting on the OCR fix loop (GO with
    /// nits): parked with a handoff record for re-spawn with
    /// context. Folds into the dispatch report's `stuck`.
    pub direct_waiting_nits: usize,
    /// Entries and forward records the submitter escalated to a
    /// human (a dropped duplicate or unbuildable filing, an Ask
    /// verdict). Folds into the dispatch report's `escalated`.
    pub escalated: usize,
}

/// One entry's outcome in a submitter run, for the pipeline report.
/// The pipeline fold maps these onto the dispatch report's outcomes:
/// a direct filing replaces the dispatcher's `pending-filing`
/// outcome for the same package; a forward filing is appended (a
/// forward is a review record, not a queue entry, so it never
/// replaces a dispatch outcome for the package).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitterEntryOutcome {
    pub package: String,
    /// The forge this outcome's work belongs to (`ForgeKind::Obs`
    /// for direct filings and for forwards, whose candidates are
    /// OBS records only).
    pub forge: String,
    /// The instance this outcome's work belongs to (the entry's
    /// instance for a direct filing, the candidate's instance for
    /// a forward): the (forge, instance) pair is the key the
    /// per-forge counts aggregate on.
    pub instance: String,
    /// `filed`, `planned`, `skipped`, `escalated`, or `held`.
    pub outcome: String,
    /// Why (for skipped/escalated), or the SR id (for filed).
    pub reason: String,
    /// The OBS request id, when an SR was filed.
    pub sr_id: Option<String>,
    /// True for forward filings: appended, never replacing.
    pub forward: bool,
}

impl SubmitterReport {
    /// Count one skipped direct filing, for the (forge, instance)
    /// pair: the `direct_skipped` total and its per-forge count
    /// move together.
    pub(crate) fn count_direct_skipped(&mut self, forge: &str, instance: &str) {
        self.direct_skipped += 1;
        *self
            .skipped_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default() += 1;
    }

    /// Count one direct filing stopped by the daily SR cap, for
    /// the (forge, instance) pair: the `direct_cap_stopped` total
    /// and its per-forge count move together, like the skipped
    /// accounting above.
    pub(crate) fn count_direct_cap_stopped(&mut self, forge: &str, instance: &str) {
        self.direct_cap_stopped += 1;
        *self
            .cap_stopped_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default() += 1;
    }

    /// Count one skipped forward evaluation, for the (forge,
    /// instance) pair: the `forwards_skipped` total and its
    /// per-forge count move together.
    pub(crate) fn count_forward_skipped(&mut self, forge: &str, instance: &str) {
        self.forwards_skipped += 1;
        *self
            .skipped_by_forge
            .entry(forge_dispatch_key(forge, instance))
            .or_default() += 1;
    }
}

/// Run both halves of the submitter queue: file the pending direct
/// filings, then evaluate the forward rules on the review records.
/// Never fails the whole run for one item: a bad filing is dropped,
/// escalated, or deferred, and the run moves on. An authentication
/// failure stops the run with an error (see [`is_auth_error`]),
/// and so does a failed queue save: either way the caller fails
/// loudly (non-zero exit) instead of folding a partial report
/// into an Ok.
#[cfg(test)]
pub fn run_submitter(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    testing: bool,
) -> Result<SubmitterReport, GeectlError> {
    run_submitter_in_scope(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        crate::live_gate::MayAct::resolve(config, dry_run, testing),
        crate::queue::EntryMembership::Unbounded,
    )
}

// One argument per submitter input. The MayAct token is
// the one mode decision: kill/report-only drain, dry-run
// plans, and effective Testing (the resolved gate, never
// the raw flag) judges the per-entry holds alongside the
// sticky entry/record marks. No raw testing flag rides
// beside it, so the loops cannot reconstruct a second,
// divergent Testing decision.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_submitter_in_scope(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: crate::queue::EntryMembership<'_>,
) -> Result<SubmitterReport, GeectlError> {
    run_submitter_with_state(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        may_act,
        membership,
        None,
    )
}

/// `run_submitter_in_scope` sharing the daemon's broker
/// state: a mode flip or an auth latch landing mid-loop
/// binds the next filing, not only the next cycle. Each
/// filing rechecks the shared gate before it files.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_submitter_with_state(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: crate::queue::EntryMembership<'_>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
) -> Result<SubmitterReport, GeectlError> {
    if let Some(state) = broker_state {
        queue.set_broker_state(state.clone());
    }
    queue.set_trust(config.trust);
    let mut report = SubmitterReport::default();
    // The one filing gate, carried in as a token by the
    // caller and tightened by the boundary config and the
    // shared broker gate together: kill switch /
    // report-only file nothing, whatever surface reached
    // the submitter, and a flip the API published after
    // the cycle snapshot holds filing here too (a
    // Live -> Testing flip engages the testing hold via
    // the restricted token the legs receive). The config
    // leg is load-bearing, not redundant: the pipeline
    // hands a flipped-safe cycle a drain clone
    // (kill_switch=true) beside a token resolved from the
    // un-cloned cycle config, so a DryRun restriction
    // published before this boundary tightens the token
    // only to DryRun — not a drain gate — and without
    // honouring the clone the legs resolve their snapshot
    // from it (KillSwitch), compare it with the
    // restricted DryRun gate, see no flip, and file an
    // approved or graduated batch past the restriction
    // on the stale live dry_run. Tightening by the
    // config's own gate and trust here, once, binds
    // every leg below instead of each leg re-deriving
    // the clone. Held filings stay pending (collect
    // already marked drained runs testing-held); a flip
    // back does not file them without the testing
    // review. Per-entry testing holds (and graduation)
    // are judged inside, below.
    let may_act = may_act.restrict_config(config, dry_run);
    let may_act = match broker_state {
        Some(state) => state.restrict_may_act(may_act),
        None => may_act,
    };
    if may_act.drains() {
        // Already-recorded filings/forwards get the hold now:
        // the spawn stamp is gone once collected, so without
        // this a flip back would file them unreviewed.
        let (direct, forwards) = drain_hold_and_save(queue, dry_run, filing_instance, &mut report)?;
        eprintln!(
            "submitter: {} mode: nothing filed, {direct} direct + {forwards} forward(s) drain-held",
            may_act.drain_cause()
        );
        return Ok(report);
    }
    // The exit sweep judges flips against the
    // config-resolved snapshot, like every leg: the
    // token above was already tightened at entry, so a
    // dry-run restriction published before entry would
    // compare DryRun with itself at exit and leave the
    // remainder unheld after an early leg error. A drain
    // clone never reaches here — the entry tightening
    // above drains on its kill switch / report-only —
    // so this snapshot is the cycle gate, never the
    // clone's.
    let snapshot =
        crate::live_gate::LiveGate::resolve(config, dry_run, may_act.effective_testing());
    // Eligibility decisions the legs already made, carried to
    // the exit sweep: a filing/forward decided ineligible
    // (outside scope, backoff, unresolved prior, resolved
    // excluded destination) is skipped once, never also held
    // by the sweep recomputing eligibility it cannot see.
    let mut decisions = ExitDecisions::default();
    let result = run_direct_filings(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        may_act,
        membership,
        broker_state,
        &mut report,
        &mut decisions,
    )
    .and_then(|()| {
        run_batch_filings(
            queue,
            gateway,
            config,
            filing_instance,
            dry_run,
            may_act,
            membership,
            broker_state,
            &mut report,
            &mut decisions,
        )
    })
    .and_then(|()| {
        run_forward_evaluations(
            queue,
            gateway,
            config,
            filing_instance,
            dry_run,
            may_act,
            membership.set(),
            broker_state,
            &mut report,
            &mut decisions,
        )
    });
    // Exit hold check, covering every leg exit: an auth
    // error (or any early return) beside a safe/testing
    // or trust flip landing during the run must not
    // leave the remaining filings/forwards unheld — the
    // per-filing boundary checks never see another
    // filing, and a restart lifting the brake before
    // the next cycle's drain could file the work
    // unreviewed. The hold persists here; its store
    // failure replaces the leg result, since a lost
    // hold is the worse outcome.
    {
        let gate_now = effective_gate(may_act, broker_state);
        let trust_now = effective_updater_trust(config, broker_state);
        let drain = boundary_flip(snapshot, gate_now) == BoundaryFlip::DrainHold
            || trust_boundary_flip(config.trust.updater, trust_now) == BoundaryFlip::DrainHold;
        // Testing or audit at entry counts too, not only
        // a flip during the run: a flip landing just
        // before the submitter resolves snapshot Testing
        // (or audit trust), and an early exit then leaves
        // the same unmarked remainder a mid-run flip
        // would. The partition is idempotent, so a
        // completed testing/audit run re-holds nothing.
        // A drain flip supersedes the partition: the
        // drain hold below marks everything, graduation
        // revoked, so partitioning first would only
        // double-count.
        if !drain
            && (snapshot == crate::live_gate::LiveGate::Testing
                || gate_now == crate::live_gate::LiveGate::Testing
                || trust_now == crate::config::TrustMode::Audit)
        {
            exit_testing_hold(
                queue,
                config,
                filing_instance,
                dry_run,
                membership.set(),
                &mut report,
                &decisions,
            )?;
        }
        if drain {
            let (direct, forwards) =
                drain_hold_and_save(queue, dry_run, filing_instance, &mut report)?;
            if direct + forwards > 0 {
                eprintln!(
                    "submitter: drain flip during the run ({}): {direct} direct + {forwards} forward(s) drain-held at exit",
                    flip_cause(gate_now, trust_now)
                );
            }
        }
    }
    result?;
    Ok(report)
}

/// Eligibility decisions one submitter run already made,
/// carried to the exit sweep so decided-ineligible work is
/// not re-decided (and double-counted) there. Work the legs
/// never reached — early break, auth error, latch — is
/// absent and the sweep holds it fail-closed.
#[derive(Default)]
pub(crate) struct ExitDecisions {
    /// Direct filings skipped as ineligible: (target, package, instance).
    pub(crate) direct_ineligible:
        std::collections::HashSet<(crate::target::Target, String, String)>,
    /// Forwards resolved to an excluded destination:
    /// (instance, reference).
    pub(crate) forward_ineligible: std::collections::HashSet<(String, String)>,
    /// Batch filings the batch leg already decided
    /// (backoff, embargo, cap, lock): batch id.
    pub(crate) batch_ineligible: std::collections::HashSet<String>,
}

/// Exit testing partition: a Live -> Testing or
/// agent -> audit flip landing during a leg that then
/// exits early (auth error, latch break) never reaches
/// a boundary partition, so the remaining work is held
/// here exactly as an initial testing/audit run holds
/// it — direct filings marked where the hold applies,
/// batch filings marked whole, forwards with a bound
/// destination through
/// the shared partition, forwards without one under the
/// mapping hold (never binding an unresolved destination).
/// Graduation and approved releases stand; already-withheld
/// forwards are not re-counted. Holds persist before
/// returning, like every other hold site.
pub(crate) fn exit_testing_hold(
    queue: &mut Queue,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    membership: Option<&std::collections::BTreeSet<String>>,
    report: &mut SubmitterReport,
    decisions: &ExitDecisions,
) -> Result<(), GeectlError> {
    if !dry_run.live() {
        return Ok(());
    }
    let direct: Vec<(crate::target::Target, String, String)> = queue
        .entries()
        .iter()
        .filter(|entry| {
            entry.status == "pending"
                && !entry.cancelling()
                && entry.pending_filing.is_some()
                && !entry.testing
                && entry.testing_hold_applies_with(
                    true,
                    queue.trust().updater != crate::config::TrustMode::Agent,
                )
                && !decisions.direct_ineligible.contains(&(
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                ))
        })
        .map(|entry| {
            (
                entry.target.clone(),
                entry.package.clone(),
                entry.instance.clone(),
            )
        })
        .collect();
    for (target, package, instance) in &direct {
        // A held filing spends none of the daily cap: release
        // its reserved slot like the direct loop's hold does,
        // or an early exit leaves the slot reserved and the
        // reported remaining cap shrinks for the run.
        queue.release_sr_slot_for(target, package, instance);
        queue
            .mark_testing_for_target(target, package, instance, dry_run)
            .map_err(|err| {
                store_error(&format!("cannot mark {package} as a testing entry: {err}"))
            })?;
        report.direct_held += 1;
        report.outcomes.push(SubmitterEntryOutcome {
            package: package.clone(),
            forge: ForgeKind::Obs.as_str().to_string(),
            instance: instance.clone(),
            outcome: "held".to_string(),
            reason: "testing mode: filing held for human review".to_string(),
            sr_id: None,
            forward: false,
        });
    }
    if !direct.is_empty() {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save testing hold: {e}")))?;
    }
    // Batch filings the legs never reached hold whole,
    // like the batch leg's own testing hold: the exact
    // stamp approval releases, graduation releases only
    // under agent trust (never under audit), and a
    // batch the leg already decided stands as decided.
    let batches: Vec<(String, Vec<String>)> = queue
        .batches()
        .iter()
        .filter(|batch| {
            (batch.status == "pending" || batch.status == "in_progress")
                && !batch.testing
                && !decisions.batch_ineligible.contains(&batch.id)
        })
        .filter_map(|batch| {
            let filing = batch.pending_filing.as_ref()?;
            if batch.testing_approved_stamp.as_deref() == Some(filing.tree.as_str()) {
                return None;
            }
            let member_entries: Vec<_> = queue
                .entries()
                .iter()
                .filter(|e| e.batch_id.as_deref() == Some(batch.id.as_str()))
                .collect();
            let graduated = queue.trust().updater == crate::config::TrustMode::Agent
                && !member_entries.is_empty()
                && member_entries
                    .iter()
                    .all(|e| e.testing_graduated && !e.testing && !e.testing_review_declined());
            if graduated {
                return None;
            }
            Some((batch.id.clone(), batch.members.clone()))
        })
        .collect();
    for (batch_id, members) in &batches {
        queue.set_batch_testing(batch_id, true, dry_run);
        queue.release_sr_slot_batch(batch_id);
        report.direct_held += 1;
        for member in members {
            report.outcomes.push(SubmitterEntryOutcome {
                package: member.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: String::new(),
                outcome: "held".to_string(),
                reason: "testing mode: coordinated release held for human review".to_string(),
                sr_id: None,
                forward: false,
            });
        }
    }
    if !batches.is_empty() {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save batch testing hold: {e}")))?;
    }
    let mut reviews = ReviewIndex::prepare(queue);
    let entries = EntryIndex::prepare(queue);
    let scope = config.prepare_scope(ForgeKind::Obs);
    let facts = ForwardMembershipFacts::prepare(config, &scope, membership);
    let mut resolved = Vec::new();
    let mut mapping_held = false;
    for mut candidate in all_forward_candidates(queue, &config.embargoed_packages()) {
        // A forward the leg judged ineligible — resolved to
        // an excluded destination, or unresolved with no
        // eligible name — was already skipped outside scope;
        // its stale or unbound testing destination is that
        // decision, not a mapping to hold.
        if decisions
            .forward_ineligible
            .contains(&(candidate.instance.clone(), candidate.reference.clone()))
        {
            continue;
        }
        let Some(record) = reviews.get(queue, &candidate.instance, &candidate.reference) else {
            continue;
        };
        if record.forward_withheld()
            || forward_released_by_graduation(queue, &entries, record, filing_instance)
        {
            continue;
        }
        match record.testing_factory_package.clone() {
            Some(destination) => {
                candidate.factory_package = destination;
                resolved.push(candidate);
            }
            None => {
                let target = format!("{}/{}", candidate.devel_project, candidate.package);
                if let Some(record) =
                    reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                {
                    let was = record.testing_mapping_hold;
                    hold_unresolved_forward(record, &scope, &facts, &target, membership);
                    if record.testing_mapping_hold && !was {
                        mapping_held = true;
                        report.forwards_held += 1;
                        report.outcomes.push(SubmitterEntryOutcome {
                            package: candidate.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: candidate.instance.clone(),
                            outcome: "held".to_string(),
                            reason: "testing mode: forward held for human review".to_string(),
                            sr_id: None,
                            forward: true,
                        });
                    }
                }
            }
        }
    }
    if mapping_held {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save testing hold: {e}")))?;
    }
    if !resolved.is_empty() {
        partition_testing_forwards(
            queue,
            &mut reviews,
            &entries,
            resolved,
            filing_instance,
            dry_run,
            report,
        )?;
    }
    Ok(())
}

/// Drain-hold every pending filing/forward and persist the
/// hold before returning: a hold reported to the caller must
/// survive a reload, and a store failure propagates instead
/// of leaving the hold in memory only. Every drain site
/// (upfront, mid-loop direct, forward boundary, mid-loop
/// forward) goes through here so no site can drain without
/// saving.
pub(crate) fn drain_hold_and_save(
    queue: &mut Queue,
    dry_run: &DryRun,
    filing_instance: Option<&str>,
    report: &mut SubmitterReport,
) -> Result<(usize, usize), GeectlError> {
    let (direct, forwards) = queue.drain_hold_pending(dry_run, filing_instance);
    if direct + forwards > 0 {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save drain hold: {e}")))?;
    }
    report.direct_held += direct;
    report.forwards_held += forwards;
    Ok((direct, forwards))
}

/// The outcome of filing one pending filing.
pub(crate) enum FileOutcome {
    /// Filed, with the filed id (`1400001`, or
    /// `gitea:owner/repo#12` for a pool pull request).
    Filed(String),
    /// Dry-run: the filing was planned, nothing was filed.
    Planned,
    /// A re-checked leg failed: drop the filing, keep the entry
    /// pending — the worker rebuilds the filing next cycle.
    Stale(String),
    /// The server already holds a different request: drop the
    /// filing and escalate for a human (the open request may be
    /// another maintainer's, or a crash-recovery duplicate). An
    /// open request that is exactly this filing is `Filed`
    /// instead (see `exact_open_submit_request`).
    Duplicate { reason: String },
    /// The payload cannot be built: retrying would fail the same
    /// way forever. Drop the filing and escalate.
    Fatal { reason: String },
    /// The filing landed next to a foreign open duplicate
    /// (geectl's filed-foreign-duplicate), or a residue intent
    /// reconciled to multiple exact open requests: record the
    /// filed id exact reconciliation found — one of the exact
    /// ids when several stand, since one filing landed and the
    /// cap count must not be lost — and escalate for a human to
    /// decline the duplicates. `None` when no exact id can be
    /// recorded for the arm (the Gitea pull request has no
    /// exact lookup, so exact adoption is refused there): the
    /// escalation reason carries the filing error, which names
    /// the filed request.
    FiledForeign {
        reason: String,
        filed_id: Option<String>,
    },
    /// The server refused transiently: keep the filing, retry after
    /// an hour. reached_post records whether the filing POST ran:
    /// only a POST failure proves the refusal shape changed, so
    /// only it may reset the validator-refusal streak; a pre-POST
    /// failure (tree re-read, stranded/landed re-check, open-SR
    /// check, intent persist) preserves the streak.
    /// validator_refusal_rule carries the rule the filing error
    /// named, if any — the streak keys on it, never on the reason
    /// text. A pre-POST outcome carries no rule. `unresolved`
    /// marks an ambiguous POST failure (transport, timeout, 5xx):
    /// the filing may have landed server-side, so the durable
    /// intent stays unresolved and the next cycle reconciles
    /// exactly before any re-POST. A proven refusal (validator,
    /// auth, duplicate, invalid input) is not unresolved: the
    /// intent clears with the attempt.
    Retryable {
        reason: String,
        reached_post: bool,
        unresolved: bool,
        validator_refusal_rule: Option<String>,
    },
    /// The recorded verdict is GO with nits: the filing waits for
    /// the OCR fix loop — the submitter routes a handoff to
    /// re-spawn the worker with the nit findings, bounded by
    /// `OCR_REVIEW_MAX_RESPAWNS`, instead of deferring it an hour
    /// like a transient failure.
    WaitNits { reason: String },
    /// The entry is held by another executor: skip without touching
    /// the filing, the lock, or any backoff — the owner rebuilds
    /// the filing when its worker hands one over.
    Skipped { reason: String },
    /// Held until disclosure (embargo): file nothing, keep
    /// the filing and the entry exactly as they stand, no
    /// escalation — a post-disclosure cycle files it. The
    /// reason is redacted and names no package.
    Held { reason: String },
    /// Authentication failed: stop the whole run. `unresolved`
    /// marks an auth failure during the exact lookup after a
    /// known filing (filed-foreign): the filing landed, so the
    /// durable intent stands marked for reconciliation. A POST
    /// auth refusal or a pre-POST auth failure proves nothing
    /// landed and is not unresolved: the intent clears.
    AuthFailed {
        forge: &'static str,
        unresolved: bool,
    },
}

/// Record a landed direct filing and persist it immediately:
/// the filed mark (sr_id, filed evidence, baseline handle), the
/// outcomes-ledger submit row for a submit filing, and the
/// filed decision (the daily-cap count), saved before the next
/// entry — a crash after filing must not lose the id, the cap
/// count or the ledger row and file the same change twice next
/// cycle. The one recording rule the Filed and FiledForeign
/// arms share; `escalate_reason` escalates the entry for the
/// foreign duplicate beside the landed filing instead of
/// marking it done. Both writes propagate: a lost save fails
/// the run loudly instead of refiling next cycle. The open-SR
/// dedup is the backstop, not the plan.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_direct_filed(
    queue: &mut Queue,
    entries: &mut EntryIndex,
    gateway: &dyn ObsGateway,
    target: &crate::target::Target,
    package: &str,
    instance: &str,
    filing: &PendingFiling,
    filing_instance: Option<&str>,
    id: &str,
    escalate_reason: Option<&str>,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    // An unresolvable filing alias records "": the delta watch
    // only observes enumerated instances, so a decline on an
    // unlisted URL is never seen on any instance — "" matches
    // no real alias (fail-closed, never a wrong match). The
    // package name as filed is the SR source package (the
    // devel name when renamed).
    let filed_package = filing
        .source_packages
        .first()
        .map(String::as_str)
        .unwrap_or(package);
    match escalate_reason {
        Some(reason) => queue
            .mark_filed_escalated_for_target(
                target,
                package,
                instance,
                id,
                filing_instance.unwrap_or(""),
                filed_package,
                reason,
                dry_run,
            )
            .map_err(|err| {
                store_error(&format!(
                    "cannot record filed-foreign {package} as {id}: {err}"
                ))
            })?,
        None => queue
            .mark_filed_for_target(
                target,
                package,
                instance,
                id,
                filing_instance.unwrap_or(""),
                filed_package,
                dry_run,
            )
            .map_err(|err| store_error(&format!("cannot mark {package} filed as {id}: {err}")))?,
    }
    if filing.kind == "submit" && dry_run.live() {
        // Pin only round-trippable aliases: a synthetic "default" may name another client.
        let resolved = gateway.resolve_instance(instance).ok();
        let alias = resolved
            .as_ref()
            .filter(|target| {
                gateway
                    .resolve_instance(&target.alias)
                    .is_ok_and(|route| route.url == target.url)
            })
            .map_or(instance, |r| r.alias.as_str());
        entries.refresh(queue);
        if let Some(at) = entries
            .get(queue, target, package, instance)
            .and_then(|e| e.filed_at.as_deref())
            .and_then(|s| s.parse().ok())
        {
            let url = resolved.as_ref().map_or("", |r| r.url.as_str());
            queue.outcomes.submitted(package, alias, id, at, url);
        }
    }
    queue.record_decision(
        DecisionRecord {
            package: package.to_string(),
            decision: "filed".to_string(),
            landed_id: Some(id.to_string()),
            at: now_iso(),
            instance: instance.to_string(),
        },
        dry_run,
    );
    queue.save(dry_run).map_err(|err| {
        store_error(&format!(
            "cannot save the queue after filing {package}: {err}"
        ))
    })
}

#[allow(clippy::too_many_arguments)]
/// The gate one filing judges by right now: the cycle
/// snapshot held to the daemon's shared gate, so a flip
/// published mid-loop binds the next filing.
pub(crate) fn effective_gate(
    may_act: crate::live_gate::MayAct,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
) -> crate::live_gate::LiveGate {
    match broker_state {
        Some(state) => state.restrict_may_act(may_act).gate(),
        None => may_act.gate(),
    }
}

/// What a shared-gate flip binds at a filing boundary: a
/// flip from a mutating snapshot (live or testing) to a
/// mutation-refusing gate drain-holds and stops, a
/// Live -> Testing flip engages the testing hold, and an
/// unchanged gate binds nothing — unchanged testing still
/// files its graduated/approved entries, so the stop check
/// keys on the flip, never on `may_file` (live alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BoundaryFlip {
    None,
    DrainHold,
    TestingHold,
}

pub(crate) fn boundary_flip(
    snapshot: crate::live_gate::LiveGate,
    gate_now: crate::live_gate::LiveGate,
) -> BoundaryFlip {
    if crate::live_gate::LiveGate::flipped_safe(snapshot, gate_now) {
        BoundaryFlip::DrainHold
    } else if crate::live_gate::LiveGate::flipped_to_testing(snapshot, gate_now) {
        BoundaryFlip::TestingHold
    } else {
        BoundaryFlip::None
    }
}

/// What a published trust flip binds at a filing
/// boundary, beside the gate flip: updater trust
/// reaching human drain-holds and stops (the human
/// brake), reaching audit engages the testing hold
/// (filings prepare for the approval click), and an
/// unchanged surface binds nothing — a snapshot already
/// at audit/human keeps its own machinery, judged at
/// entry. `snapshot` is the trust the run started
/// under; `now` is the snapshot held to the published
/// restriction at this boundary.
pub(crate) fn trust_boundary_flip(
    snapshot: crate::config::TrustMode,
    now: crate::config::TrustMode,
) -> BoundaryFlip {
    use crate::config::TrustMode;
    if now == TrustMode::Human && snapshot != TrustMode::Human {
        BoundaryFlip::DrainHold
    } else if now == TrustMode::Audit && snapshot == TrustMode::Agent {
        BoundaryFlip::TestingHold
    } else {
        BoundaryFlip::None
    }
}

/// The applied updater-trust snapshot one leg carries
/// across its boundaries: starts at the run snapshot and
/// advances to the observed trust when a flip is taken,
/// so a restriction that stays published binds once, not
/// at every boundary: a leg that requeues the candidates
/// a testing partition releases (the forward leg) must
/// not judge the same agent -> audit flip again on the
/// next iteration. Graduation releases nobody under
/// audit today, so that requeue is empty on this shape;
/// the advance keeps the binding once-only regardless. A
/// later tightening still binds: audit applied, human
/// observed drain-holds. A relaxation never advances the
/// snapshot back: the hold taken this cycle stands.
pub(crate) struct AppliedTrust {
    snapshot: crate::config::TrustMode,
}

impl AppliedTrust {
    pub(crate) fn new(snapshot: crate::config::TrustMode) -> Self {
        Self { snapshot }
    }

    pub(crate) fn observe(&mut self, now: crate::config::TrustMode) -> BoundaryFlip {
        let flip = trust_boundary_flip(self.snapshot, now);
        if flip != BoundaryFlip::None {
            self.snapshot = now;
        }
        flip
    }
}

/// The updater trust one filing judges by right now:
/// the run snapshot held to the published restriction,
/// so a trust flip landing mid-loop binds the next
/// filing.
pub(crate) fn effective_updater_trust(
    config: &Config,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
) -> crate::config::TrustMode {
    match broker_state {
        Some(state) => state.effective_trust(config.trust).updater,
        None => config.trust.updater,
    }
}

/// How a boundary flip names its cause in the log: the
/// effective gate and the effective updater trust
/// together, so a drain caused solely by updater trust
/// reaching human while the gate stays live never logs
/// as a mode flip to live. Every drain/testing boundary
/// message shares this one spelling.
pub(crate) fn flip_cause(
    gate_now: crate::live_gate::LiveGate,
    trust_now: crate::config::TrustMode,
) -> String {
    format!(
        "gate {}, trust.updater {}",
        gate_now.as_str(),
        trust_now.label()
    )
}

/// Per-member outcome recorder for one batch filing: one
/// outcome row per filed member, the operation counted once.
pub(crate) type BatchOutcomes<'a> =
    &'a dyn Fn(&mut SubmitterReport, &[String], &str, &str, Option<String>);

/// File the batched coordinated releases: one pending filing
/// on the batch, re-checked whole before the one multi-action
/// POST — the batch stamp recomputed from the member trees,
/// every member's stamp proof, SLE/SLFO routing, stranded/
/// landed and parity legs, the branch subproject holding
/// only filed members, and no open SR on any filed target.
/// The SR id and filed_at mirror onto every filed member in
/// one store write; the batch spends exactly one daily-cap
/// slot. A member proof that no longer stands clears only
/// that member and the batch re-drives; partial filing is a
/// human decide action, never automatic here.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_batch_filings(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: crate::queue::EntryMembership<'_>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
    report: &mut SubmitterReport,
    decisions: &mut ExitDecisions,
) -> Result<(), GeectlError> {
    // Pending filings, plus in_progress ones a crashed
    // submitter left locked: the stale lock reclaims in
    // file_batch_filing and the intent reconciles exactly,
    // instead of the batch stranding locked forever.
    let mut applied_trust = AppliedTrust::new(config.trust.updater);
    // Entry scope prepared once, like the direct leg: the
    // batch leg asks per filed member.
    let entry_scope = crate::queue::PreparedEntryScope::new(config).with_queue(queue);
    let batch_ids: Vec<String> = queue
        .batches()
        .iter()
        .filter(|b| {
            (b.status == "pending" || b.status == "in_progress") && b.pending_filing.is_some()
        })
        .map(|b| b.id.clone())
        .collect();
    for batch_id in batch_ids {
        if crate::error::auth_rejection_noted()
            || broker_state.is_some_and(|state| state.auth_latched())
        {
            break;
        }
        // A drain flip landing during the direct leg
        // binds the batch leg at its boundary exactly
        // like direct/forward: human trust or a safe
        // gate drain-holds everything and stops, so an
        // approved stamp cannot file past the brake.
        // An audit/testing flip only engages the
        // testing hold below, where the approved stamp
        // still releases its exact batch.
        // The snapshot is the config-resolved gate, like
        // the direct and forward legs, never the token
        // the submitter entry already tightened: a
        // dry-run restriction published before that entry
        // is not a drain gate, so the entry check lets
        // the run through on an un-cloned config, and
        // judging the restricted DryRun gate against
        // itself would see no flip while the stale live
        // dry_run beside an approved or graduated batch
        // filed past the restriction. The flipped-safe
        // drain clone drains at entry instead, so this
        // snapshot is never the clone's KillSwitch.
        let snapshot =
            crate::live_gate::LiveGate::resolve(config, dry_run, may_act.effective_testing());
        let gate_now = effective_gate(may_act, broker_state);
        let trust_now = effective_updater_trust(config, broker_state);
        let trust_flip = applied_trust.observe(trust_now);
        if boundary_flip(snapshot, gate_now) == BoundaryFlip::DrainHold
            || trust_flip == BoundaryFlip::DrainHold
        {
            let (direct, forwards) = drain_hold_and_save(queue, dry_run, filing_instance, report)?;
            eprintln!(
                "submitter: drain flip at the batch boundary ({}): {direct} direct + {forwards} forward(s) drain-held",
                flip_cause(gate_now, trust_now)
            );
            break;
        }
        let testing = gate_now.holds_filing()
            || may_act.effective_testing()
            || trust_now != crate::config::TrustMode::Agent;
        file_batch_filing(
            queue,
            gateway,
            config,
            filing_instance,
            dry_run,
            testing,
            membership,
            &entry_scope,
            &batch_id,
            report,
        )?;
        // A batch still carrying its filing unheld was
        // decided this run (backoff, embargo, cap,
        // lock): the exit sweep must not re-decide it.
        // A batch the leg never reached, or one whose
        // filing errored, stays absent and the sweep
        // holds it fail-closed.
        if queue
            .batch(&batch_id)
            .is_some_and(|batch| batch.pending_filing.is_some() && !batch.testing)
        {
            decisions.batch_ineligible.insert(batch_id);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn file_batch_filing(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    testing: bool,
    membership: crate::queue::EntryMembership<'_>,
    entry_scope: &crate::queue::PreparedEntryScope,
    batch_id: &str,
    report: &mut SubmitterReport,
) -> Result<(), GeectlError> {
    let Some(batch) = queue.batch(batch_id).cloned() else {
        return Ok(());
    };
    let Some(filing) = batch.pending_filing.clone() else {
        return Ok(());
    };
    let outcomes = |report: &mut SubmitterReport,
                    members: &[String],
                    outcome: &str,
                    reason: &str,
                    sr_id: Option<String>| {
        for member in members {
            report.outcomes.push(SubmitterEntryOutcome {
                package: member.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: String::new(),
                outcome: outcome.to_string(),
                reason: reason.to_string(),
                sr_id: sr_id.clone(),
                forward: false,
            });
        }
    };
    let Some(filed) = queue.batch_filing_members(&batch) else {
        let cause = "batch pending filing stands without every required member proven";
        queue.escalate_batch(batch_id, cause, None, None, dry_run);
        report.escalated += 1;
        outcomes(report, &batch.members, "escalated", cause, None);
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save batch escalation: {e}")))?;
        return Ok(());
    };
    // A member pending filing beside the batch filing is
    // inconsistent: the member must never file solo.
    let member_entries: Vec<QueueEntry> = filed
        .iter()
        .filter_map(|member| {
            queue
                .entries()
                .iter()
                .find(|e| &e.package == member && e.batch_id.as_deref() == Some(batch_id))
                .cloned()
        })
        .collect();
    if member_entries.len() != filed.len()
        || member_entries.iter().any(|e| e.pending_filing.is_some())
    {
        let cause = "batch member state is inconsistent with the batch filing";
        queue.escalate_batch(batch_id, cause, None, None, dry_run);
        report.escalated += 1;
        outcomes(report, &filed, "escalated", cause, None);
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save batch escalation: {e}")))?;
        return Ok(());
    }
    // A deferred batch filing can outlive the scope that
    // admitted its members, exactly like a direct filing:
    // every filed member must still be in the updater scope
    // (package list, exclusions, and the pass membership)
    // or the whole batch waits whole — never a partial
    // filing past the member scope dropped.
    if member_entries
        .iter()
        .any(|entry| !entry_scope.watches(queue, entry, membership, Some(gateway)))
    {
        queue.release_sr_slot_batch(batch_id);
        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
        outcomes(report, &filed, "skipped", "outside updater scope", None);
        return Ok(());
    }
    // An embargoed entry for a member package holds the
    // whole batch filing: every filing surface is public,
    // and the filing text may name embargoed detail. Held,
    // not escalated: a post-disclosure cycle files it.
    if queue
        .entries()
        .iter()
        .any(|e| e.embargoed && filed.contains(&e.package))
        || filed
            .iter()
            .any(|m| config.embargoed_packages().contains(m.as_str()))
        || embargo_alias_hold(queue, config, gateway, &filing, None)
    {
        queue.release_sr_slot_batch(batch_id);
        report.direct_held += 1;
        outcomes(
            report,
            &filed,
            "held",
            crate::queue::EMBARGO_HOLD_REASON,
            None,
        );
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save batch embargo hold: {e}")))?;
        return Ok(());
    }
    if crate::queue::still_waiting(filing.retry_after.as_deref(), now_unix()) {
        queue.release_sr_slot_batch(batch_id);
        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
        outcomes(
            report,
            &filed,
            "skipped",
            "retry backoff on the batch filing",
            None,
        );
        return Ok(());
    }
    // Testing hold: the whole batch holds unless a human
    // approved this exact batch stamp, or every filed member
    // graduated with no explicit decline. A held batch spends
    // no cap slot.
    let approved = batch.testing_approved_stamp.as_deref() == Some(filing.tree.as_str());
    // A member proven in testing holds the whole batch
    // until the stamp-bound approval, even after the mode
    // flips live and even for graduated members: the stamp
    // is on the member, the approval binds the batch stamp.
    let member_testing = member_entries.iter().any(|e| e.testing);
    let graduated = queue.trust().updater == crate::config::TrustMode::Agent
        && !member_testing
        && member_entries
            .iter()
            .all(|e| e.testing_graduated && !e.testing_review_declined());
    if dry_run.live() && (testing || batch.testing || member_testing) && !approved && !graduated {
        queue.set_batch_testing(batch_id, true, dry_run);
        queue.release_sr_slot_batch(batch_id);
        report.direct_held += 1;
        outcomes(
            report,
            &filed,
            "held",
            "testing mode: coordinated release held for human review",
            None,
        );
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save batch testing hold: {e}")))?;
        return Ok(());
    }
    queue.release_sr_slot_batch(batch_id);
    if queue.no_sr_slot_left(config.daily_sr_cap) {
        report.count_direct_cap_stopped(ForgeKind::Obs.as_str(), "");
        outcomes(
            report,
            &filed,
            "cap-stopped",
            crate::queue::DAILY_SR_CAP_REASON,
            None,
        );
        return Ok(());
    }
    // A stale lock from a crashed submitter reclaims here
    // (mirroring entry reclaim); a fresh foreign lock skips
    // this cycle through the lock error below.
    if queue.reclaim_stale_batch_lock(batch_id, now_unix(), dry_run) {
        queue
            .save(dry_run)
            .map_err(|e| store_error(&format!("cannot save batch lock reclaim: {e}")))?;
    }
    if let Err(err) = queue.lock_batch(batch_id, SUBMITTER_LOCK_OWNER, now_unix(), dry_run) {
        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
        outcomes(report, &filed, "skipped", &err.to_string(), None);
        return Ok(());
    }
    // From here the batch lock stands; every exit unlocks
    // except a filed batch (mark_batch_filed clears it) and
    // an unresolved intent (the lock releases, the intent
    // stands for exact reconciliation).
    let result = file_batch_locked(
        queue,
        gateway,
        config,
        filing_instance,
        dry_run,
        &batch,
        &filing,
        &filed,
        &member_entries,
        report,
        &outcomes,
    );
    if queue.batch(batch_id).is_some_and(|b| b.status != "done") {
        queue.unlock_batch(batch_id, dry_run);
    }
    queue
        .save(dry_run)
        .map_err(|e| store_error(&format!("cannot save batch filing outcome: {e}")))?;
    result
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn file_batch_locked(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    batch: &crate::batch::BatchRecord,
    filing: &PendingFiling,
    filed: &[String],
    member_entries: &[QueueEntry],
    report: &mut SubmitterReport,
    outcomes: BatchOutcomes<'_>,
) -> Result<(), GeectlError> {
    let batch_id = &batch.id;
    // The batch stamp re-check: recomputed from the member
    // filing trees, bound to the filing tree and the combined
    // verdict. Any member tree move invalidates the filing.
    let member_trees: Vec<(String, String)> = filed
        .iter()
        .map(|member| {
            let tree = batch
                .member_filings
                .iter()
                .find(|f| &f.package == member)
                .map(|f| f.filing.tree.clone())
                .unwrap_or_default();
            (member.clone(), tree)
        })
        .collect();
    let stamp = crate::batch::batch_stamp(&member_trees);
    // A GO-with-nits combined verdict is a legitimate
    // filing shape: it holds below for the fix loop or a
    // stamp-bound waiver, mirroring solo.
    let verdict_ok = batch
        .ocr_verdict
        .as_ref()
        .is_some_and(|v| v.tree() == stamp && v.kind() == crate::worker::OcrVerdictKind::Go);
    if stamp != filing.tree || batch.batch_stamp.as_deref() != Some(stamp.as_str()) || !verdict_ok {
        queue.clear_batch_pending_filing(batch_id, dry_run);
        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
        outcomes(
            report,
            filed,
            "skipped",
            "the batch stamp no longer proves the member trees; the batch re-drives",
            None,
        );
        return Ok(());
    }
    // A residue intent: a previous POST may have landed.
    // Reconcile exactly before any re-POST; anything but one
    // exact multi-action request escalates unresolved.
    if dry_run.live() && batch.action_intent.is_some() {
        return match exact_open_batch_request(gateway, batch, filing, filed) {
            Ok(ExactOpenSr::Adopted(id)) => record_batch_filed(
                queue,
                filing_instance,
                batch,
                filed,
                &id,
                report,
                outcomes,
                dry_run,
            ),
            Ok(ExactOpenSr::Ambiguous(ids)) => {
                let cause = format!(
                    "multiple exact open coordinated-release requests: {}; escalating instead of adopting one",
                    ids.join(", ")
                );
                queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                report.escalated += 1;
                outcomes(report, filed, "escalated", &cause, None);
                Ok(())
            }
            Ok(ExactOpenSr::None) => {
                let cause = "unreconciled batch filing intent: no exact open coordinated-release request stands, and a landed-then-declined request is invisible to the open search; escalating instead of re-filing blind";
                queue.escalate_batch(batch_id, cause, None, None, dry_run);
                report.escalated += 1;
                outcomes(report, filed, "escalated", cause, None);
                Ok(())
            }
            Err(err) if is_auth_error(&err) => Err(auth_error("OBS")),
            Err(err) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("cannot reconcile the batch filing intent: {err}"),
                    None,
                );
                Ok(())
            }
        };
    }
    // Per-member re-checks, the solo legs member by member.
    for (member, entry) in filed.iter().zip(member_entries) {
        let member_filing = batch
            .member_filings
            .iter()
            .find(|f| &f.package == member)
            .expect("filed member carries a filing")
            .filing
            .clone();
        match sle_routing_refusal(gateway, entry) {
            Ok(None) => {}
            Ok(Some(reason)) => {
                queue.escalate_batch(batch_id, &reason, Some(member), None, dry_run);
                report.escalated += 1;
                outcomes(report, filed, "escalated", &reason, None);
                return Ok(());
            }
            Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
            Err(err) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("cannot judge SLE/SLFO routing for batch member {member}: {err}"),
                    None,
                );
                return Ok(());
            }
        }
        match stamp_proves_tree(gateway, entry, &member_filing) {
            Ok(StampProof::Proved) => {}
            Ok(StampProof::WaitNits(reason)) => {
                // GO-with-nits mirrors solo: a stamp-bound
                // waiver files it; otherwise the batch holds
                // escalated with the ocr-review handoff for
                // the waive-nits / retry (fix round) decide —
                // never a clear-and-redrive loop and never a
                // filing past unwaived nits.
                if batch.nits_waived_stamp.as_deref() == Some(filing.tree.as_str()) {
                    // Waived on this exact batch stamp: proved.
                } else {
                    let evidence = entry
                        .ocr_verdict
                        .as_ref()
                        .map(ocr_findings_list)
                        .unwrap_or_default();
                    let handoff = HandoffRecord::from_entry(
                        entry,
                        HandoffKind::Llm,
                        OCR_REVIEW_STEP,
                        vec![],
                        &filing.tree,
                        &evidence,
                        Some(&filing.source_project),
                    );
                    let cause = format!(
                        "{reason}; the batch holds for the OCR fix loop (decide: waive-nits to file these nits on this stamp, or retry to re-run {member})"
                    );
                    queue.escalate_batch(batch_id, &cause, Some(member), Some(handoff), dry_run);
                    report.direct_waiting_nits += 1;
                    report.escalated += 1;
                    outcomes(report, filed, "escalated", &cause, None);
                    return Ok(());
                }
            }
            Ok(StampProof::NoGo(reason)) => {
                if queue.trust().unknown != crate::config::TrustMode::Agent {
                    // Unknown trust audit/human: no automatic
                    // member re-run, mirroring the dispatcher
                    // batch rule — the batch holds escalated
                    // for a human and the member proof stands.
                    // The cause names whether attempts remain
                    // or the budget is spent, like the
                    // dispatcher hold.
                    let cause = crate::batch::batch_hold_cause(
                        &format!("OCR verdict scoped to batch member {member}: {reason}"),
                        batch.attempts,
                        config.handoff_max_respawns,
                        queue.trust().unknown.label(),
                    );
                    queue.escalate_batch(batch_id, &cause, Some(member), None, dry_run);
                    report.escalated += 1;
                    outcomes(report, filed, "escalated", &cause, None);
                    return Ok(());
                }
                // Scoped to the named member: only its proof
                // clears and only it re-runs.
                queue.clear_batch_member_proof(batch_id, member, dry_run);
                report.direct_waiting_nits += 1;
                outcomes(
                    report,
                    filed,
                    "stuck",
                    &format!("OCR verdict scoped to batch member {member}: {reason}"),
                    None,
                );
                return Ok(());
            }
            Ok(StampProof::Unproved(reason)) => {
                queue.clear_batch_member_proof(batch_id, member, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("batch member {member} stamp no longer proves its tree: {reason}"),
                    None,
                );
                return Ok(());
            }
            Ok(StampProof::AttestedGo { reason, .. }) => {
                if dry_run.live() {
                    queue.escalate_batch(batch_id, &reason, Some(member), None, dry_run);
                    report.escalated += 1;
                    outcomes(report, filed, "escalated", &reason, None);
                    return Ok(());
                }
            }
            Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
            Err(err) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("cannot re-read batch member {member} tree: {err}"),
                    None,
                );
                return Ok(());
            }
        }
        match stranded_or_landed(
            queue,
            gateway,
            &config.downgrade_overrides,
            entry,
            filing_instance,
            &config.embargoed_packages(),
        ) {
            Ok(None) => {}
            Ok(Some(reason)) => {
                queue.clear_batch_member_proof(batch_id, member, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("batch member {member}: {reason}"),
                    None,
                );
                return Ok(());
            }
            Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
            Err(err) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("cannot re-check stranded/landed for batch member {member}: {err}"),
                    None,
                );
                return Ok(());
            }
        }
        match candidate_parity(gateway, entry, &member_filing) {
            Ok(CandidateParity::Pass) => {}
            Ok(CandidateParity::Defer(reason)) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("batch member {member} parity: {reason}"),
                    None,
                );
                return Ok(());
            }
            Ok(CandidateParity::Escalate(reason)) => {
                queue.escalate_batch(batch_id, &reason, Some(member), None, dry_run);
                report.escalated += 1;
                outcomes(report, filed, "escalated", &reason, None);
                return Ok(());
            }
            Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
            Err(err) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("cannot judge parity for batch member {member}: {err}"),
                    None,
                );
                return Ok(());
            }
        }
        match checked_pin_live_files(gateway, entry, &member_filing) {
            Ok(Ok(_)) => {}
            Ok(Err(reason)) => {
                queue.clear_batch_member_proof(batch_id, member, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("batch member {member}: {reason}"),
                    None,
                );
                return Ok(());
            }
            Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
            Err(err) => {
                defer_batch_filing(queue, batch_id, filing, dry_run);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                outcomes(
                    report,
                    filed,
                    "skipped",
                    &format!("cannot re-judge the pin for batch member {member}: {err}"),
                    None,
                );
                return Ok(());
            }
        }
    }
    // The shared subproject holds only known batch packages
    // (plus their flavors) at filing time: current members,
    // proven sources, and the retained residue — a partial
    // filing's blocker branched under its renamed devel
    // name, a split-out or landed member, a proof-cleared
    // member. Refusing on that residue stranded every
    // partial filing past a branched blocker and every
    // filing past a split; only a name the batch never
    // recorded is foreign.
    let mut known_packages: Vec<String> = filing.source_packages.clone();
    known_packages.extend(batch.known_branch_packages());
    match gateway.branch_subproject_packages(&filing.source_project) {
        Ok(packages) => {
            let foreign: Vec<String> = packages
                .unwrap_or_default()
                .into_iter()
                .filter(|p| {
                    !known_packages
                        .iter()
                        .any(|member| p == member || p.starts_with(&format!("{member}:")))
                })
                .collect();
            if !foreign.is_empty() {
                let cause = format!(
                    "batch branch subproject {} holds foreign package(s) {}: refusing to file",
                    filing.source_project,
                    foreign.join(", ")
                );
                queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                report.escalated += 1;
                outcomes(report, filed, "escalated", &cause, None);
                return Ok(());
            }
        }
        Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
        Err(err) => {
            defer_batch_filing(queue, batch_id, filing, dry_run);
            report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
            outcomes(
                report,
                filed,
                "skipped",
                &format!("cannot read the batch branch subproject occupancy: {err}"),
                None,
            );
            return Ok(());
        }
    }
    // Build one payload per member under the one batch
    // description, each pinned to its checked revision.
    let own_home = match own_home_project(&config.home_project, gateway.acting_login().as_deref()) {
        Ok(own_home) => own_home,
        Err(reason) => {
            queue.escalate_batch(batch_id, &reason, None, None, dry_run);
            report.escalated += 1;
            outcomes(report, filed, "escalated", &reason, None);
            return Ok(());
        }
    };
    let mut actions = Vec::new();
    for member in filed {
        let mut member_filing = batch
            .member_filings
            .iter()
            .find(|f| &f.package == member)
            .expect("filed member carries a filing")
            .filing
            .clone();
        member_filing.description = filing.description.clone();
        match build_submit_payload(&member_filing, own_home.as_deref()) {
            Ok(payload) => actions.push(geectl::obs::CreateRequestAction::submit(payload)),
            Err(reason) => {
                queue.escalate_batch(batch_id, &reason, Some(member), None, dry_run);
                report.escalated += 1;
                outcomes(report, filed, "escalated", &reason, None);
                return Ok(());
            }
        }
    }
    let payload = match geectl::obs::CreateRequestPayload::new(&filing.description, actions) {
        Ok(payload) => payload,
        Err(err) => {
            let cause = format!("cannot build the coordinated-release payload: {err}");
            queue.escalate_batch(batch_id, &cause, None, None, dry_run);
            report.escalated += 1;
            outcomes(report, filed, "escalated", &cause, None);
            return Ok(());
        }
    };
    // No open SR on any filed target; an exact standing
    // coordinated-release request adopts as filed.
    if dry_run.live() {
        for (member, source_package) in filed.iter().zip(&filing.source_packages) {
            match gateway.has_open_sr(source_package) {
                Ok(true) => match exact_open_batch_request(gateway, batch, filing, filed) {
                    Ok(ExactOpenSr::Adopted(id)) => {
                        return record_batch_filed(
                            queue,
                            filing_instance,
                            batch,
                            filed,
                            &id,
                            report,
                            outcomes,
                            dry_run,
                        );
                    }
                    Ok(ExactOpenSr::Ambiguous(ids)) => {
                        let cause = format!(
                            "multiple exact open coordinated-release requests: {}; escalating instead of adopting one",
                            ids.join(", ")
                        );
                        queue.escalate_batch(batch_id, &cause, Some(member), None, dry_run);
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, None);
                        return Ok(());
                    }
                    Ok(ExactOpenSr::None) => {
                        let cause =
                            format!("submit request already open for batch member {member}");
                        queue.escalate_batch(batch_id, &cause, Some(member), None, dry_run);
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, None);
                        return Ok(());
                    }
                    Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
                    Err(err) => {
                        defer_batch_filing(queue, batch_id, filing, dry_run);
                        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                        outcomes(
                            report,
                            filed,
                            "skipped",
                            &format!("cannot check for an exact open SR: {err}"),
                            None,
                        );
                        return Ok(());
                    }
                },
                Ok(false) => {}
                Err(err) if is_auth_error(&err) => return Err(auth_error("OBS")),
                Err(err) => {
                    defer_batch_filing(queue, batch_id, filing, dry_run);
                    report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                    outcomes(
                        report,
                        filed,
                        "skipped",
                        &format!("cannot check for an open SR for batch member {member}: {err}"),
                        None,
                    );
                    return Ok(());
                }
            }
        }
    }
    // One action intent on the batch, persisted before the
    // POST; members carry none.
    queue.set_batch_action_intent(
        batch_id,
        &format!(
            "file coordinated release {} ({} packages)",
            batch.release_key(),
            filed.len()
        ),
        dry_run,
    );
    if let Err(err) = queue.save_durable(dry_run) {
        queue.clear_batch_action_intent(batch_id, dry_run);
        defer_batch_filing(queue, batch_id, filing, dry_run);
        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
        outcomes(
            report,
            filed,
            "skipped",
            &format!("cannot persist the batch filing intent: {err}"),
            None,
        );
        return Ok(());
    }
    match post_error::post_once(|| gateway.file_create_request(&payload, dry_run)) {
        Ok(Some(filed_request)) => record_batch_filed(
            queue,
            filing_instance,
            batch,
            filed,
            &filed_request.id,
            report,
            outcomes,
            dry_run,
        ),
        Ok(None) => {
            queue.clear_batch_action_intent(batch_id, dry_run);
            report.direct_planned += 1;
            outcomes(
                report,
                filed,
                "planned",
                "dry-run: coordinated release plan logged, nothing filed",
                None,
            );
            Ok(())
        }
        Err(err) => {
            let filing_error = err.error();
            if is_auth_error(&filing_error.error) {
                // The intent stands unresolved: the POST may
                // have landed before the auth failure surfaced.
                return Err(auth_error("OBS"));
            }
            if dry_run.live() && is_filed_foreign_duplicate(&filing_error.error) {
                match exact_open_batch_request(gateway, batch, filing, filed) {
                    Ok(ExactOpenSr::Adopted(id)) => {
                        let cause = format!(
                            "coordinated release filed as {id} beside a foreign open duplicate; a human declines one"
                        );
                        queue
                            .mark_batch_filed(batch_id, &id, filing_instance.unwrap_or(""), dry_run)
                            .map_err(|e| {
                                store_error(&format!("cannot record batch filing: {e}"))
                            })?;
                        queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                        report.direct_filed += 1;
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, Some(id));
                        return Ok(());
                    }
                    _ => {
                        let cause = format!(
                            "coordinated release may have filed beside a foreign open duplicate: {}",
                            filing_error.error
                        );
                        queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, None);
                        return Ok(());
                    }
                }
            }
            if dry_run.live() && is_open_submit_duplicate(&filing_error.error) {
                match exact_open_batch_request(gateway, batch, filing, filed) {
                    Ok(ExactOpenSr::Adopted(id)) => {
                        return record_batch_filed(
                            queue,
                            filing_instance,
                            batch,
                            filed,
                            &id,
                            report,
                            outcomes,
                            dry_run,
                        );
                    }
                    Ok(ExactOpenSr::Ambiguous(ids)) => {
                        let cause = format!(
                            "multiple exact open coordinated-release requests: {}; escalating instead of adopting one",
                            ids.join(", ")
                        );
                        queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, None);
                        return Ok(());
                    }
                    Ok(ExactOpenSr::None) => {
                        let cause = "submit request already open for a batch member".to_string();
                        queue.clear_batch_action_intent(batch_id, dry_run);
                        queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, None);
                        return Ok(());
                    }
                    Err(lookup_err) if is_auth_error(&lookup_err) => {
                        return Err(auth_error("OBS"));
                    }
                    Err(lookup_err) => {
                        defer_batch_filing(queue, batch_id, filing, dry_run);
                        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                        outcomes(
                            report,
                            filed,
                            "skipped",
                            &format!("cannot check for an exact open SR: {lookup_err}"),
                            None,
                        );
                        return Ok(());
                    }
                }
            }
            // A proven refusal clears the intent and backs
            // off; a validator refusal streaks on the batch
            // filing and escalates at the bound. An ambiguous
            // failure keeps the intent for exact
            // reconciliation: the validator-refusal shape is
            // the proven pre-create refusal.
            let rule = filing_error.validator_refusal_rule().map(str::to_string);
            match rule {
                Some(rule) => {
                    queue.clear_batch_action_intent(batch_id, dry_run);
                    let count = if filing.validator_refusal_rule.as_deref() == Some(rule.as_str()) {
                        filing.validator_refusal_count.saturating_add(1)
                    } else {
                        1
                    };
                    if count >= VALIDATOR_REFUSAL_ESCALATE_AFTER {
                        let cause = format!(
                            "validator refusal for the coordinated release: rule {rule} refused the filing {count} cycles in a row; escalating for a human"
                        );
                        queue.escalate_batch(batch_id, &cause, None, None, dry_run);
                        report.escalated += 1;
                        outcomes(report, filed, "escalated", &cause, None);
                    } else {
                        let mut retry = filing.clone();
                        retry.validator_refusal_rule = Some(rule);
                        retry.validator_refusal_count = count;
                        retry.retry_after = Some((now_unix() + RETRY_DELAY_SECS).to_string());
                        queue.record_batch_filing_retry(batch_id, retry, dry_run);
                        report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                        outcomes(
                            report,
                            filed,
                            "skipped",
                            &format!(
                                "validator refusal, retrying after backoff: {}",
                                filing_error.error
                            ),
                            None,
                        );
                    }
                    Ok(())
                }
                None => {
                    // Ambiguous: the POST may have landed. The
                    // intent stands; the next cycle reconciles
                    // exactly before any re-POST.
                    defer_batch_filing(queue, batch_id, filing, dry_run);
                    report.count_direct_skipped(ForgeKind::Obs.as_str(), "");
                    outcomes(
                        report,
                        filed,
                        "skipped",
                        &format!(
                            "coordinated-release filing failed ambiguously; intent retained for exact reconciliation: {}",
                            filing_error.error
                        ),
                        None,
                    );
                    Ok(())
                }
            }
        }
    }
}

/// Defer the batch filing an hour (the retry backoff rides
/// the batch pending filing, like a solo filing).
pub(crate) fn defer_batch_filing(
    queue: &mut Queue,
    batch_id: &str,
    filing: &PendingFiling,
    dry_run: &DryRun,
) {
    let mut retry = filing.clone();
    retry.retry_after = Some((now_unix() + RETRY_DELAY_SECS).to_string());
    queue.record_batch_filing_retry(batch_id, retry, dry_run);
}

/// Record a filed batch SR: mirror onto batch and members in
/// one mutation, one filed decision for the cap, per-member
/// filed outcomes with the shared SR id, saved immediately.
#[allow(clippy::too_many_arguments)]
pub(crate) fn record_batch_filed(
    queue: &mut Queue,
    filing_instance: Option<&str>,
    batch: &crate::batch::BatchRecord,
    filed: &[String],
    id: &str,
    report: &mut SubmitterReport,
    outcomes: BatchOutcomes<'_>,
    dry_run: &DryRun,
) -> Result<(), GeectlError> {
    queue
        .mark_batch_filed(&batch.id, id, filing_instance.unwrap_or(""), dry_run)
        .map_err(|e| store_error(&format!("cannot record batch filing {id}: {e}")))?;
    queue.record_decision(
        DecisionRecord {
            package: filed.first().cloned().unwrap_or_default(),
            decision: "filed".to_string(),
            landed_id: Some(id.to_string()),
            at: now_iso(),
            instance: String::new(),
        },
        dry_run,
    );
    report.direct_filed += 1;
    outcomes(report, filed, "filed", id, Some(id.to_string()));
    queue
        .save(dry_run)
        .map_err(|e| store_error(&format!("cannot save after filing the batch as {id}: {e}")))?;
    Ok(())
}

/// The open request that is exactly this batch filing, if
/// one stands: creator, description, state, and every submit
/// action matching a filed member (source, target, cleanup,
/// pinned checked revision carrying the current tree).
pub(crate) fn exact_open_batch_request(
    gateway: &dyn ObsGateway,
    batch: &crate::batch::BatchRecord,
    filing: &PendingFiling,
    filed: &[String],
) -> Result<ExactOpenSr, GeectlError> {
    let acting_login = require_acting_login(gateway, "an exact open coordinated-release request")?;
    let Some(first) = filing.source_packages.first() else {
        return Ok(ExactOpenSr::None);
    };
    let ids = gateway.open_requests_for_package(&filing.source_project, first)?;
    if ids.len() > 50 {
        return Err(GeectlError::new(
            ErrorKind::ServerError,
            format!(
                "too many open requests for {}/{first} to judge an exact match",
                filing.source_project
            ),
        ));
    }
    let mut exact: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for id in &ids {
        if !seen.insert(id.clone()) {
            continue;
        }
        let request = gateway.show_request(id)?;
        if !exact_batch_request(&request, batch, filing, filed, &acting_login) {
            continue;
        }
        let mut carries = true;
        for source_package in &filing.source_packages {
            let pin = filing.identity.source_revs.get(source_package);
            if !gateway.source_revision_carries_current(
                &filing.source_project,
                source_package,
                pin.map(String::as_str),
            )? {
                carries = false;
                break;
            }
        }
        if carries {
            let exact_id = request.id.to_string();
            if !exact.contains(&exact_id) {
                exact.push(exact_id);
            }
        }
    }
    Ok(match exact.len() {
        0 => ExactOpenSr::None,
        1 => ExactOpenSr::Adopted(exact.remove(0)),
        _ => ExactOpenSr::Ambiguous(exact),
    })
}

pub(crate) fn exact_batch_request(
    request: &Request,
    batch: &crate::batch::BatchRecord,
    filing: &PendingFiling,
    filed: &[String],
    acting_login: &str,
) -> bool {
    if request.title.is_some()
        || request.priority.is_some()
        || request.accept_at.is_some()
        || request.description != filing.description
        || request.creator != acting_login
        || !matches!(request.state.name, RequestState::New | RequestState::Review)
        || request.state.superseded_by.is_some()
        || request.actions.len() != filed.len()
    {
        return false;
    }
    let mut matched: Vec<String> = Vec::new();
    for action in &request.actions {
        let RequestAction::Submit {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            sourceupdate,
            updatelink,
            makeoriginolder,
            acceptinfo,
        } = action
        else {
            return false;
        };
        if source_project != &filing.source_project
            || target_project.as_deref() != Some(batch.devel_project.as_str())
            || target_package.as_deref() != Some(source_package.as_str())
            || *sourceupdate != Some(SourceUpdate::Cleanup)
            || *updatelink
            || *makeoriginolder
            || acceptinfo.is_some()
            || !filing.source_packages.contains(source_package)
            || matched.contains(source_package)
        {
            return false;
        }
        let Some(pin) = filing.identity.source_revs.get(source_package) else {
            return false;
        };
        if !source_rev
            .as_deref()
            .is_some_and(|rev| rev.eq_ignore_ascii_case(pin))
        {
            return false;
        }
        matched.push(source_package.clone());
    }
    matched.len() == filed.len()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_direct_filings(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
    may_act: crate::live_gate::MayAct,
    membership: crate::queue::EntryMembership<'_>,
    broker_state: Option<&std::sync::Arc<crate::worker_broker::BrokerState>>,
    report: &mut SubmitterReport,
    decisions: &mut ExitDecisions,
) -> Result<(), GeectlError> {
    // Effective Testing from the resolved token: under
    // dry-run the gate is DryRun and testing has no effect.
    // A mid-loop Live -> Testing flip sets both, so the
    // hold binds this and every later filing.
    let mut testing = may_act.effective_testing();
    let mut effective_testing = testing;
    let mut applied_trust = AppliedTrust::new(config.trust.updater);
    // Collect the pending filings first: filing mutates the queue,
    // so the iteration cannot borrow it. Only pending entries
    // carry a filing: a filing that survives a terminal transition
    // (escalated, done, blocked) is dropped by the transition
    // itself (see `Queue::set_status`), and this filter is the
    // second half — a stale filing on a non-pending entry is never
    // filed past human triage.
    let pending: Vec<(crate::target::Target, String, String, PendingFiling)> = queue
        .entries()
        .iter()
        .filter(|entry| {
            entry.status == "pending" && !entry.cancelling() && entry.batch_id.is_none()
        })
        .filter_map(|entry| {
            entry.pending_filing.clone().map(|filing| {
                (
                    entry.target.clone(),
                    entry.package.clone(),
                    entry.instance.clone(),
                    filing,
                )
            })
        })
        .collect();
    // Entry scope and the entry index prepared once: the
    // loop asks per filing, never re-scanning every entry
    // per filing. The index refreshes per filing so entries
    // appended mid-loop index instead of scanning.
    let entry_scope = crate::queue::PreparedEntryScope::new(config).with_queue(queue);
    let mut entries = EntryIndex::prepare(queue);
    for (target, package, instance, filing) in pending {
        // Per-filing boundary recheck: an auth latch or a
        // mode flip landing during this loop binds the next
        // filing. The flip binds first: a drain/dry flip
        // drain-holds everything pending and persists it
        // even when an auth rejection landed beside it —
        // stopping on auth alone would leave the work
        // unheld for a restart that lifts the brake. The
        // latch then stops presenting the credential; a
        // testing flip engages the testing hold below for
        // this and every later filing.
        // Only an actual flip binds: an unchanged testing
        // snapshot keeps its own machinery below (graduated
        // and approved entries file), but a Testing -> safe
        // flip stops exactly like a Live -> safe flip — the
        // graduated entry the hold would have released must
        // not file past the brake.
        let snapshot = crate::live_gate::LiveGate::resolve(config, dry_run, testing);
        let gate_now = effective_gate(may_act, broker_state);
        if broker_state.is_some() {
            // The trust flip binds beside the gate flip:
            // updater reaching human drain-holds like a
            // safe gate, reaching audit engages the
            // testing hold for this and every later
            // filing.
            let trust_now = effective_updater_trust(config, broker_state);
            let trust_flip = applied_trust.observe(trust_now);
            match (boundary_flip(snapshot, gate_now), trust_flip) {
                (BoundaryFlip::DrainHold, _) | (_, BoundaryFlip::DrainHold) => {
                    let (direct, forwards) =
                        drain_hold_and_save(queue, dry_run, filing_instance, report)?;
                    eprintln!(
                        "submitter: drain flip mid-loop ({}): {direct} direct + {forwards} forward(s) drain-held",
                        flip_cause(gate_now, trust_now)
                    );
                    break;
                }
                (BoundaryFlip::TestingHold, _) | (_, BoundaryFlip::TestingHold) => {
                    testing = true;
                    effective_testing = true;
                }
                (BoundaryFlip::None, BoundaryFlip::None) => {}
            }
        }
        if crate::error::auth_rejection_noted() {
            break;
        }
        if broker_state.is_some_and(|state| state.auth_latched()) {
            eprintln!(
                "submitter: broker auth latch tripped mid-loop: filing stopped, pending filings stand"
            );
            break;
        }
        entries.refresh(queue);
        let Some(entry) = entries.get(queue, &target, &package, &instance).cloned() else {
            report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
            continue;
        };
        // A deferred filing can outlive the scope that admitted its worker.
        if !entry_scope.watches(queue, &entry, membership, Some(gateway)) {
            decisions
                .direct_ineligible
                .insert((target.clone(), package.clone(), instance.clone()));
            queue.release_sr_slot(&entry);
            report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
            report.outcomes.push(SubmitterEntryOutcome {
                package,
                forge: ForgeKind::Obs.as_str().to_string(),
                instance,
                outcome: "skipped".into(),
                reason: "outside updater scope".into(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // The retry backoff: a filing the server refused transiently
        // waits an hour before the submitter touches it again. An
        // unreadable backoff waits too (see `still_waiting`).
        if crate::queue::still_waiting(filing.retry_after.as_deref(), now_unix()) {
            // An unreadable backoff waits like a live one
            // (fail-closed) — but say so loudly: the filing waits
            // forever on this value until an operator clears it.
            if crate::queue::unreadable_wait(filing.retry_after.as_deref()) {
                crate::review_queue::warn_unreadable_wait_for(
                    &package,
                    "retry backoff",
                    filing.retry_after.as_deref(),
                    Some(&package),
                );
            }
            // A deferred filing holds its dispatch-run cap slot
            // until the submitter decides it: the backoff skip is
            // a decision, so release the slot before continuing —
            // without the release the slot stays reserved for the
            // rest of the run and the cap stops filings that should
            // file. The filing keeps its backoff (see
            // `record_pending_filing_for`): the release frees the
            // slot, never the wait.
            decisions
                .direct_ineligible
                .insert((target.clone(), package.clone(), instance.clone()));
            queue.release_sr_slot(&entry);
            report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "skipped".to_string(),
                reason: format!(
                    "retry backoff until {}",
                    filing.retry_after.as_deref().unwrap_or_default()
                ),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // A prior filing whose outcome the delta watch could not
        // read is unresolved: the request left the open list, but
        // its final state is unknown — it may have been declined.
        // Filing this entry now would file the same version blind.
        // The dispatcher skips such entries before the
        // worker runs; this is the backstop for a filing recorded
        // before the read failed. Like the backoff skip, the
        // deferral is a decision, so the cap slot is released.
        if let Some(filed) = &entry.filed_filing {
            let unresolved = queue
                .submission_baseline()
                .is_some_and(|baseline| baseline.filing_unresolved(&filed.instance, &filed.sr_id));
            if unresolved {
                decisions.direct_ineligible.insert((
                    target.clone(),
                    package.clone(),
                    instance.clone(),
                ));
                queue.release_sr_slot(&entry);
                report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "skipped".to_string(),
                    reason: format!(
                        "prior filing {} on {} unresolved: the delta watch has not read its outcome",
                        filed.sr_id, filed.instance
                    ),
                    sr_id: Some(filed.sr_id.clone()),
                    forward: false,
                });
                continue;
            }
        }
        // Testing mode holds the filing: the work is real, the filing
        // is not filed. The hold reads the run's mode or the entry's
        // mark — a filing recorded in a testing run stays held even
        // when the daemon later runs live, so a reload or a mode
        // flip never turns a held filing into a live one. A held
        // filing spends none of the daily SR cap: it is not filed.
        // Dry-run plans, never holds: in dry-run nothing files, so
        // the hold has nothing to withhold.
        // An approved testing review releases the hold for this
        // filing's tree only: the submitter files it below, and
        // `file_pending_filing` re-checks the stamp — a moved tree
        // goes Stale and the worker rebuilds it. Any other decision
        // (or none) holds, like an unreviewed filing.
        // A graduated package files live in a testing run: the
        // human confirmed graduation, so the hold does not
        // apply to it — every other package is still held.
        // But graduation never overrides an explicit NO on
        // the current tree: a decline recorded for this
        // filing's tree holds the filing even for a graduated
        // package (a declined tree that files
        // anyway was never reviewed). The stamp re-check is not a
        // substitute: a clean-GO declined tree passes it.
        if dry_run.live()
            && entry.testing_hold_applies_with(
                effective_testing,
                queue.trust().updater != crate::config::TrustMode::Agent,
            )
        {
            queue
                .mark_testing_for_target(&target, &package, &instance, dry_run)
                .map_err(|err| {
                    store_error(&format!("cannot mark {package} as a testing entry: {err}"))
                })?;
            eprintln!("submitter: holding the filing for {package} (testing mode)");
            // A held filing spends none of the daily SR cap: release
            // its dispatch-run slot before continuing, like the
            // backoff skip above — without the release the slot
            // stays reserved for the rest of the run.
            queue.release_sr_slot(&entry);
            report.direct_held += 1;
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "held".to_string(),
                reason: "testing mode: filing held for human review".to_string(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // An approved filing whose evidence cannot file
        // as-is (deferred attested stamp from a report-only
        // drain collect, unbound/absent verdict, unwaived
        // nits, NO-GO) waits for the dispatcher's grading
        // re-run: judging it here would stale/fatal-clear
        // the filing and void the approval in the same
        // cycle the dispatcher could not re-grade it
        // (transient skip). Approval and filing stand.
        if dry_run.live()
            && entry.testing_review_approved()
            && !entry.approved_filing_proven(&filing)
        {
            queue.release_sr_slot(&entry);
            report.direct_held += 1;
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "held".to_string(),
                reason: "approved filing awaiting grading re-run".to_string(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        // The daily SR cap bounds the run, filing-kind aware:
        // OBS filings (a submit, or an SLE maintenance-obs
        // incident from a Leap entry) stop when the cap is
        // reached. Gitea pull requests are not SRs and do not
        // count against it. Return this filing's reservation
        // first: the check reads the gate, and a filing that
        // already holds a slot must not count against itself.
        queue.release_sr_slot(&entry);
        if Queue::sr_bound_filing(&entry, &filing) && queue.no_sr_slot_left(config.daily_sr_cap) {
            report.count_direct_cap_stopped(ForgeKind::Obs.as_str(), &instance);
            report.outcomes.push(SubmitterEntryOutcome {
                package: package.clone(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: instance.clone(),
                outcome: "cap-stopped".to_string(),
                reason: crate::queue::DAILY_SR_CAP_REASON.to_string(),
                sr_id: None,
                forward: false,
            });
            continue;
        }
        match file_pending_filing(
            queue,
            gateway,
            config,
            &entry,
            &filing,
            filing_instance,
            dry_run,
        ) {
            FileOutcome::Filed(id) => {
                report.direct_filed += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "filed".to_string(),
                    reason: id.clone(),
                    sr_id: Some(id.clone()),
                    forward: false,
                });
                record_direct_filed(
                    queue,
                    &mut entries,
                    gateway,
                    &target,
                    &package,
                    &instance,
                    &filing,
                    filing_instance,
                    &id,
                    None,
                    dry_run,
                )?;
            }
            FileOutcome::Planned => {
                report.direct_planned += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "planned".to_string(),
                    reason: "dry-run: plan logged, nothing filed".to_string(),
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Stale(reason) => {
                queue.clear_pending_filing_for_target(&target, &package, &instance, dry_run);
                // The leg-specific reason rides through as the
                // message; the fixed message is the fallback for
                // an empty reason.
                let reason = if reason.is_empty() {
                    "the gate stamp no longer proves its tree".to_string()
                } else {
                    reason
                };
                eprintln!("submitter: dropping the filing for {package}: {reason}");
                report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::FiledForeign { reason, filed_id } => {
                // The filing landed: record the id like a filed
                // outcome (cap count, filed evidence, baseline
                // handle, outcomes ledger) and persist before
                // the next entry, escalating for the foreign
                // duplicate beside it. A crash before the save
                // would leave only the generic intent on disk,
                // which could later reconcile as an ordinary
                // success. Without an id (no exact lookup for
                // the arm) the escalation alone records it, with
                // the filing error in the reason, likewise saved
                // immediately.
                queue.clear_pending_filing_for_target(&target, &package, &instance, dry_run);
                if let Some(id) = &filed_id {
                    record_direct_filed(
                        queue,
                        &mut entries,
                        gateway,
                        &target,
                        &package,
                        &instance,
                        &filing,
                        filing_instance,
                        id,
                        Some(&reason),
                        dry_run,
                    )?;
                    report.direct_filed += 1;
                } else {
                    queue
                        .escalate_for_target(&target, &package, &instance, &reason, dry_run)
                        .map_err(|err| store_error(&format!("cannot escalate {package}: {err}")))?;
                    queue.save(dry_run).map_err(|err| {
                        store_error(&format!(
                            "cannot save the queue after escalating {package}: {err}"
                        ))
                    })?;
                }
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: filed_id,
                    forward: false,
                });
            }
            FileOutcome::Duplicate { reason } | FileOutcome::Fatal { reason } => {
                queue.clear_pending_filing_for_target(&target, &package, &instance, dry_run);
                queue
                    .escalate_for_target(&target, &package, &instance, &reason, dry_run)
                    .map_err(|err| store_error(&format!("cannot escalate {package}: {err}")))?;
                // An escalation is not a skip: the outcome row reads
                // "escalated", so counting it in `direct_skipped`
                // would leave the folded `skipped` total with no
                // matching row.
                report.escalated += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "escalated".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Held { reason } => {
                // Redacted: no package name beside the embargo
                // hold reason on stderr.
                eprintln!("submitter: filing held: {reason}");
                report.direct_held += 1;
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "held".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Skipped { reason } => {
                // A lock held by another executor means a
                // concurrent run owns the item: skip without
                // recording anything — no backoff, no lock touch.
                // Recording a backoff here would drop the owner's
                // lock (`record_pending_filing_for` clears it) and
                // delay the owner's fresh filing by the retry
                // hour; the owner rebuilds the filing when its
                // worker hands one over.
                eprintln!("submitter: skipping the filing for {package}: {reason}");
                report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                report.outcomes.push(SubmitterEntryOutcome {
                    package: package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: instance.clone(),
                    outcome: "skipped".to_string(),
                    reason,
                    sr_id: None,
                    forward: false,
                });
            }
            FileOutcome::Retryable {
                reason,
                reached_post,
                unresolved,
                validator_refusal_rule,
            } => {
                // A deterministic validator refusal escalates after
                // the third consecutive refusal (first refusal + 2
                // hourly retries): the same filing refuses
                // identically every hour until the package content
                // changes, and the LLM cannot unblock it on its
                // own — past that point a human owns it. Any other
                // POST failure resets the streak: the refusal shape
                // changed, so the count starts over. A pre-POST
                // failure never reached the validator, so it
                // preserves the streak: alternating refusal and
                // transient pre-POST failure still reaches the
                // third counted refusal, and a persistently failing
                // pre-POST step cannot skip silently forever.
                // Only a POST failure proves the refusal shape
                // changed, so the match below runs only when the
                // POST was reached.
                let mut filing = filing.clone();
                let escalate_reason = if !reached_post {
                    None
                } else {
                    match validator_refusal_rule.as_deref() {
                        Some(rule) => {
                            let count = if filing.validator_refusal_rule.as_deref() == Some(rule) {
                                filing.validator_refusal_count.saturating_add(1)
                            } else {
                                1
                            };
                            filing.validator_refusal_rule = Some(rule.to_string());
                            filing.validator_refusal_count = count;
                            if count >= VALIDATOR_REFUSAL_ESCALATE_AFTER {
                                Some(format!(
                                    "validator refusal for {package}: rule {rule} refused the filing {count} cycles in a row; escalating for a human"
                                ))
                            } else {
                                None
                            }
                        }
                        None => {
                            filing.validator_refusal_rule = None;
                            filing.validator_refusal_count = 0;
                            None
                        }
                    }
                };
                if let Some(reason) = escalate_reason {
                    queue.clear_pending_filing_for_target(&target, &package, &instance, dry_run);
                    queue
                        .escalate_for_target(&target, &package, &instance, &reason, dry_run)
                        .map_err(|err| store_error(&format!("cannot escalate {package}: {err}")))?;
                    report.escalated += 1;
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                } else {
                    if unresolved {
                        eprintln!(
                            "submitter: deferring the filing for {package} unresolved (the POST may have landed; intent retained for exact reconciliation): {reason}"
                        );
                    } else {
                        eprintln!("submitter: deferring the filing for {package}: {reason}");
                    }
                    let until = (now_unix() + RETRY_DELAY_SECS).to_string();
                    filing.retry_after = Some(until);
                    queue
                        .record_pending_filing_for_target(
                            &target, &package, &instance, filing, dry_run,
                        )
                        .map_err(|err| {
                            store_error(&format!(
                                "cannot record the retry backoff for {package}: {err}"
                            ))
                        })?;
                    report.count_direct_skipped(ForgeKind::Obs.as_str(), &instance);
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "skipped".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                }
            }
            FileOutcome::WaitNits { reason } => {
                // A GO with nits waits for the fix loop, bounded
                // by budget: route an ocr-review handoff
                // with the nit findings as context. The handoff
                // builds from the entry as it stands now — the
                // proof run unlocked and unspent it — so the
                // attempt counts from the stored record. While
                // attempts remain and the budget is unspent the
                // entry parks for re-spawn; past the cap a human
                // owns it. No hour backoff: a nit is not a
                // transient failure, and the backoff would stall
                // the fix loop for an hour per nit round.
                entries.refresh(queue);
                let entry = entries
                    .get(queue, &target, &package, &instance)
                    .cloned()
                    .unwrap_or(entry);
                let evidence = entry
                    .ocr_verdict
                    .as_ref()
                    .map(ocr_findings_list)
                    .unwrap_or_default();
                let handoff = HandoffRecord::from_entry(
                    &entry,
                    HandoffKind::Llm,
                    OCR_REVIEW_STEP,
                    vec![],
                    &filing.tree,
                    &evidence,
                    Some(&filing.source_project),
                );
                // Unknown trust audit/human: no automatic
                // fix-loop re-spawn, mirroring the dispatcher
                // handoff rule — the handoff escalates for a
                // human with attempts remaining.
                let respawn = queue.trust().unknown == crate::config::TrustMode::Agent
                    && handoff.attempt <= OCR_REVIEW_MAX_RESPAWNS
                    && handoff.time_remaining_secs != Some(0)
                    && handoff.tokens_remaining != Some(0)
                    && handoff.micros_remaining != Some(0);
                if respawn {
                    queue
                        .record_stuck_handoff_for_target(
                            &target, &package, &instance, handoff, dry_run,
                        )
                        .map_err(|err| {
                            store_error(&format!(
                                "cannot park the OCR fix-loop handoff for {package}: {err}"
                            ))
                        })?;
                    report.direct_waiting_nits += 1;
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "stuck".to_string(),
                        reason: reason.clone(),
                        sr_id: None,
                        forward: false,
                    });
                } else {
                    queue
                        .escalate_with_handoff_for_target(
                            &target,
                            &package,
                            &instance,
                            &reason,
                            Some(handoff),
                            dry_run,
                        )
                        .map_err(|err| {
                            store_error(&format!(
                                "cannot escalate the OCR fix-loop handoff for {package}: {err}"
                            ))
                        })?;
                    report.escalated += 1;
                    report.outcomes.push(SubmitterEntryOutcome {
                        package: package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: instance.clone(),
                        outcome: "escalated".to_string(),
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                }
            }
            FileOutcome::AuthFailed { forge, .. } => {
                // Auth stops the whole run with an error: every
                // further filing would fail the same way, and the
                // token needs a human. The pending filings stay
                // for the next cycle. The direct phase's outcomes
                // are saved first — but a failed save must not
                // swallow the auth signal: it is logged, and the
                // run still fails with the auth error.
                let error = auth_error(forge);
                crate::error::note_geectl_auth_rejection(&error);
                // The forward pass won't run, and rejected credentials cannot resolve aliases.
                if effective_testing {
                    let mut reviews = ReviewIndex::prepare(queue);
                    let scope = config.prepare_scope(ForgeKind::Obs);
                    let facts = ForwardMembershipFacts::prepare(config, &scope, membership.set());
                    for candidate in all_forward_candidates(queue, &config.embargoed_packages()) {
                        if let Some(record) =
                            reviews.get_mut(queue, &candidate.instance, &candidate.reference)
                        {
                            let target =
                                format!("{}/{}", candidate.devel_project, candidate.package);
                            hold_unresolved_forward(
                                record,
                                &scope,
                                &facts,
                                &target,
                                membership.set(),
                            );
                        }
                    }
                }
                if let Err(err) = save_direct_outcomes(queue, dry_run) {
                    eprintln!("submitter: cannot save the direct outcomes: {err}");
                }
                return Err(error);
            }
        }
    }
    save_direct_outcomes(queue, dry_run)?;
    Ok(())
}

/// Persist the direct phase's outcomes: the Filed arm saves
/// immediately per filing (a crash must not lose a filed id), but
/// the other arms mutate the queue too (a dropped filing, an
/// escalation, a retry backoff) — those reach the store here, so
/// the one-shot path does not silently lose them. A failed save
/// is an error: the run fails loudly instead of exiting 0 with
/// the outcomes in memory only.
pub(crate) fn save_direct_outcomes(queue: &mut Queue, dry_run: &DryRun) -> Result<(), GeectlError> {
    queue.save(dry_run).map_err(|err| {
        store_error(&format!(
            "cannot save the queue after the direct filings: {err}"
        ))
    })
}

/// Why a pending filing kind this submitter does not file
/// escalates: the kind is unknown. (`maintenance-obs` is a
/// live kind — the SLE incident arm — and never reaches
/// here; its proof chain judges it.)
pub(crate) fn unfileable_kind_reason(entry: &QueueEntry, kind: &str) -> String {
    format!("unknown pending filing kind {kind:?} for {}", entry.package)
}

/// The shape defect of a pending filing, when the filing is
/// malformed: a filing that names no source package, a kind
/// this submitter does not file, or a maintenance-gitea
/// filing whose head is not `login:branch` or that names no
/// repo. A `maintenance-obs` filing is a live kind (the SLE
/// incident arm); its proof chain is re-judged before filing,
/// never its persisted fields alone. These reach the
/// submitter only through a corrupted queue file, a worker
/// bug, or a store written by an older build — the worker
/// always records a well-formed filing — so a malformed
/// filing is Fatal
/// (escalate for a human) instead of Stale: the stamp check
/// below returns `Ok(false)` for the same conditions, which
/// would drop the filing silently and rebuild the same broken
/// filing next cycle forever.
pub(crate) fn malformed_filing_reason(
    entry: &QueueEntry,
    filing: &PendingFiling,
) -> Option<String> {
    if !matches!(
        filing.kind.as_str(),
        "submit" | "maintenance-obs" | "maintenance-gitea"
    ) {
        return Some(unfileable_kind_reason(entry, &filing.kind));
    }
    if filing.source_packages.is_empty() {
        return Some(format!(
            "pending filing for {} names no source package",
            entry.package
        ));
    }
    if filing.description.trim().is_empty() {
        return Some(format!(
            "pending filing for {} names no description",
            entry.package
        ));
    }
    if filing.kind.as_str() == "maintenance-gitea" {
        let head_ok = filing
            .gitea_head
            .as_deref()
            .and_then(|head| head.split_once(':'))
            .is_some_and(|(login, branch)| !login.is_empty() && !branch.is_empty());
        if !head_ok {
            return Some(format!(
                "maintenance-gitea filing for {} names a malformed head branch {:?}: expected login:branch",
                entry.package, filing.gitea_head
            ));
        }
        if filing.gitea_repo.is_none() {
            return Some(format!(
                "maintenance-gitea filing for {} names no repo",
                entry.package
            ));
        }
        if filing
            .gitea_title
            .as_deref()
            .is_none_or(|title| title.trim().is_empty())
        {
            return Some(format!(
                "maintenance-gitea filing for {} names no title",
                entry.package
            ));
        }
    }
    None
}

/// The durable intent the submitter records before a filing POST:
/// what may have landed if the run crashes after the POST. The
/// filed id does not exist yet, so the intent names the filing
/// kind and the package; the landed id is recorded by
/// `mark_filed` on success.
pub(crate) fn filing_intent(package: &str, filing: &PendingFiling) -> String {
    // A submit files the filing's first source package: for a
    // renamed entry that is the devel package, not the entry
    // package — the intent must name what the SR actually
    // targets, or a human triaging the residue looks for the
    // wrong package. Other kinds keep the entry package (the
    // incident covers the filing's packages; the pull request
    // names the repo, which the entry package identifies).
    let filed = match filing.kind.as_str() {
        "submit" => filing
            .source_packages
            .first()
            .map(String::as_str)
            .unwrap_or(package),
        _ => package,
    };
    match filing.kind.as_str() {
        "submit" => format!("file SR for {filed}"),
        "maintenance-obs" => format!("file maintenance incident for {filed}"),
        "maintenance-gitea" => format!("file maintenance pull request for {filed}"),
        // An unknown kind is not a submit: name it, so a crash
        // recovery reads what was actually attempted.
        other => format!("file {other} for {filed}"),
    }
}

/// Record the filing intent and persist it, immediately before
/// the filing POST: a crash after the POST leaves
/// a parked entry the next run escalates instead of re-filing
/// (see `Queue::reclaim_stale`). The filing never goes out
/// without the intent.
///
/// The record runs here — after the pre-POST validation in the
/// `file_*` functions, never before it — so a validation failure
/// (an open SR, an unbuildable payload, a refused pool route)
/// never leaves a durable intent for a filing that never went
/// out. On a failed persist the intent is cleared again in
/// memory, so a later save cannot persist an intent for a filing
/// that never happened.
pub(crate) fn record_filing_intent(
    queue: &mut Queue,
    entry: &QueueEntry,
    filing: &PendingFiling,
    dry_run: &DryRun,
) -> Result<(), String> {
    if let Err(err) = queue.record_action_intent_for_target(
        &entry.target,
        &entry.package,
        &entry.instance,
        &filing_intent(&entry.package, filing),
        dry_run,
    ) {
        return Err(format!(
            "cannot record the filing intent for {}: {err}",
            entry.package
        ));
    }
    if let Err(err) = queue.save_durable(dry_run) {
        eprintln!(
            "warning: cannot persist the filing intent for {}; skipping (no write without a durable intent)",
            entry.package
        );
        queue.clear_action_intent_for_target(
            &entry.target,
            &entry.package,
            &entry.instance,
            dry_run,
        );
        return Err(format!(
            "cannot persist the filing intent for {}: {err}",
            entry.package
        ));
    }
    Ok(())
}

/// The SLE/SLFO refusal for one pending filing, or `None`
/// when the community route stands: membership is read for
/// the entry's target project (Factory for a submit, the Leap
/// release for a maintenance filing) and decided by
/// `crate::target::sle_routing`, with the SLE incident target
/// judged by the server-recorded `OBS:UpdateProject` proof
/// (`crate::target::sle_refusal_reason`): only a recorded
/// value exactly matching the derived sibling names the update
/// project, and a proven update project alone files nothing
/// on a community route. A membership or
/// proof read failure is an error: the caller defers
/// fail-closed, never files unjudged.
pub(crate) fn sle_routing_refusal(
    gateway: &dyn ObsGateway,
    entry: &QueueEntry,
) -> Result<Option<String>, GeectlError> {
    let kind = gateway.sle_membership_kind(&entry.target.obs_project(), &entry.package)?;
    sle_refusal_reason(
        &sle_routing(&kind),
        &entry.target,
        &entry.package,
        |project| gateway.project_update_project(project),
    )
}

/// Shared-devel alias embargo hold for one submit filing:
/// two Factory aliases of one devel package share one
/// source tree, so a filing under the unmarked alias
/// (`source_packages` naming the devel package, target the
/// devel project) carries the embargoed tree publicly.
/// Expand each source package to every Factory alias and
/// hold on intersection with the marked/held names; an
/// unreadable alias mapping fails closed (held). No
/// marking standing, or a non-submit filing, never holds
/// here. A maintenance filing expands the entry
/// package's devel identity the same way.
pub(crate) fn embargo_alias_hold(
    queue: &Queue,
    config: &Config,
    gateway: &dyn ObsGateway,
    filing: &PendingFiling,
    entry_package: Option<&str>,
) -> bool {
    let mut embargoed: Vec<&str> = config.embargoed_packages().into_iter().collect();
    embargoed.extend(
        queue
            .entries()
            .iter()
            .filter(|entry| entry.embargoed)
            .map(|entry| entry.package.as_str()),
    );
    if embargoed.is_empty() {
        return false;
    }
    if filing.kind != "submit" {
        // Maintenance filing: the source names carry the
        // release suffix, so expand the entry package's
        // devel identity instead. Unreadable fails closed.
        let Some(package) = entry_package else {
            return false;
        };
        let Ok(Some((devel_project, devel_package))) =
            gateway.devel_project(crate::factory::FACTORY_PROJECT, package)
        else {
            return true;
        };
        if embargoed.contains(&devel_package.as_str()) {
            return true;
        }
        return match gateway.factory_packages_for_devel(&devel_project, &devel_package) {
            Ok(aliases) => aliases
                .iter()
                .any(|alias| embargoed.contains(&alias.as_str())),
            Err(_) => true,
        };
    }
    filing.source_packages.iter().any(|source| {
        embargoed.contains(&source.as_str())
            || match gateway.factory_packages_for_devel(&filing.target_project, source) {
                Ok(aliases) => aliases
                    .iter()
                    .any(|alias| embargoed.contains(&alias.as_str())),
                Err(_) => true,
            }
    })
}

pub(crate) fn file_pending_filing(
    queue: &mut Queue,
    gateway: &dyn ObsGateway,
    config: &Config,
    entry: &QueueEntry,
    filing: &PendingFiling,
    filing_instance: Option<&str>,
    dry_run: &DryRun,
) -> FileOutcome {
    // An embargoed entry files nothing, whatever filing it
    // carries: every filing surface is public. Held, not
    // escalated (like the batch filing hold): the filing
    // stands for the post-disclosure cycle, and the filing
    // text, which may name embargoed detail, never reaches
    // a forge.
    if entry.embargoed
        || config.embargoed_packages().contains(entry.package.as_str())
        || queue
            .entries()
            .iter()
            .any(|other| other.embargoed && other.package == entry.package)
        || embargo_alias_hold(queue, config, gateway, filing, Some(&entry.package))
    {
        return FileOutcome::Held {
            reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
        };
    }
    // The shape check comes first: a malformed filing is Fatal
    // (escalate), never Stale — the stamp check below returns
    // `Ok(false)` for the same conditions, which would drop the
    // filing silently and rebuild the same broken one next cycle.
    if let Some(reason) = malformed_filing_reason(entry, filing) {
        return FileOutcome::Fatal { reason };
    }
    // Route the filing through the entry's own instance client:
    // an instance with no client escalates the filing instead of
    // filing through another instance's credentials, and the
    // resolution happens before the lock take so a missing client
    // never spends a filing attempt.
    let gateway = match gateway.for_instance(&entry.instance) {
        Ok(gateway) => gateway,
        Err(err) => {
            return FileOutcome::Fatal {
                reason: err.to_string(),
            };
        }
    };
    // Take the filing lock BEFORE the re-checks: a filing on an
    // entry held by another executor predates the owner run and
    // must not reach the submitter while the owner may file it
    // too — and the re-checks below can return Retryable
    // (WaitNits, a tree re-read error, a stranded/landed re-check
    // error), whose arm records a retry backoff via
    // `record_pending_filing_for`, which unconditionally clears
    // the entry lock and preserves the backoff for the owner's
    // fresh filing. Taking the lock first makes a lock-held entry
    // return Skipped before any Retryable can be produced; the
    // owner rebuilds the filing when its worker hands one over.
    // Every early return below releases the lock it took (the
    // post-file epilogue already does for the dispatch outcomes);
    // a crash between take and release leaves a submitter lock
    // with no intent, which reclaim returns to pending.
    // The take bumps `attempts` only on a fresh take; a
    // re-acquired submitter lock (heartbeat) takes no attempt.
    // Remember which it was: a pre-failure Retryable must not
    // spend an attempt this call did not take (see the Retryable
    // arms below and in the `file_*` functions), or the schedule
    // prioritises the entry as if it had been attempted.
    let lock_fresh = !matches!(&entry.lock, Some(lock) if lock.locked_by == SUBMITTER_LOCK_OWNER);
    if let Err(err) = queue.lock_entry_for_target(
        &entry.target,
        &entry.package,
        &entry.instance,
        SUBMITTER_LOCK_OWNER,
        now_unix(),
        dry_run,
    ) {
        return FileOutcome::Skipped {
            reason: format!("cannot take the filing lock for {}: {err}", entry.package),
        };
    }
    // A residue intent means a previous run may already have
    // filed: an ambiguous POST retained it unresolved, or a
    // crash left it with the lock. Reconcile exactly before
    // any re-POST: an open request that is exactly this filing
    // adopts as filed; anything else escalates with the
    // unreconciled intent instead of re-filing blind — the
    // `has_open_sr` guard cannot be relied on (it checks one
    // name, and the renamed-package fallback misses), and a
    // landed-then-declined request is invisible to the open
    // search, so "no exact open request" never proves nothing
    // landed. A failed reconcile read defers unresolved. Live
    // runs only: in dry-run nothing files, so the check is
    // moot and the filing plans as usual.
    if dry_run.live()
        && let Some(intent) = entry.action_intent.clone()
    {
        return reconcile_residue_intent(
            queue, gateway, entry, filing, &intent, lock_fresh, dry_run,
        );
    }
    // Dispatch-orphan residue beside the filing: a worker may
    // still run uncollected under a distinct intent run and
    // file its own run. Park like the action intent above;
    // reclaim or the dispatch guard resolves the orphan first.
    // An intent naming the spawn record's own run is that
    // spawn's duplicate, not a distinct orphan: collect owns
    // it and the guard does not fire.
    if dry_run.live()
        && let Some(run_id) = entry.first_distinct_orphan_run_id()
    {
        return FileOutcome::Duplicate {
            reason: format!(
                "unreconciled dispatch intent (run {run_id}) distinct from the spawn record"
            ),
        };
    }
    // The SLE/SLFO routing re-check, before the stamp and
    // parity reads and any POST: the worker consulted
    // membership when the filing was built, but a filing
    // persisted before the guard (or a membership that moved
    // since) must not file to Factory or community Leap. An
    // SLE-base/SLFO verdict is Fatal with the redirect named;
    // a membership read that fails defers fail-closed (auth
    // stops the run) — unjudgeable never defaults to filing.
    // A maintenance-obs filing instead re-judges the full SLE
    // proof chain here (and again at filing time): it is the
    // SLE arm's own filing, never a community filing, and it
    // never files on its persisted fields alone.
    match if filing.kind == "maintenance-obs" {
        judge_sle_filing(gateway, entry, filing, proven_maintenance_target())
    } else {
        sle_routing_refusal(gateway, entry)
    } {
        Ok(None) => {}
        Ok(Some(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Fatal { reason };
        }
        Err(err) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            if is_auth_error(&err) {
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!(
                    "cannot judge the SLE/SLFO routing for {} on {}: {err}; refusing to file unjudged",
                    entry.package, entry.target
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    // The exact-tree check: the entry's gate stamp exists, names
    // the filing's tree, and carries a GREEN build + PASS review —
    // and the branch tree as it stands now still hashes to the
    // filing's tree, and the recorded OCR verdict is a clean GO for
    // this tree.
    match stamp_proves_tree(gateway, entry, filing) {
        Ok(StampProof::Proved) => {}
        Ok(StampProof::Unproved(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Stale(reason);
        }
        Ok(StampProof::WaitNits(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::WaitNits { reason };
        }
        Ok(StampProof::NoGo(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Fatal { reason };
        }
        Ok(StampProof::AttestedGo { reason, nits }) => {
            if dry_run.live() {
                let _ = queue.unlock_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    dry_run,
                );
                return FileOutcome::Fatal { reason };
            }
            if nits {
                let _ = queue.unlock_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    dry_run,
                );
                restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
                return FileOutcome::WaitNits { reason };
            }
            // Dry-run clean attested GO: plan as before.
        }
        Err(err) => {
            return tree_reread_failure(queue, entry, filing, err, lock_fresh, dry_run);
        }
    }
    // The stranded/landed re-check: the dispatch gate judged these
    // legs before the worker recorded this filing, and the stranded
    // leg reads the recorded forward verdict — DUE verdicts are
    // recorded only by the forward evaluation, after the direct
    // filings in the same run. A forward that first becomes DUE in
    // this run cannot stop dispatch, so the submitter re-checks
    // both legs live before filing: a DUE forward, or a devel
    // already at the entry's upstream version, drops the filing
    // like a moved tree.
    match stranded_or_landed(
        queue,
        gateway,
        &config.downgrade_overrides,
        entry,
        filing_instance,
        &config.embargoed_packages(),
    ) {
        Ok(None) => {}
        Ok(Some(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Stale(reason);
        }
        Err(err) => {
            if is_auth_error(&err) {
                let _ = queue.unlock_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    dry_run,
                );
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!(
                    "cannot re-check the stranded/landed legs for {}: {err}",
                    entry.package
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    // The parity re-check: the candidate build judged against
    // the target (previous-version) build, live, before filing.
    // Regression and undetermined defer the filing hourly for
    // determination; a build still in flight defers it until
    // it settles. The filing itself is kept, like a transient
    // refusal: the baseline may settle, the target may break
    // the same way (parity), or the branch may be rebuilt. A
    // specified-repository definition gap on a maintenance
    // filing escalates instead: settled cells built against
    // another definition are wrong-baseline evidence, and a
    // candidate that never got the repository defers
    // undetermined hourly forever if it is only deferred.
    match candidate_parity(gateway, entry, filing) {
        Ok(CandidateParity::Pass) => {}
        Ok(CandidateParity::Defer(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason,
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
        Ok(CandidateParity::Escalate(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Fatal { reason };
        }
        Err(err) => {
            if is_auth_error(&err) {
                let _ = queue.unlock_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    dry_run,
                );
                return FileOutcome::AuthFailed {
                    forge: "OBS",
                    unresolved: false,
                };
            }
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            restore_attempt_on_pre_failure(queue, entry, lock_fresh, dry_run);
            return FileOutcome::Retryable {
                reason: format!(
                    "cannot judge the candidate build parity for {}: {err}",
                    entry.package
                ),
                validator_refusal_rule: None,
                reached_post: false,
                unresolved: false,
            };
        }
    }
    // The pin bracket: parity judged the candidate build live,
    // and the source may have moved while those reads ran —
    // parity evidence for a newer tree must not file the older
    // pinned tree. Re-judge the checked pin against the live
    // source before any POST: a moved pin drops the filing
    // stale like the stamp check's pin leg, a failed re-read
    // defers it pre-POST.
    match checked_pin_live_files(gateway, entry, filing) {
        Ok(Ok(_files)) => {}
        Ok(Err(reason)) => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            return FileOutcome::Stale(reason);
        }
        Err(err) => {
            return tree_reread_failure(queue, entry, filing, err, lock_fresh, dry_run);
        }
    }
    // The dispatch: each `file_*` validates first, then records
    // the filing intent and persists it immediately before its
    // POST (see `record_filing_intent`) — a validation failure
    // never leaves a durable intent behind. A pre-POST Retryable
    // inside a `file_*` restores the attempt the lock take spent;
    // a POST-failure Retryable keeps it — the POST may have landed.
    // The acting home project the cleanup-carrying builders
    // judge their source against: this instance view's acting
    // login, with config `home_project` accepted only when it
    // names that login's home — the base the worker branched
    // under. An identity mismatch escalates before any filing
    // leg runs.
    let own_home = match own_home_project(&config.home_project, gateway.acting_login().as_deref()) {
        Ok(own_home) => own_home,
        Err(reason) => return FileOutcome::Fatal { reason },
    };
    let outcome = match filing.kind.as_str() {
        "submit" => file_submit(
            queue,
            gateway,
            entry,
            filing,
            own_home.as_deref(),
            lock_fresh,
            dry_run,
        ),
        "maintenance-obs" => {
            file_maintenance_obs(queue, gateway, entry, filing, lock_fresh, dry_run)
        }
        "maintenance-gitea" => {
            file_maintenance_gitea(queue, gateway, entry, filing, lock_fresh, dry_run)
        }
        other => FileOutcome::Fatal {
            reason: unfileable_kind_reason(entry, other),
        },
    };
    match &outcome {
        // Filed: the caller marks it filed, which drops the lock
        // and the intent with it.
        FileOutcome::Filed(_) => {}
        // Ambiguous POST or a filed-foreign landing: the write
        // may have (or did) land, so the intent stays unresolved
        // until exact reconciliation or the caller's filed
        // record consumes it. Release the lock only; persist so
        // a crash cannot resurrect a cleared intent. The next
        // cycle's residue check reconciles before any re-POST.
        FileOutcome::Retryable {
            unresolved: true, ..
        }
        | FileOutcome::AuthFailed {
            unresolved: true, ..
        }
        | FileOutcome::FiledForeign { .. } => {
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            if let Err(err) = queue.save(dry_run) {
                eprintln!(
                    "warning: cannot persist the unresolved filing intent for {}; the durable intent may park the entry on the next run: {err}",
                    entry.package
                );
            }
        }
        // Nothing landed (proven refusal or pre-POST failure):
        // the intent must not outlive the attempt, or reclaim
        // would park an entry whose filing never happened. Clear
        // it and release the lock; the filing itself stays for
        // the caller's outcome handling (drop, escalate, or
        // retry). Persist the clear here, with the outcome: the
        // end-of-phase save is not the backstop for it — a crash
        // between the two would leave the durable intent behind
        // and park the entry on the next run for a filing that
        // never went out. A failed save only warns: the outcome
        // stands, and the end-of-phase save retries the same
        // write (and fails the run loudly if it fails too).
        _ => {
            queue.clear_action_intent_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            let _ = queue.unlock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                dry_run,
            );
            if let Err(err) = queue.save(dry_run) {
                eprintln!(
                    "warning: cannot persist the cleared filing intent for {}; the durable intent may park the entry on the next run: {err}",
                    entry.package
                );
            }
        }
    }
    outcome
}
