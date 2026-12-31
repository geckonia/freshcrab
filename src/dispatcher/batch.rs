use super::*;

/// Route one member failure by class: transient retries
/// the batch as one item (proven members keep their
/// stamps) until the batch attempt budget is spent; an
/// OCR NO-GO clears only the named member's proof and
/// re-runs it; a deterministic failure splits the member
/// out only when the dependency graph proves nothing
/// depends on it, else the whole batch holds escalated
/// naming the release, member count and blocking member,
/// with hold / retry / file-partial as the human decide
/// options. Partial filing is never automatic.
#[allow(clippy::too_many_arguments)]
pub(crate) fn route_batch_failure(
    queue: &mut Queue,
    config: &Config,
    dry_run: &DryRun,
    testing: bool,
    batch_id: &str,
    member: &str,
    reason: &str,
    handoff: Option<HandoffRecord>,
    stuck: bool,
    graph: Option<&std::collections::BTreeMap<String, std::collections::BTreeSet<String>>>,
    report: &mut DispatchReport,
) -> Result<(), QueueError> {
    // Classify before counting: the failure budget counts
    // routed failures only, and an already-landed member is
    // not a failure. Counting it burned one attempt per
    // landed member, so a landed member followed by one
    // transient failure escalated with zero retries left.
    let class = crate::batch::classify_failure(handoff.as_ref(), reason, stuck);
    if class != crate::batch::BatchFailureClass::AlreadyLanded {
        queue.record_batch_failure(batch_id, dry_run);
    }
    let batch = queue.batch(batch_id).expect("batch").clone();
    queue.record_batch_member_outcome(
        batch_id,
        crate::batch::BatchMemberOutcome {
            package: member.to_string(),
            state: "blocked".to_string(),
            step: handoff.as_ref().map(|h| h.step.clone()).unwrap_or_default(),
            detail: reason.to_string(),
        },
        dry_run,
    );
    match class {
        crate::batch::BatchFailureClass::Transient
            if config.trust.unknown == crate::config::TrustMode::Agent
                && batch.attempts <= config.handoff_max_respawns =>
        {
            // Retry next cycle as one item; the handoff
            // stands on the batch for the re-drive context.
            if let Some(handoff) = handoff {
                queue.set_batch_handoff(batch_id, Some(handoff), dry_run);
            }
            queue.unlock_batch(batch_id, dry_run);
            report.stuck += 1;
            for m in &batch.members {
                report.outcomes.push(DispatchEntryOutcome {
                    package: m.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: String::new(),
                    outcome: "stuck".to_string(),
                    reason: format!(
                        "batch member {member} failed transiently; the batch retries whole: {reason}"
                    ),
                    sr_id: None,
                    forward: false,
                });
            }
            Ok(())
        }
        crate::batch::BatchFailureClass::OcrNoGo
            if config.trust.unknown == crate::config::TrustMode::Agent
                && batch.attempts <= config.handoff_max_respawns =>
        {
            // Scoped fix round: only the named member's
            // proof clears; siblings keep theirs.
            queue.clear_batch_member_proof(batch_id, member, dry_run);
            queue.unlock_batch(batch_id, dry_run);
            report.stuck += 1;
            for m in &batch.members {
                report.outcomes.push(DispatchEntryOutcome {
                    package: m.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: String::new(),
                    outcome: "stuck".to_string(),
                    reason: format!(
                        "OCR NO-GO scoped to batch member {member}; only it re-runs: {reason}"
                    ),
                    sr_id: None,
                    forward: false,
                });
            }
            Ok(())
        }
        crate::batch::BatchFailureClass::AlreadyLanded => {
            // Already landed: the member leaves done (solo
            // Skipped semantics), never split-escalated; the
            // rest continue and file together when proven.
            let dissolved = queue.split_batch_member(batch_id, member, dry_run);
            queue.set_status_for(member, "", "done", dry_run)?;
            report.outcomes.push(DispatchEntryOutcome {
                package: member.to_string(),
                forge: ForgeKind::Obs.as_str().to_string(),
                instance: String::new(),
                outcome: "skipped".to_string(),
                reason: format!("already landed, leaves the coordinated release: {reason}"),
                sr_id: None,
                forward: false,
            });
            if !dissolved {
                let batch = queue.batch(batch_id).expect("batch").clone();
                if queue.batch_filing_members(&batch).is_some() {
                    finish_batch_filing(queue, config, dry_run, testing, batch_id, report)?;
                } else {
                    queue.unlock_batch(batch_id, dry_run);
                    for m in &batch.members {
                        report.outcomes.push(DispatchEntryOutcome {
                            package: m.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: String::new(),
                            outcome: "stuck".to_string(),
                            reason: format!(
                                "batch continues without {member}; remaining members still proving"
                            ),
                            sr_id: None,
                            forward: false,
                        });
                    }
                }
            }
            Ok(())
        }
        crate::batch::BatchFailureClass::Deterministic => {
            match crate::batch::split_decision(member, &batch.members, graph) {
                crate::batch::SplitDecision::SafeSplit => {
                    // The member leaves to solo handling
                    // escalated with its reason; the rest
                    // re-stamp and file together when proven.
                    let dissolved = queue.split_batch_member(batch_id, member, dry_run);
                    queue.escalate_for(member, "", reason, dry_run)?;
                    report.escalated += 1;
                    report.outcomes.push(DispatchEntryOutcome {
                        package: member.to_string(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: String::new(),
                        outcome: "escalated".to_string(),
                        reason: format!(
                            "split out of the coordinated release (nothing depends on it): {reason}"
                        ),
                        sr_id: None,
                        forward: false,
                    });
                    if !dissolved {
                        let batch = queue.batch(batch_id).expect("batch").clone();
                        if queue.batch_filing_members(&batch).is_some() {
                            finish_batch_filing(queue, config, dry_run, testing, batch_id, report)?;
                        } else {
                            queue.unlock_batch(batch_id, dry_run);
                            for m in &batch.members {
                                report.outcomes.push(DispatchEntryOutcome {
                                    package: m.clone(),
                                    forge: ForgeKind::Obs.as_str().to_string(),
                                    instance: String::new(),
                                    outcome: "stuck".to_string(),
                                    reason: format!(
                                        "batch continues without {member}; remaining members still proving"
                                    ),
                                    sr_id: None,
                                    forward: false,
                                });
                            }
                        }
                    }
                    Ok(())
                }
                crate::batch::SplitDecision::HoldAll { dependents } => {
                    let cause = format!(
                        "{reason}; {} depend on {member}, so the batch holds whole (decide: hold, retry, or file-partial)",
                        dependents.join(", ")
                    );
                    queue.escalate_batch(batch_id, &cause, Some(member), handoff, dry_run);
                    report.escalated += 1;
                    for m in &batch.members {
                        report.outcomes.push(DispatchEntryOutcome {
                            package: m.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: String::new(),
                            outcome: "escalated".to_string(),
                            reason: batch.escalation_line(&cause, Some(member)),
                            sr_id: None,
                            forward: false,
                        });
                    }
                    Ok(())
                }
                crate::batch::SplitDecision::HoldAllUnknown => {
                    let cause = format!(
                        "{reason}; the dependency graph could not be read, so no safe split is proven and the batch holds whole (decide: hold, retry, or file-partial)"
                    );
                    queue.escalate_batch(batch_id, &cause, Some(member), handoff, dry_run);
                    report.escalated += 1;
                    for m in &batch.members {
                        report.outcomes.push(DispatchEntryOutcome {
                            package: m.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: String::new(),
                            outcome: "escalated".to_string(),
                            reason: batch.escalation_line(&cause, Some(member)),
                            sr_id: None,
                            forward: false,
                        });
                    }
                    Ok(())
                }
            }
        }
        _ => {
            // Transient or OCR failure that may not retry:
            // either the attempt budget is spent, or
            // trust.unknown holds the automatic retry/re-run
            // for a human with attempts remaining. Name the
            // one that binds; hold-all escalation either way.
            let cause = crate::batch::batch_hold_cause(
                reason,
                batch.attempts,
                config.handoff_max_respawns,
                config.trust.unknown.label(),
            );
            queue.escalate_batch(batch_id, &cause, Some(member), handoff, dry_run);
            report.escalated += 1;
            for m in &batch.members {
                report.outcomes.push(DispatchEntryOutcome {
                    package: m.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: String::new(),
                    outcome: "escalated".to_string(),
                    reason: batch.escalation_line(&cause, Some(member)),
                    sr_id: None,
                    forward: false,
                });
            }
            Ok(())
        }
    }
}

impl<'a> Dispatcher<'a> {
    pub fn dispatch(
        &self,
        queue: &mut Queue,
        observer: Option<&mut Observer>,
    ) -> Result<DispatchReport, QueueError> {
        // The one dispatch gate: kill switch / report-only
        // dispatch nothing new, whatever surface reached here.
        // In-flight runs drain through collect instead.
        let gate = crate::live_gate::LiveGate::resolve(self.config, self.dry_run, self.testing);
        if !gate.may_dispatch() {
            eprintln!("dispatcher: {} mode: nothing dispatched", gate.as_str());
            return Ok(DispatchReport {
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
                cap_remaining: queue.cap_remaining(self.config.daily_sr_cap),
                dispatch_by_forge: std::collections::BTreeMap::new(),
                outcomes: Vec::new(),
            });
        }
        // Lock recovery ran before this dispatch, once per
        // pipeline run (`reclaim_for_cycle` in `pipeline.rs`):
        // the reset below clears `in_progress` entries back to
        // `pending` through `set_status` — which drops the lock —
        // so reclaim must run first, or intent-carrying locks
        // would never park. The one-shot path runs through the
        // same pipeline, so the pass covers it without a second
        // copy here.
        let mut observer = observer;
        if self.dry_run.live()
            && let Some(obs) = observer.as_deref_mut()
        {
            finish_dispatch_charge(queue, obs, self.dry_run, None)?;
            queue.confirm_run_sync()?;
            obs.ensure_live_ledger(self.dry_run)
                .map_err(|e| QueueError(e.to_string()))?;
        }
        let now = now_unix();
        // Crash recovery: entries stranded in `in_progress` by a
        // crashed earlier run go back to `pending` before the batch
        // is taken, so this run retries them. Runs after reclaim,
        // so entries reclaim already handled (requeued or parked)
        // are not reset again.
        let recovered = queue.reset_stale_in_progress(self.dry_run)?;
        if recovered > 0 && self.dry_run.live() {
            eprintln!("recovered {recovered} stranded in_progress queue entries");
            queue.report_progress();
        }
        // Terminal residue reconciliation: collect and reclaim
        // read pending/in-progress, the guard reads pending,
        // so residue on a terminal entry (escalated, blocked,
        // done, cancelled) had no path and held its worker
        // slots forever. Resolve it through the orphan
        // authority before batch sizing; confirmed records
        // clear, unconfirmed stand and keep counting.
        if self.dry_run.live() && !queue.is_shadow() {
            self.reconcile_terminal_residue(queue, now)?;
        }
        // The batch unit: one batched coordinated release
        // dispatches exclusively before the solo scan, unless
        // security work, live solo workers, guard residue or
        // an outage go first, or the SR cap holds it whole
        // while solo non-SR work proceeds.
        let mut batch_cap_report: Option<DispatchReport> = None;
        match self.dispatch_batch(queue, &mut observer, gate)? {
            BatchDispatch::Done(report) => return Ok(report),
            BatchDispatch::CapStopped(report) => batch_cap_report = Some(report),
            BatchDispatch::NotApplicable => {}
        }
        // Dispatch order comes from Queue::pending_prioritized():
        // the config's effective priority rank — an override for a
        // package wins over its kind rank — then retried entries
        // (attempts > 0) before fresh ones within a rank; entries
        // whose wait is not yet due are excluded.
        // Concurrency ledger: an entry
        // counts 2 concurrency slots when a reviewer stage is
        // enabled, halving the batch for stage-enabled runs. The
        // stages run before dispatch in the same pipeline run, on
        // review records — they hold no dispatched item, so the
        // doubling budgets the stage work in the run, it does not
        // reserve a slot for a held item. Concurrency bounds live
        // workers, not one cycle's batch: an entry parked
        // in_progress with a spawn record still holds its
        // weighted slots, so the batch is what remains of
        // `concurrency` after every unresolved worker, pending
        // dispatch-guard residue included: the guard evaluation
        // is reserved separately below, never as fresh capacity
        // a scan-ahead entry can spend.
        // A proven-finished park (cap-stopped awaiting
        // filing, settlement deferred) holds no slot: its
        // spawn is filing evidence, not a live worker, so it
        // must not starve unrelated dispatch. With nothing live the batch is at least 1, so a
        // concurrency-1 reviewer-stage run still dispatches; with
        // live workers filling the bound the batch is 0 and this
        // cycle spawns nothing.
        let slots_per_entry: u32 = if self.config.review_comment_stage
            || self.config.review_request_changes_stage
            || self.config.review_accept_stage
        {
            2
        } else {
            1
        };
        // Every unresolved worker holds a slot against fresh
        // capacity: an unfinished spawn and each distinct
        // dispatch orphan are separate possible workers, on a
        // non-pending entry (escalated, blocked, done) and on a
        // pending one alike. Beside that, one pending residue
        // entry reserves a guard-only evaluation: the guard
        // resolves and escalates it without spawning, so the
        // evaluation is not a dispatch slot and no fresh entry
        // can spend it, however the scan orders them. The
        // guard arm runs live on the real store only, so
        // dry-run and shadow previews reserve none — there a
        // residue entry is an ordinary preview candidate and
        // the worker count alone bounds the plan. A Hotfix
        // entry never reaches the guard arm, so it reserves
        // none either. Cancelling/cancelled residue reserves
        // the evaluation too: the arm there leaves it
        // untouched for cancellation, recording the skip.
        let workers = |entry: &crate::queue::QueueEntry| -> u32 {
            u32::from(entry.unfinished_spawn().is_some())
                + entry.distinct_orphan_intent_count() as u32
        };
        let guard_live = self.dry_run.live() && !queue.is_shadow();
        let is_guard_residue = |entry: &crate::queue::QueueEntry| {
            guard_live
                && entry.status == "pending"
                && entry.kind != UpdateKind::Hotfix
                && (entry.has_dispatch_intent() || entry.spawn_record.is_some())
        };
        // Guard residue splits by progress: cancelling/
        // cancelled residue evaluates beside the bounds and
        // is skipped for cancellation, actionable residue
        // reaches the guard. One reserved evaluation per
        // class present, so urgent cancelling residue —
        // never rotated by the Routine cursor — cannot
        // consume the actionable evaluation every pass, and
        // neither class eats fresh refill capacity when it
        // evaluates on the scan's normal path.
        let guard_class = |entry: &crate::queue::QueueEntry| -> Option<usize> {
            if !is_guard_residue(entry) {
                None
            } else if entry.cancelling() || entry.cancelled() {
                Some(1)
            } else {
                Some(0)
            }
        };
        let unresolved = queue
            .entries()
            .iter()
            .fold(0u32, |total, entry| total.saturating_add(workers(entry)));
        let guard_reserved = [0, 1]
            .iter()
            .filter(|class| {
                queue
                    .entries()
                    .iter()
                    .any(|entry| guard_class(entry) == Some(**class))
            })
            .count();
        let live_slots = unresolved.saturating_mul(slots_per_entry);
        let batch_size = if unresolved == 0 {
            (self.config.concurrency / slots_per_entry).max(1) as usize
        } else {
            (self.config.concurrency.saturating_sub(live_slots) / slots_per_entry) as usize
        };
        // The batch refills: gated and waiting entries spend no
        // slot — only entries reaching the worker count toward
        // `batch_size` (see the `report.dispatched` check at the
        // top of the loop below). A `take(batch_size)` upfront
        // would let one gated entry starve the rest of the batch,
        // and the reviewer-stage halving would compound it: a
        // concurrency-1 run with one gated entry would dispatch
        // nothing at all. The scan stops at twice the batch size:
        // at most `batch_size` entries are evaluated without
        // dispatching, and the rest stay pending for the next run.
        // The batch is truncated to that bound up front instead of
        // cloning the full pending list: every gated/waiting entry
        // the loop touches costs a `gate_input` + `build_results`
        // live OBS read and a full-queue save via `record_outcome`
        // even though it spends no slot, and the loop stops at the
        // bound anyway.
        // Fresh candidates refill at twice the fresh capacity;
        // the guard candidate rides beside them, so fresh
        // entries scanning ahead of the residue cannot fill
        // the candidate list and shut it out.
        let fresh_candidates = batch_size.saturating_mul(2);
        let max_scanned = fresh_candidates.saturating_add(guard_reserved);
        // The scan rotates past the cursor, so a persistent
        // gated/waiting/lock-skipped prefix cannot starve the tail
        // forever: each run resumes where the last scan stopped.
        // Bound scope evaluations too: each can do live OBS
        // reads, so an unbounded pending list must not mean
        // unbounded reads per cycle. The cursor advances past
        // the evaluated Routine prefix when the budget stops
        // the scan, so an ineligible prefix cannot starve the
        // tail or be re-read every cycle. The one guard
        // candidate evaluates beside the evaluated bound, the
        // urgent cap, and the eligible bound: a scope-rejected
        // prefix spends the evaluated bound on its own scope
        // reads, and the beside evaluation keeps the guard
        // residue behind it reachable — at batch 0 and with
        // fresh capacity alike, in the urgent head, the
        // Routine tail, and the urgent tail.
        let max_evaluated = max_scanned.saturating_mul(8);
        // Classification before the scope read: a fresh entry
        // past the refill bound, a residue entry past the one
        // guard slot, and a retried entry deferred for want
        // of an observer are rejected in memory, so they are
        // scan-skipped — no scope evaluation and no share of
        // the evaluated bound.
        let fresh_taken = std::cell::Cell::new(0usize);
        let guard_taken = std::cell::Cell::new([false; 2]);
        let scan = queue.pending_matching_bounded(
            self.config,
            now,
            PendingScanBounds {
                // Guard classes ride beside every bound: the
                // urgent cap grows by the reservation like
                // max_scanned does, or guard residue in the
                // urgent head fills it and urgent fresh tails
                // behind Routine refill.
                urgent_cap: batch_size + guard_reserved,
                max_evaluated,
                max_eligible: max_scanned,
            },
            |entry| guard_class(entry),
            |entry| {
                let guard = guard_class(entry);
                if let Some(class) = guard {
                    if guard_taken.get()[class] {
                        return PendingScan::Skipped;
                    }
                } else if fresh_taken.get() >= fresh_candidates {
                    return PendingScan::Skipped;
                }
                if self.dry_run.live()
                    && observer.is_none()
                    && entry
                        .cancellation
                        .as_ref()
                        .is_some_and(|c| c.phase == crate::queue::CancelPhase::Retried)
                {
                    return PendingScan::Skipped;
                }
                if !self.in_scope(queue, entry) {
                    return PendingScan::Ineligible;
                }
                if let Some(class) = guard {
                    let mut taken = guard_taken.get();
                    taken[class] = true;
                    guard_taken.set(taken);
                } else {
                    fresh_taken.set(fresh_taken.get() + 1);
                }
                PendingScan::Eligible
            },
        );
        let last_evaluated = scan.last_routine;
        let batch: Vec<_> = scan
            .batch
            .into_iter()
            .map(|scanned| (scanned.entry.clone(), scanned.behind_routine_gap))
            .collect();
        // The cursor advances over the contiguous evaluated
        // Routine prefix, not to the batch tail: a batch-full /
        // cap-exhausted / budget break leaves the tail
        // unevaluated, and resuming after it would skip those
        // entries for a cycle. The queue scan marks every
        // batch entry behind its own Routine gap — a
        // classification-skipped or bound-walked Routine
        // entry ahead of it — and evaluating a marked entry
        // never advances the cursor over that gap. The cursor
        // is set per unmarked Routine-phase entry below, once
        // the entry has passed the break checks, so the
        // per-outcome saves persist it as the scan proceeds; a
        // completed scan then saves the queue scan's
        // evaluated-prefix end (`last_evaluated`), so a
        // scope-rejected prefix beside an urgent-only batch
        // still makes progress instead of resetting rotation
        // to the head every cycle, and a prefix end before a
        // queue-scan gap rotates the gap in next scan. A
        // `None` prefix end saves nothing: the standing
        // cursor already sits before the gap. The end-of-run
        // save persists it finally. In dry-run the save lands
        // on the shadow queue, so the preview cursor moves and
        // the live cursor does not.
        // The cap counts the filings this run will hand over: each
        // ReadyToFile handoff below reserves one in the store gate
        // (the submitter files it in the same pipeline run, and
        // releases the reservation as it decides the filing). Once
        // the gate is exhausted an entry that can only file an SR
        // skips at the top of the loop with a cap-stopped outcome,
        // and the loop continues — a Gitea-bound entry behind it
        // still evaluates, and the handoff needs no stop.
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
            cap_remaining: queue.cap_remaining(self.config.daily_sr_cap),
            dispatch_by_forge: std::collections::BTreeMap::new(),
            outcomes: Vec::new(),
        };
        // LLM-backend outage guard: packages with LLM-kind
        // handoffs seen since the last declaration, seeded from
        // the store — the set accumulates across runs, so a batch
        // smaller than the threshold still trips the guard once
        // enough distinct packages have been seen. At the
        // threshold the backend is declared down: LLM dispatch
        // pauses, parked items keep their records, and one outage
        // notification names the outage (see the trip check at the
        // loop bottom). While an outage is declared (durable flag,
        // read at run start), the run probes with one item only; a
        // probe that completes cleanly clears it — an Escalated
        // outcome, with or without a handoff record, keeps it
        // declared.
        let mut outage_packages: std::collections::HashSet<String> =
            queue.llm_outage_packages().clone();
        let mut outage_active = queue.llm_backend_outage().is_some();
        // A throttled or exhausted budget stops fresh dispatch
        // for the rest of the batch; the guard evaluation
        // below still runs, as it reserves no budget.
        let mut budget_stopped = false;
        // A Routine-phase fresh entry skipped or aborted at a
        // bound in this loop closes the contiguous evaluated
        // prefix the scan cursor may advance over, like the
        // queue scan's prefix rule: the guard candidate
        // behind it still evaluates, but no later entry in
        // this batch moves the cursor past the skipped fresh
        // entry, so the next cycle resumes before it instead
        // of after the residue. A queue-scan gap ahead of an
        // entry is the entry's own `behind_routine_gap` mark,
        // checked at the advance below, so prefix entries
        // ahead of that gap still advance the cursor to the
        // prefix end. An urgent entry never closes the
        // prefix and never advances the cursor: urgent
        // entries do not rotate, so the cursor (Routine
        // rotation state) passing Routine entries cannot skip
        // one, and an urgent cursor would reset Routine
        // rotation to the head. Phase is the shared
        // `is_routine_phase` classification the queue scan
        // partitions by.
        let priority_overrides = self.config.prepare_priority_overrides();
        let mut dispatch_gap = false;
        // A break leaves batch entries unevaluated, so the
        // evaluated-prefix end must not save past them.
        let mut scan_completed = true;
        for (entry, behind_routine_gap) in batch.iter() {
            if crate::error::auth_rejection_noted() {
                scan_completed = false;
                break;
            }
            // The one guard candidate evaluates past a full
            // fresh batch, a declared outage, and a stopped
            // budget: it spawns nothing, so none of those bounds
            // is its to spend. Fresh entries past a bound stay
            // pending for the next run, unattempted and with no
            // outcome recorded; the scan continues only to
            // reach the guard candidate behind them.
            let guard_entry = is_guard_residue(entry);
            if !guard_entry
                && (report.dispatched >= batch_size
                    || budget_stopped
                    // Probe mode: while an LLM-backend outage is
                    // declared, only one item dispatches — the
                    // probe of the backend. Gated/waiting
                    // entries never reach the worker, so they
                    // never count as the probe (`dispatched`
                    // only counts entries that reached it).
                    || (outage_active && report.dispatched > 0))
            {
                if is_routine_phase(&priority_overrides, entry) {
                    dispatch_gap = true;
                }
                continue;
            }
            // This entry is evaluated from here on: the gate, the
            // build judge, and the worker all run or record an
            // outcome for it. Advance the cursor to it now, so a
            // later break in this iteration leaves the cursor on
            // the last entry actually evaluated, never on an
            // unevaluated tail — unless a Routine fresh entry
            // ahead of it was skipped or aborted at a bound in
            // this loop (`dispatch_gap`), the queue scan left a
            // Routine gap ahead of it (`behind_routine_gap`),
            // or this entry is urgent: then the cursor stays
            // where the Routine prefix left it, however this
            // evaluation ends. The cursor before the advance is
            // kept: an abort below (budget, auth) restores it,
            // so the next run retries this entry — it recorded
            // no outcome — instead of resuming after it and
            // making it wait a full cycle. A gated, waiting, or
            // skipped Routine entry keeps the advanced cursor:
            // its outcome is recorded, and rotation moves on.
            let prev_cursor = queue.scan_cursor().map(str::to_string);
            if !dispatch_gap && !behind_routine_gap && is_routine_phase(&priority_overrides, entry)
            {
                queue.set_scan_cursor(Some(entry.package.clone()), self.dry_run);
            }
            // Fix-work entries: a Hotfix entry is
            // LLM work, not a version bump — the deterministic
            // worker never runs it. The entry carries the handoff
            // record the fix-work router attached; rebuild it
            // through `from_entry` so the attempt advances once
            // per routing, then route it (the re-spawn while the
            // per-fingerprint budget allows, else the escalation
            // with the record) and take the next entry. A Hotfix
            // entry without a record is malformed — the fix work
            // has no instruction to route — so it escalates to a
            // human instead of skipping: a skip would re-record
            // every run while the entry stays pending, and a drop
            // would silently delete fix work for a graded finding.
            // The escalation parks the entry, so it is not
            // re-skipped next cycle. It never reaches the worker.
            // While
            // an LLM-backend outage is declared the fix work
            // waits: routing would present new LLM work to a down
            // backend, so it skips and stays pending with its
            // record for the next run. The arm runs the outage
            // check below (see `outage_check`): it never clears a
            // declared outage — the skip is not a probe, and a
            // routed handoff keeps one — and a Hotfix routing
            // adds no outage evidence, so the trip there can only
            // fire on genuine evidence seeded from the store.
            if entry.kind == UpdateKind::Hotfix {
                if outage_active {
                    report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: "skipped".to_string(),
                        reason: "LLM backend outage declared; fix work waits".to_string(),
                        sr_id: None,
                        forward: false,
                    });
                    self.record_outcome(
                        queue,
                        report.outcomes.last().expect("outcome just pushed"),
                    )?;
                    continue;
                }
                match &entry.handoff {
                    Some(record) => {
                        let reason = record.unknown.clone();
                        // Rebuild the record through `from_entry`:
                        // the worker path advances the attempt on
                        // each re-spawn through it, and the Hotfix
                        // arm bypasses the worker by design — so
                        // without the rebuild the record would
                        // route at attempt 1 forever and the
                        // escalate-on-spent-cap arm would never
                        // fire. The rebuild re-derives the writer
                        // from the lock, which a Hotfix entry never
                        // holds, so the daemon provenance the router
                        // set is restored after it.
                        let mut record = HandoffRecord::from_entry(
                            entry,
                            record.kind,
                            &record.step,
                            record.tried.clone(),
                            &record.unknown,
                            &record.evidence,
                            record.progress.branch_project.as_deref(),
                        );
                        record.worker = "daemon".to_string();
                        // No dispatch intent stands on a Hotfix
                        // entry (it never reaches the worker):
                        // the restore flag is a dummy.
                        self.stamp_and_route_handoff(
                            queue,
                            &observer,
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            &reason,
                            record,
                            false,
                            &mut outage_packages,
                            &mut report,
                            &mut true,
                        )?;
                    }
                    None => {
                        // Malformed input, fail-closed: escalate
                        // to a human instead of skipping. A skip
                        // would re-record every run while the entry
                        // stays pending, and a drop would silently
                        // delete fix work for a graded finding.
                        // The escalation parks the entry, so it is
                        // not re-skipped next cycle.
                        let reason = "hotfix entry without a handoff record: the fix work has no instruction to route";
                        queue.escalate_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            reason,
                            self.dry_run,
                        )?;
                        report.escalated += 1;
                        report.outcomes.push(DispatchEntryOutcome {
                            package: entry.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: entry.instance.clone(),
                            outcome: "escalated".to_string(),
                            reason: reason.to_string(),
                            sr_id: None,
                            forward: false,
                        });
                        self.record_outcome(
                            queue,
                            report.outcomes.last().expect("outcome just pushed"),
                        )?;
                    }
                }
                // The arm runs the loop-bottom outage check: a
                // routed handoff keeps a declared outage, and the
                // skip is not a probe, so neither clears one. The
                // routing added no outage evidence, so the trip
                // can only fire on genuine evidence seeded from
                // the store. A declared outage cannot clear while
                // only Hotfix entries are pending: clearing needs
                // a probe, and a Hotfix entry cannot probe without
                // dispatching LLM work to a down backend.
                if self.outage_check(queue, &mut outage_active, true, &outage_packages)? {
                    scan_completed = false;
                    break;
                }
                continue;
            }
            // A filing in retry backoff waits: the submitter set
            // the backoff after a transient refusal, so re-running
            // the worker now would rebuild the filing and overwrite
            // it (see `record_pending_filing`). An unreadable
            // backoff waits too (see `still_waiting`). The entry
            // spends no batch slot and the cursor moves on, like a
            // gated entry.
            let retry_after = entry
                .pending_filing
                .as_ref()
                .and_then(|filing| filing.retry_after.as_deref());
            if crate::queue::still_waiting(retry_after, now_unix()) {
                // An unreadable backoff waits like a live one
                // (fail-closed) — but say so loudly: the entry waits
                // forever on this value until an operator clears it.
                if crate::queue::unreadable_wait(retry_after) {
                    crate::review_queue::warn_unreadable_wait_for(
                        &entry.package,
                        "retry backoff",
                        retry_after,
                        Some(&entry.package),
                    );
                }
                report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: entry.instance.clone(),
                    outcome: "skipped".to_string(),
                    reason: format!(
                        "retry backoff until {}",
                        entry
                            .pending_filing
                            .as_ref()
                            .and_then(|filing| filing.retry_after.clone())
                            .unwrap_or_default()
                    ),
                    sr_id: None,
                    forward: false,
                });
                self.record_outcome(queue, report.outcomes.last().expect("outcome just pushed"))?;
                continue;
            }
            // A prior filing whose outcome the delta watch could
            // not read is unresolved: the request left the open
            // list, but its final state is unknown — it may have
            // been declined. Re-running the worker now would
            // rebuild the filing and the submitter would file the
            // same version blind. The entry waits, spending
            // no batch slot, until the watch resolves the outcome
            // (a decline escalates it, an acceptance clears it).
            if let Some(filed) = &entry.filed_filing {
                let unresolved = queue.submission_baseline().is_some_and(|baseline| {
                    baseline.filing_unresolved(&filed.instance, &filed.sr_id)
                });
                if unresolved {
                    let reason = format!(
                        "prior filing {} on {} unresolved: the delta watch has not read its outcome",
                        filed.sr_id, filed.instance
                    );
                    report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: "skipped".to_string(),
                        reason,
                        sr_id: Some(filed.sr_id.clone()),
                        forward: false,
                    });
                    self.record_outcome(
                        queue,
                        report.outcomes.last().expect("outcome just pushed"),
                    )?;
                    continue;
                }
            }
            // A held filing waits for the human, not the
            // worker — approved or still undecided. The human
            // reviews this exact tree: re-running the worker
            // rebuilds the filing (a new tree voids an
            // approval, and an undecided hold flips the entry
            // to `in_progress`, where `decide` refuses the
            // testing-review fingerprint — the #579 proof
            // redispatch). The entry spends no batch slot and
            // the cursor moves on, like a backoff entry. An
            // approved filing is filed by the submitter later
            // in this run; an undecided one stays pending for
            // `decide`. A declined held filing is the fix
            // round and dispatches as before. Live runs only:
            // in dry-run the worker rebuilds nothing, so no
            // approval or decision can be voided.
            let held_undecided = entry.pending_filing.is_some()
                && !entry.testing_review_declined()
                && entry.testing_hold_applies_with(
                    gate.is_testing(),
                    self.config.trust.updater != crate::config::TrustMode::Agent,
                );
            // An approved held filing whose evidence is
            // deferred (report-only drain collect stamps
            // attested, grader off) cannot file as-is: the
            // submitter would stale-drop it and the operator
            // would have to decide again. It re-dispatches
            // for the grading re-run instead; the approval
            // stands if the tree stands, and a moved tree
            // re-holds for a fresh decision. Undecided held
            // filings still wait above, whatever their
            // evidence, so decide is never refused.
            // Proven means the submitter can file it as-is:
            // the stored stamp proves the filing's tree and
            // the verdict is a bound clean GO (or waived
            // nits). Every other approved shape — deferred
            // attested stamp, unbound/absent/wrong-tree
            // verdict, unwaived nits, NO-GO — re-dispatches
            // for the grading/fix re-run rather than
            // stale-dropping at the submitter.
            let approved_proven = entry.testing_review_approved()
                && entry.pending_filing.as_ref().is_some_and(|filing| {
                    entry.stored_stamp_proves_tree(filing)
                        && match entry.ocr_verdict_proof(filing) {
                            crate::queue::VerdictProof::CleanGo => true,
                            crate::queue::VerdictProof::GoWithNits => entry.ocr_nits_waived(filing),
                            _ => false,
                        }
                });
            if self.dry_run.live() && (approved_proven || held_undecided) {
                let reason = if entry.testing_review_approved() {
                    "approved testing filing: the submitter files it"
                } else {
                    "held filing awaiting a human decision: decide records it"
                };
                report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: entry.instance.clone(),
                    outcome: "skipped".to_string(),
                    reason: reason.to_string(),
                    sr_id: None,
                    forward: false,
                });
                self.record_outcome(queue, report.outcomes.last().expect("outcome just pushed"))?;
                continue;
            }
            // Cap exhausted: an entry that can only file an SR skips with an
            // outcome and the loop continues, spending no batch slot; breaking
            // would starve entries behind it. SR-bound is known before the
            // worker runs (Factory always; Leap with a recorded
            // maintenance-obs filing). A Leap entry with no filing passes:
            // Gitea PR vs SLE incident is decided in the worker, and the
            // kind-aware cap gates at handoff, collect and submitter time.
            // The backoff skip runs first, matching the submitter's order, so
            // both stages record one reason. A filing the testing hold will
            // withhold spends no cap (`testing_hold_applies_with` is the one
            // spelling, shared with submitter and handoff reserve); a
            // graduated filing files live and is capped. A held surface (testing or
            // trust hold) withholds; dry-run alone does not.
            if queue.no_sr_slot_left(self.config.daily_sr_cap)
                && Queue::sr_bound(entry)
                && !entry.testing_hold_applies_with(
                    gate.is_testing(),
                    self.config.trust.updater != crate::config::TrustMode::Agent,
                )
            {
                report.count_cap_stopped(ForgeKind::Obs.as_str(), &entry.instance);
                report.outcomes.push(DispatchEntryOutcome {
                    package: entry.package.clone(),
                    forge: ForgeKind::Obs.as_str().to_string(),
                    instance: entry.instance.clone(),
                    outcome: "cap-stopped".to_string(),
                    reason: crate::queue::DAILY_SR_CAP_REASON.to_string(),
                    sr_id: None,
                    forward: false,
                });
                self.record_outcome(queue, report.outcomes.last().expect("outcome just pushed"))?;
                continue;
            }
            // Down-forge skip: the poll recorded
            // this entry's (forge, instance) as down or malformed
            // this cycle, so the entry skips without a gate read
            // and without a per-entry save — the gate would fail
            // its live read, and a save would persist a skip the
            // next cycle re-evaluates anyway. The entry stays
            // pending; the cursor already advanced, so rotation
            // moves on. The skip is recorded in the report only —
            // never as a persisted decision. Which down instance
            // the entry checks is `DownSet::matching_for_entry`'s
            // job, not the loop's.
            let down = self.down_set.matching_for_entry(
                entry,
                self.filing_alias.as_deref(),
                self.maintenance_gitea_alias.as_deref(),
            );
            if let Some(down) = down {
                let DownMatch {
                    forge,
                    instance,
                    reason,
                } = down;
                eprintln!("dispatch: {} {}", strip_newlines(&entry.package), reason);
                // Like the five sibling skip arms: the pending
                // filing was recorded under a previous attempt, and
                // the submitter re-checks filings after dispatch in
                // this cycle - it must not see a stale filing for
                // a forge that is down. The worker rebuilds it next
                // cycle if the forge reads then. Persistence is
                // deferred to the cycle-end save (see `skip_entry`).
                self.skip_entry(
                    queue,
                    &mut report,
                    entry,
                    Skip {
                        forge: forge.as_str(),
                        instance: &instance,
                        outcome: "skipped",
                        reason,
                        persist: false,
                    },
                )?;
                continue;
            }
            // Dispatch gate: the
            // preflight verdict for this package, before any budget
            // is reserved or lock taken — a gated entry spends
            // nothing. A non-Proceed verdict records a "gated"
            // outcome and skips the worker, including CheckFailed:
            // the gate could not read this package's inputs, so the
            // package waits for the next run — one unreadable
            // package must not abort the whole batch. A gate usage
            // error records a "skipped" outcome the same way. An
            // auth failure is different: it is a run-level failure
            // (bad or rotated credentials), not a per-package
            // problem — the gate runs first, so skipping here would
            // gate/skip every package with a green exit while the
            // worker's AuthRejected arm never fires. Auth aborts
            // the run below, like the worker arm does.
            let verdict = match self
                .gate_source
                .gate_input(queue, &entry.package, entry)
                .and_then(dispatch_gate)
            {
                Ok(verdict) => verdict,
                Err(e) if e.is_auth() => {
                    // The entry stays pending — the next run
                    // retries it once the credentials are fixed.
                    // The queue saves first, like every other
                    // abort path: filings already made were saved
                    // immediately, and per-entry saves landed the
                    // earlier outcomes, so the pending notifications
                    // report state that landed.
                    eprintln!(
                        "dispatch gate: {} failed: {}; aborting dispatch",
                        entry.package,
                        strip_newlines(&e.to_string())
                    );
                    queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "OBS {} ({}); stopping dispatch — check {OBS_CREDENTIAL_SOURCES}",
                        crate::error::AUTH_REJECTED_MARKER,
                        strip_newlines(&e.to_string())
                    )));
                }
                Err(e) => {
                    eprintln!(
                        "dispatch gate: {} failed: {}; skipping",
                        entry.package,
                        strip_newlines(&e.to_string())
                    );
                    // A gate-read error skips the entry without
                    // running the worker, like the gated arm: the
                    // pending filing was recorded under a leg that
                    // just failed to read, and the submitter
                    // re-checks tree/open-SR/cap/backoff and the
                    // stranded/landed legs, never the gate leg —
                    // so the filing must not reach
                    // it. The worker rebuilds it next cycle if the
                    // gate reads then.
                    self.skip_entry(
                        queue,
                        &mut report,
                        entry,
                        Skip {
                            forge: ForgeKind::Obs.as_str(),
                            instance: &entry.instance,
                            outcome: "skipped",
                            reason: format!(
                                "dispatch gate failed for {}: {}",
                                entry.package,
                                strip_newlines(&e.to_string())
                            ),
                            persist: true,
                        },
                    )?;
                    continue;
                }
            };
            match verdict.kind {
                GateKind::Proceed => {}
                kind => {
                    for notice in &verdict.notices {
                        eprintln!(
                            "dispatch gate: {} notice: {}",
                            entry.package,
                            strip_newlines(notice)
                        );
                    }
                    // The reasons carry forge text (input errors,
                    // in-flight refs): strip before the reason
                    // persists in the decision ledger and the log.
                    let reason = strip_newlines(&format!(
                        "{}: {}",
                        gate_kind_name(kind),
                        verdict.reasons.join("; ")
                    ));
                    eprintln!(
                        "dispatch gate: {} gated ({}): {reason}",
                        strip_newlines(&entry.package),
                        gate_kind_name(kind),
                    );
                    // A gated entry's pending filing was recorded
                    // under legs that just failed: the submitter
                    // re-checks tree/open-SR/cap/backoff and the
                    // stranded/landed legs, never the build leg, so
                    // the filing must not reach it — the worker
                    // rebuilds it next cycle if the gate passes then.
                    // Landed is terminal, not a wait: devel is at
                    // or past the upstream version, so the
                    // candidate is pruned from the pending set
                    // instead of re-gating every cycle. An
                    // in-flight duplicate (STOP) is not pruned:
                    // it may be declined, and then this candidate
                    // is the one that files. A retire that refuses
                    // — an unreconciled action intent or a live
                    // lock — never falls through to the gated
                    // skip below: that skip clears the pending
                    // filing, the very evidence reconciliation
                    // needs. The live lock is judged first: a
                    // pending filing can carry both while the
                    // submitter is posting, and escalating would
                    // clear the lock, filing and intent under it.
                    // Intent alone escalates with its text in the
                    // reason and the intent retained; the live
                    // lock re-gates next cycle with the filing
                    // intact. Dry-run mirrors live on the shadow
                    // store: the retirement or escalation records
                    // in the preview, never over the intent.
                    if kind == GateKind::LandedStop {
                        let (intent, live_lock) = queue
                            .find_for_target(&entry.target, &entry.package, &entry.instance)
                            .map(|e| {
                                (
                                    e.action_intent.clone(),
                                    e.lock
                                        .as_ref()
                                        .is_some_and(|lock| !lock.reclaimable(now_unix())),
                                )
                            })
                            .unwrap_or_default();
                        if intent.is_none()
                            && !live_lock
                            && queue.retire_landed_for_target(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                self.dry_run,
                            )
                        {
                            self.skip_entry(
                                queue,
                                &mut report,
                                entry,
                                Skip {
                                    forge: ForgeKind::Obs.as_str(),
                                    instance: &entry.instance,
                                    outcome: "landed",
                                    reason,
                                    persist: true,
                                },
                            )?;
                            continue;
                        }
                        {
                            if live_lock {
                                let reason = format!("{reason}; entry held by a live lock");
                                report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                                report.outcomes.push(DispatchEntryOutcome {
                                    package: entry.package.clone(),
                                    forge: ForgeKind::Obs.as_str().to_string(),
                                    instance: entry.instance.clone(),
                                    outcome: "gated".to_string(),
                                    reason,
                                    sr_id: None,
                                    forward: false,
                                });
                                self.record_outcome(
                                    queue,
                                    report.outcomes.last().expect("outcome just pushed"),
                                )?;
                                continue;
                            }
                            if let Some(intent) = intent {
                                let reason =
                                    format!("{reason}; unreconciled action intent: {intent}");
                                queue.escalate_for_target(
                                    &entry.target,
                                    &entry.package,
                                    &entry.instance,
                                    &reason,
                                    self.dry_run,
                                )?;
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
                                self.record_outcome(
                                    queue,
                                    report.outcomes.last().expect("outcome just pushed"),
                                )?;
                                continue;
                            }
                        }
                    }
                    let outcome = if kind == GateKind::LandedStop && !self.dry_run.live() {
                        "landed"
                    } else {
                        "gated"
                    };
                    self.skip_entry(
                        queue,
                        &mut report,
                        entry,
                        Skip {
                            forge: ForgeKind::Obs.as_str(),
                            instance: &entry.instance,
                            outcome,
                            reason,
                            persist: true,
                        },
                    )?;
                    continue;
                }
            }
            for notice in &verdict.notices {
                eprintln!(
                    "dispatch gate: {} notice: {}",
                    entry.package,
                    strip_newlines(notice)
                );
            }
            // Bounded wait: judge the
            // devel build before any budget is reserved or lock
            // taken — a waiting entry spends nothing. The devel
            // matrix is the previous version, so it is its own
            // parity baseline here: a settled broken cell is
            // pre-existing and does not block dispatch (the
            // submitter judges the candidate against this
            // baseline before filing), while an unsettled cell
            // waits for the baseline to settle. A waiting build records a wait
            // state and a "waiting" outcome and skips the worker:
            // the dispatcher waits instead of blocking. A build
            // read that fails records a "skipped" outcome and moves
            // on, like the gate: one unreadable build must not
            // abort the whole batch. A package with no build cells
            // reads NoAnswer and proceeds — nothing builds it there,
            // so there is nothing to wait on. The judge runs on the
            // devel package name the gate source returns, never the
            // Factory name: a renamed devel package judges on its
            // own cells. A green build clears a stale wait state,
            // so the entry dispatches again; NoAnswer clears it too
            // — no cells means nothing to wait on, so a stale wait
            // must not linger for a later read to escalate off its
            // stale window.
            let wait_state = entry.wait.clone();
            let (verdict, reason, entry_now) = match self.gate_source.build_results(entry) {
                Ok((results, build_package)) => {
                    // One clock read per entry, taken after the
                    // build read: the judge's 30-minute
                    // escalation window is measured from when
                    // the build was actually read, not from the
                    // batch-start `now` — a slow batch would
                    // otherwise let a stuck build wait past its
                    // deadline, or a fast batch judge it early —
                    // and the wait state's stamps below share
                    // this same read, so the judge and the stamp
                    // never disagree.
                    let entry_now = now_unix();
                    let (verdict, reason) = judge_build_parity(
                        &results,
                        Some(&results),
                        &build_package,
                        wait_state.as_ref(),
                        entry_now,
                    );
                    (verdict, reason, entry_now)
                }
                Err(e) if e.kind() == ErrorKind::AuthFailed => {
                    // The build read rejected the credentials: a
                    // run-level failure, not a per-package skip —
                    // skipping here would wait/skip every package
                    // with a green exit. Abort like the gate's auth
                    // arm and the worker's AuthRejected arm; the
                    // entry stays pending for the next run.
                    eprintln!(
                        "bounded wait: cannot read build results for {}: {}; aborting dispatch",
                        strip_newlines(&entry.package),
                        strip_newlines(&e.to_string())
                    );
                    queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "OBS {} ({}); stopping dispatch — check {OBS_CREDENTIAL_SOURCES}",
                        crate::error::AUTH_REJECTED_MARKER,
                        strip_newlines(&e.to_string())
                    )));
                }
                Err(e) => {
                    eprintln!(
                        "bounded wait: cannot read build results for {}: {}; skipping",
                        strip_newlines(&entry.package),
                        strip_newlines(&e.to_string())
                    );
                    // A build-read error skips the entry without
                    // running the worker, like the waiting arm: the
                    // pending filing was recorded before a leg the
                    // submitter never re-checks, so the filing must
                    // not reach it. The worker rebuilds it next
                    // cycle if the build reads then.
                    self.skip_entry(
                        queue,
                        &mut report,
                        entry,
                        Skip {
                            forge: ForgeKind::Obs.as_str(),
                            instance: &entry.instance,
                            outcome: "skipped",
                            reason: format!(
                                "bounded wait: cannot read build results for {}: {}",
                                strip_newlines(&entry.package),
                                strip_newlines(&e.to_string())
                            ),
                            persist: true,
                        },
                    )?;
                    continue;
                }
            };
            // The reason carries forge text (build codes, details):
            // strip it once here, so the log lines, the persisted
            // wait state, and the ledger reason below all read it
            // stripped.
            let reason = strip_newlines(&reason);
            match verdict {
                BuildWaitVerdict::Green => {
                    if wait_state.is_some()
                        && let Err(e) = queue.clear_wait_state_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            self.dry_run,
                        )
                    {
                        eprintln!(
                            "bounded wait: cannot clear wait state for {}: {e}",
                            entry.package
                        );
                    }
                }
                BuildWaitVerdict::NoAnswer => {
                    // Like Green: no build cells means nothing to
                    // wait on, so a stale wait state clears instead
                    // of lingering for a later scheduled-only read
                    // to escalate off its stale window.
                    if wait_state.is_some()
                        && let Err(e) = queue.clear_wait_state_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            self.dry_run,
                        )
                    {
                        eprintln!(
                            "bounded wait: cannot clear wait state for {}: {e}",
                            entry.package
                        );
                    }
                    eprintln!("bounded wait: {}: {reason}; proceeding", entry.package);
                }
                verdict => {
                    // The wait timestamps share the judge's
                    // per-entry clock read above, not the
                    // batch-start `now`: a slow batch's late
                    // entries would otherwise start their window
                    // before the entry was judged (the locks read
                    // fresh `now_unix()` per entry for the same
                    // reason).
                    let state = WaitState {
                        verdict,
                        next_check_at: entry_now + next_check_delay(verdict),
                        reason: reason.clone(),
                        recorded_at: entry_now,
                    };
                    if let Err(e) = queue.set_wait_state_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        state,
                        self.dry_run,
                    ) {
                        eprintln!(
                            "bounded wait: cannot record wait state for {}: {e}",
                            entry.package
                        );
                    }
                    eprintln!(
                        "bounded wait: {} waiting ({}): {reason}",
                        entry.package,
                        verdict.as_str()
                    );
                    // A waiting entry's pending filing was recorded
                    // before the build judge stopped it: the
                    // submitter re-checks tree/open-SR/cap/
                    // backoff and the stranded/landed legs, never
                    // the build leg, so the filing
                    // must not reach it — the worker rebuilds it
                    // next cycle if the build goes green then.
                    self.skip_entry(
                        queue,
                        &mut report,
                        entry,
                        Skip {
                            forge: ForgeKind::Obs.as_str(),
                            instance: &entry.instance,
                            outcome: "waiting",
                            reason: format!("{}: {reason}", verdict.as_str()),
                            persist: true,
                        },
                    )?;
                    continue;
                }
            }
            // Reserve the observer budget for this action unit
            // before the worker runs: the reservation holds the
            // budget to finish or roll the unit back, and the
            // commit after the outcome records the spend. A
            // throttled or exhausted budget stops the batch here
            // (the next cycle's headroom probe finishes the daemon
            // when the month is spent). A failed check fails the
            // run loudly: a degraded observer must not run
            // unbounded. No observer reserves nothing.
            let mut reservation: Option<Reservation> = None;
            if let Some(obs) = observer.as_deref_mut()
                && !guard_entry
            {
                match obs.check_action_unit() {
                    Ok(BudgetDecision::Proceed(res)) => reservation = Some(res),
                    Ok(BudgetDecision::Throttled { reason }) => {
                        eprintln!("budget throttled: {reason}; stopping dispatch");
                        queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                        budget_stopped = true;
                        // The aborted fresh entry recorded no
                        // outcome: close the Routine prefix
                        // like a limit/outage skip, so the
                        // guard evaluation behind it cannot
                        // move the cursor past it.
                        if is_routine_phase(&priority_overrides, entry) {
                            dispatch_gap = true;
                        }
                        continue;
                    }
                    Ok(BudgetDecision::BudgetExhausted { reason }) => {
                        eprintln!("budget exhausted: {reason}; stopping dispatch");
                        queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                        budget_stopped = true;
                        // The aborted fresh entry recorded no
                        // outcome: close the Routine prefix
                        // like a limit/outage skip, so the
                        // guard evaluation behind it cannot
                        // move the cursor past it.
                        if is_routine_phase(&priority_overrides, entry) {
                            dispatch_gap = true;
                        }
                        continue;
                    }
                    Err(e) => {
                        queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                        self.flush_on_abort(queue);
                        return Err(QueueError(format!(
                            "budget check failed ({e}); stopping dispatch"
                        )));
                    }
                }
            }
            // Take the assignment lock before the worker runs: the
            // daemon assigns the item to one executor, and the lock
            // is the assignment marker while the worker runs (the
            // status stays `pending`, so a crash leaves the entry
            // pending with a stale lock for the next reclaim). A
            // lock held by another executor means a concurrent run
            // owns the item — skip it, do not steal it. The lock
            // timestamp is read fresh per entry, not from the
            // batch-start clock above: a batch-start timestamp makes
            // a late lock look older than it is, so a slow batch's
            // late locks go stale (30 minutes without progress) and
            // reclaimable (1 hour) early by up to the batch duration.
            let dispatched_at = now_unix();
            if let Err(e) = queue.lock_entry_for_target(
                &entry.target,
                &entry.package,
                &entry.instance,
                DISPATCHER_EXECUTOR,
                dispatched_at,
                self.dry_run,
            ) {
                // The unit never started: release the reservation
                // without recording spend.
                release_reservation(&mut observer, reservation);
                // A lock-held entry carries only a stale filing:
                // the owner records its filing when its worker
                // finishes, and recording clears the lock — so a
                // filing on a locked entry predates the owner run
                // and must not reach the submitter while the owner
                // may file it too. The owner rebuilds the filing
                // when its worker hands one over.
                self.skip_entry(
                    queue,
                    &mut report,
                    entry,
                    Skip {
                        forge: ForgeKind::Obs.as_str(),
                        instance: &entry.instance,
                        outcome: "skipped",
                        reason: e.to_string(),
                        persist: true,
                    },
                )?;
                continue;
            }
            // Record the dispatch intent and persist it, with the
            // lock, before the worker runs: the intent names the
            // pre-assigned run id the spawn will carry, so a
            // crash after the spawn (container started, handover
            // file written) but before the outcome save leaves a
            // durable record reclaim can revoke/kill/escalate —
            // never a pending entry with no trace of the orphan
            // for the next cycle to re-dispatch beside. No spawn
            // without a durable intent: a failed persist aborts
            // the batch before the worker runs. A standing intent
            // is crash residue from an earlier run: escalate
            // instead of overwriting it or spawning a second
            // worker beside the possible orphan. Dry-run records
            // nothing (it spawns nothing), and a live gate on
            // the shadow store resolves nothing live beside
            // preview state.
            let mut dispatch_intent: Option<crate::queue::DispatchIntent> = None;
            if self.dry_run.live() && !queue.is_shadow() {
                // Classify before recording: standing orphan
                // residue (any dispatch intent, or a spawn
                // record) goes through the guard below; a
                // cancelling/cancelled entry is cancellation's,
                // never stopped/revoked here; anything else
                // records a fresh intent, and a record failure
                // there is a real error that aborts with the
                // lock released, never residue handling.
                let standing = queue
                    .find_for_target(&entry.target, &entry.package, &entry.instance)
                    .cloned();
                let cancelling = standing
                    .as_ref()
                    .is_some_and(|e| e.cancelling() || e.cancelled());
                let residue = standing
                    .as_ref()
                    .is_some_and(|e| e.has_dispatch_intent() || e.spawn_record.is_some());
                if cancelling {
                    release_reservation(&mut observer, reservation);
                    let _ = queue.unlock_entry_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        self.dry_run,
                    );
                    self.skip_entry(
                        queue,
                        &mut report,
                        entry,
                        Skip {
                            forge: ForgeKind::Obs.as_str(),
                            instance: &entry.instance,
                            outcome: "skipped",
                            reason: "cancellation pending".to_string(),
                            persist: true,
                        },
                    )?;
                    continue;
                }
                if residue {
                    release_reservation(&mut observer, reservation);
                    let standing = standing.expect("residue checked above");
                    // Resolve every standing run through the one
                    // authority: each intent run and the spawn
                    // run are distinct possible orphans, cleared
                    // only on confirmed resolution of that exact
                    // run. A matching intent+spawn pair resolves
                    // once and clears both.
                    // Each run's full recorded identity rides a
                    // DispatchIntent: the standing intents, plus
                    // the spawn run as an intent when distinct.
                    let mut runs = standing.dispatch_intents();
                    let intent_runs = runs.len();
                    if let Some(spawn) = &standing.spawn_record
                        && !runs.iter().any(|intent| intent.run_id == spawn.run_id)
                    {
                        runs.push(crate::queue::DispatchIntent::from_spawn(spawn));
                    }
                    // Intent runs name their recorded-at stamp;
                    // a spawn run distinct from every intent
                    // names only its run id. Derived from the
                    // one `runs` clone, never re-cloned intents.
                    let run_names = runs[..intent_runs]
                        .iter()
                        .map(|intent| format!("{} recorded {}", intent.run_id, intent.recorded_at))
                        .chain(runs[intent_runs..].iter().map(|run| run.run_id.clone()))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let reason = format!(
                        "dispatch intent/spawn residue (run {run_names}) stood at dispatch; escalating the possible orphan instead of spawning beside it"
                    );
                    let mut resolved: Vec<String> = Vec::new();
                    for run in &runs {
                        // The spawn record's identity enriches a
                        // matching intent run.
                        let mut run = run.clone();
                        if let Some(spawn) = &standing.spawn_record
                            && spawn.run_id == run.run_id
                        {
                            run.merge_identity(&crate::queue::DispatchIntent::from_spawn(spawn));
                        }
                        if self.resolve_orphan_run(
                            queue,
                            OrphanRun {
                                target: &entry.target,
                                package: &entry.package,
                                instance: &entry.instance,
                                run_id: &run.run_id,
                                container_bearing: run.container_bearing(),
                                container_id: run.container_id.as_deref(),
                                container_name: run.container_name.as_deref(),
                                handover_path: run.handover_path.as_deref(),
                                extra_container_targets: &run.extra_container_targets,
                                extra_handover_paths: &run.extra_handover_paths,
                            },
                            &reason,
                        ) {
                            resolved.push(run.run_id.clone());
                        }
                    }
                    // Escalate without aborting the batch or
                    // leaking the lock: a done entry cannot
                    // escalate (its unresolved records stand for
                    // the refresh park), and any escalate failure
                    // unlocks and skips instead of propagating.
                    let escalated = match queue.escalate_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &reason,
                        self.dry_run,
                    ) {
                        Ok(()) => true,
                        Err(e) => {
                            eprintln!(
                                "dispatch: cannot escalate residue entry {} ({e}); skipping it with its records standing",
                                entry.package
                            );
                            let _ = queue.unlock_entry_for_target(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                self.dry_run,
                            );
                            false
                        }
                    };
                    for run_id in &resolved {
                        queue.clear_dispatch_intent_run_for(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            run_id,
                        );
                    }
                    if let Some(spawn) = &standing.spawn_record
                        && resolved.contains(&spawn.run_id)
                    {
                        let _ = queue.clear_spawn_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            self.dry_run,
                        );
                    }
                    if escalated {
                        report.escalated += 1;
                    }
                    report.outcomes.push(DispatchEntryOutcome {
                        package: entry.package.clone(),
                        forge: ForgeKind::Obs.as_str().to_string(),
                        instance: entry.instance.clone(),
                        outcome: if escalated {
                            "escalated".to_string()
                        } else {
                            "skipped".to_string()
                        },
                        reason,
                        sr_id: None,
                        forward: false,
                    });
                    self.record_outcome(
                        queue,
                        report.outcomes.last().expect("outcome just pushed"),
                    )?;
                    continue;
                }
                let run_id = crate::handover::new_run_id();
                if let Err(e) = queue.record_dispatch_intent_with_backend_and_mode_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    &run_id,
                    dispatched_at,
                    self.worker.spawn_backend(),
                    Some(gate),
                    self.dry_run,
                ) {
                    release_reservation(&mut observer, reservation);
                    let _ = queue.unlock_entry_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        self.dry_run,
                    );
                    queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "cannot record the dispatch intent for {} ({e}); stopping dispatch — no spawn without a durable intent",
                        entry.package
                    )));
                }
                if let Err(e) = queue.save(self.dry_run) {
                    queue.clear_dispatch_intent_run_for(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        &run_id,
                    );
                    let _ = queue.unlock_entry_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        self.dry_run,
                    );
                    release_reservation(&mut observer, reservation);
                    queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                    self.flush_on_abort(queue);
                    return Err(QueueError(format!(
                        "cannot persist the dispatch intent for {} ({e}); stopping dispatch — no spawn without a durable intent",
                        entry.package
                    )));
                }
                dispatch_intent = queue
                    .find_for_target(&entry.target, &entry.package, &entry.instance)
                    .and_then(|e| e.dispatch_intent.clone());
            }
            // The batch clone predates the lock: refresh the entry
            // from the store, so the worker's handoff record reads
            // the lock just taken (worker identity, time remainder)
            // instead of the pre-lock clone, which carries no lock.
            // In dry-run on a live store the lock never lands, so the
            // refresh reads back the same unlocked entry; on the
            // shadow store it lands in the preview.
            let entry = queue
                .find_for_target(&entry.target, &entry.package, &entry.instance)
                .cloned()
                .unwrap_or_else(|| entry.clone());
            report.count_dispatched(ForgeKind::Obs.as_str(), &entry.instance);
            // Whether this entry's outcome keeps a declared
            // outage declared: a routed handoff record, or an
            // escalation without one. The outage guard reads
            // it below (a probe clears the outage only by
            // completing cleanly).
            let mut keeps_outage = false;
            // No pre-mark: the entry stays `pending` while the worker
            // runs (see the module docs — a crash mid-run leaves it
            // pending, so the next run retries it).
            //
            // The outcome recording funnels through one cleanup: the
            // arms below return their error to the same place instead
            // of propagating it, so a failed `set_status`, `escalate`,
            // `mark_filed`, or `save` releases the reservation and
            // unlocks the entry before the error leaves the run —
            // neither leaks on an early return. The shared cleanup
            // is the same pattern for every arm, AuthRejected
            // included.
            // Whether this entry's handoff reserved a daily-SR-cap
            // slot: set when the ReadyToFile arm reserves one, read
            // by the shared cleanup below so a failed outcome
            // recording releases exactly the slot this entry holds.
            let mut sr_slot_reserved = false;
            // Whether this entry's outcome keeps the assignment
            // lock: set by the Started arm only — a parked
            // live-executor run keeps its lock until the collect
            // step finishes it.
            let mut keep_lock = false;
            // The handover file the Started arm's executor wrote:
            // set by that arm so the shared cleanup below can
            // remove it when `record_spawn_for` refuses the
            // started spawn.
            let mut handover_path: Option<String> = None;
            // The spawn the Started arm's executor produced: set
            // by that arm so the shared cleanup below can stop it
            // when `record_spawn_for` refuses the started
            // spawn — an opencode spawn is a detached
            // container, and with no parked entry tracking it, it
            // would run to completion uncollected.
            let mut refused_spawn: Option<SpawnRecord> = None;
            // Whether the shared cleanup must resolve/restore
            // the dispatch intent: only the Started arm's
            // pre-record failures (wrong-run refusal, refused
            // spawn, charge failure) leave it standing for the
            // cleanup authority. Every non-Started live outcome
            // resolves the intent run before its arm records —
            // confirmed clears it, unconfirmed keeps it beside
            // the recorded outcome — and a recorded spawn
            // replaces a matching intent, so those paths flip
            // this false and a failed save never resurrects a
            // resolved intent beside the outcome.
            let mut restore_dispatch_intent = true;
            self.reserve_grader_budget(&mut observer);
            let outcome_result: Result<(), QueueError> = (|| {
                queue.report_progress();
                let outcome = self.worker.run(&entry, queue);
                // Non-Started live outcomes may still have
                // spawned partially (executor error after the
                // container started, a live Planned after
                // spawning, an auth failure mid-spawn): resolve
                // the intent run through the authority before
                // the arm records, so the outcome save persists
                // outcome-without-intent only when the orphan
                // is confirmed stopped/revoked. Unconfirmed
                // keeps the intent beside the outcome for the
                // guard/refresh/submitter parks.
                if self.dry_run.live()
                    && !queue.is_shadow()
                    && !matches!(outcome, WorkerOutcome::Started { .. })
                    && let Some(intent) = &dispatch_intent
                {
                    let reason = format!(
                        "dispatch intent (run {}) outcome recorded without a spawn record; stopping the possible partial spawn",
                        intent.run_id
                    );
                    if self.resolve_orphan_run(
                        queue,
                        OrphanRun {
                            target: &entry.target,
                            package: &entry.package,
                            instance: &entry.instance,
                            run_id: &intent.run_id,
                            container_bearing: intent.container_bearing(),
                            container_id: intent.container_id.as_deref(),
                            container_name: intent.container_name.as_deref(),
                            handover_path: intent.handover_path.as_deref(),
                            extra_container_targets: &intent.extra_container_targets,
                            extra_handover_paths: &intent.extra_handover_paths,
                        },
                        &reason,
                    ) {
                        queue.clear_dispatch_intent_run_for(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            &intent.run_id,
                        );
                    } else {
                        queue.restore_dispatch_intent_for(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            intent.clone(),
                        );
                    }
                    restore_dispatch_intent = false;
                }
                // Only now do we know whether the backend supplied its own run ID.
                if self.dry_run.live() {
                    use crate::outcomes::Run;
                    match &outcome {
                        WorkerOutcome::Started { .. } | WorkerOutcome::Planned { .. } => {}
                        WorkerOutcome::Skipped { .. } => {
                            queue.record_inline(&entry, dispatched_at, Run::Cancelled, self.dry_run)
                        }
                        WorkerOutcome::ReadyToFile { .. } => {
                            queue.record_inline(&entry, dispatched_at, Run::Pending, self.dry_run)
                        }
                        WorkerOutcome::AuthRejected { .. }
                        | WorkerOutcome::Stuck { .. }
                        | WorkerOutcome::Escalated { .. }
                        | WorkerOutcome::NoDevelProject
                        | WorkerOutcome::NotMaintained { .. } => {
                            queue.record_inline(&entry, dispatched_at, Run::Failed, self.dry_run)
                        }
                    }
                }
                match outcome {
                    WorkerOutcome::Skipped { reason } => {
                        // Already handled (devel already new, or an open SR
                        // targets it): nothing to file, mark done. The cap
                        // is not consumed — no SR was filed.
                        queue.set_status_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            "done",
                            self.dry_run,
                        )?;
                        restore_dispatch_intent = false;
                        report.count_skipped(ForgeKind::Obs.as_str(), &entry.instance);
                        report.outcomes.push(DispatchEntryOutcome {
                            package: entry.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: entry.instance.clone(),
                            outcome: "skipped".to_string(),
                            reason,
                            sr_id: None,
                            forward: false,
                        });
                        self.record_outcome(
                            queue,
                            report.outcomes.last().expect("outcome just pushed"),
                        )?;
                    }
                    WorkerOutcome::NoDevelProject => {
                        queue.escalate_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            "no devel project for this package",
                            self.dry_run,
                        )?;
                        restore_dispatch_intent = false;
                        report.escalated += 1;
                        report.outcomes.push(DispatchEntryOutcome {
                            package: entry.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: entry.instance.clone(),
                            outcome: "escalated".to_string(),
                            reason: "no devel project for this package".to_string(),
                            sr_id: None,
                            forward: false,
                        });
                        self.record_outcome(
                            queue,
                            report.outcomes.last().expect("outcome just pushed"),
                        )?;
                    }
                    WorkerOutcome::NotMaintained { reason } => {
                        queue.escalate_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            &reason,
                            self.dry_run,
                        )?;
                        restore_dispatch_intent = false;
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
                        self.record_outcome(
                            queue,
                            report.outcomes.last().expect("outcome just pushed"),
                        )?;
                    }
                    WorkerOutcome::Planned { .. } => {
                        // Dry-run: the plan (and the SR payload, when
                        // built) was logged; the entry stays pending
                        // in the shadow preview and live queue state
                        // is unchanged.
                        report.planned += 1;
                        report.outcomes.push(DispatchEntryOutcome {
                            package: entry.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: entry.instance.clone(),
                            outcome: "planned".to_string(),
                            reason: "dry-run: plan logged, nothing filed".to_string(),
                            sr_id: None,
                            forward: false,
                        });
                        self.record_outcome(
                            queue,
                            report.outcomes.last().expect("outcome just pushed"),
                        )?;
                    }
                    WorkerOutcome::Started { mut spawn } => {
                        // Live: the update was handed to an agent
                        // backend (Muse handover file or opencode
                        // container). Record the spawn on the entry
                        // and keep the lock: the entry stays parked
                        // with its assignment until the collect step
                        // finishes it.
                        // The shared cleanup below releases the lock
                        // on every other outcome — `keep_lock` is the
                        // one exception, set here.
                        // The executor already wrote the handover
                        // file (Muse backend): from here the
                        // dispatcher owns its cleanup — the shared
                        // error path below removes it when
                        // `record_spawn_for` refuses the spawn.
                        // Stamp the dispatch mode on the spawn:
                        // collect judges this run by the more
                        // restrictive of stamp and current mode
                        // (see `crate::live_gate`).
                        spawn.mode = Some(gate);
                        handover_path = spawn.handover_path.clone();
                        refused_spawn = Some(spawn.clone());
                        // The spawn must carry the dispatch
                        // intent's pre-assigned run id: a
                        // different id means the durable intent
                        // names a run that never spawned and
                        // this spawn is tracked by nothing a
                        // crash could recover. Refuse it — the
                        // shared cleanup stops the container /
                        // removes the handover file and restores
                        // the intent.
                        if let Some(intent) = &dispatch_intent
                            && spawn.run_id != intent.run_id
                        {
                            return Err(QueueError(format!(
                                "spawn run {} does not match the dispatch intent run {} for {}; refusing the untracked spawn",
                                spawn.run_id, intent.run_id, entry.package
                            )));
                        }
                        if self.dry_run.live() {
                            spawn.dispatch_charge = observer
                                .as_deref()
                                .zip(reservation.as_ref())
                                .map(|(obs, res)| obs.dispatch_charge(res))
                                .transpose()
                                .map_err(QueueError)?
                                .map(Box::new);
                        }
                        queue.record_spawn_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            spawn.clone(),
                            self.dry_run,
                        )?;
                        if self.testing {
                            // The entry mark rides beside the
                            // spawn stamp: collect and submitter
                            // hold even if the stamp is lost.
                            queue.mark_testing_for_target(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                self.dry_run,
                            )?;
                        }
                        restore_dispatch_intent = false;
                        keep_lock = true;
                        // Park the entry in_progress: pending-only
                        // batch selection excludes it, so later
                        // cycles skip it instead of re-scanning it
                        // and recording a skip every cycle. The
                        // status move keeps the lock (set_status
                        // only releases it when leaving
                        // in_progress), and the dispatch-start
                        // reset skips entries with a live spawn
                        // record, so the parked entry is not
                        // reset back to pending.
                        if let Err(e) = queue.set_status_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            "in_progress",
                            self.dry_run,
                        ) {
                            // Post-record failure: the spawn and
                            // lock stand with status pending and
                            // no pending dispatch — roll back
                            // through the authority instead of
                            // leaving a live container the next
                            // guard escalates without stopping.
                            if self.rollback_started_spawn(
                                queue,
                                &entry,
                                &spawn,
                                dispatch_intent.as_ref(),
                                "status move failure",
                            ) {
                                refused_spawn = None;
                                keep_lock = false;
                            }
                            return Err(e);
                        }
                        report.parked += 1;
                        if let Some(charge) = &spawn.dispatch_charge {
                            queue.pending_dispatch =
                                Some(charge.pending(queue.path(), &entry, &spawn.run_id));
                        }
                        report.outcomes.push(DispatchEntryOutcome {
                            package: entry.package.clone(),
                            forge: ForgeKind::Obs.as_str().to_string(),
                            instance: entry.instance.clone(),
                            outcome: "started".to_string(),
                            reason: format!(
                                "handed to the {} backend (run {})",
                                spawn.backend.as_str(),
                                spawn.run_id
                            ),
                            sr_id: None,
                            forward: false,
                        });
                        let rollback = queue.started_rollback();
                        if let Err(e) = self.record_outcome(
                            queue,
                            report.outcomes.last().expect("outcome just pushed"),
                        ) {
                            if spawn.dispatch_charge.is_some() {
                                queue.pending_dispatch = None;
                            }
                            // The spawn landed but the outcome save
                            // failed: resolve the spawn run before
                            // clearing anything, or the watcher /
                            // container runs with no parked entry
                            // behind it. Confirmed clears spawn and
                            // matching intent; unconfirmed keeps
                            // spawn, lock, and intent for
                            // collect/reclaim.
                            if self.rollback_started_spawn(
                                queue,
                                &entry,
                                &spawn,
                                dispatch_intent.as_ref(),
                                "outcome save failure",
                            ) {
                                refused_spawn = None;
                                rollback(queue, &entry);
                                keep_lock = false;
                            }
                            return Err(e);
                        }
                    }
                    WorkerOutcome::Stuck { handoff } => {
                        // The worker stopped mid-item: the reason is
                        // the unknown itself — a stuck worker carries
                        // no separate reason — and the record routes
                        // by kind and remaining budget (the LLM-side
                        // takeover, or the human escalation when the
                        // attempts or allocation are spent).
                        keeps_outage = true;
                        let reason = handoff.unknown.clone();
                        self.stamp_and_route_handoff(
                            queue,
                            &observer,
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            &reason,
                            handoff,
                            true,
                            &mut outage_packages,
                            &mut report,
                            &mut restore_dispatch_intent,
                        )?;
                    }
                    WorkerOutcome::Escalated { reason, handoff } => {
                        match handoff {
                            Some(handoff) => {
                                // The stop carries a handoff record:
                                // route it like a stuck one, by kind
                                // and remaining budget.
                                keeps_outage = true;
                                self.stamp_and_route_handoff(
                                    queue,
                                    &observer,
                                    &entry.target,
                                    &entry.package,
                                    &entry.instance,
                                    &reason,
                                    handoff,
                                    true,
                                    &mut outage_packages,
                                    &mut report,
                                    &mut restore_dispatch_intent,
                                )?;
                            }
                            None => {
                                // No handoff record, but still an
                                // escalation, not a clean completion:
                                // the probe keeps the outage declared.
                                keeps_outage = true;
                                queue.escalate_for_target(
                                    &entry.target,
                                    &entry.package,
                                    &entry.instance,
                                    &reason,
                                    self.dry_run,
                                )?;
                                restore_dispatch_intent = false;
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
                                self.record_outcome(
                                    queue,
                                    report.outcomes.last().expect("outcome just pushed"),
                                )?;
                            }
                        }
                    }
                    WorkerOutcome::AuthRejected { reason, forge } => {
                        // Auth rejection is a run-level failure (bad or
                        // rotated credentials on the named forge), not
                        // a per-package problem: stop the batch and
                        // fail the run loudly instead of escalating
                        // package by package. The entry stays pending
                        // — the next run retries it once the
                        // credentials are fixed. The queue saves
                        // first, like every other abort path: filings
                        // already made were saved immediately, and
                        // per-entry saves landed the earlier outcomes,
                        // so the pending notifications report state that
                        // landed — discarding them would lose the landed
                        // notifications. The unit's outcome was not
                        // recorded, so its spend is not claimed either:
                        // the shared cleanup below releases the
                        // reservation and the lock.
                        restore_dispatch_intent = false;
                        queue.set_scan_cursor(prev_cursor.clone(), self.dry_run);
                        self.flush_on_abort(queue);
                        return Err(QueueError(match forge {
                            AuthForge::Obs => format!(
                                "OBS {} ({reason}); stopping dispatch — check {OBS_CREDENTIAL_SOURCES}",
                                crate::error::AUTH_REJECTED_MARKER
                            ),
                            AuthForge::Gitea => format!(
                                "Gitea {} ({reason}); stopping dispatch — check GEECTL_GITEA_TOKEN",
                                crate::error::AUTH_REJECTED_MARKER
                            ),
                        }));
                    }
                    WorkerOutcome::ReadyToFile {
                        plan,
                        filing,
                        ocr_verdict,
                    } => {
                        match route_ready_to_file(
                            queue,
                            self.config,
                            self.dry_run,
                            gate.holds_filing(),
                            gate.drains(),
                            &entry,
                            plan,
                            *filing,
                            *ocr_verdict,
                            &mut report,
                            &mut sr_slot_reserved,
                            &mut restore_dispatch_intent,
                        )? {
                            ReadyToFileRoute::Filed => {}
                            ReadyToFileRoute::TreeMismatchEscalated => {
                                return Ok(());
                            }
                        }
                    }
                }
                Ok(())
            })();
            // Meter this entry's daemon grader spend now, before
            // any abort return below: the spend already
            // happened, and a batch-end drain an abort never
            // reaches would drop it unmetered.
            self.drain_grader_spends(&mut observer);
            if let Err(e) = outcome_result {
                // A failed outcome recording leaves the entry's
                // reservation held and the entry locked: release both
                // before the error propagates, or the next run finds a
                // stale lock and the observer holds the spend until the
                // reservation TTL expires. The unlock is idempotent,
                // so a mutation that already released the lock
                // (`set_status`, `escalate`, and `mark_filed` clear it
                // on success) is a no-op here.
                release_reservation(&mut observer, reservation);
                // A failed outcome recording after the handoff
                // leaves the entry's cap slot reserved too: release
                // it, or the daemon's shared Queue carries the
                // reservation into the next run and the daily cap
                // shrinks by one per failed handoff until restart.
                // Only the slot this entry reserved is released —
                // the other arms never reserve one.
                if sr_slot_reserved {
                    queue.release_sr_slot(&entry);
                }
                // Started pre-record failures: resolve the
                // actual refused spawn and the intent run as
                // distinct orphans through the authority. A
                // confirmed run clears; an unconfirmed run is
                // recorded by its actual identity (the wrong-run
                // spawn's run/container/handover, never only the
                // pre-assigned intent that never spawned).
                if restore_dispatch_intent && !keep_lock {
                    let mut resolved_runs: Vec<String> = Vec::new();
                    if let Some(spawn) = &refused_spawn {
                        let reason = format!(
                            "refused spawn (run {}) after dispatch error ({e}); stopping the orphan",
                            spawn.run_id
                        );
                        if self.resolve_orphan_run(
                            queue,
                            OrphanRun {
                                target: &entry.target,
                                package: &entry.package,
                                instance: &entry.instance,
                                run_id: &spawn.run_id,
                                container_bearing: spawn.container_bearing(),
                                container_id: spawn.container_id.as_deref(),
                                container_name: spawn.container_name.as_deref(),
                                handover_path: spawn.handover_path.as_deref(),
                                extra_container_targets: &spawn.extra_container_targets,
                                extra_handover_paths: &spawn.extra_handover_paths,
                            },
                            &reason,
                        ) {
                            resolved_runs.push(spawn.run_id.clone());
                            queue.clear_dispatch_intent_run_for(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                &spawn.run_id,
                            );
                        } else {
                            queue.add_dispatch_intent_for(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                crate::queue::DispatchIntent::from_spawn(spawn),
                            );
                        }
                    }
                    if let Some(intent) = &dispatch_intent
                        && !resolved_runs.contains(&intent.run_id)
                        && refused_spawn
                            .as_ref()
                            .is_none_or(|spawn| spawn.run_id != intent.run_id)
                    {
                        let reason = format!(
                            "dispatch intent (run {}) after dispatch error ({e}); stopping the possible orphan",
                            intent.run_id
                        );
                        if self.resolve_orphan_run(
                            queue,
                            OrphanRun {
                                target: &entry.target,
                                package: &entry.package,
                                instance: &entry.instance,
                                run_id: &intent.run_id,
                                container_bearing: intent.container_bearing(),
                                container_id: intent.container_id.as_deref(),
                                container_name: intent.container_name.as_deref(),
                                handover_path: intent.handover_path.as_deref(),
                                extra_container_targets: &intent.extra_container_targets,
                                extra_handover_paths: &intent.extra_handover_paths,
                            },
                            &reason,
                        ) {
                            queue.clear_dispatch_intent_run_for(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                &intent.run_id,
                            );
                        } else {
                            queue.restore_dispatch_intent_for(
                                &entry.target,
                                &entry.package,
                                &entry.instance,
                                intent.clone(),
                            );
                        }
                    }
                }
                // Never unlock a spawn whose rollback failed.
                if !keep_lock
                    && let Err(unlock_err) = queue.unlock_entry_for_target(
                        &entry.target,
                        &entry.package,
                        &entry.instance,
                        self.dry_run,
                    )
                {
                    eprintln!(
                        "failed to unlock {} after dispatch error ({e}): {unlock_err}",
                        entry.package
                    );
                }
                // Persist before the error returns, every arm:
                // the cleanup may have recorded an orphan
                // identity that exists nowhere on disk yet (a
                // wrong-run spawn's actual run/container/
                // handover, an unconfirmed rollback's spawn),
                // and a crash before a rescue save — or the
                // one-shot path, which has no rescue — must not
                // lose it beside the durable never-spawned
                // intent. The flush is the abort authority
                // (`flush_on_abort`): a failed save discards
                // pending notifications for state that never
                // landed, like the final save.
                queue.report_progress();
                self.flush_on_abort(queue);
                return Err(e);
            }
            // Commit the reservation: the unit finished and its
            // outcome is recorded, so its spend is recorded too
            // (`commit_estimate`: the estimate stands in for the
            // metered actual until the live executor reports one).
            // A failed commit means the observer can no longer
            // prove the spend: stop the batch, and the next
            // cycle's headroom probe fails closed until the
            // process restarts with a readable ledger.
            if let Some(res) = reservation
                && let Some(obs) = observer.as_deref_mut()
            {
                let result = if keep_lock && self.dry_run.live() {
                    finish_dispatch_charge(queue, obs, self.dry_run, Some(res.id))
                } else {
                    obs.commit_estimate(res.id, self.dry_run)
                        .map(|_| ())
                        .map_err(|e| QueueError(e.to_string()))
                };
                if let Err(e) = result {
                    eprintln!("budget commit failed ({e}): stopping dispatch");
                    // The ledger owns the hold until commit; a later sync or
                    // acknowledgement failure still leaves the spawn parked.
                    if !keep_lock {
                        queue.unlock_entry_for_target(
                            &entry.target,
                            &entry.package,
                            &entry.instance,
                            self.dry_run,
                        )?;
                    }
                    scan_completed = false;
                    break;
                }
            }
            // Release the lock once the outcome is recorded: the
            // lock is the assignment marker while the worker runs,
            // not a status — a recorded outcome needs no lock.
            // The one exception is a started live-executor run:
            // the entry stays parked with its lock held until the
            // collect step finishes it, so the lock is kept here.
            if !keep_lock {
                queue.unlock_entry_for_target(
                    &entry.target,
                    &entry.package,
                    &entry.instance,
                    self.dry_run,
                )?;
                queue.report_progress();
            }
            // LLM-backend outage guard (see `outage_check`): the
            // probe clears the outage only by completing cleanly.
            if self.outage_check(queue, &mut outage_active, keeps_outage, &outage_packages)? {
                scan_completed = false;
                break;
            }
        }
        // A completed scan with no dispatcher-side gap
        // evaluated the whole contiguous Routine prefix the
        // queue scan walked: save its end, so
        // rejected-prefix progress beside an urgent-only
        // batch (or past the last eligible Routine entry) is
        // not re-walked every cycle, and a prefix end before
        // a queue-scan gap rotates that gap in next scan. A
        // dispatcher-side gap or a break leaves the per-entry
        // cursor standing before the unevaluated entry; a
        // `None` prefix end leaves the standing cursor
        // before a gap at the head of the Routine list.
        if scan_completed
            && !dispatch_gap
            && let Some(last) = last_evaluated
        {
            queue.set_scan_cursor(Some(last), self.dry_run);
        }
        report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
        // Decision ledger: one record per
        // outcome, with the landed SR id when the decision filed
        // one. The ledger is the record of what the dispatcher
        // decided — and what landed where — so a later run can tell
        // a filed SR from a skipped package without re-reading the
        // forge. The records are written when each outcome is
        // recorded (`record_outcome`, per entry with an immediate
        // save), never only here: a batch that aborts mid-way keeps
        // the records for the entries it already processed. In
        // dry-run the records persist in the shadow preview.
        // Save the queue (the shadow store in dry-run); a failed
        // save is an
        // error (see the doc comment above). The last save in the
        // run: a failed save flushes the retries before returning,
        // because no later flush exists to send them (see
        // `Queue::save_and_flush_last`).
        // Backstop drain: per-entry drains above meter every
        // spend before an abort can return; anything left
        // here meters the same way, never silently dropped.
        self.drain_grader_spends(&mut observer);
        if let Some(batch_report) = batch_cap_report {
            report.cap_stopped += batch_report.cap_stopped;
            for (key, counts) in batch_report.dispatch_by_forge {
                let entry = report.dispatch_by_forge.entry(key).or_default();
                entry.dispatched += counts.dispatched;
                entry.skipped += counts.skipped;
                entry.cap_stopped += counts.cap_stopped;
            }
            report.outcomes.extend(batch_report.outcomes);
            report.cap_remaining = queue.cap_remaining(self.config.daily_sr_cap);
        }
        queue.save_and_flush_last(self.dry_run)?;
        Ok(report)
    }
}
