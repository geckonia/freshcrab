use super::*;

/// Reconcile the parked records on one instance arm. Only records
/// parked over a follow-up intent are candidates: the intent
/// survives only in the escalation reason (`escalate` consumes it),
/// so the reason is parsed for the three known follow-up markers.
/// A deterministic pre-write failure (`follow-up write invalid:`)
/// is never a candidate: it would fail identically on retry, so it
/// stays parked for human repair. Any other parked record stays
/// parked untouched.
///
/// The re-read is the follow-up stage's own check (`source.diff`
/// parsed by `parse_diff`) plus the request-state check
/// (`source.show`) and the binding re-check (`binding_of`
/// against the stored binding): an empty diff the parser fully
/// inspected, on a request still open or merged with the exact
/// recorded binding, records the landing; an empty diff on a
/// request in any other state, with a changed binding, or from a
/// truncated or tarball-skipped diff proves nothing about the
/// content and stays parked. A still trivial-only,
/// changelog-only diff on the recorded binding proves the fix
/// still waits in the source (absent); anything else means the
/// submission moved on and the refs prove neither (inconclusive).
/// A connection-level read failure (`NetworkError`, `Timeout`)
/// means the forge answers nothing: the record is skipped, not
/// parked, and retried next cycle; any other read failure is
/// inconclusive.
/// The outcome of re-reading the request a reconcile branch
/// needs: the fresh request plus whether its binding still matches
/// the recorded one, or the read failure the branch counts.
pub(crate) enum ReconcileInputs {
    /// The fresh request and whether its binding matches the record's.
    Ready(Box<PullRequest>, bool),
    /// The forge is unreachable: the branch counts skipped_down.
    SkippedDown(GeectlError),
    /// The request cannot be re-read: the branch counts inconclusive.
    Inconclusive(GeectlError),
}

/// Re-read the request for a reconcile branch and check its binding
/// against the record: the one place the fresh-read + binding
/// prelude lives, so the two branches stop hand-rolling it. A fix
/// to the prelude — which read errors count as down — lands here
/// instead of twice in one function.
pub(crate) fn reconcile_inputs(
    source: &dyn PullRequestSource,
    record: &ReviewRecord,
    reference: &PullRequestRef,
) -> ReconcileInputs {
    match source.show(reference) {
        Ok(fresh) => {
            let binding_matches = record
                .binding
                .as_ref()
                .is_some_and(|stored| binding_matches_fresh(source, &fresh, stored));
            ReconcileInputs::Ready(Box::new(fresh), binding_matches)
        }
        Err(e) if matches!(e.kind(), ErrorKind::NetworkError | ErrorKind::Timeout) => {
            ReconcileInputs::SkippedDown(e)
        }
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            ReconcileInputs::Inconclusive(e)
        }
    }
}

pub(crate) fn reconcile_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    _config: &Config,
    _own_filings: &[OwnFiling],
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
) -> ReconcileInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = ReconcileInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..ReconcileInstanceReport::default()
    };
    let targets: Vec<ReviewRecord> = queue
        .entries()
        .iter()
        .filter(|r| {
            r.instance == *instance_alias
                && r.backend == backend.as_str()
                && r.status == "escalated"
        })
        .cloned()
        .collect();
    for record in targets {
        if crate::error::auth_rejection_noted() {
            break;
        }
        if parked_follow_up_intent(&record).is_none() {
            continue;
        }
        let reference: PullRequestRef = match record.reference.parse() {
            Ok(reference) => reference,
            Err(e) => {
                eprintln!(
                    "warning: cannot reconcile {} on {instance_alias}: cannot parse stored review ref {:?}: {e}; staying parked",
                    record.reference, record.reference
                );
                report.inconclusive += 1;
                continue;
            }
        };
        match source.diff(&reference) {
            Err(e) if matches!(e.kind(), ErrorKind::NetworkError | ErrorKind::Timeout) => {
                eprintln!(
                    "warning: cannot reconcile {} on {instance_alias}: forge unreachable ({e}); skipping until it returns",
                    record.reference
                );
                report.skipped_down += 1;
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                eprintln!(
                    "warning: cannot reconcile {} on {instance_alias}: cannot re-read the diff: {e}; staying parked",
                    record.reference
                );
                report.inconclusive += 1;
            }
            Ok(text) => {
                let signal = parse_diff(&text);
                if signal.files.is_empty() {
                    // An empty file list proves nothing when the
                    // parse itself is incomplete: a truncated diff
                    // may hide anything in its uninspected tail, a
                    // tarball-only change skips its contents
                    // uninspected, and an unknown signal carries a
                    // reason the diff could not be read at all. The
                    // landing needs a diff the parser fully
                    // inspected and found empty.
                    if signal.truncated || signal.tarball_changed || signal.reason.is_some() {
                        eprintln!(
                            "warning: cannot reconcile {} on {instance_alias}: diff not fully inspected (truncated: {}, tarball changed: {}, reason: {:?}); staying parked",
                            record.reference,
                            signal.truncated,
                            signal.tarball_changed,
                            signal.reason
                        );
                        report.inconclusive += 1;
                        continue;
                    }
                    // The empty diff alone proves only that source
                    // equals target: a source branch reset to the
                    // target reads exactly the same with the fix
                    // reverted, never merged. The landing is the
                    // one proof `follow_up_landed` decides — the
                    // request still open or merged, with the
                    // recorded binding — so a state or binding the
                    // proof refuses stays parked here, the same
                    // proof the canary leg and the arm guard use.
                    let (fresh, binding_matches) = match reconcile_inputs(
                        source, &record, &reference,
                    ) {
                        ReconcileInputs::Ready(fresh, binding_matches) => (fresh, binding_matches),
                        ReconcileInputs::SkippedDown(e) => {
                            eprintln!(
                                "warning: cannot reconcile {} on {instance_alias}: forge unreachable ({e}); skipping until it returns",
                                record.reference
                            );
                            report.skipped_down += 1;
                            continue;
                        }
                        ReconcileInputs::Inconclusive(e) => {
                            crate::error::note_geectl_auth_rejection(&e);
                            eprintln!(
                                "warning: cannot reconcile {} on {instance_alias}: cannot re-read the request state: {e}; staying parked",
                                record.reference
                            );
                            report.inconclusive += 1;
                            continue;
                        }
                    };
                    if !matches!(
                        follow_up_landed(fresh.status, binding_matches, &signal),
                        LandedProof::Landed
                    ) {
                        eprintln!(
                            "warning: cannot reconcile {} on {instance_alias}: no landing proof (status {}, binding matches: {}); staying parked",
                            record.reference,
                            fresh.status.as_str(),
                            binding_matches
                        );
                        report.inconclusive += 1;
                        continue;
                    }
                    // Landed: the diff is empty, the request is
                    // still open or merged, and the binding matches
                    // the recorded one, so the fix content reached
                    // the target — the follow-up records as
                    // done under the grace fingerprint the stage's
                    // dedup uses, and the intent clears with it.
                    // `record_action` leaves the escalation fields
                    // behind (in the stage it acts on a record that
                    // was never escalated), so the pass clears them:
                    // a landed record carries no stale park.
                    let Some(fingerprint) = record.grace_fingerprint.clone() else {
                        eprintln!(
                            "warning: cannot reconcile {} on {instance_alias}: no grace fingerprint to record the landing under; staying parked",
                            record.reference
                        );
                        report.inconclusive += 1;
                        continue;
                    };
                    if queue.state_allowed(
                        dry_run,
                        &format!("reconcile {}: record follow-up landed", record.reference),
                    ) {
                        // The pass never performed the write, so no
                        // commit revision exists to cite: the
                        // history entry identifies the landed work
                        // by the reference it reconciled.
                        queue.record_action(
                            instance_alias,
                            &record.reference,
                            "follow-up",
                            &record.reference,
                            &fingerprint,
                        );
                        queue.clear_grace(instance_alias, &record.reference);
                        queue.clear_escalation(instance_alias, &record.reference);
                        report.landed += 1;
                    } else {
                        report.planned += 1;
                    }
                } else if signal.trivial_only {
                    // Provably absent: the fix still waits in the
                    // source, so the intent clears and the record
                    // requeues for a fresh attempt — but only for
                    // the binding the grace was seeded for, on a
                    // request still open or merged. The proof is
                    // the one `follow_up_landed` decides: a head
                    // or base move since then means the diff above
                    // belongs to new content, and a request that
                    // left the lifecycle has no fresh attempt to
                    // requeue for — either way the record stays
                    // parked instead of clearing the guard.
                    let (fresh, binding_matches) = match reconcile_inputs(
                        source, &record, &reference,
                    ) {
                        ReconcileInputs::Ready(fresh, binding_matches) => (fresh, binding_matches),
                        ReconcileInputs::SkippedDown(e) => {
                            eprintln!(
                                "warning: cannot reconcile {} on {instance_alias}: forge unreachable ({e}); skipping until it returns",
                                record.reference
                            );
                            report.skipped_down += 1;
                            continue;
                        }
                        ReconcileInputs::Inconclusive(e) => {
                            crate::error::note_geectl_auth_rejection(&e);
                            eprintln!(
                                "warning: cannot reconcile {} on {instance_alias}: cannot re-read the request: {e}; staying parked",
                                record.reference
                            );
                            report.inconclusive += 1;
                            continue;
                        }
                    };
                    if !matches!(
                        follow_up_landed(fresh.status, binding_matches, &signal),
                        LandedProof::NotLanded
                    ) {
                        eprintln!(
                            "warning: cannot reconcile {} on {instance_alias}: no proof the fix is still present (status {}, binding matches: {}); staying parked",
                            record.reference,
                            fresh.status.as_str(),
                            binding_matches
                        );
                        report.inconclusive += 1;
                        continue;
                    }
                    if queue.state_allowed(
                        dry_run,
                        &format!("reconcile {}: clear intent and requeue", record.reference),
                    ) {
                        queue.clear_escalation(instance_alias, &record.reference);
                        report.requeued += 1;
                    } else {
                        report.planned += 1;
                    }
                } else {
                    // Inconclusive: the submission moved past the
                    // trivial fix the grace was seeded for, so the
                    // refs prove neither landing nor absence.
                    eprintln!(
                        "warning: cannot reconcile {} on {instance_alias}: fresh diff is no longer the trivial fix; staying parked",
                        record.reference
                    );
                    report.inconclusive += 1;
                }
            }
        }
    }
    report
}

/// The escalation reason prefix a reclaim park uses for a record
/// carrying an unreconciled action intent: the intent follows it
/// verbatim. Shared with the reconcile pass, which parses the intent
/// back out of the reason — one spelling, so a rewording cannot
/// silently stop the match.
pub(crate) const RECLAIMED_INTENT_PREFIX: &str = "reclaimed with unreconciled action intent: ";

/// The escalation reason the follow-up stage writes when the write
/// fails ambiguously: the prefix and suffix around the failure
/// detail. Shared with the reconcile pass, which parses the marker
/// back out of the reason.
pub(crate) const FOLLOW_UP_FAILED_PREFIX: &str = "follow-up write failed: ";
pub(crate) const FOLLOW_UP_FAILED_SUFFIX: &str = " (may have landed; check before retrying)";

/// The escalation reason prefix the follow-up stage uses when it
/// finds a pending intent on the next run: the intent follows it
/// verbatim. This is the crash-window park — the next run
/// re-locks the record and hits the intent check long before the
/// lock ages to reclaimable — so it is the primary parked shape
/// the pass reconciles, not the reclaim fallback. Shared with the
/// stage, which writes it, and the parser, which reads it back.
pub(crate) const UNRECONCILED_INTENT_PREFIX: &str = "unreconciled action intent: ";

/// The durable intent the follow-up stage records before writing:
/// `follow-up write on <reference>`. Shared by the stage (writer)
/// and the reconcile pass (parser) — one spelling, so a rewording
/// cannot silently stop the match.
pub(crate) fn follow_up_intent(reference: &str) -> String {
    format!("follow-up write on {reference}")
}

/// The follow-up intent a parked record carries, if it carries one.
/// The intent survives only in the escalation reason: `escalate`
/// consumes `pending_action_intent`, and the parks embed the
/// intent in the reason. Three markers name a follow-up intent:
/// the reclaim park and the crash-window park embed it verbatim
/// (the crash-window park is the primary shape — the next run
/// finds the pending intent before the lock ages to reclaimable),
/// and the ambiguous failed write names the record whose write
/// may have landed (its intent is `follow-up write on
/// <reference>`). Any other intent shape stays parked: the pass
/// only reconciles intents it can name. The deterministic
/// pre-write failure (`follow-up write invalid:`) is not a
/// marker: it would fail identically on retry. The status
/// surface reads it too, to show the reconciliation state of
/// a parked record.
pub fn parked_follow_up_intent(record: &ReviewRecord) -> Option<String> {
    let reason = record.escalation_reason.as_deref()?;
    for prefix in [RECLAIMED_INTENT_PREFIX, UNRECONCILED_INTENT_PREFIX] {
        if let Some(intent) = reason.strip_prefix(prefix) {
            let expected = follow_up_intent(&record.reference);
            if intent == expected {
                return Some(intent.to_string());
            }
            return None;
        }
    }
    if reason.starts_with(FOLLOW_UP_FAILED_PREFIX) && reason.ends_with(FOLLOW_UP_FAILED_SUFFIX) {
        return Some(follow_up_intent(&record.reference));
    }
    None
}

/// The outcome of a classification run over the queue file.
#[derive(Debug, Default)]
pub struct ClassifyReport {
    pub classified: usize,
    pub auto: usize,
    pub mid: usize,
    pub human: usize,
    /// Terminal records: classified never; the ref left the server.
    pub skipped_terminal: usize,
    /// Records outside the current acting scope.
    pub skipped_out_of_scope: usize,
    /// Escalated records whose server state is unchanged:
    /// classification leaves them parked (the handoff re-opens them
    /// only when the state changes).
    pub skipped_escalated: usize,
    /// Records with no signal snapshot yet (an unscannable
    /// instance, or a record discovery just wrote): nothing to
    /// classify.
    pub skipped_no_snapshot: usize,
    /// Records whose snapshot says the ref is no longer open
    /// (merged, declined): discovery marks them terminal on its
    /// next pass; classification leaves them alone.
    pub skipped_not_open: usize,
    /// Records whose snapshot was not refreshed by this run's
    /// refresh (its freshness token differs): an old snapshot —
    /// however clean — is never classified after a failed
    /// refresh. Only counted when a freshness token is given.
    pub skipped_not_refreshed: usize,
}

/// Classify every classifiable record in the queue file against
/// the ruleset at `ruleset_path`, record the tier, the decided
/// action, the matching rule, and the ruleset version, and save
/// the queue (DryRun-guarded). Report-only: it records the
/// verdict; it posts nothing. A ruleset that fails to load
/// refuses the run: the error is returned and nothing is
/// classified. Terminal records are skipped. An escalated record
/// is skipped while its server state is unchanged (the handoff parks
/// it); when the state changes, the escalation is cleared and
/// the record is re-classified, and a human verdict escalates it
/// again with the new fingerprint. Records with no snapshot yet
/// and records whose snapshot says the ref is no longer open are
/// skipped. A snapshot that cannot be parsed is classified from
/// an unknown snapshot, so the `failed-read` rule escalates it
/// instead of dropping it. `freshness` is the per-run token of
/// the refresh that ran before this classification (see
/// `freshness_token`): when given, only snapshots carrying that
/// token are classified, so a failed refresh never hands an old
/// clean snapshot to the ruleset. `None` classifies whatever is
/// stored (the standalone and test behaviour).
pub fn classify_records(
    config: &Config,
    ruleset_path: &str,
    queue: &mut Queue,
    dry_run: &DryRun,
    freshness: Option<&str>,
) -> Result<ClassifyReport, ReviewQueueError> {
    let ruleset = Ruleset::load(ruleset_path)?;
    let action_scope = PreparedReviewActionScope::new(config, queue.entries());
    let mut queue = ReviewQueue::new(queue);
    let mut report = ClassifyReport::default();
    // Stream the records one at a time by key (instance, ref):
    // the queue is never cloned whole, so a large queue costs
    // one record at a time, not a full copy per run.
    let keys: Vec<(String, String)> = queue
        .entries()
        .iter()
        .map(|r| (r.instance.clone(), r.reference.clone()))
        .collect();
    for (instance, reference) in &keys {
        let Some(record) = queue.find(instance, reference).cloned() else {
            continue;
        };
        if record.status == "terminal" {
            report.skipped_terminal += 1;
            continue;
        }
        if !action_scope.in_scope(&record) {
            report.skipped_out_of_scope += 1;
            continue;
        }
        if record.status == "escalated" {
            // Parked (human handoff): re-classify only when the server
            // state changed — see `record_is_parked`.
            if record_is_parked(&record, &ruleset.version) {
                report.skipped_escalated += 1;
                continue;
            }
            // The server state changed: the record re-opens and
            // is re-classified below. The escalation itself is
            // cleared only once the record actually reaches
            // classification (after the freshness and
            // server-status gates), so a gate that skips it does
            // not leave it open with no escalation.
        }
        let Some(stored) = &record.signal_snapshot else {
            report.skipped_no_snapshot += 1;
            continue;
        };
        // A snapshot that cannot be parsed is classified from an
        // unknown snapshot, so the `failed-read` rule escalates it
        // instead of dropping it: the unknown snapshot carries no
        // freshness token, so the gate below must not skip it as
        // not-refreshed.
        let (snapshot, unparsable) = match serde_json::from_value(stored.clone()) {
            Ok(snapshot) => (snapshot, false),
            Err(e) => (
                SignalSnapshot::unknown(vec![format!("cannot parse stored signal snapshot: {e}")]),
                true,
            ),
        };
        // A snapshot this run did not refresh is stale: skip it
        // rather than classifying an old clean state after a
        // failed refresh.
        if let Some(token) = freshness
            && !unparsable
            && snapshot.freshness != token
        {
            report.skipped_not_refreshed += 1;
            continue;
        }
        if snapshot.server.status != "open" && snapshot.server.status != "unknown" {
            report.skipped_not_open += 1;
            continue;
        }
        // The record reached classification: clear any
        // escalation it carried (a no-op when it was not
        // escalated).
        queue.clear_escalation(&record.instance, &record.reference);
        let verdict = classify(&ruleset, &snapshot);
        match verdict.tier.as_str() {
            "auto" => report.auto += 1,
            "mid" => report.mid += 1,
            _ => report.human += 1,
        }
        if queue.set_classification(
            &record.instance,
            &record.reference,
            &verdict.tier,
            &verdict.action,
            verdict.rule.as_deref(),
            &ruleset.version,
        ) {
            report.classified += 1;
        }
        if verdict.tier == "human" {
            // Escalate in place (human handoff): the reason, the
            // question, and the fingerprint of the snapshot this
            // verdict was raised on, so the next run can tell a
            // changed item from an unchanged one.
            let fingerprint =
                classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
            escalate_autonomous(
                &mut queue,
                &record.instance,
                &record,
                &verdict.action,
                verdict.rule.as_deref(),
                ocr_state(&record, &snapshot),
                &verdict.reason,
                verdict
                    .question
                    .as_deref()
                    .unwrap_or("A human must decide this submission; what is the decision?"),
                &fingerprint,
                dry_run,
            );
        }
    }
    queue.save_and_flush(dry_run)?;
    Ok(report)
}

/// Notify once for every self-owned submission whose 24-hour
/// cooldown has expired (see
/// `ReviewQueue::notify_cooldown_expired_for`). Runs once per
/// pipeline run, after classification: the expiry is read
/// from the current queue state, and the notification rides
/// the same save-then-flush contract as classification — a
/// failed save drops the recorded events and clears the markers
/// the sweep set, a successful save sends them. Returns the
/// number of records notified.
pub fn notify_expired_cooldowns(
    queue: &mut Queue,
    dry_run: &DryRun,
    now: u64,
) -> Result<usize, ReviewQueueError> {
    let mut queue = ReviewQueue::new(queue);
    let keys: Vec<(String, String)> = queue
        .entries()
        .iter()
        .map(|r| (r.instance.clone(), r.reference.clone()))
        .collect();
    let mut notified = 0;
    let mut marked: Vec<(String, String)> = Vec::new();
    for (instance, reference) in &keys {
        if queue.notify_cooldown_expired_for(instance, reference, now) {
            marked.push((instance.clone(), reference.clone()));
            notified += 1;
        }
    }
    if notified == 0 {
        // Nothing new expired, but a retry from an earlier
        // failed send may still be queued: flush it instead of
        // leaving it a full poll interval, like the dispatcher
        // failure-path flush. A flush that delivered a pending
        // notification (requeued after a restart) must persist
        // the delivery marker, or the next run re-sends it.
        queue.notifier().flush(dry_run);
        if queue.promote_delivered_notifications(dry_run)
            && let Err(e) = queue.save(dry_run)
        {
            eprintln!(
                "could not persist delivered-notification markers ({e}): the next run may re-send once"
            );
        }
        return Ok(0);
    }
    if let Err(e) = queue.save_and_flush(dry_run) {
        // The save failed: the markers were already copied into
        // the store (see `save`), so clear them there and here —
        // a later stage's successful save would otherwise persist
        // markers for events that were discarded.
        queue.clear_cooldown_expired_notified(&marked);
        return Err(e);
    }
    Ok(notified)
}

/// Notify once for every hotfix arrival not yet notified (see
/// `ReviewQueue::notify_hotfix_arrival_for`). Runs once per
/// pipeline run, after classification, next to
/// `notify_expired_cooldowns`: the arrival is read from the
/// current queue state, and the notification rides the same
/// save-then-flush contract as classification — a failed save
/// drops the recorded events and clears the markers the sweep
/// set, a successful save sends them. Like its sibling it takes
/// the store and builds its view internally, so the sweep always
/// reads fresh state: a caller-owned view could be stale, and a
/// stale view's save would overwrite the store and clobber
/// just-persisted cooldown markers. Returns the number of
/// records notified.
pub fn notify_hotfix_arrivals(
    queue: &mut Queue,
    dry_run: &DryRun,
) -> Result<usize, ReviewQueueError> {
    let mut queue = ReviewQueue::new(queue);
    let keys: Vec<(String, String)> = queue
        .entries()
        .iter()
        .map(|r| (r.instance.clone(), r.reference.clone()))
        .collect();
    let mut notified = 0;
    let mut marked: Vec<(String, String)> = Vec::new();
    for (instance, reference) in &keys {
        if queue.notify_hotfix_arrival_for(instance, reference) {
            marked.push((instance.clone(), reference.clone()));
            notified += 1;
        }
    }
    if notified == 0 {
        // Nothing new arrived, but a retry from an earlier
        // failed send may still be queued: flush it instead of
        // leaving it a full poll interval, like the dispatcher
        // failure-path flush. A flush that delivered a pending
        // notification (requeued after a restart) must persist
        // the delivery marker, or the next run re-sends it.
        queue.notifier().flush(dry_run);
        if queue.promote_delivered_notifications(dry_run)
            && let Err(e) = queue.save(dry_run)
        {
            eprintln!(
                "could not persist delivered-notification markers ({e}): the next run may re-send once"
            );
        }
        return Ok(0);
    }
    if let Err(e) = queue.save_and_flush(dry_run) {
        // The save failed: the markers were already copied into
        // the store (see `save`), so clear them there and here —
        // a later stage's successful save would otherwise persist
        // markers for events that were discarded.
        queue.clear_hotfix_arrival_notified(&marked);
        return Err(e);
    }
    Ok(notified)
}

/// Notify once for every durable unknown item not yet notified
/// for its current reason (see `NotifyEvent::UnknownItem`).
/// Runs once per pipeline run next to `notify_hotfix_arrivals`:
/// the unknown list is a persistent state, not a transition, so
/// the sweep re-checks every run — a disabled sink records
/// nothing and leaves the marker unset, a dedup hit likewise,
/// and a reason change re-notifies. The recorded-after-save
/// contract is the siblings': a failed save drops the recorded
/// events and clears the pending markers the sweep set, a
/// successful save sends them and delivery promotes the
/// pending reason onto the notified marker. Returns the
/// number of items notified.
pub fn notify_unknown_items(
    queue: &mut Queue,
    dry_run: &DryRun,
) -> Result<usize, ReviewQueueError> {
    if !queue.notifier().enabled() {
        return Ok(0);
    }
    let notifier = queue.notifier().clone();
    let mut marked: Vec<String> = Vec::new();
    for item in queue.unknown_items_mut() {
        if item.notified_reason.as_deref() == Some(item.reason.as_str()) {
            continue;
        }
        // A pending marker does not skip: like the sibling
        // sweeps, re-recording is deduped by the notifier while
        // the event is queued, and re-records it when a dry-run
        // note or a dropped retry drained it undelivered.
        let event = NotifyEvent::unknown_item(item);
        if notifier.notify(&event) {
            item.pending_reason = Some(item.reason.clone());
            marked.push(item.key.clone());
        }
    }
    if marked.is_empty() {
        queue.notifier().flush(dry_run);
        if queue.promote_delivered_notifications(dry_run)
            && let Err(e) = queue.save(dry_run)
        {
            eprintln!(
                "could not persist delivered-notification markers ({e}): the next run may re-send once"
            );
        }
        return Ok(0);
    }
    let notified = marked.len();
    if let Err(e) = queue.save_and_flush(dry_run) {
        for item in queue.unknown_items_mut() {
            if marked.contains(&item.key) {
                item.pending_reason = None;
            }
        }
        return Err(ReviewQueueError::from(e));
    }
    Ok(notified)
}

/// The daemon reviewer stage's per-run counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerdictStageReport {
    /// Staged grades seen this run.
    pub pending: usize,
    /// Grades recorded as verdicts.
    pub recorded: usize,
    /// Borderline grades escalated to a human.
    pub escalated: usize,
    /// Grades refused (exclusion, self-graded, moved key,
    /// invalid shape, terminal record) and cleared.
    pub refused: usize,
    /// Borderline grades left staged: no readable snapshot to
    /// fingerprint the escalation with.
    pub deferred: usize,
    /// Grades whose record vanished mid-run.
    pub not_found: usize,
}

/// The daemon reviewer stage: record the verdict
/// grades staged on review records (see `PendingGrade`), one
/// cycle after they were staged. It runs after classification,
/// so the records it records on are current, and before the
/// hotfix-arrival notifications, so a newly recorded FIXABLE
/// notifies in the same run. A staged grade records through
/// `record_graded_verdict` with the stamp key the grader
/// derived from fresh forge reads; the stage never re-derives
/// the key. A borderline grade escalates to the human reviewer
/// for the grade (the escalation fingerprint is the
/// classification fingerprint of the record's current snapshot,
/// so the escalation parks until the server state changes); a
/// grade that cannot be fingerprinted — no readable snapshot —
/// stays staged for the next cycle, never escalates on a
/// fingerprint the next classification would clear. A refused
/// grade is cleared with a loud log: the refusal is final for
/// that grade, and re-grading stages a new one. A ruleset that
/// fails to load fails the stage, like classification: the error
/// is returned, the caller logs it loudly, the grades stay
/// staged, and the run continues, like the other review stages.
pub fn record_pending_verdicts(
    config: &Config,
    queue: &mut Queue,
    dry_run: &DryRun,
    ruleset_path: &str,
) -> Result<VerdictStageReport, ReviewQueueError> {
    let action_scope = PreparedReviewActionScope::new(config, queue.entries());
    let mut queue = ReviewQueue::new(queue);
    let mut report = VerdictStageReport::default();
    let keys: Vec<(String, String, PendingGrade)> = queue
        .entries()
        .iter()
        .filter(|r| action_scope.in_scope(r))
        .filter_map(|r| {
            r.pending_grade
                .clone()
                .map(|grade| (r.instance.clone(), r.reference.clone(), grade))
        })
        .collect();
    report.pending = keys.len();
    if keys.is_empty() {
        return Ok(report);
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    for (instance, reference, grade) in &keys {
        let (snapshot, binding) = match queue.find(instance, reference) {
            Some(record) => (record.signal_snapshot.clone(), record.binding.clone()),
            None => {
                report.not_found += 1;
                continue;
            }
        };
        let finding = grade.finding.clone();
        // The escalation fingerprint is the classification
        // fingerprint of the record's current snapshot, so a
        // borderline escalation parks until the server state
        // changes. Without a readable snapshot no fingerprint
        // can be formed: leave the grade staged for the next
        // cycle rather than escalating on a fingerprint the next
        // classification would clear.
        let fingerprint = if finding.borderline && grade.verdict == "FIXABLE" {
            match &snapshot {
                Some(stored) => match serde_json::from_value::<SignalSnapshot>(stored.clone()) {
                    Ok(snapshot) => Some(classification_fingerprint(
                        &ruleset.version,
                        &snapshot,
                        &binding,
                    )),
                    Err(_) => None,
                },
                None => None,
            }
        } else {
            Some(String::new())
        };
        let Some(fingerprint) = fingerprint else {
            eprintln!(
                "review queue: pending grade for {reference} ({instance}) is borderline but the record has no readable snapshot; leaving it staged"
            );
            report.deferred += 1;
            continue;
        };
        match queue.record_graded_verdict(instance, reference, grade, &fingerprint) {
            Ok(GradedVerdictOutcome::Recorded(true)) => {
                queue.clear_pending_grade(
                    instance,
                    reference,
                    &format!("pending grade recorded as {}", grade.verdict),
                );
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would record {} verdict for {reference} ({instance})",
                        grade.verdict
                    );
                } else {
                    eprintln!(
                        "review queue: recorded {} verdict for {reference} ({instance})",
                        grade.verdict
                    );
                }
                report.recorded += 1;
            }
            Ok(GradedVerdictOutcome::Recorded(false)) => {
                report.not_found += 1;
            }
            Ok(GradedVerdictOutcome::BorderlineEscalated) => {
                queue.clear_pending_grade(
                    instance,
                    reference,
                    "pending grade escalated as borderline",
                );
                if dry_run.enabled() {
                    eprintln!(
                        "review queue: would escalate borderline {} grade for {reference} ({instance})",
                        finding.grade
                    );
                } else {
                    eprintln!(
                        "review queue: escalated borderline {} grade for {reference} ({instance})",
                        finding.grade
                    );
                }
                report.escalated += 1;
            }
            Err(e) => {
                queue.clear_pending_grade(
                    instance,
                    reference,
                    &format!("pending grade refused: {e}"),
                );
                eprintln!("review queue: pending grade refused for {reference} ({instance}): {e}");
                report.refused += 1;
            }
        }
    }
    queue.save_and_flush(dry_run)?;
    Ok(report)
}

/// The fix-work route report: how many FIXABLE records were
/// routed as Hotfix fix work this run.
#[derive(Debug, Default)]
pub struct FixWorkRouteReport {
    /// FIXABLE records whose fix work was enqueued as a Hotfix
    /// update entry (or would be, in dry-run).
    pub routed: usize,
    /// FIXABLE records skipped because an entry for the package
    /// is already pending, in progress, or escalated (an
    /// escalated Hotfix entry is refreshed, not skipped) — or
    /// because the fix work already ran for the reviewed content
    /// (the stamp key matches the routed marker).
    pub already_routed: usize,
    /// FIXABLE records with no fix work to route: terminal
    /// records (the submission is gone, so there is nothing to
    /// fix), records with no readable package, records with no
    /// stamp key (the verdict cannot match the routed marker
    /// until a key is recorded), and OBS records whose stamp key
    /// the snapshot's held inputs do not re-derive (no inputs
    /// held, so the key cannot be re-derived, or the re-derived
    /// key differs — the graded content moved since the grade).
    pub deferred: usize,
    /// FIXABLE records the queue refused to enqueue (an
    /// in-flight race between the pre-check and the add).
    pub skipped: usize,
}

/// The fix-work router: route the fix for a
/// FIXABLE record as a Hotfix update entry, so the dispatcher
/// takes it before Routine work in the same run. It runs after
/// the verdict stage, so the records it routes on are current,
/// and before the hotfix-arrival notifications. The fix work is
/// dispatched through the LLM handoff: the entry carries an
/// `Llm` handoff record naming the fix (step `fix`, the
/// submission as the unknown), and the dispatcher routes it
/// (re-spawn while the per-fingerprint budget allows, else
/// escalate with the record) — the deterministic worker never
/// runs it. The record starts un-attempted (attempt 0): each
/// dispatch rebuilds it through `from_entry`, so the attempt
/// advances once per routing and the escalate arm stays
/// reachable. Priority is scheduling only: the Hotfix entry still
/// goes through the review queue and needs its independent
/// human accept bound to the exact reviewed revision; the
/// router authorizes nothing.
///
/// Membership is the live verdict: a FIXABLE verdict with the
/// hotfix flag, on a non-terminal record. A record whose update
/// entry is already pending or in progress is skipped:
/// refreshing it into a Hotfix entry would destroy the update
/// in flight, so the fix waits for the next cycle. An escalated
/// entry that is not a Hotfix entry is skipped the same way. An
/// escalated Hotfix entry is refreshed instead: its fix work is
/// dead — no handoff decision unparks it — so the new grade
/// replaces it rather than waiting on an entry that never moves.
/// A record whose fix work already ran for the reviewed content
/// — its stamp key matches the routed marker set when the
/// Hotfix entry was enqueued — is skipped the same way: the
/// fix runs once per grade, and a repeat FIXABLE under the
/// same key is the same content, not a new arrival. A record
/// with no readable package defers: without a package there
/// is nothing to enqueue. A record with no stamp key defers the
/// same way: the marker guard needs Some on both sides, so a None-key
/// record would re-route every cycle after each completion — it waits
/// until a verdict with a key is recorded. The finding text itself is not on
/// the record (the staged grade's finding is cleared when the
/// verdict is recorded), so the handoff names the submission
/// and the stamp key that pins the reviewed content; the worker
/// re-derives which finding was graded by re-reviewing the
/// pinned content.
/// Whether the record's stamp key re-validates against the
/// snapshot's held inputs: true for a Gitea
/// record — the check is the OBS stamp-key re-validation, and a
/// Gitea record holds no inputs (the daemon lists no trees) while
/// its binding already covers the key's moving parts — and for an
/// OBS record only when the snapshot holds inputs and the key they
/// re-derive equals the recorded
/// key. No held inputs is a deferral because the key cannot be
/// re-derived, never a route; a key that differs is a deferral
/// because the request's actions or the target files moved since
/// the grade without moving the binding, so the graded content is
/// no longer what the server holds. A record on any other
/// backend defers: its binding is not the OBS re-validation, so
/// no key is trusted unvalidated.
pub(crate) fn stamp_key_revalidates(record: &ReviewRecord) -> bool {
    if record.backend == "gitea" {
        return true;
    }
    if record.backend != "obs" {
        return false;
    }
    let Some(inputs) = record
        .signal_snapshot
        .as_ref()
        .and_then(|stored| serde_json::from_value::<SignalSnapshot>(stored.clone()).ok())
        .and_then(|snapshot| snapshot.stamp_inputs)
    else {
        return false;
    };
    let Some(key) = &record.stamp_key else {
        return false;
    };
    obs_stamp_key(
        &inputs.id,
        &inputs.creator,
        &inputs.actions,
        &inputs.source_srcmd5,
        &inputs.source_files,
        inputs.target_exists,
        &inputs.target_files,
    ) == *key
}

/// Whether a grade's stamp key validates against the record's
/// held OBS inputs: the key the grader derived from fresh forge
/// reads must equal the key re-derived from the inputs the
/// refresh last read from OBS. Only OBS-backed records are
/// checked here: a Gitea record's binding is not the OBS
/// re-validation (see `stamp_key_revalidates`), and any other
/// backend carries no OBS inputs to check against. No held
/// inputs is nothing to check against — and is deliberately
/// kept that way, not refused: dispatch never sends such a
/// record for review (it defers on "no held stamp-key
/// inputs"), so the only grade that can arrive for one is
/// staged by hand through `record-verdict`, where the grader
/// derived the key from fresh forge reads; refusing it would
/// block the operator path until a refresh holds inputs, for
/// a check the automated producer never needs. A first grade
/// there records under its own key like before.
pub(crate) fn grade_stamp_matches_inputs(record: &ReviewRecord, key: &str) -> bool {
    if record.backend != "obs" {
        return true;
    }
    let Some(inputs) = record
        .signal_snapshot
        .as_ref()
        .and_then(|stored| serde_json::from_value::<SignalSnapshot>(stored.clone()).ok())
        .and_then(|snapshot| snapshot.stamp_inputs)
    else {
        return true;
    };
    obs_stamp_key(
        &inputs.id,
        &inputs.creator,
        &inputs.actions,
        &inputs.source_srcmd5,
        &inputs.source_files,
        inputs.target_exists,
        &inputs.target_files,
    ) == key
}

/// Refuse a grade whose stamp key does not match the key
/// re-derived from the record's held OBS inputs: the review
/// named content the server no longer holds — a moved head —
/// including a first grade with no stored key to check it
/// against. A live verdict for the moved content is dropped
/// like a moved key; a first grade is refused with nothing to
/// drop. The caller saves after refusing, like the moved-key
/// refusal, so the drop lands.
pub(crate) fn refuse_stale_grade_stamp(
    record: &mut ReviewRecord,
    key: &str,
    instance: &str,
    reference: &str,
) -> Result<(), ReviewQueueError> {
    if grade_stamp_matches_inputs(record, key) {
        return Ok(());
    }
    if record.verdict.is_some() {
        let now = now_iso();
        ReviewQueue::drop_verdict_for_key_change(
            record,
            &now,
            "stamp key no longer matches current OBS inputs; verdict dropped",
        );
    }
    Err(ReviewQueueError(format!(
        "stamp key does not match the current OBS inputs for {reference} ({instance}): the review named content the server no longer holds; re-review what changed"
    )))
}

pub fn route_hotfix_fix_work(
    config: &Config,
    queue: &mut Queue,
    dry_run: &DryRun,
) -> Result<FixWorkRouteReport, ReviewQueueError> {
    struct Candidate {
        origin: String,
        reference: String,
        instance: String,
        package: String,
        grader: String,
        role: String,
        stamp_key: Option<String>,
    }
    let mut report = FixWorkRouteReport::default();
    // The candidates are owned before the queue is mutated: the
    // review view borrows the store, so the route loop cannot
    // read it while enqueueing.
    let action_scope = PreparedReviewActionScope::new(config, queue.entries());
    let candidates: Vec<Candidate> = queue
        .reviews()
        .iter()
        .filter(|record| record.verdict.as_deref() == Some("FIXABLE") && record.hotfix)
        .filter_map(|record| {
            // A terminal record's submission is gone from the
            // server: the verdict and the flag are still recorded,
            // but there is nothing to fix.
            if record.status == "terminal" {
                report.deferred += 1;
                return None;
            }
            if !action_scope.in_scope(record) {
                report.deferred += 1;
                return None;
            }
            // A record whose fix work already ran for the reviewed
            // content — its stamp key matches the routed marker —
            // routes nothing again: the fix runs once per grade.
            if let (Some(marker), Some(key)) = (&record.fix_work_routed_key, &record.stamp_key)
                && marker == key
            {
                report.already_routed += 1;
                return None;
            }
            // A record with no stamp key never matches the routed
            // marker: the guard above needs Some on both sides, and
            // the marker write after a routing stores the same None.
            // Without this deferral the record re-routes every cycle
            // after each completion. A None key arrives from a
            // pre-key queue file, and also live: a binding change
            // resets the record, and the key-change drop clears
            // the verdict — both leave the stamp key at None. Both
            // live arms clear the verdict too, so only a pre-key
            // file delivers a keyless FIXABLE record to this branch;
            // the record waits until a verdict with a key is
            // recorded.
            if record.stamp_key.is_none() {
                report.deferred += 1;
                return None;
            }
            let package = record
                .signal_snapshot
                .as_ref()
                .and_then(|stored| serde_json::from_value::<SignalSnapshot>(stored.clone()).ok())
                .map(|snapshot| snapshot.package.package)
                .filter(|package| !package.is_empty());
            let Some(package) = package else {
                report.deferred += 1;
                return None;
            };
            // The stamp-key re-validation: an OBS record's fix
            // work routes only when the key re-derived from the
            // snapshot's held inputs still matches the recorded
            // key (see `stamp_key_revalidates`). A record with no
            // held inputs, or a key that differs, defers — the
            // grade is re-derived by a re-grade, never routed
            // stale.
            if !stamp_key_revalidates(record) {
                report.deferred += 1;
                return None;
            }
            let Some(origin) = record.fix_origin(&package) else {
                report.deferred += 1;
                return None;
            };
            Some(Candidate {
                origin,
                reference: record.reference.clone(),
                instance: record.instance.clone(),
                package,
                grader: record.verdict_grader.clone(),
                role: record.verdict_role.clone(),
                stamp_key: record.stamp_key.clone(),
            })
        })
        .collect();
    // Entry and review indexes prepared once: the candidate
    // loop asks per candidate, never re-scanning every entry
    // or record per candidate. Both refresh per candidate so
    // entries the loop appends index instead of scanning.
    let mut entry_index = EntryIndex::prepare(queue);
    let mut review_index = ReviewIndex::prepare(queue);
    for candidate in &candidates {
        entry_index.refresh(queue);
        review_index.refresh(queue);
        // A pending or in-progress entry for the same work
        // item already carries the fix work, or an update that
        // must finish first: never refresh it into a Hotfix
        // entry — the refresh would destroy the update in
        // flight. The fix waits for the next cycle. An escalated
        // entry that is not a Hotfix entry is skipped the same
        // way: the bump it carries must finish first. An
        // escalated Hotfix entry is dead fix work — no handoff
        // decision unparks it — so a new grade refreshes it
        // into the new fix work below instead of waiting on an
        // entry that never moves. The scan covers every entry
        // for the package: a first-match lookup would skip on a
        // pending entry for another instance while this instance
        // has no fix work routed.
        let blocked = entry_index.any_for_package(queue, &candidate.package, |existing| {
            existing.matches_work_item_target(
                &Target::Factory,
                &candidate.package,
                &candidate.instance,
            ) && (existing.status == "pending"
                || existing.status == "in_progress"
                || (existing.status == "escalated" && existing.kind != UpdateKind::Hotfix))
        });
        if blocked {
            report.already_routed += 1;
            continue;
        }
        let unknown = format!(
            "fix the graded finding on {} ({})",
            candidate.reference, candidate.instance
        );
        let evidence = match &candidate.stamp_key {
            Some(key) => format!(
                "verdict FIXABLE by {} ({}); stamp key {}; instance {}",
                candidate.grader, candidate.role, key, candidate.instance
            ),
            // Unreachable: the candidate filter above defers
            // records with no stamp key, so every candidate
            // carries one. The arm stays only because the match
            // must be exhaustive.
            None => format!(
                "verdict FIXABLE by {} ({}); instance {}",
                candidate.grader, candidate.role, candidate.instance
            ),
        };
        let mut entry = QueueEntry::new(
            &candidate.package,
            "",
            "",
            &candidate.reference,
            &Target::default(),
            UpdateKind::Hotfix,
        );
        entry.instance = candidate.instance.clone();
        entry.fix_work_origin = Some(candidate.origin.clone());
        // The record starts un-attempted: no routing has faced
        // this unknown yet, so the first dispatch rebuilds it to
        // attempt 1 through `from_entry` (see the Hotfix arm in
        // the dispatcher). A record that started at 1 would route
        // at 1 forever — the arm bypasses the worker rebuild — and
        // the escalate-on-spent-cap arm would never fire. The
        // record names its creator: the daemon routes the fix
        // work, and no worker lock exists to name.
        let handoff = HandoffRecord::new(
            HandoffKind::Llm,
            "fix",
            HandoffProgress::from_entry(&entry),
            Vec::new(),
            &unknown,
            &evidence,
            0,
            "daemon",
            None,
        );
        entry.handoff = Some(handoff);
        match queue.add(entry, DedupChecks::none(), dry_run) {
            Ok(Some(_)) => {
                eprintln!(
                    "review queue: routed fix work for {} ({}, {}) as a Hotfix entry",
                    candidate.package, candidate.reference, candidate.instance
                );
                // The fix work ran for this stamp key: mark the
                // record so the next cycle does not route it again
                // for the same reviewed content.
                review_index.refresh(queue);
                if let Some(record) =
                    review_index.get_mut(queue, &candidate.instance, &candidate.reference)
                {
                    record.fix_work_routed_key = candidate.stamp_key.clone();
                }
                report.routed += 1;
            }
            Ok(None) => {
                if dry_run.enabled() {
                    // Dry-run refused the enqueue: the fix work
                    // would route, nothing was written.
                    eprintln!(
                        "review queue: would route fix work for {} ({}) as a Hotfix entry",
                        candidate.package, candidate.reference
                    );
                    report.routed += 1;
                } else {
                    // An in-flight race between the pre-check and
                    // the add: the fix waits for the next cycle.
                    report.skipped += 1;
                }
            }
            Err(e) => return Err(ReviewQueueError(e.to_string())),
        }
    }
    if report.routed > 0 || report.already_routed > 0 || report.deferred > 0 || report.skipped > 0 {
        eprintln!(
            "review queue: fix-work routing: {} routed, {} already routed, {} deferred, {} skipped",
            report.routed, report.already_routed, report.deferred, report.skipped
        );
    }
    // Keep stale evidence for triage. A fresh grade can replace the
    // escalation next cycle without ever dispatching the old handoff.
    let escalated = queue.escalate_stale_fixes(dry_run)?;
    // The router saves its own mutations, like the watcher and
    // the verdict stage: without it the entries would live only
    // in memory until the dispatcher's end-of-batch save — and
    // in report-only mode there is no dispatcher, so they would
    // be lost and re-routed next run.
    if escalated > 0 {
        queue.save_and_flush(dry_run)?;
    } else if report.routed > 0 {
        queue.save(dry_run).map_err(ReviewQueueError::from)?;
    }
    Ok(report)
}

/// The review-handover dispatch report: how many contributor
/// reviews were handed over this run, and why the rest were not.
#[derive(Debug, Default)]
pub struct ReviewHandoverDispatchReport {
    /// Review handovers written this run (or would be, in
    /// dry-run).
    pub dispatched: usize,
    /// Records skipped because a handover for the same (record,
    /// stamp key) is already outstanding — `requested` or claimed
    /// — so a second file would dispatch the same review twice.
    /// A terminal file never counts here: a `failed` file, or a
    /// `completed` file whose outcome never landed on the record,
    /// is removed and re-dispatched instead — unless a grade for
    /// the key is staged, in which case the record defers (see
    /// `deferred`): the outcome landed, it is just not recorded
    /// yet.
    pub already_dispatched: usize,
    /// Records that could not be dispatched this run: no fresh
    /// reviewer-discovery record, no readable snapshot, a
    /// snapshot this run did not refresh, no held stamp-key
    /// inputs, a non-OBS backend, an unreadable existing
    /// handover file, or a grade staged for the current stamp
    /// key (in memory, or stored on disk by a CLI save that
    /// landed after this cycle's verdict stage), or an escalated
    /// record whose park cannot be proven because the ruleset
    /// failed to load. A deferred
    /// record stays eligible: the next cycle retries it.
    pub deferred: usize,
    /// Records with nothing to dispatch: terminal records,
    /// records the discovery buckets do not list, own
    /// submissions, records already carrying a verdict for
    /// the current stamp key, and escalated records still parked
    /// after classification (their escalation fingerprint
    /// matches the current snapshot).
    pub skipped: usize,
    /// Unclaimed `requested` review handover files retired
    /// this run: the submission closed (or the record went
    /// terminal, a verdict was recorded for the current stamp
    /// key, or the record parked after classification) after
    /// the file was published, so the file is removed instead
    /// of staying claimable for a review that can no longer
    /// land. In dry-run this counts the files that would be
    /// retired.
    pub retired: usize,
    /// The ruleset load failure that left escalated records
    /// deferred this run, when the dispatch needed the loaded
    /// ruleset version and could not load it. The caller
    /// publishes it in the classification health, so the
    /// failure is an operator surface, not only a log line.
    pub ruleset_error: Option<String>,
}

/// The staged grades of one stored queue snapshot, prepared
/// for per-record questions: each record's reference identity
/// folds once here, so the dispatch loop reads one lookup per
/// record instead of re-scanning and re-folding every stored
/// record per dispatch record. The first record for an
/// identity wins, the same reading the scan gave.
pub(crate) struct StoredGradeIndex {
    pub(crate) stamp_keys: std::collections::HashMap<(String, String), Option<String>>,
}

impl StoredGradeIndex {
    pub(crate) fn prepare(stored: &Option<Queue>) -> Self {
        let mut stamp_keys = std::collections::HashMap::new();
        if let Some(stored) = stored {
            for record in stored.reviews() {
                stamp_keys
                    .entry((
                        record.instance.clone(),
                        identity_reference(&record.reference),
                    ))
                    .or_insert_with(|| {
                        record
                            .pending_grade
                            .as_ref()
                            .map(|grade| grade.stamp_key.clone())
                    });
            }
        }
        Self { stamp_keys }
    }

    /// Whether a grade for `key` is staged on the record for
    /// (`instance`, `reference`) in the snapshot: the stored
    /// grade reconciles what the in-memory queue cannot see —
    /// a CLI save that landed after this cycle's verdict
    /// stage. No such record is no staged grade, never an
    /// error: the caller still decides from the in-memory
    /// record.
    pub(crate) fn is_pending(&self, instance: &str, reference: &str, key: &str) -> bool {
        self.stamp_keys
            .get(&(instance.to_string(), identity_reference(reference)))
            .is_some_and(|stamp_key| stamp_key.as_deref() == Some(key))
    }
}

/// Whether a grade for `key` is staged on the record for
/// (`instance`, `reference`) in the queue file on disk,
/// re-read now: the re-check before a handover is replaced or
/// a fresh one written, for a CLI save that landed after the
/// dispatch started. `Some(true)` is a staged grade,
/// `Some(false)` is none — and `None` is an unreadable store:
/// the caller defers on `None` too. The re-check guards a
/// destructive decision (removing the file, or writing a fresh
/// request for an outcome that already landed), so an unknown
/// stored state fails closed, never open; a non-destructive
/// decision — the loop-start re-read — may still fail open. A
/// deferred record retries next cycle, so a transient read
/// failure costs one cycle, not a duplicate review.
pub(crate) fn stored_grade_is_pending_now(
    queue_path: &str,
    instance: &str,
    reference: &str,
    key: &str,
) -> Option<bool> {
    match Queue::open_read(queue_path) {
        // The fresh read is the point — a save landing
        // mid-loop must be seen — but its grades still index
        // once instead of folding during a scan.
        Ok(stored) => {
            Some(StoredGradeIndex::prepare(&Some(stored)).is_pending(instance, reference, key))
        }
        Err(e) => {
            eprintln!(
                "review queue: review handover dispatch cannot re-check the stored grade ({e}): deferring instead of replacing the handover"
            );
            None
        }
    }
}

/// Dispatch contributor submission reviews through the handover:
/// once per run, after the verdict stage, write a review handover
/// for every non-terminal, unparked contributor record on a package
/// the acting user maintains, with no verdict for the current stamp
/// key. An escalated record whose escalation fingerprint still
/// matches its current snapshot stays parked (see
/// `record_is_parked`): the review for this key already happened
/// and its outcome escalated to a human, so no second review is
/// requested until the server state changes. It runs after the
/// verdict stage, so a grade recorded this run suppresses its
/// handover in the same run. The watcher
/// claims the file, runs the incoming-review agent, and the agent
/// stages its PASS/FIXABLE/BLOCK through the existing
/// `record-verdict` path; the reviewer stage records it
/// unchanged. Only the handover is new: no accept, decline, or
/// comment comes from it.
///
/// A record is a contributor submission needing review when the
/// fresh reviewer-discovery record lists its handle in the
/// buckets for its instance — bucket A proves the acting user
/// maintains the target (an explicit person `maintainer`), and
/// buckets B, C, GitHub, and GitLab prove the user was asked to
/// review it — the same determination the dispatch gate reads
/// for INCOMING. Own submissions never dispatch: the author
/// matches the acting OBS login for the instance, or the
/// snapshot names the submission freshcrab's own filing.
/// Non-OBS records defer: the daemon derives the current stamp
/// key from the snapshot's held OBS inputs only — a Gitea key
/// needs the head and merge-base trees, which the snapshot does
/// not hold — so a Gitea record waits for a key derivation that
/// can prove it, never a faked one. A record whose snapshot this
/// run did not refresh defers the same way: the held inputs
/// would derive a stale key, and a second handover for the fresh
/// key would dispatch the same review twice.
/// A closed submission, a terminal record, a verdict
/// recorded for the current key, or a record parked after
/// classification (escalated) retires the published request
/// instead: the review is over — or, for a parked record,
/// decided for a human — so an unclaimed `requested` file is
/// removed rather than left claimable for work that can no
/// longer land (see `retire_unclaimed_review_handovers`).
/// The closure is confirmed by a snapshot this run refreshed
/// — a stale snapshot proves nothing, so the file stays and
/// the record defers — and the decided-review checks run before
/// discovery is required at all: a closed submission drops out
/// of the discovery buckets, and a run with no discovery record
/// still retires a decided review. Claimed files stay: they are
/// mid-review, and removing one would not stop the review.
///
/// One review handover per (record, stamp key): the file name
/// carries the full key, so an outstanding file for the same key
/// — `requested` or claimed — skips the record. A moved head
/// yields a new key and a new file, and the superseded old-key
/// files are reaped when the new file is written, so no orphaned
/// file accumulates per moved head. A terminal file with no
/// verdict recorded for the key — `failed`, or `completed` whose
/// outcome never landed — re-dispatches: the stale file is
/// removed and a fresh `requested` file written, so a terminal
/// review agent run never blocks the review of that content.
/// A `completed` file on a record still parked after classification
/// does not re-dispatch either (see `record_is_parked`): the review
/// already happened and its outcome escalated to a human, so the
/// file stays until the server state changes and the park releases.
/// A `completed` file whose outcome landed as a grade staged
/// for the key does not re-dispatch: the grade is recorded by
/// the next cycle's verdict stage, so the record defers
/// instead. Dry-run removes nothing: it reports the would-write
/// and the stale file stays on disk. A failure is logged loudly
/// and the run continues, like the other review stages: one bad
/// record never blocks the rest.
/// The server status when the record's snapshot confirms the
/// submission closed on this run: the snapshot parses, this run
/// refreshed it (`freshness` matches), and the server status
/// is neither `open` nor `unknown`. A stale or unparsable
/// snapshot proves nothing — the submission may have
/// reopened, or the poll may have failed — so it returns
/// `None`: the next successful refresh decides.
pub(crate) fn closed_snapshot_status(record: &ReviewRecord, freshness: &str) -> Option<String> {
    let Some(stored) = &record.signal_snapshot else {
        return None;
    };
    let Ok(snapshot) = serde_json::from_value::<SignalSnapshot>(stored.clone()) else {
        return None;
    };
    if snapshot.freshness != freshness {
        return None;
    }
    if snapshot.server.status == "open" || snapshot.server.status == "unknown" {
        return None;
    }
    Some(snapshot.server.status)
}

#[allow(clippy::too_many_arguments)]
pub fn dispatch_review_handovers(
    config: &Config,
    queue: &Queue,
    dry_run: &DryRun,
    discovery: Option<&ReviewerDiscoveryRecord>,
    identities: &HashMap<String, (Option<String>, Option<String>)>,
    freshness: &str,
    handover_dir: &Path,
    config_path: &str,
    ruleset_path: &str,
    queue_path: &str,
) -> ReviewHandoverDispatchReport {
    dispatch_review_handovers_with_guard_hook(
        config,
        queue,
        dry_run,
        discovery,
        identities,
        freshness,
        handover_dir,
        config_path,
        ruleset_path,
        queue_path,
        &mut || {},
    )
}

/// The record's signal snapshot when this run refreshed it: the
/// snapshot parses and its freshness matches. `None` otherwise —
/// a stale or unparsable snapshot proves nothing about the
/// current server state. The loop's snapshot guard, reused by the
/// pre-discovery cleanup so a stale snapshot never retires on a
/// guess.
pub(crate) fn fresh_snapshot(record: &ReviewRecord, freshness: &str) -> Option<SignalSnapshot> {
    let snapshot = record
        .signal_snapshot
        .as_ref()
        .and_then(|stored| serde_json::from_value::<SignalSnapshot>(stored.clone()).ok())?;
    if snapshot.freshness != freshness {
        return None;
    }
    Some(snapshot)
}

/// The current stamp key when the record's snapshot is fresh and
/// holds stamp-key inputs. `None` otherwise.
pub(crate) fn fresh_stamp_key(record: &ReviewRecord, freshness: &str) -> Option<String> {
    let snapshot = fresh_snapshot(record, freshness)?;
    let inputs = snapshot.stamp_inputs?;
    Some(obs_stamp_key(
        &inputs.id,
        &inputs.creator,
        &inputs.actions,
        &inputs.source_srcmd5,
        &inputs.source_files,
        inputs.target_exists,
        &inputs.target_files,
    ))
}

/// Retire the unclaimed `requested` files of records whose review
/// is already decided without discovery: a terminal record, a
/// record whose fresh snapshot confirms the submission closed, a
/// record with a verdict recorded for the current stamp key, and a
/// record still parked after escalation. None of the four needs
/// the discovery buckets — a terminal record never dispatches
/// again, a closed submission drops out of the buckets (the
/// discovery search lists open requests only), a recorded verdict
/// means the review for this key is done, and a parked record's
/// outcome already escalated to a human — so this runs before the
/// discovery requirement in
/// `dispatch_review_handovers_with_guard_hook`: a run with no
/// discovery record (an empty instance list, or an enumeration
/// failure) still retires instead of leaving the file claimable
/// for a review that can no longer land. Returns the indices of
/// the records it handled, so the dispatch loop skips them
/// instead of counting the same retirement twice. Claimed files
/// stay (see `retire_unclaimed_review_handovers`), and dry-run
/// removes nothing.
///
/// The verdict and parked checks replicate the loop's
/// snapshot-freshness guard (see `fresh_snapshot`): only a
/// snapshot this run refreshed proves the key or the park — a
/// stale or unparsable snapshot leaves the record for the loop,
/// which defers it. A record the ruleset cannot prove parked is
/// left for the loop too, which defers it the same way.
pub(crate) fn retire_decided_review_requests(
    queue: &Queue,
    dry_run: &DryRun,
    freshness: &str,
    ruleset_version: Option<&str>,
    handover_dir: &Path,
    report: &mut ReviewHandoverDispatchReport,
) -> HashSet<usize> {
    let mut handled = HashSet::new();
    for (index, record) in queue.reviews().iter().enumerate() {
        if record.status == "terminal" {
            // The review is decided: a `requested` file
            // published before the record went terminal can
            // never be claimed for a live review — retire it
            // instead of leaving it claimable (see
            // `retire_unclaimed_review_handovers`).
            report.retired += retire_unclaimed_review_handovers(
                handover_dir,
                &record.instance,
                &record.reference,
                dry_run.enabled(),
            );
            report.skipped += 1;
            handled.insert(index);
            continue;
        }
        // A submission this run's refresh saw closed never
        // dispatches again — but a `requested` file published
        // while it was open is still claimable: the watcher
        // would review a closed submission. Only a fresh
        // snapshot confirms the closure — a stale one may
        // predate a reopen, and the next successful refresh
        // decides — so this is the closed-state gate itself:
        // only an open or unknown server state dispatches.
        if let Some(status) = closed_snapshot_status(record, freshness) {
            eprintln!(
                "review queue: review handover skipped for {} ({}): the snapshot reports a closed submission (server status {})",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
                strip_newlines(&status),
            );
            report.retired += retire_unclaimed_review_handovers(
                handover_dir,
                &record.instance,
                &record.reference,
                dry_run.enabled(),
            );
            report.skipped += 1;
            handled.insert(index);
            continue;
        }
        // A record still parked after classification: its review
        // already happened and its outcome escalated to a human —
        // but a `requested` file published before the park is
        // still claimable, and the verdict stage refuses nothing
        // for a parked record, so a watcher claim would stage a
        // grade onto a record parked for a human decision. Retire
        // the unclaimed request: on park release dispatch
        // re-publishes fresh.
        if record.status == "escalated"
            && let Some(version) = ruleset_version
            && fresh_snapshot(record, freshness).is_some()
            && record_is_parked(record, version)
        {
            report.retired += retire_unclaimed_review_handovers(
                handover_dir,
                &record.instance,
                &record.reference,
                dry_run.enabled(),
            );
            eprintln!(
                "review queue: review handover skipped for {} ({}): the record is still parked after classification (escalation fingerprint matches the current snapshot)",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
            );
            report.skipped += 1;
            handled.insert(index);
            continue;
        }
        // A verdict recorded for the current key: the review is
        // done for this key, so a `requested` file published
        // before the verdict landed can never be claimed for a
        // live review — and a re-review would overwrite the
        // recorded verdict — so retire it instead of leaving it
        // claimable.
        if let Some(key) = fresh_stamp_key(record, freshness)
            && record.verdict.is_some()
            && record.stamp_key.as_deref() == Some(key.as_str())
        {
            report.retired += retire_unclaimed_review_handovers(
                handover_dir,
                &record.instance,
                &record.reference,
                dry_run.enabled(),
            );
            report.skipped += 1;
            handled.insert(index);
        }
    }
    handled
}

/// The dispatch with a hook fired the moment the queue writer
/// guard is taken for a record: production passes a no-op; tests
/// inject a hook that drives a racing CLI writer deterministically
/// instead of depending on a scheduling window — the same shape
/// as `crate::atomic::guard_lock_with_retry_hook`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_review_handovers_with_guard_hook(
    config: &Config,
    queue: &Queue,
    dry_run: &DryRun,
    discovery: Option<&ReviewerDiscoveryRecord>,
    identities: &HashMap<String, (Option<String>, Option<String>)>,
    freshness: &str,
    handover_dir: &Path,
    config_path: &str,
    ruleset_path: &str,
    queue_path: &str,
    on_guard_acquired: &mut dyn FnMut(),
) -> ReviewHandoverDispatchReport {
    let mut report = ReviewHandoverDispatchReport::default();
    // The current ruleset version, for the escalation-park check
    // in the cleanup below and the escalated check in the loop:
    // the park is over the LOADED version, so a ruleset that
    // cannot be loaded leaves the park unproven and escalated
    // records defer instead of dispatching on a guess — the
    // next cycle retries them. Loaded only when an escalated
    // record could need the proof — the cleanup and the loop
    // are its only consumers — so a run with no escalated
    // record never loads it: in particular a no-discovery run
    // with nothing parked neither loads the ruleset nor logs a
    // load failure. A parked record on a no-discovery run still
    // loads it, since the cleanup's parked check needs the
    // proof.
    let ruleset_version = if queue
        .reviews()
        .iter()
        .any(|record| record.status == "escalated")
    {
        match Ruleset::load(ruleset_path) {
            Ok(ruleset) => Some(ruleset.version),
            Err(e) => {
                eprintln!(
                    "review queue: review handover dispatch cannot load the ruleset ({e}): escalated records defer instead of dispatching on an unproven park"
                );
                report.ruleset_error = Some(e.to_string());
                None
            }
        }
    } else {
        None
    };
    // Decided-review cleanup runs before discovery is required:
    // a run with no discovery record still retires a `requested`
    // file otherwise left claimable (see
    // `retire_decided_review_requests`).
    let cleaned = retire_decided_review_requests(
        queue,
        dry_run,
        freshness,
        ruleset_version.as_deref(),
        handover_dir,
        &mut report,
    );
    let Some(discovery) = discovery else {
        eprintln!(
            "review queue: review handover dispatch skipped: no reviewer-discovery record this run"
        );
        return report;
    };
    // Reconcile the stored grades before replacing anything:
    // the in-memory queue is reloaded only at a cycle start, so
    // a CLI save that lands on disk after this cycle's verdict
    // stage is invisible to the records below — and the verdict
    // stage itself may have failed to load its ruleset, leaving
    // a grade staged in memory. Either way the review for the
    // key is done and its outcome has landed; without this read
    // the same cycle would remove the completed file and
    // dispatch the review again. This read covers saves that
    // landed before dispatch started; a save landing mid-loop
    // is caught by the re-check under the queue writer guard
    // immediately before a handover is replaced or a fresh one
    // written — the completed/failed file branch and the
    // no-file branch share one guarded check, and the guard is
    // the one the CLI's guarded save takes, so no save can land
    // between that check and the publication.
    // A missing store
    // reads as empty (nothing stored to reconcile); an
    // unreadable one logs loudly and the in-memory check below
    // still applies.
    let action_scope = PreparedReviewActionScope::new(config, queue.entries());
    let buckets = BucketIndex::prepare(discovery);
    let stored = match Queue::open_read(queue_path) {
        Ok(stored) => Some(stored),
        Err(e) => {
            eprintln!(
                "review queue: review handover dispatch cannot reconcile the stored grades ({e}): deciding from the in-memory queue only"
            );
            None
        }
    };
    let stored_grades = StoredGradeIndex::prepare(&stored);
    for (index, record) in queue.reviews().iter().enumerate() {
        // Handled by the decided-review cleanup above: the
        // retirement is already counted, so the loop skips these
        // records instead of counting it twice.
        if cleaned.contains(&index) {
            continue;
        }
        if !action_scope.in_scope(record) {
            report.skipped += 1;
            continue;
        }
        if record.backend != "obs" {
            eprintln!(
                "review queue: review handover deferred for {} ({}): the current stamp key cannot be derived for backend {}",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
                strip_newlines(&record.backend),
            );
            report.deferred += 1;
            continue;
        }
        if !buckets.has_instance(&record.instance) {
            report.skipped += 1;
            continue;
        }
        let Some(bucket_item) = buckets.get(&record.instance, &record.reference) else {
            report.skipped += 1;
            continue;
        };
        // Ownership is proven per instance only: a login on
        // another instance never proves this record is the
        // acting user's own. OBS compares logins exactly (see
        // `record_verdict`'s self-grade compare).
        let is_own = identities
            .get(&record.instance)
            .and_then(|(obs_login, _)| obs_login.as_deref())
            .is_some_and(|login| login == record.author);
        if is_own {
            report.skipped += 1;
            continue;
        }
        let snapshot = record
            .signal_snapshot
            .as_ref()
            .and_then(|stored| serde_json::from_value::<SignalSnapshot>(stored.clone()).ok());
        let Some(snapshot) = snapshot else {
            eprintln!(
                "review queue: review handover deferred for {} ({}): no readable snapshot",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
            );
            report.deferred += 1;
            continue;
        };
        if snapshot.freshness != freshness {
            eprintln!(
                "review queue: review handover deferred for {} ({}): snapshot not refreshed this run",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
            );
            report.deferred += 1;
            continue;
        }
        // A record still parked after classification stays
        // parked here: its review already happened and the
        // outcome escalated to a human, so replacing the
        // completed file and requesting the same review again
        // would re-run a review whose outcome is already
        // decided. A changed fingerprint releases the park —
        // the record re-opens and dispatches again for the
        // changed state. Without a loadable ruleset the park
        // cannot be proven, so the record defers instead of
        // dispatching on a guess.
        // A still-parked record never reaches this check: the
        // pre-discovery cleanup above retires its unclaimed
        // request and the loop skips it — this check only sees
        // a released park (dispatch below) or an unprovable one
        // (defer).
        if record.status == "escalated" {
            match ruleset_version.as_deref() {
                Some(_) => {
                    // The fingerprint changed: the park released
                    // and the record re-opens — dispatch below
                    // for the changed state.
                }
                None => {
                    eprintln!(
                        "review queue: review handover deferred for {} ({}): the ruleset cannot be loaded, so the escalation park cannot be proven",
                        strip_newlines(&record.reference),
                        strip_newlines(&record.instance),
                    );
                    report.deferred += 1;
                    continue;
                }
            }
        }
        if snapshot.author.is_own_filing == Some(true) {
            report.skipped += 1;
            continue;
        }
        let Some(inputs) = snapshot.stamp_inputs else {
            eprintln!(
                "review queue: review handover deferred for {} ({}): no held stamp-key inputs",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
            );
            report.deferred += 1;
            continue;
        };
        let key = obs_stamp_key(
            &inputs.id,
            &inputs.creator,
            &inputs.actions,
            &inputs.source_srcmd5,
            &inputs.source_files,
            inputs.target_exists,
            &inputs.target_files,
        );
        // A grade staged for this key has not been recorded yet
        // — the verdict stage failed to load its ruleset, or the
        // CLI saved after this cycle's verdict stage — but the
        // review for this key is done and its outcome has landed
        // as the staged grade. Defer instead of removing the
        // completed file and requesting another review: the next
        // cycle's verdict stage records the grade (or refuses
        // it), and the recorded verdict then suppresses the
        // handover. Only a same-key grade defers: a grade for an
        // old key is refused as stale by the stage, and the
        // review for the current key still has to happen.
        if record
            .pending_grade
            .as_ref()
            .is_some_and(|grade| grade.stamp_key == key)
            || stored_grades.is_pending(&record.instance, &record.reference, &key)
        {
            eprintln!(
                "review queue: review handover deferred for {} ({}): a grade is staged for the current stamp key",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
            );
            report.deferred += 1;
            continue;
        }
        let package = if bucket_item.package.is_empty() {
            snapshot.package.package.clone()
        } else {
            bucket_item.package.clone()
        };
        let path =
            match review_handover_path(handover_dir, &record.instance, &record.reference, &key) {
                Ok(path) => path,
                Err(e) => {
                    eprintln!(
                        "review queue: review handover deferred for {} ({}): {e}",
                        strip_newlines(&record.reference),
                        strip_newlines(&record.instance),
                    );
                    report.deferred += 1;
                    continue;
                }
            };
        // Re-check the stored grade before a handover is
        // replaced or a fresh one written: a CLI save may have
        // landed after the loop-start re-read above, and the
        // stored grade it staged is the landed outcome. The
        // in-memory grade cannot have changed mid-loop (this
        // loop owns the view), so only the stored grade needs
        // re-checking. Both write paths share this one check —
        // the completed/failed file replacement below, and the
        // fresh write for a record with no file at all, where
        // the CLI needs no handover file to stage a verdict.
        // This call is the early screen: it also runs in
        // dry-run, so a grade staged mid-loop defers instead
        // of reporting a would-write the live run would not
        // do. The live run re-checks once more under the queue
        // writer guard after the reap below — a save landing
        // after this screen but before the publication is
        // caught there, under a guard the save cannot cross.
        // An unreadable store fails closed: the check guards a
        // destructive decision, so deferring beats removing or
        // writing on an unreconciled guess. Returns true when
        // the record defers.
        let mut defer_for_stored_grade = || -> bool {
            match stored_grade_is_pending_now(queue_path, &record.instance, &record.reference, &key)
            {
                Some(false) => false,
                staged => {
                    eprintln!(
                        "review queue: review handover deferred for {} ({}): {}",
                        strip_newlines(&record.reference),
                        strip_newlines(&record.instance),
                        if staged.is_some() {
                            "a grade was staged for the current stamp key after the dispatch started"
                        } else {
                            "the stored grade cannot be re-checked"
                        },
                    );
                    report.deferred += 1;
                    true
                }
            }
        };
        // Replacing a terminal file, or writing a fresh one, is
        // decided here; the removal and the write itself happen
        // below, under the queue writer guard — removing the
        // stale file here would leave a window where a CLI save
        // lands after the check above but before the write.
        let mut replace_path: Option<PathBuf> = None;
        match ReviewHandoverFile::read_live(&path) {
            Ok((existing_path, existing)) => {
                // The file at this path must belong to this
                // review before its state is trusted or it is
                // replaced: a foreign file (another kind,
                // instance, handle, or grader — or a stamp key
                // that disagrees with the path that names it)
                // defers instead of being read as this review's
                // terminal state or replaced with a fresh
                // request. Both terminal arms, `failed` included,
                // require the current key.
                if !review_handover_belongs_to_review(
                    &existing,
                    &record.instance,
                    &record.reference,
                ) || existing.stamp_key != key
                {
                    eprintln!(
                        "review queue: review handover deferred for {} ({}): existing handover does not belong to this review",
                        strip_newlines(&record.reference),
                        strip_newlines(&record.instance),
                    );
                    report.deferred += 1;
                    continue;
                }
                if existing.state == HANDOVER_STATE_FAILED
                    || existing.state == HANDOVER_STATE_COMPLETED
                {
                    // Reconcile again before replacing the file
                    // — see the closure above the match: the
                    // check runs in dry-run too, so a grade
                    // staged mid-loop defers instead of
                    // reporting a would-write the live run would
                    // not do. The removal itself happens below,
                    // under the queue writer guard, together
                    // with the fresh write.
                    if defer_for_stored_grade() {
                        continue;
                    }
                    // A terminal review agent run with no verdict
                    // recorded for this key never blocks the
                    // review of that content: drop the stale
                    // file, so the fresh `requested` file below
                    // is the only one. The verdict check above
                    // already skipped records with a verdict for
                    // this key, and the staged-grade check above
                    // already deferred records with a grade staged
                    // for it — in memory, or stored on disk — so
                    // a `completed` file here means its outcome
                    // never landed at all; the watcher already
                    // terminal-stopped a `failed` one, so nothing
                    // else reads it. Dry-run removes nothing:
                    // the would-write branch below reports the
                    // dispatch and the stale file stays on disk.
                    replace_path = Some(existing_path);
                } else {
                    // A superseded spelling beside the canonical
                    // file (a legacy-casing duplicate) stays
                    // claimable if only the fresh-write path
                    // reaps it: reap here too, so the watcher
                    // never claims both for one key.
                    if !dry_run.enabled() {
                        reap_superseded_review_handovers(
                            handover_dir,
                            &record.instance,
                            &record.reference,
                            &key,
                        );
                    }
                    report.already_dispatched += 1;
                    continue;
                }
            }
            Err(HandoverReadError::NotFound) => {
                // No file for this key: the CLI stages through
                // `record-verdict`, which needs no handover
                // file, so a manual verdict staged mid-loop
                // for a file-less record would otherwise write
                // a fresh `requested` file and dispatch a
                // second review for an outcome that already
                // landed. Re-check before falling through to
                // the write below.
                if defer_for_stored_grade() {
                    continue;
                }
            }
            Err(HandoverReadError::Other(e)) => {
                eprintln!(
                    "review queue: review handover deferred for {} ({}): existing handover unreadable: {e}",
                    strip_newlines(&record.reference),
                    strip_newlines(&record.instance),
                );
                report.deferred += 1;
                continue;
            }
        }
        if dry_run.enabled() {
            eprintln!(
                "review queue: would write review handover for {} ({}) at stamp key {}",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
                key,
            );
            report.dispatched += 1;
            continue;
        }
        // The head moved since the last dispatch: reap the
        // superseded old-key files before writing the new one,
        // so the watcher never wastes a review on content whose
        // grade would be refused as stale, and no orphaned file
        // accumulates per moved head. Claimed files are
        // mid-review and stay: their grade is refused as stale
        // at record time. Dry-run never reaches this branch, so
        // it reaps nothing. The reap is a directory scan
        // unrelated to the queue file, so it runs OUTSIDE the
        // guarded section below: holding the writer guard
        // across the scan would block CLI saves for the whole
        // sweep and widen the critical section for no gain.
        reap_superseded_review_handovers(handover_dir, &record.instance, &record.reference, &key);
        // Serialize the final grade check and the
        // replacement/publication it guards with the queue
        // writer guard (`<queue>.guard.lock`): the CLI's
        // guarded save takes the same guard inside
        // the guarded private atomic write, so a CLI save cannot
        // land between the final check and the publication
        // below — it lands either before the check (seen
        // here, so the record defers) or after the write
        // (the next cycle's verdict stage records it). The
        // guard is held only for one queue read, one file
        // removal, and one file write: a CLI save blocked
        // behind it waits out the bounded guard retry and
        // then lands, never an error in practice. A guard
        // that cannot be taken defers the record: the
        // decision is destructive, so an unreconciled guess
        // fails closed, never open.
        let _guard = match crate::atomic::guard_lock(Path::new(queue_path)) {
            Ok(guard) => guard,
            Err(e) => {
                eprintln!(
                    "review queue: review handover deferred for {} ({}): cannot take the queue writer guard ({e}): deferring instead of replacing the handover",
                    strip_newlines(&record.reference),
                    strip_newlines(&record.instance),
                );
                report.deferred += 1;
                continue;
            }
        };
        on_guard_acquired();
        // The final check, under the guard: the early screen
        // above already deferred grades staged before the
        // loop reached this record, but a CLI save could have
        // landed since — after the last `open_read`, before
        // this guard. Under the guard no save can land, so
        // this read is the one the publication below trusts.
        if defer_for_stored_grade() {
            continue;
        }
        // The stale file goes now, under the same guard as
        // the fresh write below: removing it before the
        // guard would leave the window the check above just
        // closed.
        if let Some(existing_path) = &replace_path
            && let Err(e) = std::fs::remove_file(existing_path)
        {
            eprintln!(
                "review queue: review handover deferred for {} ({}): cannot remove stale handover {}: {e}",
                strip_newlines(&record.reference),
                strip_newlines(&record.instance),
                existing_path.display(),
            );
            report.deferred += 1;
            continue;
        }
        match write_review_handover(
            handover_dir,
            &record.instance,
            &record.reference,
            &package,
            &key,
            config_path,
            queue_path,
        ) {
            Ok(_) => {
                eprintln!(
                    "review queue: wrote review handover for {} ({})",
                    strip_newlines(&record.reference),
                    strip_newlines(&record.instance),
                );
                report.dispatched += 1;
            }
            Err(e) => {
                eprintln!(
                    "review queue: review handover failed for {} ({}): {e}",
                    strip_newlines(&record.reference),
                    strip_newlines(&record.instance),
                );
                report.deferred += 1;
            }
        }
    }
    report
}

/// One human-tier item in the run report (human handoff): the ref, the
/// tier, the signal snapshot, the ruleset version, and the exact
/// question for the human.
#[derive(Debug, Clone, PartialEq)]
pub struct HumanHandoffItem {
    pub instance: String,
    pub reference: String,
    pub tier: String,
    pub ruleset_version: Option<String>,
    pub signal_snapshot: Option<serde_json::Value>,
    pub question: String,
}

/// The human-tier items in the queue file at `queue_path`: every escalated record, with its snapshot and question.
/// The report is the handoff; the human acts through the geectl
/// `pull-request` CLI or the web UI.
pub fn human_handoff_report(queue: &Queue) -> Result<Vec<HumanHandoffItem>, ReviewQueueError> {
    Ok(queue
        .reviews()
        .iter()
        .filter(|r| r.status == "escalated")
        .map(|r| HumanHandoffItem {
            instance: r.instance.clone(),
            reference: r.reference.clone(),
            tier: r.tier.clone(),
            ruleset_version: r.ruleset_version.clone(),
            signal_snapshot: r.signal_snapshot.clone(),
            question: r
                .escalation_question
                .clone()
                .or_else(|| r.escalation_reason.clone())
                .unwrap_or_else(|| "No ruleset rule covers this item.".to_string()),
        })
        .collect())
}

/// A review-queue action stage (the action stages): comment-only, then
/// request-changes, then trivial-fix accept. Each stage starts
/// only on an explicit go-ahead, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReviewStage {
    Comment,
    RequestChanges,
    Accept,
    /// The grace-expiry follow-up (stage 7b): acts on records
    /// whose trivial-fix grace expired, after a human approved
    /// the exact reviewed revision.
    FollowUp,
}

impl ReviewStage {
    /// The stage's name, as the config key spells it.
    pub fn name(&self) -> &'static str {
        match self {
            ReviewStage::Comment => "comment",
            ReviewStage::RequestChanges => "request-changes",
            ReviewStage::Accept => "accept",
            ReviewStage::FollowUp => "follow-up",
        }
    }
}

/// True when a review stage is ready to run: its config flag is
/// on, every earlier stage is on too (stages start in order:
/// comment, then request-changes, then accept, then follow-up),
/// and `report_only` is off. Off is the normal state, not an
/// error: it returns
/// `Ok(false)` and the caller runs nothing. A later stage on
/// while an earlier one is off is a misconfiguration: it refuses
/// the run with an error — and the ordering check runs before the
/// `report_only` check, so a misordered config still errors in
/// report-only mode. The kill switch is the caller's gate (main
/// returns before the stages); the stage flags are the per-stage
/// go-ahead, and `report_only` suppresses all reviewer writes.
pub fn review_stage_ready(config: &Config, stage: ReviewStage) -> Result<bool, ReviewQueueError> {
    let (on, earlier_on, earlier) = match stage {
        ReviewStage::Comment => (config.review_comment_stage, true, ""),
        ReviewStage::RequestChanges => (
            config.review_request_changes_stage,
            config.review_comment_stage,
            "comment",
        ),
        ReviewStage::Accept => (
            config.review_accept_stage,
            config.review_comment_stage && config.review_request_changes_stage,
            if config.review_comment_stage {
                "request-changes"
            } else {
                "comment"
            },
        ),
        ReviewStage::FollowUp => (
            config.review_follow_up_stage,
            config.review_comment_stage
                && config.review_request_changes_stage
                && config.review_accept_stage,
            if !config.review_comment_stage {
                "comment"
            } else if !config.review_request_changes_stage {
                "request-changes"
            } else {
                "accept"
            },
        ),
    };
    if !on {
        return Ok(false);
    }
    if !earlier_on {
        return Err(ReviewQueueError(format!(
            "review {} stage is on but the {earlier} stage is off: stages start in order (comment, then request-changes, then accept, then follow-up); switch the {earlier} stage on first",
            stage.name()
        )));
    }
    // `report_only` suppresses all reviewer writes: a stage
    // whose flag is on still does not act while it is on.
    if config.report_only {
        return Ok(false);
    }
    Ok(true)
}

/// The acting identity for a review action on one arm: the login
/// that would post the comment or request the changes. OBS has no
/// token-owner read, so the identity is the Signature username of
/// the instance's OBS credentials (OBS authentication is
/// SSH-only); Gitea resolves it from the token owner (`whoami`).
/// None when it cannot be resolved (the credentials name no
/// username, a failed `whoami`): the caller fails closed on any
/// check that needs the identity.
pub(crate) fn acting_login(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
) -> Option<String> {
    acting_login_result(source, backend, instance).ok()
}

/// The acting identity with its failure reason: an empty or
/// whitespace-only login is no identity (a creator filter on it
/// scopes nothing), and a failed Gitea `whoami` keeps its error
/// so the caller can surface why instead of a bare unknown.
pub(crate) fn acting_login_result(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
) -> Result<String, GeectlError> {
    let login = match backend {
        PullRequestBackend::Obs => instance
            .obs_credentials
            .as_ref()
            .and_then(|credentials| credentials.username())
            .map(str::to_string)
            .ok_or_else(|| {
                GeectlError::new(
                    ErrorKind::MissingCredentials,
                    "the OBS credentials name no username",
                )
            })?,
        PullRequestBackend::Gitea => match source.whoami() {
            Ok(user) => user.login,
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                return Err(e);
            }
        },
    };
    if login.trim().is_empty() {
        return Err(GeectlError::new(
            ErrorKind::MissingCredentials,
            "the acting login is empty",
        ));
    }
    Ok(login.trim().to_string())
}

/// The shared per-arm setup: target selection plus the
/// pre-loop gates, run once per arm. One preamble serves all
/// four arm drivers — actionable list, target filter, priority
/// sort, work guard, acting identity, canary probe — with only
/// the action string varying (and the follow-up arm's extra
/// grace-expiry predicate, which arrives as `extra_filter`).
pub struct ArmSetup {
    /// The records to act on, in actionable order.
    pub targets: Vec<ReviewRecord>,
    /// The acting identity, resolved once per arm after the work
    /// guard.
    pub acting: Option<String>,
}

impl ArmSetup {
    /// Select this arm's targets and run the pre-loop gates.
    /// Returns `None` when the arm has no work — the caller
    /// returns its (empty) report. The acting identity resolves
    /// only after the guard, so a target-less arm with no pending
    /// canary pays no `whoami`; the canary probe runs last, so
    /// the loop never acts while the kind's canary is outstanding.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        source: &dyn PullRequestSource,
        backend: PullRequestBackend,
        instance: &Instance,
        queue: &mut ReviewQueue,
        config: &Config,
        now: u64,
        ruleset: &Ruleset,
        budget: &ActionBudget,
        freshness: Option<&str>,
        kind: ReviewActionKind,
        action: &str,
        extra_filter: impl Fn(&ReviewRecord) -> bool,
    ) -> Option<ArmSetup> {
        // The daemon core dispatches from `actionable_prioritized`
        // (see `ReviewQueue::actionable_prioritized`): the stage
        // takes its targets in that order — effective priority,
        // already-attempted first, hotfix first behind security — so
        // the shared action budget is spent on the highest-priority
        // items first. Records already actioned still re-scan, in
        // queue order after the actionable ones: re-scanning
        // re-verifies them, it is not a new action.
        let actionable: Vec<ReviewRecord> = queue
            .actionable_prioritized(config, now)
            .into_iter()
            .cloned()
            .collect();
        let action_scope = PreparedReviewActionScope::new(config, queue.store.entries());
        let mut targets: Vec<ReviewRecord> = queue
            .entries()
            .iter()
            .filter(|r| {
                r.instance == instance.alias
                    && r.backend == backend.as_str()
                    && r.status != "terminal"
                    && r.status != "escalated"
                    && r.action.as_deref() == Some(action)
                    && action_scope.in_scope(r)
                    && extra_filter(r)
            })
            .cloned()
            .collect();
        let actionable_positions: std::collections::HashMap<(String, String), usize> = actionable
            .iter()
            .enumerate()
            .map(|(position, a)| {
                (
                    (a.instance.clone(), identity_reference(&a.reference)),
                    position,
                )
            })
            .collect();
        targets.sort_by_cached_key(|r| {
            actionable_positions
                .get(&(r.instance.clone(), identity_reference(&r.reference)))
                .copied()
                .unwrap_or(usize::MAX)
        });
        if !arm_has_work(&targets, kind, budget, queue) {
            return None;
        }
        // The acting identity is resolved once per arm, not once per
        // record, so a flaky `whoami` cannot change the arm's
        // decisions mid-arm.
        let acting = acting_login(source, backend, instance);
        // Canary probe-and-verify: while the kind's
        // canary is outstanding, re-read this arm's canary actions
        // before the loop acts — the kind pauses until they verify
        // landed cleanly.
        verify_canary(
            source,
            backend,
            instance,
            queue,
            budget,
            kind,
            &|| acting.clone(),
            ruleset,
            freshness,
        );
        Some(ArmSetup { targets, acting })
    }
}

/// The outcome of the shared per-record pre-act check: the
/// parsed inputs the arm-specific middle and the binding re-check
/// act on. One prefix serves all four arm drivers — cooldown,
/// snapshot parse, freshness, reference parse, verdict
/// re-derive — with only the expected action string varying.
pub struct PreAct {
    /// The parsed signal snapshot.
    pub snapshot: SignalSnapshot,
    /// The parsed review reference.
    pub reference: PullRequestRef,
    /// The verdict re-derived from the snapshot and the ruleset.
    pub verdict: Classification,
    /// The classification fingerprint (ruleset version, snapshot,
    /// recorded binding).
    pub fingerprint: String,
}

/// Which counter a `pre_act_check` / `recheck_open_binding` skip
/// counts as. The helper prints the warning; the caller bumps
/// the counter and continues.
pub enum PreActSkip {
    /// Counted as `skipped_other`.
    Other,
    /// Counted as `skipped_not_refreshed` (a snapshot this run
    /// did not refresh).
    NotRefreshed,
}

impl PreActSkip {
    /// Bump the report counter this skip counts as.
    pub fn count(self, skipped_other: &mut usize, skipped_not_refreshed: &mut usize) {
        match self {
            PreActSkip::Other => *skipped_other += 1,
            PreActSkip::NotRefreshed => *skipped_not_refreshed += 1,
        }
    }
}

/// The shared per-record pre-act check: cooldown, snapshot
/// parse, freshness, reference parse, verdict re-derive. Returns
/// the parsed inputs, or the skip (with its warning already
/// printed) when the record must not be acted on. The arm-specific
/// middle (body check, already-recorded, grace) runs after this,
/// and the binding re-check (`recheck_open_binding`) after that —
/// the order is fixed, so a record failing both the middle
/// and the binding check keeps the middle check's skip.
pub fn pre_act_check(
    record: &ReviewRecord,
    ruleset: &Ruleset,
    expected_action: &str,
    freshness: Option<&str>,
    now: u64,
    instance_alias: &str,
) -> Result<PreAct, PreActSkip> {
    // A record still in its self-filed cooldown is never
    // acted on: the cooldown is a timer before the reviewer
    // acts, and the actionable list excludes it. Records
    // already actioned re-scan regardless: the cooldown
    // expired before they were acted on (or a hotfix
    // bypassed it), and re-scanning re-verifies them, it is
    // not a new action.
    if record.status != "actioned" && ReviewQueue::cooldown_active(record, now) {
        // An unreadable cooldown waits like a live one
        // (fail-closed) — but say so loudly: the record waits
        // forever on this value until an operator clears it.
        if unreadable_wait(record.cooldown_until.as_deref()) {
            warn_unreadable_wait(record, "cooldown_until", record.cooldown_until.as_deref());
        }
        return Err(PreActSkip::Other);
    }
    let Some(stored) = &record.signal_snapshot else {
        return Err(PreActSkip::Other);
    };
    let snapshot: SignalSnapshot = match serde_json::from_value(stored.clone()) {
        Ok(snapshot) => snapshot,
        Err(e) => {
            eprintln!(
                "warning: cannot parse stored signal snapshot for {} on {instance_alias}: {e}; skipping",
                record.reference
            );
            return Err(PreActSkip::Other);
        }
    };
    // A snapshot this run did not refresh is stale: skip it
    // rather than acting on last run's signals after a
    // failed refresh.
    if let Some(token) = freshness
        && snapshot.freshness != token
    {
        eprintln!(
            "warning: snapshot for {} on {instance_alias} was not refreshed this run; skipping",
            record.reference
        );
        return Err(PreActSkip::NotRefreshed);
    }
    let reference: PullRequestRef = match record.reference.parse() {
        Ok(reference) => reference,
        Err(e) => {
            eprintln!(
                "warning: cannot parse stored review ref {:?} on {instance_alias}: {e}; skipping",
                record.reference
            );
            return Err(PreActSkip::Other);
        }
    };
    // Re-derive the verdict: the stored one may be stale.
    let verdict = classify(ruleset, &snapshot);
    if verdict.action != expected_action
        || verdict.tier != record.tier
        || verdict.rule.as_deref() != record.matched_rule.as_deref()
    {
        eprintln!(
            "warning: stored verdict for {} on {instance_alias} no longer matches the ruleset; skipping",
            record.reference
        );
        return Err(PreActSkip::Other);
    }
    let fingerprint = classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
    Ok(PreAct {
        snapshot,
        reference,
        verdict,
        fingerprint,
    })
}

/// Which warning words the binding re-check uses: the first
/// check's plain words, or the re-read-before-the-write words.
pub enum RecheckContext {
    /// The first check, before the arm acts.
    First,
    /// The re-read immediately before the write.
    BeforeWrite,
}

/// The outcome of the binding re-check: the recorded binding
/// (borrowed from the record) and the freshly re-read pull
/// request.
pub struct OpenBinding<'a> {
    /// The recorded binding the fresh read matched.
    pub binding: &'a ReviewBinding,
    /// The freshly re-read pull request: Open, with the exact
    /// recorded binding.
    pub fresh: PullRequest,
}

/// The live binding and status re-check, right before acting:
/// the pull request is re-read and its fresh binding
/// compared with the recorded one — missing pins merged
/// first, so a summary-discovered record matches a show read
/// that learned the target pin. A head or base change or a
/// close between classify and act produces a stale verdict, so
/// anything but Open with the recorded binding fails closed
/// and the item is skipped. No binding recorded: nothing
/// to re-check against — fail closed, never act unpinned. The
/// four arms shared this block; the follow-up arm calls it twice
/// (first check and re-read before the write), with `context`
/// selecting the warning words.
pub fn recheck_open_binding<'a>(
    source: &dyn PullRequestSource,
    record: &'a ReviewRecord,
    reference: &PullRequestRef,
    instance_alias: &str,
    context: RecheckContext,
) -> Result<OpenBinding<'a>, PreActSkip> {
    let (when, since) = match context {
        RecheckContext::First => ("", "since classification"),
        RecheckContext::BeforeWrite => (" before the write", "since the first read"),
    };
    let Some(stored_binding) = &record.binding else {
        eprintln!(
            "warning: no binding recorded for {} on {instance_alias}; skipping (cannot re-check before acting)",
            record.reference
        );
        return Err(PreActSkip::Other);
    };
    let fresh = match source.show(reference) {
        Ok(pr) => pr,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            eprintln!(
                "warning: cannot re-read {} on {instance_alias}{when}: {e}; skipping (never act unverified)",
                record.reference
            );
            return Err(PreActSkip::Other);
        }
    };
    if fresh.status != PullRequestStatus::Open {
        eprintln!(
            "warning: {} on {instance_alias} is no longer open ({}); skipping{when}",
            record.reference,
            fresh.status.as_str()
        );
        return Err(PreActSkip::Other);
    }
    if !binding_matches_fresh(source, &fresh, stored_binding) {
        eprintln!(
            "warning: binding for {} on {instance_alias} changed {since}; skipping{when}",
            record.reference
        );
        return Err(PreActSkip::Other);
    }
    Ok(OpenBinding {
        binding: stored_binding,
        fresh,
    })
}

/// The per-action diff re-check before a comment or
/// request-changes auto-act on a multi-action OBS request:
/// the diffs are re-read and every binding must still equal
/// the snapshot's — source and target repositories with the
/// exact srcmd5s the signals judged. A moved target, a
/// missing diff, or a failed read skips the act; the next
/// refresh re-judges the request as it now stands. A
/// single-action request carries no bindings and passes:
/// its binding re-check already pins it.
pub(crate) fn recheck_action_diffs(
    source: &dyn PullRequestSource,
    reference: &PullRequestRef,
    snapshot: &SignalSnapshot,
    record_reference: &str,
    instance_alias: &str,
) -> Result<(), PreActSkip> {
    if snapshot.action_count <= 1 {
        return Ok(());
    }
    let diffs = match source.action_diffs(reference) {
        Ok(diffs) => diffs,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            eprintln!(
                "warning: cannot re-read per-action diffs for {record_reference} on {instance_alias}: {e}; skipping (never act unverified)"
            );
            return Err(PreActSkip::Other);
        }
    };
    match bindings_from_diffs(&diffs) {
        Ok(bindings) if bindings == snapshot.action_diffs => Ok(()),
        Ok(_) => {
            eprintln!(
                "warning: per-action diff bindings for {record_reference} on {instance_alias} changed since classification; skipping"
            );
            Err(PreActSkip::Other)
        }
        Err(reason) => {
            eprintln!(
                "warning: per-action diffs for {record_reference} on {instance_alias} no longer bind every action ({reason}); skipping"
            );
            Err(PreActSkip::Other)
        }
    }
}

/// The accept-stage validator freshness guard's answer: the
/// graded trees are still the live ones, the accept is refused
/// for this run, or the run never graded and a human must decide.
pub(crate) enum ValidatorFreshness {
    /// The graded trees are still the live ones, or the target
    /// moved and the fresh run is clean with the live diff
    /// still trivial-only.
    Fresh,
    /// The graded trees moved, or a re-list or re-run failed:
    /// refuse the accept for this run; the next cycle's refresh
    /// re-grades it.
    Stale(String),
    /// The run never graded (`unknown`), or the graded tree's
    /// identity cannot be proven (no srcmd5 on the graded run
    /// or the fresh listing): refuse and escalate for a human
    /// — the design routes unknown to the human tier, and the
    /// ruleset carries `validator-unknown` for it, so waving an ungraded or
    /// unprovable submission through would accept evidence
    /// that was never produced. The guard stays as the accept
    /// path's own check: classification runs before the accept
    /// stage, and the guard refuses here even when a record
    /// reaches accept without a human verdict.
    Ungraded(String),
}

/// The accept-stage validator freshness guard: the source and
/// target the validator run graded may have moved between the
/// signal read and the accept write, so the accept re-proves
/// them before anything posts. OBS only — the validator run
/// grades OBS submissions; a Gitea record carries no run to
/// guard.
pub(crate) fn check_validator_freshness(
    source: &dyn PullRequestSource,
    reference: &PullRequestRef,
    snapshot: &SignalSnapshot,
    downgrade_overrides: &[DowngradeOverride],
) -> ValidatorFreshness {
    let PullRequestRef::Obs(id) = reference else {
        return ValidatorFreshness::Fresh;
    };
    let validator = &snapshot.validator;
    if validator.status == "unknown" {
        return ValidatorFreshness::Ungraded(match validator.reason.as_deref() {
            Some(reason) => format!(
                "validator freshness: the run never graded this submission (unknown): {reason}; refusing accept for a human decision"
            ),
            None => "validator freshness: the run never graded this submission (unknown); refusing accept for a human decision"
                .to_string(),
        });
    }
    let request = match source.obs_request(*id) {
        Ok(request) => request,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            return ValidatorFreshness::Stale(format!(
                "validator freshness: cannot re-read the OBS request: {e}"
            ));
        }
    };
    let (source_project, source_package, source_rev, target_project, target_package) =
        match obs_submit_endpoints(&request) {
            Ok(endpoints) => endpoints,
            Err(reason) => {
                return ValidatorFreshness::Stale(format!("validator freshness: {reason}"));
            }
        };
    // The source re-lists at the reviewed rev: the binding pins
    // the rev, not the expanded tree, so a link target moving
    // under the same rev changes the graded tree without moving
    // the binding. The srcmd5 is the tree identity — a mismatch
    // refuses for the next refresh, while a side without one
    // cannot be proven at all, so it escalates for a human.
    if crate::error::auth_rejection_noted() {
        return ValidatorFreshness::Stale(format!(
            "validator freshness: cannot re-list the source: {}",
            crate::error::auth_guard_error()
        ));
    }
    let source_listing =
        match source.list_files(&source_project, &source_package, source_rev.as_deref()) {
            Ok(listing) => listing,
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                return ValidatorFreshness::Stale(format!(
                    "validator freshness: cannot re-list the source: {e}"
                ));
            }
        };
    let Some(stamp) = validator.source_srcmd5.as_deref() else {
        return ValidatorFreshness::Ungraded(
            "validator freshness: the graded run carries no source srcmd5, so the graded tree cannot be proven; refusing accept for a human decision"
                .to_string(),
        );
    };
    match source_listing.srcmd5.as_deref() {
        Some(fresh) if fresh.eq_ignore_ascii_case(stamp) => {}
        Some(fresh) => {
            return ValidatorFreshness::Stale(format!(
                "validator freshness: the source moved since the graded run (srcmd5 {stamp} -> {fresh}); refusing accept so the next refresh re-grades it"
            ));
        }
        None => {
            return ValidatorFreshness::Ungraded(
                "validator freshness: the source listing carries no srcmd5, so the graded tree cannot be proven; refusing accept for a human decision"
                    .to_string(),
            );
        }
    }
    // The target re-lists at current: the binding carries no
    // target revision, so a target move is invisible to it. An
    // unchanged, unlinked target needs nothing more; a moved
    // one, or a linked one whose delta srcmd5 cannot prove the
    // expanded tree unchanged, re-runs the registry on the
    // fresh target, and the accept proceeds only on a clean
    // re-run — warnings refuse for the next refresh to
    // re-classify them to a human comment, errors refuse, and
    // a re-run that cannot grade refuses too, never reads as
    // fresh. A clean re-run proves the validators pass on the
    // fresh trees, not that the diff is still the trivial one
    // the graded run accepted on, so the clean arm rechecks
    // the live diff: a diff that moved past trivial refuses
    // for the next refresh to re-grade it. A stable link
    // re-grades on unchanged stamps, so the recheck — not a
    // blanket refusal — is what keeps a stable link from
    // deferring forever.
    let target_listing = if crate::error::auth_rejection_noted() {
        Err(crate::error::auth_guard_error())
    } else {
        let listing = source.list_files(&target_project, &target_package, None);
        if let Err(e) = &listing {
            crate::error::note_geectl_auth_rejection(e);
        }
        listing
    };
    // A graded run with no target stamp is target-independent:
    // either the target was absent at grade time (base `None`)
    // or the source has no spec (the early return grades
    // without a target at all) — so a target still absent now
    // is no change, and the fresh run would grade identically.
    let moved = match (&target_listing, validator.target_srcmd5.as_deref()) {
        (Ok(listing), Some(stamp)) => !listing
            .srcmd5
            .as_deref()
            .is_some_and(|fresh| fresh.eq_ignore_ascii_case(stamp)),
        (Ok(_), None) => true,
        (Err(e), _) if e.kind() == ErrorKind::NotFound => validator.target_srcmd5.is_some(),
        (Err(e), _) => {
            return ValidatorFreshness::Stale(format!(
                "validator freshness: cannot re-list the target: {e}"
            ));
        }
    };
    // A link's delta srcmd5 is stable while the expanded tree
    // moves, so the srcmd5 comparison cannot prove a linked
    // side unchanged — and a new link_error with an unchanged
    // srcmd5 is likewise invisible to it. A linked side forces
    // the in-cycle re-run below instead of the srcmd5-only
    // pass — as a re-run, not Stale, since a stable delta would
    // Stale forever; the re-run grades the expanded tree.
    let source_link = listing_is_link(&source_listing);
    let target_link = matches!(&target_listing, Ok(listing) if listing_is_link(listing));
    if !moved && !source_link && !target_link {
        return ValidatorFreshness::Fresh;
    }
    let mut read_errors = Vec::new();
    let fresh = read_validator_signal(
        source,
        &request,
        &Ok(source_listing),
        &target_listing,
        downgrade_overrides,
        &mut read_errors,
    );
    // The re-run below is forced either by a target move or by a
    // linked side whose delta cannot prove the expanded tree
    // unchanged, so the stale reasons name the cause that forced
    // it instead of saying "the target moved" in both cases.
    let cause = if moved {
        "the target moved"
    } else {
        "a linked side forced a fresh re-run"
    };
    match fresh.status.as_str() {
        "clean" => match source.diff(reference) {
            Ok(text) if parse_diff(&text).trivial_only => ValidatorFreshness::Fresh,
            Ok(_) => ValidatorFreshness::Stale(format!(
                "validator freshness: {cause} and the fresh run is clean, but the live diff is no longer trivial-only; refusing accept so the next refresh re-grades it"
            )),
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                ValidatorFreshness::Stale(format!(
                    "validator freshness: {cause} and the fresh run is clean, but the live diff cannot be re-read: {e}; refusing accept"
                ))
            }
        },
        "warnings" => ValidatorFreshness::Stale(format!(
            "validator freshness: {cause} and the fresh run reports warnings ({}); the next refresh re-classifies them to a human comment instead of auto-accepting",
            fresh.rules.join(", ")
        )),
        "errors" => ValidatorFreshness::Stale(format!(
            "validator freshness: {cause} and the fresh run reports errors ({})",
            fresh.rules.join(", ")
        )),
        _ => ValidatorFreshness::Stale(format!(
            "validator freshness: {cause} and the fresh run cannot grade: {}",
            fresh.reason.as_deref().unwrap_or("no reason recorded")
        )),
    }
}

/// Select the approval authorizing a follow-up write from a fresh
/// read: the freshest non-self approval whose timestamp binds
/// to the running grace. With `fallback`, a stale first approval
/// stands in so the staleness warning below can name it — the
/// first check waits on a stale approval with its reason, while
/// the re-read before the write accepts only a fresh one.
pub fn select_approval_for_write<'a>(
    review: &'a ReviewSignal,
    backend: PullRequestBackend,
    asked: &str,
    author: &str,
    grace_seed: Option<u64>,
    now: u64,
    fallback: bool,
) -> Option<&'a ReviewEntry> {
    let fresh = select_fresh_approval(review, backend, asked, author, grace_seed, now);
    if fallback {
        fresh.or(non_self_approvals(review, backend, asked, author)
            .first()
            .copied())
    } else {
        fresh
    }
}

/// The outcome of a comment run across all instances.
#[derive(Debug, Default)]
pub struct CommentReport {
    pub instances: Vec<CommentInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Comments posted.
    pub posted: usize,
    /// Items whose comment was already recorded for the current
    /// fingerprint: skipped, never double-posted.
    pub skipped_unchanged: usize,
    /// Items whose comment was already on the server: adopted
    /// into the action history, not posted again.
    pub skipped_adopted: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items planned in dry-run; the preview history records them in shadow.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read):
    /// counted, never posted.
    pub skipped: usize,
    /// Items whose post failed.
    pub failed: usize,
    /// Items stopped by the comment cap: skipped with the reason
    /// recorded, counted apart from `skipped` so cap exhaustion
    /// is visible in the totals.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate: skipped
    /// until a run verifies the kind's canary, counted apart
    /// from `skipped` and `cap_stopped` so a canary pause is
    /// never read as cap exhaustion.
    pub canary_stopped: usize,
}

/// The outcome of commenting on one instance on one backend.
#[derive(Debug, Default)]
pub struct CommentInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub posted: usize,
    pub skipped_unchanged: usize,
    pub skipped_adopted: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read):
    /// counted, never posted.
    pub skipped_other: usize,
    pub failed: usize,
    /// Items stopped by the comment cap on this arm: skipped
    /// with the reason recorded, counted apart from
    /// `skipped_other`.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate on this arm:
    /// skipped until a run verifies the kind's canary, counted
    /// apart from `skipped_other` and `cap_stopped`.
    pub canary_stopped: usize,
    /// The comment run itself failed (no records commented on
    /// this arm).
    pub error: Option<String>,
    /// The arm was skipped before any comment ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

review_stage_reports!(
    CommentReport,
    CommentInstanceReport,
    posted,
    skipped_unchanged,
    skipped_adopted,
    skipped_not_refreshed,
    planned,
    failed,
    cap_stopped,
    canary_stopped,
);

/// The outcome of the trivial-fix grace stage (accept
/// stage) over all instances.
#[derive(Debug, Default)]
pub struct AcceptReport {
    pub instances: Vec<AcceptInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Triage comments posted.
    pub posted: usize,
    /// Grace periods started.
    pub graces_started: usize,
    /// Items whose comment was already recorded for the current
    /// fingerprint and whose grace already runs for it: skipped,
    /// never double-posted, never double-started.
    pub skipped_unchanged: usize,
    /// Items whose comment was already on the server: adopted
    /// into the action history, not posted again.
    pub skipped_adopted: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items planned in dry-run; the preview history records them in shadow.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read,
    /// an unresolvable grace tier): counted, never posted.
    pub skipped: usize,
    /// Items whose post failed.
    pub failed: usize,
    /// Items stopped by the comment cap: skipped with the reason
    /// recorded, counted apart from `skipped` so cap exhaustion
    /// is visible in the totals. The accept stage posts a
    /// comment, so its action kind is `Comment`, not `Accept`.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate: skipped
    /// until a run verifies the kind's canary, counted apart
    /// from `skipped` and `cap_stopped` so a canary pause is
    /// never read as cap exhaustion.
    pub canary_stopped: usize,
    /// Items escalated for a human: an ungraded validator run
    /// the freshness guard refuses to accept on.
    pub escalated: usize,
}

/// The outcome of the accept stage on one instance on one backend.
#[derive(Debug, Default)]
pub struct AcceptInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub posted: usize,
    pub graces_started: usize,
    pub skipped_unchanged: usize,
    pub skipped_adopted: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a failed server read,
    /// an unresolvable grace tier): counted, never posted.
    pub skipped_other: usize,
    pub failed: usize,
    /// Items stopped by the comment cap on this arm: skipped
    /// with the reason recorded, counted apart from
    /// `skipped_other`. The accept stage posts a comment, so its
    /// action kind is `Comment`, not `Accept`.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate on this arm:
    /// skipped until a run verifies the kind's canary, counted
    /// apart from `skipped_other` and `cap_stopped`.
    pub canary_stopped: usize,
    pub escalated: usize,
    /// The accept run itself failed (no records acted on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any accept ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

review_stage_reports!(
    AcceptReport,
    AcceptInstanceReport,
    posted,
    graces_started,
    skipped_unchanged,
    skipped_adopted,
    skipped_not_refreshed,
    planned,
    failed,
    cap_stopped,
    canary_stopped,
    escalated,
);

/// The outcome of a follow-up run across all instances.
#[derive(Debug, Default)]
pub struct FollowUpReport {
    pub instances: Vec<FollowUpInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Follow-up writes landed.
    pub followed_up: usize,
    /// Items whose follow-up was already recorded for the current
    /// fingerprint: skipped, never written twice.
    pub skipped_unchanged: usize,
    /// Items whose grace expired but no verifiable approval was
    /// read on the fresh snapshot: skipped, never written without
    /// an approval. The item waits for the next run, when a human
    /// may have approved.
    pub awaiting_approval: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items planned in dry-run; the preview history records them in shadow.
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a fresh diff that is no longer trivial-only, a
    /// failed server read): counted, never written.
    pub skipped: usize,
    /// Items whose write failed.
    pub failed: usize,
    /// Items stopped by the follow-up cap: skipped with the
    /// reason recorded, counted apart from `skipped` so cap
    /// exhaustion is visible in the totals.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate: skipped
    /// until a run verifies the kind's canary, counted apart
    /// from `skipped` and `cap_stopped` so a canary pause is
    /// never read as cap exhaustion.
    pub canary_stopped: usize,
    /// Items escalated for a human: an unreconciled action
    /// intent, or a failed write
    /// (validation: deterministic, needs repair; commit: ambiguous,
    /// may have landed). A failed commit counts in both `failed`
    /// and `escalated`: it failed and a human owns it now.
    pub escalated: usize,
}

/// The outcome of the follow-up stage on one instance on one backend.
#[derive(Debug, Default)]
pub struct FollowUpInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub followed_up: usize,
    pub skipped_unchanged: usize,
    pub awaiting_approval: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a fresh diff that is no longer trivial-only, a
    /// failed server read): counted, never written.
    pub skipped_other: usize,
    pub failed: usize,
    /// Items stopped by the follow-up cap on this arm: skipped
    /// with the reason recorded, counted apart from
    /// `skipped_other`.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate on this arm:
    /// skipped until a run verifies the kind's canary, counted
    /// apart from `skipped_other` and `cap_stopped`.
    pub canary_stopped: usize,
    pub escalated: usize,
    /// The follow-up run itself failed (no records acted on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any follow-up ran (a misconfigured
    /// credential set).
    pub skipped: bool,
}

review_stage_reports!(
    FollowUpReport,
    FollowUpInstanceReport,
    followed_up,
    skipped_unchanged,
    awaiting_approval,
    skipped_not_refreshed,
    planned,
    failed,
    cap_stopped,
    canary_stopped,
    escalated,
);

/// The executor id the review stages lock records under: the
/// assignment lock names the executor holding the item.
pub(crate) const REVIEWER_EXECUTOR: &str = "reviewer";

/// Run one review stage over an already-enumerated scan: install
/// the live arms, verify the kind's canary on every arm, then run
/// the arm driver over the arms. One sequence serves all four
/// stage entry points; only the kind and the arm driver vary,
/// and each stage passes its kind and its arm closure.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_stage<R, S>(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    kind: ReviewActionKind,
    arm: impl Fn(
        &dyn PullRequestSource,
        PullRequestBackend,
        &Instance,
        &Config,
        &[OwnFiling],
        &mut ReviewQueue,
        &DryRun,
    ) -> R,
) -> Result<S, ReviewQueueError>
where
    R: ArmReport,
    S: ArmSummary<R>,
{
    // The canary gate counts only arms this run enumerates: a
    // canary action on a retired arm never verifies and must not
    // pause the kind (see `ActionBudget::set_live_arms`).
    budget.set_live_arms(&scan, queue);
    // Join the per-arm canary verification into one pass before
    // any arm acts: an early arm is never starved
    // by a later holding arm that simply has not run yet.
    verify_canary_on_scan(http, &scan, queue, budget, kind, ruleset, freshness);
    run_arms(http, scan, config, own_filings, queue, dry_run, arm)
}

/// The driver a public stage delegates to: the full scan callback
/// as one named type, so the stage-entry signature stays readable.
pub(crate) type StageScan<S> = fn(
    &Config,
    &[OwnFiling],
    &dyn geectl::http::HttpClient,
    &mut ReviewQueue,
    &DryRun,
    InstanceScan,
    &Ruleset,
    &ActionBudget,
    Option<&str>,
    u64,
) -> Result<S, ReviewQueueError>;

/// Run one public review stage: the stage-entry prelude lives here
/// and nowhere else — the readiness check, the ruleset load, the
/// queue wrap, and the instance enumeration — so the four public
/// stage functions are one-line delegations to their `*_with_scan`
/// driver. A stage that is not ready returns its report's default
/// without touching the server or the store.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_stage_entry<S>(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
    stage: ReviewStage,
    with_scan: StageScan<S>,
) -> Result<S, ReviewQueueError>
where
    S: Default,
{
    if !review_stage_ready(config, stage)? {
        return Ok(S::default());
    }
    let ruleset = Ruleset::load(ruleset_path)?;
    let mut queue = ReviewQueue::new(queue);
    let scan = enumerate_instances()
        .map_err(|e| ReviewQueueError(format!("cannot enumerate geectl instances: {e}")))?;
    with_scan(
        config,
        own_filings,
        http,
        &mut queue,
        dry_run,
        scan,
        &ruleset,
        budget,
        freshness,
        now,
    )
}

/// Post triage comments (comment-only stage): records
/// whose decided action is `comment`, on every scannable
/// instance arm, through geectl's `PullRequestClient::comment`.
/// No review-state changes. The stage must be ready
/// (`review_stage_ready`): off runs nothing, a misordered stage
/// refuses the run. A ruleset that fails to load refuses the run.
/// In dry-run the run posts nothing; planned actions record in
/// the shadow preview. A failure on one arm is recorded on
/// that arm and the run continues with the rest; a failure to
/// enumerate instances or to open/save the queue is returned to
/// the caller.
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn post_comments(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<CommentReport, ReviewQueueError> {
    run_stage_entry(
        config,
        own_filings,
        http,
        queue,
        ruleset_path,
        dry_run,
        budget,
        freshness,
        now,
        ReviewStage::Comment,
        post_comments_with_scan,
    )
}

/// Run the comment stage over an already-enumerated scan, so
/// tests drive the per-arm report construction without touching
/// the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn post_comments_with_scan(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut ReviewQueue,
    dry_run: &DryRun,
    scan: InstanceScan,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<CommentReport, ReviewQueueError> {
    run_stage(
        config,
        own_filings,
        http,
        queue,
        dry_run,
        scan,
        ruleset,
        budget,
        freshness,
        ReviewActionKind::Comment,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            comment_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
            )
        },
    )
}

/// What taking the assignment lock decided: the body ran, or the
/// record was skipped before it could.
pub(crate) enum LockOutcome<R> {
    /// Live mode, and the record is gone from the queue: the body
    /// never ran, nothing is locked.
    Gone,
    /// Taking the lock failed: the body never ran, nothing is
    /// locked. The lock error.
    Failed(String),
    /// The body ran; the lock (when one was taken) is released.
    Ran(R),
}

/// What the locked body tells the arm loop to do next.
#[derive(PartialEq, Eq)]
pub(crate) enum LockFlow {
    /// Move on to the next record.
    Next,
    /// Stop the arm.
    Break,
}

/// Take the assignment lock for one record, run the arm body with
/// it held, and release it once when the body returns — on every
/// exit path, including the body's early returns. The helper owns
/// the single unlock for all four arms, and the body returns
/// `LockFlow` instead of continuing or breaking the loop itself.
/// `take` is false only for the accept arm's already-done or
/// adopted records, where no lock is taken and the grace phase
/// runs without one: the helper then runs the body with nothing
/// to release. In dry-run the lock lands in the shadow preview,
/// so the planned path records the lock and the act there, with
/// no `would: unlock` line; no test
/// asserts on one. `unlock_record` is idempotent, so the single
/// release is safe on paths where the body already released the
/// lock through `escalate`.
pub(crate) fn with_record_lock<R>(
    queue: &mut ReviewQueue,
    instance: &str,
    reference: &str,
    now: u64,
    dry_run: &DryRun,
    take: bool,
    body: impl FnOnce(&mut ReviewQueue) -> R,
) -> LockOutcome<R> {
    let mut locked = false;
    if take {
        match queue.lock_record(instance, reference, REVIEWER_EXECUTOR, now, dry_run) {
            Ok(true) => locked = true,
            Ok(false) => {
                // No lock taken: in live mode the record is gone
                // from the queue, so the body must not run without
                // it; a dry call on a live store records nothing.
                if dry_run.live() {
                    return LockOutcome::Gone;
                }
            }
            Err(e) => return LockOutcome::Failed(e.to_string()),
        }
    }
    let outcome = body(queue);
    if locked {
        queue.unlock_record(instance, reference, dry_run);
    }
    LockOutcome::Ran(outcome)
}

/// Post triage comments for the records on one instance arm whose
/// decided action is `comment`. Each record's verdict is
/// re-derived from its snapshot and the ruleset: a record whose
/// stored verdict no longer matches the re-derived one is stale
/// (the ruleset changed since classification) and is skipped,
/// never acted on. The pull request is re-read right before
/// acting: only an Open request with the exact recorded binding
/// gets a comment, so a head or base change or a close between
/// classify and post produces a stale verdict, never a stale
/// comment. A re-run acts only on change: a comment already
/// recorded for the current fingerprint is skipped, and a comment
/// already on the server is adopted into the action history
/// instead of posted again — but only when it is ours (posted by
/// the acting identity, carrying the `freshcrab triage:` marker,
/// top-level). A failed server read fails closed: the item is
/// skipped, never posted blind. The shared action budget caps
/// the run and paces the posts; repeated failures stop the arm.
/// A snapshot this run did not refresh is stale: the acting stage
/// skips it, like classification does, so a refresh outage for an
/// instance never leaves last run's signals driving an action.
/// The stage dispatches from the actionable list (see
/// `ReviewQueue::actionable_prioritized`): targets run in
/// effective-priority order, and a record still in its self-filed
/// cooldown is never acted on — the cooldown is a timer before
/// the reviewer acts. Records already actioned still re-scan:
/// their skip/adopt accounting is re-verification, not a new
/// action. The stage takes the assignment lock on each record
/// before the server act (`lock_record`, executor `reviewer`)
/// and releases it once the outcome is recorded, mirroring the
/// dispatcher's queue-item locking: a record locked by another
/// executor is skipped, never stolen. Stale record locks are
/// reclaimed once per pipeline run, before the stages
/// (`reclaim_for_cycle`).
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn comment_on(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    queue: &mut ReviewQueue,
    config: &Config,
    now: u64,
    dry_run: &DryRun,
    ruleset: &Ruleset,
    budget: &ActionBudget,
    freshness: Option<&str>,
) -> CommentInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = CommentInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..CommentInstanceReport::default()
    };
    // The forge's login rule for the adoption compare below: a
    // comment author matches the acting login folded per forge.
    let forge = forge_of_backend(backend.as_str());
    let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
    let Some(setup) = ArmSetup::prepare(
        source,
        backend,
        instance,
        queue,
        config,
        now,
        ruleset,
        budget,
        freshness,
        ReviewActionKind::Comment,
        "comment",
        |_| true,
    ) else {
        return report;
    };
    let ArmSetup { targets, acting } = setup;
    for (i, record) in targets.iter().enumerate() {
        if crate::error::auth_rejection_noted() {
            break;
        }
        let pre = match pre_act_check(record, ruleset, "comment", freshness, now, instance_alias) {
            Ok(pre) => pre,
            Err(skip) => {
                skip.count(&mut report.skipped_other, &mut report.skipped_not_refreshed);
                continue;
            }
        };
        let PreAct {
            snapshot,
            reference,
            verdict,
            fingerprint,
        } = pre;
        let Some(ocr) = apply_autonomous_gate(
            queue,
            instance_alias,
            record,
            &snapshot,
            &verdict,
            "comment",
            &fingerprint,
            dry_run,
            None,
        ) else {
            report.skipped_other += 1;
            continue;
        };
        let body = triage_comment_body(&snapshot, &verdict);
        if let Err(e) = check_comment_body(&body).and_then(|()| check_body_size(&body)) {
            eprintln!(
                "warning: refusing to comment on {} on {instance_alias}: {e}",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        if queue.action_recorded(instance_alias, &record.reference, "comment", &fingerprint) {
            report.skipped_unchanged += 1;
            continue;
        }
        let OpenBinding { .. } = match recheck_open_binding(
            source,
            record,
            &reference,
            instance_alias,
            RecheckContext::First,
        ) {
            Ok(open) => open,
            Err(skip) => {
                skip.count(&mut report.skipped_other, &mut report.skipped_not_refreshed);
                continue;
            }
        };
        if let Err(skip) = recheck_action_diffs(
            source,
            &reference,
            &snapshot,
            &record.reference,
            instance_alias,
        ) {
            skip.count(&mut report.skipped_other, &mut report.skipped_not_refreshed);
            continue;
        }
        let server_comments = match source.comments(&reference) {
            Ok(comments) => comments,
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                eprintln!(
                    "warning: cannot list comments on {} on {instance_alias}: {e}; skipping (never post blind)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // Adoption needs more than the body: the comment must be
        // ours — posted by the acting identity, carrying the
        // stable `freshcrab triage:` marker, and top-level (not a
        // diff or threaded reply). A body anyone can predict is
        // not an identity: without the actor, a participant who
        // posts the deterministic body first would suppress ours.
        // An unresolvable acting identity never adopts: the
        // comment is posted instead.
        // Canary: never record an adoption while
        // the kind's canary is pending — an adopted action counts
        // toward the day's total, so recording one while the
        // canary is outstanding would push the count past it and
        // open the gate without any verification. The adoption
        // is deferred to the next run; the record below is
        // skipped by the budget check instead.
        if !budget.canary_pending(ReviewActionKind::Comment, queue)
            && let Some(existing) = {
                let prepared_acting = acting.as_deref().map(|login| forge.normalize_login(login));
                server_comments.iter().find(|c| {
                    comment_is_ours(forge, c, prepared_acting.as_deref(), None, Some(&body))
                })
            }
        {
            queue.record_action(
                instance_alias,
                &record.reference,
                "comment",
                &existing.id.to_string(),
                &fingerprint,
            );
            audit_autonomous_act(
                queue,
                instance_alias,
                record,
                "comment",
                &existing.id.to_string(),
                verdict.rule.as_deref(),
                ocr,
                dry_run,
            );
            report.skipped_adopted += 1;
            continue;
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it posts, and a record
        // locked by another executor is skipped, never stolen
        // (mirroring the dispatcher's queue-item lock). The
        // adoption check above needed no lock: it only records
        // what the server already shows.
        let flow = match with_record_lock(
            &mut *queue,
            instance_alias,
            &record.reference,
            now,
            dry_run,
            true,
            |queue| {
                if let Some(hit) = budget.gate(ReviewActionKind::Comment, queue) {
                    match hit {
                        GateHit::Cap(reason) => {
                            eprintln!(
                                "warning: {reason}; skipping comment on {} on {instance_alias}",
                                record.reference
                            );
                            report.cap_stopped += 1;
                        }
                        GateHit::CanaryPending => {
                            // Canary: the kind pauses until the
                            // run verifies the canary — skip without acting,
                            // counted as canary-stopped, apart from skipped and
                            // cap-stopped: no cap binds here, the pause is the
                            // verification gate.
                            eprintln!(
                                "warning: comment canary pending verification; skipping comment on {} on {instance_alias}",
                                record.reference
                            );
                            report.canary_stopped += 1;
                        }
                    }
                    return LockFlow::Next;
                }
                if !dry_run.allow(&format!(
                    "comment on {} on {instance_alias}",
                    record.reference
                )) {
                    budget.spend(ReviewActionKind::Comment);
                    report.planned += 1;
                    queue.record_planned_action(
                        instance_alias,
                        &record.reference,
                        "comment",
                        &format!("dry-run:{}", record.reference),
                        &fingerprint,
                        dry_run,
                    );
                    audit_autonomous_act(
                        queue,
                        instance_alias,
                        record,
                        "comment",
                        &format!("dry-run:{}", record.reference),
                        verdict.rule.as_deref(),
                        ocr,
                        dry_run,
                    );
                    return LockFlow::Next;
                }
                budget.pace();
                let mut stop_arm = false;
                match source.comment(&reference, &body, &geectl_dry) {
                    Ok(Some(comment)) => {
                        queue.record_action(
                            instance_alias,
                            &record.reference,
                            "comment",
                            &comment.id.to_string(),
                            &fingerprint,
                        );
                        audit_autonomous_act(
                            queue,
                            instance_alias,
                            record,
                            "comment",
                            &comment.id.to_string(),
                            verdict.rule.as_deref(),
                            ocr,
                            dry_run,
                        );
                        budget.spend(ReviewActionKind::Comment);
                        report.posted += 1;
                    }
                    Ok(None) => {
                        eprintln!(
                            "warning: comment on {} on {instance_alias} returned no comment in live mode; skipping",
                            record.reference
                        );
                        report.failed += 1;
                        if budget.note_failed() {
                            report.skipped_other += targets.len() - i - 1;
                            stop_arm = true;
                        }
                    }
                    Err(e) => {
                        crate::error::note_geectl_auth_rejection(&e);
                        eprintln!(
                            "warning: cannot comment on {} on {instance_alias}: {e}",
                            record.reference
                        );
                        report.failed += 1;
                        if budget.note_failed() {
                            report.skipped_other += targets.len() - i - 1;
                            stop_arm = true;
                        }
                    }
                }
                if stop_arm {
                    return LockFlow::Break;
                }
                LockFlow::Next
            },
        ) {
            LockOutcome::Gone => {
                eprintln!(
                    "warning: record {} on {instance_alias} is gone from the queue; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
            LockOutcome::Failed(e) => {
                eprintln!(
                    "warning: cannot lock {} on {instance_alias}: {e}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
            LockOutcome::Ran(flow) => flow,
        };
        if let LockFlow::Break = flow {
            break;
        }
    }
    report
}
