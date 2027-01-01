use super::*;

/// The binding of a freshly read pull request: the
/// source and target repositories and their commits — the OBS
/// source revision when the action pins one, the PR head and
/// base on Gitea. Compared with the record's stored binding
/// right before acting.
pub(crate) fn binding_of(pr: &PullRequest) -> ReviewBinding {
    ReviewBinding {
        source_repository: pr.source.repository.clone(),
        source_commit: pr.source.commit.clone(),
        target_repository: pr.target.repository.clone(),
        target_commit: pr.target.commit.clone(),
    }
}

/// Whether the stored binding still matches the fresh
/// request: the unified view carries only the first action's
/// endpoints, so a record bound to a later watched action
/// never matches `binding_of` alone. A multi-action OBS
/// request whose first action does not match is re-read raw
/// and matches when any action's endpoints match the stored
/// binding (missing pins merged, as `binding_of` compares).
/// An unreadable raw request matches nothing: fail closed,
/// never act unverified. Every pre-act, reconcile, canary,
/// and follow-up binding check reads through here.
pub(crate) fn binding_matches_fresh(
    source: &dyn PullRequestSource,
    fresh: &PullRequest,
    stored: &ReviewBinding,
) -> bool {
    if binding_of(fresh).matches_after_pin_merge(stored) {
        return true;
    }
    if fresh.action_count <= 1 {
        return false;
    }
    let PullRequestRef::Obs(id) = fresh.reference else {
        return false;
    };
    let request = match source.obs_request(id) {
        Ok(request) if request.id == id => request,
        Ok(_) => return false,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            return false;
        }
    };
    request
        .actions
        .iter()
        .filter_map(obs_action_discovery_endpoints)
        .any(|(source_repository, source_commit, target_repository)| {
            ReviewBinding {
                source_repository,
                source_commit,
                target_repository,
                target_commit: None,
            }
            .matches_after_pin_merge(stored)
        })
}

/// The one landing proof for a follow-up write, shared by the
/// canary leg, the reconcile pass, and the arm's pre-write guard:
/// whether the trivial fix the grace was seeded for reached the
/// target. All three read the same table: deciding it three ways
/// — the canary skipping the binding check once the request left
/// Open, the reconcile pass requiring the binding even when
/// merged, the arm guard reading only the diff shape — would let
/// one record read "canary verified, kind unblocked" and
/// "landing unproven, parked" at once. The table below is the
/// single decision; the canary's withdrawn/superseded
/// history-only verify is a separate, named rule (the lifecycle
/// is over, so the kind must proceed), not a second landing
/// proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LandedProof {
    /// The fix content reached the target: the request is open
    /// or merged, the recorded binding still matches, and the
    /// diff is empty after a full inspection.
    Landed,
    /// The fix is provably still in the source: the request is
    /// open or merged, the recorded binding still matches, and
    /// the diff still carries only the trivial fix.
    NotLanded,
    /// Neither proof holds: the request left the open lifecycle,
    /// the binding moved, the diff is non-trivial, or the diff
    /// was not fully inspected.
    Inconclusive,
}

/// Decide the follow-up landing proof once, from the request
/// state, whether the recorded binding still matches, and the
/// parsed diff. `trivial_only` already implies a fully-inspected,
/// non-empty, changelog-only diff (see `parse_diff`), so the
/// not-landed leg needs no separate inspection check; the empty
/// leg does, because an empty file list proves nothing when the
/// parse itself is incomplete.
pub(crate) fn follow_up_landed(
    status: PullRequestStatus,
    binding_matches: bool,
    diff: &DiffSignal,
) -> LandedProof {
    if !matches!(status, PullRequestStatus::Open | PullRequestStatus::Merged) {
        return LandedProof::Inconclusive;
    }
    if !binding_matches {
        return LandedProof::Inconclusive;
    }
    if diff.files.is_empty() {
        if diff.truncated || diff.tarball_changed || diff.reason.is_some() {
            return LandedProof::Inconclusive;
        }
        return LandedProof::Landed;
    }
    if diff.trivial_only {
        return LandedProof::NotLanded;
    }
    LandedProof::Inconclusive
}

/// The outcome of a request-changes run across all instances.
#[derive(Debug, Default)]
pub struct RequestChangesReport {
    pub instances: Vec<RequestChangesInstanceReport>,
    pub unscannable: Vec<(String, String)>,
    /// Changes requested.
    pub requested: usize,
    /// Items whose request-changes was already recorded for the
    /// current fingerprint: skipped, never re-requested.
    pub skipped_unchanged: usize,
    /// Items whose review state is already changes-requested on
    /// the server: skipped, never re-requested.
    pub skipped_already_requested: usize,
    /// Items whose snapshot this run did not refresh: skipped,
    /// never acted on a stale snapshot.
    pub skipped_not_refreshed: usize,
    /// Items planned in dry-run; the preview history records them in shadow.
    pub planned: usize,
    /// Items prepared for a human under audit trust; nothing posted.
    pub prepared: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a binding mismatch, a
    /// failed server read): counted, never acted on.
    pub skipped: usize,
    /// Items whose request failed.
    pub failed: usize,
    /// Items stopped by the request-changes cap: skipped with
    /// the reason recorded, counted apart from `skipped` so cap
    /// exhaustion is visible in the totals.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate: skipped
    /// until a run verifies the kind's canary, counted apart
    /// from `skipped` and `cap_stopped` so a canary pause is
    /// never read as cap exhaustion.
    pub canary_stopped: usize,
    /// Items escalated for a human: human trust, or a stale
    /// approved preparation that cleared and escalated.
    pub escalated: usize,
    /// Items whose dismissed preparation suppressed the act:
    /// nothing prepared, nothing escalated.
    pub suppressed: usize,
}

/// The outcome of requesting changes on one instance on one
/// backend.
#[derive(Debug, Default)]
pub struct RequestChangesInstanceReport {
    pub alias: String,
    pub url: String,
    pub backend: String,
    pub requested: usize,
    pub skipped_unchanged: usize,
    pub skipped_already_requested: usize,
    pub skipped_not_refreshed: usize,
    pub planned: usize,
    /// Items prepared for a human under audit trust; nothing posted.
    pub prepared: usize,
    /// Items skipped for another reason (not actionable, a stale
    /// verdict, a body the guard refused, a binding mismatch, a
    /// failed server read): counted, never acted on.
    pub skipped_other: usize,
    pub failed: usize,
    /// Items stopped by the request-changes cap on this arm:
    /// skipped with the reason recorded, counted apart from
    /// `skipped_other`.
    pub cap_stopped: usize,
    /// Items paused at the canary verification gate on this arm:
    /// skipped until a run verifies the kind's canary, counted
    /// apart from `skipped_other` and `cap_stopped`.
    pub canary_stopped: usize,
    pub escalated: usize,
    /// Items whose dismissed preparation suppressed the act:
    /// nothing prepared, nothing escalated.
    pub suppressed: usize,
    /// The request-changes run itself failed (no records acted
    /// on this arm).
    pub error: Option<String>,
    /// The arm was skipped before any request ran (a
    /// misconfigured credential set).
    pub skipped: bool,
}

review_stage_reports!(
    RequestChangesReport,
    RequestChangesInstanceReport,
    requested,
    skipped_unchanged,
    skipped_already_requested,
    skipped_not_refreshed,
    planned,
    prepared,
    failed,
    cap_stopped,
    canary_stopped,
    escalated,
    suppressed,
);

/// Request changes: records whose decided
/// action is `request-changes`, on every scannable instance arm,
/// through geectl's `PullRequestClient::request_changes`. A
/// review-level act only: it never declines the request itself.
/// The stage must be ready (`review_stage_ready`): off runs
/// nothing, a misordered stage refuses the run. A ruleset that
/// fails to load refuses the run. In dry-run the run requests
/// nothing; planned actions record in the shadow preview.
/// A failure on one arm is recorded on that arm and the run
/// continues with the rest; a failure to enumerate instances or
/// to open/save the queue is returned to the caller.
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn request_changes(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<RequestChangesReport, ReviewQueueError> {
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
        ReviewStage::RequestChanges,
        request_changes_with_scan,
    )
}

/// Run the request-changes stage over an already-enumerated
/// scan, so tests drive the per-arm report construction without
/// touching the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget pushes this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request_changes_with_scan(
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
) -> Result<RequestChangesReport, ReviewQueueError> {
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
        ReviewActionKind::RequestChanges,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            request_changes_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
            )
        },
    )
}

/// Request changes on records on one instance arm decided
/// `request-changes`. Stale verdicts (stored vs re-derived) skip.
/// Binding re-checks on a fresh re-read; mismatch, missing
/// binding, failed read or no-longer-open fails closed. Changes
/// already requested skip, adopting ours (acting identity, pinned
/// head, this body) into history. Authority is verified: an
/// outstanding asked review, direct or via proven team/group
/// membership; failed membership read fails closed. A recorded
/// fingerprint skips. Gitea pins the fresh head, OBS passes no
/// pin. After posting, the review verifies on the pinned head:
/// definite mismatch escalates, failed re-read records nothing.
/// Shared budget caps and paces; repeated failures stop the arm.
/// Unrefreshed snapshots skip; dispatch is priority-ordered,
/// cooldown records never act, records lock before acting and
/// another executor's lock skips.
// The arm drivers take their inputs flat; the budget and the
// freshness token push this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn request_changes_on(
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
) -> RequestChangesInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = RequestChangesInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..RequestChangesInstanceReport::default()
    };
    // The team memberships, read once per team per run and shared
    // by every authority check in the run.
    let teams = TeamMembershipCache::new();
    // The group memberships, read once per group per run and shared
    // by every authority check in the run, like the team cache.
    let groups = GroupMembershipCache::new();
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
        ReviewActionKind::RequestChanges,
        "request-changes",
        |_| true,
    ) else {
        return report;
    };
    let ArmSetup { targets, acting } = setup;
    for (i, record) in targets.iter().enumerate() {
        if crate::error::auth_rejection_noted() {
            break;
        }
        let pre = match pre_act_check(
            record,
            ruleset,
            "request-changes",
            freshness,
            now,
            instance_alias,
        ) {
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
            "request-changes",
            &fingerprint,
            dry_run,
            None,
        ) else {
            report.skipped_other += 1;
            continue;
        };
        let approved = match approved_prepared(
            queue,
            instance_alias,
            record,
            "request-changes",
            &fingerprint,
            &fingerprint,
            ocr,
            dry_run,
        ) {
            ApprovedPrepared::Standing(approved) => approved,
            ApprovedPrepared::Escalated => {
                report.escalated += 1;
                continue;
            }
        };
        let body = approved
            .as_ref()
            .map(|prepared| prepared.body.clone())
            .unwrap_or_else(|| triage_comment_body(&snapshot, &verdict));
        if let Err(e) = check_comment_body(&body).and_then(|()| check_body_size(&body)) {
            eprintln!(
                "warning: refusing to request changes on {} on {instance_alias}: {e}",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        if queue.action_recorded(
            instance_alias,
            &record.reference,
            "request-changes",
            &fingerprint,
        ) {
            report.skipped_unchanged += 1;
            continue;
        }
        let OpenBinding {
            binding: stored_binding,
            fresh,
        } = match recheck_open_binding(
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
        // The head the review would pin to: the Gitea head, or
        // the OBS binding's source revision (None when the
        // request carries no pinned rev).
        let expected_head: Option<&str> = match backend {
            PullRequestBackend::Obs => stored_binding.source_commit.as_deref(),
            PullRequestBackend::Gitea => fresh.source.commit.as_deref(),
        };
        // The raw state, not the head-aware signal: whether a
        // changes-requested review is on the server at all is
        // what decides the skip, and the adopt below matches on
        // (reviewer, state, body, head) through `review_is_ours`,
        // whose head check is vacuous by construction — on Gitea
        // the expected head IS the fresh head, on OBS the
        // binding-equality check above already implies it —
        // because no commit is carried on a review. The head-aware
        // signal would read `stale` on a floating OBS request and
        // skip the adopt, posting a duplicate review.
        let fresh_review = review_state_raw(&fresh);
        if fresh_review.state == "changes_requested" {
            // Already requested on the server. Adopt it when it
            // is ours — the acting identity, with this body —
            // so a post whose local record was lost (a crash
            // between the post and the save) is recovered
            // instead of re-requested. Anyone else's
            // changes-requested review is just skipped, never
            // adopted. The durable id records the head the review
            // was read at.
            let adopted = match &acting {
                Some(login) => {
                    let reviewer = asked_reviewer_for(backend, login);
                    fresh.reviews.iter().any(|r| {
                        review_is_ours(
                            r,
                            &reviewer,
                            expected_head,
                            fresh.source.commit.as_deref(),
                            fresh.status == PullRequestStatus::Open,
                            Some(&body),
                        )
                    })
                }
                None => false,
            };
            // Canary: never record an adoption
            // while the kind's canary is pending — an adopted
            // action counts toward the day's total, so recording
            // one while the canary is outstanding would push the
            // count past it and open the gate without any
            // verification. The record is skipped either way
            // (already requested on the server); only the
            // recording is deferred to the next run.
            // The effective review trust binds once for
            // this target: the record branch and the
            // prepare/escalate branch below are one
            // decision, so a reload tightening agent to
            // audit/human between two re-reads must not
            // record the adoption and then also prepare
            // or escalate the action just recorded.
            let review_trust = queue.trust().review.safer(config.trust.review);
            if adopted
                && adoption_may_record(review_trust, approved.is_some())
                && !budget.canary_pending(ReviewActionKind::RequestChanges, queue)
            {
                let reviewer = asked_reviewer_for(backend, acting.as_deref().unwrap_or_default());
                queue.record_action(
                    instance_alias,
                    &record.reference,
                    "request-changes",
                    &review_action_id(&reviewer, expected_head),
                    &fingerprint,
                );
                audit_autonomous_act(
                    queue,
                    instance_alias,
                    record,
                    "request-changes",
                    &review_action_id(&reviewer, expected_head),
                    verdict.rule.as_deref(),
                    ocr,
                    dry_run,
                );
                finish_prepared_after_act(
                    queue,
                    instance_alias,
                    record,
                    "request-changes",
                    &fingerprint,
                    approved.is_some(),
                    review_trust,
                );
            }
            if adopted && !adoption_may_record(review_trust, approved.is_some()) {
                // Already requested on the server, but audit
                // or human trust records no adoption without
                // the click: prepare (or escalate) the exact
                // act; approval lets the next run adopt it.
                match trust_checkpoint(
                    queue,
                    instance_alias,
                    record,
                    "request-changes",
                    &body,
                    &fingerprint,
                    &fingerprint,
                    prepared_evidence(
                        record,
                        &snapshot,
                        &verdict,
                        ocr,
                        &format!(
                            "already requested on the server; acting identity {}",
                            acting.as_deref().unwrap_or("unresolved")
                        ),
                        &budget_evidence(budget, ReviewActionKind::RequestChanges, config, queue),
                    ),
                    None,
                    None,
                    false,
                    review_trust,
                    ocr,
                    dry_run,
                ) {
                    TrustCheckpoint::Prepared => report.prepared += 1,
                    TrustCheckpoint::Escalated => report.escalated += 1,
                    TrustCheckpoint::Suppressed => report.suppressed += 1,
                    TrustCheckpoint::Act => {}
                }
                continue;
            }
            report.skipped_already_requested += 1;
            continue;
        }
        // Authority: only act when a review is outstanding for
        // the acting identity. The token owner can act without
        // one; the aggregate state does not prove assignment.
        // A team or group ask authorizes only when a membership
        // read proves the acting identity holds it; a failed
        // read fails closed and the record is skipped.
        let Some(login) = &acting else {
            eprintln!(
                "warning: cannot resolve the acting identity for {} on {instance_alias}; skipping (authority unverifiable)",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        };
        match holds_asked_review(source, backend, login, &teams, &groups, &fresh) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "warning: no review is asked of the acting identity for {} on {instance_alias}; skipping (no authority to request changes)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                eprintln!(
                    "warning: cannot prove a team or group ask for the acting identity for {} on {instance_alias}: {e}; skipping (authority unverifiable)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it requests changes, and
        // a record locked by another executor is skipped, never
        // stolen (mirroring the dispatcher's queue-item lock). The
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
                if let Some(hit) = budget.gate(ReviewActionKind::RequestChanges, queue) {
                    match hit {
                        GateHit::Cap(reason) => {
                            eprintln!(
                                "warning: {reason}; skipping request-changes on {} on {instance_alias}",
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
                                "warning: request-changes canary pending verification; skipping request-changes on {} on {instance_alias}",
                                record.reference
                            );
                            report.canary_stopped += 1;
                        }
                    }
                    return LockFlow::Next;
                }
                match trust_checkpoint(
                    queue,
                    instance_alias,
                    record,
                    "request-changes",
                    &body,
                    &fingerprint,
                    &fingerprint,
                    prepared_evidence(
                        record,
                        &snapshot,
                        &verdict,
                        ocr,
                        &format!(
                            "asked review held by {}",
                            acting.as_deref().unwrap_or("unresolved")
                        ),
                        &budget_evidence(budget, ReviewActionKind::RequestChanges, config, queue),
                    ),
                    None,
                    None,
                    approved.is_some(),
                    queue.trust().review.safer(config.trust.review),
                    ocr,
                    dry_run,
                ) {
                    TrustCheckpoint::Act => {}
                    TrustCheckpoint::Prepared => {
                        report.prepared += 1;
                        return LockFlow::Next;
                    }
                    TrustCheckpoint::Escalated => {
                        report.escalated += 1;
                        return LockFlow::Next;
                    }
                    TrustCheckpoint::Suppressed => {
                        report.suppressed += 1;
                        return LockFlow::Next;
                    }
                }
                if !dry_run.allow(&format!(
                    "request changes on {} on {instance_alias}",
                    record.reference
                )) {
                    budget.spend(ReviewActionKind::RequestChanges);
                    report.planned += 1;
                    queue.record_planned_action(
                        instance_alias,
                        &record.reference,
                        "request-changes",
                        &format!("dry-run:{}", record.reference),
                        &fingerprint,
                        dry_run,
                    );
                    audit_autonomous_act(
                        queue,
                        instance_alias,
                        record,
                        "request-changes",
                        &format!("dry-run:{}", record.reference),
                        verdict.rule.as_deref(),
                        ocr,
                        dry_run,
                    );
                    finish_prepared_after_act(
                        queue,
                        instance_alias,
                        record,
                        "request-changes",
                        &fingerprint,
                        approved.is_some(),
                        queue.trust().review.safer(config.trust.review),
                    );
                    return LockFlow::Next;
                }
                // On Gitea the review is pinned to the fresh head commit
                // (geectl re-checks the head itself); on OBS no pin is
                // passed — geectl refuses one.
                let commit = match backend {
                    PullRequestBackend::Obs => None,
                    PullRequestBackend::Gitea => fresh.source.commit.as_deref(),
                };
                budget.pace();
                let mut stop_arm = false;
                match source.request_changes(&reference, Some(&body), commit, &geectl_dry) {
                    Ok(Some(opinion)) => {
                        // Post-read verification: the pin is
                        // best-effort — a push landing between the
                        // re-read and the post attaches the review to
                        // the old head. Re-read and verify the review is
                        // visible, on the pinned head, by the acting
                        // identity, with this body. A failed re-read is
                        // not a mismatch: the action is not recorded and
                        // the next run recovers it through the
                        // already-requested adoption above. A definite
                        // mismatch escalates the record for a human.
                        match source.show(&reference) {
                            Ok(post) => {
                                let review_visible = post.reviews.iter().any(|r| {
                                    review_is_ours(
                                        r,
                                        &opinion.reviewer,
                                        expected_head,
                                        post.source.commit.as_deref(),
                                        post.status == PullRequestStatus::Open,
                                        Some(&body),
                                    )
                                });
                                if post.status == PullRequestStatus::Open && review_visible {
                                    queue.record_action(
                                        instance_alias,
                                        &record.reference,
                                        "request-changes",
                                        &review_action_id(&opinion.reviewer, expected_head),
                                        &fingerprint,
                                    );
                                    audit_autonomous_act(
                                        queue,
                                        instance_alias,
                                        record,
                                        "request-changes",
                                        &review_action_id(&opinion.reviewer, expected_head),
                                        verdict.rule.as_deref(),
                                        ocr,
                                        dry_run,
                                    );
                                    finish_prepared_after_act(
                                        queue,
                                        instance_alias,
                                        record,
                                        "request-changes",
                                        &fingerprint,
                                        approved.is_some(),
                                        queue.trust().review.safer(config.trust.review),
                                    );
                                    budget.spend(ReviewActionKind::RequestChanges);
                                    report.requested += 1;
                                } else {
                                    eprintln!(
                                        "warning: request-changes posted for {} on {instance_alias} but the post-read does not show it on the pinned head; escalating",
                                        record.reference
                                    );
                                    queue.escalate(
                                instance_alias,
                                &record.reference,
                                "Request-changes was posted but the post-read does not show it on the pinned head.",
                                Some(
                                    "Did the request-changes review land on the right commit?",
                                ),
                                &fingerprint,
                            );
                                    report.failed += 1;
                                    if budget.note_failed() {
                                        report.skipped_other += targets.len() - i - 1;
                                        stop_arm = true;
                                    }
                                }
                            }
                            Err(e) => {
                                crate::error::note_geectl_auth_rejection(&e);
                                eprintln!(
                                    "warning: cannot re-read {} on {instance_alias} after requesting changes ({e}); not recording the action",
                                    record.reference
                                );
                                report.failed += 1;
                                if budget.note_failed() {
                                    report.skipped_other += targets.len() - i - 1;
                                    stop_arm = true;
                                }
                            }
                        }
                    }
                    Ok(None) => {
                        eprintln!(
                            "warning: request changes on {} on {instance_alias} returned no review in live mode; skipping",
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
                            "warning: cannot request changes on {} on {instance_alias}: {e}",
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

/// Start trivial-fix grace periods (accept stage):
/// records whose decided action is `accept-trivial`. For each,
/// the stage posts the triage comment — with the grace period
/// the owner gets — and records the grace on the record: the
/// tier resolved from the authority indexes
/// (`maintainers(project, package)` and
/// `project_maintainers(project)`), the deadline `now` plus
/// the tier's days. The tier is a read, not a guess: an
/// expanded package login missing from the expanded project
/// logins is the package tier (7 days); every expanded package
/// login also an expanded project login, with non-empty
/// expanded project logins, is the project tier (3 days);
/// empty expanded login lists are the factory tier (1 day); a
/// failed maintainer read fails closed and the item is skipped,
/// retried next run. On Gitea the tier resolves from the target
/// repo's `_maintainership.json` instead (see
/// `resolve_grace_tier_gitea`). A
/// re-run acts only on change: a comment already recorded for
/// the current fingerprint skips, and a comment already on the
/// server is adopted — but a grace already running for the same
/// content fingerprint is never restarted, and a content move
/// starts a fresh grace. The stage takes the assignment lock on
/// each record before the server act and releases it once the
/// outcome is recorded. The shared action budget caps the run
/// and paces the posts; repeated failures stop the arm. A
/// snapshot this run did not refresh is stale: the acting stage
/// skips it, like classification does.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn act_accept_trivial(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<AcceptReport, ReviewQueueError> {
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
        ReviewStage::Accept,
        act_accept_trivial_with_scan,
    )
}

/// Run the accept stage over an already-enumerated scan, so
/// tests drive the per-arm report construction without touching
/// the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn act_accept_trivial_with_scan(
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
) -> Result<AcceptReport, ReviewQueueError> {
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
        ReviewActionKind::Accept,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            accept_trivial_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
            )
        },
    )
}

/// True when the package tier the drop reading gives could
/// shorten under another reading of the colliding entries, so
/// the tier is unprovable and the caller must fail closed.
///
/// The expansion drops a colliding entry it cannot prove
/// (neither whois email nor realname). Dropping it from the
/// package list can only shorten the grace; dropping it from
/// the project list can lengthen it — the drop reading says
/// package while the person reading says project. The tier
/// could shorten when a reading puts every package login in
/// the project list: a proven package person, or a name
/// outside the directory, must be covered by the project
/// logins or a colliding project name; a package group entry
/// must be coverable by its name (read as the person) or its
/// members (read as the group). The cover takes every
/// colliding project name at once, which over-approximates
/// what one reading can hold, so the check errs toward
/// UNKNOWN — but it never misses a shortening reading: every
/// login a shortening reading holds is in the cover.
pub(crate) fn grace_tier_unprovable(
    maintainers: &[NamedRole],
    project_maintainers: &[NamedRole],
    groups: &BTreeSet<String>,
    members_by_group: &BTreeMap<String, Vec<String>>,
    project_logins: &BTreeSet<String>,
) -> bool {
    // A login the tier could still hold under another reading:
    // the project logins plus the names of the colliding
    // project entries (each could be the person of that name).
    let mut cover: BTreeSet<&str> = project_logins.iter().map(String::as_str).collect();
    for role in project_maintainers {
        if groups.contains(&role.name) && role.email.is_none() && role.realname.is_none() {
            cover.insert(role.name.as_str());
        }
    }
    for role in maintainers {
        if role.email.is_some() || role.realname.is_some() || !groups.contains(&role.name) {
            // Certainly a package login: a proven person, or a
            // name outside the directory (a person by
            // elimination).
            if !cover.contains(role.name.as_str()) {
                return false;
            }
        } else {
            // A colliding group entry: read as the person it
            // could be, or as the group it could be.
            let by_name = cover.contains(role.name.as_str());
            let by_members = members_by_group
                .get(&role.name)
                .map(|members| members.iter().all(|member| cover.contains(member.as_str())))
                .unwrap_or(false);
            if !by_name && !by_members {
                return false;
            }
        }
    }
    true
}

/// The arm's shared group reads: the group list plus each
/// group's members, each read at most once per arm and shared
/// by every grace-tier resolution on it, instead of re-read
/// per record. The group list is read on first need; a group's
/// members are read on first need for that group — a record
/// whose lists name no group never pays for a member read, and
/// a group in both lists, or named by two records, reads once.
/// A failed read is cached as the raw error, so a later
/// resolution naming the same group fails the same way without
/// a second read — and the caller still names the side whose
/// pass attempted the read then. The group-list
/// failure reads the same reason every time, like
/// `GroupDirectory` (which the signal path keeps using).
pub(crate) struct GroupMemberships<'a> {
    pub(crate) source: &'a dyn PullRequestSource,
    pub(crate) groups: Option<Result<BTreeSet<String>, String>>,
    pub(crate) members: BTreeMap<String, Result<Vec<String>, String>>,
}

/// The group reads one tier resolution needs: the group set
/// plus each named group's members.
pub(crate) type GroupReads = (BTreeSet<String>, BTreeMap<String, Vec<String>>);

impl<'a> GroupMemberships<'a> {
    pub(crate) fn new(source: &'a dyn PullRequestSource) -> Self {
        GroupMemberships {
            source,
            groups: None,
            members: BTreeMap::new(),
        }
    }

    /// The group list, read on first need and reused. The error
    /// text is the per-item reason, formatted once here.
    pub(crate) fn groups(&mut self) -> &Result<BTreeSet<String>, String> {
        self.groups.get_or_insert_with(|| {
            self.source
                .group_list()
                .map(|names| names.into_iter().collect())
                .map_err(|error| {
                    crate::error::note_geectl_auth_rejection(&error);
                    format!("group list read failed: {error}")
                })
        })
    }

    /// A group's members, read on first need for that group and
    /// reused. The error is the raw read error: the caller names
    /// the side that attempted the read.
    pub(crate) fn members(&mut self, group: &str) -> &Result<Vec<String>, String> {
        self.members.entry(group.to_string()).or_insert_with(|| {
            self.source.group_members(group).map_err(|error| {
                crate::error::note_geectl_auth_rejection(&error);
                error.to_string()
            })
        })
    }

    /// The group reads one tier resolution needs: the group list
    /// plus the members of every group the two role lists name,
    /// as owned copies of the cached reads — the set is names
    /// only, and the copy is what lets the member reads share
    /// the same struct. The error names the side whose pass
    /// attempted the read and the group: the side
    /// is the pass, not which list owns the group — a group in
    /// both lists is read on the package pass, so a package-side
    /// failure can be a shared group.
    pub(crate) fn reads_for(
        &mut self,
        maintainers: &[NamedRole],
        project_maintainers: &[NamedRole],
    ) -> Result<GroupReads, String> {
        let groups = match self.groups() {
            Ok(groups) => groups.clone(),
            Err(reason) => return Err(reason.clone()),
        };
        let mut members_by_group: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (side, roles) in [("package", maintainers), ("project", project_maintainers)] {
            for role in roles.iter() {
                if crate::error::auth_rejection_noted() {
                    return Err(format!(
                        "{side} maintainer group expansion failed for group {}: {}",
                        role.name,
                        crate::error::auth_guard_error()
                    ));
                }
                if groups.contains(&role.name) && !members_by_group.contains_key(&role.name) {
                    match self.members(&role.name) {
                        Ok(members) => {
                            members_by_group.insert(role.name.clone(), members.clone());
                        }
                        Err(error) => {
                            return Err(format!(
                                "{side} maintainer group expansion failed for group {}: {error}",
                                role.name
                            ));
                        }
                    }
                }
            }
        }
        Ok((groups, members_by_group))
    }
}

/// Resolve the trivial-fix grace tier for a snapshot from the
/// authority indexes: the maintainers of the target package and
/// of the target project. Returns the tier and its days from
/// the record's `GracePeriods` (package 7, project 3, factory
/// 1): the package tier when the package list holds a login the
/// project list does not (a package-only maintainer); the
/// project tier when every package login is also a project login
/// and the expanded project list is non-empty; the factory tier
/// when both lists are empty (a project held only by groups
/// expanding to no members is factory, not project). Both lists flatten persons and groups
/// into one name list, so each expands through the arm's shared
/// group reads to member logins before the comparison: a group id
/// never counts as a login, and a package maintainer reached
/// only through a project group still counts as a project
/// maintainer. The expansion drops a colliding entry it cannot
/// prove (neither whois email nor realname), so a package tier
/// the drop reading gives is only kept when no reading of the
/// colliding entries could shorten it: otherwise
/// the tier is unprovable and the read fails closed. The package read is a union of the
/// package and project entries, so a non-empty package list
/// alone never proves a package maintainer — the project read
/// decides that. The days live in one place — the record's
/// grace periods — never in stage constants. The error names
/// why the tier could not be resolved: a target that does not
/// split into project/package, or a failed maintainer or group
/// read (naming the package or project side), or an
/// unprovable tier. All fail closed in the caller.
pub(crate) fn resolve_grace_tier(
    forge: ForgeKind,
    source: &dyn PullRequestSource,
    snapshot: &SignalSnapshot,
    grace_periods: &GracePeriods,
    memberships: &mut GroupMemberships<'_>,
) -> Result<(&'static str, u64), String> {
    let Some((project, package)) = split_repository(forge, &snapshot.target_repository) else {
        return Err(format!(
            "target repository {:?} does not split into project/package",
            snapshot.target_repository
        ));
    };
    let maintainers = match source.maintainers(project, package) {
        Ok(maintainers) => maintainers,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            return Err(format!("maintainer read failed: {e}"));
        }
    };
    if crate::error::auth_rejection_noted() {
        return Err(format!(
            "project maintainer read failed: {}",
            crate::error::auth_guard_error()
        ));
    }
    let project_maintainers = match source.project_maintainers(project) {
        Ok(project_maintainers) => project_maintainers,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            return Err(format!("project maintainer read failed: {e}"));
        }
    };
    // Both lists empty is the factory tier regardless of the
    // group directory: no expansion can add a login, so the group
    // read is skipped — a group-directory outage must not stall a
    // grace the tier resolves without it.
    if maintainers.is_empty() && project_maintainers.is_empty() {
        return Ok(("factory", grace_periods.factory_maintainer_days));
    }
    // Both lists flatten persons and groups into one name
    // list, so the comparison runs over expanded member logins:
    // a group id never matches a person login. The expansion
    // drops a colliding entry it cannot prove (neither whois
    // email nor realname), and dropping it from the project
    // list can lengthen the grace — so a package tier the drop
    // reading gives is only kept when no reading of the
    // colliding entries could shorten it (see below).
    // The group reads are shared across the arm: the caller
    // owns one `GroupMemberships` and every resolution on it
    // reads each group's members at most once, so a second
    // record naming the same group pays no second read.
    let (groups, members_by_group) = memberships.reads_for(&maintainers, &project_maintainers)?;
    // The check below still needs the role lists after the
    // expansion moves them.
    let maintainers_for_check = maintainers.clone();
    let project_maintainers_for_check = project_maintainers.clone();
    // The expansion cannot fail: every group was read up
    // front into `members_by_group`, so the failure case is
    // uninhabited.
    let package_logins = match expand_maintainer_logins(maintainers, &groups, |group| {
        Ok::<Vec<String>, std::convert::Infallible>(
            members_by_group.get(group).cloned().unwrap_or_default(),
        )
    }) {
        Ok(logins) => logins,
        Err(never) => match never {},
    };
    let project_logins = match expand_maintainer_logins(project_maintainers, &groups, |group| {
        Ok::<Vec<String>, std::convert::Infallible>(
            members_by_group.get(group).cloned().unwrap_or_default(),
        )
    }) {
        Ok(logins) => logins,
        Err(never) => match never {},
    };
    let package_only = package_logins
        .iter()
        .any(|login| !project_logins.contains(login));
    if package_only
        && grace_tier_unprovable(
            &maintainers_for_check,
            &project_maintainers_for_check,
            &groups,
            &members_by_group,
            &project_logins,
        )
    {
        return Err(
            "unprovable grace tier: a colliding maintainer grant could shorten the package tier"
                .to_string(),
        );
    }
    if package_only {
        Ok(("package", grace_periods.package_maintainer_days))
    } else if !project_logins.is_empty() {
        Ok(("project", grace_periods.project_maintainer_days))
    } else {
        Ok(("factory", grace_periods.factory_maintainer_days))
    }
}

/// Resolve the trivial-fix grace tier for a Gitea snapshot from
/// the target repo's `_maintainership.json`: the package names
/// recorded for the target package against the project names.
/// The file keeps users and `@`-groups in separate lists, so a
/// name is never ambiguous the way the flattened OBS lists are,
/// and the comparison runs over the recorded names folded under
/// the Gitea identity rule, unexpanded: a package name the
/// project list does not hold is the package tier, every package
/// name also a project name with a non-empty project list is the
/// project tier, and both lists empty is the factory tier.
/// Unexpanded can only lengthen the grace against the expanded
/// reading — a package maintainer reached only through a project
/// group reads package here — never shorten it. A package with
/// no entry in the file holds no package names; a repo with no
/// file at all proves nothing about its maintainers, so the
/// read fails closed and the caller skips, like a failed OBS
/// maintainer read. The error names why the tier could not be
/// resolved.
pub(crate) fn resolve_grace_tier_gitea(
    source: &dyn PullRequestSource,
    snapshot: &SignalSnapshot,
    grace_periods: &GracePeriods,
) -> Result<(&'static str, u64), String> {
    let Some((owner, repo)) = split_repository(ForgeKind::Gitea, &snapshot.target_repository)
    else {
        return Err(format!(
            "target repository {:?} does not split into owner/repo",
            snapshot.target_repository
        ));
    };
    let file = match source.maintainership(owner, repo) {
        Ok(file) => file,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            return Err(format!("maintainership read failed: {e}"));
        }
    };
    let package_names = match file.package_maintainers(repo) {
        Ok(names) => names,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("maintainership read failed: {e}")),
    };
    let project_names: BTreeSet<String> = file
        .project_maintainers()
        .iter()
        .map(|name| crate::ident::identity_name(ForgeKind::Gitea, name))
        .collect();
    let package_only = package_names
        .iter()
        .any(|name| !project_names.contains(&crate::ident::identity_name(ForgeKind::Gitea, name)));
    if package_only {
        Ok(("package", grace_periods.package_maintainer_days))
    } else if !project_names.is_empty() {
        Ok(("project", grace_periods.project_maintainer_days))
    } else {
        Ok(("factory", grace_periods.factory_maintainer_days))
    }
}

/// The grace deadline `days` after `now`: `now + days * 86_400`,
/// checked. The days come from the record's grace periods, which
/// are deserialized from the hand-editable queue store, so an
/// unchecked multiply/add wraps to a wrong (possibly
/// immediately-due) deadline in release and panics in debug.
/// None on overflow: the caller fails closed.
pub(crate) fn grace_deadline(now: u64, days: u64) -> Option<u64> {
    days.checked_mul(86_400)?.checked_add(now)
}

/// The time the running grace period started: the seed stored at
/// `set_grace` time. A stored seed is read, never re-derived from
/// the hand-editable grace periods — a days edit after seeding
/// must not shift or reactivate the deadline (fail-open
/// direction). The stored seed counts only alongside a readable
/// deadline it precedes; an incoherent pair fails closed. Only a
/// grace seeded before the seed was recorded (old queue files,
/// which carry no seed) falls back to the deadline minus the
/// tier's days. None when neither yields a seed. An
/// approval given before this time may have been given for an
/// earlier head — the grace restarts on a fingerprint move, so
/// the seed is when the current head was classified — but a fast
/// approval of the current head can predate it too; either way it
/// cannot be proven to target the current head. The caller fails
/// closed on None.
pub(crate) fn grace_started_at(record: &ReviewRecord) -> Option<u64> {
    let until = record.grace_until.as_deref()?.parse::<u64>().ok()?;
    if let Some(stored) = record
        .grace_started
        .as_deref()
        .and_then(|seed| seed.parse::<u64>().ok())
    {
        if stored <= until {
            return Some(stored);
        }
        return None;
    }
    let days = match record.grace_tier.as_deref() {
        Some("package") => record.grace_periods.package_maintainer_days,
        Some("project") => record.grace_periods.project_maintainer_days,
        Some("factory") => record.grace_periods.factory_maintainer_days,
        _ => return None,
    };
    until.checked_sub(days.checked_mul(86_400)?)
}

/// Parse an approval timestamp to epoch seconds: strict RFC 3339
/// first, then OBS's naive UTC form (a missing offset means UTC).
/// OBS review timestamps carry no offset (`2010-12-28T00:11:22`
/// in geectl's fixtures), while the strict parser refuses them —
/// every real OBS approval would take the no-timestamp arm and
/// wait forever. Appending `Z` to a naive value is exact: only a
/// value with no offset parses after the append, and a value
/// malformed any other way still fails.
pub(crate) fn parse_approval_timestamp(value: &str) -> Option<i64> {
    crate::version::parse_rfc3339_to_epoch(value)
        .or_else(|| crate::version::parse_rfc3339_to_epoch(&format!("{value}Z")))
}

/// The clock-skew margin between the forge clock (which stamps
/// approval times) and the host clock (which stamps the grace
/// seed and `now`): an approval timestamp within this margin of
/// either bound is still the approval for the current head.
pub(crate) const APPROVAL_CLOCK_SKEW_SECS: i64 = 300;

/// The largest single file the follow-up write reads: a
/// `.changes` file is small text, and an unbounded read would
/// let a hostile submission exhaust memory. Enforced twice:
/// the source listing at the resolved revision is checked
/// before any byte is read (`check_follow_up_file_sizes`), and
/// the read itself is bounded to this cap
/// (`read_follow_up_file`) — the listing is a pre-check, the
/// bounded read is the enforcement. There is deliberately no
/// post-read size guard: the capped read refuses over-cap
/// content instead of returning it, so bytes it returns are
/// within the cap by construction.
pub(crate) const MAX_FOLLOW_UP_FILE_BYTES: usize = 1_048_576;

/// The approvals in `review` that can authorize a follow-up
/// write: approved reviews by a named approver account (see
/// `named_human_approver` — a group, project, or team approval
/// names no acceptor and never authorizes; the forge carries
/// no bot flag on a review, so a named account is the
/// strongest acceptor identity available) who is neither the
/// acting identity (its own approval never authorizes its
/// own write) nor the submission author, in server order.
/// An unread author authorizes nothing: without it the
/// distinct-from-author check cannot be proven.
pub(crate) fn non_self_approvals<'a>(
    review: &'a ReviewSignal,
    backend: PullRequestBackend,
    asked: &str,
    author: &str,
) -> Vec<&'a ReviewEntry> {
    if author.trim().is_empty() {
        return Vec::new();
    }
    let forge = forge_of_backend(backend.as_str());
    // The acting login behind the asked form, so the
    // self-exclusion folds case like the author exclusion:
    // an exact-string compare would let a case-variant
    // self-approval through on a folding forge.
    let acting = match backend {
        PullRequestBackend::Obs => asked.strip_prefix("user ").unwrap_or(asked),
        PullRequestBackend::Gitea => asked,
    };
    review
        .reviews
        .iter()
        .filter(|r| {
            r.state == "approved"
                && named_human_approver(&r.reviewer, backend).is_some_and(|login| {
                    !forge.logins_equal(&login, acting) && !forge.logins_equal(&login, author)
                })
        })
        .collect()
}

/// Whether an approval timestamp binds to the running grace: the
/// approval must postdate the grace seed (an approval given for
/// an earlier head cannot authorize this one) and must not lie in
/// the future past the skew margin (the forge clock runs ahead of
/// the host clock by at most the margin). A missing timestamp or
/// a missing seed binds nothing.
pub(crate) fn approval_fresh(at: Option<i64>, seed: Option<u64>, now: u64) -> bool {
    match (at, seed) {
        (Some(at), Some(seed)) => {
            at >= seed as i64 - APPROVAL_CLOCK_SKEW_SECS
                && at <= now as i64 + APPROVAL_CLOCK_SKEW_SECS
        }
        _ => false,
    }
}

/// The freshest usable approval in `review`: the first non-self
/// approval whose timestamp binds to the running grace. A stale
/// first approval never shadows a fresh later one from another
/// reviewer, or the record waits forever for a re-approval
/// nothing prompts. `None` when no approval qualifies.
pub(crate) fn select_fresh_approval<'a>(
    review: &'a ReviewSignal,
    backend: PullRequestBackend,
    asked: &str,
    author: &str,
    seed: Option<u64>,
    now: u64,
) -> Option<&'a ReviewEntry> {
    non_self_approvals(review, backend, asked, author)
        .into_iter()
        .find(|r| {
            approval_fresh(
                r.when.as_deref().and_then(parse_approval_timestamp),
                seed,
                now,
            )
        })
}

/// Start trivial-fix grace periods on records decided
/// `accept-trivial`. Stale verdicts skip; only an Open request
/// with the exact recorded binding gets a comment. Grace tier
/// resolves from authority indexes: package 7 days, project 3,
/// factory 1; failed maintainer read fails closed. Gitea resolves
/// from `_maintainership.json`. A recorded fingerprint skips; an
/// existing server comment adopts only when ours and prefix-
/// matching the full body including the grace line, so an older
/// tier posts fresh instead of seeding an untold grace. A running
/// grace for the fingerprint never restarts; a content move
/// starts fresh. Records lock before acting; unrefreshed
/// snapshots skip; priority order, cooldown never acts; shared
/// budget caps and paces, repeated failures stop the arm.
// The arm drivers take their inputs flat; the budget and the
// freshness token push this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn accept_trivial_on(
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
) -> AcceptInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = AcceptInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..AcceptInstanceReport::default()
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
        ReviewActionKind::Accept,
        "accept-trivial",
        |_| true,
    ) else {
        return report;
    };
    let ArmSetup { targets, acting } = setup;
    // The arm's shared group reads, read once on first need
    // and shared by every grace-tier resolution on it, instead
    // of re-read per record: the group list and each group's
    // members are each read at most once per arm.
    let mut memberships = GroupMemberships::new(source);
    for (i, record) in targets.iter().enumerate() {
        if crate::error::auth_rejection_noted() {
            break;
        }
        let pre = match pre_act_check(
            record,
            ruleset,
            "accept-trivial",
            freshness,
            now,
            instance_alias,
        ) {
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
        // The grace is seeded for the content fingerprint, not
        // the full one (see `content_fingerprint`): a review-only
        // change moves the full fingerprint but never the grace.
        let grace_fingerprint = content_fingerprint(&ruleset.version, &snapshot, &record.binding);
        // A follow-up already recorded for this content is never
        // seeded again: the write landed and the grace was spent,
        // so a fresh grace here would only re-arm a record the
        // follow-up stage has finished with.
        if queue.action_recorded(
            instance_alias,
            &record.reference,
            "follow-up",
            &grace_fingerprint,
        ) {
            report.skipped_unchanged += 1;
            continue;
        }
        // Whether a grace already runs for this content: the seed
        // is only ever written when none runs (below). A
        // review-only change reposts the comment but leaves the
        // seed standing — re-seeding would move the seed past the
        // approval that authorizes the follow-up and stall the
        // record forever. Learning the target pin is not a content
        // move either: a grace seeded before the pin was learned
        // still runs (see `content_fingerprint_matches`).
        // A grace whose deadline does not parse is not running:
        // only a corrupt record can carry one (`set_grace` always
        // writes a parseable deadline), and treating it as running
        // would warn forever instead of re-seeding a valid grace.
        let grace_running = record.grace_fingerprint.as_deref().is_some_and(|stored| {
            content_fingerprint_matches(stored, &ruleset.version, &snapshot, &record.binding)
        }) && record
            .grace_until
            .as_deref()
            .is_some_and(|until| until.parse::<u64>().is_ok());
        let accept_done =
            queue.action_recorded(instance_alias, &record.reference, "accept", &fingerprint);
        // A grace already running for this content needs
        // nothing: the comment is up and the deadline runs.
        if accept_done && grace_running {
            report.skipped_unchanged += 1;
            continue;
        }
        // The grace comment is a comment act: it goes through
        // the shared autonomous gate (OCR state, embargo,
        // conflict, cap, audit) like every other autonomous
        // comment. The trivial rule is not mechanical, so no
        // exact-binding OCR verdict escalates instead of
        // posting. Accept itself stays human — this gates only
        // the comment and the grace it starts. A comment
        // already recorded needs no fresh gate to seed its
        // grace; it was gated when it posted.
        let ocr = if accept_done {
            ocr_state(record, &snapshot)
        } else {
            let Some(ocr) = apply_autonomous_gate(
                queue,
                instance_alias,
                record,
                &snapshot,
                &verdict,
                "comment",
                &fingerprint,
                dry_run,
                Some(false),
            ) else {
                report.skipped_other += 1;
                continue;
            };
            ocr
        };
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
        // The validator freshness guard: the graded trees may
        // have moved since the signal read, so the accept
        // re-proves them before anything posts. A stale refusal
        // skips the record for this run; the next cycle's
        // refresh re-grades it. An ungraded run escalates for
        // a human instead: the design routes unknown to the
        // human tier, and no graded evidence exists to act on.
        match check_validator_freshness(source, &reference, &snapshot, &config.downgrade_overrides)
        {
            ValidatorFreshness::Fresh => {}
            ValidatorFreshness::Stale(reason) => {
                eprintln!(
                    "warning: refusing accept-trivial on {} on {instance_alias}: {reason}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
            ValidatorFreshness::Ungraded(reason) => {
                eprintln!(
                    "warning: refusing accept-trivial on {} on {instance_alias}: {reason}; escalating",
                    record.reference
                );
                escalate_autonomous(
                    queue,
                    instance_alias,
                    record,
                    "comment",
                    verdict.rule.as_deref(),
                    ocr,
                    &reason,
                    verdict
                        .question
                        .as_deref()
                        .unwrap_or("A human must decide this submission; what is the decision?"),
                    &fingerprint,
                    dry_run,
                );
                report.escalated += 1;
                continue;
            }
        }
        // The grace tier is a read, not a guess: the OBS arm
        // reads the authority indexes, the Gitea arm reads the
        // target repo's `_maintainership.json`. A failed read
        // fails closed and the item is skipped, retried next run.
        let tier_result = match backend {
            PullRequestBackend::Obs => resolve_grace_tier(
                record_forge(record),
                source,
                &snapshot,
                &record.grace_periods,
                &mut memberships,
            ),
            PullRequestBackend::Gitea => {
                resolve_grace_tier_gitea(source, &snapshot, &record.grace_periods)
            }
        };
        let (tier, days) = match tier_result {
            Ok(tier) => tier,
            Err(reason) => {
                eprintln!(
                    "warning: cannot resolve the grace tier for {} on {instance_alias}: {reason}; skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // The deadline is computed before anything posts: a
        // record whose deadline overflows gets no comment and no
        // grace, so the owner is never told a duration the queue
        // cannot seed.
        let deadline = match grace_deadline(now, days) {
            Some(deadline) => deadline,
            None => {
                eprintln!(
                    "warning: grace deadline overflows for {} on {instance_alias} ({days} days); skipping",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        let approved = match approved_prepared(
            queue,
            instance_alias,
            record,
            "accept-trivial",
            &fingerprint,
            &fingerprint,
            ocr,
            dry_run,
        ) {
            ApprovedPrepared::Standing(approved) => approved,
            ApprovedPrepared::Escalated => {
                report.escalated += 1;
                continue;
            }
        };
        // The approved body names the grace duration the
        // human saw; a tier that moved since preparation
        // would seed a different grace than the comment
        // states, so the approval is stale.
        if let Some(prepared) = &approved
            && (prepared.grace_tier.as_deref() != Some(tier) || prepared.grace_days != Some(days))
        {
            queue.clear_prepared(
                instance_alias,
                &record.reference,
                "accept-trivial",
                &fingerprint,
                "prepared accept-trivial refused: grace tier moved since approval (stale)",
            );
            escalate_autonomous(
                queue,
                instance_alias,
                record,
                "accept-trivial",
                verdict.rule.as_deref(),
                ocr,
                "approved prepared accept-trivial is stale: the grace tier moved",
                "The grace duration changed since approval; what does a human decide?",
                &fingerprint,
                dry_run,
            );
            report.escalated += 1;
            continue;
        }
        let base_body = triage_comment_body(&snapshot, &verdict);
        // The grace sentence is generated from the validated
        // tier/days at post time, never carried from an edited
        // body: an edit may rewrite the rest, but the promise
        // the owner reads always matches the seeded deadline.
        let sentence = grace_sentence(tier, days);
        let body = approved
            .as_ref()
            .map(|prepared| compose_grace_body(&prepared.body, &sentence))
            .unwrap_or_else(|| format!("{base_body}\n{sentence}"));
        if let Err(e) = check_comment_body(&body).and_then(|()| check_body_size(&body)) {
            if approved.is_some() {
                // An approved body that cannot post (approved
                // before composed validation, or the cap
                // moved) retires with a recoverable decision
                // instead of skipping every cycle: it cannot
                // be edited once approved.
                queue.clear_prepared(
                    instance_alias,
                    &record.reference,
                    "accept-trivial",
                    &fingerprint,
                    &format!("prepared accept-trivial refused: approved body invalid ({e})"),
                );
                escalate_autonomous(
                    queue,
                    instance_alias,
                    record,
                    "accept-trivial",
                    verdict.rule.as_deref(),
                    ocr,
                    "approved prepared accept-trivial cannot post: the composed body is invalid",
                    "The approved grace comment cannot post as composed; what does a human decide?",
                    &fingerprint,
                    dry_run,
                );
                report.escalated += 1;
            } else {
                eprintln!(
                    "warning: refusing to accept-trivial on {} on {instance_alias}: {e}",
                    record.reference
                );
                report.skipped_other += 1;
            }
            continue;
        }
        // Adoption, when the comment is not already recorded:
        // a comment already on the server is adopted into the
        // action history instead of posted again — but only
        // when it is ours (posted by the acting identity,
        // carrying the `freshcrab triage:` marker, top-level)
        // and its grace line matches the current tier and days.
        // A tier drift leaves the owner a stale duration in
        // the posted comment, so a comment carrying an older
        // tier is not adopted — a fresh comment posts with the
        // current duration instead.
        let mut adopted = false;
        if !accept_done {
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
            // Canary: never record an adoption
            // while the kind's canary is pending — an adopted
            // action counts toward the day's total, so recording
            // one while the canary is outstanding would push the
            // count past it and open the gate without any
            // verification. The adoption is deferred to the next
            // run; the record below is skipped by the budget
            // check instead.
            if adoption_may_record(
                queue.trust().review.safer(config.trust.review),
                approved.is_some(),
            ) && !budget.canary_pending(ReviewActionKind::Accept, queue)
                && let Some(existing) = {
                    let prepared_acting =
                        acting.as_deref().map(|login| forge.normalize_login(login));
                    server_comments.iter().find(|c| {
                        comment_is_ours(forge, c, prepared_acting.as_deref(), None, Some(&body))
                    })
                }
            {
                queue.record_action(
                    instance_alias,
                    &record.reference,
                    "accept",
                    &format!("{}@{}", existing.id, grace_fingerprint),
                    &fingerprint,
                );
                audit_autonomous_act(
                    queue,
                    instance_alias,
                    record,
                    "accept",
                    &format!("{}@{}", existing.id, grace_fingerprint),
                    verdict.rule.as_deref(),
                    ocr,
                    dry_run,
                );
                adopted = true;
                report.skipped_adopted += 1;
            }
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
            !accept_done && !adopted,
            |queue| {
                let mut stop_arm = false;
                let mut posted_ok = accept_done || adopted;
                if !accept_done && !adopted {
                    if let Some(hit) = budget.gate(ReviewActionKind::Accept, queue) {
                        match hit {
                            GateHit::Cap(reason) => {
                                eprintln!(
                                    "warning: {reason}; skipping accept-trivial on {} on {instance_alias}",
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
                                    "warning: accept canary pending verification; skipping accept-trivial on {} on {instance_alias}",
                                    record.reference
                                );
                                report.canary_stopped += 1;
                            }
                        }
                        return LockFlow::Next;
                    }
                    match trust_checkpoint(
                        queue,
                        instance_alias,
                        record,
                        "accept-trivial",
                        &body,
                        &fingerprint,
                        &fingerprint,
                        prepared_evidence(
                            record,
                            &snapshot,
                            &verdict,
                            ocr,
                            &format!(
                                "acting identity {}; grace tier {tier} ({days} days)",
                                acting.as_deref().unwrap_or("unresolved")
                            ),
                            &budget_evidence(budget, ReviewActionKind::Accept, config, queue),
                        ),
                        Some((tier, days)),
                        None,
                        approved.is_some(),
                        queue.trust().review.safer(config.trust.review),
                        ocr,
                        dry_run,
                    ) {
                        TrustCheckpoint::Act => {}
                        TrustCheckpoint::Prepared => {
                            report.prepared += 1;
                            return LockFlow::Next;
                        }
                        TrustCheckpoint::Escalated => {
                            report.escalated += 1;
                            return LockFlow::Next;
                        }
                        TrustCheckpoint::Suppressed => {
                            report.suppressed += 1;
                            return LockFlow::Next;
                        }
                    }
                    if !dry_run.allow(&format!(
                        "comment on {} on {instance_alias}",
                        record.reference
                    )) {
                        budget.spend(ReviewActionKind::Accept);
                        report.planned += 1;
                        // On the shadow store the planned accept
                        // records its history and starts the
                        // preview grace, so caps, status, and
                        // the next cycle see the preview state
                        // instead of re-planning it.
                        audit_autonomous_act(
                            queue,
                            instance_alias,
                            record,
                            "accept",
                            &format!("dry-run:accept@{grace_fingerprint}"),
                            verdict.rule.as_deref(),
                            ocr,
                            dry_run,
                        );
                        if queue.record_planned_action(
                            instance_alias,
                            &record.reference,
                            "accept",
                            &format!("dry-run:accept@{grace_fingerprint}"),
                            &fingerprint,
                            dry_run,
                        ) && !grace_running
                        {
                            queue.set_grace(
                                instance_alias,
                                &record.reference,
                                deadline,
                                tier,
                                &grace_fingerprint,
                                now,
                            );
                            report.graces_started += 1;
                        }
                        finish_prepared_after_act(
                            queue,
                            instance_alias,
                            record,
                            "accept-trivial",
                            &fingerprint,
                            approved.is_some(),
                            queue.trust().review.safer(config.trust.review),
                        );
                        return LockFlow::Next;
                    }
                    budget.pace();
                    match source.comment(&reference, &body, &geectl_dry) {
                        Ok(Some(comment)) => {
                            queue.record_action(
                                instance_alias,
                                &record.reference,
                                "accept",
                                &format!("{}@{}", comment.id, grace_fingerprint),
                                &fingerprint,
                            );
                            audit_autonomous_act(
                                queue,
                                instance_alias,
                                record,
                                "accept",
                                &format!("{}@{}", comment.id, grace_fingerprint),
                                verdict.rule.as_deref(),
                                ocr,
                                dry_run,
                            );
                            finish_prepared_after_act(
                                queue,
                                instance_alias,
                                record,
                                "accept-trivial",
                                &fingerprint,
                                approved.is_some(),
                                queue.trust().review.safer(config.trust.review),
                            );
                            budget.spend(ReviewActionKind::Accept);
                            report.posted += 1;
                            posted_ok = true;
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
                    // A failed post starts no grace: the owner was
                    // never told.
                    if !posted_ok {
                        return LockFlow::Next;
                    }
                }
                // Start the grace — unless one already runs for this
                // content (see `grace_running` above): the comment may
                // have reposted on a review-only change, but the seed
                // stands. In dry-run on the shadow store the preview
                // grace starts; on a live store (namespace mismatch)
                // it is planned only.
                if grace_running {
                    // The comment is up (posted this run, adopted from
                    // the server, or recorded earlier); the deadline
                    // keeps running from its original seed.
                    finish_prepared_after_act(
                        queue,
                        instance_alias,
                        record,
                        "accept-trivial",
                        &fingerprint,
                        approved.is_some(),
                        queue.trust().review.safer(config.trust.review),
                    );
                    return LockFlow::Next;
                }
                if accept_done
                    && !adoption_may_record(
                        queue.trust().review.safer(config.trust.review),
                        approved.is_some(),
                    )
                {
                    // The grace comment is already recorded,
                    // but audit/human trust seeds no grace
                    // without the click: prepare (or escalate)
                    // the exact act; approval seeds it next run.
                    match trust_checkpoint(
                        queue,
                        instance_alias,
                        record,
                        "accept-trivial",
                        &body,
                        &fingerprint,
                        &fingerprint,
                        prepared_evidence(
                            record,
                            &snapshot,
                            &verdict,
                            ocr,
                            &format!(
                                "grace comment already recorded; acting identity {}; grace tier {tier} ({days} days)",
                                acting.as_deref().unwrap_or("unresolved")
                            ),
                            &budget_evidence(budget, ReviewActionKind::Accept, config, queue),
                        ),
                        Some((tier, days)),
                        None,
                        false,
                        queue.trust().review.safer(config.trust.review),
                        ocr,
                        dry_run,
                    ) {
                        TrustCheckpoint::Prepared => report.prepared += 1,
                        TrustCheckpoint::Escalated => report.escalated += 1,
                        TrustCheckpoint::Suppressed => report.suppressed += 1,
                        TrustCheckpoint::Act => {}
                    }
                    return LockFlow::Next;
                }
                let grace_action = format!(
                    "accept-trivial grace on {} on {instance_alias}",
                    record.reference
                );
                match dry_run.gate_state(queue.is_shadow(), &grace_action, &grace_action) {
                    crate::dry_run::StateGate::Allowed => {}
                    crate::dry_run::StateGate::DryOnLive => {
                        // No budget spend here: starting a grace is a local
                        // write, so the live path spends nothing — unlike the
                        // comment plan above, which mirrors a live post.
                        // Spending on the plan would let dry-run exhaust the
                        // shared budget live never spends and under-report
                        // what live will post.
                        report.planned += 1;
                        return LockFlow::Next;
                    }
                    crate::dry_run::StateGate::LiveOnShadow => {
                        eprintln!("refusing live grace on dry-run shadow: {grace_action}");
                        return LockFlow::Next;
                    }
                }
                queue.set_grace(
                    instance_alias,
                    &record.reference,
                    deadline,
                    tier,
                    &grace_fingerprint,
                    now,
                );
                finish_prepared_after_act(
                    queue,
                    instance_alias,
                    record,
                    "accept-trivial",
                    &fingerprint,
                    approved.is_some(),
                    queue.trust().review.safer(config.trust.review),
                );
                report.graces_started += 1;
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
/// Apply the follow-up write (stage 7b, follow-up stage): records
/// whose trivial-fix grace expired, on every scannable instance
/// arm, through geectl's working-copy `commit`. The stage must be
/// ready (`review_stage_ready`): off runs nothing, a misordered
/// stage refuses the run. A ruleset that fails to load refuses the
/// run. In dry-run the run commits nothing; planned actions
/// record in the shadow preview. A failure on one arm is
/// recorded on that arm and the run continues with the rest; a
/// failure to enumerate instances or to open/save the queue is
/// returned to the caller.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn act_follow_up(
    config: &Config,
    own_filings: &[OwnFiling],
    http: &dyn geectl::http::HttpClient,
    queue: &mut Queue,
    ruleset_path: &str,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
) -> Result<FollowUpReport, ReviewQueueError> {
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
        ReviewStage::FollowUp,
        act_follow_up_with_scan,
    )
}

/// Run the follow-up stage over an already-enumerated scan, so
/// tests drive the per-arm report construction without touching
/// the real geectl config or environment.
//
// The arm drivers take their inputs flat, like the other drivers
// here; the budget and the freshness token push this one past
// clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub(crate) fn act_follow_up_with_scan(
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
) -> Result<FollowUpReport, ReviewQueueError> {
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
        ReviewActionKind::FollowUp,
        |source, backend, instance, config, _own_filings, queue, dry_run| {
            follow_up_trivial_on(
                source, backend, instance, queue, config, now, dry_run, ruleset, budget, freshness,
                http,
            )
        },
    )
}

/// Act on records whose trivial-fix grace expired. Stale verdicts
/// skip; only an Open request with the exact recorded binding
/// gets a follow-up. Approval must read from the fresh snapshot:
/// Approved by a named human distinct from acting identity and
/// author, signal `approved`; without it the item waits. The
/// write gate re-judges at write time, and the fresh diff must
/// still be trivial-only. Writes go through geectl working-copy
/// `commit` on OBS, the same landing on Gitea after proving the
/// scmsync target repo and branch. Records lock before acting;
/// unrefreshed snapshots skip; priority order, cooldown never
/// acts; shared budget caps and paces, repeated failures stop
/// the arm. A recorded fingerprint never writes twice; grace
/// clears once the write lands.
// The arm drivers take their inputs flat; the budget and the
// freshness token push this one past clippy's argument count.
#[allow(clippy::too_many_arguments)]
pub fn follow_up_trivial_on(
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
    http: &dyn geectl::http::HttpClient,
) -> FollowUpInstanceReport {
    let instance_alias = &instance.alias;
    let mut report = FollowUpInstanceReport {
        alias: instance_alias.to_string(),
        backend: backend.as_str().to_string(),
        ..FollowUpInstanceReport::default()
    };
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
        ReviewActionKind::FollowUp,
        "accept-trivial",
        |r| {
            r.grace_until
                .as_ref()
                .is_some_and(|until| match until.parse::<u64>() {
                    // Expired: a target. Unparsable: also a target, so
                    // the loop can warn and fail closed instead of
                    // silently dropping the record with no repair path.
                    Ok(t) => now >= t,
                    Err(_) => true,
                })
        },
    ) else {
        return report;
    };
    let ArmSetup { targets, acting } = setup;
    for (i, record) in targets.iter().enumerate() {
        if crate::error::auth_rejection_noted() {
            break;
        }
        // A grace deadline that does not parse is a target (see
        // the filter above), never silently dropped: warn and
        // fail closed.
        let grace_deadline = match record
            .grace_until
            .as_deref()
            .and_then(|until| until.parse::<u64>().ok())
        {
            Some(t) => t,
            None => {
                eprintln!(
                    "warning: unparsable grace_until {:?} for {} on {instance_alias}; skipping",
                    record.grace_until, record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        if now < grace_deadline {
            continue;
        }
        let pre = match pre_act_check(
            record,
            ruleset,
            "accept-trivial",
            freshness,
            now,
            instance_alias,
        ) {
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
        // The grace comparison reads the content fingerprint, not
        // the full one: an approval arrival must not move it (see
        // `content_fingerprint`).
        let grace_fingerprint = content_fingerprint(&ruleset.version, &snapshot, &record.binding);
        // The content fingerprint must still match the one the grace was
        // seeded with: a drift that preserves the binding and the
        // verdict is still a content change, and the invariant is
        // that a fingerprint move re-opens grace. Learning the
        // target pin is not a move: a grace seeded before the pin
        // was learned still matches (see
        // `content_fingerprint_matches`). Enforcing under the old
        // deadline would write on content the approval never saw.
        // A missing fingerprint is an incomplete grace: fail closed
        // the same way.
        if !record.grace_fingerprint.as_deref().is_some_and(|stored| {
            content_fingerprint_matches(stored, &ruleset.version, &snapshot, &record.binding)
        }) {
            if record.grace_fingerprint.is_none() {
                eprintln!(
                    "warning: grace for {} on {instance_alias} has no fingerprint; skipping (incomplete grace)",
                    record.reference
                );
            } else {
                eprintln!(
                    "warning: fingerprint for {} on {instance_alias} moved since grace was seeded; skipping",
                    record.reference
                );
            }
            report.skipped_other += 1;
            continue;
        }
        // A follow-up already recorded for this content
        // fingerprint is never written twice: the dedup key is
        // the content fingerprint, like the grace — a review-only
        // change after the write must not defeat exactly-once.
        if queue.action_recorded(
            instance_alias,
            &record.reference,
            "follow-up",
            &grace_fingerprint,
        ) {
            report.skipped_unchanged += 1;
            continue;
        }
        let approved = match approved_prepared(
            queue,
            instance_alias,
            record,
            "follow-up",
            &grace_fingerprint,
            &fingerprint,
            ocr_state(record, &snapshot),
            dry_run,
        ) {
            ApprovedPrepared::Standing(approved) => approved,
            ApprovedPrepared::Escalated => {
                report.escalated += 1;
                continue;
            }
        };
        // The write gate, re-judged at write time: the grace
        // was seeded under an exact-binding OCR GO, but a
        // BLOCK, an unbound or lost verdict, embargo, or a
        // signal read error landing during the grace stops
        // the write here and escalates — the write is an
        // accept-equivalent target commit, so it never rides
        // the seeding judgement alone.
        if let AutonomousGate::Escalate(reason, question) = follow_up_write_gate(record, &snapshot)
        {
            escalate_autonomous(
                queue,
                instance_alias,
                record,
                "follow-up",
                verdict.rule.as_deref(),
                ocr_state(record, &snapshot),
                &reason,
                &question,
                &fingerprint,
                dry_run,
            );
            report.escalated += 1;
            continue;
        }
        // Live binding and status re-check, right before acting:
        // the pull request is re-read and its fresh binding
        // compared with the recorded one — a head or base change
        // or a close between classify and write produces a stale
        // verdict, so anything but Open with the exact recorded
        // binding fails closed and the item is skipped. The skip
        // is the whole response: the next refresh re-classifies
        // the new head (a binding move during the cycle is a
        // cancellation, and the new head starts its own grace
        // and approval cycle). The design's "re-classifies and
        // escalates" escalation is not implemented: a
        // post-approval move waits for a fresh approval instead
        // (the approval timestamp gates it below), and escalating
        // every during-grace move would contradict the
        // cancellation rule.
        let OpenBinding {
            binding: stored_binding,
            fresh,
        } = match recheck_open_binding(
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
        // The approval, read from the same fresh snapshot: the
        // review signal must be `approved` (an approval with no
        // outstanding ask or changes-requested) and the approver
        // a reviewer other than the acting identity. The reviewer
        // string is the forge's review addressee (`user <login>`,
        // `group <name>`, `project <p>` on OBS — never a bare
        // login), so the exclusion compares against the asked
        // form (`asked_reviewer_for` + `reviewer_names`), never
        // against the bare login: a bare comparison would let
        // the acting account's own approval authorize the write
        // ("user freshcrab" != "freshcrab"). The acting identity
        // must resolve, or the approval is unverifiable and the
        // item waits. Only a named human approver distinct
        // from the author authorizes: a group or project
        // approval names no acceptor, and the author's own
        // approval is not an acceptor either — both wait for
        // a named approver. The binding
        // check above is the exact-revision binding — the head
        // commit is the binding's source commit — so an approval
        // on this snapshot approves this revision. OBS reviews
        // carry no revision of their own, so a stale approval
        // (given before the current head) is bound only through
        // its timestamp: the gate below requires the approval to
        // postdate the start of the running grace period, which
        // restarts on a fingerprint move. Without a verifiable
        // approval the item waits for the next run, never written.
        let Some(acting_login) = acting.as_deref() else {
            eprintln!(
                "warning: cannot resolve the acting identity for {instance_alias}; skipping follow-up on {} (approval unverifiable)",
                record.reference
            );
            report.awaiting_approval += 1;
            continue;
        };
        let asked = asked_reviewer_for(backend, acting_login);
        // The raw state, not the head-aware signal: the gate below
        // binds staleness through the approval timestamp (the grace
        // seed), which is the only binding an unrevisioned review
        // carries — a head check here would read `stale` on Gitea
        // and floating OBS requests and the write could never be
        // authorized there.
        let fresh_review = review_state_raw(&fresh);
        // The gate binds on a timestamp, so several approvals need
        // a fresh one to win: a stale first approval must not shadow
        // a fresh later one from another reviewer, or the record
        // waits forever for a re-approval nothing prompts. Fall back
        // to the first approved review so the staleness warning
        // below still names an approval.
        let grace_seed = grace_started_at(record);
        let approver = if fresh_review.state == "approved" {
            // The gate binds on a timestamp, so several approvals need
            // a fresh one to win: a stale first approval must not shadow
            // a fresh later one from another reviewer, or the record
            // waits forever for a re-approval nothing prompts. Fall back
            // to the first approved review so the staleness warning
            // below still names an approval.
            select_approval_for_write(
                &fresh_review,
                backend,
                &asked,
                &fresh.author,
                grace_seed,
                now,
                true,
            )
        } else {
            None
        };
        let Some(approver) = approver else {
            eprintln!(
                "warning: no verifiable human approval for {} on {instance_alias}; skipping (grace expired, approval pending)",
                record.reference
            );
            report.awaiting_approval += 1;
            continue;
        };
        // The approval must bind to the current head: OBS reviews
        // carry no revision, so the reviewer's timestamp is the
        // only binding. An approval given before the running grace
        // started may have been given for an earlier head — the
        // grace restarts on a fingerprint move, so the seed time
        // is when the current head was classified — but a fast
        // approval of the current head can predate it too; either
        // way it cannot be proven to target the current head, so
        // it cannot authorize this one. An approval with no
        // server timestamp cannot be bound at all. Either way the
        // item waits for a fresh approval, never written on a
        // stale one.
        let approval_at = approver.when.as_deref().and_then(parse_approval_timestamp);
        let (approval_is_fresh, stale_reason) = match (approval_at, grace_seed) {
            (Some(_), Some(_)) if approval_fresh(approval_at, grace_seed, now) => (true, ""),
            (None, _) => (false, "has no usable timestamp"),
            (Some(_), None) => (false, "grace start is underivable"),
            (Some(_), Some(_)) => (
                false,
                "is outside the freshness window for the running grace",
            ),
        };
        if !approval_is_fresh {
            eprintln!(
                "warning: approval for {} on {instance_alias} {stale_reason}; skipping (grace expired, approval pending)",
                record.reference
            );
            report.awaiting_approval += 1;
            continue;
        }
        // The preparation binds the approver it names: the
        // content fingerprint does not move when approver A
        // is replaced by B, so without this check an approved
        // body naming A would execute on B's authority while
        // the approval evidence records B. A replaced
        // approver makes the approval stale — it clears and
        // escalates like a moved fingerprint. A pending
        // preparation naming a replaced approver clears too,
        // so the checkpoint below prepares a fresh body and
        // evidence naming the approver who actually
        // authorizes, instead of standing the stale one for
        // the human to click.
        if let Some(prepared) = &approved
            && prepared.approver.as_deref() != Some(approver.reviewer.as_str())
        {
            queue.clear_prepared(
                instance_alias,
                &record.reference,
                "follow-up",
                &grace_fingerprint,
                "prepared follow-up refused: approver changed since approval (stale)",
            );
            escalate_autonomous(
                queue,
                instance_alias,
                record,
                "follow-up",
                verdict.rule.as_deref(),
                ocr_state(record, &snapshot),
                "approved prepared follow-up is stale: the approver changed since approval",
                "The approver changed since the preparation was approved; what does a human decide?",
                &fingerprint,
                dry_run,
            );
            report.escalated += 1;
            continue;
        }
        if approved.is_none()
            && queue
                .find(instance_alias, &record.reference)
                .and_then(|current| current.prepared_action.as_ref())
                .is_some_and(|prepared| {
                    prepared.kind == "follow-up"
                        && prepared.fingerprint == grace_fingerprint
                        && prepared.approver.as_deref() != Some(approver.reviewer.as_str())
                })
        {
            queue.clear_prepared(
                instance_alias,
                &record.reference,
                "follow-up",
                &grace_fingerprint,
                "prepared follow-up refused: approver changed since preparation (stale)",
            );
        }
        // The fresh diff is re-derived trivial-only: a diff that
        // is no longer a changelog-only change is skipped, never
        // written — the submission moved past the trivial fix the
        // grace was seeded for.
        let fresh_diff = match source.diff(&reference) {
            Ok(diff) => parse_diff(&diff),
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                eprintln!(
                    "warning: cannot re-read the diff for {} on {instance_alias}: {e}; skipping (never write unverified)",
                    record.reference
                );
                report.skipped_other += 1;
                continue;
            }
        };
        // The fresh diff must still carry only the trivial fix:
        // the write is for the content the grace was seeded for,
        // and a diff that moved past it is skipped, never written.
        // The proof is the one `follow_up_landed` decides — the
        // pre-write check above already proved the request open
        // with the recorded binding, so the proof turns on the
        // diff alone here. (`trivial_only` already implies a
        // fully-inspected, non-empty, changelog-only diff, so the
        // file checks a separate guard would spell out are
        // subsumed.)
        if !matches!(
            follow_up_landed(
                fresh.status,
                binding_matches_fresh(source, &fresh, stored_binding),
                &fresh_diff
            ),
            LandedProof::NotLanded
        ) {
            eprintln!(
                "warning: fresh diff for {} on {instance_alias} is no longer trivial-only; skipping",
                record.reference
            );
            report.skipped_other += 1;
            continue;
        }
        // Take the assignment lock before the server act: the
        // reviewer owns the record while it writes, and a record
        // locked by another executor is skipped, never stolen
        // (mirroring the dispatcher's queue-item lock).
        let flow = match with_record_lock(
            &mut *queue,
            instance_alias,
            &record.reference,
            now,
            dry_run,
            true,
            |queue| {
                let mut stop_arm = false;
                if let Some(hit) = budget.gate(ReviewActionKind::FollowUp, queue) {
                    match hit {
                        GateHit::Cap(reason) => {
                            eprintln!(
                                "warning: {reason}; skipping follow-up on {} on {instance_alias}",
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
                                "warning: follow-up canary pending verification; skipping follow-up on {} on {instance_alias}",
                                record.reference
                            );
                            report.canary_stopped += 1;
                        }
                    }
                    return LockFlow::Next;
                }
                let prepared_body = approved
                    .as_ref()
                    .map(|prepared| prepared.body.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "Apply the approved trivial fix for {} (approved by {})",
                            record.reference, approver.reviewer
                        )
                    });
                let mut evidence = prepared_evidence(
                    record,
                    &snapshot,
                    &verdict,
                    ocr_state(record, &snapshot),
                    &format!(
                        "named human approver {}; acting identity {}",
                        approver.reviewer, acting_login
                    ),
                    &budget_evidence(budget, ReviewActionKind::FollowUp, config, queue),
                );
                evidence.push(format!(
                    "files: {}",
                    fresh_diff
                        .files
                        .iter()
                        .map(|file| file.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
                match trust_checkpoint(
                    queue,
                    instance_alias,
                    record,
                    "follow-up",
                    &prepared_body,
                    &grace_fingerprint,
                    &fingerprint,
                    evidence,
                    None,
                    Some(&approver.reviewer),
                    approved.is_some(),
                    queue.trust().review.safer(config.trust.review),
                    ocr_state(record, &snapshot),
                    dry_run,
                ) {
                    TrustCheckpoint::Act => {}
                    TrustCheckpoint::Prepared => {
                        report.prepared += 1;
                        return LockFlow::Next;
                    }
                    TrustCheckpoint::Escalated => {
                        report.escalated += 1;
                        return LockFlow::Next;
                    }
                    TrustCheckpoint::Suppressed => {
                        report.suppressed += 1;
                        return LockFlow::Next;
                    }
                }
                if !dry_run.allow(&format!(
                    "follow-up write on {} on {instance_alias}",
                    record.reference
                )) {
                    budget.spend(ReviewActionKind::FollowUp);
                    report.planned += 1;
                    queue.record_planned_action(
                        instance_alias,
                        &record.reference,
                        "follow-up",
                        &format!("dry-run:{}", record.reference),
                        &fingerprint,
                        dry_run,
                    );
                    audit_autonomous_act(
                        queue,
                        instance_alias,
                        record,
                        "follow-up",
                        &format!("dry-run:{}", record.reference),
                        verdict.rule.as_deref(),
                        ocr_state(record, &snapshot),
                        dry_run,
                    );
                    finish_prepared_after_act(
                        queue,
                        instance_alias,
                        record,
                        "follow-up",
                        &grace_fingerprint,
                        approved.is_some(),
                        queue.trust().review.safer(config.trust.review),
                    );
                    return LockFlow::Next;
                }
                budget.pace();
                // A pending intent means a previous run recorded it and
                // may already have committed: the crash window is between
                // the commit and the save below, and the lock is
                // re-heartbeated by the next run long before it is old
                // enough to reclaim. Re-committing would duplicate the
                // follow-up, so the record escalates for manual handling
                // instead — the human checks whether the write landed.
                // (Reclaim parks intent-carrying records the same way
                // once they are old enough; this covers the window
                // before that.)
                if let Some(intent) = queue.action_intent(instance_alias, &record.reference) {
                    eprintln!(
                        "warning: follow-up on {} on {instance_alias} already has an unreconciled action intent ({intent}); escalating instead of re-committing",
                        record.reference
                    );
                    queue.escalate(
                        instance_alias,
                        &record.reference,
                        &format!("{UNRECONCILED_INTENT_PREFIX}{intent}"),
                        verdict.question.as_deref(),
                        &fingerprint,
                    );
                    report.escalated += 1;
                    return LockFlow::Next;
                }
                // Re-read the request immediately before writing: the
                // first read and the commit are separated by the diff
                // re-read, the lock, the budget, and the intent save, and
                // a close, a head move, or a withdrawn approval in that
                // window would otherwise authorize a write on a request
                // that no longer matches. The re-read must show the same
                // Open request with the exact recorded binding and a fresh
                // non-self approval, or the item waits — a mismatch skips
                // without recording an intent, so the next run re-checks
                // instead of escalating a record nothing wrote.
                let OpenBinding {
                    fresh: fresh_again, ..
                } = match recheck_open_binding(
                    source,
                    record,
                    &reference,
                    instance_alias,
                    RecheckContext::BeforeWrite,
                ) {
                    Ok(open) => open,
                    Err(skip) => {
                        skip.count(&mut report.skipped_other, &mut report.skipped_not_refreshed);
                        return LockFlow::Next;
                    }
                };
                // The raw state, as on the first read: the timestamp
                // grace binds staleness, not the head check.
                let fresh_review_again = review_state_raw(&fresh_again);
                let approver_again = if fresh_review_again.state == "approved" {
                    select_approval_for_write(
                        &fresh_review_again,
                        backend,
                        &asked,
                        &fresh_again.author,
                        grace_seed,
                        now,
                        false,
                    )
                } else {
                    None
                };
                let Some(approver_again) = approver_again else {
                    eprintln!(
                        "warning: no fresh non-self approval for {} on {instance_alias} on the re-read; skipping (grace expired, approval pending)",
                        record.reference
                    );
                    report.awaiting_approval += 1;
                    return LockFlow::Next;
                };
                // An approved body names the first read's
                // approver: if the re-read authorizes through a
                // different approver, the approved body no
                // longer matches the authority the approval
                // evidence would record, so it clears and
                // escalates instead of writing. An unapproved
                // write regenerates its message from the
                // re-read approver below and needs no check.
                if approved.is_some() && approver_again.reviewer != approver.reviewer {
                    queue.clear_prepared(
                        instance_alias,
                        &record.reference,
                        "follow-up",
                        &grace_fingerprint,
                        "prepared follow-up refused: approver changed since approval (stale)",
                    );
                    escalate_autonomous(
                        queue,
                        instance_alias,
                        record,
                        "follow-up",
                        verdict.rule.as_deref(),
                        ocr_state(record, &snapshot),
                        "approved prepared follow-up is stale: the approver changed since approval",
                        "The approver changed since the preparation was approved; what does a human decide?",
                        &fingerprint,
                        dry_run,
                    );
                    report.escalated += 1;
                    return LockFlow::Next;
                }
                // The write is authorized by the re-read approval, not the
                // first read's: the evidence records the head and approver
                // the write actually relied on.
                let approver = approver_again;
                // The embargo gate judged the stored title; a
                // title edited into embargo wording between
                // refresh and commit (binding unchanged) is
                // re-judged on the live re-read here, before
                // any intent is recorded.
                if embargoed_title(&fresh_again.title) {
                    escalate_autonomous(
                        queue,
                        instance_alias,
                        record,
                        "follow-up",
                        verdict.rule.as_deref(),
                        ocr_state(record, &snapshot),
                        "security or embargo case: autonomous acts are refused",
                        "A human must handle this security/embargo case; what is the decision?",
                        &fingerprint,
                        dry_run,
                    );
                    report.escalated += 1;
                    return LockFlow::Next;
                }
                let fresh_review = review_state_raw(&fresh_again);
                // The deterministic checks run before the intent is
                // persisted: a record that would fail them must escalate
                // without leaving an intent for the next run to reconcile.
                // The size cap is not among them — it needs the read, so
                // it fires in the write, and the escalation there consumes
                // the intent.
                if let Err(FollowUpWriteError::Validation(reason)) = validate_follow_up_inputs(
                    record_forge(record),
                    stored_binding,
                    &fresh_diff.files,
                )
                .and_then(|_| match backend {
                    PullRequestBackend::Obs => Ok(()),
                    PullRequestBackend::Gitea => validate_gitea_follow_up_inputs(
                        stored_binding,
                        fresh_again.target.branch.as_deref(),
                    ),
                }) {
                    eprintln!(
                        "warning: follow-up on {} on {instance_alias} is invalid: {reason}; escalating",
                        record.reference
                    );
                    queue.escalate(
                        instance_alias,
                        &record.reference,
                        &format!("follow-up write invalid: {reason}"),
                        verdict.question.as_deref(),
                        &fingerprint,
                    );
                    report.escalated += 1;
                    return LockFlow::Next;
                }
                // Record the intent before writing: a crash between
                // the commit and the save below would otherwise lose the
                // action record, and the next run would commit the same
                // follow-up again. The intent is persisted now, so a crash
                // leaves a parked record the next run escalates instead of
                // re-writing. No write without a durable intent.
                if !queue.record_action_intent(
                    instance_alias,
                    &record.reference,
                    &follow_up_intent(&record.reference),
                    dry_run,
                ) {
                    eprintln!(
                        "warning: cannot record the follow-up intent for {} on {instance_alias}; skipping (no write without a durable intent)",
                        record.reference
                    );
                    report.skipped_other += 1;
                    return LockFlow::Next;
                }
                if queue.save_durable(dry_run).is_err() {
                    eprintln!(
                        "warning: cannot persist the follow-up intent for {} on {instance_alias}; skipping (no write without a durable intent)",
                        record.reference
                    );
                    // The intent was recorded in memory and copied into
                    // the store by the failed save: clear it in both, or
                    // a later save would persist an intent for a write
                    // that never happened, parking the record for
                    // escalation instead of letting the next run retry it.
                    queue.clear_action_intent(instance_alias, &record.reference);
                    report.skipped_other += 1;
                    return LockFlow::Next;
                }
                let message = approved
                    .as_ref()
                    .map(|prepared| prepared.body.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "Apply the approved trivial fix for {} (approved by {})",
                            record.reference, approver.reviewer
                        )
                    });
                let write_result = match backend {
                    PullRequestBackend::Obs => follow_up_write_obs(
                        http,
                        instance,
                        stored_binding,
                        &fresh_diff.files,
                        &message,
                        &geectl_dry,
                    ),
                    PullRequestBackend::Gitea => follow_up_write_gitea(
                        http,
                        instance,
                        stored_binding,
                        fresh_again.target.branch.as_deref(),
                        &fresh_diff.files,
                        &message,
                        &geectl_dry,
                    ),
                };
                match write_result {
                    Ok(landed) => {
                        // The dedup key is the content fingerprint (see
                        // the check above): the write is for this content,
                        // whatever the review signal says now.
                        if !queue.record_action(
                            instance_alias,
                            &record.reference,
                            "follow-up",
                            &landed,
                            &grace_fingerprint,
                        ) {
                            eprintln!(
                                "warning: could not record the landed follow-up for {} on {instance_alias} (record gone)",
                                record.reference
                            );
                        }
                        audit_autonomous_act(
                            queue,
                            instance_alias,
                            record,
                            "follow-up",
                            &landed,
                            verdict.rule.as_deref(),
                            ocr_state(record, &snapshot),
                            dry_run,
                        );
                        queue.clear_grace(instance_alias, &record.reference);
                        finish_prepared_after_act(
                            queue,
                            instance_alias,
                            record,
                            "follow-up",
                            &grace_fingerprint,
                            approved.is_some(),
                            queue.trust().review.safer(config.trust.review),
                        );
                        // Record the approval evidence for the landed
                        // write only: the approval was read from the fresh
                        // snapshot at this fingerprint and head, and the
                        // write above is the act it authorizes. Recording
                        // it before the write would leave evidence for a
                        // write that never landed. The review-event id
                        // comes from the approval itself
                        // (`ReviewOpinion.event_id`); None on OBS, whose
                        // reviews carry no id.
                        let review_id = approver.event_id.map(|id| id.to_string());
                        match queue.record_approval(
                            instance_alias,
                            &record.reference,
                            ApprovalEvidence {
                                approver: &approver.reviewer,
                                review_id: review_id.as_deref(),
                                snapshot: &fingerprint,
                                head: fresh_review.head_commit.as_deref(),
                                at: approver.when.as_deref(),
                            },
                        ) {
                            Ok(true) => {}
                            Ok(false) => eprintln!(
                                "warning: could not record the approval evidence for {} on {instance_alias} (record gone)",
                                record.reference
                            ),
                            Err(e) => eprintln!(
                                "warning: could not record the approval evidence for {} on {instance_alias}: {e}",
                                record.reference
                            ),
                        }
                        budget.spend(ReviewActionKind::FollowUp);
                        report.followed_up += 1;
                    }
                    Err(FollowUpWriteError::Validation(reason)) => {
                        // Deterministic and pre-write: the record would
                        // fail identically on every retry, so it escalates
                        // for a human to repair instead of warning forever.
                        // The recorded intent is consumed by the escalation.
                        eprintln!(
                            "warning: follow-up on {} on {instance_alias} is invalid: {reason}; escalating",
                            record.reference
                        );
                        queue.escalate(
                            instance_alias,
                            &record.reference,
                            &format!("follow-up write invalid: {reason}"),
                            verdict.question.as_deref(),
                            &fingerprint,
                        );
                        report.escalated += 1;
                    }
                    Err(FollowUpWriteError::Commit(reason)) => {
                        // Ambiguous: the write may have landed despite the
                        // error, so the record must not auto-retry and
                        // re-commit. It escalates for a human to check
                        // whether the write landed; the recorded intent is
                        // consumed by the escalation.
                        crate::error::note_possible_auth_rejection(&reason);
                        eprintln!(
                            "warning: cannot apply the follow-up on {} on {instance_alias}: {reason}; escalating",
                            record.reference
                        );
                        queue.escalate(
                            instance_alias,
                            &record.reference,
                            &format!("{FOLLOW_UP_FAILED_PREFIX}{reason}{FOLLOW_UP_FAILED_SUFFIX}"),
                            verdict.question.as_deref(),
                            &fingerprint,
                        );
                        report.escalated += 1;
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

/// The two ways the follow-up write can fail: `Validation` is a
/// deterministic per-record input check (the binding, the
/// revisions, or a file name that escapes the checkout) that will
/// fail the same way on every retry, so the caller escalates it
/// for a human to repair instead of warning forever, and never
/// burns the action budget on it; `Commit` is everything else
/// (credentials, the client, the checkout, the read, or the
/// commit itself) and keeps the existing failed path, budget
/// strike included.
#[derive(Debug)]
pub(crate) enum FollowUpWriteError {
    Validation(String),
    Commit(String),
}

/// The deterministic inputs a follow-up write needs, checked
/// before anything is persisted or read from the server: the two
/// repositories split into project/package, the recorded
/// revisions parsed when the binding carries them, and every diff
/// file name flat (a name with a separator or a leading dot would
/// write outside the checkout). The caller runs this before
/// recording the intent, so a record that fails it escalates
/// without leaving an intent behind; the write runs it again, so
/// it never acts on unvalidated inputs.
#[derive(Debug)]
pub(crate) struct ValidatedWriteInputs {
    pub(crate) source: (String, String),
    pub(crate) target: (String, String),
    pub(crate) source_rev: Option<RevisionSpec>,
    pub(crate) target_rev: Option<RevisionSpec>,
}

pub(crate) fn validate_follow_up_inputs(
    forge: ForgeKind,
    binding: &ReviewBinding,
    files: &[String],
) -> Result<ValidatedWriteInputs, FollowUpWriteError> {
    let Some((source_project, source_package)) =
        split_repository(forge, &binding.source_repository)
    else {
        return Err(FollowUpWriteError::Validation(format!(
            "source repository {:?} does not split into project/package",
            binding.source_repository
        )));
    };
    let Some((target_project, target_package)) =
        split_repository(forge, &binding.target_repository)
    else {
        return Err(FollowUpWriteError::Validation(format!(
            "target repository {:?} does not split into project/package",
            binding.target_repository
        )));
    };
    let source_rev = match &binding.source_commit {
        Some(commit) => Some(RevisionSpec::parse(commit).map_err(|e| {
            FollowUpWriteError::Validation(format!(
                "cannot parse the source revision {commit:?}: {e}"
            ))
        })?),
        None => None,
    };
    let target_rev = match &binding.target_commit {
        Some(commit) => Some(RevisionSpec::parse(commit).map_err(|e| {
            FollowUpWriteError::Validation(format!(
                "cannot parse the target revision {commit:?}: {e}"
            ))
        })?),
        None => None,
    };
    for file in files {
        if file.contains('/') || file.contains('\\') || file.starts_with('.') || file == ".." {
            return Err(FollowUpWriteError::Validation(format!(
                "refusing a diff file name that escapes the checkout: {file:?}"
            )));
        }
    }
    Ok(ValidatedWriteInputs {
        source: (source_project.to_string(), source_package.to_string()),
        target: (target_project.to_string(), target_package.to_string()),
        source_rev,
        target_rev,
    })
}

/// Resolve the revision a write reads or checks out at: the
/// binding's recorded revision when geectl supplied one, else the
/// package's current expanded revision read live (`list_files`
/// carries the listing's `srcmd5`, the stable tree identity the
/// entries belong to). Geectl supplies the target revision for an
/// OBS request (the target commit from `show`); an unpinned source
/// carries none, so a write that demanded a recorded revision
/// could never land on a real request. A recorded revision that does not parse is a
/// deterministic `Validation` (see `validate_follow_up_inputs`);
/// a live read that fails or carries no srcmd5 is a `Commit` —
/// the server, not the record, is at fault. The resolved revision
/// pins the read: files read at it are exactly the files listed,
/// never a newer revision that landed between the listing and
/// the read.
pub(crate) fn resolve_write_revision(
    client: &SshObsClient,
    project: &str,
    package: &str,
    recorded: Option<RevisionSpec>,
    side: &str,
) -> Result<RevisionSpec, FollowUpWriteError> {
    if let Some(rev) = recorded {
        return Ok(rev);
    }
    let listing = client
        .list_files(project, package, None, false)
        .map_err(|e| {
            FollowUpWriteError::Commit(format!(
                "cannot list {project}/{package} to resolve the {side} revision: {e}"
            ))
        })?;
    let Some(srcmd5) = listing.srcmd5 else {
        return Err(FollowUpWriteError::Commit(format!(
            "the {project}/{package} listing carries no srcmd5 to resolve the {side} revision"
        )));
    };
    RevisionSpec::parse(&srcmd5).map_err(|e| {
        FollowUpWriteError::Commit(format!(
            "cannot parse the live {side} revision {srcmd5:?}: {e}"
        ))
    })
}

/// Refuse a follow-up file the source listing already shows
/// over the size cap, before any byte is read: the listing at
/// the resolved revision carries each file's size, so an
/// oversized file never reaches the read. A file the listing
/// omits, or one whose size it does not carry, is left to the
/// bounded read (`read_follow_up_file`), which caps the bytes
/// the server sends — the listing is a pre-check, not the
/// authority. A listing read that fails is a `Commit` (the
/// server, not the record, is at fault).
pub(crate) fn check_follow_up_file_sizes(
    client: &SshObsClient,
    project: &str,
    package: &str,
    rev: &RevisionSpec,
    files: &[String],
) -> Result<(), FollowUpWriteError> {
    let listing = client
        .list_files(project, package, Some(rev), false)
        .map_err(|e| {
            FollowUpWriteError::Commit(format!(
                "cannot list {project}/{package} to check the follow-up sizes: {e}"
            ))
        })?;
    for file in files {
        if let Some(entry) = listing.entries.iter().find(|e| e.name == *file)
            && let Some(size) = entry.size
            && size > MAX_FOLLOW_UP_FILE_BYTES as u64
        {
            return Err(FollowUpWriteError::Validation(format!(
                "refusing {file:?} over the 1 MiB follow-up cap ({size} bytes in the source listing)"
            )));
        }
    }
    Ok(())
}

/// Read one follow-up file from the source package at `rev`,
/// bounded to the size cap through geectl's capped byte read:
/// a file over the cap refuses with `ContentTooLarge`, mapped
/// to `Validation` (deterministic for the record at this
/// revision); any other failure is `Commit` (the server, not
/// the record, is at fault). Raw bytes, so a legacy-encoded
/// `.changes` file reads without a fallback path — the commit
/// normalizes legacy bytes downstream.
pub(crate) fn read_follow_up_file(
    client: &SshObsClient,
    project: &str,
    package: &str,
    file: &str,
    rev: &RevisionSpec,
) -> Result<Vec<u8>, FollowUpWriteError> {
    client
        .cat_bytes_capped(
            project,
            package,
            file,
            Some(rev.clone()),
            MAX_FOLLOW_UP_FILE_BYTES,
        )
        .map_err(|e| {
            if e.kind() == ErrorKind::ContentTooLarge {
                FollowUpWriteError::Validation(format!(
                    "refusing {file:?} over the 1 MiB follow-up cap: {e}"
                ))
            } else {
                FollowUpWriteError::Commit(format!(
                    "cannot read {file} from {project}/{package}: {e}"
                ))
            }
        })
}

/// The deterministic inputs a Gitea follow-up write needs beyond
/// `validate_follow_up_inputs`: both recorded commits present as
/// git SHAs (the approval binds the head commit, and the target
/// checkout pins the base commit — a missing or non-SHA commit
/// proves neither) and the target branch the write must land on.
/// Checked before the intent is persisted, like the shared
/// validation, so a record that fails it escalates without
/// leaving an intent behind.
pub(crate) fn validate_gitea_follow_up_inputs(
    binding: &ReviewBinding,
    target_branch: Option<&str>,
) -> Result<(), FollowUpWriteError> {
    for (side, commit) in [
        ("source", &binding.source_commit),
        ("target", &binding.target_commit),
    ] {
        match commit.as_deref().map(RevisionSpec::parse) {
            Some(Ok(RevisionSpec::Sha(_))) => {}
            _ => {
                return Err(FollowUpWriteError::Validation(format!(
                    "the {side} commit {commit:?} is not a recorded git SHA"
                )));
            }
        }
    }
    match target_branch {
        Some(branch) if !branch.is_empty() => Ok(()),
        _ => Err(FollowUpWriteError::Validation(
            "the pull request names no target branch".to_string(),
        )),
    }
}

/// The Gitea arm client for a follow-up write, through the
/// shared instance-arm builder: missing credentials and a
/// construction refusal both land in the `Commit` channel,
/// with the messages the write has always carried.
fn gitea_arm_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
    instance: &Instance,
) -> Result<GiteaClient<'a>, FollowUpWriteError> {
    match build_arm_client(instance, ForgeKind::Gitea, http) {
        Ok(ArmClient::Gitea(client)) => Ok(client),
        Ok(ArmClient::Obs(_)) => Err(FollowUpWriteError::Commit(
            "cannot build the Gitea client: builder returned the OBS arm".to_string(),
        )),
        Err(ArmBuildError::MissingCredentials) => Err(FollowUpWriteError::Commit(
            "no Gitea credentials for the instance".to_string(),
        )),
        Err(error) => Err(FollowUpWriteError::Commit(format!(
            "cannot build the Gitea client: {error}"
        ))),
    }
}

/// The OBS arm client for a follow-up write, through the
/// shared instance-arm builder (devel Gitea attach included):
/// `missing` names which instance lacked credentials, in the
/// `Commit` channel like a construction refusal.
fn obs_arm_client<'a>(
    http: &'a dyn geectl::http::HttpClient,
    instance: &Instance,
    missing: &str,
) -> Result<SshObsClient<'a>, FollowUpWriteError> {
    match build_arm_client(instance, ForgeKind::Obs, http) {
        Ok(ArmClient::Obs(client)) => Ok(client),
        Ok(ArmClient::Gitea(_)) => Err(FollowUpWriteError::Commit(
            "cannot build the OBS client: builder returned the Gitea arm".to_string(),
        )),
        Err(ArmBuildError::MissingCredentials) => {
            Err(FollowUpWriteError::Commit(missing.to_string()))
        }
        Err(error) => Err(FollowUpWriteError::Commit(format!(
            "cannot build the OBS client: {error}"
        ))),
    }
}

/// Write the submission's trivial diff into the target package
/// of a Gitea pull request through geectl's working-copy
/// `commit`, the same landing the OBS write makes: the changed
/// files are read from the source repo at the recorded head
/// commit through geectl's `GiteaClient::raw_file` (refused over
/// the follow-up size cap) and written into a checkout of the
/// target package at the recorded base commit, then committed
/// with the service and changelog gates running. The target
/// owner/repo is the OBS project/package of a scmsync-backed
/// devel repo, checked out through the filing OBS instance; the
/// checkout must prove it is that repo — git-backed, its
/// scmsync URL naming the target owner/repo, on the pull
/// request's target branch — before any file is written, so a
/// target with no such package, or a base branch the tracked
/// branch is not, refuses instead of landing elsewhere. The
/// push authenticates with the arm's Gitea token, scoped to the
/// arm instance. Failures split like the OBS write:
/// `Validation` is deterministic for the record, `Commit` is
/// everything else.
pub(crate) fn follow_up_write_gitea(
    http: &dyn geectl::http::HttpClient,
    instance: &Instance,
    binding: &ReviewBinding,
    target_branch: Option<&str>,
    files: &[String],
    message: &str,
    dry_run: &geectl::obs::DryRun,
) -> Result<String, FollowUpWriteError> {
    let inputs = validate_follow_up_inputs(ForgeKind::Gitea, binding, files)?;
    validate_gitea_follow_up_inputs(binding, target_branch)?;
    let target_branch = target_branch.expect("validated above");
    let source_commit = binding.source_commit.as_deref().expect("validated above");
    let target_commit = binding.target_commit.as_deref().expect("validated above");
    let Some(gitea_creds) = &instance.gitea_credentials else {
        return Err(FollowUpWriteError::Commit(
            "no Gitea credentials for the instance".to_string(),
        ));
    };
    let gitea = gitea_arm_client(http, instance)?;
    let mut contents: Vec<(&String, String)> = Vec::new();
    for file in files {
        let text = crate::error::guarded_geectl(|| {
            gitea.raw_file(
                &inputs.source.0,
                &inputs.source.1,
                file,
                Some(source_commit),
            )
        })
        .map_err(|e| {
            FollowUpWriteError::Commit(format!(
                "cannot read {file} from {}/{}: {e}",
                inputs.source.0, inputs.source.1
            ))
        })?;
        if text.len() > MAX_FOLLOW_UP_FILE_BYTES {
            return Err(FollowUpWriteError::Validation(format!(
                "refusing {file:?} over the 1 MiB follow-up cap ({} bytes at the head commit)",
                text.len()
            )));
        }
        contents.push((file, text));
    }
    // The target checkout goes through the filing OBS instance:
    // the arm instance is the Gitea host and carries no OBS
    // credentials to check the package out with.
    let scan = enumerate_instances().map_err(|e| {
        FollowUpWriteError::Commit(format!("cannot enumerate geectl instances: {e}"))
    })?;
    let (filing_url, _) = effective_obs_url_and_instances().map_err(|e| {
        FollowUpWriteError::Commit(format!("cannot resolve the filing OBS instance: {e}"))
    })?;
    let Some(obs_instance) = filing_obs_instance(&scan, &filing_url) else {
        return Err(FollowUpWriteError::Commit(
            "no filing OBS instance to check the target package out through".to_string(),
        ));
    };
    let client = obs_arm_client(
        http,
        obs_instance,
        "no OBS credentials for the filing instance",
    )?;
    let token = match gitea_creds {
        Credentials::Bearer { token } => Some(token),
        _ => None,
    };
    let auth = geectl::working_copy::GiteaAuth {
        token,
        url: &instance.url,
        ssh_key: None,
    };
    let config = geectl_config::load_config()
        .map_err(|e| FollowUpWriteError::Commit(format!("cannot load geectl config: {e}")))?;
    let dir = TempDir::new().map_err(|e| {
        FollowUpWriteError::Commit(format!("cannot create the checkout scratch dir: {e}"))
    })?;
    let target_rev = RevisionSpec::parse(target_commit).map_err(|e| {
        FollowUpWriteError::Validation(format!("cannot parse the target revision: {e}"))
    })?;
    let mut wc = crate::error::guarded_geectl(|| {
        geectl::working_copy::checkout(
            client.as_obs(),
            &inputs.target.0,
            &inputs.target.1,
            Some(&target_rev),
            dir.path(),
            Some(&auth),
            dry_run,
        )
    })
    .map_err(|e| {
        FollowUpWriteError::Commit(format!(
            "cannot check out {}/{}: {e}",
            inputs.target.0, inputs.target.1
        ))
    })?
    .ok_or_else(|| {
        FollowUpWriteError::Commit("checkout returned nothing in live mode".to_string())
    })?;
    // The checkout must prove it is the pull request's target
    // repo on its target branch before any file is written.
    let scmsync_repo = wc
        .scmsync_url
        .as_deref()
        .and_then(crate::obs_gateway::scmsync_owner_repo);
    let repo_matches = scmsync_repo.as_ref().is_some_and(|(owner, repo)| {
        crate::ident::identity_equal(ForgeKind::Gitea, owner, &inputs.target.0)
            && crate::ident::identity_equal(ForgeKind::Gitea, repo, &inputs.target.1)
    });
    if wc.backend != geectl::working_copy::Backend::Git || !repo_matches {
        return Err(FollowUpWriteError::Validation(format!(
            "the {}/{} checkout is not the scmsync-backed target repo",
            inputs.target.0, inputs.target.1
        )));
    }
    let branch = geectl::working_copy::current_branch(&wc)
        .map_err(|e| FollowUpWriteError::Commit(format!("cannot read the checkout branch: {e}")))?;
    if branch != target_branch {
        return Err(FollowUpWriteError::Validation(format!(
            "the target checkout is on branch {branch:?}, not the pull request target branch {target_branch:?}"
        )));
    }
    for (file, text) in &contents {
        crate::atomic::write_regular_file_no_follow(&wc.root.join(file), text.as_bytes())
            .map_err(FollowUpWriteError::Commit)?;
    }
    let report = crate::error::guarded_geectl(|| {
        geectl::working_copy::commit(
            &mut wc,
            Some(client.as_obs()),
            &obs_instance.url,
            &config,
            message,
            geectl::working_copy::ServiceSkips::none(),
            true,
            false,
            Some(&auth),
            dry_run,
            DevelGuardBypass::Enforce,
        )
    })
    .map_err(|e| FollowUpWriteError::Commit(format!("commit failed: {e}")))?
    .ok_or_else(|| {
        FollowUpWriteError::Commit("commit returned nothing in live mode".to_string())
    })?;
    if let Some(head) = report.landed.as_git() {
        Ok(head.to_string())
    } else if let Some((rev, _)) = report.landed.as_obs() {
        Ok(rev.to_string())
    } else {
        Err(FollowUpWriteError::Commit(
            "commit landed on an unknown base".to_string(),
        ))
    }
}

/// Write the submission's trivial diff into the target package
/// through geectl's working-copy `commit`. The changed files are
/// read bounded from the source package at the resolved source
/// revision (`read_follow_up_file`) and written into a target
/// checkout at the resolved target revision, then committed with
/// the service and changelog gates running and the devel guard
/// enforced. A
/// revision is the binding's recorded one when geectl supplied
/// it, else the package's current revision read live just before
/// the checkout (see `resolve_write_revision`). The checkout lives in a
/// scratch dir that is removed when the write returns, landed or
/// not. Returns the landed revision (the new OBS revision, or
/// the pushed head for a git-backed target) for the action
/// history. Failures come in two channels: `Validation` is a
/// deterministic per-record input check — the binding, the
/// revisions, or a file name that escapes the checkout — and
/// will fail the same way on every retry, so the caller
/// escalates it for a human to repair and never burns the action
/// budget on it. `Commit` is everything else — credentials, the
/// client, the checkout, the read, or the commit itself — and
/// keeps the existing failed path, budget strike included. The
/// caller counts either channel, never writes past it.
///
/// A file name from the diff is attacker-controlled text: a name
/// with a separator or a leading dot would write outside the
/// checkout, so only flat OBS file names are accepted — the
/// trivial diff touches `.changes` files only, and those are
/// flat names by construction.
pub(crate) fn follow_up_write_obs(
    http: &dyn geectl::http::HttpClient,
    instance: &Instance,
    binding: &ReviewBinding,
    files: &[String],
    message: &str,
    dry_run: &geectl::obs::DryRun,
) -> Result<String, FollowUpWriteError> {
    // Presence first, before input validation, as before: a
    // credentialless instance refuses with that reason even
    // when the binding would also fail validation. The shared
    // builder re-reads the credentials after validation.
    if instance.obs_credentials.is_none() {
        return Err(FollowUpWriteError::Commit(
            "no OBS credentials for the instance".to_string(),
        ));
    }
    let inputs = validate_follow_up_inputs(ForgeKind::Obs, binding, files)?;
    let client = obs_arm_client(http, instance, "no OBS credentials for the instance")?;
    // The revisions the write pins: the binding's recorded ones
    // when geectl supplied them, else the packages' current
    // revisions read live just before the checkout — the live
    // fallback stays, because an unpinned source still carries no
    // recorded revision. The source is
    // resolved after the re-show, so a source move in between
    // reads the newer revision's files; the files are still the
    // request's own `.changes` files, and the target side is
    // pinned by the commit's outdated-base guard.
    let source_rev = resolve_write_revision(
        &client,
        &inputs.source.0,
        &inputs.source.1,
        inputs.source_rev,
        "source",
    )?;
    let target_rev = resolve_write_revision(
        &client,
        &inputs.target.0,
        &inputs.target.1,
        inputs.target_rev,
        "target",
    )?;
    check_follow_up_file_sizes(
        &client,
        &inputs.source.0,
        &inputs.source.1,
        &source_rev,
        files,
    )?;
    let config = geectl_config::load_config()
        .map_err(|e| FollowUpWriteError::Commit(format!("cannot load geectl config: {e}")))?;
    let dir = TempDir::new().map_err(|e| {
        FollowUpWriteError::Commit(format!("cannot create the checkout scratch dir: {e}"))
    })?;
    // Guarded like every presenting wrapper: a rejection
    // noted earlier this cycle refuses the checkout without
    // presenting, and an AuthFailed checkout is noted here
    // so the next record refuses at its loop head instead
    // of presenting the rejected credential again.
    let mut wc = crate::error::guarded_geectl(|| {
        geectl::working_copy::checkout(
            client.as_obs(),
            &inputs.target.0,
            &inputs.target.1,
            Some(&target_rev),
            dir.path(),
            None,
            dry_run,
        )
    })
    .map_err(|e| {
        FollowUpWriteError::Commit(format!(
            "cannot check out {}/{}: {e}",
            inputs.target.0, inputs.target.1
        ))
    })?
    .ok_or_else(|| {
        FollowUpWriteError::Commit("checkout returned nothing in live mode".to_string())
    })?;
    for file in files {
        let bytes = read_follow_up_file(
            &client,
            &inputs.source.0,
            &inputs.source.1,
            file,
            &source_rev,
        )?;
        // The checkout content is target-controlled: a symlink
        // planted at `file` must not redirect this write
        // outside the checkout.
        // The helper's error already names the full path;
        // wrapping it would repeat the "cannot write" prefix.
        crate::atomic::write_regular_file_no_follow(&wc.root.join(file), &bytes)
            .map_err(FollowUpWriteError::Commit)?;
    }
    // Guarded like the checkout above: the commit presents
    // the OBS credential on the OBS arm, so its AuthFailed
    // notes the rejection for the rest of the cycle.
    let report = crate::error::guarded_geectl(|| {
        geectl::working_copy::commit(
            &mut wc,
            Some(client.as_obs()),
            &instance.url,
            &config,
            message,
            geectl::working_copy::ServiceSkips::none(),
            true,
            // `require_clean_worktree: false` disables the
            // clean-worktree guard: geectl skips the read entirely
            // when the flag is off, so a default commit pays no
            // extra subprocess and gains no new failure mode.
            false,
            None,
            dry_run,
            DevelGuardBypass::Enforce,
        )
    })
    .map_err(|e| FollowUpWriteError::Commit(format!("commit failed: {e}")))?
    .ok_or_else(|| {
        FollowUpWriteError::Commit("commit returned nothing in live mode".to_string())
    })?;
    if let Some((rev, _)) = report.landed.as_obs() {
        Ok(rev.to_string())
    } else if let Some(head) = report.landed.as_git() {
        Ok(head.to_string())
    } else {
        Err(FollowUpWriteError::Commit(
            "commit landed on an unknown base".to_string(),
        ))
    }
}

// ---------------------------------------------------------------------
// Direct-forge (GitHub/GitLab) autonomous wiring.
//
// Geectl has no GitHub/GitLab integration, so freshcrab owns
// that act surface — as thin adapters only. Discovery/act
// transport lives in `src/sources/github.rs` / `gitlab.rs`;
// classification, caps, dedup, canary, authority, OCR-state
// gating, escalation, and audit are the shared core above,
// identical to OBS/Gitea. Accept, decline, and merge have no
// transport here and stay human on every forge.
// ---------------------------------------------------------------------

#[cfg(test)]
pub(crate) use tests::route_obs_fix;
