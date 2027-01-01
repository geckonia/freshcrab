//! The shared autonomous gate: the one decision core every
//! forge adapter acts through — OCR-state gating, the
//! iteration cap, escalation, and audit for autonomous
//! comment/request-changes acts. Accept, decline, and merge
//! stay human. The parent module owns the records and the
//! stages that drive the gate; tests stay in the parent.

use super::{
    Classification, ReviewQueue, ReviewRecord, SignalSnapshot, VERDICT_GRADES, VERDICTS,
    obs_stamp_key,
};
use crate::digest::is_stamp_key;
use crate::dry_run::DryRun;

/// The autonomous iteration cap: at most this many autonomous
/// comment/request-changes acts per record without a human
/// decision, on every forge. The next would-be act escalates
/// instead of looping — lows and nits never loop.
pub const AUTONOMOUS_ACT_CAP: usize = 3;

/// Rules whose verdict is mechanical, so no OCR verdict is
/// needed to act on them: the first three are computed from
/// diff text (`diff.text_checks`), the rest from server state
/// (validator outcome, check outcome, approval state) — bar
/// `clean-bump`, which also reads the diff's bump/changelog
/// signals. Every
/// other auto rule needs an exact-binding OCR GO (or a
/// low/nit-only FIXABLE).
const OCR_EXEMPT_RULES: &[&str] = &[
    "check-weakened",
    "patch-not-in-changes",
    "patch-source-in-conditional",
    "validator-errors",
    "validator-warnings",
    "checks-failed",
    "checks-green",
    "review-approved",
    "clean-bump",
];

/// The shared autonomous gate outcome for one would-be act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutonomousGate {
    /// Act; carries the OCR state the act was judged under.
    Act(&'static str),
    /// Do not act now; a later refresh may change it.
    Hold(String),
    /// A human must decide; reason and question persist.
    Escalate(String, String),
}

/// Whether the record's stamp key binds to the current
/// snapshot/head, revalidated at gate time — presence alone
/// never binds. OBS re-derives the key from the snapshot's
/// held inputs (no inputs revalidates nothing: the graded
/// content cannot be proven current). Gitea/GitHub/GitLab
/// bind through the recorded binding: the stamp must be a
/// sha256 key, the binding must pin the source commit, and
/// the record head and the snapshot's review head must agree
/// with that pin — a head move past the graded binding, or a
/// snapshot read at another head, is unbound. Head/binding
/// changes also clear the verdict on every ingest path (see
/// `clear_verdict_on_head_move`); this is the gate-time proof
/// for any path that missed.
fn ocr_stamp_bound(record: &ReviewRecord, snapshot: &SignalSnapshot) -> bool {
    let Some(key) = record.stamp_key.as_deref().filter(|k| is_stamp_key(k)) else {
        return false;
    };
    match record.backend.as_str() {
        "obs" => {
            let Some(inputs) = &snapshot.stamp_inputs else {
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
            ) == key
        }
        "gitea" | "github" | "gitlab" => {
            forge_stamp_bound(record, snapshot.review.head_commit.as_deref())
        }
        _ => false,
    }
}

/// Whether a forge record's stamp binds to its pinned
/// binding: the stamp must be a sha256 key, the binding must
/// pin the source commit and name a target repository, and
/// every known head — the record's stored head and the
/// snapshot's review head — must agree with that pin. An
/// unknown head proves nothing either way; a first observed
/// head differing from the pin unbinds the grade, which was
/// read at the pinned commit. The one forge check: the
/// autonomous gate and grade routing/selection
/// (`stamp_key_revalidates`) both read it, so no surface
/// accepts a grade another refuses.
pub(super) fn forge_stamp_bound(record: &ReviewRecord, review_head: Option<&str>) -> bool {
    if !record.stamp_key.as_deref().is_some_and(is_stamp_key) {
        return false;
    }
    let Some(binding) = &record.binding else {
        return false;
    };
    let Some(source_commit) = binding
        .source_commit
        .as_deref()
        .filter(|commit| !commit.is_empty())
    else {
        return false;
    };
    if binding.target_repository.is_empty() {
        return false;
    }
    if !record.head.is_empty() && record.head != source_commit {
        return false;
    }
    if let Some(head_commit) = review_head.filter(|commit| !commit.is_empty())
        && head_commit != source_commit
    {
        return false;
    }
    true
}

/// The OCR state of a record, judged like the build lane:
/// exact-binding PASS is GO, FIXABLE is low/nit-only, BLOCK is
/// medium-or-worse, a verdict whose stamp does not revalidate
/// against the current snapshot/head is unbound (never GO),
/// and no verdict is `none`. A staged grade blocks the same
/// way the recorded verdict would: a pending BLOCK, a grade
/// outside low/nit, a FIXABLE touching secrets, auth, or the
/// secrecy rule, and a borderline FIXABLE all read blocked
/// beside any earlier verdict, so no act rides the older
/// verdict while the staged grade waits to be refused or
/// escalated at record time.
pub(super) fn ocr_state(record: &ReviewRecord, snapshot: &SignalSnapshot) -> &'static str {
    if let Some(pending) = &record.pending_grade {
        let grade = pending.finding.grade.as_str();
        let finding = &pending.finding;
        if !VERDICTS.contains(&pending.verdict.as_str())
            || pending.verdict == "BLOCK"
            || (!grade.is_empty() && !VERDICT_GRADES.contains(&grade))
            || finding.touches_secrets
            || finding.touches_auth
            || finding.touches_secrecy
            || finding.borderline
        {
            return "blocked";
        }
    }
    match record.verdict.as_deref() {
        Some("PASS") if ocr_stamp_bound(record, snapshot) => "go",
        Some("FIXABLE") if ocr_stamp_bound(record, snapshot) => "low-nit",
        Some("BLOCK") => "blocked",
        Some(_) => "unbound",
        None => "none",
    }
}

/// Whether the record is a security/embargo case: the package
/// signal says security, or the title names embargo,
/// confidentiality, or a CVE. One definition for the comment
/// gate and the follow-up write gate, so the two never drift.
fn embargoed(record: &ReviewRecord, snapshot: &SignalSnapshot) -> bool {
    snapshot.package.is_security == Some(true) || embargoed_title(&record.title)
}

/// Whether a title names embargo, confidentiality, or a CVE:
/// the one title rule, shared by the stored-record embargo
/// check and the follow-up write's live re-read title check,
/// so the two never drift.
pub(super) fn embargoed_title(title: &str) -> bool {
    let title = title.to_ascii_lowercase();
    title.contains("embargo") || title.contains("confidential") || title.contains("cve-")
}

/// The gate for the follow-up write: an accept-equivalent
/// target commit, re-judged at write time against the current
/// record and snapshot — never only when the grace was seeded.
/// An OCR BLOCK, an unbound or missing verdict, embargo, or a
/// signal read error landing during the grace period stops
/// the write and escalates; only an exact-binding GO (or
/// low/nit-only FIXABLE) with clean reads proceeds. The
/// trivial rule is not mechanical, so no verdict is no GO.
/// The named-human approval is checked by the caller beside
/// this gate; together they are the write's authorization.
pub fn follow_up_write_gate(record: &ReviewRecord, snapshot: &SignalSnapshot) -> AutonomousGate {
    let escalate = |reason: &str, question: &str| {
        AutonomousGate::Escalate(reason.to_string(), question.to_string())
    };
    if embargoed(record, snapshot) {
        return escalate(
            "security or embargo case: autonomous acts are refused",
            "A human must handle this security/embargo case; what is the decision?",
        );
    }
    if !snapshot.read_errors.is_empty() {
        return escalate(
            "a signal read failed; the state is unread",
            "Which signal read failed, and what does the server actually say?",
        );
    }
    match ocr_state(record, snapshot) {
        "blocked" => escalate(
            "OCR state is blocking (medium or worse)",
            "OCR found a blocking issue; what does a human decide?",
        ),
        "unbound" => escalate(
            "OCR verdict is not bound to the reviewed content",
            "The OCR verdict does not bind to this content; can a human re-grade or decide?",
        ),
        "none" => escalate(
            "no OCR verdict covers this submission",
            "No OCR verdict covers this submission; can a human grade or decide?",
        ),
        ocr => AutonomousGate::Act(ocr),
    }
}

/// One shared autonomous decision for OBS, Gitea, GitHub, and
/// GitLab comment/request-changes acts. Adapters only discover
/// and transport; classification, caps, dedup, canary,
/// authority, OCR-state gating, escalation, and audit are
/// this core. Accept, decline, and merge are always human.
/// Ambiguous, low-confidence, embargo, and conflict cases
/// escalate; everything unread fails closed.
pub fn autonomous_gate(
    record: &ReviewRecord,
    snapshot: &SignalSnapshot,
    verdict: &Classification,
    action: &str,
    already_recorded: bool,
) -> AutonomousGate {
    let escalate = |reason: &str, question: &str| {
        AutonomousGate::Escalate(reason.to_string(), question.to_string())
    };
    if action != "comment" && action != "request-changes" {
        return escalate(
            "accept, decline, and merge are always human decisions",
            "Does a human accept, decline, or merge this submission?",
        );
    }
    if verdict.tier == "human" {
        return escalate(
            "classification is the human tier",
            "A human must judge this submission; what is the decision?",
        );
    }
    if verdict.tier != "auto" {
        return AutonomousGate::Hold(format!("tier {} holds", verdict.tier));
    }
    // Embargo: a security submission, or one naming embargo /
    // confidentiality, never gets an autonomous public act —
    // embargoed detail must not leak to Factory or public
    // surfaces. The reason names no embargoed detail.
    if embargoed(record, snapshot) {
        return escalate(
            "security or embargo case: autonomous acts are refused",
            "A human must handle this security/embargo case; what is the decision?",
        );
    }
    if snapshot.server.mergeable == Some(false) || record.mergeable == Some(false) {
        return escalate(
            "the submission conflicts with its base",
            "Can the author rebase this, or does it need a human decision?",
        );
    }
    if snapshot.server.draft || record.draft == Some(true) {
        return AutonomousGate::Hold("still a draft".to_string());
    }
    // Direct forges report draft/mergeable as tri-state: an
    // unknown (GitHub mergeable still computing, GitLab
    // conflicts still checking) is unread, never
    // not-draft/not-conflicting — hold until a refresh knows.
    // OBS/Gitea carry no such tri-state here (OBS mergeable is
    // always unknown, Gitea draft is a bool), so the hold is
    // scoped to the direct backends that read it.
    if matches!(record.backend.as_str(), "github" | "gitlab") {
        if record.draft.is_none() {
            return AutonomousGate::Hold("draft state unknown".to_string());
        }
        if snapshot.server.mergeable.is_none() || record.mergeable.is_none() {
            return AutonomousGate::Hold("mergeable state unknown".to_string());
        }
    }
    if snapshot.review.state == "changes_requested" {
        return escalate(
            "a reviewer already requested changes",
            "Does the current state resolve the requested changes, or is a human decision needed?",
        );
    }
    if !snapshot.read_errors.is_empty() {
        return escalate(
            "a signal read failed; the state is unread",
            "Which signal read failed, and what does the server actually say?",
        );
    }
    let ocr = ocr_state(record, snapshot);
    match ocr {
        "blocked" => {
            return escalate(
                "OCR state is blocking (medium or worse)",
                "OCR found a blocking issue; what does a human decide?",
            );
        }
        "unbound" => {
            return escalate(
                "OCR verdict is not bound to the reviewed content",
                "The OCR verdict does not bind to this content; can a human re-grade or decide?",
            );
        }
        "none" => {
            let rule = verdict.rule.as_deref().unwrap_or("");
            if !OCR_EXEMPT_RULES.contains(&rule) {
                return escalate(
                    "no OCR verdict and the rule is not mechanical",
                    "No OCR verdict covers this submission; can a human grade or decide?",
                );
            }
        }
        _ => {}
    }
    if !already_recorded {
        let prior = record
            .action_history
            .iter()
            .filter(|a| {
                (a.action == "comment" || a.action == "request-changes" || a.action == "accept")
                    && !a.id.starts_with("dry-run:")
            })
            .count();
        if prior >= AUTONOMOUS_ACT_CAP {
            return escalate(
                "autonomous iteration cap reached",
                "Autonomous acts reached the cap without a human decision; what next?",
            );
        }
    }
    AutonomousGate::Act(if ocr == "none" { "exempt" } else { ocr })
}

/// The audit mode word for one act/escalation: a dry-run plan
/// or escalation in the shadow preview is `dry-run`, never
/// `live` — the audit trail must not claim a live act that
/// only planned.
fn audit_mode(dry_run: &DryRun) -> &'static str {
    if dry_run.enabled() { "dry-run" } else { "live" }
}

/// Escalate through the shared autonomous path: deduped (an
/// already-escalated record with the same reason is not
/// re-escalated or re-notified) and audited once. Every
/// autonomous escalation — gate, conflict, self-authored —
/// lands here, so no stage re-escalates in a loop.
#[allow(clippy::too_many_arguments)]
pub fn escalate_autonomous(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    action: &str,
    rule: Option<&str>,
    ocr: &str,
    reason: &str,
    question: &str,
    fingerprint: &str,
    dry_run: &DryRun,
) {
    // Dedup reads the current record, not the caller's clone:
    // classification clears an escalation and re-raises it in
    // the same pass, and the clone still shows the old park.
    if queue
        .find(instance, &record.reference)
        .is_some_and(|current| {
            current.status == "escalated" && current.escalation_reason.as_deref() == Some(reason)
        })
    {
        return;
    }
    queue.escalate(
        instance,
        &record.reference,
        reason,
        Some(question),
        fingerprint,
    );
    queue.append_audit(
        instance,
        &record.reference,
        &format!(
            "autonomous escalation mode={} forge={} action={action} rule={} ocr={ocr} reason={reason}",
            audit_mode(dry_run),
            record.backend,
            rule.unwrap_or("none"),
        ),
    );
}

/// Apply the shared gate: escalations persist reason, question,
/// fingerprint, and an audit entry; holds only log. True means
/// the stage may proceed to its adapter transport.
/// `already_recorded` overrides the dedup read for stages whose
/// history action name differs from the gated act (the
/// accept-trivial grace comment records as `accept`).
#[allow(clippy::too_many_arguments)]
pub fn apply_autonomous_gate(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    snapshot: &SignalSnapshot,
    verdict: &Classification,
    action: &str,
    fingerprint: &str,
    dry_run: &DryRun,
    already_recorded: Option<bool>,
) -> Option<&'static str> {
    let already = already_recorded
        .unwrap_or_else(|| queue.action_recorded(instance, &record.reference, action, fingerprint));
    match autonomous_gate(record, snapshot, verdict, action, already) {
        AutonomousGate::Act(ocr) => Some(ocr),
        AutonomousGate::Hold(reason) => {
            eprintln!(
                "review queue: autonomous {action} on {} ({}) holds: {reason}",
                record.reference, record.backend
            );
            None
        }
        AutonomousGate::Escalate(reason, question) => {
            escalate_autonomous(
                queue,
                instance,
                record,
                action,
                verdict.rule.as_deref(),
                ocr_state(record, snapshot),
                &reason,
                &question,
                fingerprint,
                dry_run,
            );
            None
        }
    }
}

/// Audit one landed, adopted, or planned autonomous act.
#[allow(clippy::too_many_arguments)]
pub fn audit_autonomous_act(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    action: &str,
    id: &str,
    rule: Option<&str>,
    ocr: &str,
    dry_run: &DryRun,
) {
    queue.append_audit(
        instance,
        &record.reference,
        &format!(
            "autonomous act mode={} forge={} action={action} id={id} rule={} ocr={ocr} head={}",
            audit_mode(dry_run),
            record.backend,
            rule.unwrap_or("none"),
            if record.head.is_empty() {
                record
                    .binding
                    .as_ref()
                    .and_then(|b| b.source_commit.as_deref())
                    .unwrap_or("none")
            } else {
                &record.head
            },
        ),
    );
}

/// The evidence lines one prepared act carries: rule,
/// signals, OCR state, binding/head, authority, and the
/// caps/budget the act judged under. Never submission
/// text or embargoed detail.
#[allow(clippy::too_many_arguments)]
pub fn prepared_evidence(
    record: &ReviewRecord,
    snapshot: &SignalSnapshot,
    verdict: &Classification,
    ocr: &str,
    authority: &str,
    budget_line: &str,
) -> Vec<String> {
    vec![
        format!(
            "rule: {} tier: {} action: {}",
            verdict.rule.as_deref().unwrap_or("none"),
            verdict.tier,
            verdict.action
        ),
        format!("reason: {}", verdict.reason),
        format!(
            "signals: validator={} rules={} build={} review={} read_errors={}",
            snapshot.validator.status,
            snapshot.validator.rules.join(","),
            snapshot.build.status,
            snapshot.review.state,
            snapshot.read_errors.len()
        ),
        format!(
            "ocr: {ocr} verdict: {}",
            record.verdict.as_deref().unwrap_or("none")
        ),
        format!(
            "head: {} binding: {}@{} -> {}@{}",
            if record.head.is_empty() {
                "none"
            } else {
                &record.head
            },
            record
                .binding
                .as_ref()
                .map(|b| b.source_repository.as_str())
                .unwrap_or("none"),
            record
                .binding
                .as_ref()
                .and_then(|b| b.source_commit.as_deref())
                .unwrap_or("none"),
            record
                .binding
                .as_ref()
                .map(|b| b.target_repository.as_str())
                .unwrap_or("none"),
            record
                .binding
                .as_ref()
                .and_then(|b| b.target_commit.as_deref())
                .unwrap_or("none"),
        ),
        format!("authority: {authority}"),
        format!("caps/budget: {budget_line}"),
    ]
}

/// What `approved_prepared` found: the standing approved
/// preparation (or none), or a stale approval it cleared
/// and escalated — the caller counts the escalation, never
/// a skip, so the outcome is named rather than folded
/// into an outer `None` every arm must remember to read
/// as an escalation.
pub enum ApprovedPrepared {
    Standing(Option<Box<super::PreparedReviewAction>>),
    Escalated,
}

/// The standing approved preparation for this act, if a
/// human clicked it and it still binds the current
/// fingerprint. An approved preparation whose fingerprint
/// moved — or whose kind is not the act this arm judged,
/// so the current classification no longer asks for the
/// approved act — is stale: it clears and escalates, never
/// posts and never stands silently. The escalation parks
/// on `escalation_fingerprint` (the classification
/// fingerprint `record_is_parked` compares), which is not
/// always the preparation's own binding fingerprint: the
/// follow-up preparation binds the content fingerprint
/// the grace seeded, while its escalation must park on
/// the classification fingerprint or an unchanged
/// approved snapshot re-opens it next cycle.
#[allow(clippy::too_many_arguments)]
pub fn approved_prepared(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    kind: &str,
    fingerprint: &str,
    escalation_fingerprint: &str,
    ocr: &str,
    dry_run: &DryRun,
) -> ApprovedPrepared {
    let Some(prepared) = queue
        .find(instance, &record.reference)
        .and_then(|current| current.prepared_action.clone())
    else {
        return ApprovedPrepared::Standing(None);
    };
    if !prepared.is_approved() || !prepared.is_executable() {
        return ApprovedPrepared::Standing(None);
    }
    if prepared.kind == kind && prepared.fingerprint == fingerprint {
        return ApprovedPrepared::Standing(Some(Box::new(prepared)));
    }
    let stale_kind = prepared.kind.clone();
    queue.clear_prepared(
        instance,
        &record.reference,
        &stale_kind,
        &prepared.fingerprint,
        &format!(
            "prepared {stale_kind} refused: {} since approval (stale)",
            if stale_kind == kind {
                "fingerprint moved"
            } else {
                "the judged act changed"
            }
        ),
    );
    escalate_autonomous(
        queue,
        instance,
        record,
        kind,
        record.matched_rule.as_deref(),
        ocr,
        "approved prepared action is stale: the snapshot moved since approval",
        "The prepared act no longer binds the current snapshot; what does a human decide?",
        escalation_fingerprint,
        dry_run,
    );
    ApprovedPrepared::Escalated
}

/// Whether an already-landed act may be adopted into the
/// action history without a click: agent trust records it
/// as before, and an approved preparation finishes through
/// adoption after a crash between post and save. Audit or
/// human trust without the click prepares/escalates first
/// instead — adoption recording and any grace seed it
/// carries wait for the human.
pub fn adoption_may_record(trust: crate::config::TrustMode, approved: bool) -> bool {
    trust == crate::config::TrustMode::Agent || approved
}

/// What the trust checkpoint decided at the transport
/// point of one arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustCheckpoint {
    /// Execute through the arm transport now.
    Act,
    /// Prepared for the human; no forge mutation.
    Prepared,
    /// Escalated for the human; no forge mutation.
    Escalated,
    /// The human dismissed this exact preparation; no
    /// forge mutation and nothing re-prepared.
    Suppressed,
}

/// The trust checkpoint every autonomous transport site
/// passes immediately before acting, after the gate,
/// rechecks, authority, and budget: agent acts, audit
/// prepares the exact body with its evidence (an approved
/// preparation acts), human escalates. No arm reaches its
/// transport without this returning `Act`. The preparation
/// binds `fingerprint`; a human-trust escalation parks on
/// `escalation_fingerprint` (the classification
/// fingerprint, see `approved_prepared`) — the two differ
/// where the preparation binds a narrower identity than
/// the classification, as the follow-up's content
/// fingerprint does.
#[allow(clippy::too_many_arguments)]
pub fn trust_checkpoint(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    kind: &str,
    body: &str,
    fingerprint: &str,
    escalation_fingerprint: &str,
    evidence: Vec<String>,
    grace: Option<(&str, u64)>,
    approver: Option<&str>,
    approved: bool,
    trust: crate::config::TrustMode,
    ocr: &str,
    dry_run: &DryRun,
) -> TrustCheckpoint {
    use crate::config::TrustMode;
    // The checkpoint is the transport boundary: hold
    // the caller's snapshot to the published restriction
    // here, so a trust flip landing mid-stage binds the
    // next act whichever arm reaches it.
    let trust = trust.safer(queue.trust().review);
    match trust {
        TrustMode::Agent => TrustCheckpoint::Act,
        TrustMode::Audit if approved => TrustCheckpoint::Act,
        TrustMode::Audit => {
            queue.prepare_action(
                instance,
                &record.reference,
                super::PreparedReviewAction {
                    kind: kind.to_string(),
                    body: body.to_string(),
                    fingerprint: fingerprint.to_string(),
                    revision: String::new(),
                    state: "pending".to_string(),
                    evidence,
                    created_at: String::new(),
                    grace_tier: grace.map(|(tier, _)| tier.to_string()),
                    grace_days: grace.map(|(_, days)| days),
                    edited: false,
                    approved_at: None,
                    approver: approver.map(str::to_string),
                },
            );
            let standing = queue
                .find(instance, &record.reference)
                .and_then(|record| record.prepared_action.as_ref())
                .is_some_and(|prepared| {
                    prepared.kind == kind && prepared.fingerprint == fingerprint
                });
            if standing {
                TrustCheckpoint::Prepared
            } else {
                TrustCheckpoint::Suppressed
            }
        }
        TrustMode::Human => {
            escalate_autonomous(
                queue,
                instance,
                record,
                kind,
                record.matched_rule.as_deref(),
                ocr,
                &format!("trust.review is human: {kind} needs a human"),
                &format!("A human must judge this {kind}; what is the decision?"),
                escalation_fingerprint,
                dry_run,
            );
            TrustCheckpoint::Escalated
        }
    }
}

/// After an act lands (posted, adopted as already landed,
/// planned in shadow, or its grace seeded): clear the
/// standing preparation for it. An approved preparation
/// finishes as human-approved; under agent trust a pending
/// preparation the human never clicked is superseded by the
/// autonomous act, so switching audit to agent never leaves
/// it visible beside the landed act. Audit/human trust
/// without the click keeps it standing.
pub fn finish_prepared_after_act(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    kind: &str,
    fingerprint: &str,
    approved: bool,
    trust: crate::config::TrustMode,
) {
    let trust = trust.safer(queue.trust().review);
    if approved {
        finish_approved_prepared(queue, instance, record, kind, fingerprint);
    } else if trust == crate::config::TrustMode::Agent {
        queue.clear_prepared(
            instance,
            &record.reference,
            kind,
            fingerprint,
            &format!("prepared {kind} superseded by autonomous act (agent trust)"),
        );
    }
}

/// After an approved preparation executes (or is adopted
/// as already landed): clear it and audit the
/// human-approved act beside the arm's own audit line.
pub fn finish_approved_prepared(
    queue: &mut ReviewQueue,
    instance: &str,
    record: &ReviewRecord,
    kind: &str,
    fingerprint: &str,
) {
    queue.clear_prepared(
        instance,
        &record.reference,
        kind,
        fingerprint,
        &format!("human-approved prepared {kind} executed (audit trust)"),
    );
}

/// The caps/budget evidence line for one prepared act.
pub fn budget_evidence(
    budget: &super::ActionBudget,
    kind: super::ReviewActionKind,
    config: &crate::config::Config,
    queue: &ReviewQueue,
) -> String {
    format!(
        "kind={} run spent={} run cap={} today={} day cap={} canary pending={}",
        kind.name(),
        budget.used_this_run(kind),
        super::format_cap(kind.run_cap(config)),
        super::today_action_usage(&queue.records).count(kind),
        super::format_cap(kind.day_cap(config)),
        budget.canary_pending(kind, queue),
    )
}
