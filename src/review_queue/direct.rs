//! The direct-forge (GitHub/GitLab) autonomous wiring: thin
//! adapters over the shared review core in the parent module.
//! The parent re-exports every public name, so callers keep the
//! `crate::review_queue::` spelling.

use super::{
    ActionBudget, ApprovedPrepared, AuthorSignal, BuildSignal, CanaryAction, CheckEntry,
    DiffSignal, GateHit, LockFlow, LockOutcome, PackageSignal, PreparedReviewActionScope,
    ReviewActionKind, ReviewBinding, ReviewEntry, ReviewQueue, ReviewRecord, ReviewSignal, Ruleset,
    ServerSignal, SignalSnapshot, TrustCheckpoint, ValidatorSignal, adoption_may_record,
    apply_autonomous_gate, approved_prepared, audit_autonomous_act, budget_evidence,
    check_body_size, check_comment_body, classification_fingerprint, classify, escalate_autonomous,
    finish_prepared_after_act, prepared_evidence, reference_target_number, triage_comment_body,
    trust_checkpoint, with_record_lock,
};
use crate::config::Config;
use crate::dry_run::DryRun;
use crate::queue::now_iso;
use crate::sources::github::GitHubSource;
use crate::sources::gitlab::GitLabSource;
use crate::sources::{DirectDetail, ForgeKind, SourceError};

/// The most direct detail reads one refresh spends, across
/// both forges: bounded like every other poll leg, and a
/// record past the bound keeps its stale snapshot, which
/// classification and the stages refuse (fail-closed), never
/// a guessed fresh one.
pub const DIRECT_DETAIL_BUDGET: usize = 50;

/// Parse a direct record reference into (target, number):
/// `github:owner/repo#7`, `gitlab:group/project!7`.
fn direct_reference(record: &ReviewRecord) -> Option<(String, u64)> {
    // Direct arms serve GitHub/GitLab only; the shared
    // reference parser also names Gitea targets for scope.
    if !matches!(record.backend.as_str(), "github" | "gitlab") {
        return None;
    }
    reference_target_number(record)
}

/// The shared snapshot for one direct detail read. Checks map
/// onto the build signal, approvals/reviews onto the review
/// signal, the validator is not-applicable, and the diff is
/// unknown — a direct record never claims version-bump or
/// trivial. Unknown draft/mergeable stay unknown in the
/// record fields; the snapshot draft bool is true only when
/// the forge said draft.
pub(super) fn direct_snapshot(
    target: &str,
    detail: &DirectDetail,
    freshness: &str,
    config: &Config,
    forge: ForgeKind,
) -> SignalSnapshot {
    let mut read_errors = Vec::new();
    if detail.head.is_empty() {
        read_errors.push("head: unread".to_string());
    }
    if detail.review_state.is_empty() {
        read_errors.push("review: unread".to_string());
    }
    if detail.check_state.is_empty() || detail.check_state == "stale" {
        read_errors.push("checks: unread or stale".to_string());
    }
    let build_status = match detail.check_state.as_str() {
        "success" => "all_green",
        "failed" => "any_failed",
        "pending" => "building",
        "none" => "unknown",
        _ => "unknown",
    };
    let package = crate::ident::last_segment_package(target).to_string();
    let scope = config.prepare_scope(forge);
    // Excluded is the exclusions list naming the bare package,
    // the same `excludes_name` reading the OBS/Gitea snapshot
    // records per action — never "not on the watch list": an
    // unwatched target admitted by a bare-package/active-entry
    // path is not excluded, and a watched target the
    // exclusions name is.
    let excluded = scope.excludes_name(&package);
    SignalSnapshot {
        read_at: now_iso(),
        freshness: freshness.to_string(),
        target_repository: target.to_string(),
        target_branch: None,
        build: BuildSignal {
            status: build_status.to_string(),
            cells: Vec::new(),
            target_status: "unknown".to_string(),
            target_reason: None,
            reason: (build_status == "unknown")
                .then(|| format!("check state {}", detail.check_state)),
        },
        review: ReviewSignal {
            state: if detail.review_state.is_empty() {
                "unknown".to_string()
            } else {
                detail.review_state.clone()
            },
            reviews: detail
                .reviews
                .iter()
                .map(|review| ReviewEntry {
                    reviewer: review.reviewer.clone(),
                    state: review.state.clone(),
                    when: review.when.clone(),
                    event_id: review.event_id,
                    commit_id: review.commit_id.clone(),
                })
                .collect(),
            head_commit: (!detail.head.is_empty()).then(|| detail.head.clone()),
            reason: None,
        },
        diff: DiffSignal::unknown(Some("direct forge: no diff signal".to_string())),
        author: AuthorSignal {
            author: detail.author.clone(),
            is_own_filing: None,
            is_package_maintainer: None,
            first_time_submitter: None,
        },
        package: PackageSignal {
            package,
            is_excluded: Some(excluded),
            is_core: None,
            is_security: None,
            cve_ids: Vec::new(),
        },
        server: ServerSignal {
            status: detail.state.clone(),
            draft: detail.draft == Some(true),
            mergeable: detail.mergeable,
        },
        validator: ValidatorSignal::not_applicable(),
        read_errors,
        stamp_inputs: None,
        action_count: 1,
        action_diffs: Vec::new(),
        action_targets: vec![target.to_string()],
    }
}

/// Apply one direct detail read to its record: head binding,
/// asks, assignees, review/check state, draft/mergeable, and
/// the fresh snapshot move together.
pub(super) fn apply_direct_detail(
    queue: &mut ReviewQueue,
    instance: &str,
    reference: &str,
    target: &str,
    detail: &DirectDetail,
    snapshot: SignalSnapshot,
) {
    if let Some(i) = queue.position(instance, reference) {
        let record = &mut queue.records[i];
        // A head/binding move drops the graded verdict: the
        // stamp binds the old content, and the fresh snapshot
        // must never inherit a PASS graded on it.
        let new_binding = ReviewBinding {
            source_repository: target.to_string(),
            source_commit: (!detail.head.is_empty()).then(|| detail.head.clone()),
            target_repository: target.to_string(),
            target_commit: None,
        };
        let binding_moved = record
            .binding
            .as_ref()
            .is_some_and(|old| !old.matches_after_pin_merge(&new_binding));
        let head_moved =
            !record.head.is_empty() && !detail.head.is_empty() && record.head != detail.head;
        if binding_moved || head_moved {
            record.clear_verdict_on_head_move();
        }
        record.head = detail.head.clone();
        record.title = if detail.title.is_empty() {
            record.title.clone()
        } else {
            detail.title.clone()
        };
        record.author = if detail.author.is_empty() {
            record.author.clone()
        } else {
            detail.author.clone()
        };
        record.asked_reviewers = detail.asked_reviewers.clone();
        record.asked_teams = detail.asked_teams.clone();
        record.assignees = detail.assignees.clone();
        record.draft = detail.draft;
        record.mergeable = detail.mergeable;
        record.review_state = detail.review_state.clone();
        // The sha claims only a state actually read at this
        // head: an unread review/check state binds no sha.
        record.review_sha = if detail.review_state.is_empty() {
            String::new()
        } else {
            detail.head.clone()
        };
        record.reviews = snapshot.review.reviews.clone();
        record.check_state = detail.check_state.clone();
        record.check_sha = if detail.check_state.is_empty() || detail.check_state == "stale" {
            String::new()
        } else {
            detail.head.clone()
        };
        record.checks = detail
            .checks
            .iter()
            .map(|check| CheckEntry {
                name: check.name.clone(),
                app: check.app.clone(),
                state: check.state.clone(),
                when: check.when.clone(),
                event_id: check.event_id,
            })
            .collect();
        record.binding = Some(new_binding);
        record.last_checked = now_iso();
    }
    if let Ok(value) = serde_json::to_value(&snapshot) {
        queue.set_signal_snapshot(instance, reference, value);
    }
}

/// One direct arm: a forge host plus its transport adapter.
enum DirectArm<'a> {
    GitHub(&'a GitHubSource<'a>),
    GitLab(&'a GitLabSource<'a>),
}

impl DirectArm<'_> {
    fn forge(&self) -> ForgeKind {
        match self {
            DirectArm::GitHub(_) => ForgeKind::GitHub,
            DirectArm::GitLab(_) => ForgeKind::GitLab,
        }
    }
    fn host(&self) -> &str {
        match self {
            DirectArm::GitHub(source) => source.host(),
            DirectArm::GitLab(source) => source.host(),
        }
    }
    fn detail(&self, target: &str, number: u64) -> Result<DirectDetail, SourceError> {
        match self {
            DirectArm::GitHub(source) => {
                let (owner, repo) = target
                    .split_once('/')
                    .ok_or_else(|| SourceError::WrongResponse("github target unread".into()))?;
                source.detail(owner, repo, number)
            }
            DirectArm::GitLab(source) => source.detail(target, number),
        }
    }
    fn acting_identity(&self) -> Result<String, SourceError> {
        match self {
            DirectArm::GitHub(source) => source.acting_identity(),
            DirectArm::GitLab(source) => source.acting_identity(),
        }
    }
    fn act(
        &self,
        request_changes: bool,
        target: &str,
        number: u64,
        head: &str,
        body: &str,
    ) -> Result<u64, SourceError> {
        match self {
            DirectArm::GitHub(source) => {
                let (owner, repo) = target
                    .split_once('/')
                    .ok_or_else(|| SourceError::WrongResponse("github target unread".into()))?;
                if request_changes {
                    source.request_changes(owner, repo, number, head, body)
                } else {
                    source.comment(owner, repo, number, head, body)
                }
            }
            DirectArm::GitLab(source) => {
                let project_id = source.resolve_project(target)?;
                if request_changes {
                    source.request_changes(project_id, number, head, body)
                } else {
                    source.comment(project_id, number, head, body)
                }
            }
        }
    }
    fn find_own_act(
        &self,
        request_changes: bool,
        target: &str,
        number: u64,
        head: &str,
        body: &str,
        acting: &str,
    ) -> Result<Option<u64>, SourceError> {
        match self {
            DirectArm::GitHub(source) => {
                let (owner, repo) = target
                    .split_once('/')
                    .ok_or_else(|| SourceError::WrongResponse("github target unread".into()))?;
                source.find_own_act(request_changes, owner, repo, number, head, body, acting)
            }
            DirectArm::GitLab(source) => source.find_own_act(target, number, body, acting),
        }
    }
    fn act_exists(
        &self,
        request_changes: bool,
        target: &str,
        number: u64,
        head: &str,
        id: u64,
        acting: &str,
    ) -> Result<bool, SourceError> {
        match self {
            DirectArm::GitHub(source) => {
                let (owner, repo) = target
                    .split_once('/')
                    .ok_or_else(|| SourceError::WrongResponse("github target unread".into()))?;
                source.act_exists(request_changes, owner, repo, number, head, id, acting)
            }
            DirectArm::GitLab(source) => source.act_exists(target, number, id, acting),
        }
    }
    /// Authority from a fresh detail: the acting identity is
    /// an asked reviewer, an assignee, or (comment only) the
    /// author; a GitHub team ask authorizes only when a
    /// membership read proves it. A failed membership read is
    /// an error — fail-closed, never assumed.
    fn authority(
        &self,
        target: &str,
        detail: &DirectDetail,
        acting: &str,
        request_changes: bool,
    ) -> Result<bool, SourceError> {
        let forge = self.forge();
        let prepared = forge.normalize_login(acting);
        let named = detail
            .asked_reviewers
            .iter()
            .chain(detail.assignees.iter())
            .any(|login| forge.login_matches_prepared(login, &prepared));
        if named {
            return Ok(true);
        }
        if !request_changes && forge.login_matches_prepared(&detail.author, &prepared) {
            return Ok(true);
        }
        if let DirectArm::GitHub(source) = self {
            for team in &detail.asked_teams {
                // The target owner is the team org.
                let org = target.split('/').next().unwrap_or_default();
                if !org.is_empty() && source.is_team_member(org, team, acting)? {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
}

/// Note a direct-forge auth rejection once: the rejected
/// credential is never presented again this cycle.
fn note_direct_auth_rejection(error: &SourceError) {
    if matches!(error, SourceError::AuthRejected(_)) {
        crate::error::note_auth_rejection(error.to_string());
    }
}

fn direct_arms<'a>(
    github: &'a [GitHubSource<'a>],
    gitlab: &'a [GitLabSource<'a>],
) -> Vec<DirectArm<'a>> {
    github
        .iter()
        .map(DirectArm::GitHub)
        .chain(gitlab.iter().map(DirectArm::GitLab))
        .collect()
}

/// The live direct arms for the shared budget: (host, backend)
/// per configured source, registered before any acting stage
/// spends so a direct canary never reads as retired.
pub fn direct_live_arms(
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
) -> Vec<(String, String)> {
    direct_arms(github, gitlab)
        .iter()
        .map(|arm| (arm.host().to_string(), arm.forge().as_str().to_string()))
        .collect()
}

/// True when a fresh detail shows the item assigned to
/// someone else: assignees named, the acting login not
/// among them, and not the login's own filing (a
/// changes-requested own pull request queues whatever
/// its assignees). That is the assignee's work, never
/// the reviewer's queue.
fn assigned_to_someone_else(detail: &DirectDetail, acting: &str, forge: ForgeKind) -> bool {
    let prepared = forge.normalize_login(acting);
    !detail.assignees.is_empty()
        && !detail
            .assignees
            .iter()
            .any(|login| forge.login_matches_prepared(login, &prepared))
        && !forge.login_matches_prepared(&detail.author, &prepared)
}

/// Retire one record a fresh detail showed assigned to
/// someone else: terminal, escalated or not, with the
/// assignees named in the audit trail. Returns true
/// when the record retired.
fn retire_assigned_elsewhere(
    queue: &mut ReviewQueue,
    instance: &str,
    reference: &str,
    detail: &DirectDetail,
) -> bool {
    if !queue.mark_terminal(instance, reference) {
        return false;
    }
    if let Some(i) = queue.position(instance, reference) {
        queue.records[i].audit_log.push(format!(
            "{}: assigned to {} on the forge; marked terminal",
            now_iso(),
            detail.assignees.join(", ")
        ));
    }
    true
}

/// Refresh GitHub/GitLab records with a live detail read each,
/// bounded by `DIRECT_DETAIL_BUDGET`, storing the shared
/// snapshot classification and the stages judge. A fresh
/// detail showing the item assigned to someone else
/// retires the record terminal, escalated or not: that
/// is the assignee's work. A failed read stores an
/// unknown snapshot with the failure named
/// (the failed-read rule escalates); an auth rejection stops
/// the leg and is noted, never retried.
///
/// The budget is starvation-free: out-of-scope records never
/// consume it, arms round-robin so one forge cannot fill it
/// alone, and within an arm the longest-unrefreshed detail
/// goes first (`last_detail_refresh` oldest first; priority —
/// actionable, then unclassified, then escalated — only
/// breaks ties among equally stale records). The rotation key
/// is the detail-refresh stamp, never `last_checked`: daemon
/// ingest upserts every listed record and bumps `last_checked`
/// immediately before this refresh, so a key ingest bumps
/// collapses to priority + reference and the same first page
/// re-fills the budget every cycle. Only this refresh writes
/// the stamp, monotonically per attempt, so a refreshed or
/// already-acted record goes to the tail and every in-scope
/// record refreshes within ceil(records / budget) cycles,
/// escalated included — the human owns those, but a fresh
/// snapshot is still what lets reconciliation clear the
/// escalation.
#[allow(clippy::too_many_arguments)]
pub fn refresh_direct_signals(
    config: &Config,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut ReviewQueue,
    freshness: &str,
) -> (usize, usize) {
    let arms = direct_arms(github, gitlab);
    let scope = PreparedReviewActionScope::new(config, queue.store.entries());
    // Per-arm candidate queues, priority then rotation order.
    let mut per_arm: Vec<std::collections::VecDeque<ReviewRecord>> = arms
        .iter()
        .map(|arm| {
            let backend = arm.forge().as_str();
            let mut targets: Vec<ReviewRecord> = queue
                .entries()
                .iter()
                .filter(|record| {
                    record.backend == backend
                        && record.instance == arm.host()
                        && record.status != "terminal"
                        && record.human_decision.is_none()
                        && scope.in_scope(record)
                        && direct_reference(record).is_some()
                })
                .cloned()
                .collect();
            targets.sort_by(|a, b| {
                let priority = |record: &ReviewRecord| match record.status.as_str() {
                    "escalated" => 2u8,
                    _ if matches!(
                        record.action.as_deref(),
                        Some("comment" | "request-changes")
                    ) =>
                    {
                        0
                    }
                    _ => 1,
                };
                // Detail-refresh age is the rotation: priority
                // is only a tiebreak, so a budget-full of
                // actionable records cannot starve the tail.
                a.last_detail_refresh
                    .parse::<u64>()
                    .unwrap_or(0)
                    .cmp(&b.last_detail_refresh.parse::<u64>().unwrap_or(0))
                    .then_with(|| priority(a).cmp(&priority(b)))
                    .then_with(|| a.reference.cmp(&b.reference))
            });
            targets.into()
        })
        .collect();
    let mut refreshed = 0usize;
    let mut failed = 0usize;
    let mut budget = DIRECT_DETAIL_BUDGET;
    // Monotonic rotation stamps: strictly increasing per
    // attempt, past every stamp already stored and past the
    // wall clock, so rapid same-second cycles still rotate
    // instead of tying on the epoch second.
    let mut next_stamp = queue
        .entries()
        .iter()
        .filter_map(|record| record.last_detail_refresh.parse::<u64>().ok())
        .max()
        .unwrap_or(0)
        .max(now_iso().parse::<u64>().unwrap_or(0));
    // The acting identity per arm, resolved lazily and
    // once: only a detail naming assignees needs it to
    // judge assigned-elsewhere, and an unreadable
    // identity retires nothing (absence of proof).
    let mut identities: Vec<Option<Option<String>>> = vec![None; arms.len()];
    while budget > 0 && !crate::error::auth_rejection_noted() {
        let mut progressed = false;
        for (arm_index, arm) in arms.iter().enumerate() {
            if budget == 0 || crate::error::auth_rejection_noted() {
                break;
            }
            let Some(record) = per_arm[arm_index].pop_front() else {
                continue;
            };
            progressed = true;
            let Some((target, number)) = direct_reference(&record) else {
                continue;
            };
            budget -= 1;
            next_stamp += 1;
            let stamp = next_stamp.to_string();
            match arm.detail(&target, number) {
                Ok(detail) => {
                    let snapshot =
                        direct_snapshot(&target, &detail, freshness, config, arm.forge());
                    if !snapshot.read_errors.is_empty() {
                        failed += 1;
                    }
                    apply_direct_detail(
                        queue,
                        &record.instance,
                        &record.reference,
                        &target,
                        &detail,
                        snapshot,
                    );
                    if let Some(i) = queue.position(&record.instance, &record.reference) {
                        queue.records[i].last_detail_refresh = stamp;
                    }
                    if !detail.assignees.is_empty() {
                        if identities[arm_index].is_none() {
                            identities[arm_index] = Some(match arm.acting_identity() {
                                Ok(acting) => Some(acting),
                                Err(error) => {
                                    note_direct_auth_rejection(&error);
                                    None
                                }
                            });
                        }
                        if let Some(Some(acting)) = &identities[arm_index]
                            && assigned_to_someone_else(&detail, acting, arm.forge())
                        {
                            retire_assigned_elsewhere(
                                queue,
                                &record.instance,
                                &record.reference,
                                &detail,
                            );
                        }
                    }
                    refreshed += 1;
                }
                Err(error) => {
                    note_direct_auth_rejection(&error);
                    let mut snapshot = SignalSnapshot::unknown(vec![format!("detail: {error}")]);
                    snapshot.freshness = freshness.to_string();
                    snapshot.target_repository = target.clone();
                    if let Ok(value) = serde_json::to_value(&snapshot) {
                        queue.set_signal_snapshot(&record.instance, &record.reference, value);
                    }
                    // A failed attempt spent budget too: it
                    // stamps and rotates like a landed read, so
                    // a permanently failing head cannot re-fill
                    // the budget ahead of the tail.
                    if let Some(i) = queue.position(&record.instance, &record.reference) {
                        queue.records[i].last_detail_refresh = stamp;
                    }
                    refreshed += 1;
                    failed += 1;
                }
            }
        }
        if !progressed {
            break;
        }
    }
    (refreshed, failed)
}

/// Verify this arm's share of the kind's canary by re-reading
/// each canary act it holds; verified only when every one is
/// still ours on the server. An unread act leaves the arm
/// unverified (the kind stays paused), never assumed landed.
/// An acting-identity auth rejection is noted like every
/// other direct read: the rejected credential is presented
/// once, never again by the stage that follows.
fn verify_direct_canary(
    arm: &DirectArm<'_>,
    kind: ReviewActionKind,
    queue: &ReviewQueue,
    budget: &ActionBudget,
) {
    let backend = arm.forge().as_str();
    let mine: Vec<CanaryAction> = budget
        .canary_actions(kind, queue)
        .into_iter()
        .filter(|action| action.instance == arm.host() && action.backend == backend)
        .collect();
    if mine.is_empty() {
        return;
    }
    let acting = match arm.acting_identity() {
        Ok(acting) => acting,
        Err(error) => {
            note_direct_auth_rejection(&error);
            budget.set_canary_verified(kind, arm.host(), backend, false);
            return;
        }
    };
    let request_changes = kind == ReviewActionKind::RequestChanges;
    let mut verified = true;
    for action in &mine {
        if crate::error::auth_rejection_noted() {
            verified = false;
            break;
        }
        let Some(record) = queue.find(&action.instance, &action.reference) else {
            verified = false;
            continue;
        };
        let Some((target, number)) = direct_reference(record) else {
            verified = false;
            continue;
        };
        let Ok(id) = action.id.parse::<u64>() else {
            verified = false;
            continue;
        };
        match arm.act_exists(request_changes, &target, number, &record.head, id, &acting) {
            Ok(true) => {}
            Ok(false) => verified = false,
            Err(error) => {
                note_direct_auth_rejection(&error);
                verified = false;
            }
        }
    }
    budget.set_canary_verified(kind, arm.host(), backend, verified);
}

/// Joined direct canary verification: every direct arm's
/// share of the kind's canary verifies before any arm acts —
/// the pipeline runs this before the OBS/Gitea stage, and
/// `direct_stage` runs it before its own arms, so a canary
/// held by a later forge (GitLab) or a direct forge never
/// starves an earlier one (OBS/Gitea, GitHub) for the day.
/// A genuinely unverifiable canary still pauses the kind:
/// that is the fail-closed pause, not starvation.
pub fn verify_direct_canaries(
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &ReviewQueue,
    budget: &ActionBudget,
    kind: ReviewActionKind,
) {
    budget.add_live_arms(&direct_live_arms(github, gitlab));
    for arm in direct_arms(github, gitlab) {
        if crate::error::auth_rejection_noted() {
            break;
        }
        verify_direct_canary(&arm, kind, queue, budget);
    }
}

/// The shared direct stage driver: comment or request-changes
/// on GitHub/GitLab records through the same gate, caps,
/// dedup, canary, authority, escalation, and audit as the
/// OBS/Gitea arms. Returns (acted, planned, prepared,
/// skipped, failed, escalated, suppressed): an escalation
/// or a dismissed-preparation suppression counts apart
/// from a skip, like the OBS/Gitea stage reports.
#[allow(clippy::too_many_arguments)]
pub fn direct_stage(
    config: &Config,
    github: &[GitHubSource<'_>],
    gitlab: &[GitLabSource<'_>],
    queue: &mut ReviewQueue,
    ruleset: &Ruleset,
    dry_run: &DryRun,
    budget: &ActionBudget,
    freshness: Option<&str>,
    now: u64,
    request_changes: bool,
) -> (usize, usize, usize, usize, usize, usize, usize) {
    let action = if request_changes {
        "request-changes"
    } else {
        "comment"
    };
    let kind = if request_changes {
        ReviewActionKind::RequestChanges
    } else {
        ReviewActionKind::Comment
    };
    budget.add_live_arms(&direct_live_arms(github, gitlab));
    // Joined verification across both direct forges before
    // any direct arm acts (see `verify_direct_canaries`).
    verify_direct_canaries(github, gitlab, queue, budget, kind);
    let scope = PreparedReviewActionScope::new(config, queue.store.entries());
    queue.store.set_trust(config.trust);
    let mut acted = 0usize;
    let mut planned = 0usize;
    let mut prepared = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;
    let mut escalated = 0usize;
    let mut suppressed = 0usize;
    for arm in direct_arms(github, gitlab) {
        if crate::error::auth_rejection_noted() {
            break;
        }
        let backend = arm.forge().as_str();
        let targets: Vec<ReviewRecord> = queue
            .entries()
            .iter()
            .filter(|record| {
                record.backend == backend
                    && record.instance == arm.host()
                    && record.status != "terminal"
                    // Escalated records are the human's, like
                    // ArmSetup on OBS/Gitea: targeting them
                    // re-escalates/re-notifies every cycle and
                    // can act without the escalation clearing.
                    && record.status != "escalated"
                    && record.human_decision.is_none()
                    && record.action.as_deref() == Some(action)
                    && scope.in_scope(record)
            })
            .cloned()
            .collect();
        if targets.is_empty() {
            continue;
        }
        let acting = match arm.acting_identity() {
            Ok(acting) => acting,
            Err(error) => {
                note_direct_auth_rejection(&error);
                eprintln!(
                    "review queue: cannot resolve acting identity on {backend} {}; skipping arm (authority unverifiable)",
                    arm.host()
                );
                skipped += targets.len();
                continue;
            }
        };
        for record in &targets {
            if crate::error::auth_rejection_noted() {
                break;
            }
            // Shared pre-act core: cooldown, snapshot, freshness,
            // verdict re-derive, fingerprint — the geectl
            // reference parse is the only arm-specific part of
            // `pre_act_check`, replaced here by the direct
            // reference parse.
            if record.status != "actioned" && ReviewQueue::cooldown_active(record, now) {
                skipped += 1;
                continue;
            }
            let Some(stored) = &record.signal_snapshot else {
                skipped += 1;
                continue;
            };
            let Ok(snapshot) = serde_json::from_value::<SignalSnapshot>(stored.clone()) else {
                skipped += 1;
                continue;
            };
            if let Some(token) = freshness
                && snapshot.freshness != token
            {
                skipped += 1;
                continue;
            }
            let verdict = classify(ruleset, &snapshot);
            if verdict.action != action
                || verdict.tier != record.tier
                || verdict.rule.as_deref() != record.matched_rule.as_deref()
            {
                skipped += 1;
                continue;
            }
            let fingerprint =
                classification_fingerprint(&ruleset.version, &snapshot, &record.binding);
            let Some((target, number)) = direct_reference(record) else {
                skipped += 1;
                continue;
            };
            let Some(ocr) = apply_autonomous_gate(
                queue,
                &record.instance,
                record,
                &snapshot,
                &verdict,
                action,
                &fingerprint,
                dry_run,
                None,
            ) else {
                skipped += 1;
                continue;
            };
            let approved = match approved_prepared(
                queue,
                &record.instance,
                record,
                action,
                &fingerprint,
                &fingerprint,
                ocr,
                dry_run,
            ) {
                ApprovedPrepared::Standing(approved) => approved,
                ApprovedPrepared::Escalated => {
                    escalated += 1;
                    continue;
                }
            };
            let body = approved
                .as_ref()
                .map(|prepared| prepared.body.clone())
                .unwrap_or_else(|| triage_comment_body(&snapshot, &verdict));
            if check_comment_body(&body)
                .and_then(|()| check_body_size(&body))
                .is_err()
            {
                skipped += 1;
                continue;
            }
            if queue.action_recorded(&record.instance, &record.reference, action, &fingerprint) {
                skipped += 1;
                continue;
            }
            // Fresh detail re-proof: still open at the exact
            // recorded head, not draft/conflicted/changes-
            // requested, and the acting identity holds authority.
            let detail = match arm.detail(&target, number) {
                Ok(detail) => detail,
                Err(error) => {
                    note_direct_auth_rejection(&error);
                    eprintln!(
                        "warning: cannot re-read {} on {backend} {}: {error}; skipping (never act unverified)",
                        record.reference,
                        arm.host()
                    );
                    skipped += 1;
                    continue;
                }
            };
            if detail.state != "open" || detail.head.is_empty() || detail.head != record.head {
                skipped += 1;
                continue;
            }
            // Assigned to someone else on the fresh read:
            // the assignee's work, retired terminal here
            // too when the refresh budget never reached
            // the record this cycle. Before draft/mergeable
            // holds: reassignment needs neither judged.
            if assigned_to_someone_else(&detail, &acting, arm.forge()) {
                retire_assigned_elsewhere(queue, &record.instance, &record.reference, &detail);
                skipped += 1;
                continue;
            }
            if detail.draft != Some(false) || detail.mergeable.is_none() {
                // Draft, or draft/mergeable still unknown on
                // the fresh read: hold, never act unread.
                skipped += 1;
                continue;
            }
            // Assigned to someone else on the fresh read:
            // the assignee's work, retired terminal here
            // too when the refresh budget never reached
            // the record this cycle.
            if assigned_to_someone_else(&detail, &acting, arm.forge()) {
                retire_assigned_elsewhere(queue, &record.instance, &record.reference, &detail);
                skipped += 1;
                continue;
            }
            if detail.mergeable == Some(false) || detail.review_state == "changes_requested" {
                let reason = if detail.mergeable == Some(false) {
                    "the submission conflicts with its base"
                } else {
                    "a reviewer already requested changes"
                };
                escalate_autonomous(
                    queue,
                    &record.instance,
                    record,
                    action,
                    verdict.rule.as_deref(),
                    ocr,
                    reason,
                    "A human must decide this submission; what is the decision?",
                    &fingerprint,
                    dry_run,
                );
                skipped += 1;
                continue;
            }
            if request_changes
                && arm
                    .forge()
                    .login_matches_prepared(&detail.author, &arm.forge().normalize_login(&acting))
            {
                escalate_autonomous(
                    queue,
                    &record.instance,
                    record,
                    action,
                    verdict.rule.as_deref(),
                    ocr,
                    "self-authored submission: autonomous request-changes refused",
                    "A human must review this self-authored submission.",
                    &fingerprint,
                    dry_run,
                );
                skipped += 1;
                continue;
            }
            match arm.authority(&target, &detail, &acting, request_changes) {
                Ok(true) => {}
                Ok(false) => {
                    eprintln!(
                        "review queue: no authority for autonomous {action} on {} ({backend}); skipping",
                        record.reference
                    );
                    skipped += 1;
                    continue;
                }
                Err(error) => {
                    note_direct_auth_rejection(&error);
                    skipped += 1;
                    continue;
                }
            }
            // Adoption: our own already-landed act with this
            // body/head, never while the canary is pending,
            // and never recorded pre-click under audit/human
            // trust (the checkpoint below prepares instead).
            // One bound review trust for the adoption
            // check and the recording finish, like the
            // request-changes adoption.
            let review_trust = queue.trust().review.safer(config.trust.review);
            if adoption_may_record(review_trust, approved.is_some())
                && !budget.canary_pending(kind, queue)
            {
                match arm.find_own_act(
                    request_changes,
                    &target,
                    number,
                    &record.head,
                    &body,
                    &acting,
                ) {
                    Ok(Some(existing)) => {
                        // The bound trust ratchets tighter
                        // across the fetch, like the sibling
                        // adoption sites that bind after
                        // theirs: a reload tightening agent
                        // to audit/human while the fetch was
                        // in flight records no adoption
                        // pre-click; the checkpoint below
                        // prepares instead.
                        let review_trust =
                            review_trust.safer(queue.trust().review.safer(config.trust.review));
                        if adoption_may_record(review_trust, approved.is_some()) {
                            queue.record_action(
                                &record.instance,
                                &record.reference,
                                action,
                                &existing.to_string(),
                                &fingerprint,
                            );
                            audit_autonomous_act(
                                queue,
                                &record.instance,
                                record,
                                action,
                                &existing.to_string(),
                                verdict.rule.as_deref(),
                                ocr,
                                dry_run,
                            );
                            finish_prepared_after_act(
                                queue,
                                &record.instance,
                                record,
                                action,
                                &fingerprint,
                                approved.is_some(),
                                review_trust,
                            );
                            skipped += 1;
                            continue;
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        note_direct_auth_rejection(&error);
                        skipped += 1;
                        continue;
                    }
                }
            }
            let flow = with_record_lock(
                &mut *queue,
                &record.instance,
                &record.reference,
                now,
                dry_run,
                true,
                |queue| {
                    if let Some(hit) = budget.gate(kind, queue) {
                        match hit {
                            GateHit::Cap(reason) => {
                                eprintln!(
                                    "warning: {reason}; skipping {action} on {}",
                                    record.reference
                                );
                            }
                            GateHit::CanaryPending => {
                                eprintln!(
                                    "warning: {action} canary pending verification; skipping {action} on {}",
                                    record.reference
                                );
                            }
                        }
                        skipped += 1;
                        return LockFlow::Next;
                    }
                    match trust_checkpoint(
                        queue,
                        &record.instance,
                        record,
                        action,
                        &body,
                        &fingerprint,
                        &fingerprint,
                        prepared_evidence(
                            record,
                            &snapshot,
                            &verdict,
                            ocr,
                            &format!("acting identity {acting}; head {}", record.head),
                            &budget_evidence(budget, kind, config, queue),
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
                            prepared += 1;
                            return LockFlow::Next;
                        }
                        TrustCheckpoint::Escalated => {
                            escalated += 1;
                            return LockFlow::Next;
                        }
                        TrustCheckpoint::Suppressed => {
                            suppressed += 1;
                            return LockFlow::Next;
                        }
                    }
                    if !dry_run.allow(&format!("{action} on {}", record.reference)) {
                        budget.spend(kind);
                        planned += 1;
                        queue.record_planned_action(
                            &record.instance,
                            &record.reference,
                            action,
                            &format!("dry-run:{}", record.reference),
                            &fingerprint,
                            dry_run,
                        );
                        audit_autonomous_act(
                            queue,
                            &record.instance,
                            record,
                            action,
                            &format!("dry-run:{}", record.reference),
                            verdict.rule.as_deref(),
                            ocr,
                            dry_run,
                        );
                        finish_prepared_after_act(
                            queue,
                            &record.instance,
                            record,
                            action,
                            &fingerprint,
                            approved.is_some(),
                            queue.trust().review.safer(config.trust.review),
                        );
                        return LockFlow::Next;
                    }
                    budget.pace();
                    match arm.act(request_changes, &target, number, &record.head, &body) {
                        Ok(id) => {
                            queue.record_action(
                                &record.instance,
                                &record.reference,
                                action,
                                &id.to_string(),
                                &fingerprint,
                            );
                            audit_autonomous_act(
                                queue,
                                &record.instance,
                                record,
                                action,
                                &id.to_string(),
                                verdict.rule.as_deref(),
                                ocr,
                                dry_run,
                            );
                            finish_prepared_after_act(
                                queue,
                                &record.instance,
                                record,
                                action,
                                &fingerprint,
                                approved.is_some(),
                                queue.trust().review.safer(config.trust.review),
                            );
                            budget.spend(kind);
                            acted += 1;
                            LockFlow::Next
                        }
                        Err(error) => {
                            note_direct_auth_rejection(&error);
                            eprintln!(
                                "warning: cannot {action} on {} ({backend}): {error}",
                                record.reference
                            );
                            failed += 1;
                            if budget.note_failed() {
                                LockFlow::Break
                            } else {
                                LockFlow::Next
                            }
                        }
                    }
                },
            );
            if matches!(flow, LockOutcome::Ran(LockFlow::Break)) {
                break;
            }
        }
    }
    (
        acted, planned, prepared, skipped, failed, escalated, suppressed,
    )
}
