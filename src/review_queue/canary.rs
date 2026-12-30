//! Canary verification: re-reading the first actions of each
//! kind against the server before the kind spends past its
//! canary, per arm and joined over the scan, plus the arm work
//! guard that shares the pending predicate. The parent module
//! owns the budget that records the verdicts and the stages
//! that act on them; tests stay in the parent.

use super::{
    ActionBudget, Instance, InstanceClients, InstanceScan, LandedProof, PullRequestSource,
    ReviewActionKind, ReviewQueue, ReviewRecord, Ruleset, SignalSnapshot, acting_login,
    asked_reviewer_for, binding_matches_fresh, comment_is_ours, follow_up_landed, instance_clients,
    parse_diff, review_is_ours, reviewer_names,
};
use crate::credential_policy::SshPullRequestClient;
use crate::ident::forge_of_backend;
use geectl::pull_request::{PullRequestBackend, PullRequestRef, PullRequestStatus};

/// One canary action: the instance and reference the action
/// landed on, the backend it landed through, the server id
/// the landing recorded, and the fingerprint the action was
/// recorded under — the inputs the verification re-read
/// checks against the server. The fingerprint is the write-time
/// content fingerprint from the action's history entry: the
/// record's snapshot moves after the write, so a fingerprint
/// recomputed from it no longer matches the recorded action.
/// Empty only for actions recorded before fingerprints existed;
/// the verifier fails closed on those: no recorded fingerprint
/// means no content to match the history against, and a
/// fingerprint recomputed from the record's current snapshot is
/// the write-time content moved on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CanaryAction {
    pub instance: String,
    pub reference: String,
    pub backend: String,
    pub id: String,
    pub fingerprint: String,
}

/// Verify the kind's canary on one arm: while the
/// canary is outstanding, re-read this arm's canary actions
/// before the arm acts, and record the verdict on the budget, so
/// the kind continues to its cap when every arm holding a canary
/// record verifies and stays paused when any does not. An arm
/// with no canary action of the kind touches nothing: it neither
/// verifies nor unblocks, so a pass with nothing to re-read can
/// never mark the kind verified. The check is per arm because
/// the forge reads are per arm, but the gate is global: the kind
/// spends nothing past its canary until every holding arm
/// verified, so a failure on one arm pauses the kind on every
/// arm until that arm verifies. The stage driver runs the pass
/// over every arm before any arm acts (see
/// `verify_canary_on_scan`); the pass also runs at the start of
/// every arm, as the fallback for a direct stage call. Past the
/// canary it runs again on the next run, so a kind that acted
/// past it re-verifies the first actions before acting further.
/// The acting identity resolves lazily, after the early returns:
/// an arm with no canary to verify never pays the Gitea `whoami`.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_canary(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    instance: &Instance,
    queue: &ReviewQueue,
    budget: &ActionBudget,
    kind: ReviewActionKind,
    acting: &dyn Fn() -> Option<String>,
    ruleset: &Ruleset,
    freshness: Option<&str>,
) {
    if !budget.canary_outstanding(kind, queue) {
        return;
    }
    let alias = &instance.alias;
    // The joined driver pass already verified this arm: the
    // verdict stands for the run, so the stage's own pass does
    // not re-read the same actions.
    if budget.canary_arm_verified(kind, alias, backend.as_str()) {
        return;
    }
    let actions: Vec<CanaryAction> = budget
        .canary_actions(kind, queue)
        .into_iter()
        .filter(|a| a.instance == *alias && a.backend == backend.as_str())
        .collect();
    if actions.is_empty() {
        return;
    }
    let acting = acting();
    let mut failed: Option<(&CanaryAction, String)> = None;
    for action in &actions {
        if let Some(cause) = verify_canary_action(
            source, backend, kind, queue, action, &acting, ruleset, freshness,
        ) {
            failed = Some((action, cause));
            break;
        }
    }
    let verified = failed.is_none();
    budget.set_canary_verified(kind, alias, backend.as_str(), verified);
    if let Some((action, cause)) = failed {
        eprintln!(
            "warning: {} canary on {alias} did not verify ({cause}) (record {} action {}); pausing {} actions until it does",
            kind.name(),
            action.reference,
            action.id,
            kind.name()
        );
    }
}

/// None when one canary action verifies against the server, else
/// the short failure cause: record not escalated, request still
/// reads with the recorded binding, server shows the action.
/// For comment, request-changes and accept the action must
/// carry the recorded identity: an unresolvable acting identity
/// never verifies those kinds. A failed read fails closed.
/// Merged, withdrawn, superseded and closed-without-merging
/// requests verify on the presence legs, binding staleness
/// notwithstanding; declined and deleted requests do not. The
/// follow-up leg verifies landing from the recorded evidence
/// without consulting `acting`, re-proving it from the diff
/// (`follow_up_landed`): merged with only
/// the trivial fix, a moved binding, or a close without merging
/// stays paused. A terminal record verifies only through the same
/// re-read.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_canary_action(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    kind: ReviewActionKind,
    queue: &ReviewQueue,
    action: &CanaryAction,
    acting: &Option<String>,
    _ruleset: &Ruleset,
    freshness: Option<&str>,
) -> Option<String> {
    // The forge's login rule for the adoption compare below: a
    // comment author matches the acting login folded per forge.
    let forge = forge_of_backend(backend.as_str());
    let Some(record) = queue.find(&action.instance, &action.reference) else {
        return Some("record missing".to_string());
    };
    if record.status == "escalated" {
        return Some("record escalated".to_string());
    }
    let Ok(reference) = action.reference.parse::<PullRequestRef>() else {
        return Some("reference unparsable".to_string());
    };
    let fresh = match source.show(&reference) {
        Ok(fresh) => fresh,
        Err(e) => {
            crate::error::note_geectl_auth_rejection(&e);
            return Some(format!("pull-request read failed: {e}"));
        }
    };
    if !matches!(
        fresh.status,
        PullRequestStatus::Open
            | PullRequestStatus::Merged
            | PullRequestStatus::Withdrawn
            | PullRequestStatus::Superseded
            | PullRequestStatus::Closed
    ) {
        return Some(format!("status {}", fresh.status.as_str()));
    }
    let Some(binding) = &record.binding else {
        return Some("no binding recorded".to_string());
    };
    // A request that left Open verifies on the presence checks
    // alone: the lifecycle is over, so the recorded binding is
    // stale by definition — a post-landing push moves it — and
    // the push cannot un-land the write. Only an Open request
    // must still read with the recorded binding.
    if fresh.status == PullRequestStatus::Open && !binding_matches_fresh(source, &fresh, binding) {
        return Some("binding mismatch".to_string());
    }
    match kind {
        ReviewActionKind::Comment => match source.comments(&reference) {
            Ok(comments) => {
                let prepared_acting = acting.as_deref().map(|login| forge.normalize_login(login));
                if comments.iter().any(|c| {
                    comment_is_ours(forge, c, prepared_acting.as_deref(), Some(&action.id), None)
                }) {
                    None
                } else {
                    Some("comment not on server".to_string())
                }
            }
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                Some(format!("comment read failed: {e}"))
            }
        },
        ReviewActionKind::RequestChanges => {
            // The recorded id is the reviewer's server-side name
            // plus the head it was pinned to (`review_action_id`):
            // no server review id is carried on a review. The
            // review must be by that reviewer on the recorded
            // head. The body is not re-checked: see
            // `review_is_ours`. A head without a `@` separator
            // means the review was recorded without a pinned
            // head, so the head check is vacuous.
            let (reviewer, head) = action
                .id
                .split_once('@')
                .map_or((action.id.as_str(), None), |(reviewer, head)| {
                    (reviewer, Some(head))
                });
            // The review must be by the acting identity: the
            // recorded reviewer names the identity that posted
            // it, and an unresolvable acting identity never
            // verifies — the recorded name alone is not proof
            // the review is ours, any more than a comment id
            // alone proves a comment. The same fail-closed rule
            // the adoption path applies.
            let Some(login) = acting.as_deref() else {
                return Some("acting identity unresolvable".to_string());
            };
            if !reviewer_names(reviewer, &asked_reviewer_for(backend, login)) {
                return Some("review not by acting identity".to_string());
            }
            // A request that left Open keeps no pinned head:
            // the merge (or close) froze the reviewed content,
            // so a post-landing push moving the source commit
            // cannot un-land the review. Only an Open request
            // must still sit on the pinned head.
            if fresh.status == PullRequestStatus::Open
                && let Some(head) = head
                && fresh.source.commit.as_deref() != Some(head)
            {
                return Some("head mismatch".to_string());
            }
            if fresh.reviews.iter().any(|r| {
                review_is_ours(
                    r,
                    reviewer,
                    head,
                    fresh.source.commit.as_deref(),
                    fresh.status == PullRequestStatus::Open,
                    None,
                )
            }) {
                None
            } else {
                Some("review not on server".to_string())
            }
        }
        ReviewActionKind::FollowUp => {
            // The history entry alone cannot prove the write
            // landed: the canary action is built from that very
            // history, so asking it whether the action is
            // recorded can only ever answer yes. The independent
            // check is the forge diff — the one landing proof
            // `follow_up_landed` decides, shared with the
            // reconcile pass and the arm's pre-write guard: on an
            // open or merged request with the recorded binding,
            // an empty, fully-inspected diff means the fix
            // content reached the target. The fingerprint is the
            // write-time content fingerprint: the write itself
            // moves the request content, so a fingerprint
            // recomputed from the record's current snapshot never
            // matches the recorded action again. A diff that
            // still carries only the trivial fix means the write
            // did not land, or was reverted; any other non-empty
            // diff proves neither landing nor absence, so the
            // kind stays paused. A request that left the lifecycle
            // as withdrawn or superseded cannot carry the proof —
            // an empty diff there is equally a source reset to
            // the target, as the reconcile pass refuses it — so
            // those rely on the history entry alone, and say so:
            // the lifecycle is over, so the kind must proceed
            // rather than stall on a request that can never land.
            let Some(stored) = &record.signal_snapshot else {
                return Some("snapshot missing".to_string());
            };
            let Ok(snapshot) = serde_json::from_value::<SignalSnapshot>(stored.clone()) else {
                return Some("snapshot unparsable".to_string());
            };
            if let Some(token) = freshness
                && snapshot.freshness != token
            {
                return Some("stale freshness".to_string());
            }
            if action.fingerprint.is_empty() {
                return Some("no fingerprint recorded".to_string());
            }
            if !queue.action_recorded(
                &action.instance,
                &action.reference,
                "follow-up",
                &action.fingerprint,
            ) {
                return Some("follow-up not recorded".to_string());
            }
            if matches!(
                fresh.status,
                PullRequestStatus::Withdrawn | PullRequestStatus::Superseded
            ) {
                // The lifecycle is over: the fix can never land,
                // so the history entry is the only proof the kind
                // needs to proceed. The reconcile pass still
                // refuses to record a landing for these states —
                // the two answers differ because the questions
                // differ (may the kind proceed vs did the fix
                // reach the target), and both are decided by the
                // one landing proof below.
                return None;
            }
            let text = match source.diff(&reference) {
                Ok(text) => text,
                Err(e) => {
                    crate::error::note_geectl_auth_rejection(&e);
                    return Some(format!("diff read failed: {e}"));
                }
            };
            let signal = parse_diff(&text);
            match follow_up_landed(
                fresh.status,
                binding_matches_fresh(source, &fresh, binding),
                &signal,
            ) {
                LandedProof::Landed => None,
                LandedProof::NotLanded => Some("follow-up not landed".to_string()),
                LandedProof::Inconclusive => Some("follow-up landing inconclusive".to_string()),
            }
        }
        ReviewActionKind::Accept => {
            // The accept is two writes: the comment on the server
            // and the grace seed in the store. The action id packs
            // both halves ("{comment_id}@{grace_fingerprint}",
            // like the RequestChanges id packs reviewer and head):
            // the leg proves the comment is on the server by the
            // acting identity AND the grace was seeded for this
            // content. A crash between recording the action and
            // seeding the grace leaves the comment present but
            // the grace absent, so the canary fails and the kind
            // pauses instead of reading the accept as complete.
            //
            // The seed is proven two ways: the live grace still
            // carries the fingerprint, or the record's seed list
            // carries it (`set_grace` records every seed in
            // `grace_seeds`). A re-seed for newer content
            // overwrites the live grace but leaves the seed
            // behind, so a superseded accept still verifies —
            // and once the request leaves Open the grace is
            // cleared (`mark_terminal`, load normalization), so
            // a merged request verifies on the comment alone, as
            // the preamble promises. Only an Open request must
            // still prove the seed.
            let Some((comment_id, grace_fingerprint)) = action.id.split_once('@') else {
                return Some("accept id unparsable".to_string());
            };
            match source.comments(&reference) {
                Ok(comments) => {
                    let prepared_acting =
                        acting.as_deref().map(|login| forge.normalize_login(login));
                    if !comments.iter().any(|c| {
                        comment_is_ours(
                            forge,
                            c,
                            prepared_acting.as_deref(),
                            Some(comment_id),
                            None,
                        )
                    }) {
                        return Some("comment not on server".to_string());
                    }
                }
                Err(e) => {
                    crate::error::note_geectl_auth_rejection(&e);
                    return Some(format!("comment read failed: {e}"));
                }
            }
            let live_grace = record.grace_fingerprint.as_deref() == Some(grace_fingerprint);
            let seeded = record
                .grace_seeds
                .iter()
                .any(|seed| seed == grace_fingerprint);
            if fresh.status == PullRequestStatus::Open && !live_grace && !seeded {
                return Some("grace not seeded".to_string());
            }
            if live_grace
                && record
                    .grace_until
                    .as_deref()
                    .is_some_and(|until| until.parse::<u64>().is_err())
            {
                return Some("grace deadline unparsable".to_string());
            }
            None
        }
    }
}

/// One arm's source for the joined canary verification: the
/// forge source the arm reads through, its backend, and the
/// instance it belongs to. The source borrows the caller-owned
/// client, so the arms live only for the pass.
pub(super) struct CanaryArm<'a> {
    pub(super) source: &'a dyn PullRequestSource,
    pub(super) backend: PullRequestBackend,
    pub(super) instance: &'a Instance,
}

/// Verify the kind's canary on each arm in turn: the joined
/// per-arm verification. Every arm's pass runs
/// before any arm acts — the driver calls this over the whole
/// scan first — so an early arm is never starved by a later
/// holding arm that simply has not run yet. The acting identity
/// resolves per arm, like the stage's own pass — but only when
/// a canary is outstanding at all: with nothing outstanding
/// `verify_canary` would return before reading anything, so
/// resolving the identity first is a wasted server call per
/// arm (Gitea `whoami`); the joined pass itself then issues
/// none. (The stage's own per-arm pass still resolves the
/// identity when the arm has targets of its own.)
pub(super) fn verify_canary_for_arms(
    arms: &[CanaryArm<'_>],
    queue: &ReviewQueue,
    budget: &ActionBudget,
    kind: ReviewActionKind,
    ruleset: &Ruleset,
    freshness: Option<&str>,
) {
    // No canary outstanding for the kind: nothing below would
    // read anything (`verify_canary` returns first), so skip
    // the pass outright instead of resolving an acting
    // identity per arm.
    if !budget.canary_outstanding(kind, queue) {
        return;
    }
    for arm in arms {
        // The acting identity resolves lazily inside the pass:
        // an arm with no canary to verify never pays the Gitea
        // `whoami`.
        verify_canary(
            arm.source,
            arm.backend,
            arm.instance,
            queue,
            budget,
            kind,
            &|| acting_login(arm.source, arm.backend, arm.instance),
            ruleset,
            freshness,
        );
    }
}

/// Verify the kind's canary on every arm the scan enumerates,
/// before any arm acts: the joined per-arm
/// verification, so an early arm is never starved by a later
/// holding arm that simply has not run yet — by the time any arm
/// acts, every holding arm has had its verification pass. A later
/// arm that genuinely fails verification still pauses the kind:
/// the gate is global, and the failure is the fail-closed pause,
/// not starvation. Arms without a client — no credentials, or a
/// client that failed to build — are skipped: they cannot verify,
/// and their stage reports the failure when `run_arms` reaches
/// them. An arm skipped because its client failed to build is
/// marked unverifiable first, so its canary action neither
/// consumes the canary slot nor keeps the kind paused for the
/// rest of the day.
pub(super) fn verify_canary_on_scan(
    http: &dyn geectl::http::HttpClient,
    scan: &InstanceScan,
    queue: &ReviewQueue,
    budget: &ActionBudget,
    kind: ReviewActionKind,
    ruleset: &Ruleset,
    freshness: Option<&str>,
) {
    // Own the per-instance clients first, so the per-arm sources
    // borrowing them stay alive for the whole pass.
    let stores: Vec<InstanceClients<'_>> = scan
        .instances
        .iter()
        .map(|instance| instance_clients(http, instance))
        .collect();
    // An arm whose client failed to build cannot verify this run:
    // mark it before any gate read, so its canary action neither
    // consumes the canary slot nor keeps the kind paused. The
    // stage still reports the failed build when `run_arms`
    // reaches the arm — the mark only drops it from the canary
    // gate.
    for (index, store) in stores.iter().enumerate() {
        let alias = &scan.instances[index].alias;
        if store.obs.is_none() && store.obs_error.is_some() {
            budget.mark_arm_unverifiable(alias, PullRequestBackend::Obs.as_str());
        }
        if store.gitea.is_none() && store.gitea_error.is_some() {
            budget.mark_arm_unverifiable(alias, PullRequestBackend::Gitea.as_str());
        }
    }
    let mut clients: Vec<SshPullRequestClient<'_>> = Vec::new();
    let mut arm_backends: Vec<(PullRequestBackend, usize)> = Vec::new();
    for (index, store) in stores.iter().enumerate() {
        if let Some(obs) = &store.obs {
            clients.push(SshPullRequestClient::new(Some(obs), None));
            arm_backends.push((PullRequestBackend::Obs, index));
        }
        if let Some(gitea) = &store.gitea {
            clients.push(SshPullRequestClient::new(None, Some(gitea)));
            arm_backends.push((PullRequestBackend::Gitea, index));
        }
    }
    let arms: Vec<CanaryArm<'_>> = clients
        .iter()
        .zip(&arm_backends)
        .map(|(client, (backend, index))| CanaryArm {
            source: client,
            backend: *backend,
            instance: &scan.instances[*index],
        })
        .collect();
    verify_canary_for_arms(&arms, queue, budget, kind, ruleset, freshness);
}

/// True when the arm has anything to do this run: targets to act
/// on, or a pending canary to verify. That guard means a
/// target-less arm with no pending canary returns before the
/// acting identity is resolved — a wasted Gitea `whoami` per arm —
/// and before `verify_canary` would return before reading
/// anything anyway. The guard and the loop pause read the same
/// predicate (`canary_pending`): the kind spends nothing past an
/// unverified canary, so an outstanding-but-verified canary is
/// still no work.
pub(super) fn arm_has_work(
    targets: &[ReviewRecord],
    kind: ReviewActionKind,
    budget: &ActionBudget,
    queue: &ReviewQueue,
) -> bool {
    !targets.is_empty() || budget.canary_pending(kind, queue)
}
