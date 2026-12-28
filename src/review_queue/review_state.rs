//! The review-state signal from a read pull request: the
//! per-review entries and the state they fold into, raw for
//! the action paths and head-aware for classification. The
//! parent module owns the stages that read and act on the
//! signal; tests stay in the parent.

use super::{ReviewEntry, ReviewSignal};
use geectl::pull_request::{OpinionState, PullRequest, PullRequestRef};

/// The review entries for a read pull request: one per review,
/// carrying the reviewer, state, timestamp, event id, and the
/// reviewed revision where the forge pins it — the OBS submit
/// action's pinned source revision; `None` on a floating OBS
/// request and on Gitea, where the review head commit is not
/// surfaced (`ReviewOpinion` carries no commit field).
fn review_entries(pr: &PullRequest) -> Vec<ReviewEntry> {
    // The revision every verdict on this request was given
    // against, when the forge pins it: the OBS submit action's
    // pinned source revision. A Gitea review is recorded against
    // a head commit geectl does not surface, and a floating OBS
    // request pins none — both carry no known revision.
    let reviewed_commit: Option<String> = match pr.reference {
        PullRequestRef::Obs(_) => pr.source.commit.clone(),
        PullRequestRef::Gitea { .. } => None,
    };
    pr.reviews
        .iter()
        .map(|r| ReviewEntry {
            reviewer: r.reviewer.clone(),
            state: r.state.as_str().to_string(),
            when: r.when.clone(),
            event_id: r.event_id,
            commit_id: reviewed_commit.clone(),
        })
        .collect()
}

/// The review-state signal from a read pull request, without a
/// head check: a review that requests changes dominates, an
/// outstanding ask dominates an approval, else an approval is
/// the state. The action paths read this one, not the
/// head-aware signal below: they bind staleness themselves —
/// the timestamp grace for the follow-up write, `review_is_ours`
/// for the adopt — so a head check here would only block a
/// decision they already bind. A reviews fetch that fails fails
/// the `show` read, so a pull request in hand always carries its
/// reviews; the unknown-on-unreadable case lives at the call
/// site, never here.
pub(super) fn review_state_raw(pr: &PullRequest) -> ReviewSignal {
    let reviews = review_entries(pr);
    let state = if reviews
        .iter()
        .any(|r| r.state == OpinionState::ChangesRequested.as_str())
    {
        "changes_requested"
    } else if reviews
        .iter()
        .any(|r| r.state == OpinionState::Asked.as_str())
    {
        "asked_pending"
    } else if reviews
        .iter()
        .any(|r| r.state == OpinionState::Approved.as_str())
    {
        "approved"
    } else {
        "none"
    };
    ReviewSignal {
        state: state.to_string(),
        reviews,
        head_commit: pr.source.commit.clone(),
        reason: None,
    }
}

/// The review-state signal from a read pull request, head-aware:
/// only a verdict for the current head counts. A review that
/// requests changes dominates: one `changes_requested` is the state
/// even beside approvals. An outstanding ask dominates an approval
/// too: an old approval does not answer a new ask. The reviewed
/// revision is the one the verdict was given against, and it is
/// known only where the forge pins it — on OBS, the submit action
/// pins the source revision (`pr.source.commit`), so a review of
/// a pinned request is a review of that revision; on a request
/// whose action pins no revision the source floats, and on Gitea
/// the review is recorded against a head commit geectl does not
/// surface, so no verdict can be tied to the current head. A
/// verdict that cannot be tied to the head reads `stale`, never
/// `approved`: the entries stay visible, with the pinned revision
/// as `commit_id` where one is known, and the state only says it
/// is not this head's. This is the classification signal (read
/// through `read_signals`); the action paths read
/// `review_state_raw` instead, and bind staleness themselves.
pub(super) fn review_state(pr: &PullRequest) -> ReviewSignal {
    let reviews = review_entries(pr);
    // A verdict counts only when its revision is known: on a
    // pinned OBS request every verdict is on the pinned revision,
    // so every verdict is current; anywhere else no verdict is
    // provably current.
    let current = reviews.iter().any(|r| r.commit_id.is_some());
    let state = if current
        && reviews
            .iter()
            .any(|r| r.state == OpinionState::ChangesRequested.as_str())
    {
        "changes_requested"
    } else if reviews
        .iter()
        .any(|r| r.state == OpinionState::Asked.as_str())
    {
        "asked_pending"
    } else if current
        && reviews
            .iter()
            .any(|r| r.state == OpinionState::Approved.as_str())
    {
        "approved"
    } else if !reviews.is_empty() {
        // Verdicts exist, but none for this head: the approval
        // (or other verdict) belongs to no known revision. It stays
        // visible in the entries, with its reviewed revision — the
        // state only says it is not this head's.
        "stale"
    } else {
        "none"
    };
    ReviewSignal {
        state: state.to_string(),
        reviews,
        head_commit: pr.source.commit.clone(),
        reason: None,
    }
}
