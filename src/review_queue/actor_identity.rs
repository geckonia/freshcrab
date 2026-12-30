//! Actor identity matching: whether a server comment or review
//! is ours, whether the acting identity holds an outstanding
//! ask (directly or through a team/group membership read), and
//! the durable id of a recorded request-changes action. The
//! parent module owns the stages that act on these answers;
//! tests stay in the parent.

use super::PullRequestSource;
use crate::discovery::{GroupMembershipCache, TeamMembershipCache};
use crate::sources::ForgeKind;
use geectl::error::GeectlError;
use geectl::pull_request::{
    OpinionState, PullRequest, PullRequestBackend, ReviewComment, ReviewOpinion,
};

/// The reviewer string an outstanding ask must carry for the
/// acting identity to hold it: geectl reads an OBS review's
/// asked-of target as `user <login>` (see
/// `ReviewTarget::describe`), and a Gitea review's as the login
/// (`@team` for a team review, which no login matches — a team
/// ask authorizes through a membership read, not a direct match).
pub(super) fn asked_reviewer_for(backend: PullRequestBackend, login: &str) -> String {
    match backend {
        PullRequestBackend::Obs => format!("user {login}"),
        PullRequestBackend::Gitea => login.to_string(),
    }
}

/// True when a reviewer string names `asked`: the string is
/// `ReviewTarget::describe`, whose parts are joined with ", ", so
/// one ask can name several targets ("user freshcrab, group foo").
/// Every part is evaluated, exactly — a part naming the identity
/// matches, nothing else does. The server re-reads a declined
/// review with the element's full describe() string (the post flips
/// the state on the existing element, keeping its other by_*), so
/// this match is used wherever a re-read review is compared with
/// the acting identity or the posted opinion.
pub(super) fn reviewer_names(reviewer: &str, asked: &str) -> bool {
    reviewer.split(", ").any(|part| part == asked)
}

/// The named human login a reviewer string identifies, when
/// it identifies exactly one person: `user <login>` on OBS, a
/// bare login on Gitea. A group, project, or team addressee
/// (`group <name>`, `project <p>`, `@team`) names no acceptor,
/// and a multi-target string names no single one either —
/// both return `None`, so neither can authorize a write that
/// needs a named human approver.
pub(super) fn named_human_approver(reviewer: &str, backend: PullRequestBackend) -> Option<String> {
    let mut parts = reviewer.split(", ");
    let part = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let login = match backend {
        PullRequestBackend::Obs => part.strip_prefix("user ")?,
        PullRequestBackend::Gitea => {
            if part.starts_with('@') || part.contains(' ') {
                return None;
            }
            part
        }
    };
    // A login is one token of login characters: a comma,
    // slash, or whitespace inside it is a shape the forge's
    // describe() never produces for one person, so it names
    // nobody here.
    if login.is_empty()
        || !login
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(login.to_string())
}

/// True when a server comment is ours: posted by the acting
/// identity, and matching the recorded action id or the body it
/// would post. Either evidence suffices: the canary knows the
/// recorded id, the arm knows the body. The id is server-unique,
/// so id plus author is the whole proof there. The body evidence
/// also needs the `freshcrab triage:` marker and a top-level
/// position — a predictable body alone is not an identity, or a
/// participant posting the deterministic body first would
/// suppress ours — and matches by prefix: a human may append to
/// the comment afterwards, and the full deterministic body as a
/// prefix is still our comment. The accept arm already matched
/// this way; the comment arm now agrees instead of re-posting a
/// duplicate after an edit.
pub(super) fn comment_is_ours(
    forge: ForgeKind,
    comment: &ReviewComment,
    prepared_acting: Option<&str>,
    id: Option<&str>,
    body: Option<&str>,
) -> bool {
    // `prepared_acting` is the acting login folded once per
    // arm (`ForgeKind::normalize_login`), never re-folded
    // per comment.
    prepared_acting.is_some_and(|login| forge.login_matches_prepared(&comment.author, login))
        && (id.is_some_and(|id| comment.id.to_string() == id)
            || (comment.body.starts_with("freshcrab triage: ")
                && comment.parent_id.is_none()
                && comment.diff_target.is_none()
                && body.is_some_and(|body| comment.body.starts_with(body))))
}

/// True when a server review is ours: by the reviewer the action
/// names, in ChangesRequested state, on the pinned head when the
/// request is still Open, and with the posted body when the caller
/// knows it. The canary passes no body: the arm's own post-read
/// verified it against the snapshot at record time, and the
/// landing itself flips the snapshot's review state — the daemon's
/// own review maps into it on the next refresh — so a body
/// recomputed a run later systematically mismatches the landed
/// one.
pub(super) fn review_is_ours(
    review: &ReviewOpinion,
    reviewer: &str,
    expected_head: Option<&str>,
    fresh_head: Option<&str>,
    open: bool,
    body: Option<&str>,
) -> bool {
    review.state == OpinionState::ChangesRequested
        && reviewer_names(&review.reviewer, reviewer)
        && (!open || expected_head.is_none_or(|head| fresh_head == Some(head)))
        && body.is_none_or(|b| review.comment == b)
}

/// Whether the acting identity holds an outstanding asked review
/// on the fresh pull request: a direct ask of the login (alone, or
/// as one target among several in a multi-target ask), or a team
/// (Gitea) or group (OBS) ask proven by a membership read.
/// A membership read that fails is an error: the caller fails
/// closed and the record is skipped, never acted on without
/// proven authority.
pub(super) fn holds_asked_review(
    source: &dyn PullRequestSource,
    backend: PullRequestBackend,
    login: &str,
    teams: &TeamMembershipCache,
    groups: &GroupMembershipCache,
    fresh: &PullRequest,
) -> Result<bool, GeectlError> {
    let asked_reviewer = asked_reviewer_for(backend, login);
    if fresh
        .reviews
        .iter()
        .any(|r| r.state == OpinionState::Asked && reviewer_names(&r.reviewer, &asked_reviewer))
    {
        return Ok(true);
    }
    match backend {
        PullRequestBackend::Gitea => {
            for review in fresh
                .reviews
                .iter()
                .filter(|r| r.state == OpinionState::Asked)
            {
                if let Some(team_id) = review.team_id
                    && teams.is_team_member(source, team_id, login)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        PullRequestBackend::Obs => {
            for review in fresh
                .reviews
                .iter()
                .filter(|r| r.state == OpinionState::Asked)
            {
                if let Some(group) = &review.group
                    && groups.is_group_member(source, group, login)?
                {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

/// The durable id of a recorded request-changes action: the
/// reviewer's server-side name plus the head it was pinned to.
/// No server review id is carried on a review, so this composite
/// is the identity the recovery path matches on (actor + commit
/// + body).
pub(super) fn review_action_id(reviewer: &str, commit: Option<&str>) -> String {
    match commit {
        Some(commit) => format!("{reviewer}@{commit}"),
        None => reviewer.to_string(),
    }
}
