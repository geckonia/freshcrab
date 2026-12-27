//! Observer discovery, coverage, and the dispatch gate.
//!
//! A Rust reimplementation of the packaging skill's discovery
//! behaviour (`incoming-requests.py`, `outdated.py`,
//! `watch-submissions.sh`, `sr-status.py`, `preflight.sh` — see
//! `docs/skill-takeover-review.md`): what transfers is the
//! behaviour and the guard semantics; what is dropped is the shell
//! harness, the per-user state files, and the `osc`/`git-obs`/`tea`
//! calls. Every forge read goes through geectl's library —
//! `crate::review_queue::PullRequestSource` over geectl's unified
//! pull-request surface — and freshcrab implements no forge logic
//! of its own.
//!
//! The shell/exit-code shape does NOT transfer: verdicts are
//! daemon-side states, not exit codes. A failed forge leg reads
//! UNKNOWN, a lost updater source degrades with a WARNING and a
//! coverage verdict, and a dispatch gate that cannot read its
//! inputs fails closed. A cap on listed rows is disclosed, never
//! silent.
//!
//! This module computes reports and verdicts from fakes and geectl
//! reads. It does NOT persist to the queue store itself: the daemon
//! core wires discovery output into the store at integration time
//! (it has the queue area's APIs). Updater coverage yields typed
//! `SourceStateUpdate`s for `Queue::set_source_state`; reviewer
//! discovery yields buckets the daemon core turns into queue
//! items; the delta watch diffs stored state the core reads from
//! the store; the status view is a read over the store; the
//! dispatch gate takes its inputs from the store and the forge
//! reads and returns a verdict the core applies.

use crate::collectors::Collector;
use crate::collectors::VersionOutcome;
use crate::credential_policy::SshObsClient;
use crate::ident::{QueuedPackageMembership, identity_name, split_repository};
use crate::review_queue::PullRequestSource;
use crate::sources::github::GitHubSource;
use crate::sources::{ForgeKind, RowDedup, RowVerdict, SourceItem, summary_is_open_on_arm};
use geectl::error::GeectlError;
use geectl::obs::{NamedRole, Request, RevisionSpec};
use geectl::pull_request::{
    OpinionState, PullRequestBackend, PullRequestRef, PullRequestSearch, PullRequestStatus,
    PullRequestSummary,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;

/// Error raised when discovery cannot evaluate. A leg that fails is
/// usually NOT this error: it reads UNKNOWN in the report, so the
/// report never masquerades a partial read as complete. This error
/// is for wrong input (no packages to discover) and for a hard
/// failure the design says must stop the run (the OBS leg of the
/// delta watch).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryError(pub String);

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "discovery error: {}", self.0)
    }
}

impl std::error::Error for DiscoveryError {}

impl From<GeectlError> for DiscoveryError {
    fn from(error: GeectlError) -> Self {
        DiscoveryError(error.to_string())
    }
}

/// Per-source state on a queue item: the values
/// `Queue::set_source_state` records. The single definition lives
/// in `crate::queue`; this is a re-export so discovery's
/// `SourceStateUpdate` keeps its spelling.
pub use crate::queue::SourceState;

/// One typed per-source update for a queue item, for the daemon
/// core to apply with `Queue::set_source_state`. Never text-only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceStateUpdate {
    pub package: String,
    pub source: String,
    pub state: SourceState,
}

/// The outcome of one discovery leg: known, unknown (failed), or
/// truncated. A truncated leg reads UNKNOWN, never a complete list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LegOutcome {
    #[default]
    Known,
    /// The leg's search failed: the list is UNKNOWN, never
    /// "nothing pending".
    Unknown(String),
    /// The leg's list is incomplete — a row dropped at the row cap,
    /// or a truncated poll — so more in-scope rows may exist. A
    /// dropped tail row is unproven,
    /// its summary target may predate a retarget into scope, so any
    /// dropped row truncates the leg, not only in-scope ones.
    Truncated { shown: usize },
}

impl LegOutcome {
    /// True when the leg is proven complete: only `Known` counts.
    /// A truncated leg is unproven like an unknown one, but it is
    /// not an UNKNOWN outcome — see the UNKNOWN rule in
    /// `crate::error`.
    pub fn is_known(&self) -> bool {
        matches!(self, LegOutcome::Known)
    }

    /// True when the leg is an UNKNOWN outcome: the search failed
    /// and the leg proves nothing. The inherent twin of
    /// `CheckOutcome::is_unknown`: each domain carries its own
    /// inherent method, because an inherent method always wins
    /// over a trait method, so a shared trait impl for a domain
    /// with an inherent twin is unreachable.
    pub fn is_unknown(&self) -> bool {
        matches!(self, LegOutcome::Unknown(_))
    }
}

impl fmt::Display for LegOutcome {
    /// The stored leg string: `known`, `unknown: <reason>`,
    /// `truncated: <shown>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LegOutcome::Known => write!(f, "known"),
            LegOutcome::Unknown(reason) => write!(f, "unknown: {reason}"),
            LegOutcome::Truncated { shown } => write!(f, "truncated: {shown}"),
        }
    }
}

impl FromStr for LegOutcome {
    type Err = String;

    /// Parse the stored leg string. A string the writer never
    /// produces is an error: the reader is looking at a corrupt
    /// or newer record.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s == "known" {
            return Ok(LegOutcome::Known);
        }
        if let Some(reason) = s.strip_prefix("unknown: ") {
            return Ok(LegOutcome::Unknown(reason.to_string()));
        }
        if let Some(shown) = s.strip_prefix("truncated: ") {
            return shown
                .parse::<usize>()
                .map(|shown| LegOutcome::Truncated { shown })
                .map_err(|_| "truncated leg has no row count".to_string());
        }
        Err("unrecognized leg outcome".to_string())
    }
}

impl Serialize for LegOutcome {
    /// The stored form is the leg string: queue files written
    /// before this type keep loading byte-identical.
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for LegOutcome {
    /// A stored string that does not parse reads as UNKNOWN with
    /// the string as the reason, never as Known: a corrupt or
    /// newer record fails closed.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.parse() {
            Ok(outcome) => Ok(outcome),
            Err(_) => Ok(LegOutcome::Unknown(s)),
        }
    }
}

/// One item whose detail could not be read: the row reads UNKNOWN
/// with its reason, while the leg still counts as known (only the
/// initial search failing yields an UNKNOWN leg). `target` is the
/// target repository as listed, for the human-review summary: the
/// unparsable string itself when the target could not be split,
/// the summary target when the detail read failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownItem {
    pub handle: String,
    /// The target repository as listed.
    pub target: String,
    pub reason: String,
}

impl UnknownItem {
    /// True when the reason is stable: a property of the item's
    /// own data that a fresh read cannot change, so the item is
    /// exempt from the gate once listed — an unparsable target,
    /// an unprovable maintainer grant, an ask shape the daemon
    /// cannot evaluate, or a team ask that carries no verifiable
    /// identity. Every other reason is transient: a read that may
    /// succeed next run (the detail budget reached, a failed
    /// fetch, a failed group/maintainer/team read), so the item
    /// is never listed and keeps failing until it is
    /// reclassified. The default is transient: a reason added
    /// later fails closed until it is classified here.
    pub fn reason_is_stable(reason: &str) -> bool {
        reason == "target repository is not project/package"
            || reason.starts_with("unprovable maintainer grant for ")
            || reason.starts_with("unrecognized review target part: ")
            || (reason.starts_with("team review ")
                && reason.ends_with(": membership cannot be verified"))
    }

    /// True when this item's reason is stable (see
    /// `reason_is_stable`).
    pub fn is_stable(&self) -> bool {
        Self::reason_is_stable(&self.reason)
    }
}

// ---------------------------------------------------------------------
// Reviewer discovery
// ---------------------------------------------------------------------

/// One row a reviewer-discovery leg lists, across forges. The
/// OBS/Gitea legs list `PullRequestSummary` rows; the GitHub and
/// GitLab legs list these rows, built from the polled
/// `SourceItem`: the list already carries the asks, so the
/// classifiers need no per-row detail read for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewRow {
    /// The queue handle for the row.
    pub handle: String,
    /// The author login.
    pub author: String,
    /// Where the change goes to (`owner/repo` on GitHub, the
    /// project full path on GitLab).
    pub target: String,
    /// The forge-native ref for detail reads: the review-record
    /// reference (`github:<owner>/<repo>#<number>`,
    /// `gitlab:<project-path>!<iid>`).
    pub reference: String,
    /// The open spelling the list carried (`open`, `opened` on
    /// GitLab).
    pub status: String,
    /// Logins asked to review, when the list carries them.
    pub asked_direct: Vec<String>,
    /// Team slugs asked to review, when the list carries them;
    /// empty when the list carries no team asks.
    pub asked_teams: Vec<String>,
    /// Logins assigned to the item, when the list carries them.
    pub assignees: Vec<String>,
}

impl From<&SourceItem> for ReviewRow {
    fn from(item: &SourceItem) -> Self {
        // The reference is the review-record spelling, not the
        // handle: the handle keys on the instance and (GitLab)
        // the numeric project id, while the record keys on the
        // target. A handle that does not parse keeps the handle
        // as its reference, never a guessed ref; a row with no
        // target keeps the handle too, since a path-less record
        // would collide with every other path-less one.
        let reference = match item.forge {
            ForgeKind::GitHub if !item.target.is_empty() => item
                .handle
                .rsplit_once('#')
                .map(|(_, number)| format!("github:{}#{number}", item.target)),
            ForgeKind::GitLab if !item.target.is_empty() => item
                .handle
                .rsplit_once('!')
                .map(|(_, iid)| format!("gitlab:{}!{iid}", item.target)),
            _ => None,
        }
        .unwrap_or_else(|| item.handle.clone());
        ReviewRow {
            handle: item.handle.clone(),
            author: item.author.clone(),
            target: item.target.clone(),
            reference,
            status: item.status.clone(),
            asked_direct: item.asked_reviewers.clone(),
            asked_teams: item.asked_teams.clone(),
            assignees: item.assignees.clone(),
        }
    }
}

/// A row one discovery leg lists: the driver needs only the
/// author (own-item drop) and the target repository (scope sort
/// and cap); the classifier reads the rest. `PullRequestSummary`
/// is a row for the OBS/Gitea legs; `ReviewRow` is a row for the
/// GitHub/GitLab legs.
pub(crate) trait DiscoveryRow {
    fn author(&self) -> &str;
    fn target_repository(&self) -> &str;
    /// The row's queue handle: the summary reference on the
    /// OBS/Gitea legs, the handle on the GitHub/GitLab legs — the
    /// same spelling `UnknownItem::handle` carries, so the seen
    /// set and the unknown items key on one namespace. The handle
    /// is the row identity the leg dedupes on.
    fn handle(&self) -> String;
    /// The row's verdict for this leg, before the cap: a row from
    /// another arm or with an unrecognized status is malformed
    /// for the leg, a definitively closed row is closed where
    /// the listing carries fresh state, and only an open row of
    /// this arm classifies.
    fn leg_row_state(&self, forge: ForgeKind) -> LegRowState;
    /// A multi-action OBS row: its summary target is only the
    /// first action's, so scope cannot be decided from the
    /// summary alone — the cap exempts it like an in-scope row
    /// and the classifier judges every action.
    fn multi_action(&self) -> bool {
        false
    }
}

/// What one listed row is for the leg that listed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LegRowState {
    /// Open, on this leg's arm: classify it.
    Open,
    /// Definitively not open: drop it before the cap. The
    /// closure is the fresh list state, so the drop proves the
    /// row gone the way the GitHub/GitLab classifiers' non-open
    /// skip does. Only the GitHub/GitLab review rows read this
    /// way; their listings carry the fresh state.
    Closed,
    /// Wrong arm, a status spelling the leg cannot read, or a
    /// non-open summary on an open-only search: the row is
    /// malformed for this leg, so it drops before the cap and
    /// truncates the leg — the list no longer proves complete
    /// enumeration of this arm.
    Malformed,
}

impl DiscoveryRow for PullRequestSummary {
    fn author(&self) -> &str {
        &self.author
    }

    fn target_repository(&self) -> &str {
        &self.target.repository
    }

    fn handle(&self) -> String {
        self.reference.to_string()
    }

    fn multi_action(&self) -> bool {
        self.action_count > 1 && matches!(self.reference, PullRequestRef::Obs(_))
    }

    fn leg_row_state(&self, forge: ForgeKind) -> LegRowState {
        // The OBS/Gitea searches ask for open rows only, so a
        // non-open summary is a malformed answer, never fresh
        // closure state: it truncates the leg, the same
        // semantics the registry poll and the review-queue scan
        // give the identical row through the shared
        // `summary_is_open_on_arm` predicate. A Known leg here
        // would let a complete poll retire unseen unknowns on
        // an enumeration the malformed row disproves.
        if summary_is_open_on_arm(self, forge) {
            LegRowState::Open
        } else {
            LegRowState::Malformed
        }
    }
}

impl DiscoveryRow for ReviewRow {
    fn author(&self) -> &str {
        &self.author
    }

    fn target_repository(&self) -> &str {
        &self.target
    }

    fn handle(&self) -> String {
        self.handle.clone()
    }

    fn leg_row_state(&self, forge: ForgeKind) -> LegRowState {
        if forge.strip_handle_prefix(&self.handle).is_none() {
            return LegRowState::Malformed;
        }
        match self.status.as_str() {
            "open" | "opened" => LegRowState::Open,
            "closed" | "merged" | "declined" | "withdrawn" | "superseded" | "deleted"
            | "locked" => LegRowState::Closed,
            _ => LegRowState::Malformed,
        }
    }
}

/// The reviewer-discovery buckets, from
/// `incoming-requests.py`: A (OBS submit request `new`, no
/// reviewer, the user an explicit person `maintainer` of the
/// target), B (OBS `review`, a review pending of the user — by
/// user, or by project/package the user maintains, or by
/// group naming one of the user's groups), C (Gitea PR `open`, the user in
/// `requested_reviewers` by exact login; team-only asks are
/// re-verified per PR through team membership). The GitHub and
/// GitLab legs bucket the same way into `bucket_github` and
/// `bucket_gitlab`: open, asked of the user by exact login — or
/// a team ask re-verified per PR on GitHub — or assigned to the
/// user.
#[derive(Debug, Clone, Default)]
pub struct ReviewerDiscovery {
    pub user: String,
    pub bucket_a: Vec<PullRequestSummary>,
    pub bucket_b: Vec<PullRequestSummary>,
    pub bucket_c: Vec<PullRequestSummary>,
    pub bucket_github: Vec<ReviewRow>,
    pub bucket_gitlab: Vec<ReviewRow>,
    /// Items whose detail fetch failed: rows with state "?" and a
    /// reason, while the leg still counts as known.
    pub unknown_items: Vec<UnknownItem>,
    /// The handles every leg listed this run (kept rows only — a
    /// row dropped at the row cap is not seen): the durable
    /// unknown-items list prunes and retires against this set, so
    /// a listed item the poll still lists is never retired on a
    /// stale absence. A truncated leg's set is partial by
    /// construction, so retirement never reads it (see
    /// `Queue::merge_unknown_items`).
    pub seen_handles: BTreeSet<String>,
    pub obs_leg: LegOutcome,
    pub gitea_leg: LegOutcome,
    pub github_leg: LegOutcome,
    pub gitlab_leg: LegOutcome,
    /// Loud warnings: truncations and leg failures, for the daemon
    /// to surface, never swallow.
    pub warnings: Vec<String>,
}

impl ReviewerDiscovery {
    /// Note an auth rejection carried by a leg outcome, for the
    /// daemon circuit breaker. Only leg reasons classify: they
    /// are our own stage errors. Warnings and unknown-item
    /// reasons embed forge-influenced text (host names, row
    /// references, server errors), so substring-classifying
    /// them would let forge text trip the breaker; a genuine
    /// rejection behind an unknown item is already noted typed
    /// at its read site, and a leg failure's warning duplicates
    /// the leg reason classified here.
    pub fn note_auth_rejections(&self) {
        for leg in [
            &self.obs_leg,
            &self.gitea_leg,
            &self.github_leg,
            &self.gitlab_leg,
        ] {
            if let LegOutcome::Unknown(reason) = leg {
                crate::error::note_possible_auth_rejection(reason);
            }
        }
    }

    /// True when all four legs are known and no item is
    /// unreadable: only then may a caller read "nothing pending"
    /// from empty buckets. Known legs with non-empty
    /// `unknown_items` still leave items unproven.
    pub fn is_complete(&self) -> bool {
        self.unknown_items.is_empty()
            && self.obs_leg.is_known()
            && self.gitea_leg.is_known()
            && self.github_leg.is_known()
            && self.gitlab_leg.is_known()
    }

    /// The rows this forge's leg classified into buckets, for the
    /// per-host leg driver: GitHub and GitLab bucket review rows;
    /// the OBS/Gitea arms bucket summaries elsewhere, so they read
    /// no rows here.
    pub fn bucket_rows_for(&self, forge: ForgeKind) -> &[ReviewRow] {
        match forge {
            ForgeKind::GitHub => &self.bucket_github,
            ForgeKind::GitLab => &self.bucket_gitlab,
            _ => &[],
        }
    }

    /// Take the rows this forge's leg classified into buckets.
    pub fn take_bucket_rows_for(&mut self, forge: ForgeKind) -> Vec<ReviewRow> {
        match forge {
            ForgeKind::GitHub => std::mem::take(&mut self.bucket_github),
            ForgeKind::GitLab => std::mem::take(&mut self.bucket_gitlab),
            _ => Vec::new(),
        }
    }

    /// Replace the rows this forge's leg classified into buckets.
    pub fn set_bucket_rows_for(&mut self, forge: ForgeKind, rows: Vec<ReviewRow>) {
        match forge {
            ForgeKind::GitHub => self.bucket_github = rows,
            ForgeKind::GitLab => self.bucket_gitlab = rows,
            _ => {}
        }
    }

    /// Record one leg's outcome on the forge's own field.
    pub fn set_leg_for(&mut self, forge: ForgeKind, leg: LegOutcome) {
        match forge {
            ForgeKind::Obs => self.obs_leg = leg,
            ForgeKind::Gitea => self.gitea_leg = leg,
            ForgeKind::GitHub => self.github_leg = leg,
            ForgeKind::GitLab => self.gitlab_leg = leg,
            _ => {}
        }
    }

    /// Fail closed on a partial read: an empty-buckets report from
    /// an UNKNOWN or truncated leg — or with unreadable items —
    /// is never "nothing pending".
    pub fn check_complete(&self) -> Result<(), DiscoveryError> {
        if let Some(first) = self.unknown_items.first() {
            return Err(DiscoveryError(format!(
                "reviewer discovery: {} unknown item(s), first {}: {}",
                self.unknown_items.len(),
                first.handle,
                first.reason
            )));
        }
        for (leg, outcome) in [
            ("obs", &self.obs_leg),
            ("gitea", &self.gitea_leg),
            ("github", &self.github_leg),
            ("gitlab", &self.gitlab_leg),
        ] {
            match outcome {
                LegOutcome::Known => {}
                LegOutcome::Unknown(reason) => {
                    return Err(DiscoveryError(format!(
                        "reviewer discovery: {leg} leg UNKNOWN: {reason}"
                    )));
                }
                LegOutcome::Truncated { shown } => {
                    return Err(DiscoveryError(format!(
                        "reviewer discovery: {leg} leg truncated: {shown} rows shown: more items may exist"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Items found across the five buckets.
    pub fn total(&self) -> usize {
        self.bucket_a.len()
            + self.bucket_b.len()
            + self.bucket_c.len()
            + self.bucket_github.len()
            + self.bucket_gitlab.len()
    }
}

/// Project-meta reads discovery needs beyond the pull-request
/// surface: project maintainership (bucket B's by-project ask)
/// and the scmsync flag (whether a devel project is git-backed).
/// Production passes freshcrab's `SshObsClient`; tests inject a fake.
pub trait ProjectMetaRead {
    /// Logins holding role `maintainer` on `project`: the project
    /// and its ancestor projects' owners filtered to the role, with
    /// group grants expanded to
    /// their member logins (geectl's
    /// `SshObsClient::project_owners`, persons and groups on separate
    /// lists, plus `group_members`). A set, so sorted and deduped
    /// by construction; membership is a set lookup, never a scan.
    /// A failed read is an
    /// error: the caller fails closed, never "not a maintainer".
    /// The owner search behind the read needs OBS credentials;
    /// without them the read fails loudly. The group members come
    /// from the run's shared cache (`GroupMembershipCache`): a
    /// group expanded for one project is not re-read for the next.
    fn project_maintainers(
        &self,
        project: &str,
        memberships: &GroupMembershipCache,
    ) -> Result<BTreeSet<String>, GeectlError>;
    /// Whether the project meta carries a `<scmsync>` value.
    fn project_has_scmsync(&self, project: &str) -> Result<bool, GeectlError>;
    /// Logins holding role `reviewer` on `package` in `project`,
    /// from the package meta's persons plus the project meta's
    /// persons (the preflight check 5 read: a reviewer role on
    /// either). Sorted, deduped. A failed read is an error: the
    /// caller fails closed, never "no reviewer role" — except a
    /// missing package meta (404), which reads as no package
    /// persons: a package that does not exist yet has no reviewers
    /// of its own, and the project reviewers still count.
    fn reviewers(&self, project: &str, package: &str) -> Result<Vec<String>, GeectlError>;
}

impl ProjectMetaRead for SshObsClient<'_> {
    fn project_maintainers(
        &self,
        project: &str,
        memberships: &GroupMembershipCache,
    ) -> Result<BTreeSet<String>, GeectlError> {
        // The owners arrive split into persons and groups, so a
        // person sharing a group id keeps their own grant while the
        // group still expands to its member logins: the
        // flattened leaf cannot tell the two apart, and its
        // read dropped the person grant. No group-directory read:
        // the split is already in the owners. Each group reads its
        // members once per run, through the shared cache.
        let mut logins = BTreeSet::new();
        let mut expanded: BTreeSet<String> = BTreeSet::new();
        for owner in self.project_owners(project)? {
            for person in owner.persons {
                if person.role == "maintainer" {
                    logins.insert(person.name);
                }
            }
            for group in owner.groups {
                if group.role == "maintainer" && expanded.insert(group.name.clone()) {
                    for member in
                        memberships.members_via(&group.name, |group| self.group_members(group))?
                    {
                        logins.insert(member);
                    }
                }
            }
        }
        Ok(logins)
    }

    fn project_has_scmsync(&self, project: &str) -> Result<bool, GeectlError> {
        let meta = self.project_meta(project)?;
        Ok(meta.scmsync.is_some_and(|value| !value.trim().is_empty()))
    }

    fn reviewers(&self, project: &str, package: &str) -> Result<Vec<String>, GeectlError> {
        let mut holders: BTreeSet<String> = BTreeSet::new();
        for person in self.project_meta(project)?.persons {
            if person.role == "reviewer" {
                holders.insert(person.name);
            }
        }
        // A package that does not exist yet has no package meta
        // (404): that is an empty package-person list, not a failed
        // read — the project reviewers still count, and a new
        // package does not force Unknown/CheckFailed. Any other
        // failure still errors (fail closed).
        let package_persons = match self.package_meta(project, package) {
            Ok(meta) => meta.persons,
            Err(e) if e.kind() == geectl::error::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        for person in package_persons {
            if person.role == "reviewer" {
                holders.insert(person.name);
            }
        }
        Ok(holders.into_iter().collect())
    }
}

/// Expand a flattened maintainer list (persons and groups, as
/// geectl's `ObsClient::maintainers` returns it) to the
/// logins holding the role: person names pass through, each group
/// name expands through `members` to its member logins. A set, so
/// membership is a set lookup, never a linear scan over the
/// expansion — the leaf repeats a name maintaining both the project
/// and an ancestor project, and a group named twice reads once.
/// A name in the group directory reads as a group — except a name
/// the flattened list proves is a person: the owner search
/// enriches persons with their whois email and realname while
/// groups carry neither, so an entry carrying either keeps its own
/// grant alongside the group expansion. A name with
/// neither stays group-only: the flattened list cannot prove a
/// person grant there, so the helper drops it — it does not fail
/// closed on it. Callers that answer a yes/no read from the
/// expansion check the unprovable case themselves instead
/// (`user_maintains_package` errs; `resolve_grace_tier` errs
/// when the tier could shorten). A failed member read is an
/// error: the caller fails closed, never "not a maintainer".
/// The error is the member read's own type: a caller whose
/// read cannot fail gets `Result<_, Infallible>`, so the
/// failure case is uninhabited rather than a dead error arm.
pub(crate) fn expand_maintainer_logins<E>(
    roles: Vec<NamedRole>,
    groups: &BTreeSet<String>,
    members: impl Fn(&str) -> Result<Vec<String>, E>,
) -> Result<BTreeSet<String>, E> {
    let mut logins = BTreeSet::new();
    let mut expanded: BTreeSet<String> = BTreeSet::new();
    for role in roles {
        if groups.contains(&role.name) {
            if role.email.is_some() || role.realname.is_some() {
                logins.insert(role.name.clone());
            }
            if expanded.insert(role.name.clone()) {
                for member in members(&role.name)? {
                    logins.insert(member);
                }
            }
        } else {
            logins.insert(role.name);
        }
    }
    Ok(logins)
}

/// Run reviewer discovery: the OBS and Gitea legs in one list, via
/// geectl's unified pull-request surface. Own items are dropped in
/// both legs (`creator == user`, PR author == user).
///
/// `row_limit` caps each leg's kept rows (0 = uncapped): a leg
/// dropping an in-scope row at the cap reads `Truncated` and warns loudly, never
/// silently drops rows. `max_detail_lookups` bounds the per-item
/// forge reads across both legs — `show`, maintainer, team and
/// project-maintainer reads all draw from it: past it, items read
/// UNKNOWN with reason "detail budget reached" while the leg still
/// counts as known. One budget unit is one logical read, not one
/// HTTP request: a package-maintainer read fans out to an owner search plus
/// a whois per distinct person plus the group directory and a member
/// read per group; a project-maintainer read fans out the same way
/// minus the group directory (its owners arrive split into persons
/// and groups). Unscoped (`packages` None): the search covers
/// every open request, so the budgets are the only bound — on a
/// busy instance they guarantee a truncated leg and UNKNOWN items,
/// and the dispatch gate fails closed on them every run, forever.
/// The acting user's OBS groups are resolved once per run,
/// outside that budget: the group directory and member reads
/// are listing cost, shared by the leg filter and every
/// classifier call.
pub fn reviewer_discovery(
    source: &dyn PullRequestSource,
    meta: &dyn ProjectMetaRead,
    user: &str,
    row_limit: usize,
    max_detail_lookups: usize,
) -> ReviewerDiscovery {
    let mut lookups = 0usize;
    reviewer_discovery_split(
        source,
        source,
        meta,
        Some(user),
        Some(user),
        row_limit,
        max_detail_lookups,
        &mut lookups,
        None,
    )
}

/// Run reviewer discovery with a login per leg: the OBS leg drops
/// the OBS identity's own items, the Gitea leg the Gitea
/// identity's. A single login for both legs misattributes split
/// logins (one login on OBS, another on Gitea): the Gitea leg
/// would drop the OBS login's items and keep the Gitea login's own
/// items as if they were someone else's. Each leg runs on its own
/// source (an OBS-only or Gitea-only client); the detail-lookup
/// budget is shared across both legs — the caller owns the counter
/// (`lookups`), so the pipeline shares one counter across all four
/// legs, GitHub and GitLab included.
///
/// A leg with no identity (`None`) reads UNKNOWN, never "nothing
/// pending": without an identity its own items cannot be dropped,
/// so its buckets cannot be trusted. (`LegOutcome` defaults to
/// `Known`, so the UNKNOWN is set explicitly.)
///
/// The OBS and Gitea legs list only the acting user's review
/// queue: each search carries `reviewer` with the leg's identity,
/// so the server returns only open requests with a review
/// addressed to that login — direct user and group reviews on OBS
/// (the OBS leg also carries the user's groups in the search),
/// the token owner's review requests on Gitea. The instance-wide open set is
/// never listed: its rows would eat the row cap and detail budget
/// before any actionable row is classified. That loses two shapes
/// an unfiltered poll would find: bucket A (a submission to a
/// package the user maintains, with no reviewer asked — the
/// filtered search only returns rows carrying a review addressed
/// to the user or one of their groups, so bucket A never fires
/// on a filtered row) and rows
/// carrying only a by_project/by_package ask (no by_user review to
/// match the filter). Those submissions are not silently filed
/// over: the review-queue flow still lists open requests
/// unfiltered, and it records in-flight ones naming queued
/// packages — every queued package's Factory target and devel
/// repository are admitted alongside the configured watch scope
/// (see `queued_repositories` in review_queue.rs), so a
/// contributor submission to either is recorded even with a
/// non-empty packages list — and the gate reads such a record
/// targeting the devel project as foreign_in_flight, which stops
/// the filing. A leg with no
/// identity lists unfiltered and reads UNKNOWN on the missing
/// identity, never "nothing pending". Group reviews are in the
/// poll on the OBS leg: the leg resolves the user's groups once
/// per run and carries them in the search, and the classifier
/// buckets a `by_group` ask naming one of them. A failed group
/// resolution reads the OBS leg UNKNOWN, never a user-only filter.
/// `packages` scopes the legs to queued packages (the Factory name
/// plus the devel name of each queued package): a row is in scope
/// when its target package is in the set, decided on the fetched
/// detail target — the list entry may predate a retarget, so a
/// summary target outside the set proves nothing, and only fresh
/// data drops a row. A row whose detail target names no package
/// is kept — it cannot be proven irrelevant, so dropping it would
/// be a silent loss. In scoped mode every listed row costs a
/// detail fetch, so the row cap and detail budget are derived from
/// the queued set size (see the pipeline's scoped budgets): the
/// queue bounds which rows are fetched, not just which rows can
/// bucket. `None` means unscoped: every open request is classified,
/// and the budgets are the only bound.
/// The scope filter is the ninth parameter: the legs need the
/// queued set alongside the budgets, and the codebase carries
/// this allow for the same shape elsewhere (review_queue.rs).
#[allow(clippy::too_many_arguments)]
pub fn reviewer_discovery_split(
    obs_source: &dyn PullRequestSource,
    gitea_source: &dyn PullRequestSource,
    meta: &dyn ProjectMetaRead,
    obs_user: Option<&str>,
    gitea_user: Option<&str>,
    row_limit: usize,
    max_detail_lookups: usize,
    lookups: &mut usize,
    packages: Option<&BTreeSet<String>>,
) -> ReviewerDiscovery {
    let mut discovery = ReviewerDiscovery {
        user: obs_user.or(gitea_user).unwrap_or_default().to_string(),
        ..ReviewerDiscovery::default()
    };
    // The group directory, read once on first need and shared by
    // every package-maintainer check in the run.
    let mut directory = GroupDirectory::new(obs_source);
    // The team memberships, read once per team per run and shared
    // by every Gitea team ask in the run.
    let teams = TeamMembershipCache::new();
    // The group memberships, read once per group per run and shared
    // by every package-maintainer expansion in the run — and by the
    // user-group resolution below, so one read serves both.
    let memberships = GroupMembershipCache::new();
    // The acting user's OBS groups, resolved once per run: the
    // OBS leg filters on them and the classifier buckets
    // `by_group` asks naming one. A failed resolution reads
    // the leg UNKNOWN (below) — never a user-only filter.
    let obs_groups: Result<Vec<String>, String> = match obs_user {
        Some(user) => groups_of_user(obs_source, user, &mut directory, &memberships),
        None => Ok(Vec::new()),
    };
    let group_names = obs_groups
        .as_ref()
        .map(|groups| groups.iter().map(String::as_str).collect::<BTreeSet<_>>());
    // The queued-package membership, prepared once per leg:
    // exact for OBS, folded once for Gitea — never re-scanned
    // per row by the sort key, the cap, or the classifier.
    let obs_scope =
        packages.map(|packages| QueuedPackageMembership::prepare(ForgeKind::Obs, packages));
    let gitea_scope =
        packages.map(|packages| QueuedPackageMembership::prepare(ForgeKind::Gitea, packages));
    discovery.obs_leg = discover_leg(
        || {
            let groups = match &obs_groups {
                Ok(groups) => groups,
                Err(reason) => return Err(reason.clone()),
            };
            obs_source
                .search_with_reviewer_groups(
                    &PullRequestSearch {
                        backend: Some(PullRequestBackend::Obs),
                        states: vec![PullRequestStatus::Open],
                        reviewer: obs_user.map(str::to_string),
                        ..PullRequestSearch::default()
                    },
                    groups,
                )
                .map_err(|error| error.to_string())
        },
        "obs",
        "OBS",
        None,
        obs_user,
        row_limit,
        obs_scope.as_ref(),
        ForgeKind::Obs,
        &mut discovery,
        &mut |acting_user, summary, leg_discovery| {
            classify_obs(
                obs_source,
                meta,
                acting_user,
                summary,
                &mut *lookups,
                max_detail_lookups,
                obs_scope.as_ref(),
                leg_discovery,
                &mut directory,
                &memberships,
                // The search closure above returns Err while the
                // group resolution failed, so this closure only
                // runs with the groups resolved — there is no
                // empty fallback to take.
                group_names
                    .as_ref()
                    .expect("OBS groups resolved: the search errors otherwise"),
            );
        },
    );
    discovery.gitea_leg = discover_leg(
        || {
            gitea_source
                .search(&PullRequestSearch {
                    backend: Some(PullRequestBackend::Gitea),
                    states: vec![PullRequestStatus::Open],
                    reviewer: gitea_user.map(str::to_string),
                    ..PullRequestSearch::default()
                })
                .map_err(|error| error.to_string())
        },
        "gitea",
        "Gitea",
        None,
        gitea_user,
        row_limit,
        gitea_scope.as_ref(),
        ForgeKind::Gitea,
        &mut discovery,
        &mut |acting_user, summary, leg_discovery| {
            classify_gitea(
                gitea_source,
                acting_user,
                summary,
                &mut *lookups,
                max_detail_lookups,
                gitea_scope.as_ref(),
                &teams,
                leg_discovery,
            );
        },
    );
    discovery
}

/// True when a target repository is in scope for a scoped
/// discovery: its target package is one of the queued packages,
/// or its target names no package at all (unparsable — it cannot
/// be proven irrelevant, so it is kept and classified like an
/// unscoped row). Unscoped (`packages` None) keeps every row.
/// The check runs on the fetched detail target, not the summary:
/// the list entry may predate a retarget, so a summary target
/// outside the queue proves nothing — only the fresh detail
/// target can drop a row, and only when it names a package
/// outside the set. The package is the forge's split
/// (`crate::ident::split_repository`): a well-formed OBS/Gitea
/// target is one slash (`project/package`); a multi-slash target
/// names no package and is kept — it classifies UNKNOWN ("not
/// project/package") instead of being dropped on a guessed
/// segment. A GitLab project path names its package by the last
/// segment. A target naming no package reads `""` and is kept.
fn in_scope(repository: &str, scope: Option<&QueuedPackageMembership>) -> bool {
    // The package match reads the forge's identity rule
    // (`QueuedPackageMembership`, prepared once per leg — the same
    // match the hoisted GitHub poll scope reads): a
    // case-variant repo segment on a folding forge is the
    // queued package; an OBS package name stays exact.
    // Unscoped (`None`) keeps every row.
    scope.is_none_or(|scope| scope.matches(repository))
}

/// One discovery-leg driver, parameterized by forge: the legs
/// share this shape and differ only in the row listing, the
/// classifier, and the warning strings. The listing is a closure
/// over the leg's row source: the OBS/Gitea call sites adapt
/// `PullRequestSource::search` to rows through it, and the
/// GitHub/GitLab call sites list `ReviewRow`s from the polled
/// items. The listing runs first: a listing failure reads UNKNOWN
/// with the poll's own reason, never shadowed behind a missing
/// identity. A leg with no identity (`None`) reads UNKNOWN, never
/// "nothing pending": without an identity its own items cannot
/// be dropped, so its buckets cannot be trusted. (`LegOutcome`
/// defaults to `Known`, so the outcome is returned and the
/// caller assigns it to the leg's field.) Own items, duplicate
/// identities, wrong-arm/malformed rows, and closed rows are
/// dropped before the row cap, so the cap covers unique foreign
/// open rows; a duplicate or malformed row truncates the leg,
/// because the raw list no longer proves complete enumeration.
/// An auth rejection stopping classification mid-list reads
/// UNKNOWN: the rows past the break are unseen, so the leg
/// proves nothing about them. Scoped (`packages` Some): the scope decision is made on
/// the fetched detail target in the classifier, not on the summary
/// — the list entry may predate a retarget, so only fresh data can
/// drop a row. Scope is still a pre-filter hint for the cap: rows
/// whose summary target is in scope sort first, and the cap exempts
/// them (see `cap_leg`) — only the out-of-scope tail counts against
/// it — so a busy instance never drops a legitimately in-scope row
/// before the classifier sees its fresh detail target. A dropped
/// tail row still truncates the leg: its summary may predate a
/// retarget into scope, so dropping it unproven would read Known
/// over a contributor row. The scope rule is the forge's
/// (`in_scope`): OBS/Gitea targets are one slash, so the strict
/// split; GitHub/GitLab targets are nested paths, so the last
/// segment.
///
/// `host` names the host the leg polls, when the leg is a per-host
/// arm (GitHub/GitLab): the truncation warning names it, so a
/// warning on a multi-host deployment says which leg truncated.
/// The OBS/Gitea legs pass `None` — they run per alias group, not
/// per host.
///
/// The classifier takes the acting identity as its first argument:
/// the driver unwraps it, so the closure is never called without
/// one. `classify_obs` needs the project metadata, `classify_gitea`
/// does not, and `classify_github` needs the GitHub source for
/// team-membership re-verification — those differences live in the
/// closure, not the driver.
#[allow(clippy::too_many_arguments)]
pub(crate) fn discover_leg<R: DiscoveryRow>(
    list: impl FnOnce() -> Result<Vec<R>, String>,
    leg: &str,
    name: &str,
    host: Option<&str>,
    user: Option<&str>,
    row_limit: usize,
    packages: Option<&QueuedPackageMembership>,
    forge: ForgeKind,
    discovery: &mut ReviewerDiscovery,
    classify: &mut dyn FnMut(&str, &R, &mut ReviewerDiscovery),
) -> LegOutcome {
    // The listing runs before the identity check: a poll failure
    // surfaces with its own reason instead of hiding behind the
    // no-identity UNKNOWN.
    let rows = match list() {
        Err(reason) => {
            crate::error::note_possible_auth_rejection(&reason);
            discovery.warnings.push(format!(
                "WARNING: {name} reviewer-discovery leg UNKNOWN: {reason}"
            ));
            return LegOutcome::Unknown(reason);
        }
        Ok(rows) => rows,
    };
    let Some(user) = user else {
        let reason = format!("no acting identity on the {name} arm: own items cannot be dropped");
        discovery.warnings.push(format!(
            "WARNING: {name} reviewer-discovery leg UNKNOWN: {reason}"
        ));
        return LegOutcome::Unknown(reason);
    };
    // Identity, arm, status, and own-item drops all run before
    // the cap, so a repeated, wrong-arm, closed, or own row
    // never consumes a cap slot a unique foreign open row
    // needs, and no identity classifies (or buckets) twice. A
    // repeat truncates the leg — the raw list no longer proves
    // complete enumeration, the same rule the source polls'
    // `RowDedup` carries — and drops only when a copy is
    // already kept: a copy the arm/status/own filters dropped
    // never poisons a valid later copy. A wrong-arm or
    // unreadable-status row is malformed for this leg and
    // truncates it the same way, as is a non-open summary on
    // the open-only OBS/Gitea searches; a definitively closed
    // GitHub/GitLab review row drops without truncating, its
    // closure being the fresh list state.
    // The shared RowDedup rule, not a local copy. The warning
    // tracks each repeat's final disposition: a repeat is
    // only "dropped" when a copy was already kept (or the
    // filters drop this copy too); a repeat retained after
    // every earlier copy was dropped says so — diagnostics
    // align with the retained rows.
    let user_identity = forge.normalize_login(user);
    let mut dedup: RowDedup<String> = RowDedup::new();
    let mut duplicate = false;
    let mut duplicate_dropped = false;
    let mut duplicate_retained = false;
    let mut malformed = false;
    let mut kept_rows: Vec<R> = Vec::new();
    for row in rows {
        // The dedup key folds case on the forges whose
        // identities fold: a case-variant handle is the same
        // identity, the way the GitHub poll's dedup key folds
        // owner/repo.
        let handle = identity_name(forge, &row.handle());
        let repeat = match dedup.observe(&handle, &mut duplicate) {
            RowVerdict::Proceed => false,
            RowVerdict::ProceedRepeat => true,
            RowVerdict::DropKeptRepeat => {
                duplicate_dropped = true;
                continue;
            }
        };
        match row.leg_row_state(forge) {
            LegRowState::Open => {}
            LegRowState::Closed => {
                duplicate_dropped |= repeat;
                continue;
            }
            LegRowState::Malformed => {
                malformed = true;
                duplicate_dropped |= repeat;
                continue;
            }
        }
        if forge.login_matches_prepared(row.author(), &user_identity) {
            duplicate_dropped |= repeat;
            continue;
        }
        duplicate_retained |= repeat;
        dedup.mark_kept(handle);
        kept_rows.push(row);
    }
    if duplicate || malformed {
        let mut parts: Vec<&str> = Vec::new();
        if duplicate_dropped {
            parts.push("duplicate rows dropped");
        }
        if duplicate_retained {
            parts.push("duplicate rows retained after earlier copies were dropped");
        }
        if malformed {
            parts.push("malformed rows dropped");
        }
        let what = parts.join(" and ");
        match host {
            Some(host) => discovery.warnings.push(format!(
                "WARNING: {leg} reviewer-discovery leg truncated on {}: {what} before the cap: enumeration unproven",
                crate::notify::strip_newlines(host)
            )),
            None => discovery.warnings.push(format!(
                "WARNING: {leg} reviewer-discovery leg truncated: {what} before the cap: enumeration unproven"
            )),
        }
    }
    // Scope is a pre-filter hint for the cap, not a drop:
    // rows whose summary target is in scope sort first
    // (stable, so list order is kept within each group),
    // and `cap_leg` exempts them from the cap — only the
    // out-of-scope tail counts against it. Retarget-safe
    // confirmation stays in the classifier: a row sorted
    // last on a stale summary target still classifies on
    // its fresh detail target when the cap covers it.
    let mut rows = kept_rows;
    rows.sort_by_cached_key(|row| {
        !(in_scope(row.target_repository(), packages) || row.multi_action())
    });
    let (kept, capped) = cap_leg(rows, row_limit, leg, host, packages, discovery);
    let truncated = capped || duplicate || malformed;
    let shown = kept.len();
    let mut auth_stopped = false;
    for row in kept {
        if crate::error::auth_rejection_noted() {
            auth_stopped = true;
            break;
        }
        // The seen set holds every kept row's handle, before
        // classification: a row the classifier drops as
        // out-of-scope was still listed, so a listed unknown for
        // it is reclassified, never retired as closed — only a
        // complete poll's absence retires (see
        // `Queue::merge_unknown_items`). A row the cap dropped
        // never lands here, so a truncated leg's set stays
        // partial and retires nothing.
        discovery.seen_handles.insert(row.handle());
        classify(user, &row, discovery);
    }
    if auth_stopped {
        // The break leaves listed rows unseen and unclassified:
        // the leg is UNKNOWN, never Known or merely Truncated —
        // a Known leg would let a complete poll retire listed
        // unknowns the break never observed.
        let reason = crate::error::auth_guard_error().to_string();
        discovery.warnings.push(format!(
            "WARNING: {name} reviewer-discovery leg UNKNOWN: {reason}"
        ));
        LegOutcome::Unknown(reason)
    } else if truncated {
        LegOutcome::Truncated { shown }
    } else {
        LegOutcome::Known
    }
}

/// Cap one leg's rows at `row_limit` (0 = uncapped), scope-aware.
/// Scoped (`packages` Some): rows whose summary target is in scope
/// are exempt from the cap — they are always kept, so a busy
/// instance never drops a legitimately in-scope row before
/// `classify_*` sees its fresh detail target. The cap bounds only
/// the summary-out-of-scope tail: at most `row_limit` rows are kept
/// when the in-scope count fits the cap, and every in-scope row is
/// kept when it does not. Unscoped (`packages` None) every row is
/// in scope by definition, so the exemption cannot apply there and
/// the cap binds every row as before. A leg over the cap is
/// truncated when any row was dropped: a dropped tail row is
/// unproven, its summary target may predate a retarget into scope,
/// so only a fresh detail read could drop it, and the cap drops it
/// without one. The warning names the cap loudly, and the host
/// when the leg is a per-host arm (see `discover_leg`). A leg returning
/// exactly the cap is complete — nothing was dropped, so no
/// truncation is reported. The detail budget still bounds the
/// reads: an in-scope row past it reads UNKNOWN in `detail`,
/// never silently dropped.
fn cap_leg<R: DiscoveryRow>(
    rows: Vec<R>,
    row_limit: usize,
    leg: &str,
    host: Option<&str>,
    packages: Option<&QueuedPackageMembership>,
    discovery: &mut ReviewerDiscovery,
) -> (Vec<R>, bool) {
    if row_limit == 0 || rows.len() <= row_limit {
        return (rows, false);
    }
    let total = rows.len();
    // Scope decides which rows the cap exempts, not which drops
    // the leg survives: a dropped tail row is unproven, its
    // summary target may predate a retarget into scope, so the
    // leg reads Truncated whenever any row is dropped. Unscoped
    // every row is in scope, so the cap binds every row as
    // before and the same rule applies there.
    let in_scope_total = match packages {
        None => total,
        Some(packages) => rows
            .iter()
            .filter(|row| in_scope(row.target_repository(), Some(packages)) || row.multi_action())
            .count(),
    };
    let kept: Vec<R> = match packages {
        None => {
            // Unscoped: no scope to exempt on — the cap binds
            // every row as before.
            let mut rows = rows;
            rows.truncate(row_limit);
            rows
        }
        Some(packages) => {
            // Scoped: in-scope-by-summary rows are exempt from
            // the cap (their scope is only confirmed on the fresh
            // detail target in `classify_*`, but dropping one
            // here would discard it before ever being
            // classified); the cap bounds the out-of-scope tail
            // only.
            let allowance = row_limit.saturating_sub(in_scope_total);
            let mut kept = Vec::with_capacity(total.min(row_limit.max(in_scope_total)));
            let mut out_kept = 0usize;
            for row in rows {
                if in_scope(row.target_repository(), Some(packages)) || row.multi_action() {
                    kept.push(row);
                } else if out_kept < allowance {
                    out_kept += 1;
                    kept.push(row);
                }
            }
            kept
        }
    };
    // Any dropped row truncates: the kept set is short of the
    // total exactly when the cap dropped a row, and a dropped
    // row may have retargeted into scope since the summary was
    // listed. Unscoped this equals the in-scope count, because
    // every row is in scope there.
    let truncated = kept.len() < total;
    if truncated {
        let shown = kept.len();
        match host {
            Some(host) => discovery.warnings.push(format!(
                "WARNING: {leg} reviewer-discovery leg truncated on {}: {shown} of {total} rows shown (cap {row_limit}): more items may exist",
                crate::notify::strip_newlines(host)
            )),
            None => discovery.warnings.push(format!(
                "WARNING: {leg} reviewer-discovery leg truncated: {shown} of {total} rows shown (cap {row_limit}): more items may exist"
            )),
        }
    }
    (kept, truncated)
}

/// Spend one lookup from the detail budget. Every per-item forge
/// read — `show`, maintainer, team and project-maintainer reads —
/// draws from the same budget, so no leg reads unboundedly past
/// it. Past the budget the read is not attempted: false means the
/// caller records UNKNOWN with reason "detail budget reached".
fn spend_lookup(lookups: &mut usize, max_detail_lookups: usize) -> bool {
    if *lookups >= max_detail_lookups {
        return false;
    }
    *lookups += 1;
    true
}

/// One per-item detail read, against the lookup budget. Past the
/// budget the item reads UNKNOWN and the leg still counts as known.
/// `target` is the list target: the summary target when the detail
/// read failed, since no fresher target exists then.
fn detail<T>(
    lookups: &mut usize,
    max_detail_lookups: usize,
    handle: &str,
    target: &str,
    discovery: &mut ReviewerDiscovery,
    read: impl FnOnce() -> Result<T, GeectlError>,
) -> Option<T> {
    if !spend_lookup(lookups, max_detail_lookups) {
        discovery.unknown_items.push(UnknownItem {
            handle: handle.to_string(),
            target: target.to_string(),
            reason: "detail budget reached".to_string(),
        });
        return None;
    }
    if crate::error::auth_rejection_noted() {
        discovery.unknown_items.push(UnknownItem {
            handle: handle.to_string(),
            target: target.to_string(),
            reason: format!(
                "detail fetch not attempted: {}",
                crate::error::auth_guard_error()
            ),
        });
        return None;
    }
    match read() {
        Ok(value) => Some(value),
        Err(error) => {
            crate::error::note_geectl_auth_rejection(&error);
            discovery.unknown_items.push(UnknownItem {
                handle: handle.to_string(),
                target: target.to_string(),
                reason: format!("detail fetch failed: {error}"),
            });
            None
        }
    }
}

/// The OBS group directory for one discovery run, read once on
/// first need and shared by every package-maintainer check in the
/// run: the per-call read behind
/// `user_maintains_package` cost one `GET /group` per package ask.
/// The first check that needs it reads it; later checks reuse the
/// outcome, including a failure — a failed directory read still
/// reads UNKNOWN per item, never a run failure, and items that
/// never need the directory (a proven direct Yes answers first)
/// never pay for it. The review-queue signal and grace paths
/// share one directory per arm the same way.
pub struct GroupDirectory<'a> {
    source: &'a dyn PullRequestSource,
    cached: Option<Result<BTreeSet<String>, String>>,
}

impl<'a> GroupDirectory<'a> {
    pub fn new(source: &'a dyn PullRequestSource) -> Self {
        GroupDirectory {
            source,
            cached: None,
        }
    }

    /// The directory, reading it on first need. The error text is
    /// the per-item UNKNOWN reason, formatted once here.
    pub fn get(&mut self) -> &Result<BTreeSet<String>, String> {
        self.cached.get_or_insert_with(|| {
            self.source
                .group_list()
                .map(|names| names.into_iter().collect())
                .map_err(|error| {
                    crate::error::note_geectl_auth_rejection(&error);
                    format!("group list read failed: {error}")
                })
        })
    }
}

/// The OBS groups `user` belongs to, resolved once per run from
/// the shared directory: every group in the directory whose
/// members name the login. The read is listing cost, outside the
/// detail budget — the leg filter and the classifier both need
/// the set before any row is classified, the same way the
/// maintainer checks share the directory read. The member reads go
/// through the run's `GroupMembershipCache`, shared with the
/// package-maintainer expansions: a group read here is not re-read
/// by the classifier, and vice versa — one member read per group per
/// run. The fan-out is bounded by the directory size, not by the row
/// cap. A listed
/// group whose member read fails (404) contributes nothing only
/// when a fresh directory read no longer lists it — the group
/// vanished between the reads; a group still listed, or a
/// directory re-read that itself fails, fails the resolution —
/// the leg reads UNKNOWN, never a user-only filter that would
/// silently re-create the gap being closed.
fn groups_of_user(
    source: &dyn PullRequestSource,
    user: &str,
    directory: &mut GroupDirectory<'_>,
    memberships: &GroupMembershipCache,
) -> Result<Vec<String>, String> {
    let groups = match directory.get() {
        Ok(groups) => groups.clone(),
        Err(reason) => return Err(reason.clone()),
    };
    let mut member = Vec::new();
    for group in &groups {
        if crate::error::auth_rejection_noted() {
            return Err(format!(
                "group member read failed: {}",
                crate::error::auth_guard_error()
            ));
        }
        match memberships.is_group_member(source, group, user) {
            Ok(true) => member.push(group.clone()),
            Ok(false) => {}
            Err(error) if error.kind() == geectl::error::ErrorKind::NotFound => {
                // A listed group whose member read 404s may have
                // vanished between the directory read and this
                // read — or it may be hidden from this caller, or
                // the read may have failed another way that
                // surfaces as 404. Disappearance is established
                // only by a fresh directory read that no longer
                // lists the group; anything else propagates as
                // UNKNOWN rather than declaring the group set
                // complete without it.
                match source.group_list() {
                    Ok(names) if !names.iter().any(|name| name == group) => {}
                    _ => return Err(format!("group member read failed: {error}")),
                }
            }
            Err(error) => {
                crate::error::note_geectl_auth_rejection(&error);
                return Err(format!("group member read failed: {error}"));
            }
        }
    }
    Ok(member)
}

/// The Gitea team memberships read this run, keyed by (team id,
/// login): a team ask re-verified on an earlier row costs no
/// second geectl read and no detail-budget spend on the next one.
/// The GitHub per-team cache, generalized to the trait-backed
/// Gitea reads — the `PullRequestClient` the trait is implemented
/// for is a geectl type, so the cache cannot live on the source
/// the way `GitHubSource`'s does; it lives per run next to
/// `GroupDirectory` instead. One cache serves one source: team
/// ids are per-host, so a cache shared across hosts would mix
/// teams from different Gitea instances. A failed read is not
/// cached — it is retried next time, like the GitHub cache.
#[derive(Default)]
pub struct TeamMembershipCache {
    memberships: std::cell::RefCell<HashMap<(i64, String), bool>>,
}

impl TeamMembershipCache {
    pub fn new() -> Self {
        TeamMembershipCache {
            memberships: std::cell::RefCell::new(HashMap::new()),
        }
    }

    /// The cached answer, if this run already read it: `None`
    /// means no read yet.
    pub fn cached_team_membership(&self, team_id: i64, login: &str) -> Option<bool> {
        self.memberships
            .borrow()
            .get(&(team_id, login.to_string()))
            .copied()
    }

    /// Whether `login` is a member of Gitea team `team_id`: the
    /// cached answer when present, else one read through the
    /// source, stored on success.
    pub fn is_team_member(
        &self,
        source: &dyn PullRequestSource,
        team_id: i64,
        login: &str,
    ) -> Result<bool, GeectlError> {
        if let Some(member) = self.cached_team_membership(team_id, login) {
            return Ok(member);
        }
        let member = source.is_team_member(team_id, login).inspect_err(|error| {
            crate::error::note_geectl_auth_rejection(error);
        })?;
        self.memberships
            .borrow_mut()
            .insert((team_id, login.to_string()), member);
        Ok(member)
    }
}

/// The OBS group memberships read this run, per group: a group
/// ask re-verified on an earlier row costs no second geectl read.
/// The mirror of `TeamMembershipCache` for OBS groups — the
/// `PullRequestSource` the trait is implemented for is a geectl
/// type, so the cache cannot live on the source; it lives per run
/// next to the team cache instead. One cache serves one source:
/// group names are per-host, so a cache shared across hosts
/// would mix groups from different OBS instances. A failed read
/// is not cached — it is retried next time, like the team cache.
#[derive(Default)]
pub struct GroupMembershipCache {
    memberships: std::cell::RefCell<HashMap<String, BTreeSet<String>>>,
}

impl GroupMembershipCache {
    pub fn new() -> Self {
        GroupMembershipCache {
            memberships: std::cell::RefCell::new(HashMap::new()),
        }
    }

    /// Whether `login` is a member of OBS group `group`: the
    /// cached members when present, else one read through the
    /// source, stored on success. Membership is a set lookup,
    /// never a scan of the member list.
    pub fn is_group_member(
        &self,
        source: &dyn PullRequestSource,
        group: &str,
        login: &str,
    ) -> Result<bool, GeectlError> {
        if let Some(members) = self.memberships.borrow().get(group) {
            return Ok(members.contains(login));
        }
        let members: BTreeSet<String> = source
            .group_members(group)
            .inspect_err(|error| {
                crate::error::note_geectl_auth_rejection(error);
            })?
            .into_iter()
            .collect();
        let member = members.contains(login);
        self.memberships
            .borrow_mut()
            .insert(group.to_string(), members);
        Ok(member)
    }

    /// The members of OBS group `group`: the cached members when
    /// present, else one read through the source, stored on
    /// success. The same per-run cache `is_group_member` reads:
    /// a group expanded for one row is not re-read for the next.
    pub fn members(
        &self,
        source: &dyn PullRequestSource,
        group: &str,
    ) -> Result<BTreeSet<String>, GeectlError> {
        self.members_via(group, |group| source.group_members(group))
    }

    /// The members of OBS group `group`, read through `read` on a
    /// cache miss: the cached members when present, else one read,
    /// stored on success. `members` is this with the source's own
    /// read; a caller that is not a `PullRequestSource` — geectl's
    /// `SshObsClient` — passes its own group read here.
    pub fn members_via(
        &self,
        group: &str,
        read: impl FnOnce(&str) -> Result<Vec<String>, GeectlError>,
    ) -> Result<BTreeSet<String>, GeectlError> {
        if let Some(members) = self.memberships.borrow().get(group) {
            return Ok(members.clone());
        }
        let members: BTreeSet<String> = read(group)
            .inspect_err(|error| {
                crate::error::note_geectl_auth_rejection(error);
            })?
            .into_iter()
            .collect();
        self.memberships
            .borrow_mut()
            .insert(group.to_string(), members.clone());
        Ok(members)
    }
}

/// True when `user` is an explicit person `maintainer` of
/// `project/package`, from the package maintainers. The read draws
/// from the detail budget: past it the read is not attempted and
/// errs "detail budget reached". A failed read errs with its
/// reason. Either error reads UNKNOWN, never "not a maintainer".
/// A maintainer entry for `user` itself that collides with a
/// group id and carries neither whois email nor realname is
/// unprovable — the flattened list cannot tell the person grant
/// from the group grant — so the read errs instead of answering
/// No.
/// The group directory comes from the run's shared read
/// (`GroupDirectory`): the first check that needs it reads it,
/// later checks reuse it. The group members come from the run's
/// shared cache (`GroupMembershipCache`): a group expanded for
/// one row is not re-read for the next.
#[allow(clippy::too_many_arguments)]
fn user_maintains_package(
    source: &dyn PullRequestSource,
    user: &str,
    project: &str,
    package: &str,
    directory: &mut GroupDirectory<'_>,
    memberships: &GroupMembershipCache,
    lookups: &mut usize,
    max_detail_lookups: usize,
) -> Result<bool, String> {
    if !spend_lookup(lookups, max_detail_lookups) {
        return Err("detail budget reached".to_string());
    }
    match source.maintainers(project, package) {
        Ok(roles) => {
            let maintainers: Vec<NamedRole> = roles
                .into_iter()
                .filter(|role| role.role == "maintainer")
                .collect();
            // A proven direct Yes short-circuits before expanding
            // unrelated groups: an entry carrying whois email or
            // realname is proven a person — groups
            // never carry either — so it needs no directory read
            // at all, and a name outside the group directory is a
            // person by elimination. A failing or unrelated group
            // read never turns this Yes into an error.
            if maintainers
                .iter()
                .any(|role| role.name == user && (role.email.is_some() || role.realname.is_some()))
            {
                return Ok(true);
            }
            let groups = match directory.get() {
                Ok(groups) => groups,
                Err(reason) => return Err(reason.clone()),
            };
            if maintainers
                .iter()
                .any(|role| role.name == user && !groups.contains(&role.name))
            {
                return Ok(true);
            }
            // A colliding entry for `user` itself is unprovable:
            // the name is a group id and the entry carries
            // neither whois email nor realname, so the
            // flattened list cannot tell whether the grant belongs
            // to the person `user` or to the group. The group check
            // below answers Yes under the group reading only when
            // `user` is a group member; a No there would drop a
            // grant the read cannot disprove, so it fails closed:
            // UNKNOWN, never "not a maintainer".
            // The short-circuits above already excluded an entry
            // carrying either field or outside the directory, so
            // the check below only needs the name and the
            // directory.
            let unprovable = maintainers
                .iter()
                .any(|role| role.name == user && groups.contains(&role.name));
            // Unlike a direct grant, a group match cannot mask a later read failure.
            let mut member = false;
            for role in maintainers {
                if groups.contains(&role.name) {
                    member |= memberships
                        .is_group_member(source, &role.name, user)
                        .map_err(|error| format!("maintainer read failed: {error}"))?;
                }
            }
            if member {
                return Ok(true);
            }
            if unprovable {
                return Err(format!(
                    "unprovable maintainer grant for {user}: the entry collides with a group id and carries neither whois email nor realname"
                ));
            }
            Ok(false)
        }
        Err(error) => {
            crate::error::note_geectl_auth_rejection(&error);
            Err(format!("maintainer read failed: {error}"))
        }
    }
}

/// Verify a fetched detail against the summary that listed it:
/// true only when the detail is the listed item and still open.
/// A detail answering a different reference proves nothing
/// about the listed row — its asks and target are another
/// item's — so the row reads UNKNOWN, never bucketed on the
/// wrong item. A detail no longer open drops the row with no
/// bucket and no unknown, mirroring the GitHub/GitLab
/// classifiers' non-open skip on the fresh state: the summary
/// listed it open, the detail is fresher, and its closure is
/// proven. The reference check runs first: a mismatched
/// detail's status says nothing about the listed row.
fn detail_is_listed_open(
    summary: &PullRequestSummary,
    pull_request: &geectl::pull_request::PullRequest,
    discovery: &mut ReviewerDiscovery,
) -> bool {
    if pull_request.reference != summary.reference {
        discovery.unknown_items.push(UnknownItem {
            handle: summary.reference.to_string(),
            target: summary.target.repository.clone(),
            reason: format!(
                "detail reference mismatch: listed {}, detail {}",
                summary.reference, pull_request.reference
            ),
        });
        return false;
    }
    pull_request.status == PullRequestStatus::Open
}

/// Classify one OBS summary into bucket A or B.
#[allow(clippy::too_many_arguments)]
fn classify_obs(
    source: &dyn PullRequestSource,
    meta: &dyn ProjectMetaRead,
    user: &str,
    summary: &PullRequestSummary,
    lookups: &mut usize,
    max_detail_lookups: usize,
    packages: Option<&QueuedPackageMembership>,
    discovery: &mut ReviewerDiscovery,
    directory: &mut GroupDirectory<'_>,
    memberships: &GroupMembershipCache,
    user_groups: &BTreeSet<&str>,
) {
    let handle = summary.reference.to_string();
    let Some(pull_request) = detail(
        lookups,
        max_detail_lookups,
        &handle,
        &summary.target.repository,
        discovery,
        || source.show(&summary.reference),
    ) else {
        return;
    };
    if !detail_is_listed_open(summary, &pull_request, discovery) {
        return;
    }
    // Scope is decided on the fetched detail target, not the
    // summary: the list entry may predate a retarget, so a
    // summary target outside the queue proves nothing. A detail
    // target outside the queue drops the row — proven irrelevant
    // on fresh data. A detail target naming no package is kept.
    // The detail view carries only the first action's target:
    // a multi-action request whose first action is out of
    // scope may target a queued package on a later action, so
    // the raw request is read and every action judged; a
    // failed read is UNKNOWN, never a proven-irrelevant drop.
    // Every in-scope target, not the first alone: a request
    // targeting two queued packages buckets under both, or
    // the gate files over it into the second. A multi-action
    // request therefore always raw-reads, even when its first
    // action is in scope.
    let effective_targets: Vec<String> = if pull_request.action_count > 1 {
        let PullRequestRef::Obs(id) = pull_request.reference else {
            return;
        };
        let Some(request) = detail(
            lookups,
            max_detail_lookups,
            &handle,
            &summary.target.repository,
            discovery,
            || source.obs_request(id),
        ) else {
            return;
        };
        if request.id != id {
            discovery.unknown_items.push(UnknownItem {
                handle: handle.clone(),
                target: summary.target.repository.clone(),
                reason: format!("obs_request answered request {} for obs:{id}", request.id),
            });
            return;
        }
        let mut targets: Vec<String> = Vec::new();
        for target in request
            .actions
            .iter()
            .filter_map(crate::review_queue::obs_action_target_repository)
            .filter(|target| in_scope(target, packages))
        {
            if !targets.contains(&target) {
                targets.push(target);
            }
        }
        targets
    } else if in_scope(&pull_request.target.repository, packages) {
        vec![pull_request.target.repository.clone()]
    } else {
        Vec::new()
    };
    if effective_targets.is_empty() {
        return;
    }
    // One bucketed summary per effective target: membership
    // was decided from the detail (or the watched actions),
    // so the stored package must be that target's, not the
    // summary's stale name.
    let summaries: Vec<PullRequestSummary> = effective_targets
        .iter()
        .map(|target| {
            let mut summary = summary.clone();
            summary.target = pull_request.target.clone();
            if *target != pull_request.target.repository {
                summary.target.commit = None;
            }
            summary.target.repository = target.clone();
            summary
        })
        .collect();
    // Bucket A: no reviewer asked, and the user maintains the target.
    // The target comes from the fetched detail, not the summary:
    // the list entry may predate a retarget. A target repository
    // that is not project/package reads UNKNOWN, never dropped:
    // the item cannot be classified, so it is surfaced like the
    // maintainer-read failure below.
    if pull_request.reviews.is_empty() {
        for (target, summary) in effective_targets.iter().zip(&summaries) {
            let Some((project, package)) = split_repository(ForgeKind::Obs, target) else {
                discovery.unknown_items.push(UnknownItem {
                    handle: handle.clone(),
                    target: target.clone(),
                    reason: "target repository is not project/package".to_string(),
                });
                continue;
            };
            match user_maintains_package(
                source,
                user,
                project,
                package,
                directory,
                memberships,
                lookups,
                max_detail_lookups,
            ) {
                Ok(true) => {
                    discovery.bucket_a.push(summary.clone());
                }
                Ok(false) => {}
                Err(reason) => {
                    crate::error::note_possible_auth_rejection(&reason);
                    discovery.unknown_items.push(UnknownItem {
                        handle: handle.clone(),
                        target: target.clone(),
                        reason,
                    });
                }
            }
        }
        return;
    }
    // Bucket B: a review pending of the user. Every pending ask
    // is evaluated: a match buckets the item, an unreadable ask
    // reads UNKNOWN, and only a full pass with neither buckets it
    // nowhere.
    let mut matched = false;
    let mut unknown: Option<String> = None;
    for review in &pull_request.reviews {
        if crate::error::auth_rejection_noted() {
            // Unevaluated asks remain: UNKNOWN, never a silent
            // drop a complete poll would retire.
            unknown.get_or_insert_with(|| {
                format!(
                    "review ask not evaluated: {}",
                    crate::error::auth_guard_error()
                )
            });
            break;
        }
        if review.state != OpinionState::Asked {
            continue;
        }
        match review_asked_of_user(
            source,
            meta,
            user,
            review,
            directory,
            memberships,
            lookups,
            max_detail_lookups,
            user_groups,
        ) {
            AskOutcome::Yes => {
                matched = true;
                break;
            }
            AskOutcome::No => {}
            AskOutcome::Unknown(reason) => {
                // Note at once, not after the loop: a rejection
                // on this ask must stop the next ask presenting
                // the same credential within the row.
                crate::error::note_possible_auth_rejection(&reason);
                // The first ask the run could not evaluate
                // supplies the recorded reason.
                unknown.get_or_insert(reason);
                if crate::error::auth_rejection_noted() {
                    break;
                }
            }
        }
    }
    if matched {
        discovery.bucket_b.extend(summaries);
    } else if let Some(reason) = unknown {
        crate::error::note_possible_auth_rejection(&reason);
        discovery.unknown_items.push(UnknownItem {
            handle: handle.clone(),
            target: effective_targets[0].clone(),
            reason,
        });
    }
}

/// Whether a pending review ask names `user`.
enum AskOutcome {
    /// The ask names the user.
    Yes,
    /// The ask names someone (or something) else.
    No,
    /// The ask cannot be evaluated: the read failed, so the item
    /// reads UNKNOWN, never dropped.
    Unknown(String),
}

/// True when a pending review ask names `user`: by user (exact
/// login), by group naming one of the user's groups (resolved
/// once per run for the leg filter), or by project/package the
/// user maintains.
/// `reviewer` is `ReviewTarget::describe`: the parts present are
/// joined with `", "`, so one ask can name several targets
/// ("user carol, project devel:foo/package foo"). Every part is
/// evaluated: a part naming the user buckets the item, a part whose
/// maintainer read fails reads UNKNOWN, and only a full pass with
/// neither buckets it nowhere. The first part that cannot be
/// evaluated supplies the UNKNOWN reason.
#[allow(clippy::too_many_arguments)]
fn review_asked_of_user(
    source: &dyn PullRequestSource,
    meta: &dyn ProjectMetaRead,
    user: &str,
    review: &geectl::pull_request::ReviewOpinion,
    directory: &mut GroupDirectory<'_>,
    memberships: &GroupMembershipCache,
    lookups: &mut usize,
    max_detail_lookups: usize,
    user_groups: &BTreeSet<&str>,
) -> AskOutcome {
    let mut unknown: Option<String> = None;
    for part in review.reviewer.split(", ") {
        if crate::error::auth_rejection_noted() {
            unknown.get_or_insert_with(|| {
                format!(
                    "review ask not evaluated: {}",
                    crate::error::auth_guard_error()
                )
            });
            break;
        }
        // by_user: the part names the login exactly.
        if let Some(login) = part.strip_prefix("user ") {
            if login == user {
                return AskOutcome::Yes;
            }
            continue;
        }
        // by_group: the ask names the user when the group is
        // one of the user's own, resolved once per run.
        if let Some(group) = part.strip_prefix("group ") {
            if user_groups.contains(group) {
                return AskOutcome::Yes;
            }
            continue;
        }
        // by_project/by_package: `project P` or `project P/package p`.
        // Anything else is a part `describe()` never produced — a
        // future `ReviewTarget` variant, say — and reads UNKNOWN,
        // never silently `No`: an ask the daemon cannot evaluate
        // must not drop.
        let Some((project, package)) = parse_review_target(part) else {
            unknown.get_or_insert_with(|| format!("unrecognized review target part: {part:?}"));
            continue;
        };
        match package {
            Some(package) => {
                match user_maintains_package(
                    source,
                    user,
                    project,
                    package,
                    directory,
                    memberships,
                    lookups,
                    max_detail_lookups,
                ) {
                    Ok(true) => return AskOutcome::Yes,
                    Ok(false) => {}
                    Err(reason) => {
                        crate::error::note_possible_auth_rejection(&reason);
                        unknown.get_or_insert(reason);
                        if crate::error::auth_rejection_noted() {
                            break;
                        }
                    }
                }
            }
            None => {
                if !spend_lookup(lookups, max_detail_lookups) {
                    unknown.get_or_insert_with(|| "detail budget reached".to_string());
                } else {
                    match meta.project_maintainers(project, memberships) {
                        Ok(maintainers) => {
                            if maintainers.contains(user) {
                                return AskOutcome::Yes;
                            }
                        }
                        Err(error) => {
                            crate::error::note_geectl_auth_rejection(&error);
                            unknown.get_or_insert_with(|| {
                                format!("project maintainer read failed: {error}")
                            });
                            if crate::error::auth_rejection_noted() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    match unknown {
        Some(reason) => AskOutcome::Unknown(reason),
        None => AskOutcome::No,
    }
}

/// Parse one `project P` / `project P/package p` part of a review
/// ask (one `, `-joined part of `ReviewTarget::describe`). Returns
/// the project and the package when it names one.
fn parse_review_target(reviewer: &str) -> Option<(&str, Option<&str>)> {
    let rest = reviewer.strip_prefix("project ")?;
    match rest.split_once("/package ") {
        Some((project, package)) => Some((project, Some(package))),
        None => Some((rest, None)),
    }
}

/// Classify one Gitea summary into bucket C.
#[allow(clippy::too_many_arguments)]
fn classify_gitea(
    source: &dyn PullRequestSource,
    user: &str,
    summary: &PullRequestSummary,
    lookups: &mut usize,
    max_detail_lookups: usize,
    packages: Option<&QueuedPackageMembership>,
    teams: &TeamMembershipCache,
    discovery: &mut ReviewerDiscovery,
) {
    let handle = summary.reference.to_string();
    let Some(pull_request) = detail(
        lookups,
        max_detail_lookups,
        &handle,
        &summary.target.repository,
        discovery,
        || source.show(&summary.reference),
    ) else {
        return;
    };
    if !detail_is_listed_open(summary, &pull_request, discovery) {
        return;
    }
    // Scope is decided on the fetched detail target, not the
    // summary — see `classify_obs`: only fresh data can drop a
    // row, and the bucketed summary carries the detail target so
    // the stored package is the detail-derived one.
    if !in_scope(&pull_request.target.repository, packages) {
        return;
    }
    let mut summary = summary.clone();
    summary.target = pull_request.target.clone();
    let summary = &summary;
    // Every ask is evaluated, like the OBS leg: a match buckets
    // the item, an unverifiable ask reads UNKNOWN, and only a full
    // pass with neither buckets it nowhere. An unverifiable ask
    // never aborts the scan — a later ask may still name the user.
    let mut unknown: Option<String> = None;
    let user_identity = ForgeKind::Gitea.normalize_login(user);
    for review in &pull_request.reviews {
        if crate::error::auth_rejection_noted() {
            unknown.get_or_insert_with(|| {
                format!(
                    "review ask not evaluated: {}",
                    crate::error::auth_guard_error()
                )
            });
            break;
        }
        if review.state != OpinionState::Asked {
            continue;
        }
        // Asked of the user by login, folded per the forge's case rule.
        if ForgeKind::Gitea.login_matches_prepared(&review.reviewer, &user_identity) {
            discovery.bucket_c.push(summary.clone());
            return;
        }
        // Asked of a team: re-verify membership per row, cached
        // per team per run. A member is in; a non-member is out;
        // a failed membership read is UNKNOWN, never silently
        // skipped. A team ask without a team id cannot be
        // verified at all, so it reads UNKNOWN.
        if let Some(team_id) = review.team_id {
            // A cached membership is free: the per-run cache is
            // checked before spending from the detail budget, so
            // a team re-verified on an earlier row costs nothing
            // on the next one.
            match teams.cached_team_membership(team_id, user) {
                Some(true) => {
                    discovery.bucket_c.push(summary.clone());
                    return;
                }
                Some(false) => {}
                None => {
                    if !spend_lookup(lookups, max_detail_lookups) {
                        unknown.get_or_insert_with(|| "detail budget reached".to_string());
                        continue;
                    }
                    match teams.is_team_member(source, team_id, user) {
                        Ok(true) => {
                            discovery.bucket_c.push(summary.clone());
                            return;
                        }
                        Ok(false) => {}
                        Err(error) => {
                            crate::error::note_geectl_auth_rejection(&error);
                            let refusal = crate::error::geectl_refusal(&error);
                            unknown.get_or_insert_with(|| {
                                format!("team membership read failed: {error}")
                            });
                            if refusal.is_some() || crate::error::auth_rejection_noted() {
                                break;
                            }
                        }
                    }
                }
            }
        } else if review.reviewer.starts_with('@') {
            // The first unverifiable ask's reason is the
            // recorded one: a later ask never overwrites it.
            unknown.get_or_insert_with(|| {
                format!(
                    "team review {} carries no team id: membership cannot be verified",
                    review.reviewer
                )
            });
        }
    }
    if let Some(reason) = unknown {
        crate::error::note_possible_auth_rejection(&reason);
        discovery.unknown_items.push(UnknownItem {
            handle: handle.clone(),
            target: pull_request.target.repository.clone(),
            reason,
        });
    }
}

/// Classify one GitHub row into `bucket_github`: open, asked of
/// the user by exact login, or a team ask re-verified per row
/// through team membership, or assigned to the user by exact
/// login. No bucket A: there is no maintainer-read equivalent.
/// No bucket B: GitHub asks are by reviewer, not by project or
/// package. The list item already carries the asks, so no
/// per-row detail read is needed: the shared detail budget is
/// spent only on membership re-verification, cached per team per
/// cycle by the source.
pub(crate) fn classify_github(
    source: &GitHubSource,
    user: &str,
    row: &ReviewRow,
    lookups: &mut usize,
    max_detail_lookups: usize,
    packages: Option<&QueuedPackageMembership>,
    discovery: &mut ReviewerDiscovery,
) {
    // Only open rows classify: the poll lists open pull
    // requests, so a row carrying another state is stale input,
    // never a bucketed item.
    if row.status != "open" {
        return;
    }
    // Scope is decided on the list target: the list is fresh, so
    // no detail fetch stands between the row and its scope. A
    // target naming no package is kept — it cannot be proven
    // irrelevant, so dropping it would be a silent loss.
    if !in_scope(&row.target, packages) {
        return;
    }
    let user_identity = ForgeKind::GitHub.normalize_login(user);
    // Asked of the user by login, folded per the forge's case rule.
    if row
        .asked_direct
        .iter()
        .any(|login| ForgeKind::GitHub.login_matches_prepared(login, &user_identity))
    {
        discovery.bucket_github.push(row.clone());
        return;
    }
    // Assigned to the user by login, folded per the forge's case rule.
    if row
        .assignees
        .iter()
        .any(|assignee| ForgeKind::GitHub.login_matches_prepared(assignee, &user_identity))
    {
        discovery.bucket_github.push(row.clone());
        return;
    }
    // Team asks: re-verified per row through team membership. A
    // member is in; a non-member is out; a failed membership read
    // is UNKNOWN, never silently skipped. A team ask without a
    // resolvable org cannot be verified at all, so it reads
    // UNKNOWN. A match buckets the item; an unverifiable ask
    // never aborts the scan — a later ask may still name the
    // user.
    let org = row.target.split_once('/').map(|(org, _)| org);
    let mut unknown: Option<String> = None;
    for team in &row.asked_teams {
        if crate::error::auth_rejection_noted() {
            unknown.get_or_insert_with(|| {
                format!(
                    "team membership read failed: {}",
                    crate::error::auth_guard_error()
                )
            });
            break;
        }
        let Some(org) = org else {
            // The first unverifiable ask's reason is the
            // recorded one: a later ask never overwrites it.
            unknown.get_or_insert_with(|| {
                format!(
                    "team review {team} carries no resolvable org: membership cannot be verified"
                )
            });
            continue;
        };
        if team.is_empty() {
            unknown.get_or_insert_with(|| {
                "team review carries no team slug: membership cannot be verified".to_string()
            });
            continue;
        }
        // A cached membership is free: the per-team cache is
        // checked before spending from the detail budget, so a
        // team re-verified on an earlier row costs nothing on
        // the next one.
        match source.cached_team_membership(org, team, user) {
            Some(true) => {
                discovery.bucket_github.push(row.clone());
                return;
            }
            Some(false) => {}
            None => {
                if !spend_lookup(lookups, max_detail_lookups) {
                    unknown.get_or_insert_with(|| "detail budget reached".to_string());
                    continue;
                }
                match source.is_team_member(org, team, user) {
                    Ok(true) => {
                        discovery.bucket_github.push(row.clone());
                        return;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        // The one refusal classification: auth,
                        // forbidden, rate-limit, and
                        // not-configured stop the ask loop; only
                        // auth notes the daemon breaker.
                        let refusal = error.refusal();
                        if refusal == Some(crate::sources::Refusal::Auth) {
                            crate::error::note_auth_rejection(error.to_string());
                        }
                        unknown
                            .get_or_insert_with(|| format!("team membership read failed: {error}"));
                        if refusal.is_some() || crate::error::auth_rejection_noted() {
                            break;
                        }
                    }
                }
            }
        }
    }
    if let Some(reason) = unknown {
        crate::error::note_possible_auth_rejection(&reason);
        discovery.unknown_items.push(UnknownItem {
            handle: row.handle.clone(),
            target: row.target.clone(),
            reason,
        });
    }
}

/// Classify one GitLab row into `bucket_gitlab`: open, the user
/// in the MR's reviewer list by exact username, or assigned to
/// the user by exact username. GitLab MR reviewers are users;
/// there is no team review-request on that forge, so no team
/// re-verification exists here. No bucket A or B, for the same
/// reason as GitHub. The list item already carries the asks, so
/// this classifier spends no detail budget.
pub(crate) fn classify_gitlab(
    user: &str,
    row: &ReviewRow,
    packages: Option<&QueuedPackageMembership>,
    discovery: &mut ReviewerDiscovery,
) {
    // GitLab spells the open state `opened`.
    if row.status != "open" && row.status != "opened" {
        return;
    }
    // Scope is decided on the list target — see
    // `classify_github`: only fresh data can drop a row, and the
    // list target is the fresh data here.
    if !in_scope(&row.target, packages) {
        return;
    }
    let user_identity = ForgeKind::GitLab.normalize_login(user);
    if row
        .asked_direct
        .iter()
        .any(|login| ForgeKind::GitLab.login_matches_prepared(login, &user_identity))
        || row
            .assignees
            .iter()
            .any(|assignee| ForgeKind::GitLab.login_matches_prepared(assignee, &user_identity))
    {
        discovery.bucket_gitlab.push(row.clone());
    }
}

// ---------------------------------------------------------------------
// Updater discovery
// ---------------------------------------------------------------------

/// One read of one updater source for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceRead {
    /// The source answered with a version (or confirmed none).
    Ok,
    /// A 404 / "no releases" answer: a fact, not a loss, and it
    /// does not degrade the run.
    NotFound,
    /// The source answered nothing usable: lost, with its reason.
    Lost(String),
}

/// One updater source, probed per package. Production adapts the
/// existing collectors (`CollectorProbe`); tests inject fakes.
pub trait SourceProbe {
    fn source_name(&self) -> &'static str;
    fn probe(&self, package: &str) -> SourceRead;
}

/// A `SourceProbe` over an existing version collector: an error is
/// a lost source, `NotFound` is a 404 fact, a candidate is `Ok`, and
/// `NoStable` reads like `NotFound` here — the reviewer-discovery
/// sweep only needs answered vs lost, and the source did answer.
pub struct CollectorProbe<C> {
    collector: C,
}

impl<C> CollectorProbe<C> {
    pub fn new(collector: C) -> Self {
        CollectorProbe { collector }
    }
}

impl<C: Collector> SourceProbe for CollectorProbe<C> {
    fn source_name(&self) -> &'static str {
        self.collector.name()
    }

    fn probe(&self, package: &str) -> SourceRead {
        // Through the one collector boundary: candidate
        // sanity and panic degradation live in
        // collectors::probe, shared with the watcher paths — a
        // panicking or garbage-answering collector reads Lost
        // here exactly as there, never a crashed sweep.
        match crate::collectors::probe(&self.collector, package).1 {
            Ok(VersionOutcome::Found(_)) => SourceRead::Ok,
            Ok(VersionOutcome::NotFound) => SourceRead::NotFound,
            // Present but no stable release: the source answered, so
            // the read is a fact, not a loss — and not a version.
            Ok(VersionOutcome::NoStable) => SourceRead::NotFound,
            Err(error) => SourceRead::Lost(error.to_string()),
        }
    }
}

/// The coverage verdict for an updater sweep. The `outdated.py`
/// failure it closes: an exit-code caller could read a partial
/// sweep as clean, because UNDETERMINED names still ended the run
/// with exit 0. Here a partial sweep is a `Partial` verdict in
/// the value itself, never a clean report with a warning attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageVerdict {
    /// Every source answered for every package.
    Complete,
    /// Complete except deliberate skips, named on the verdict.
    CompleteExceptDeliberate(Vec<String>),
    /// Lost sources, and packages no source determined.
    Partial {
        lost: Vec<String>,
        undetermined: Vec<String>,
    },
}

/// Per-package coverage: the per-source state for the package.
#[derive(Debug, Clone)]
pub struct PackageCoverage {
    /// The distribution target this coverage was swept for:
    /// source states land on that target's entry only.
    pub target: crate::target::Target,
    pub package: String,
    pub sources: Vec<(String, SourceState)>,
    /// Sources lost for this package.
    pub lost: Vec<String>,
}

/// An updater sweep over the queue's packages: Repology + Anitya +
/// the forge pass, evaluated per package and per source. A lost
/// source degrades with a WARNING and the report ends in a
/// coverage verdict — the verdict, not text, carries the partial
/// state, and the daemon core applies the per-source states to
/// queue items with `Queue::set_source_state`.
#[derive(Debug, Clone)]
pub struct UpdaterDiscovery {
    pub packages: Vec<PackageCoverage>,
    pub warnings: Vec<String>,
    pub verdict: CoverageVerdict,
}

impl UpdaterDiscovery {
    /// Evaluate the sweep. `probes` are the sources in priority
    /// order; `deliberate_skips` names sources skipped on purpose
    /// (the `--no-*` shape), which the verdict names instead of
    /// treating as a loss. No packages is wrong input and errors
    /// (the script's exit 3 for a run with no names at all).
    pub fn evaluate(
        packages: &[String],
        probes: &[&dyn SourceProbe],
        deliberate_skips: &[String],
    ) -> Result<Self, DiscoveryError> {
        if packages.is_empty() {
            return Err(DiscoveryError(
                "updater discovery: no packages to discover".to_string(),
            ));
        }
        if probes.is_empty() {
            return Err(DiscoveryError(
                "updater discovery: no sources to probe".to_string(),
            ));
        }
        let mut warnings = Vec::new();
        // One warning per lost (source, reason), naming every
        // package it was lost for with that reason (up to five,
        // then a count): grouping on the source alone attributed
        // the first reason to every package. Built after the
        // sweep, once every affected package is known.
        let mut lost_warnings: Vec<(String, String, Vec<String>)> = Vec::new();
        let mut lost_warning_index: std::collections::HashMap<(String, String), usize> =
            std::collections::HashMap::new();
        let mut lost_sources: Vec<String> = Vec::new();
        let mut lost_source_seen: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut undetermined: Vec<String> = Vec::new();
        let mut covered = Vec::new();
        for package in packages {
            let mut sources = Vec::new();
            let mut lost = Vec::new();
            let mut determined = false;
            for probe in probes {
                let name = probe.source_name().to_string();
                match probe.probe(package) {
                    SourceRead::Ok => {
                        sources.push((name, SourceState::Ok));
                        // Only a version determines the package: a
                        // 404 is a fact about the source, not a
                        // version for the package.
                        determined = true;
                    }
                    SourceRead::NotFound => {
                        sources.push((name, SourceState::Ok));
                    }
                    SourceRead::Lost(reason) => {
                        sources.push((name.clone(), SourceState::Lost));
                        lost.push(name.clone());
                        if lost_source_seen.insert(name.clone()) {
                            lost_sources.push(name.clone());
                        }
                        match lost_warning_index.get(&(name.clone(), reason.clone())) {
                            Some(&index) => {
                                lost_warnings[index].2.push(package.clone());
                            }
                            None => {
                                lost_warning_index
                                    .insert((name.clone(), reason.clone()), lost_warnings.len());
                                lost_warnings.push((
                                    name.clone(),
                                    reason.clone(),
                                    vec![package.clone()],
                                ));
                            }
                        }
                    }
                }
            }
            if !determined {
                undetermined.push(package.clone());
            }
            covered.push(PackageCoverage {
                target: crate::target::Target::Factory,
                package: package.clone(),
                sources,
                lost,
            });
        }
        for (name, reason, packages) in &lost_warnings {
            let mut named = packages
                .iter()
                .take(5)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if packages.len() > 5 {
                named.push_str(&format!(" (+{} more)", packages.len() - 5));
            }
            warnings.push(format!("WARNING: source {name} lost for {named}: {reason}"));
        }
        let verdict = if !lost_sources.is_empty() || !undetermined.is_empty() {
            CoverageVerdict::Partial {
                lost: lost_sources,
                undetermined,
            }
        } else if !deliberate_skips.is_empty() {
            CoverageVerdict::CompleteExceptDeliberate(deliberate_skips.to_vec())
        } else {
            CoverageVerdict::Complete
        };
        Ok(UpdaterDiscovery {
            packages: covered,
            warnings,
            verdict,
        })
    }

    /// The run-level state per source: `Ok` when it served every
    /// package, `Degraded` when it lost some but served others,
    /// `Lost` when it served none.
    pub fn source_states(&self) -> Vec<(String, SourceState)> {
        let mut states: Vec<(String, SourceState)> = Vec::new();
        for coverage in &self.packages {
            for (source, state) in &coverage.sources {
                let entry = states
                    .iter_mut()
                    .find(|(name, _)| name == source)
                    .map(|(_, state)| state);
                match entry {
                    None => states.push((source.clone(), *state)),
                    Some(existing) => {
                        if *existing != *state {
                            *existing = SourceState::Degraded;
                        }
                    }
                }
            }
        }
        states
    }

    /// The typed per-source updates for queue items, for the daemon
    /// core to apply with `Queue::set_source_state`.
    pub fn source_state_updates(&self) -> Vec<SourceStateUpdate> {
        let mut updates = Vec::new();
        for coverage in &self.packages {
            for (source, state) in &coverage.sources {
                updates.push(SourceStateUpdate {
                    package: coverage.package.clone(),
                    source: source.clone(),
                    state: *state,
                });
            }
        }
        updates
    }
}

// ---------------------------------------------------------------------
// Delta watch
// ---------------------------------------------------------------------

/// The stored (baseline) state for one delta leg, from the queue
/// store: handle to state (`new` / `review` / `open`, …). A
/// maintenance request's handle carries its kind as a prefix —
/// `maintenance_incident:<id>` / `maintenance_release:<id>` — so
/// the watch aggregates them instead of reporting per-request
/// review to-dos.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefSet {
    pub items: BTreeMap<String, String>,
}

/// One delta line, in the `watch-submissions.sh` vocabulary.
/// `NOCHANGE` stays silent: no lines, `changed` false.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaLine {
    NewSr {
        id: String,
    },
    SrStateChange {
        id: String,
        from: String,
        to: String,
    },
    ResolveSr {
        id: String,
    },
    NewIncomingSr {
        id: String,
    },
    ResolveIncomingSr {
        id: String,
    },
    NewPr {
        reference: String,
    },
    PrStateChange {
        reference: String,
        from: String,
        to: String,
    },
    ResolvePr {
        reference: String,
    },
    /// Maintenance requests aggregate into one counted line,
    /// never per-request review to-dos.
    MaintenanceAggregate {
        new: usize,
        closed: usize,
    },
}

/// The delta between the stored state and the current reads.
#[derive(Debug, Clone, Default)]
pub struct DeltaOutcome {
    pub changed: bool,
    pub lines: Vec<DeltaLine>,
    pub warnings: Vec<String>,
    /// Legs whose diff was skipped (failed, or a full page):
    /// their stored sets stay untouched.
    pub skipped_legs: Vec<String>,
}

/// One leg's current read for the delta diff: failed, complete, or
/// truncated. The distinction is the signal a bare `Option` cannot
/// carry: a complete empty set is a true drain (RESOLVE lines
/// emit), while a truncated read is not proof of anything — the
/// OBS leg hard-fails on it, baseline untouched, like a failed
/// read. The incoming and Gitea legs keep the `Option` shape: a
/// partial read there fills the page and is skipped on the cap,
/// so an empty read is a drain by construction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LegRead {
    /// The leg's read failed.
    #[default]
    Failed,
    /// The leg read completely: an empty set is a true drain.
    Complete(RefSet),
    /// The leg read only part of the set.
    Truncated,
}

/// The inputs to one delta diff: the stored sets and the current
/// reads. A `None` current set means that leg's read failed.
#[derive(Debug, Clone)]
pub struct DeltaInput {
    pub stored_outgoing: RefSet,
    pub current_outgoing: LegRead,
    pub stored_incoming: RefSet,
    pub current_incoming: Option<RefSet>,
    pub stored_prs: RefSet,
    pub current_prs: Option<RefSet>,
    /// A full incoming page (default 250) skips that leg's diff
    /// rather than reporting unprovable RESOLVEs.
    pub incoming_cap: usize,
    /// A full PR page (default 50) skips that leg's diff.
    pub pr_cap: usize,
}

impl Default for DeltaInput {
    fn default() -> Self {
        DeltaInput {
            stored_outgoing: RefSet::default(),
            current_outgoing: LegRead::Failed,
            stored_incoming: RefSet::default(),
            current_incoming: None,
            stored_prs: RefSet::default(),
            current_prs: None,
            incoming_cap: 250,
            pr_cap: 50,
        }
    }
}

/// Diff active SRs, incoming requests and open PRs against the
/// stored state. The OBS leg hard-fails (`Err`, baseline
/// untouched; the caller keeps the stored state) on a failed or
/// truncated read; a complete read diffs, and a complete empty
/// read against a non-empty baseline is a true drain — RESOLVE
/// lines emit. The incoming and Gitea legs fail soft (diff
/// skipped, stored set kept, a `! <leg> unavailable` warning — a
/// leg failure never fabricates RESOLVE lines). A full page
/// likewise skips that leg's diff.
pub fn diff_delta(input: DeltaInput) -> Result<DeltaOutcome, DiscoveryError> {
    let mut outcome = DeltaOutcome::default();
    // The OBS leg hard-fails on a failed or truncated read: only a
    // complete read may resolve stored SRs, so a partial read
    // never fabricates a RESOLVE for every stored SR.
    let current_outgoing = match &input.current_outgoing {
        LegRead::Failed => {
            return Err(DiscoveryError(
                "delta watch: OBS leg unavailable, baseline untouched".to_string(),
            ));
        }
        LegRead::Truncated => {
            return Err(DiscoveryError(
                "delta watch: OBS leg truncated, baseline untouched".to_string(),
            ));
        }
        LegRead::Complete(set) => set,
    };
    diff_leg(
        &input.stored_outgoing,
        current_outgoing,
        |id| DeltaLine::NewSr { id },
        |id, from, to| DeltaLine::SrStateChange { id, from, to },
        |id| DeltaLine::ResolveSr { id },
        &mut outcome,
    );
    // The incoming leg fails soft.
    match &input.current_incoming {
        None => {
            outcome.warnings.push("! incoming unavailable".to_string());
            outcome.skipped_legs.push("incoming".to_string());
        }
        Some(current) => {
            if input.incoming_cap > 0 && current.items.len() >= input.incoming_cap {
                outcome.warnings.push(format!(
                    "! incoming unavailable: full page of {} rows, diff skipped rather than reporting unprovable RESOLVEs",
                    input.incoming_cap
                ));
                outcome.skipped_legs.push("incoming".to_string());
            } else {
                diff_incoming(&input.stored_incoming, current, &mut outcome);
            }
        }
    }
    // The Gitea leg fails soft.
    match &input.current_prs {
        None => {
            outcome.warnings.push("! gitea unavailable".to_string());
            outcome.skipped_legs.push("gitea".to_string());
        }
        Some(current) => {
            if input.pr_cap > 0 && current.items.len() >= input.pr_cap {
                outcome.warnings.push(format!(
                    "! gitea unavailable: full page of {} rows, diff skipped rather than reporting unprovable RESOLVEs",
                    input.pr_cap
                ));
                outcome.skipped_legs.push("gitea".to_string());
            } else {
                diff_leg(
                    &input.stored_prs,
                    current,
                    |reference| DeltaLine::NewPr { reference },
                    |reference, from, to| DeltaLine::PrStateChange {
                        reference,
                        from,
                        to,
                    },
                    |reference| DeltaLine::ResolvePr { reference },
                    &mut outcome,
                );
            }
        }
    }
    outcome.changed = !outcome.lines.is_empty();
    Ok(outcome)
}

/// Diff one leg's stored set against its current set, in the
/// NEW / state-change / RESOLVE vocabulary. `new`, `change` and
/// `resolve` build the leg's line shapes.
fn diff_leg(
    stored: &RefSet,
    current: &RefSet,
    new: impl Fn(String) -> DeltaLine,
    change: impl Fn(String, String, String) -> DeltaLine,
    resolve: impl Fn(String) -> DeltaLine,
    outcome: &mut DeltaOutcome,
) {
    for (handle, state) in &current.items {
        match stored.items.get(handle) {
            None => outcome.lines.push(new(handle.clone())),
            Some(previous) if previous != state => {
                outcome
                    .lines
                    .push(change(handle.clone(), previous.clone(), state.clone()))
            }
            _ => {}
        }
    }
    for handle in stored.items.keys() {
        if !current.items.contains_key(handle) {
            outcome.lines.push(resolve(handle.clone()));
        }
    }
}

/// Diff the incoming leg: maintenance requests aggregate into one
/// counted line; the rest diff like any other leg.
fn diff_incoming(stored: &RefSet, current: &RefSet, outcome: &mut DeltaOutcome) {
    let mut stored_plain: BTreeMap<String, String> = BTreeMap::new();
    let mut current_plain: BTreeMap<String, String> = BTreeMap::new();
    let mut stored_maintenance: BTreeSet<String> = BTreeSet::new();
    let mut current_maintenance: BTreeSet<String> = BTreeSet::new();
    for (handle, state) in &stored.items {
        if is_maintenance(handle) {
            stored_maintenance.insert(handle.clone());
        } else {
            stored_plain.insert(handle.clone(), state.clone());
        }
    }
    for (handle, state) in &current.items {
        if is_maintenance(handle) {
            current_maintenance.insert(handle.clone());
        } else {
            current_plain.insert(handle.clone(), state.clone());
        }
    }
    diff_leg(
        &RefSet {
            items: stored_plain,
        },
        &RefSet {
            items: current_plain,
        },
        |id| DeltaLine::NewIncomingSr { id },
        |id, from, to| DeltaLine::SrStateChange { id, from, to },
        |id| DeltaLine::ResolveIncomingSr { id },
        outcome,
    );
    // The counts come from the handle sets, not the sizes: equal
    // counts with different requests still turned over.
    let new = current_maintenance.difference(&stored_maintenance).count();
    let closed = stored_maintenance.difference(&current_maintenance).count();
    if new > 0 || closed > 0 {
        outcome
            .lines
            .push(DeltaLine::MaintenanceAggregate { new, closed });
    }
}

fn is_maintenance(handle: &str) -> bool {
    handle.starts_with("maintenance_incident:") || handle.starts_with("maintenance_release:")
}

/// Fetch the full request for RESOLVE lines, for outgoing and
/// incoming OBS SRs: the structured request the rendered final
/// state comes from, so the caller can read the creator, the
/// actions, and the decline comment instead of parsing the
/// rendered line. A fetch failure for one id reads as an Err,
/// never a fabricated request.
pub fn fetch_final_requests(
    source: &dyn PullRequestSource,
    ids: &[u64],
) -> Vec<(u64, Result<Request, GeectlError>)> {
    let mut results = Vec::with_capacity(ids.len());
    for id in ids {
        if crate::error::auth_rejection_noted() {
            // Not presented: the caller retains the handle as
            // unresolved, exactly like a failed read.
            results.push((
                *id,
                Err(GeectlError::new(
                    geectl::error::ErrorKind::AuthFailed,
                    crate::error::AUTH_REJECTED_MARKER,
                )),
            ));
            continue;
        }
        let result = source.obs_request(*id);
        if let Err(error) = &result {
            crate::error::note_geectl_auth_rejection(error);
        }
        results.push((*id, result));
    }
    results
}

/// Render one fetched request's final state, as the delta watch
/// logs it: `accepted by X` / `declined by X: "…"` /
/// `superseded by #N` / `revoked by X`.
pub fn render_final_state(request: &Request) -> String {
    let state = &request.state;
    match state.name {
        geectl::obs::RequestState::Accepted => {
            format!("accepted by {}", state.who)
        }
        geectl::obs::RequestState::Declined => {
            if state.comment.is_empty() {
                format!("declined by {}", state.who)
            } else {
                format!("declined by {}: {:?}", state.who, state.comment)
            }
        }
        geectl::obs::RequestState::Superseded => match state.superseded_by {
            Some(by) => format!("superseded by #{by}"),
            None => "superseded".to_string(),
        },
        geectl::obs::RequestState::Revoked => {
            format!("revoked by {}", state.who)
        }
        other => format!("state {}", other.as_str()),
    }
}

/// The final state strings for RESOLVE lines, for
/// outgoing OBS SRs only (the script's `--resolve` shape):
/// `accepted by X` / `declined by X: "…"` / `superseded by #N` /
/// `revoked by X`. A fetch failure for one id reads "final state
/// unknown", never a fabricated outcome. PR RESOLVE lines never
/// fetch, and NEW INCOMING lines never fetch anything. The
/// implementation is `fetch_final_requests` +
/// `render_final_state`; the wrapper keeps this exported name
/// working for callers outside the crate.
pub fn fetch_final_states(source: &dyn PullRequestSource, ids: &[u64]) -> Vec<(u64, String)> {
    fetch_final_requests(source, ids)
        .into_iter()
        .map(|(id, result)| {
            (
                id,
                match result {
                    Ok(request) => render_final_state(&request),
                    Err(error) => format!("final state unknown: {error}"),
                },
            )
        })
        .collect()
}

// ---------------------------------------------------------------------
// Status view
// ---------------------------------------------------------------------

/// The default row cap for the status view: excess non-decline
/// rows are dropped (all declines kept), and the view announces
/// the cut.
pub const STATUS_ROW_LIMIT_DEFAULT: usize = 40;

/// The default wall-clock bound on the status view's detail phase
/// (the script's 80 s deadline): past it, per-item lookups stop
/// and rows read "detail deadline reached". The count budget
/// (`StatusOpts::max_detail_lookups`) still applies alongside it.
pub const STATUS_DETAIL_DEADLINE_SECS: u64 = 80;

/// The STALE state of one status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StaleState {
    Fresh,
    /// The source changed after the pinned revision, with a
    /// refile hint for the row.
    Stale {
        reason: String,
    },
    /// Not checked, with the reason (no pinned revision, several
    /// actions, a failed read, the detail budget reached).
    NotChecked {
        reason: String,
    },
}

/// One row of the unified status view: an OBS SR or a Gitea PR.
#[derive(Debug, Clone)]
pub struct StatusRow {
    pub reference: String,
    pub title: String,
    pub author: String,
    pub status: PullRequestStatus,
    pub stale: StaleState,
    /// Notes for the row: decline reasons, un-fetched lookups.
    pub note: String,
}

/// The unified status view: OBS SRs + Gitea PRs, declines first.
#[derive(Debug, Clone, Default)]
pub struct StatusView {
    pub rows: Vec<StatusRow>,
    pub shown: usize,
    pub total: usize,
    /// True when the row cap dropped rows: the view announces the
    /// cut (`N of M shown`), never silently.
    pub truncated: bool,
    /// Announcements that are not failures (the row-cap cut).
    pub warnings: Vec<String>,
    /// Detail-phase failures (a STALE check that could not run:
    /// fetch/comparison error, detail deadline or budget), one
    /// per distinct reason. A view with failures is partial and
    /// must never verdict ok.
    pub failures: Vec<String>,
}

/// Options for the status view. `row_limit` is `Some(40)` by
/// default; `None` (or `Some(0)`) removes the cap.
/// `detail_deadline` is the absolute wall-clock bound on the
/// detail phase (the script's 80 s deadline, gating per-item
/// lookups): an `Instant`, never a seconds count re-based at
/// call time, so a caller sharing one deadline across instances
/// (or collecting a detail thread against it) hands over the
/// exact instant — no rounding can run detail work past it.
/// `max_detail_lookups` caps the per-item `show` and source reads
/// per sweep alongside it. Discovery itself (the search) is gated
/// per leg by the search deadline in `run_status_on`, not by this
/// struct. The default deadline starts ticking when the options
/// are built.
#[derive(Debug, Clone)]
pub struct StatusOpts {
    pub row_limit: Option<usize>,
    pub max_detail_lookups: usize,
    pub detail_deadline: std::time::Instant,
}

impl Default for StatusOpts {
    fn default() -> Self {
        StatusOpts {
            row_limit: Some(STATUS_ROW_LIMIT_DEFAULT),
            max_detail_lookups: 100,
            detail_deadline: std::time::Instant::now()
                + std::time::Duration::from_secs(STATUS_DETAIL_DEADLINE_SECS),
        }
    }
}

/// The source reads STALE detection needs, over geectl's OBS
/// client. Production passes `SshObsClient`; tests inject a fake.
///
/// One source listing: the listing's srcmd5 (`None` when the
/// package carries no revision) with the files as name-to-md5.
pub type SourceListing = (Option<String>, BTreeMap<String, Option<String>>);

pub trait SourceHead {
    /// The files of `project/package` at `rev` (`None` for the
    /// current revision), excluding `_scmsync.obsinfo`, as
    /// name-to-md5, with the listing's srcmd5 (`None` when the
    /// package carries no revision). A file present without an md5
    /// reads as `None`: it participates in the comparison as a
    /// missing-md5 marker, never dropped — a file added without an
    /// md5 is a change. One listing serves both the revision-guard
    /// check and the file comparison, so the current revision is
    /// fetched once per STALE check, never twice.
    fn files_at(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<SourceListing, GeectlError>;
}

impl SourceHead for SshObsClient<'_> {
    fn files_at(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<SourceListing, GeectlError> {
        let listing = crate::error::guarded_geectl(|| {
            let spec = rev.map(RevisionSpec::parse).transpose()?;
            self.list_files(project, package, spec.as_ref(), false)
        })?;
        Ok((
            listing.srcmd5,
            listing
                .entries
                .into_iter()
                .filter(|file| file.name != "_scmsync.obsinfo")
                .map(|file| (file.name, file.md5))
                .collect(),
        ))
    }
}

pub(crate) fn is_decline(status: PullRequestStatus) -> bool {
    matches!(
        status,
        PullRequestStatus::Declined | PullRequestStatus::Closed
    )
}

/// The lookups one row's STALE check spends at most: the detail
/// fetch, the current listing, and the pinned listing
/// (`stale_for` spends one per read, each guarded by the budget
/// and the deadline, so a row that fails early spends fewer).
const STALE_LOOKUPS_PER_ROW: usize = 3;

/// Select the rows the view shows under `limit` (0 = uncapped):
/// declines first in server order, capped at half the limit so
/// open rows always get a share (at least one decline when
/// declines exist, so a limit of 1 still shows one), the rest
/// fill the remaining slots, and leftover slots backfill from
/// the declines the cap cut. Returns the selected summaries,
/// whether the cap dropped rows, and the truncation warning
/// announcing the cut. Shared by `status_view` and the status
/// fallback rows rendered when the detail budget expires, so
/// both select and announce identically.
pub(crate) fn select_status_summaries(
    summaries: &[PullRequestSummary],
    limit: usize,
) -> (Vec<&PullRequestSummary>, bool, Vec<String>) {
    let total = summaries.len();
    let mut declines: Vec<&PullRequestSummary> = Vec::new();
    let mut rest: Vec<&PullRequestSummary> = Vec::new();
    for summary in summaries {
        if is_decline(summary.status) {
            declines.push(summary);
        } else {
            rest.push(summary);
        }
    }
    if limit == 0 || total <= limit {
        declines.extend(rest);
        return (declines, false, Vec::new());
    }
    // Declines are capped at half the limit: keeping every
    // decline unconditionally lets closed history saturate the
    // view and hide every open row. The cap guarantees open
    // rows always get at least half the view when they exist.
    // And the cap backfills: when the open rows are fewer
    // than the remaining slots, the declines the cap cut fill
    // the leftover slots instead of leaving the view short —
    // declines are the most important rows.
    let decline_cap = (limit / 2).max(1);
    let mut declines = declines.into_iter();
    let mut selected: Vec<&PullRequestSummary> = declines.by_ref().take(decline_cap).collect();
    let remaining = limit.saturating_sub(selected.len());
    selected.extend(rest.into_iter().take(remaining));
    let leftover = limit.saturating_sub(selected.len());
    selected.extend(declines.take(leftover));
    let warning = format!(
        "{} of {} shown \u{2014} row limit {} (uncapped with no limit)",
        selected.len(),
        total,
        limit
    );
    (selected, true, vec![warning])
}

/// Why a row's STALE state is not checked, when the row kind
/// alone decides it: a decline has no live source to go stale
/// against, a Gitea row is not an OBS submit request, and a
/// multi-action OBS request pins no single revision to compare.
/// `None` for a single-action non-decline OBS row — the one kind
/// whose STALE check can run, so its not-checked reason (detail
/// budget, deadline, a failed read) comes from the check itself.
/// Shared by `status_view` and the detail-budget fallback rows,
/// so both label every unchecked kind identically instead of
/// blaming the detail budget for every row.
pub(crate) fn unchecked_stale_reason(summary: &PullRequestSummary) -> Option<String> {
    if is_decline(summary.status) {
        Some("declined".to_string())
    } else if !matches!(summary.reference, PullRequestRef::Obs(_)) {
        Some("not an OBS submit request".to_string())
    } else if summary.action_count != 1 {
        Some(format!("{} actions", summary.action_count))
    } else {
        None
    }
}

/// Build the unified status view over `summaries`: declines first
/// (where "bad" also covers STALE rows), then the rest in server
/// order. A Gitea closed-not-merged row counts as a decline
/// (`Closed` — Gitea has no declined state, and `Declined` is
/// OBS-only).
///
/// One accounting pass, one invariant: the row set and the detail
/// budget are computed together, and detail work (the STALE check)
/// runs only for rows the view shows. The pass is select, then
/// detail, then order:
///
/// 1. Select: partition the summaries into declines and the rest in
///    server order, then take under the row limit — declines take at
///    most half the rows so open rows always get a share (at least
///    one decline when declines exist, so a limit of 1 still shows
///    one), the rest fill the remaining slots, and leftover slots
///    backfill from the declines the cap cut. No detail work happens
///    here: nothing is fetched, no budget is spent, so a row the cap
///    hides can never burn a lookup.
/// 2. Detail: the STALE check runs only for the selected rows, and
///    only for non-decline OBS rows — STALE is meaningless on a
///    decline (a closed request has no live source to go stale
///    against). The detail budget follows from the selected set: at
///    most [`STALE_LOOKUPS_PER_ROW`] lookups per selected row,
///    capped by the configured maximum, so the budget can never
///    exceed what the shown rows can spend.
/// 3. Order: the shown rows sort declines first, then STALE, then
///    the rest (stable, so server order holds inside each group).
///    Past the detail budget, rows carry "(not fetched: detail
///    budget reached)" for the lookups and "; STALE not checked
///    (detail budget reached)".
///
/// One behavior follows from the order: open rows survive the cap
/// in server order, not stale-first — STALE is only known after
/// the detail phase, so it cannot decide cap survival without
/// spending the budget on rows the cap hides. STALE still orders
/// the shown rows. When nothing is capped the result is identical
/// to before: every row is shown in the same order.
pub fn status_view(
    source: &dyn PullRequestSource,
    heads: &dyn SourceHead,
    summaries: Vec<PullRequestSummary>,
    opts: StatusOpts,
) -> StatusView {
    let total = summaries.len();
    let detail_deadline = opts.detail_deadline;

    // 1. Select: declines and the rest, each in server order. No
    // detail work happens here.
    let (selected, truncated, warnings) =
        select_status_summaries(&summaries, opts.row_limit.unwrap_or(0));

    // 2. Detail: STALE only for the selected rows. The budget
    // follows from the selected set: a row's STALE check spends at
    // most STALE_LOOKUPS_PER_ROW lookups, so the pass never budgets
    // more than the shown rows can spend — and never spends on a
    // row the cap hid or on a decline.
    let stale_candidates = selected
        .iter()
        .filter(|summary| unchecked_stale_reason(summary).is_none())
        .count();
    let detail_budget = opts
        .max_detail_lookups
        .min(stale_candidates.saturating_mul(STALE_LOOKUPS_PER_ROW));
    let mut lookups = 0usize;
    let mut failures: Vec<String> = Vec::new();
    let mut rows: Vec<StatusRow> = Vec::new();
    for summary in selected {
        // STALE is meaningless on a decline — a closed request has
        // no live source to go stale against — and the detail
        // budget is shared, so checking declines would burn the
        // lookups the open rows need. Declines and Gitea rows
        // read NotChecked with their own reason; only a
        // non-decline OBS row runs the check.
        let (stale, note, failure) = match unchecked_stale_reason(summary) {
            Some(reason) => (StaleState::NotChecked { reason }, String::new(), None),
            None => stale_for(
                source,
                heads,
                summary,
                &mut lookups,
                detail_budget,
                detail_deadline,
            ),
        };
        if let Some(failure) = failure
            && !failures.contains(&failure)
        {
            failures.push(failure);
        }
        rows.push(StatusRow {
            reference: summary.reference.to_string(),
            title: summary.title.clone(),
            author: summary.author.clone(),
            status: summary.status,
            stale,
            note,
        });
    }

    // 3. Order: declines first, then STALE rows, then the rest.
    rows.sort_by_key(|row| {
        (
            !is_decline(row.status),
            !matches!(row.stale, StaleState::Stale { .. }),
        )
    });
    let shown = rows.len();
    StatusView {
        rows,
        shown,
        total,
        truncated,
        warnings,
        failures,
    }
}

/// STALE detection for one OBS summary: an expanded file
/// comparison excluding `_scmsync.obsinfo` between the SR's pinned
/// revision and the source's current revision. The pinned revision
/// (numeric in the common case) is never string-compared against
/// the current expanded srcmd5 — unlike quantities — the file
/// comparison is the check. A changed source yields STALE with a
/// refile hint. Multi-action requests and requests pinning no
/// revision are not checked.
fn stale_for(
    source: &dyn PullRequestSource,
    heads: &dyn SourceHead,
    summary: &PullRequestSummary,
    lookups: &mut usize,
    max_detail_lookups: usize,
    detail_deadline: std::time::Instant,
) -> (StaleState, String, Option<String>) {
    if summary.action_count != 1 {
        return (
            StaleState::NotChecked {
                reason: format!("{} actions", summary.action_count),
            },
            String::new(),
            None,
        );
    }
    if std::time::Instant::now() >= detail_deadline {
        return (
            StaleState::NotChecked {
                reason: "detail deadline reached".to_string(),
            },
            "(not fetched: detail deadline reached)".to_string(),
            Some("detail deadline reached".to_string()),
        );
    }
    if *lookups >= max_detail_lookups {
        return (
            StaleState::NotChecked {
                reason: "detail budget reached".to_string(),
            },
            "(not fetched: detail budget reached)".to_string(),
            Some("detail budget reached".to_string()),
        );
    }
    *lookups += 1;
    let pull_request = match source.show(&summary.reference) {
        Ok(pr) => pr,
        Err(error) => {
            return (
                StaleState::NotChecked {
                    reason: format!("detail fetch failed: {error}"),
                },
                "(not fetched: detail fetch failed)".to_string(),
                Some(format!("detail fetch failed: {error}")),
            );
        }
    };
    // The summary's count gated the fetch; the detail's count
    // decides: a request that grew a second action between the
    // list and the fetch is not checked either.
    if pull_request.action_count != 1 {
        return (
            StaleState::NotChecked {
                reason: format!("{} actions", pull_request.action_count),
            },
            String::new(),
            None,
        );
    }
    let Some(pinned) = &pull_request.source.commit else {
        return (
            StaleState::NotChecked {
                reason: "no pinned revision".to_string(),
            },
            String::new(),
            None,
        );
    };
    let Some((project, package)) =
        split_repository(ForgeKind::Obs, &pull_request.source.repository)
    else {
        return (
            StaleState::NotChecked {
                reason: "source repository is not project/package".to_string(),
            },
            String::new(),
            None,
        );
    };
    if std::time::Instant::now() >= detail_deadline {
        return (
            StaleState::NotChecked {
                reason: "detail deadline reached".to_string(),
            },
            "(not fetched: detail deadline reached); STALE not checked (detail deadline reached)"
                .to_string(),
            Some("detail deadline reached".to_string()),
        );
    }
    if *lookups >= max_detail_lookups {
        return (
            StaleState::NotChecked {
                reason: "detail budget reached".to_string(),
            },
            "(not fetched: detail budget reached); STALE not checked (detail budget reached)"
                .to_string(),
            Some("detail budget reached".to_string()),
        );
    }
    *lookups += 1;
    // One listing serves both the revision guard and the file
    // comparison: the current files arrive with their srcmd5, so
    // the current revision is fetched once per STALE check, never
    // twice.
    let (current, current_files) = match heads.files_at(project, package, None) {
        Ok((current, files)) => (current, files),
        Err(error) => {
            return (
                StaleState::NotChecked {
                    reason: format!("current file comparison failed: {error}"),
                },
                "(not fetched: current file comparison failed)".to_string(),
                Some(format!("current file comparison failed: {error}")),
            );
        }
    };
    if current.is_none() {
        return (
            StaleState::NotChecked {
                reason: "source carries no revision".to_string(),
            },
            String::new(),
            None,
        );
    }
    // No fast path on the revision strings: the pinned revision is
    // numeric in the common case while the current read is the
    // expanded srcmd5, so an equality would never hold for a numeric
    // pin. The expanded file comparison below is the check:
    // identical files mean no content change since the pin.
    if std::time::Instant::now() >= detail_deadline {
        return (
            StaleState::NotChecked {
                reason: "detail deadline reached".to_string(),
            },
            "(not fetched: detail deadline reached); STALE not checked (detail deadline reached)"
                .to_string(),
            Some("detail deadline reached".to_string()),
        );
    }
    if *lookups >= max_detail_lookups {
        return (
            StaleState::NotChecked {
                reason: "detail budget reached".to_string(),
            },
            "(not fetched: detail budget reached); STALE not checked (detail budget reached)"
                .to_string(),
            Some("detail budget reached".to_string()),
        );
    }
    *lookups += 1;
    let pinned_files = match heads.files_at(project, package, Some(pinned)) {
        Ok((_, files)) => files,
        Err(error) => {
            return (
                StaleState::NotChecked {
                    reason: format!("pinned file comparison failed: {error}"),
                },
                "(not fetched: pinned file comparison failed)".to_string(),
                Some(format!("pinned file comparison failed: {error}")),
            );
        }
    };
    if pinned_files == current_files {
        return (StaleState::Fresh, String::new(), None);
    }
    (
        StaleState::Stale {
            reason: "source changed after the pinned revision".to_string(),
        },
        format!(
            "STALE — source changed after the pinned revision; refile against {project}/{package}"
        ),
        None,
    )
}

// ---------------------------------------------------------------------
// Dispatch gate
// ---------------------------------------------------------------------

/// How the reviewer-role lookup read: the gate's check 5. A failed
/// meta read is `Unknown`, never "no reviewer role".
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ReviewerRoleRead {
    #[default]
    None,
    Present(String),
    Unknown(String),
}

/// The dispatch-gate verdict, in precedence order: in-flight STOP,
/// then INCOMING, then landed-STOP, then FORWARD, then PROCEED.
/// `CheckFailed`
/// is the fail-closed verdict when the gate cannot read its
/// inputs. Usage errors are `Err(GateError::Usage)`, not a verdict:
/// CHECK-FAILED covers failed reads, not bad calls. An auth
/// failure is `Err(GateError::Auth)`: the dispatcher aborts the
/// run on it instead of skipping the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateKind {
    Stop,
    Incoming,
    LandedStop,
    Forward,
    Proceed,
    CheckFailed,
}

/// A gate verdict with its reasons, and notices that do not change
/// the verdict (the reviewer-role notice: branch, do not commit
/// directly).
#[derive(Debug, Clone)]
pub struct GateVerdict {
    pub kind: GateKind,
    pub reasons: Vec<String>,
    pub notices: Vec<String>,
}

/// A gate failure: a usage error or an authentication failure.
/// The two abort differently — a usage error (bad input, not a
/// failed read) skips the entry, an auth failure (rotated or bad
/// credentials) aborts the run — so the kind travels with the
/// error instead of being re-parsed from its text. Without the
/// distinction the gate runs first and turns every auth failure
/// into a per-package skip, so rotated credentials gate/skip
/// everything with a green exit while the worker's AuthRejected
/// arm never fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    /// Bad input, not a failed read: the entry is skipped.
    Usage(String),
    /// The forge rejected the credentials: abort the run.
    Auth(String),
}

impl GateError {
    /// Whether this failure aborts the run instead of skipping
    /// the entry.
    pub fn is_auth(&self) -> bool {
        matches!(self, GateError::Auth(_))
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            GateError::Usage(message) => write!(f, "dispatch gate usage error: {message}"),
            GateError::Auth(message) => write!(f, "{}: {message}", crate::error::GATE_AUTH_MARKER),
        }
    }
}

impl std::error::Error for GateError {}

/// The dispatch gate's inputs, over queue items in the single
/// store plus forge reads. The lists carry handles (`obs:<id>` /
/// `gitea:<owner>/<repo>#<n>`). Submit actions only: a
/// `set_bugowner` / `add_role` / `delete` request is not an update
/// in flight, so the caller filters those out of the lists before
/// calling. The Gitea PR leg runs only when the devel project has
/// scmsync: the caller leaves `own_prs` empty for a non-scmsync
/// devel project.
#[derive(Debug, Clone, Default)]
pub struct GateInput {
    pub package: String,
    /// Outgoing devel→Factory SRs in flight (any creator).
    pub outgoing: Vec<String>,
    /// The user's own items in the incoming set.
    pub own_incoming: Vec<String>,
    /// The user's own open Gitea PRs on a scmsync devel repo.
    pub own_prs: Vec<String>,
    /// The target-agnostic `/search/request` sweep's blocking hits.
    pub sweep_blocking: Vec<String>,
    /// Contributors' submissions in flight (reviewable by the user).
    pub contributor_incoming: Vec<String>,
    /// In-flight items that are not the user's to review (the
    /// maintainership lookup said so): they still block.
    pub foreign_in_flight: Vec<String>,
    /// Devel and target already at the same version.
    pub landed: bool,
    /// A stranded devel update (a forward is due). The submitter
    /// records the forward verdict on the review record
    /// (`ReviewRecord::forward_verdict`);
    /// `PipelineGateSource::gate_input` matches a DUE verdict on
    /// a matching record and sets this flag. The gate returns
    /// FORWARD for it only after the earlier checks pass
    /// (a failed gate check, an in-flight stop, a contributor
    /// submission in flight, or an already-landed version).
    pub stranded_forward: bool,
    /// Whether the devel project has `<scmsync>`. `None` means
    /// the read failed: the gate fails closed.
    pub devel_scmsync: Option<bool>,
    /// The reviewer-role lookup for the package.
    pub reviewer_role: ReviewerRoleRead,
    /// Failed gate inputs (devel spec Version / `.changes`
    /// header check, review-stamp read, …): any entry fails the
    /// gate closed.
    pub input_errors: Vec<String>,
}

/// Decide whether `package` takes a new worker, in precedence
/// order: in-flight STOP > INCOMING > landed-STOP > FORWARD >
/// PROCEED. A gate that cannot read its inputs fails closed
/// (`CheckFailed`) instead of reporting proceed.
pub fn dispatch_gate(input: GateInput) -> Result<GateVerdict, GateError> {
    if input.package.is_empty() {
        return Err(GateError::Usage("package must not be empty".to_string()));
    }
    if input.devel_scmsync == Some(false) && !input.own_prs.is_empty() {
        return Err(GateError::Usage(
            "own Gitea PRs listed for a devel project without scmsync: the PR leg runs only on a scmsync devel project".to_string(),
        ));
    }
    let mut reasons = Vec::new();
    for error in &input.input_errors {
        reasons.push(format!("gate input unreadable: {error}"));
    }
    if input.devel_scmsync.is_none() {
        reasons.push("devel scmsync state unknown".to_string());
    }
    if let ReviewerRoleRead::Unknown(reason) = &input.reviewer_role {
        reasons.push(format!("reviewer-role lookup failed: {reason}"));
    }
    if !reasons.is_empty() {
        return Ok(GateVerdict {
            kind: GateKind::CheckFailed,
            reasons,
            notices: Vec::new(),
        });
    }
    let mut notices = Vec::new();
    if let ReviewerRoleRead::Present(detail) = &input.reviewer_role {
        notices.push(format!(
            "reviewer role: {detail} — branch, do not commit directly"
        ));
    }
    // In-flight STOP first: your own request in flight still wins
    // over INCOMING. Only the incoming leg narrows to your own;
    // outgoing and sweep-blocking STOPs fire for any creator.
    let mut stop_reasons = Vec::new();
    if !input.outgoing.is_empty() {
        stop_reasons.push(format!(
            "outgoing SRs in flight: {}",
            input.outgoing.join(", ")
        ));
    }
    if !input.own_incoming.is_empty() {
        stop_reasons.push(format!(
            "own incoming items in flight: {}",
            input.own_incoming.join(", ")
        ));
    }
    if !input.own_prs.is_empty() {
        stop_reasons.push(format!("own PRs in flight: {}", input.own_prs.join(", ")));
    }
    if !input.sweep_blocking.is_empty() {
        stop_reasons.push(format!(
            "sweep-blocking requests: {}",
            input.sweep_blocking.join(", ")
        ));
    }
    if !input.foreign_in_flight.is_empty() {
        stop_reasons.push(format!(
            "in-flight items, not yours to review: {}",
            input.foreign_in_flight.join(", ")
        ));
    }
    if !stop_reasons.is_empty() {
        return Ok(GateVerdict {
            kind: GateKind::Stop,
            reasons: stop_reasons,
            notices,
        });
    }
    if !input.contributor_incoming.is_empty() {
        return Ok(GateVerdict {
            kind: GateKind::Incoming,
            reasons: vec![format!(
                "contributors' submissions in flight: {}",
                input.contributor_incoming.join(", ")
            )],
            notices,
        });
    }
    if input.landed {
        return Ok(GateVerdict {
            kind: GateKind::LandedStop,
            reasons: vec!["devel and target already at the same version".to_string()],
            notices,
        });
    }
    if input.stranded_forward {
        return Ok(GateVerdict {
            kind: GateKind::Forward,
            reasons: vec!["stranded devel update: a forward is due".to_string()],
            notices,
        });
    }
    Ok(GateVerdict {
        kind: GateKind::Proceed,
        reasons: Vec::new(),
        notices,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::queue::Queue;
    use crate::test_support::{FakeSource, live, tmp_path};
    use geectl::error::ErrorKind;
    use geectl::pull_request::{PullRequest, PullRequestEndpoint, ReviewOpinion};

    // -- Fakes -------------------------------------------------------

    fn summary(
        reference: PullRequestRef,
        author: &str,
        status: PullRequestStatus,
    ) -> PullRequestSummary {
        PullRequestSummary {
            reference,
            title: format!("title for {author}"),
            author: author.to_string(),
            status,
            source: PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                branch: None,
                commit: None,
            },
            target: PullRequestEndpoint {
                repository: "devel:foo/foo".to_string(),
                branch: None,
                commit: None,
            },
            action_count: 1,
        }
    }

    fn pull_request(
        reference: PullRequestRef,
        author: &str,
        reviews: Vec<ReviewOpinion>,
        commit: Option<&str>,
    ) -> PullRequest {
        PullRequest {
            reference,
            title: "title".to_string(),
            description: String::new(),
            author: author.to_string(),
            status: PullRequestStatus::Open,
            draft: false,
            merged: false,
            mergeable: None,
            merge_base: None,
            source: PullRequestEndpoint {
                repository: "home:alice/foo".to_string(),
                branch: None,
                commit: commit.map(|c| c.to_string()),
            },
            target: PullRequestEndpoint {
                repository: "devel:foo/foo".to_string(),
                branch: None,
                commit: None,
            },
            action_count: 1,
            actions: Vec::new(),
            reviews,
            labels: Vec::new(),
        }
    }

    fn opinion(reviewer: &str, group: Option<&str>, team_id: Option<i64>) -> ReviewOpinion {
        ReviewOpinion {
            reviewer: reviewer.to_string(),
            team_id,
            group: group.map(|g| g.to_string()),
            event_id: None,
            commit_id: None,
            state: OpinionState::Asked,
            comment: String::new(),
            when: None,
        }
    }

    fn geectl_error(message: &str) -> GeectlError {
        GeectlError::new(geectl::error::ErrorKind::ServerError, message.to_string())
    }

    #[test]
    fn fetch_final_states_wrapper_renders_like_the_old_function() {
        // The implementation is `fetch_final_requests` +
        // `render_final_state`; the wrapper keeps this exported
        // name working, with its contract (rendered strings,
        // "final state unknown" on a fetch failure).
        fn request(id: u64, state: geectl::obs::RequestState, who: &str, comment: &str) -> Request {
            Request {
                id,
                creator: "freshcrab".to_string(),
                title: None,
                description: String::new(),
                actions: Vec::new(),
                action_diffs: Vec::new(),
                priority: None,
                state: geectl::obs::RequestStateInfo {
                    name: state,
                    who: who.to_string(),
                    when: String::new(),
                    created: None,
                    superseded_by: None,
                    approver: None,
                    comment: comment.to_string(),
                },
                reviews: Vec::new(),
                history: Vec::new(),
                accept_at: None,
            }
        }
        let source = FakeSource::new(vec![])
            .with_obs_request(
                1400001,
                Ok(request(
                    1400001,
                    geectl::obs::RequestState::Declined,
                    "carol",
                    "please fix the spec",
                )),
            )
            .with_obs_request(
                1400002,
                Ok(request(
                    1400002,
                    geectl::obs::RequestState::Accepted,
                    "dave",
                    "",
                )),
            )
            .with_obs_request(1400003, Err(geectl_error("boom")));
        let states = fetch_final_states(&source, &[1400001, 1400002, 1400003]);
        assert_eq!(states.len(), 3);
        assert_eq!(
            states[0],
            (
                1400001,
                "declined by carol: \"please fix the spec\"".to_string()
            )
        );
        assert_eq!(states[1], (1400002, "accepted by dave".to_string()));
        assert!(states[2].1.starts_with("final state unknown:"));
        assert!(states[2].1.contains("boom"));
    }

    struct FakeHeads {
        current: BTreeMap<String, String>,
        files: BTreeMap<String, BTreeMap<String, Option<String>>>,
    }

    impl FakeHeads {
        fn new() -> Self {
            FakeHeads {
                current: BTreeMap::new(),
                files: BTreeMap::new(),
            }
        }
    }

    impl SourceHead for FakeHeads {
        fn files_at(
            &self,
            project: &str,
            package: &str,
            rev: Option<&str>,
        ) -> Result<SourceListing, GeectlError> {
            let key = match rev {
                Some(rev) => format!("{project}/{package}@{rev}"),
                None => format!("{project}/{package}@current"),
            };
            // The current revision is known only for the current
            // listing; a pinned listing's srcmd5 is unused.
            let srcmd5 = match rev {
                Some(_) => None,
                None => self.current.get(&format!("{project}/{package}")).cloned(),
            };
            Ok((srcmd5, self.files.get(&key).cloned().unwrap_or_default()))
        }
    }

    struct FakeProbe {
        name: &'static str,
        read: SourceRead,
    }

    impl SourceProbe for FakeProbe {
        fn source_name(&self) -> &'static str {
            self.name
        }

        fn probe(&self, _package: &str) -> SourceRead {
            self.read.clone()
        }
    }

    #[test]
    fn collector_probe_reads_insane_candidate_as_lost() {
        // The discovery probe discards the version, but an
        // insane candidate is still a garbage answer: it
        // must not mark the source answered/determined.
        struct InsaneCollector;
        impl Collector for InsaneCollector {
            fn name(&self) -> &'static str {
                "canned"
            }
            fn latest_version(
                &self,
                _package: &str,
            ) -> Result<VersionOutcome, crate::http::HttpError> {
                Ok(VersionOutcome::Found(crate::collectors::Candidate {
                    collector: "canned",
                    version: "1.0/foo".to_string(),
                    multi_source: true,
                }))
            }
        }
        let probe = CollectorProbe::new(InsaneCollector);
        assert!(matches!(probe.probe("foo"), SourceRead::Lost(_)));
    }

    #[test]
    fn collector_probe_reads_panicking_collector_as_lost() {
        struct PanickingCollector;
        impl Collector for PanickingCollector {
            fn name(&self) -> &'static str {
                "canned"
            }
            fn latest_version(
                &self,
                _package: &str,
            ) -> Result<VersionOutcome, crate::http::HttpError> {
                panic!("garbage answer")
            }
        }
        let probe = CollectorProbe::new(PanickingCollector);
        assert!(matches!(probe.probe("foo"), SourceRead::Lost(_)));
    }

    #[test]
    fn reviewers_missing_package_meta_keeps_project_reviewers() {
        // A new package has no package meta yet (404): the project
        // reviewers still count, instead of the whole read failing
        // (which forced Unknown/CheckFailed and blocked the package).
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><person userid=\"alice\" role=\"reviewer\"/></project>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                404,
                "not found",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let holders = obs.reviewers("devel:foo", "foo").unwrap();
        assert_eq!(holders, vec!["alice".to_string()]);
    }

    #[test]
    fn reviewers_package_meta_error_still_fails() {
        // Only a 404 reads as empty: any other package-meta failure
        // still fails loudly, never "no reviewer role".
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><person userid=\"alice\" role=\"reviewer\"/></project>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                500,
                "boom",
            );
        let obs = crate::test_support::test_obs_client(&http);
        assert!(obs.reviewers("devel:foo", "foo").is_err());
    }

    #[test]
    fn source_head_files_at_presents_a_rejected_credential_once() {
        // The status view's STALE check reads the source listing
        // per row: a 401 on the first row's listing is noted at
        // the presentation site, so the next row's listing is
        // refused without presenting the rejected credential
        // again, row after row in one status run.
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new().with_status(
            "https://api.opensuse.org/source/devel:foo/foo",
            401,
            "unauthorized",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let first = obs.files_at("devel:foo", "foo", None).unwrap_err();
        assert_eq!(first.kind(), ErrorKind::AuthFailed);
        assert!(crate::error::auth_rejection_noted());
        let second = obs.files_at("devel:foo", "bar", None).unwrap_err();
        assert_eq!(second.kind(), ErrorKind::AuthFailed);
        assert_eq!(
            http.authed_gets().len(),
            1,
            "the rejected credential presented once"
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn project_maintainers_expands_group_grants_to_member_logins() {
        // The leaf flattens persons and groups: alice maintains
        // directly, factory-maintainers maintains as a group, and
        // alice repeats as an ancestor-project maintainer. The
        // group expands to carol and dave; the result is sorted
        // and deduped.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/owner?project=devel%3Afoo",
                "<collection matches=\"2\">\
                <owner rootproject=\"\" project=\"devel:foo\">\
                <person name=\"alice\" role=\"maintainer\"/>\
                <group name=\"factory-maintainers\" role=\"maintainer\"/>\
                <person name=\"mallory\" role=\"bugowner\"/>\
                </owner>\
                <owner rootproject=\"\" project=\"openSUSE\">\
                <person name=\"alice\" role=\"maintainer\"/>\
                </owner>\
                </collection>",
            )
            .with(
                "https://api.opensuse.org/person/alice",
                "<person><login>alice</login><email>alice@example.com</email>\
                <realname>Alice</realname><state>confirmed</state></person>",
            )
            .with(
                "https://api.opensuse.org/person/mallory",
                "<person><login>mallory</login><email>mallory@example.com</email>\
                <state>confirmed</state></person>",
            )
            .with(
                "https://api.opensuse.org/group/factory-maintainers",
                "<group><title>Factory Maintainers</title>\
                <person userid=\"carol\"/><person userid=\"dave\"/></group>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        assert_eq!(
            ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
                .unwrap(),
            ["alice".to_string(), "carol".to_string(), "dave".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn project_maintainers_reads_group_members_once_per_cache() {
        // Two reads sharing one membership cache fetch the
        // group's members once: the second read reuses the
        // cached members instead of re-reading the group.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/owner?project=devel%3Afoo",
                "<collection matches=\"2\">\
                <owner rootproject=\"\" project=\"devel:foo\">\
                <person name=\"alice\" role=\"maintainer\"/>\
                <group name=\"factory-maintainers\" role=\"maintainer\"/>\
                <person name=\"mallory\" role=\"bugowner\"/>\
                </owner>\
                <owner rootproject=\"\" project=\"openSUSE\">\
                <person name=\"alice\" role=\"maintainer\"/>\
                </owner>\
                </collection>",
            )
            .with(
                "https://api.opensuse.org/person/alice",
                "<person><login>alice</login><email>alice@example.com</email>\
                <realname>Alice</realname><state>confirmed</state></person>",
            )
            .with(
                "https://api.opensuse.org/person/mallory",
                "<person><login>mallory</login><email>mallory@example.com</email>\
                <state>confirmed</state></person>",
            )
            .with(
                "https://api.opensuse.org/group/factory-maintainers",
                "<group><title>Factory Maintainers</title>\
                <person userid=\"carol\"/><person userid=\"dave\"/></group>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let memberships = GroupMembershipCache::new();
        let expected = ["alice".to_string(), "carol".to_string(), "dave".to_string()]
            .into_iter()
            .collect::<BTreeSet<String>>();
        assert_eq!(
            ProjectMetaRead::project_maintainers(&obs, "devel:foo", &memberships).unwrap(),
            expected
        );
        assert_eq!(
            ProjectMetaRead::project_maintainers(&obs, "devel:foo", &memberships).unwrap(),
            expected
        );
        assert_eq!(
            http.authed_gets()
                .iter()
                .filter(|url| url.contains("/group/factory-maintainers"))
                .count(),
            1
        );
    }

    #[test]
    fn project_maintainers_keeps_a_colliding_person_grant() {
        // A person and a group share the id `team`: the person
        // grant is kept alongside the group expansion instead of
        // being dropped. No group directory stub: the
        // split-owners read must not consult it at all, so any
        // directory read errors on the unstubbed URL.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/owner?project=devel%3Afoo",
                "<collection matches=\"1\">\
                <owner rootproject=\"\" project=\"devel:foo\">\
                <person name=\"team\" role=\"maintainer\"/>\
                <group name=\"team\" role=\"maintainer\"/>\
                </owner>\
                </collection>",
            )
            .with(
                "https://api.opensuse.org/person/team",
                "<person><login>team</login><email>team@example.com</email>\
                <realname>Team</realname><state>confirmed</state></person>",
            )
            .with(
                "https://api.opensuse.org/group/team",
                "<group><title>Team</title>\
                <person userid=\"carol\"/></group>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        assert_eq!(
            ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
                .unwrap(),
            ["carol".to_string(), "team".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn project_maintainers_group_read_failure_fails_closed() {
        // The group member read fails: the whole read errors,
        // never "not a maintainer".
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/search/owner?project=devel%3Afoo",
                "<collection matches=\"1\">\
                <owner rootproject=\"\" project=\"devel:foo\">\
                <group name=\"factory-maintainers\" role=\"maintainer\"/>\
                </owner>\
                </collection>",
            )
            .with_status(
                "https://api.opensuse.org/group/factory-maintainers",
                500,
                "boom",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        assert!(
            ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
                .is_err()
        );
    }

    #[test]
    fn project_maintainers_without_credentials_fails() {
        // The owner search behind the read needs OBS credentials:
        // without them the read fails before any request.
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        assert!(
            ProjectMetaRead::project_maintainers(&obs, "devel:foo", &GroupMembershipCache::new())
                .is_err()
        );
    }

    #[test]
    fn expand_maintainer_logins_expands_groups_sorts_and_dedupes() {
        let roles = vec![
            NamedRole {
                name: "bob".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "bob".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
        ];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        let logins = expand_maintainer_logins(roles, &groups, |group| {
            assert_eq!(group, "team");
            Ok::<Vec<String>, GeectlError>(vec!["carol".to_string(), "dave".to_string()])
        })
        .unwrap();
        assert_eq!(
            logins,
            ["bob".to_string(), "carol".to_string(), "dave".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn expand_maintainer_logins_empty_group_expands_to_nothing() {
        let roles = vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        let logins = expand_maintainer_logins(roles, &groups, |_| {
            Ok::<Vec<String>, GeectlError>(Vec::new())
        })
        .unwrap();
        assert!(logins.is_empty());
    }

    #[test]
    fn expand_maintainer_logins_member_failure_is_an_error() {
        let roles = vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        assert!(expand_maintainer_logins(roles, &groups, |_| Err(geectl_error("boom"))).is_err());
    }

    #[test]
    fn expand_maintainer_logins_reads_each_group_once() {
        let roles = vec![
            NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
            NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
        ];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        let calls = std::cell::Cell::new(0);
        let logins = expand_maintainer_logins(roles, &groups, |_| {
            calls.set(calls.get() + 1);
            Ok::<Vec<String>, GeectlError>(vec!["carol".to_string()])
        })
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(
            logins,
            ["carol".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn expand_maintainer_logins_keeps_a_colliding_person_grant() {
        // A person and a group share the id `team`: the person
        // entry carries its whois email, so the person grant is
        // kept alongside the group expansion instead of being
        // dropped.
        let roles = vec![
            NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: Some("team@example.com".to_string()),
                realname: None,
            },
            NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            },
        ];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        let logins = expand_maintainer_logins(roles, &groups, |group| {
            assert_eq!(group, "team");
            Ok::<Vec<String>, GeectlError>(vec!["carol".to_string()])
        })
        .unwrap();
        assert_eq!(
            logins,
            ["carol".to_string(), "team".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn expand_maintainer_logins_never_grants_a_group_id() {
        // A group-only grant: the entry carries no whois data, so
        // the group id itself is not a login — only its members
        // are. A group id equal to a login never grants.
        let roles = vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        let logins = expand_maintainer_logins(roles, &groups, |_| {
            Ok::<Vec<String>, GeectlError>(vec!["carol".to_string()])
        })
        .unwrap();
        assert_eq!(
            logins,
            ["carol".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn expand_maintainer_logins_infallible_member_read_has_no_error_arm() {
        // A member read that cannot fail — a pre-read map
        // lookup — returns `Result<_, Infallible>`: the
        // expansion carries no dead error arm.
        let roles = vec![NamedRole {
            name: "team".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        let groups: BTreeSet<String> = ["team".to_string()].into_iter().collect();
        let members: BTreeMap<String, Vec<String>> =
            [("team".to_string(), vec!["carol".to_string()])]
                .into_iter()
                .collect();
        let logins = match expand_maintainer_logins(roles, &groups, |group| {
            Ok::<Vec<String>, std::convert::Infallible>(
                members.get(group).cloned().unwrap_or_default(),
            )
        }) {
            Ok(logins) => logins,
            Err(never) => match never {},
        };
        assert_eq!(
            logins,
            ["carol".to_string()]
                .into_iter()
                .collect::<BTreeSet<String>>()
        );
    }

    #[test]
    fn unknown_reason_stability_classifies_stable_and_transient() {
        // Stable reasons are properties of the item's own data:
        // an unparsable target, an unprovable grant, an ask shape
        // the daemon cannot evaluate, a team ask with no
        // verifiable identity. Everything else is transient: a
        // read that may succeed next run. The default is
        // transient: a reason added later fails closed until it
        // is classified here.
        for reason in [
            "target repository is not project/package",
            "unprovable maintainer grant for carol: the entry collides with a group id and carries neither whois email nor realname",
            "unrecognized review target part: \"group foo\"",
            "team review @reviewers carries no team id: membership cannot be verified",
            "team review reviewers carries no resolvable org: membership cannot be verified",
            "team review carries no team slug: membership cannot be verified",
        ] {
            assert!(UnknownItem::reason_is_stable(reason), "{reason} is stable");
        }
        for reason in [
            "detail budget reached",
            "detail fetch failed: gone",
            "maintainer read failed: gone",
            "group list read failed: gone",
            "team membership read failed: gone",
            "project maintainer read failed: gone",
            "some new reason nobody classified yet",
        ] {
            assert!(
                !UnknownItem::reason_is_stable(reason),
                "{reason} is transient"
            );
        }
    }

    #[test]
    fn seen_handles_cover_kept_rows_not_cap_dropped_ones() {
        // The durable unknown-items list prunes against the kept
        // rows: a cap-dropped row never got a fresh detail read,
        // so it must not prune a listed item. The unknown items
        // carry the summary target for the human-review summary.
        let source = FakeSource::new(vec![
            summary(PullRequestRef::Obs(1), "bob", PullRequestStatus::Open),
            summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open),
            summary(PullRequestRef::Obs(3), "bob", PullRequestStatus::Open),
        ])
        .with_search(
            PullRequestBackend::Gitea,
            Ok(vec![
                summary(
                    PullRequestRef::Gitea {
                        owner: "alice".to_string(),
                        repo: "foo".to_string(),
                        number: 1,
                    },
                    "bob",
                    PullRequestStatus::Open,
                ),
                summary(
                    PullRequestRef::Gitea {
                        owner: "alice".to_string(),
                        repo: "foo".to_string(),
                        number: 2,
                    },
                    "bob",
                    PullRequestStatus::Open,
                ),
                summary(
                    PullRequestRef::Gitea {
                        owner: "alice".to_string(),
                        repo: "foo".to_string(),
                        number: 3,
                    },
                    "bob",
                    PullRequestStatus::Open,
                ),
            ]),
        );
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            2,
            10,
            &mut lookups,
            None,
        );
        assert!(matches!(
            discovery.obs_leg,
            LegOutcome::Truncated { shown: 2 }
        ));
        assert!(matches!(
            discovery.gitea_leg,
            LegOutcome::Truncated { shown: 2 }
        ));
        assert_eq!(discovery.seen_handles.len(), 4);
        assert!(discovery.seen_handles.contains("obs:1"));
        assert!(discovery.seen_handles.contains("obs:2"));
        assert!(!discovery.seen_handles.contains("obs:3"));
        assert!(discovery.seen_handles.contains("gitea:alice/foo#1"));
        assert!(discovery.seen_handles.contains("gitea:alice/foo#2"));
        assert!(!discovery.seen_handles.contains("gitea:alice/foo#3"));
        assert_eq!(discovery.unknown_items.len(), 4);
        for item in &discovery.unknown_items {
            assert_eq!(item.target, "devel:foo/foo");
        }
    }

    // -- Reviewer discovery ------------------------------------------

    #[test]
    fn listed_gitea_unknown_survives_a_skipped_read_back() {
        // A listed Gitea unknown whose
        // detail read-back 404s survives the poll that never observed
        // it — the search adapter errors on a nonempty skipped_items,
        // so the leg reads UNKNOWN and the poll is incomplete — and
        // retires only on a subsequent complete empty search.
        let path = tmp_path("skipped-read-back");
        let mut store = Queue::open(&path).unwrap();
        let handle = "gitea:alice/foo#1".to_string();
        let (added, _) = store.merge_unknown_items(
            "default",
            &[UnknownItem {
                handle: handle.clone(),
                target: "devel:foo/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::new(),
            true,
            "2026-12-15T09:00:00Z",
            &live(),
        );
        assert_eq!(added, 1);
        assert_eq!(store.unknown_items().len(), 1);

        // Poll 1: the Gitea search fails the way the adapter fails
        // a skipped read-back; the OBS leg lists nothing.
        let source = FakeSource::new(vec![])
            .with_search(PullRequestBackend::Obs, Ok(vec![]))
            .with_search_error(GeectlError::new(
                ErrorKind::ServerError,
                "pull-request search skipped 1 item(s) on a failed read-back (gitea:alice/foo#1: pull request not found)",
            ));
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            10,
            10,
            &mut lookups,
            None,
        );
        assert!(matches!(discovery.obs_leg, LegOutcome::Known));
        assert!(matches!(discovery.gitea_leg, LegOutcome::Unknown(_)));
        assert!(!discovery.seen_handles.contains(&handle));
        // The pipeline's completeness read: every leg Known.
        let poll_complete = discovery.obs_leg.is_known()
            && discovery.gitea_leg.is_known()
            && discovery.github_leg.is_known()
            && discovery.gitlab_leg.is_known();
        assert!(!poll_complete);
        let (_, removed) = store.merge_unknown_items(
            "default",
            &discovery.unknown_items,
            &discovery.seen_handles,
            poll_complete,
            "2026-12-15T09:30:00Z",
            &live(),
        );
        assert_eq!(removed, 0);
        assert_eq!(store.unknown_items().len(), 1);

        // Poll 2: a subsequent complete empty search retires it.
        let source = FakeSource::new(vec![])
            .with_search(PullRequestBackend::Obs, Ok(vec![]))
            .with_search(PullRequestBackend::Gitea, Ok(vec![]));
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            10,
            10,
            &mut lookups,
            None,
        );
        assert!(matches!(discovery.obs_leg, LegOutcome::Known));
        assert!(matches!(discovery.gitea_leg, LegOutcome::Known));
        let poll_complete = discovery.obs_leg.is_known()
            && discovery.gitea_leg.is_known()
            && discovery.github_leg.is_known()
            && discovery.gitlab_leg.is_known();
        assert!(poll_complete);
        let (_, removed) = store.merge_unknown_items(
            "default",
            &discovery.unknown_items,
            &discovery.seen_handles,
            poll_complete,
            "2026-12-15T10:00:00Z",
            &live(),
        );
        assert_eq!(removed, 1);
        assert!(store.unknown_items().is_empty());
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reviewer_buckets_and_own_drop() {
        let mut source = FakeSource::new(vec![]);
        let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        let obs_own = summary(PullRequestRef::Obs(3), "carol", PullRequestStatus::Open);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![obs_a.clone(), obs_b.clone(), obs_own.clone()]),
        );
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion("user carol", None, None)],
                None,
            )),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_bucket_b_project_ask_matches_listed_maintainer() {
        // A `project devel:foo` ask buckets the item when the
        // project-maintainer list holds the user — the group
        // expansion in the production impl feeds this list.
        let mut source = FakeSource::new(vec![]);
        let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_b.clone()]));
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion("project devel:foo", None, None)],
                None,
            )),
        );
        source = source.with_meta_project_maintainers("devel:foo", vec!["carol".to_string()]);
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn user_maintains_package_through_a_group_grant() {
        let mut source = FakeSource::new(vec![]);
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
        let mut lookups = 0;
        let mut directory = GroupDirectory::new(&source);
        let memberships = GroupMembershipCache::new();
        assert!(
            user_maintains_package(
                &source,
                "carol",
                "devel:foo",
                "foo",
                &mut directory,
                &memberships,
                &mut lookups,
                10
            )
            .unwrap()
        );
        assert!(
            !user_maintains_package(
                &source,
                "mallory",
                "devel:foo",
                "foo",
                &mut directory,
                &memberships,
                &mut lookups,
                10
            )
            .unwrap()
        );
        assert_eq!(source.group_members_calls(), 1);
    }

    #[test]
    fn package_group_match_does_not_mask_a_later_failure() {
        let roles = ["team", "unavailable"]
            .into_iter()
            .map(|name| NamedRole {
                name: name.into(),
                role: "maintainer".into(),
                email: None,
                realname: None,
            })
            .collect();
        let source = FakeSource::new(vec![])
            .with_maintainers("devel:foo", "foo", Ok(roles))
            .with_group_list(vec!["team".into(), "unavailable".into()])
            .with_group_members("team", Ok(vec!["carol".into()]))
            .with_group_members("unavailable", Err(geectl_error("offline")));
        let mut directory = GroupDirectory::new(&source);
        let memberships = GroupMembershipCache::new();
        let mut lookups = 0;
        for _ in 0..2 {
            let reason = user_maintains_package(
                &source,
                "carol",
                "devel:foo",
                "foo",
                &mut directory,
                &memberships,
                &mut lookups,
                2,
            )
            .unwrap_err();
            assert!(reason.starts_with("maintainer read failed:"));
            assert!(reason.contains("offline"));
        }
        assert_eq!(source.group_members_calls(), 3);
        assert_eq!(lookups, 2);
    }

    #[test]
    fn user_maintains_package_direct_yes_skips_unrelated_groups() {
        // A proven direct Yes short-circuits before expanding
        // unrelated groups: the group member read
        // fails, but the direct grant already proves the answer,
        // so the expansion never runs and the answer stays Yes.
        let mut source = FakeSource::new(vec![]);
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![
                NamedRole {
                    name: "carol".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                },
                NamedRole {
                    name: "team".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                },
            ]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        // No group_members answer for `team`: any expansion of it
        // fails, so reaching the expansion fails the test.
        let mut lookups = 0;
        let mut directory = GroupDirectory::new(&source);
        assert!(
            user_maintains_package(
                &source,
                "carol",
                "devel:foo",
                "foo",
                &mut directory,
                &GroupMembershipCache::new(),
                &mut lookups,
                10
            )
            .unwrap()
        );
    }

    #[test]
    fn user_maintains_package_colliding_person_grant_is_unknown() {
        // A maintainer entry for `user` itself that collides with
        // a group id and carries neither whois email nor realname
        // is unprovable: the flattened list cannot
        // tell the person grant from the group grant, so the read
        // errs — UNKNOWN — instead of answering No. A group member
        // still reads Yes through the group grant, and an unrelated
        // login still reads No.
        let mut source = FakeSource::new(vec![]);
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
        let mut lookups = 0;
        let mut directory = GroupDirectory::new(&source);
        assert!(
            user_maintains_package(
                &source,
                "team",
                "devel:foo",
                "foo",
                &mut directory,
                &GroupMembershipCache::new(),
                &mut lookups,
                10
            )
            .is_err()
        );
        assert!(
            user_maintains_package(
                &source,
                "carol",
                "devel:foo",
                "foo",
                &mut directory,
                &GroupMembershipCache::new(),
                &mut lookups,
                10
            )
            .unwrap()
        );
        assert!(
            !user_maintains_package(
                &source,
                "mallory",
                "devel:foo",
                "foo",
                &mut directory,
                &GroupMembershipCache::new(),
                &mut lookups,
                10
            )
            .unwrap()
        );
    }

    #[test]
    fn reviewer_discovery_reads_group_members_once_per_run() {
        // Two rows maintained through the same group read the
        // group's members once: the second row reuses the
        // per-run cache instead of re-reading the group.
        let mut source = FakeSource::new(vec![]);
        let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![obs_a.clone(), obs_b.clone()]),
        );
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(PullRequestRef::Obs(2), "bob", vec![], None)),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_a.len(), 2);
        assert!(discovery.unknown_items.is_empty());
        assert_eq!(source.group_members_calls(), 1);
    }

    #[test]
    fn reviewer_colliding_person_grant_reads_unknown() {
        // The package maintainer entry for the user collides with
        // a group id and carries neither whois email nor realname:
        // the read is unprovable, so the item reads UNKNOWN
        // instead of dropping out of bucket A silently.
        let mut source = FakeSource::new(vec![]);
        let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_a.clone()]));
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
        let discovery = reviewer_discovery(&source, &source, "team", 0, 10);
        assert!(discovery.bucket_a.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
    }

    #[test]
    fn reviewer_bucket_a_package_maintainer_through_a_group_grant() {
        // Bucket A is a package maintainership: a group grant on
        // the package counts when the user is a group member.
        let mut source = FakeSource::new(vec![]);
        let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_a.clone()]));
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_discovery_reads_the_group_directory_once_per_run() {
        // The group directory is read once per run, on first need,
        // and shared by every package-maintainer check:
        // two items for the same package cost one directory
        // read, not one per item.
        let mut source = FakeSource::new(vec![]);
        let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![obs_a.clone(), obs_b.clone()]),
        );
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(PullRequestRef::Obs(2), "bob", vec![], None)),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "team".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members("team", Ok(vec!["carol".to_string()]));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 2);
        assert!(discovery.unknown_items.is_empty());
        assert_eq!(source.group_list_calls(), 1);
    }

    #[test]
    fn reviewer_discovery_reads_the_group_directory_once_for_the_leg_filter() {
        // The leg resolves the user's groups once per run, so
        // the directory is read even here — but the whois-proven
        // direct grant still short-circuits the per-item
        // maintainer expansion: the one member read is the leg
        // resolution's, and the classifier adds none. The
        // directory holds a group literally named carol, so
        // the count pins the mechanism: without the short-
        // circuit the expansion would re-read the carol
        // group's members (count 2); with it the count stays 1.
        // (A non-colliding group would leave the count at 1
        // under every implementation.)
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec!["carol".to_string()]);
        source = source.with_group_members("carol", Ok(vec!["carol".to_string()]));
        let obs_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_a.clone()]));
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: Some("carol@example.com".to_string()),
                realname: None,
            }]),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert!(discovery.unknown_items.is_empty());
        assert_eq!(source.group_list_calls(), 1);
        assert_eq!(source.group_members_calls(), 1);
    }

    #[test]
    fn groups_of_user_not_found_still_listed_is_unknown() {
        // A listed group whose member read 404s while the group
        // is still listed fails the resolution: the leg reads
        // UNKNOWN rather than declaring the group set complete
        // without the group's members.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members(
            "team",
            Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::NotFound,
                "gone",
            )),
        );
        let mut directory = GroupDirectory::new(&source);
        assert!(
            groups_of_user(
                &source,
                "carol",
                &mut directory,
                &GroupMembershipCache::new()
            )
            .is_err()
        );
    }

    #[test]
    fn groups_of_user_not_found_vanished_group_is_skipped() {
        // The same 404, but a fresh directory read no longer
        // lists the group: disappearance is established, so the
        // group contributes nothing and the resolution succeeds.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list_sequence(vec![vec!["team".to_string()], vec![]]);
        source = source.with_group_members(
            "team",
            Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::NotFound,
                "gone",
            )),
        );
        let mut directory = GroupDirectory::new(&source);
        assert_eq!(
            groups_of_user(
                &source,
                "carol",
                &mut directory,
                &GroupMembershipCache::new()
            )
            .unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn reviewer_discovery_group_member_not_found_reads_the_obs_leg_unknown() {
        // The acting user's group member read 404s while the
        // group is still listed: the OBS leg reads UNKNOWN,
        // never a user-only filter over an incomplete group set.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec!["team".to_string()]);
        source = source.with_group_members(
            "team",
            Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::NotFound,
                "gone",
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(!discovery.is_complete());
        assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("group member read failed"))
        );
    }

    #[test]
    fn scoped_discovery_drops_non_queued_rows_after_the_detail_fetch() {
        // A busy instance: three open requests, two for the queued
        // package `foo` and one for `bar`. Scoped to `foo`, both
        // `foo` rows classify and the leg reads Known — the `bar`
        // row costs a detail fetch (scope is decided on the fresh
        // detail target, not the summary) and is dropped there,
        // bucketing nothing. Unscoped with a row cap of 2, the leg
        // truncates at the third row.
        let mut source = FakeSource::new(vec![]);
        let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        let mut bar = summary(PullRequestRef::Obs(3), "dave", PullRequestStatus::Open);
        bar.target.repository = "devel:bar/bar".to_string();
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![foo_a.clone(), foo_b.clone(), bar]),
        );
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion("user carol", None, None)],
                None,
            )),
        );
        let mut bar_detail = pull_request(PullRequestRef::Obs(3), "dave", vec![], None);
        bar_detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("obs:3", Ok(bar_detail));
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
        assert!(discovery.unknown_items.is_empty());
        // The counterfactual: unscoped with a row cap of 2, the
        // leg truncates at the third row.
        let unscoped = reviewer_discovery(&source, &source, "carol", 2, 10);
        assert!(!unscoped.is_complete());
        assert!(matches!(
            unscoped.obs_leg,
            LegOutcome::Truncated { shown: 2 }
        ));
    }

    #[test]
    fn obs_and_gitea_legs_search_only_the_acting_users_review_queue() {
        // The legs list the acting user's review queue, not the
        // instance-wide open set: each search carries `reviewer`
        // with the leg's identity, so the server returns only open
        // requests with a review addressed to that login.
        let source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(1),
            "bob",
            PullRequestStatus::Open,
        )]);
        let mut lookups = 0usize;
        let _discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        let searches = source.searches();
        assert_eq!(searches.len(), 2);
        assert_eq!(searches[0].0.backend, Some(PullRequestBackend::Obs));
        assert_eq!(searches[0].0.reviewer.as_deref(), Some("carol"));
        assert_eq!(searches[1].0.backend, Some(PullRequestBackend::Gitea));
        assert_eq!(searches[1].0.reviewer.as_deref(), Some("carol"));
    }

    #[test]
    fn obs_leg_search_carries_the_users_groups() {
        // The OBS leg search carries the user's groups
        // alongside the login, so the server returns
        // group-reviewed rows too; the Gitea leg carries
        // no groups.
        let mut source = FakeSource::new(vec![summary(
            PullRequestRef::Obs(1),
            "bob",
            PullRequestStatus::Open,
        )]);
        source = source.with_group_list(vec!["reviewers".to_string()]);
        source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
        let mut lookups = 0usize;
        let _discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        let searches = source.searches();
        assert_eq!(searches.len(), 2);
        assert_eq!(searches[0].0.backend, Some(PullRequestBackend::Obs));
        assert_eq!(searches[0].0.reviewer.as_deref(), Some("carol"));
        assert_eq!(searches[0].1, vec!["reviewers".to_string()]);
        assert_eq!(searches[1].0.backend, Some(PullRequestBackend::Gitea));
        assert_eq!(searches[1].0.reviewer.as_deref(), Some("carol"));
        assert!(searches[1].1.is_empty());
    }

    #[test]
    fn leg_without_identity_lists_unfiltered_and_reads_unknown() {
        // A leg with no identity cannot scope its search: it lists
        // unfiltered and reads UNKNOWN on the missing identity,
        // never "nothing pending".
        let source = FakeSource::new(vec![]);
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            None,
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        let searches = source.searches();
        assert_eq!(searches.len(), 2);
        assert!(searches[0].0.reviewer.is_none());
        assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
        assert_eq!(searches[1].0.reviewer.as_deref(), Some("carol"));
        assert_eq!(discovery.gitea_leg, LegOutcome::Known);
    }

    #[test]
    fn leg_outcome_round_trips_through_its_stored_string() {
        for outcome in [
            LegOutcome::Known,
            LegOutcome::Unknown("no acting identity".to_string()),
            LegOutcome::Truncated { shown: 50 },
        ] {
            let stored = serde_json::to_string(&outcome).unwrap();
            let back: LegOutcome = serde_json::from_str(&stored).unwrap();
            assert_eq!(back, outcome);
        }
        assert_eq!(LegOutcome::Known.to_string(), "known");
        assert_eq!(
            LegOutcome::Unknown("x".to_string()).to_string(),
            "unknown: x"
        );
        assert_eq!(
            LegOutcome::Truncated { shown: 3 }.to_string(),
            "truncated: 3"
        );
    }

    #[test]
    fn leg_outcome_from_str_fails_closed_on_garbage() {
        // A string the writer never produces is an error to the
        // parser, and reads as UNKNOWN — never Known — to a
        // stored-record reader: a corrupt or newer record fails
        // closed.
        assert!("bogus".parse::<LegOutcome>().is_err());
        assert!("truncated: abc".parse::<LegOutcome>().is_err());
        assert!("".parse::<LegOutcome>().is_err());
        let back: LegOutcome = serde_json::from_str(r#""bogus""#).unwrap();
        assert_eq!(back, LegOutcome::Unknown("bogus".to_string()));
        let back: LegOutcome = serde_json::from_str(r#""truncated: abc""#).unwrap();
        assert_eq!(back, LegOutcome::Unknown("truncated: abc".to_string()));
    }

    #[test]
    fn scoped_discovery_cap_prefers_summary_in_scope_rows() {
        // The cap-before-scope stall: on a busy instance the leg
        // truncated at the cap before scope filtering, so an
        // in-scope row listed after out-of-scope rows was dropped
        // every run and stalled behind skips. Scope is now a
        // pre-filter hint for the cap — in-scope-by-summary rows
        // sort first (stable), so the cap drops the out-of-scope
        // row instead. The detail target still decides scope.
        let mut source = FakeSource::new(vec![]);
        let mut bar = summary(PullRequestRef::Obs(3), "dave", PullRequestStatus::Open);
        bar.target.repository = "devel:bar/bar".to_string();
        let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![bar, foo_a, foo_b]));
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion("user carol", None, None)],
                None,
            )),
        );
        let mut bar_detail = pull_request(PullRequestRef::Obs(3), "dave", vec![], None);
        bar_detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("obs:3", Ok(bar_detail));
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            2,
            10,
            &mut lookups,
            Some(&packages),
        );
        // The out-of-scope bar row was dropped, so the leg reads
        // Truncated: a dropped tail row is unproven, its summary
        // may predate a retarget into scope, so the leg cannot
        // read Known over it.
        assert_eq!(discovery.obs_leg, LegOutcome::Truncated { shown: 2 });
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_cap_exempts_summary_in_scope_rows() {
        // The cap-before-scope stall, past the sort: on a busy
        // instance the in-scope rows alone exceed the cap, so the
        // sort cannot save them — the third in-scope row sits past
        // the cap and was dropped every run, stalling behind
        // skips. In-scope-by-summary rows are now exempt from the
        // cap (only the out-of-scope tail counts against it), so
        // the row past the cap is still classified on its fresh
        // detail target. The leg reads Truncated, not Known: the
        // bar row was dropped, and its summary may predate a
        // retarget into scope, so the drop is unproven and the
        // leg cannot read complete over it.
        let mut source = FakeSource::new(vec![]);
        let mut bar = summary(PullRequestRef::Obs(4), "dave", PullRequestStatus::Open);
        bar.target.repository = "devel:bar/bar".to_string();
        let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        let foo_c = summary(PullRequestRef::Obs(3), "erin", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![bar, foo_a, foo_b, foo_c]));
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion("user carol", None, None)],
                None,
            )),
        );
        source = source.with_show(
            "obs:3",
            Ok(pull_request(PullRequestRef::Obs(3), "erin", vec![], None)),
        );
        let mut bar_detail = pull_request(PullRequestRef::Obs(4), "dave", vec![], None);
        bar_detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("obs:4", Ok(bar_detail));
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            2,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert_eq!(discovery.obs_leg, LegOutcome::Truncated { shown: 3 });
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        assert_eq!(discovery.bucket_a.len(), 2);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
        assert_eq!(discovery.bucket_a[1].reference, PullRequestRef::Obs(3));
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_cap_prefers_summary_in_scope_rows_gitea() {
        // Same stall on the Gitea leg: the cap ran before scope
        // filtering there too, so the hint ordering applies to
        // both legs.
        let mut source = FakeSource::new(vec![]);
        let mut bar = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "bar".to_string(),
                number: 3,
            },
            "erin",
            PullRequestStatus::Open,
        );
        bar.target.repository = "devel:bar/bar".to_string();
        let foo_a = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        let foo_b = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "bob",
            PullRequestStatus::Open,
        );
        source = source.with_search(PullRequestBackend::Gitea, Ok(vec![bar, foo_a, foo_b]));
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "foo".to_string(),
                    number: 1,
                },
                "alice",
                vec![opinion("dave", None, None)],
                None,
            )),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#2",
            Ok(pull_request(
                PullRequestRef::Gitea {
                    owner: "openSUSE".to_string(),
                    repo: "foo".to_string(),
                    number: 2,
                },
                "bob",
                vec![opinion("dave", None, None)],
                None,
            )),
        );
        let mut bar_detail = pull_request(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "bar".to_string(),
                number: 3,
            },
            "erin",
            vec![],
            None,
        );
        bar_detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("gitea:openSUSE/bar#3", Ok(bar_detail));
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("dave"),
            2,
            10,
            &mut lookups,
            Some(&packages),
        );
        // The out-of-scope bar row was dropped, so the leg reads
        // Truncated: a dropped tail row is unproven, its summary
        // may predate a retarget into scope, so the leg cannot
        // read Known over it.
        assert_eq!(discovery.gitea_leg, LegOutcome::Truncated { shown: 2 });
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        assert_eq!(discovery.bucket_c.len(), 2);
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_cap_exempts_summary_in_scope_rows_gitea() {
        // Same exemption on the Gitea leg: three in-scope rows
        // past a cap of two are all classified into bucket C —
        // the third row sits past the cap and must not be dropped.
        let mut source = FakeSource::new(vec![]);
        let mut bar = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "bar".to_string(),
                number: 4,
            },
            "erin",
            PullRequestStatus::Open,
        );
        bar.target.repository = "devel:bar/bar".to_string();
        let foo_a = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        let foo_b = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "bob",
            PullRequestStatus::Open,
        );
        let foo_c = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 3,
            },
            "erin",
            PullRequestStatus::Open,
        );
        source = source.with_search(
            PullRequestBackend::Gitea,
            Ok(vec![bar, foo_a, foo_b, foo_c]),
        );
        for (number, author) in [(1, "alice"), (2, "bob"), (3, "erin")] {
            source = source.with_show(
                &format!("gitea:openSUSE/foo#{number}"),
                Ok(pull_request(
                    PullRequestRef::Gitea {
                        owner: "openSUSE".to_string(),
                        repo: "foo".to_string(),
                        number,
                    },
                    author,
                    vec![opinion("dave", None, None)],
                    None,
                )),
            );
        }
        let mut bar_detail = pull_request(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "bar".to_string(),
                number: 4,
            },
            "erin",
            vec![],
            None,
        );
        bar_detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("gitea:openSUSE/bar#4", Ok(bar_detail));
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("dave"),
            2,
            10,
            &mut lookups,
            Some(&packages),
        );
        // The out-of-scope bar row was dropped, so the leg reads
        // Truncated: a dropped tail row is unproven, its summary
        // may predate a retarget into scope, so the leg cannot
        // read Known over it.
        assert_eq!(discovery.gitea_leg, LegOutcome::Truncated { shown: 3 });
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        assert_eq!(discovery.bucket_c.len(), 3);
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_cap_retargeted_tail_row_reads_truncated() {
        // A tail row whose summary target
        // is out of scope but whose detail target retargeted into
        // a queued package, dropped by the cap before any detail
        // fetch. The leg must read Truncated, never Known over a
        // contributor row it never saw.
        let mut source = FakeSource::new(vec![]);
        let mut bar = summary(PullRequestRef::Obs(3), "dave", PullRequestStatus::Open);
        bar.target.repository = "devel:bar/bar".to_string();
        let foo_a = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let foo_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![bar, foo_a, foo_b]));
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion("user carol", None, None)],
                None,
            )),
        );
        // The dropped bar row retargeted into the queued package:
        // had the cap covered it, it would bucket into A.
        let mut bar_detail = pull_request(PullRequestRef::Obs(3), "dave", vec![], None);
        bar_detail.target.repository = "devel:foo/foo".to_string();
        source = source.with_show("obs:3", Ok(bar_detail));
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            2,
            10,
            &mut lookups,
            Some(&packages),
        );
        // The bar row was dropped by the cap before its detail
        // was read, so the leg cannot prove it out of scope: it
        // reads Truncated, and the gate fails closed on it.
        assert_eq!(discovery.obs_leg, LegOutcome::Truncated { shown: 2 });
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        // The kept rows still classify: the cap only hides the
        // dropped row, it does not disturb the kept ones.
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_b.len(), 1);
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_keeps_retarget_into_queued_package() {
        // The summary's target predates
        // a retarget into a queued package, so the summary alone
        // would drop the row before any detail fetch. Scope is
        // decided on the detail target, so the row classifies —
        // and the bucketed summary carries the detail target, so
        // the stored package is the queued one, not the stale
        // summary name.
        let mut source = FakeSource::new(vec![]);
        let mut item = summary(PullRequestRef::Obs(13), "alice", PullRequestStatus::Open);
        item.target.repository = "devel:bar/bar".to_string();
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(13), "alice", vec![], None);
        detail.target.repository = "devel:foo/foo".to_string();
        source = source.with_show("obs:13", Ok(detail));
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(13));
        assert_eq!(
            discovery.bucket_a[0].target.repository,
            "devel:foo/foo".to_string()
        );
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_drops_retarget_out_of_queued_package() {
        // The reverse retarget: the summary names a queued package
        // but the detail retargeted out of it. The row is dropped
        // on the fresh detail target — proven irrelevant — not
        // bucketed, and not UNKNOWN: the leg still reads Known.
        let mut source = FakeSource::new(vec![]);
        let item = summary(PullRequestRef::Obs(14), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(14), "alice", vec![], None);
        detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("obs:14", Ok(detail));
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert!(discovery.is_complete());
        assert!(discovery.bucket_a.is_empty());
        assert!(discovery.bucket_b.is_empty());
        assert!(discovery.bucket_c.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_own_items_drop_before_the_cap() {
        // A run with many own items must not truncate and fail
        // closed while foreign rows wait: the author filter runs
        // before the row cap, like the scope hint, so the cap
        // covers foreign rows only.
        let mut source = FakeSource::new(vec![]);
        let own_a = summary(PullRequestRef::Obs(21), "carol", PullRequestStatus::Open);
        let own_b = summary(PullRequestRef::Obs(22), "carol", PullRequestStatus::Open);
        let foreign_a = summary(PullRequestRef::Obs(23), "alice", PullRequestStatus::Open);
        let foreign_b = summary(PullRequestRef::Obs(24), "bob", PullRequestStatus::Open);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![own_a, own_b, foreign_a, foreign_b]),
        );
        source = source.with_show(
            "obs:23",
            Ok(pull_request(PullRequestRef::Obs(23), "alice", vec![], None)),
        );
        source = source.with_show(
            "obs:24",
            Ok(pull_request(
                PullRequestRef::Obs(24),
                "bob",
                vec![opinion("user carol", None, None)],
                None,
            )),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        // Unscoped with a row cap of 2: capping the list first
        // would keep the two own rows and then drop both,
        // leaving nothing classified and the leg Truncated.
        let discovery = reviewer_discovery(&source, &source, "carol", 2, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(23));
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(24));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn scoped_discovery_keeps_rows_with_no_parsable_target() {
        // A row whose target names no package cannot be proven
        // irrelevant, so the scope filter keeps it: it classifies
        // (and reads UNKNOWN on its malformed detail target)
        // instead of being silently dropped.
        let mut source = FakeSource::new(vec![]);
        let mut item = summary(PullRequestRef::Obs(11), "alice", PullRequestStatus::Open);
        item.target.repository = "devel:foo".to_string();
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(11), "alice", vec![], None);
        detail.target.repository = "devel:foo".to_string();
        source = source.with_show("obs:11", Ok(detail));
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "obs:11");
    }

    #[test]
    fn scoped_discovery_keeps_multi_slash_retargeted_rows() {
        // A detail target with a second slash (`a/b/c`) is not a
        // repository name: the loose last-segment parse read it as
        // package `c` and dropped the row when `c` was not queued
        // (or kept it misattributed to `c` when it was). The strict
        // split keeps it — it reads UNKNOWN in `classify_obs`,
        // never silently dropped on a guessed segment.
        let mut source = FakeSource::new(vec![]);
        let mut item = summary(PullRequestRef::Obs(11), "alice", PullRequestStatus::Open);
        item.target.repository = "a/b/c".to_string();
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(11), "alice", vec![], None);
        detail.target.repository = "a/b/c".to_string();
        source = source.with_show("obs:11", Ok(detail));
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "obs:11");
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("not project/package")
        );
    }

    #[test]
    fn reviewer_malformed_target_repository_reads_unknown() {
        // The target comes from the fetched detail, not the
        // summary: a malformed detail target reads UNKNOWN even
        // when the summary's target is well-formed.
        let mut source = FakeSource::new(vec![]);
        let item = summary(PullRequestRef::Obs(11), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(11), "alice", vec![], None);
        detail.target.repository = "devel:foo".to_string();
        source = source.with_show("obs:11", Ok(detail));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.bucket_a.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "obs:11");
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("not project/package")
        );
    }

    #[test]
    fn reviewer_bucket_a_uses_the_detail_target() {
        // The summary's target predates a retarget: bucket A
        // follows the detail's target, not the summary's.
        let mut source = FakeSource::new(vec![]);
        let obs = summary(PullRequestRef::Obs(12), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs]));
        let mut detail = pull_request(PullRequestRef::Obs(12), "alice", vec![], None);
        detail.target.repository = "devel:bar/bar".to_string();
        source = source.with_show("obs:12", Ok(detail));
        source = source.with_maintainers(
            "devel:bar",
            "bar",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(12));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_multi_action_later_queued_action_buckets() {
        // The detail target is only the first action's: a
        // multi-action request targeting an unqueued package
        // first and a queued one later buckets on the later
        // action, stored package naming it.
        let mut source = FakeSource::new(vec![]);
        let mut item = summary(PullRequestRef::Obs(12), "alice", PullRequestStatus::Open);
        item.target.repository = "devel:gcc/gcc".to_string();
        item.action_count = 2;
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(12), "alice", vec![], None);
        detail.target.repository = "devel:gcc/gcc".to_string();
        detail.action_count = 2;
        source = source.with_show("obs:12", Ok(detail));
        let xml = r#"<request creator="alice" id="12">
  <action type="submit">
    <source package="gcc" project="home:alice" rev="5" />
    <target package="gcc" project="devel:gcc" />
  </action>
  <action type="submit">
    <source package="foo" project="home:alice" rev="7" />
    <target package="foo" project="devel:foo" />
  </action>
  <state name="review" when="2026-11-28T00:00:00" who="alice" />
</request>"#;
        source = source.with_obs_request(
            12,
            Ok(geectl::obs::parse_request(xml).expect("test request XML parses")),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(12));
        assert_eq!(discovery.bucket_a[0].target.repository, "devel:foo/foo");
        assert!(
            discovery.unknown_items.is_empty(),
            "{:?}",
            discovery.unknown_items
        );
    }

    #[test]
    fn reviewer_multi_action_two_queued_targets_bucket_both() {
        // Two queued targets on one request bucket under both
        // packages, or the gate files over the second.
        let mut source = FakeSource::new(vec![]);
        let mut item = summary(PullRequestRef::Obs(12), "alice", PullRequestStatus::Open);
        item.target.repository = "devel:foo/foo".to_string();
        item.action_count = 2;
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![item]));
        let mut detail = pull_request(PullRequestRef::Obs(12), "alice", vec![], None);
        detail.target.repository = "devel:foo/foo".to_string();
        detail.action_count = 2;
        source = source.with_show("obs:12", Ok(detail));
        let xml = r#"<request creator="alice" id="12">
  <action type="submit">
    <source package="foo" project="home:alice" rev="5" />
    <target package="foo" project="devel:foo" />
  </action>
  <action type="submit">
    <source package="bar" project="home:alice" rev="7" />
    <target package="bar" project="devel:bar" />
  </action>
  <state name="review" when="2026-11-28T00:00:00" who="alice" />
</request>"#;
        source = source.with_obs_request(
            12,
            Ok(geectl::obs::parse_request(xml).expect("test request XML parses")),
        );
        for (project, package) in [("devel:foo", "foo"), ("devel:bar", "bar")] {
            source = source.with_maintainers(
                project,
                package,
                Ok(vec![NamedRole {
                    name: "carol".to_string(),
                    role: "maintainer".to_string(),
                    email: None,
                    realname: None,
                }]),
            );
        }
        let packages: BTreeSet<String> =
            ["foo".to_string(), "bar".to_string()].into_iter().collect();
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            Some(&packages),
        );
        let targets: Vec<&str> = discovery
            .bucket_a
            .iter()
            .map(|summary| summary.target.repository.as_str())
            .collect();
        assert_eq!(targets, vec!["devel:foo/foo", "devel:bar/bar"]);
        assert!(
            discovery.unknown_items.is_empty(),
            "{:?}",
            discovery.unknown_items
        );
    }

    #[test]
    fn reviewer_split_logins_drop_own_items_per_leg() {
        // Split logins: "carol" on OBS, "dave" on Gitea. Each leg
        // drops its own login's items only — the Gitea leg must
        // keep carol's PR (she is not the Gitea login) and drop
        // dave's own, while the OBS leg drops carol's own item and
        // keeps alice's.
        let mut source = FakeSource::new(vec![]);
        let obs_alice = summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Open);
        let obs_carol = summary(PullRequestRef::Obs(2), "carol", PullRequestStatus::Open);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![obs_alice.clone(), obs_carol.clone()]),
        );
        source = source.with_show(
            "obs:1",
            Ok(pull_request(PullRequestRef::Obs(1), "alice", vec![], None)),
        );
        let gitea_carol = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "carol",
            PullRequestStatus::Open,
        );
        let gitea_dave = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "dave",
            PullRequestStatus::Open,
        );
        source = source.with_search(
            PullRequestBackend::Gitea,
            Ok(vec![gitea_carol.clone(), gitea_dave.clone()]),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                gitea_carol.reference.clone(),
                "carol",
                vec![opinion("dave", None, None)],
                None,
            )),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: None,
                realname: None,
            }]),
        );
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("dave"),
            0,
            10,
            &mut lookups,
            None,
        );
        assert!(discovery.is_complete());
        assert_eq!(discovery.user, "carol");
        // OBS leg: alice's item buckets (carol maintains the
        // target); carol's own item is dropped.
        assert_eq!(discovery.bucket_a.len(), 1);
        assert_eq!(discovery.bucket_a[0].reference, PullRequestRef::Obs(1));
        // Gitea leg: carol's PR is asked of dave, so it buckets;
        // dave's own PR is dropped.
        assert_eq!(discovery.bucket_c.len(), 1);
        assert_eq!(
            discovery.bucket_c[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            }
        );
        assert!(discovery.unknown_items.is_empty());
        // The counterfactual: one login for both legs drops carol's
        // Gitea PR as "own" (the OBS login) and keeps nobody's —
        // the Gitea leg reads empty instead of carol's PR.
        let single = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(single.bucket_a.len(), 1);
        assert!(single.bucket_c.is_empty());
    }

    #[test]
    fn in_scope_strict_forge_keeps_unparsable_targets() {
        // A multi-slash target names no package under the strict
        // split, so it is kept, never dropped on a guessed
        // segment — `classify_obs` reads it UNKNOWN.
        let packages: BTreeSet<String> = ["project".to_string()].into_iter().collect();
        let scope = QueuedPackageMembership::prepare(ForgeKind::Obs, &packages);
        assert!(in_scope("group/sub/project", Some(&scope)));
        assert!(in_scope("group/sub/other", Some(&scope)));
        // A two-segment target reads the package.
        assert!(in_scope("owner/project", Some(&scope)));
        assert!(!in_scope("owner/repo", Some(&scope)));
        // A target naming no package is kept, never dropped.
        assert!(in_scope("", Some(&scope)));
        assert!(in_scope("devel:foo", Some(&scope)));
        assert!(in_scope("group//project", Some(&scope)));
        // Unscoped keeps every row.
        assert!(in_scope("group/sub/other", None));
    }

    #[test]
    fn in_scope_gitlab_matches_on_the_last_segment() {
        // A nested GitLab path matches on its project, never
        // bypasses the filter as an unparsable target.
        let packages: BTreeSet<String> = ["project".to_string()].into_iter().collect();
        let scope = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
        assert!(in_scope("group/sub/project", Some(&scope)));
        assert!(!in_scope("group/sub/other", Some(&scope)));
        // A two-segment target reads the same as the strict split.
        assert!(in_scope("owner/project", Some(&scope)));
        assert!(!in_scope("owner/repo", Some(&scope)));
        // A target naming no package is kept, never dropped.
        assert!(in_scope("", Some(&scope)));
        assert!(in_scope("devel:foo", Some(&scope)));
        assert!(in_scope("group//project", Some(&scope)));
        // Unscoped keeps every row.
        assert!(in_scope("group/sub/other", None));
    }

    #[test]
    fn in_scope_folds_package_on_folding_forges_only() {
        let packages: BTreeSet<String> = ["foo".to_string()].into_iter().collect();
        let gitea = QueuedPackageMembership::prepare(ForgeKind::Gitea, &packages);
        let github = QueuedPackageMembership::prepare(ForgeKind::GitHub, &packages);
        let gitlab = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
        let obs = QueuedPackageMembership::prepare(ForgeKind::Obs, &packages);
        assert!(in_scope("openSUSE/Foo", Some(&gitea)));
        assert!(in_scope("owner/FOO", Some(&github)));
        assert!(in_scope("group/sub/Foo", Some(&gitlab)));
        assert!(!in_scope("devel:bar/Foo", Some(&obs)));
        assert!(!in_scope("openSUSE/bar", Some(&gitea)));
    }

    #[test]
    fn reviewer_discovery_keeps_user_and_group_identities_distinct() {
        let mut source = FakeSource::new(vec![])
            .with_group_list(vec!["team".to_string(), "carol".to_string()])
            .with_group_members("team", Ok(vec!["carol".to_string()]))
            .with_group_members("carol", Ok(vec!["dave".to_string()]));
        let mut rows = Vec::new();
        for (id, ask, group) in [
            (1, "user carol", None),
            (2, "group team", Some("team")),
            (3, "user team", None),
            (4, "group carol", Some("carol")),
        ] {
            let reference = PullRequestRef::Obs(id);
            rows.push(summary(reference.clone(), "alice", PullRequestStatus::Open));
            source = source.with_show(
                &format!("obs:{id}"),
                Ok(pull_request(
                    reference,
                    "alice",
                    vec![opinion(ask, group, None)],
                    None,
                )),
            );
        }
        source = source.with_search(PullRequestBackend::Obs, Ok(rows));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.is_complete());
        assert_eq!(discovery.bucket_b.len(), 2);
        for id in [1, 2] {
            assert!(
                discovery
                    .bucket_b
                    .iter()
                    .any(|item| item.reference == PullRequestRef::Obs(id))
            );
        }
        let searches = source.searches();
        let (query, groups) = &searches[0];
        assert_eq!(query.reviewer.as_deref(), Some("carol"));
        assert_eq!(groups, &["team"]);
        assert_eq!(source.group_list_calls(), 1);
        assert_eq!(source.group_members_calls(), 2);
    }

    #[test]
    fn reviewer_by_group_buckets_when_member() {
        // A by_group ask naming a group the user belongs to
        // buckets the item: the leg carries the user's groups
        // in the search and the classifier matches them.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec!["reviewers".to_string()]);
        source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
        let obs = summary(PullRequestRef::Obs(7), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:7",
            Ok(pull_request(
                PullRequestRef::Obs(7),
                "alice",
                vec![opinion("group reviewers", Some("reviewers"), None)],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(7));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_by_group_buckets_when_member_of_second_group() {
        // Membership does not depend on position in the group
        // list: the user belongs to the second group only, and
        // an ask naming that group still buckets the item.
        // `factory-reviewers` sorts first, so a leg that inspects
        // only the first group never sees the membership.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec![
            "factory-reviewers".to_string(),
            "reviewers".to_string(),
        ]);
        source = source.with_group_members("factory-reviewers", Ok(vec!["dave".to_string()]));
        source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
        let obs = summary(PullRequestRef::Obs(7), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:7",
            Ok(pull_request(
                PullRequestRef::Obs(7),
                "alice",
                vec![opinion("group reviewers", Some("reviewers"), None)],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(7));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_by_group_ignored_when_not_member() {
        // A by_group ask naming a group the user does not
        // belong to buckets nowhere and reads nothing UNKNOWN.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec!["reviewers".to_string()]);
        source = source.with_group_members("reviewers", Ok(vec!["dave".to_string()]));
        let obs = summary(PullRequestRef::Obs(7), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:7",
            Ok(pull_request(
                PullRequestRef::Obs(7),
                "alice",
                vec![opinion("group reviewers", Some("reviewers"), None)],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.bucket_b.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_multi_target_group_part_buckets_when_member() {
        // One ask can name several targets: the group part
        // buckets the item when the user belongs to the group,
        // even though the user part names someone else.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list(vec!["reviewers".to_string()]);
        source = source.with_group_members("reviewers", Ok(vec!["carol".to_string()]));
        let obs = summary(PullRequestRef::Obs(23), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:23",
            Ok(pull_request(
                PullRequestRef::Obs(23),
                "alice",
                vec![opinion(
                    "user alice, group reviewers",
                    Some("reviewers"),
                    None,
                )],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(23));
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn reviewer_unrecognized_target_part_reads_unknown() {
        // A `describe()` part that is none of `user `/`group `/
        // `project ` — a future `ReviewTarget` variant, say — reads
        // UNKNOWN, never silently `No`.
        let mut source = FakeSource::new(vec![]);
        let obs = summary(PullRequestRef::Obs(31), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:31",
            Ok(pull_request(
                PullRequestRef::Obs(31),
                "alice",
                vec![opinion("team reviewers", None, None)],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.bucket_b.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "obs:31");
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("unrecognized review target part")
        );
    }

    #[test]
    fn reviewer_multi_target_describe_evaluates_every_part() {
        // `ReviewTarget::describe` joins the parts present with ", ",
        // so one ask can name several targets: each part is evaluated.
        let maintainers = vec![NamedRole {
            name: "carol".to_string(),
            role: "maintainer".to_string(),
            email: None,
            realname: None,
        }];
        // The user named directly, by the user part.
        let mut source = FakeSource::new(vec![]);
        let obs = summary(PullRequestRef::Obs(21), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:21",
            Ok(pull_request(
                PullRequestRef::Obs(21),
                "alice",
                vec![opinion(
                    "user carol, project devel:foo/package foo",
                    None,
                    None,
                )],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_b.len(), 1);
        // The user named only by the project part.
        let mut source = FakeSource::new(vec![]);
        let obs = summary(PullRequestRef::Obs(22), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:22",
            Ok(pull_request(
                PullRequestRef::Obs(22),
                "alice",
                vec![opinion(
                    "user alice, project devel:foo/package foo",
                    None,
                    None,
                )],
                None,
            )),
        );
        source = source.with_maintainers("devel:foo", "foo", Ok(maintainers.clone()));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_b.len(), 1);
        // A group part is skipped, the project part still matches.
        let mut source = FakeSource::new(vec![]);
        let obs = summary(PullRequestRef::Obs(23), "alice", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs.clone()]));
        source = source.with_show(
            "obs:23",
            Ok(pull_request(
                PullRequestRef::Obs(23),
                "alice",
                vec![opinion(
                    "group reviewers, project devel:foo/package foo",
                    Some("reviewers"),
                    None,
                )],
                None,
            )),
        );
        source = source.with_maintainers("devel:foo", "foo", Ok(maintainers));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_b.len(), 1);
    }

    #[test]
    fn reviewer_obs_bucket_b_auth_rejection_stops_ask_loop() {
        // One row, two package asks: the first maintainer read
        // rejects the credential, so the second ask must not
        // present it again within the row.
        let _ = crate::error::take_auth_rejection();
        let mut source = FakeSource::new(vec![]);
        let obs_b = summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open);
        source = source.with_search(PullRequestBackend::Obs, Ok(vec![obs_b.clone()]));
        source = source.with_show(
            "obs:2",
            Ok(pull_request(
                PullRequestRef::Obs(2),
                "bob",
                vec![opinion(
                    "project devel:foo/package foo, project devel:bar/package bar",
                    None,
                    None,
                )],
                None,
            )),
        );
        source = source.with_maintainers(
            "devel:foo",
            "foo",
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        source = source.with_maintainers(
            "devel:bar",
            "bar",
            Ok(vec![NamedRole {
                name: "carol".to_string(),
                role: "maintainer".to_string(),
                email: Some("carol@example.com".to_string()),
                realname: None,
            }]),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(
            source.maintainers_calls(),
            1,
            "second ask presented after rejection"
        );
        assert!(discovery.bucket_b.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert!(crate::error::take_auth_rejection().is_some());
    }

    #[test]
    fn reviewer_gitea_team_auth_rejection_stops_ask_loop() {
        let _ = crate::error::take_auth_rejection();
        let mut source = FakeSource::new(vec![]);
        let pr = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        source = source.with_search(PullRequestBackend::Gitea, Ok(vec![pr.clone()]));
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                pr.reference.clone(),
                "alice",
                vec![
                    opinion("@team-a", None, Some(11)),
                    opinion("@team-b", None, Some(22)),
                ],
                None,
            )),
        );
        source = source.with_team_member(
            11,
            "carol",
            Err(GeectlError::new(ErrorKind::AuthFailed, "unauthorized")),
        );
        source = source.with_team_members(22, vec!["carol".to_string()]);
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(
            source.team_member_calls(),
            1,
            "second team presented after rejection"
        );
        assert!(discovery.bucket_c.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert!(crate::error::take_auth_rejection().is_some());
    }

    #[test]
    fn reviewer_gitea_team_reverified_per_pr() {
        let mut source = FakeSource::new(vec![]);
        let pr_member = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        let pr_other = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "alice",
            PullRequestStatus::Open,
        );
        source = source.with_search(
            PullRequestBackend::Gitea,
            Ok(vec![pr_member.clone(), pr_other.clone()]),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                pr_member.reference.clone(),
                "alice",
                vec![opinion("@team-a", None, Some(11))],
                None,
            )),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#2",
            Ok(pull_request(
                pr_other.reference.clone(),
                "alice",
                vec![opinion("@team-b", None, Some(22))],
                None,
            )),
        );
        source = source.with_team_members(11, vec!["carol".to_string()]);
        source = source.with_team_members(22, vec!["dave".to_string()]);
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_c.len(), 1);
        assert_eq!(
            discovery.bucket_c[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            }
        );
    }

    #[test]
    fn reviewer_gitea_unverifiable_ask_does_not_abort_the_scan() {
        // Like the OBS leg, every ask is evaluated: an
        // unverifiable team ask never aborts the scan — a later ask
        // may still name the user, and only a full pass with no
        // match reads UNKNOWN.
        let mut source = FakeSource::new(vec![]);
        let pr_user = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        let pr_unknown = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "alice",
            PullRequestStatus::Open,
        );
        source = source.with_search(
            PullRequestBackend::Gitea,
            Ok(vec![pr_user.clone(), pr_unknown.clone()]),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                pr_user.reference.clone(),
                "alice",
                vec![opinion("@team-a", None, None), opinion("carol", None, None)],
                None,
            )),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#2",
            Ok(pull_request(
                pr_unknown.reference.clone(),
                "alice",
                vec![
                    opinion("@team-b", None, None),
                    opinion("@team-c", None, Some(33)),
                ],
                None,
            )),
        );
        source = source.with_team_members(33, vec!["dave".to_string()]);
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert_eq!(discovery.bucket_c.len(), 1);
        assert_eq!(
            discovery.bucket_c[0].reference,
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            }
        );
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "gitea:openSUSE/foo#2");
    }

    #[test]
    fn reviewer_gitea_multi_team_row_records_the_first_unknown_reason() {
        // Two unverifiable team asks on one row record the first
        // team's reason, not the last: the recorded reason names
        // the first ask the run could not verify.
        let mut source = FakeSource::new(vec![]);
        let pr = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        source = source.with_search(PullRequestBackend::Gitea, Ok(vec![pr.clone()]));
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                pr.reference.clone(),
                "alice",
                vec![
                    opinion("@team-a", None, None),
                    opinion("@team-b", None, None),
                ],
                None,
            )),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(discovery.bucket_c.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(
            discovery.unknown_items[0].reason,
            "team review @team-a carries no team id: membership cannot be verified"
        );
    }

    #[test]
    fn team_membership_cache_reads_once_per_team() {
        let mut source = FakeSource::new(vec![]);
        source = source.with_team_members(11, vec!["carol".to_string()]);
        let cache = TeamMembershipCache::new();
        assert_eq!(cache.cached_team_membership(11, "carol"), None);
        assert!(cache.is_team_member(&source, 11, "carol").unwrap());
        assert!(cache.is_team_member(&source, 11, "carol").unwrap());
        assert!(!cache.is_team_member(&source, 11, "dave").unwrap());
        assert!(!cache.is_team_member(&source, 11, "dave").unwrap());
        assert_eq!(cache.cached_team_membership(11, "carol"), Some(true));
        assert_eq!(cache.cached_team_membership(11, "dave"), Some(false));
        assert_eq!(source.team_member_calls(), 2);
    }

    #[test]
    fn reviewer_gitea_team_ask_reads_membership_once() {
        // The same team ask on two rows reads the membership
        // once: the second row reuses the cached answer and spends
        // no detail-budget lookup on it. With a budget of 3 — two
        // detail fetches plus one membership read — both rows
        // bucket; without the cache the second row's re-read would
        // need a fourth lookup and read UNKNOWN instead.
        let mut source = FakeSource::new(vec![]);
        let pr_one = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Open,
        );
        let pr_two = summary(
            PullRequestRef::Gitea {
                owner: "openSUSE".to_string(),
                repo: "foo".to_string(),
                number: 2,
            },
            "alice",
            PullRequestStatus::Open,
        );
        source = source.with_search(
            PullRequestBackend::Gitea,
            Ok(vec![pr_one.clone(), pr_two.clone()]),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#1",
            Ok(pull_request(
                pr_one.reference.clone(),
                "alice",
                vec![opinion("@team-a", None, Some(11))],
                None,
            )),
        );
        source = source.with_show(
            "gitea:openSUSE/foo#2",
            Ok(pull_request(
                pr_two.reference.clone(),
                "alice",
                vec![opinion("@team-a", None, Some(11))],
                None,
            )),
        );
        source = source.with_team_members(11, vec!["carol".to_string()]);
        let discovery = reviewer_discovery(&source, &source, "carol", 10, 3);
        assert_eq!(discovery.bucket_c.len(), 2);
        assert!(discovery.unknown_items.is_empty());
        assert_eq!(source.team_member_calls(), 1);
    }

    #[test]
    fn reviewer_obs_leg_failure_reads_unknown() {
        let mut source = FakeSource::new(vec![]);
        source = source.with_search(
            PullRequestBackend::Obs,
            Err(geectl_error("connection refused")),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(!discovery.is_complete());
        assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
        assert!(matches!(discovery.gitea_leg, LegOutcome::Known));
        assert!(discovery.check_complete().is_err());
        assert!(discovery.warnings.iter().any(|w| w.contains("UNKNOWN")));
    }

    #[test]
    fn reviewer_group_resolution_failure_reads_obs_leg_unknown() {
        // The group directory cannot be read: the OBS leg
        // reads UNKNOWN, never a user-only filter that would
        // silently drop group-reviewed rows.
        let mut source = FakeSource::new(vec![]);
        source = source.with_group_list_error(geectl_error("connection refused"));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(!discovery.is_complete());
        assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
        assert!(matches!(discovery.gitea_leg, LegOutcome::Known));
        assert!(discovery.bucket_b.is_empty());
        assert!(
            discovery
                .warnings
                .iter()
                .any(|w| w.contains("group list read failed"))
        );
    }

    #[test]
    fn reviewer_truncation_warns_loudly() {
        let mut source = FakeSource::new(vec![]);
        let mut obs = Vec::new();
        for id in 1..=3 {
            let item = summary(PullRequestRef::Obs(id), "alice", PullRequestStatus::Open);
            source = source.with_show(
                &format!("obs:{id}"),
                Ok(pull_request(PullRequestRef::Obs(id), "alice", vec![], None)),
            );
            obs.push(item);
        }
        source = source.with_search(PullRequestBackend::Obs, Ok(obs));
        // No maintainer read matches, so no bucket A: the point is
        // the truncation itself.
        let discovery = reviewer_discovery(&source, &source, "carol", 2, 10);
        assert!(matches!(
            discovery.obs_leg,
            LegOutcome::Truncated { shown: 2 }
        ));
        assert!(discovery.warnings.iter().any(|w| w.contains("truncated")));
        assert!(discovery.check_complete().is_err());
    }

    #[test]
    fn reviewer_detail_failure_is_unknown_item_leg_stays_known() {
        let mut source = FakeSource::new(vec![]);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![summary(
                PullRequestRef::Obs(9),
                "alice",
                PullRequestStatus::Open,
            )]),
        );
        source = source.with_show_error(geectl_error("timeout"));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(matches!(discovery.obs_leg, LegOutcome::Known));
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "obs:9");
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("detail fetch failed")
        );
    }

    #[test]
    fn reviewer_detail_budget_reached() {
        let mut source = FakeSource::new(vec![]);
        let mut obs = Vec::new();
        for id in 1..=2 {
            obs.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Open,
            ));
            source = source.with_show(
                &format!("obs:{id}"),
                Ok(pull_request(PullRequestRef::Obs(id), "alice", vec![], None)),
            );
        }
        source = source.with_search(PullRequestBackend::Obs, Ok(obs));
        source = source.with_maintainers("devel:foo", "foo", Ok(vec![]));
        // The first item spends the budget on its show and its
        // maintainer read; the second item's show is over budget.
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 2);
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].reason, "detail budget reached");
    }

    #[test]
    fn reviewer_maintainer_read_draws_from_the_detail_budget() {
        // The maintainer read is a budgeted forge read, not a free
        // one: with a budget of one the show spends it and the
        // maintainer read is not attempted.
        let mut source = FakeSource::new(vec![]);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![summary(
                PullRequestRef::Obs(13),
                "alice",
                PullRequestStatus::Open,
            )]),
        );
        source = source.with_show(
            "obs:13",
            Ok(pull_request(PullRequestRef::Obs(13), "alice", vec![], None)),
        );
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 1);
        assert!(discovery.bucket_a.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].reason, "detail budget reached");
    }

    #[test]
    fn reviewer_unknown_items_are_not_complete() {
        // Known legs with an unreadable item read as
        // nothing-pending unless completeness requires empty
        // unknowns.
        let mut source = FakeSource::new(vec![]);
        source = source.with_search(
            PullRequestBackend::Obs,
            Ok(vec![summary(
                PullRequestRef::Obs(9),
                "alice",
                PullRequestStatus::Open,
            )]),
        );
        source = source.with_show_error(geectl_error("timeout"));
        let discovery = reviewer_discovery(&source, &source, "carol", 0, 10);
        assert!(matches!(discovery.obs_leg, LegOutcome::Known));
        assert_eq!(discovery.unknown_items.len(), 1);
        assert!(!discovery.is_complete());
        let error = discovery.check_complete().unwrap_err();
        assert!(error.0.contains("unknown item"));
    }

    #[test]
    fn reviewer_leg_at_exactly_the_cap_is_complete() {
        // A leg returning exactly the cap dropped nothing: it is
        // complete, not truncated.
        let mut source = FakeSource::new(vec![]);
        let mut obs = Vec::new();
        for id in 1..=2 {
            obs.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Open,
            ));
            source = source.with_show(
                &format!("obs:{id}"),
                Ok(pull_request(PullRequestRef::Obs(id), "alice", vec![], None)),
            );
        }
        source = source.with_search(PullRequestBackend::Obs, Ok(obs));
        source = source.with_maintainers("devel:foo", "foo", Ok(vec![]));
        let discovery = reviewer_discovery(&source, &source, "carol", 2, 10);
        assert!(matches!(discovery.obs_leg, LegOutcome::Known));
        assert!(!discovery.warnings.iter().any(|w| w.contains("truncated")));
        assert!(discovery.is_complete());
    }

    // -- GitHub/GitLab reviewer legs ----------------------------------

    fn review_row(
        handle: &str,
        author: &str,
        target: &str,
        status: &str,
        asked_direct: &[&str],
        asked_teams: &[&str],
        assignees: &[&str],
    ) -> ReviewRow {
        ReviewRow {
            handle: handle.to_string(),
            author: author.to_string(),
            target: target.to_string(),
            reference: handle.to_string(),
            status: status.to_string(),
            asked_direct: asked_direct.iter().map(|login| login.to_string()).collect(),
            asked_teams: asked_teams.iter().map(|team| team.to_string()).collect(),
            assignees: assignees.iter().map(|login| login.to_string()).collect(),
        }
    }

    fn github_source(http: &FakeHttpClient) -> GitHubSource<'_> {
        GitHubSource::new(
            http,
            "github.com",
            &["geckonia/freshcrab".to_string()],
            Some("tok-secret".to_string()),
        )
    }

    #[test]
    fn leg_row_state_canonicalizes_prefix_case() {
        // A legacy capitalised handle prefix is the same
        // handle, not a malformed row: the prefix is the
        // forge's name, its case is not identity.
        let row = review_row(
            "GitHub:github.com:geckonia/freshcrab#12",
            "alice",
            "geckonia/freshcrab",
            "open",
            &[],
            &[],
            &[],
        );
        assert!(matches!(
            row.leg_row_state(ForgeKind::GitHub),
            LegRowState::Open
        ));
    }

    fn github_row(
        author: &str,
        asked_direct: &[&str],
        asked_teams: &[&str],
        assignees: &[&str],
    ) -> ReviewRow {
        review_row(
            "github:github.com:geckonia/freshcrab#12",
            author,
            "geckonia/freshcrab",
            "open",
            asked_direct,
            asked_teams,
            assignees,
        )
    }

    fn gitlab_row(author: &str, asked_direct: &[&str], assignees: &[&str]) -> ReviewRow {
        review_row(
            "gitlab:gitlab.example.com:42!7",
            author,
            "group/project",
            "opened",
            asked_direct,
            &[],
            assignees,
        )
    }

    fn classify_github_row(
        source: &GitHubSource,
        row: &ReviewRow,
        max_detail_lookups: usize,
    ) -> (ReviewerDiscovery, usize) {
        let mut discovery = ReviewerDiscovery::default();
        let mut lookups = 0usize;
        classify_github(
            source,
            "octocat",
            row,
            &mut lookups,
            max_detail_lookups,
            None,
            &mut discovery,
        );
        (discovery, lookups)
    }

    #[test]
    fn review_row_maps_source_item_handles_to_references() {
        let github = SourceItem {
            handle: "github:github.com:geckonia/freshcrab#12".to_string(),
            forge: ForgeKind::GitHub,
            instance: "github.com".to_string(),
            instance_url: String::new(),
            title: "fix the thing".to_string(),
            author: "alice".to_string(),
            kind: crate::sources::ItemKind::Submission,
            status: "open".to_string(),
            target: "geckonia/freshcrab".to_string(),
            assignees: vec!["octocat".to_string()],
            asked_reviewers: vec!["carol".to_string()],
            asked_teams: vec!["reviewers".to_string()],
            head: String::new(),
            review_state: String::new(),
            reviews: Vec::new(),
            review_sha: String::new(),
            check_state: String::new(),
            checks: Vec::new(),
            check_sha: String::new(),
        };
        let row = ReviewRow::from(&github);
        assert_eq!(row.handle, "github:github.com:geckonia/freshcrab#12");
        assert_eq!(row.reference, "github:geckonia/freshcrab#12");
        assert_eq!(row.author, "alice");
        assert_eq!(row.target, "geckonia/freshcrab");
        assert_eq!(row.status, "open");
        assert_eq!(row.assignees, vec!["octocat"]);
        assert_eq!(row.asked_direct, vec!["carol"]);
        assert_eq!(row.asked_teams, vec!["reviewers"]);
        // The GitLab reference keys on the project path, not the
        // numeric project id — including a nested-group path.
        let mut gitlab = github.clone();
        gitlab.handle = "gitlab:gitlab.example.com:42!7".to_string();
        gitlab.forge = ForgeKind::GitLab;
        gitlab.target = "group/subgroup/project".to_string();
        gitlab.status = "opened".to_string();
        let row = ReviewRow::from(&gitlab);
        assert_eq!(row.reference, "gitlab:group/subgroup/project!7");
        assert_eq!(row.status, "opened");
        // A row with no target keeps the handle as its reference:
        // a path-less record would collide with every other
        // path-less one.
        gitlab.target = String::new();
        let row = ReviewRow::from(&gitlab);
        assert_eq!(row.reference, "gitlab:gitlab.example.com:42!7");
    }

    #[test]
    fn classify_github_direct_ask_and_assignee_bucket() {
        let http = FakeHttpClient::new();
        let source = github_source(&http);
        // Asked of the user by exact login.
        let (discovery, lookups) =
            classify_github_row(&source, &github_row("alice", &["octocat"], &[], &[]), 10);
        assert_eq!(discovery.bucket_github.len(), 1);
        assert_eq!(
            discovery.bucket_github[0].handle,
            "github:github.com:geckonia/freshcrab#12"
        );
        assert!(discovery.unknown_items.is_empty());
        // No per-row detail read: the asks ride on the list item.
        assert_eq!(lookups, 0);
        // Assigned to the user by exact login.
        let (discovery, _) =
            classify_github_row(&source, &github_row("alice", &[], &[], &["octocat"]), 10);
        assert_eq!(discovery.bucket_github.len(), 1);
        assert!(discovery.unknown_items.is_empty());
        // Asked of someone else, assigned to someone else: no
        // bucket, no unknown — the item is simply not the user's.
        let (discovery, _) =
            classify_github_row(&source, &github_row("alice", &["carol"], &[], &["bob"]), 10);
        assert!(discovery.bucket_github.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn classify_github_team_ask_reverified_per_row() {
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        // An active member is in.
        let http = FakeHttpClient::new().with(url, r#"{"state": "active"}"#);
        let source = github_source(&http);
        let (discovery, lookups) =
            classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
        assert_eq!(discovery.bucket_github.len(), 1);
        assert!(discovery.unknown_items.is_empty());
        assert_eq!(lookups, 1);
        // A non-member is out — and reads no unknown item.
        let http = FakeHttpClient::new().with_status(url, 404, "not found");
        let source = github_source(&http);
        let (discovery, _) =
            classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
        assert!(discovery.bucket_github.is_empty());
        assert!(discovery.unknown_items.is_empty());
        // A pending invitation is not a membership either.
        let http = FakeHttpClient::new().with(url, r#"{"state": "pending"}"#);
        let source = github_source(&http);
        let (discovery, _) =
            classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
        assert!(discovery.bucket_github.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn classify_github_team_ask_without_org_is_unknown() {
        // A team ask on a row whose target names no org cannot be
        // verified at all: it reads UNKNOWN, never dropped.
        let http = FakeHttpClient::new();
        let source = github_source(&http);
        let row = review_row(
            "github:github.com:geckonia/freshcrab#12",
            "alice",
            "not-a-target",
            "open",
            &[],
            &["reviewers"],
            &[],
        );
        let (discovery, _) = classify_github_row(&source, &row, 10);
        assert!(discovery.bucket_github.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("no resolvable org")
        );
    }

    #[test]
    fn classify_github_multi_team_row_records_the_first_unknown_reason() {
        // Two unverifiable team asks on one row record the first
        // team's reason, not the last.
        let http = FakeHttpClient::new();
        let source = github_source(&http);
        let row = review_row(
            "github:github.com:geckonia/freshcrab#12",
            "alice",
            "not-a-target",
            "open",
            &[],
            &["team-a", "team-b"],
            &[],
        );
        let (discovery, _) = classify_github_row(&source, &row, 10);
        assert!(discovery.bucket_github.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(
            discovery.unknown_items[0].reason,
            "team review team-a carries no resolvable org: membership cannot be verified"
        );
    }

    #[test]
    fn classify_github_failed_membership_is_unknown() {
        // A failed membership read is UNKNOWN, never silently
        // skipped — and the direct and assignee arms still win
        // when they match, so the failure only surfaces when
        // nothing else names the user.
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with_status(url, 401, "unauthorized");
        let source = github_source(&http);
        let (discovery, _) =
            classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 10);
        assert!(discovery.bucket_github.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("team membership read failed")
        );
        // A direct ask on the same row buckets it despite the
        // failed team read.
        let (discovery, _) = classify_github_row(
            &source,
            &github_row("alice", &["octocat"], &["reviewers"], &[]),
            10,
        );
        assert_eq!(discovery.bucket_github.len(), 1);
        assert!(discovery.unknown_items.is_empty());
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn classify_github_team_auth_rejection_stops_ask_loop() {
        // The first team read 401s: the second team's read must
        // not present the same token within the same row.
        let _ = crate::error::take_auth_rejection();
        let http = FakeHttpClient::new()
            .with_status(
                "https://api.github.com/orgs/geckonia/teams/team-a/memberships/octocat",
                401,
                "unauthorized",
            )
            .with(
                "https://api.github.com/orgs/geckonia/teams/team-b/memberships/octocat",
                r#"{"state": "active"}"#,
            );
        let source = github_source(&http);
        let (discovery, lookups) = classify_github_row(
            &source,
            &github_row("alice", &[], &["team-a", "team-b"], &[]),
            10,
        );
        assert_eq!(lookups, 1, "second team presented after rejection");
        assert!(discovery.bucket_github.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert!(crate::error::take_auth_rejection().is_some());
    }

    #[test]
    fn classify_github_team_refusal_stops_ask_loop() {
        // A forbidden or rate-limited team read stops the ask
        // loop like an auth rejection: the second team's read
        // must not present the same token within the same row.
        for status in [403, 429] {
            let _ = crate::error::take_auth_rejection();
            let http = FakeHttpClient::new()
                .with_status(
                    "https://api.github.com/orgs/geckonia/teams/team-a/memberships/octocat",
                    status,
                    "refused",
                )
                .with(
                    "https://api.github.com/orgs/geckonia/teams/team-b/memberships/octocat",
                    r#"{"state": "active"}"#,
                );
            let source = github_source(&http);
            let (discovery, lookups) = classify_github_row(
                &source,
                &github_row("alice", &[], &["team-a", "team-b"], &[]),
                10,
            );
            assert_eq!(lookups, 1, "status {status}: second team presented");
            assert!(discovery.bucket_github.is_empty(), "status {status}");
            assert_eq!(discovery.unknown_items.len(), 1, "status {status}");
        }
    }

    #[test]
    fn classify_github_detail_budget_reached_is_unknown() {
        // Past the shared detail budget the membership read is not
        // attempted: the item reads UNKNOWN with the budget reason.
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with(url, r#"{"state": "active"}"#);
        let source = github_source(&http);
        let (discovery, lookups) =
            classify_github_row(&source, &github_row("alice", &[], &["reviewers"], &[]), 0);
        assert!(discovery.bucket_github.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].reason, "detail budget reached");
        assert_eq!(lookups, 0);
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn classify_github_cached_team_ask_spends_no_lookup() {
        // The first team re-verification spends one lookup and
        // caches the membership; the second row asking the same
        // team buckets on the cache without spending — past a
        // spent budget, the cached read still buckets instead of
        // reading UNKNOWN.
        let url = "https://api.github.com/orgs/geckonia/teams/reviewers/memberships/octocat";
        let http = FakeHttpClient::new().with(url, r#"{"state": "active"}"#);
        let source = github_source(&http);
        let mut discovery = ReviewerDiscovery::default();
        let mut lookups = 0usize;
        classify_github(
            &source,
            "octocat",
            &github_row("alice", &[], &["reviewers"], &[]),
            &mut lookups,
            1,
            None,
            &mut discovery,
        );
        assert_eq!(discovery.bucket_github.len(), 1);
        assert_eq!(lookups, 1);
        classify_github(
            &source,
            "octocat",
            &github_row("bob", &[], &["reviewers"], &[]),
            &mut lookups,
            1,
            None,
            &mut discovery,
        );
        assert_eq!(discovery.bucket_github.len(), 2);
        assert!(discovery.unknown_items.is_empty());
        assert_eq!(lookups, 1);
        // The membership was read once: the second row served
        // from the cache.
        assert_eq!(
            http.bearer_gets()
                .iter()
                .filter(|got| got.as_str() == url)
                .count(),
            1
        );
    }

    #[test]
    fn classify_github_non_open_row_is_skipped() {
        let http = FakeHttpClient::new();
        let source = github_source(&http);
        let mut row = github_row("alice", &["octocat"], &[], &[]);
        row.status = "closed".to_string();
        let (discovery, _) = classify_github_row(&source, &row, 10);
        assert!(discovery.bucket_github.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn classify_gitlab_reviewer_ask_and_assignee_bucket() {
        // Asked of the user by exact username — with GitLab's
        // `opened` spelling.
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab(
            "octocat",
            &gitlab_row("alice", &["octocat"], &[]),
            None,
            &mut discovery,
        );
        assert_eq!(discovery.bucket_gitlab.len(), 1);
        assert!(discovery.unknown_items.is_empty());
        // The `open` spelling classifies the same way.
        let mut row = gitlab_row("alice", &["octocat"], &[]);
        row.status = "open".to_string();
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab("octocat", &row, None, &mut discovery);
        assert_eq!(discovery.bucket_gitlab.len(), 1);
        // Assigned to the user by exact username.
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab(
            "octocat",
            &gitlab_row("alice", &[], &["octocat"]),
            None,
            &mut discovery,
        );
        assert_eq!(discovery.bucket_gitlab.len(), 1);
        // Asked of someone else: no bucket, no unknown.
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab(
            "octocat",
            &gitlab_row("alice", &["carol"], &["bob"]),
            None,
            &mut discovery,
        );
        assert!(discovery.bucket_gitlab.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn classify_gitlab_nested_target_scopes_on_the_last_segment() {
        // A nested GitLab path scopes on its project: an ask on a
        // queued project buckets, an ask on any other project does
        // not — the row never bypasses the filter as unparsable.
        let packages: BTreeSet<String> = ["project".to_string()].into_iter().collect();
        let mut row = gitlab_row("alice", &["octocat"], &[]);
        row.target = "group/sub/project".to_string();
        let mut discovery = ReviewerDiscovery::default();
        let scope = QueuedPackageMembership::prepare(ForgeKind::GitLab, &packages);
        classify_gitlab("octocat", &row, Some(&scope), &mut discovery);
        assert_eq!(discovery.bucket_gitlab.len(), 1);
        let mut other = gitlab_row("alice", &["octocat"], &[]);
        other.target = "group/sub/other".to_string();
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab("octocat", &other, Some(&scope), &mut discovery);
        assert!(discovery.bucket_gitlab.is_empty());
    }

    #[test]
    fn classify_gitlab_closed_row_is_skipped() {
        let mut row = gitlab_row("alice", &["octocat"], &[]);
        row.status = "merged".to_string();
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab("octocat", &row, None, &mut discovery);
        assert!(discovery.bucket_gitlab.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn classify_gitlab_nested_group_target_reaches_the_leg() {
        // A merge request in a nested GitLab group keeps its full
        // path as the target, and the leg buckets it on the
        // reviewer ask — the multi-segment path is not dropped
        // before classification.
        let row = review_row(
            "gitlab:gitlab.example.com:42!7",
            "alice",
            "group/subgroup/project",
            "opened",
            &["octocat"],
            &[],
            &[],
        );
        let mut discovery = ReviewerDiscovery::default();
        classify_gitlab("octocat", &row, None, &mut discovery);
        assert_eq!(discovery.bucket_gitlab.len(), 1);
        assert_eq!(discovery.bucket_gitlab[0].target, "group/subgroup/project");
    }

    #[test]
    fn discover_leg_over_review_rows_drops_own_items_and_truncates() {
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![
            github_row("alice", &["octocat"], &[], &[]),
            github_row("octocat", &["octocat"], &[], &[]),
            github_row("bob", &["octocat"], &[], &[]),
        ];
        let outcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "github",
            "GitHub",
            None,
            Some("octocat"),
            1,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, row: &ReviewRow, leg_discovery| {
                leg_discovery.bucket_github.push(row.clone());
            },
        );
        // The own row drops before the cap, so the cap covers the
        // two foreign rows and truncates at one shown.
        assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
        assert_eq!(discovery.bucket_github.len(), 1);
        assert_eq!(discovery.bucket_github[0].author, "alice");
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("truncated"))
        );
    }

    #[test]
    fn discover_leg_drops_case_variant_own_items_on_github() {
        // A case-variant own row drops like an exact one: GitHub
        // logins fold case, so "OCTOCAT" is the acting user
        // "octocat", not a foreign row against the cap.
        let mut discovery = ReviewerDiscovery::default();
        let mut own = github_row("OCTOCAT", &["octocat"], &[], &[]);
        own.handle = "github:github.com:geckonia/freshcrab#11".to_string();
        let rows = vec![own, github_row("bob", &["octocat"], &[], &[])];
        let outcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "github",
            "GitHub",
            None,
            Some("octocat"),
            1,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, row: &ReviewRow, leg_discovery| {
                leg_discovery.bucket_github.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Known);
        assert_eq!(discovery.bucket_github.len(), 1);
        assert_eq!(discovery.bucket_github[0].author, "bob");
    }

    #[test]
    fn discover_leg_truncation_warning_names_the_host() {
        // The per-host arms pass the host: a leg truncated at
        // its cap warns with the host it came from, so a
        // multi-host deployment says which leg truncated.
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![
            github_row("alice", &["octocat"], &[], &[]),
            github_row("bob", &["octocat"], &[], &[]),
        ];
        let outcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "github",
            "GitHub",
            Some("ghe.example.com"),
            Some("octocat"),
            1,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, row: &ReviewRow, leg_discovery| {
                leg_discovery.bucket_github.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
        assert!(discovery
            .warnings
            .iter()
            .any(|warning| warning.contains("truncated") && warning.contains("ghe.example.com")));
    }

    #[test]
    fn discover_leg_stops_classifying_after_auth_rejection() {
        let _ = crate::error::take_auth_rejection();
        let rows = vec![
            review_row("obs:1", "alice", "devel:foo/foo", "open", &[], &[], &[]),
            review_row("obs:2", "alice", "devel:bar/bar", "open", &[], &[], &[]),
            review_row("obs:3", "alice", "devel:baz/baz", "open", &[], &[], &[]),
        ];
        let mut discovery = ReviewerDiscovery::default();
        let mut classified = 0usize;
        let leg = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "obs",
            "OBS",
            None,
            Some("bob"),
            0,
            None,
            ForgeKind::Obs,
            &mut discovery,
            &mut |_user, _row, _discovery| {
                classified += 1;
                crate::error::note_auth_rejection("rejected".to_string());
            },
        );
        assert_eq!(classified, 1, "classified past an auth rejection");
        // The break leaves listed rows unseen, so the leg is
        // UNKNOWN, never Known: a Known leg would let a complete
        // poll retire listed unknowns it never observed.
        assert!(
            matches!(&leg, LegOutcome::Unknown(reason) if reason.contains("credentials already rejected")),
            "{leg:?}"
        );
        assert_eq!(discovery.seen_handles.len(), 1);
        assert!(discovery.seen_handles.contains("obs:1"));
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("UNKNOWN"))
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn auth_break_does_not_retire_an_unseen_listed_unknown() {
        // A listed unknown on a row the auth break never reached
        // survives the poll: the leg reads UNKNOWN, so the poll
        // is incomplete and retirement does not run.
        let path = tmp_path("auth-break-retirement");
        let mut store = Queue::open(&path).unwrap();
        let (added, _) = store.merge_unknown_items(
            "default",
            &[UnknownItem {
                handle: "obs:3".to_string(),
                target: "devel:baz/baz".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::new(),
            true,
            "2026-12-20T09:00:00Z",
            &live(),
        );
        assert_eq!(added, 1);
        let _ = crate::error::take_auth_rejection();
        let rows = vec![
            review_row("obs:1", "alice", "devel:foo/foo", "open", &[], &[], &[]),
            review_row("obs:2", "alice", "devel:bar/bar", "open", &[], &[], &[]),
            review_row("obs:3", "alice", "devel:baz/baz", "open", &[], &[], &[]),
        ];
        let mut discovery = ReviewerDiscovery::default();
        discovery.obs_leg = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "obs",
            "OBS",
            None,
            Some("bob"),
            0,
            None,
            ForgeKind::Obs,
            &mut discovery,
            &mut |_user, _row, _discovery| {
                crate::error::note_auth_rejection("rejected".to_string());
            },
        );
        let _ = crate::error::take_auth_rejection();
        assert!(matches!(discovery.obs_leg, LegOutcome::Unknown(_)));
        assert!(!discovery.seen_handles.contains("obs:3"));
        let poll_complete = discovery.obs_leg.is_known()
            && discovery.gitea_leg.is_known()
            && discovery.github_leg.is_known()
            && discovery.gitlab_leg.is_known();
        assert!(!poll_complete);
        let (_, removed) = store.merge_unknown_items(
            "default",
            &discovery.unknown_items,
            &discovery.seen_handles,
            poll_complete,
            "2026-12-20T09:30:00Z",
            &live(),
        );
        assert_eq!(removed, 0);
        assert_eq!(store.unknown_items().len(), 1);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn discover_leg_dedupes_identity_before_the_cap() {
        // A repeated row neither double-buckets nor consumes a
        // cap slot a unique row needs; the repeat still
        // truncates, because the raw list no longer proves
        // complete enumeration.
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![
            review_row(
                "github:github.com:geckonia/freshcrab#12",
                "alice",
                "geckonia/freshcrab",
                "open",
                &["octocat"],
                &[],
                &[],
            ),
            review_row(
                "github:github.com:Geckonia/Freshcrab#12",
                "alice",
                "geckonia/freshcrab",
                "open",
                &["octocat"],
                &[],
                &[],
            ),
            review_row(
                "github:github.com:geckonia/freshcrab#13",
                "bob",
                "geckonia/freshcrab",
                "open",
                &["octocat"],
                &[],
                &[],
            ),
        ];
        let outcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "github",
            "GitHub",
            None,
            Some("octocat"),
            2,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, row: &ReviewRow, leg_discovery| {
                leg_discovery.bucket_github.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Truncated { shown: 2 });
        assert_eq!(discovery.bucket_github.len(), 2);
        assert_eq!(discovery.seen_handles.len(), 2);
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("duplicate"))
        );
    }

    #[test]
    fn discover_leg_duplicate_retained_after_dropped_copy_warns_retained() {
        // The first copy is closed and drops; the repeat is
        // the copy retained. The leg still truncates (the raw
        // list no longer proves complete enumeration), but the
        // warning must not claim the duplicate row was
        // dropped: diagnostics align with the retained rows.
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![
            review_row(
                "github:github.com:geckonia/freshcrab#12",
                "alice",
                "geckonia/freshcrab",
                "closed",
                &["octocat"],
                &[],
                &[],
            ),
            review_row(
                "github:github.com:geckonia/freshcrab#12",
                "alice",
                "geckonia/freshcrab",
                "open",
                &["octocat"],
                &[],
                &[],
            ),
        ];
        let outcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "github",
            "GitHub",
            None,
            Some("octocat"),
            0,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, row: &ReviewRow, leg_discovery| {
                leg_discovery.bucket_github.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
        assert_eq!(discovery.bucket_github.len(), 1);
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("duplicate") && warning.contains("retained")),
            "{:?}",
            discovery.warnings
        );
        assert!(
            !discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("duplicate rows dropped")),
            "{:?}",
            discovery.warnings
        );
    }

    #[test]
    fn discover_leg_drops_wrong_arm_and_closed_rows_before_the_cap() {
        // A row from another arm is malformed for this leg: it
        // drops before the cap and truncates. A closed row drops
        // before the cap without truncating: its closure is the
        // fresh list state, like the GitHub/GitLab classifiers.
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![
            review_row(
                "gitlab:gitlab.example.com:42!7",
                "alice",
                "group/project",
                "opened",
                &["octocat"],
                &[],
                &[],
            ),
            review_row(
                "github:github.com:geckonia/freshcrab#12",
                "alice",
                "geckonia/freshcrab",
                "closed",
                &["octocat"],
                &[],
                &[],
            ),
            review_row(
                "github:github.com:geckonia/freshcrab#13",
                "bob",
                "geckonia/freshcrab",
                "open",
                &["octocat"],
                &[],
                &[],
            ),
        ];
        let outcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(rows),
            "github",
            "GitHub",
            None,
            Some("octocat"),
            1,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, row: &ReviewRow, leg_discovery| {
                leg_discovery.bucket_github.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
        assert_eq!(discovery.bucket_github.len(), 1);
        assert_eq!(discovery.bucket_github[0].author, "bob");
        assert_eq!(discovery.seen_handles.len(), 1);
    }

    #[test]
    fn discover_leg_non_open_summary_truncates_without_consuming_the_cap() {
        // The OBS/Gitea searches ask for open rows only: a
        // non-open summary is a malformed answer, not fresh
        // closure state, so it drops before the cap and
        // truncates the leg — a Known leg would let a complete
        // poll retire unseen unknowns on an enumeration the
        // malformed row disproves. The same row truncates in
        // the registry poll and counts unresolved in the
        // review-queue scan.
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![
            summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Declined),
            summary(PullRequestRef::Obs(2), "bob", PullRequestStatus::Open),
        ];
        let outcome = discover_leg(
            || Ok::<Vec<PullRequestSummary>, String>(rows),
            "obs",
            "OBS",
            None,
            Some("carol"),
            1,
            None,
            ForgeKind::Obs,
            &mut discovery,
            &mut |_user, row: &PullRequestSummary, leg_discovery| {
                leg_discovery.bucket_b.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Truncated { shown: 1 });
        assert_eq!(discovery.bucket_b.len(), 1);
        assert_eq!(discovery.bucket_b[0].reference, PullRequestRef::Obs(2));
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("malformed"))
        );
        // The Gitea leg reads the same way.
        let mut discovery = ReviewerDiscovery::default();
        let rows = vec![summary(
            PullRequestRef::Gitea {
                owner: "alice".to_string(),
                repo: "foo".to_string(),
                number: 1,
            },
            "alice",
            PullRequestStatus::Closed,
        )];
        let outcome = discover_leg(
            || Ok::<Vec<PullRequestSummary>, String>(rows),
            "gitea",
            "Gitea",
            None,
            Some("carol"),
            0,
            None,
            ForgeKind::Gitea,
            &mut discovery,
            &mut |_user, row: &PullRequestSummary, leg_discovery| {
                leg_discovery.bucket_c.push(row.clone());
            },
        );
        assert_eq!(outcome, LegOutcome::Truncated { shown: 0 });
        assert!(discovery.bucket_c.is_empty());
    }

    #[test]
    fn classify_obs_closed_detail_does_not_bucket() {
        // The summary listed open; the fresh detail is declined
        // with a pending ask of the user. The detail state wins:
        // no bucket, no unknown.
        let mut detail = pull_request(
            PullRequestRef::Obs(1),
            "alice",
            vec![opinion("user carol", None, None)],
            None,
        );
        detail.status = PullRequestStatus::Declined;
        let source = FakeSource::new(vec![])
            .with_search(
                PullRequestBackend::Obs,
                Ok(vec![summary(
                    PullRequestRef::Obs(1),
                    "alice",
                    PullRequestStatus::Open,
                )]),
            )
            .with_search(PullRequestBackend::Gitea, Ok(vec![]))
            .with_show("obs:1", Ok(detail));
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        assert!(discovery.bucket_a.is_empty());
        assert!(discovery.bucket_b.is_empty());
        assert!(discovery.unknown_items.is_empty());
        assert!(discovery.seen_handles.contains("obs:1"));
    }

    #[test]
    fn classify_gitea_closed_detail_does_not_bucket() {
        let reference = PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number: 1,
        };
        let mut detail = pull_request(
            reference.clone(),
            "alice",
            vec![opinion("carol", None, None)],
            None,
        );
        detail.status = PullRequestStatus::Closed;
        let source = FakeSource::new(vec![])
            .with_search(PullRequestBackend::Obs, Ok(vec![]))
            .with_search(
                PullRequestBackend::Gitea,
                Ok(vec![summary(reference, "alice", PullRequestStatus::Open)]),
            )
            .with_show("gitea:alice/foo#1", Ok(detail));
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        assert!(discovery.bucket_c.is_empty());
        assert!(discovery.unknown_items.is_empty());
    }

    #[test]
    fn classify_obs_mismatched_detail_reference_is_unknown() {
        // The detail read answered a different request: its asks
        // prove nothing about the listed row, so the row reads
        // UNKNOWN instead of bucketing on the wrong item.
        let detail = pull_request(
            PullRequestRef::Obs(99),
            "alice",
            vec![opinion("user carol", None, None)],
            None,
        );
        let source = FakeSource::new(vec![])
            .with_search(
                PullRequestBackend::Obs,
                Ok(vec![summary(
                    PullRequestRef::Obs(1),
                    "alice",
                    PullRequestStatus::Open,
                )]),
            )
            .with_search(PullRequestBackend::Gitea, Ok(vec![]))
            .with_show("obs:1", Ok(detail));
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        assert!(discovery.bucket_a.is_empty());
        assert!(discovery.bucket_b.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "obs:1");
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("detail reference mismatch"),
            "{}",
            discovery.unknown_items[0].reason
        );
        assert!(!discovery.unknown_items[0].is_stable());
    }

    #[test]
    fn classify_gitea_mismatched_detail_reference_is_unknown() {
        let reference = PullRequestRef::Gitea {
            owner: "alice".to_string(),
            repo: "foo".to_string(),
            number: 1,
        };
        let detail = pull_request(
            PullRequestRef::Gitea {
                owner: "alice".to_string(),
                repo: "foo".to_string(),
                number: 99,
            },
            "alice",
            vec![opinion("carol", None, None)],
            None,
        );
        let source = FakeSource::new(vec![])
            .with_search(PullRequestBackend::Obs, Ok(vec![]))
            .with_search(
                PullRequestBackend::Gitea,
                Ok(vec![summary(reference, "alice", PullRequestStatus::Open)]),
            )
            .with_show("gitea:alice/foo#1", Ok(detail));
        let mut lookups = 0usize;
        let discovery = reviewer_discovery_split(
            &source,
            &source,
            &source,
            Some("carol"),
            Some("carol"),
            0,
            10,
            &mut lookups,
            None,
        );
        assert!(discovery.bucket_c.is_empty());
        assert_eq!(discovery.unknown_items.len(), 1);
        assert_eq!(discovery.unknown_items[0].handle, "gitea:alice/foo#1");
        assert!(
            discovery.unknown_items[0]
                .reason
                .contains("detail reference mismatch")
        );
    }

    #[test]
    fn discover_leg_listing_failure_is_unknown() {
        let mut discovery = ReviewerDiscovery::default();
        discovery.gitlab_leg = discover_leg(
            || Err::<Vec<ReviewRow>, String>("poll failed".to_string()),
            "gitlab",
            "GitLab",
            None,
            Some("octocat"),
            0,
            None,
            ForgeKind::GitLab,
            &mut discovery,
            &mut |_user, _row: &ReviewRow, _leg_discovery| {},
        );
        assert_eq!(
            discovery.gitlab_leg,
            LegOutcome::Unknown("poll failed".to_string())
        );
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("poll failed"))
        );
        assert!(!discovery.is_complete());
    }

    #[test]
    fn discover_leg_without_identity_is_unknown() {
        let mut discovery = ReviewerDiscovery::default();
        let outcome: LegOutcome = discover_leg(
            || Ok::<Vec<ReviewRow>, String>(vec![github_row("alice", &["octocat"], &[], &[])]),
            "github",
            "GitHub",
            None,
            None,
            0,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, _row, _leg_discovery| {},
        );
        assert!(matches!(outcome, LegOutcome::Unknown(_)));
        assert!(discovery.bucket_github.is_empty());
    }

    #[test]
    fn discover_leg_listing_failure_beats_missing_identity() {
        // The listing runs before the identity check: a poll
        // failure surfaces with its own reason instead of hiding
        // behind the no-identity UNKNOWN.
        let mut discovery = ReviewerDiscovery::default();
        let outcome: LegOutcome = discover_leg(
            || Err::<Vec<ReviewRow>, String>("poll failed".to_string()),
            "github",
            "GitHub",
            None,
            None,
            0,
            None,
            ForgeKind::GitHub,
            &mut discovery,
            &mut |_user, _row, _leg_discovery| {},
        );
        assert_eq!(outcome, LegOutcome::Unknown("poll failed".to_string()));
        assert!(
            discovery
                .warnings
                .iter()
                .any(|warning| warning.contains("poll failed"))
        );
    }

    #[test]
    fn unknown_reason_stability_splits_stable_from_transient() {
        // Stable: a property of the item's own data — an
        // unparsable target, an unprovable maintainer grant, an
        // ask shape the daemon cannot evaluate, a team ask that
        // carries no verifiable identity. Transient: a read that
        // may succeed next run. An unrecognized reason defaults
        // to transient: it fails closed until classified here.
        for reason in [
            "target repository is not project/package",
            "unprovable maintainer grant for scarabeusiv: the entry collides with a group id and carries neither whois email nor realname",
            "unrecognized review target part: \"group foo\"",
            "team review @123 carries no team id: membership cannot be verified",
            "team review foo-team carries no resolvable org: membership cannot be verified",
            "team review carries no team slug: membership cannot be verified",
        ] {
            assert!(
                UnknownItem::reason_is_stable(reason),
                "{reason} must read stable"
            );
        }
        for reason in [
            "detail budget reached",
            "detail fetch failed: boom",
            "group list read failed: boom",
            "maintainer read failed: boom",
            "project maintainer read failed: boom",
            "team membership read failed: boom",
            "something new",
        ] {
            assert!(
                !UnknownItem::reason_is_stable(reason),
                "{reason} must read transient"
            );
        }
    }

    #[test]
    fn four_leg_completion_covers_every_leg() {
        let discovery = ReviewerDiscovery::default();
        assert!(discovery.is_complete());
        assert!(discovery.check_complete().is_ok());
        assert_eq!(discovery.total(), 0);
        // One unknown leg fails closed, whichever leg it is.
        for set_unknown in [
            |discovery: &mut ReviewerDiscovery| {
                discovery.obs_leg = LegOutcome::Unknown("obs down".to_string());
            },
            |discovery: &mut ReviewerDiscovery| {
                discovery.gitea_leg = LegOutcome::Unknown("gitea down".to_string());
            },
            |discovery: &mut ReviewerDiscovery| {
                discovery.github_leg = LegOutcome::Unknown("github down".to_string());
            },
            |discovery: &mut ReviewerDiscovery| {
                discovery.gitlab_leg = LegOutcome::Unknown("gitlab down".to_string());
            },
        ] {
            let mut discovery = ReviewerDiscovery::default();
            set_unknown(&mut discovery);
            assert!(!discovery.is_complete());
            assert!(discovery.check_complete().is_err());
        }
        // A truncated leg fails closed too.
        let discovery = ReviewerDiscovery {
            gitlab_leg: LegOutcome::Truncated { shown: 2 },
            ..ReviewerDiscovery::default()
        };
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        // Unreadable items fail closed even with known legs.
        let mut discovery = ReviewerDiscovery::default();
        discovery.unknown_items.push(UnknownItem {
            handle: "github:github.com:geckonia/freshcrab#12".to_string(),
            target: "geckonia/freshcrab".to_string(),
            reason: "detail budget reached".to_string(),
        });
        assert!(!discovery.is_complete());
        assert!(discovery.check_complete().is_err());
        // All four legs known, buckets filled: complete, and the
        // total sums all five buckets.
        let mut discovery = ReviewerDiscovery::default();
        discovery.bucket_a.push(summary(
            PullRequestRef::Obs(1),
            "alice",
            PullRequestStatus::Open,
        ));
        discovery
            .bucket_github
            .push(github_row("alice", &["octocat"], &[], &[]));
        discovery
            .bucket_gitlab
            .push(gitlab_row("alice", &["octocat"], &[]));
        assert!(discovery.is_complete());
        assert!(discovery.check_complete().is_ok());
        assert_eq!(discovery.total(), 3);
    }

    // -- Updater discovery -------------------------------------------

    #[test]
    fn updater_complete_and_coverage_states() {
        let repology = FakeProbe {
            name: "repology",
            read: SourceRead::Ok,
        };
        let anitya = FakeProbe {
            name: "anitya",
            read: SourceRead::NotFound,
        };
        let discovery =
            UpdaterDiscovery::evaluate(&["foo".to_string()], &[&repology, &anitya], &[]).unwrap();
        assert_eq!(discovery.verdict, CoverageVerdict::Complete);
        assert!(discovery.warnings.is_empty());
        assert_eq!(
            discovery.source_states(),
            vec![
                ("repology".to_string(), SourceState::Ok),
                ("anitya".to_string(), SourceState::Ok),
            ]
        );
        // A 404 is a fact, not a loss: the item state is Ok.
        assert_eq!(
            discovery.source_state_updates(),
            vec![
                SourceStateUpdate {
                    package: "foo".to_string(),
                    source: "repology".to_string(),
                    state: SourceState::Ok,
                },
                SourceStateUpdate {
                    package: "foo".to_string(),
                    source: "anitya".to_string(),
                    state: SourceState::Ok,
                },
            ]
        );
    }

    #[test]
    fn updater_lost_source_degrades_with_warning_and_partial_verdict() {
        let repology = FakeProbe {
            name: "repology",
            read: SourceRead::Ok,
        };
        let anitya = FakeProbe {
            name: "anitya",
            read: SourceRead::Lost("connection refused".to_string()),
        };
        let discovery = UpdaterDiscovery::evaluate(
            &["foo".to_string(), "bar".to_string()],
            &[&repology, &anitya],
            &[],
        )
        .unwrap();
        assert_eq!(
            discovery.verdict,
            CoverageVerdict::Partial {
                lost: vec!["anitya".to_string()],
                undetermined: vec![],
            }
        );
        // One WARNING per lost source, deduped across packages.
        assert_eq!(discovery.warnings.len(), 1);
        assert!(discovery.warnings[0].contains("anitya"));
        assert_eq!(
            discovery.source_states(),
            vec![
                ("repology".to_string(), SourceState::Ok),
                ("anitya".to_string(), SourceState::Lost),
            ]
        );
        let foo = discovery
            .packages
            .iter()
            .find(|p| p.package == "foo")
            .unwrap();
        assert_eq!(foo.lost, vec!["anitya".to_string()]);
    }

    #[test]
    fn updater_partially_lost_source_is_degraded() {
        // Repology answers foo but loses bar: run-level Degraded.
        struct SplitProbe;
        impl SourceProbe for SplitProbe {
            fn source_name(&self) -> &'static str {
                "repology"
            }
            fn probe(&self, package: &str) -> SourceRead {
                if package == "foo" {
                    SourceRead::Ok
                } else {
                    SourceRead::Lost("timeout".to_string())
                }
            }
        }
        let probe = SplitProbe;
        let discovery =
            UpdaterDiscovery::evaluate(&["foo".to_string(), "bar".to_string()], &[&probe], &[])
                .unwrap();
        assert_eq!(
            discovery.source_states(),
            vec![("repology".to_string(), SourceState::Degraded)]
        );
        assert!(matches!(discovery.verdict, CoverageVerdict::Partial { .. }));
    }

    #[test]
    fn updater_no_source_determines_a_package() {
        let repology = FakeProbe {
            name: "repology",
            read: SourceRead::NotFound,
        };
        let anitya = FakeProbe {
            name: "anitya",
            read: SourceRead::Lost("down".to_string()),
        };
        let discovery =
            UpdaterDiscovery::evaluate(&["ghost".to_string()], &[&repology, &anitya], &[]).unwrap();
        assert_eq!(
            discovery.verdict,
            CoverageVerdict::Partial {
                lost: vec!["anitya".to_string()],
                undetermined: vec!["ghost".to_string()],
            }
        );
    }

    #[test]
    fn updater_empty_package_list_is_wrong_input() {
        let repology = FakeProbe {
            name: "repology",
            read: SourceRead::Ok,
        };
        assert!(UpdaterDiscovery::evaluate(&[], &[&repology], &[]).is_err());
    }

    #[test]
    fn updater_empty_probe_list_is_wrong_input() {
        // No probes means no source can determine any package: a
        // sweep with nothing to probe is wrong input, like a sweep
        // with no packages — not a Partial verdict over an empty
        // source list.
        assert!(UpdaterDiscovery::evaluate(&["foo".to_string()], &[], &[]).is_err());
    }

    #[test]
    fn updater_deliberate_skips_named_on_the_verdict() {
        let repology = FakeProbe {
            name: "repology",
            read: SourceRead::Ok,
        };
        let discovery = UpdaterDiscovery::evaluate(
            &["foo".to_string()],
            &[&repology],
            &["distrowatch".to_string()],
        )
        .unwrap();
        assert_eq!(
            discovery.verdict,
            CoverageVerdict::CompleteExceptDeliberate(vec!["distrowatch".to_string()])
        );
    }

    // -- Delta watch -------------------------------------------------

    fn refset(pairs: &[(&str, &str)]) -> RefSet {
        RefSet {
            items: pairs
                .iter()
                .map(|(handle, state)| (handle.to_string(), state.to_string()))
                .collect(),
        }
    }

    #[test]
    fn delta_nochange_stays_silent() {
        let stored = refset(&[("obs:1", "new"), ("obs:2", "review")]);
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: stored.clone(),
            current_outgoing: LegRead::Complete(stored),
            stored_incoming: refset(&[]),
            current_incoming: Some(refset(&[])),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert!(!outcome.changed);
        assert!(outcome.lines.is_empty());
    }

    #[test]
    fn delta_new_state_change_and_resolve() {
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[("obs:1", "new"), ("obs:2", "new")]),
            current_outgoing: LegRead::Complete(refset(&[("obs:1", "review"), ("obs:3", "new")])),
            stored_incoming: refset(&[("obs:10", "new")]),
            current_incoming: Some(refset(&[("obs:11", "new")])),
            stored_prs: refset(&[("gitea:a/b#1", "open")]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert!(outcome.changed);
        assert!(outcome.lines.contains(&DeltaLine::SrStateChange {
            id: "obs:1".to_string(),
            from: "new".to_string(),
            to: "review".to_string(),
        }));
        assert!(outcome.lines.contains(&DeltaLine::NewSr {
            id: "obs:3".to_string()
        }));
        assert!(outcome.lines.contains(&DeltaLine::ResolveSr {
            id: "obs:2".to_string()
        }));
        assert!(outcome.lines.contains(&DeltaLine::NewIncomingSr {
            id: "obs:11".to_string()
        }));
        assert!(outcome.lines.contains(&DeltaLine::ResolveIncomingSr {
            id: "obs:10".to_string()
        }));
        assert!(outcome.lines.contains(&DeltaLine::ResolvePr {
            reference: "gitea:a/b#1".to_string()
        }));
    }

    #[test]
    fn delta_obs_leg_failure_hard_fails() {
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[("obs:1", "new")]),
            current_outgoing: LegRead::Failed,
            ..DeltaInput::default()
        });
        assert!(outcome.is_err());
    }

    #[test]
    fn delta_leg_failure_never_fabricates_resolve() {
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[("obs:1", "new")]),
            current_outgoing: LegRead::Complete(refset(&[("obs:1", "new")])),
            stored_incoming: refset(&[("obs:10", "new")]),
            current_incoming: None,
            stored_prs: refset(&[("gitea:a/b#1", "open")]),
            current_prs: None,
            ..DeltaInput::default()
        })
        .unwrap();
        assert!(!outcome.changed);
        assert!(outcome.lines.is_empty());
        assert_eq!(outcome.skipped_legs, vec!["incoming", "gitea"]);
        assert!(outcome.warnings.iter().any(|w| w.contains("incoming")));
    }

    #[test]
    fn delta_full_page_skips_the_leg() {
        let mut current = BTreeMap::new();
        for id in 1..=250 {
            current.insert(format!("obs:{id}"), "new".to_string());
        }
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[]),
            current_outgoing: LegRead::Complete(refset(&[])),
            stored_incoming: refset(&[]),
            current_incoming: Some(RefSet { items: current }),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert!(outcome.skipped_legs.iter().any(|i| i == "incoming"));
        assert!(!outcome.lines.iter().any(|line| matches!(
            line,
            DeltaLine::NewIncomingSr { .. } | DeltaLine::ResolveIncomingSr { .. }
        )));
    }

    #[test]
    fn delta_maintenance_aggregates() {
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[]),
            current_outgoing: LegRead::Complete(refset(&[])),
            stored_incoming: refset(&[("maintenance_incident:1", "new")]),
            current_incoming: Some(refset(&[
                ("maintenance_incident:1", "new"),
                ("maintenance_incident:2", "new"),
            ])),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert_eq!(
            outcome.lines,
            vec![DeltaLine::MaintenanceAggregate { new: 1, closed: 0 }]
        );
    }

    #[test]
    fn delta_complete_empty_obs_read_drains_the_baseline() {
        // A complete empty read is a true drain: the stored SRs
        // resolve instead of erroring.
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[("obs:1", "new"), ("obs:2", "review")]),
            current_outgoing: LegRead::Complete(refset(&[])),
            stored_incoming: refset(&[]),
            current_incoming: Some(refset(&[])),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert!(outcome.changed);
        assert!(outcome.lines.contains(&DeltaLine::ResolveSr {
            id: "obs:1".to_string()
        }));
        assert!(outcome.lines.contains(&DeltaLine::ResolveSr {
            id: "obs:2".to_string()
        }));
    }

    #[test]
    fn delta_truncated_obs_read_with_stored_outgoing_is_an_error() {
        // A truncated read is not proof nothing is active: with a
        // stored outgoing SR the resolve loop would fabricate a
        // RESOLVE for it, so the leg hard-fails instead.
        let error = diff_delta(DeltaInput {
            stored_outgoing: refset(&[("obs:1", "new")]),
            current_outgoing: LegRead::Truncated,
            stored_incoming: refset(&[]),
            current_incoming: Some(refset(&[])),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap_err();
        assert!(error.0.contains("truncated"));
    }

    #[test]
    fn delta_maintenance_turnover_at_equal_counts() {
        // Equal counts with different requests still turned over:
        // the aggregate counts come from the handle sets, not the
        // sizes, so a full turnover is not silent.
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[]),
            current_outgoing: LegRead::Complete(refset(&[])),
            stored_incoming: refset(&[
                ("maintenance_incident:1", "new"),
                ("maintenance_incident:2", "new"),
            ]),
            current_incoming: Some(refset(&[
                ("maintenance_incident:3", "new"),
                ("maintenance_incident:4", "new"),
            ])),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert_eq!(
            outcome.lines,
            vec![DeltaLine::MaintenanceAggregate { new: 2, closed: 2 }]
        );
    }

    #[test]
    fn delta_empty_obs_read_with_empty_baseline_is_fine() {
        // Nothing stored, nothing current: no RESOLVE is possible,
        // so the empty read is not an error.
        let outcome = diff_delta(DeltaInput {
            stored_outgoing: refset(&[]),
            current_outgoing: LegRead::Complete(refset(&[])),
            stored_incoming: refset(&[]),
            current_incoming: Some(refset(&[])),
            stored_prs: refset(&[]),
            current_prs: Some(refset(&[])),
            ..DeltaInput::default()
        })
        .unwrap();
        assert!(!outcome.changed);
        assert!(outcome.lines.is_empty());
    }

    // -- Status view -------------------------------------------------

    #[test]
    fn status_declines_first_and_cap_disclosed() {
        let mut summaries = Vec::new();
        for id in 1..=45 {
            summaries.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Open,
            ));
        }
        summaries.push(summary(
            PullRequestRef::Obs(100),
            "alice",
            PullRequestStatus::Declined,
        ));
        let source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let view = status_view(&source, &heads, summaries, StatusOpts::default());
        assert_eq!(view.total, 46);
        assert_eq!(view.shown, 40);
        assert!(view.truncated);
        assert!(view.warnings.iter().any(|w| w.contains("40 of 46 shown")));
        assert_eq!(view.rows[0].status, PullRequestStatus::Declined);
    }

    #[test]
    fn status_declines_capped_so_open_rows_survive() {
        // 30 declines plus 30 open rows at the default limit of
        // 40: declines are capped at half the limit, so open rows
        // always get at least half the view.
        let mut summaries = Vec::new();
        for id in 1..=30 {
            summaries.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Declined,
            ));
        }
        for id in 31..=60 {
            summaries.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Open,
            ));
        }
        let source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let view = status_view(&source, &heads, summaries, StatusOpts::default());
        assert_eq!(view.total, 60);
        assert_eq!(view.shown, 40);
        assert!(view.truncated);
        assert_eq!(
            view.rows.iter().filter(|r| is_decline(r.status)).count(),
            20
        );
        assert!(
            view.rows
                .iter()
                .any(|r| r.status == PullRequestStatus::Open)
        );
    }

    #[test]
    fn status_declines_backfill_when_open_rows_are_short() {
        // 35 declines + 10 open at the default limit of 40: the
        // decline cap takes 20, the open rows take 10, and the 10
        // leftover slots backfill from the capped-out declines
        // instead of leaving the view at 30.
        let mut summaries = Vec::new();
        for id in 1..=35 {
            summaries.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Declined,
            ));
        }
        for id in 36..=45 {
            summaries.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Open,
            ));
        }
        let source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let view = status_view(&source, &heads, summaries, StatusOpts::default());
        assert_eq!(view.total, 45);
        assert_eq!(view.shown, 40);
        assert!(view.truncated);
        assert_eq!(
            view.rows.iter().filter(|r| is_decline(r.status)).count(),
            30
        );
        assert_eq!(
            view.rows
                .iter()
                .filter(|r| r.status == PullRequestStatus::Open)
                .count(),
            10
        );
    }

    #[test]
    fn status_limit_one_still_shows_a_decline() {
        // A limit of 1 yields decline_cap 0 without the clamp, so
        // a declines-only view reads empty.
        let summaries = vec![summary(
            PullRequestRef::Obs(1),
            "alice",
            PullRequestStatus::Declined,
        )];
        let source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let view = status_view(
            &source,
            &heads,
            summaries,
            StatusOpts {
                row_limit: Some(1),
                ..StatusOpts::default()
            },
        );
        assert_eq!(view.shown, 1);
        assert_eq!(view.rows[0].status, PullRequestStatus::Declined);
    }

    #[test]
    fn status_closed_rows_sort_first_and_survive_the_cap() {
        // A Gitea closed-not-merged row is decline-like: it sorts
        // first and survives the row cap like an OBS decline.
        let mut summaries = Vec::new();
        for id in 1..=45 {
            summaries.push(summary(
                PullRequestRef::Obs(id),
                "alice",
                PullRequestStatus::Open,
            ));
        }
        summaries.push(summary(
            PullRequestRef::Obs(100),
            "alice",
            PullRequestStatus::Closed,
        ));
        let source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let view = status_view(&source, &heads, summaries, StatusOpts::default());
        assert_eq!(view.total, 46);
        assert_eq!(view.shown, 40);
        assert!(view.truncated);
        assert_eq!(view.rows[0].status, PullRequestStatus::Closed);
    }

    #[test]
    fn status_default_budget_covers_five_rows() {
        // Five rows at three lookups each need 15 detail lookups:
        // the default budget (100) covers them all, so every row
        // gets its STALE check. A hardcoded budget of 10 would
        // leave the last rows unchecked.
        let mut source = FakeSource::new(vec![]);
        let mut heads = FakeHeads::new();
        heads.current.insert(
            "home:alice/foo".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        heads.files.insert(
            "home:alice/foo@3".to_string(),
            [("foo.spec".to_string(), Some("md5-old".to_string()))]
                .into_iter()
                .collect(),
        );
        heads.files.insert(
            "home:alice/foo@current".to_string(),
            [("foo.spec".to_string(), Some("md5-new".to_string()))]
                .into_iter()
                .collect(),
        );
        let make_summaries = || {
            (1..=5)
                .map(|id| summary(PullRequestRef::Obs(id), "alice", PullRequestStatus::Open))
                .collect::<Vec<_>>()
        };
        for id in 1..=5 {
            let reference = PullRequestRef::Obs(id);
            let pr = pull_request(reference, "alice", vec![], Some("3"));
            source = source.with_show(&format!("obs:{id}"), Ok(pr));
        }
        let view = status_view(&source, &heads, make_summaries(), StatusOpts::default());
        assert_eq!(view.rows.len(), 5);
        assert!(
            view.rows
                .iter()
                .all(|row| matches!(row.stale, StaleState::Stale { .. }))
        );
        let capped = status_view(
            &source,
            &heads,
            make_summaries(),
            StatusOpts {
                max_detail_lookups: 10,
                ..StatusOpts::default()
            },
        );
        assert!(
            !capped
                .rows
                .iter()
                .all(|row| matches!(row.stale, StaleState::Stale { .. }))
        );
    }

    #[test]
    fn status_stale_detection_with_file_comparison() {
        let mut source = FakeSource::new(vec![]);
        let mut heads = FakeHeads::new();
        let reference = PullRequestRef::Obs(5);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
        source = source.with_show("obs:5", Ok(pr));
        heads.current.insert(
            "home:alice/foo".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        // Files differ between the pinned rev and current.
        heads.files.insert(
            "home:alice/foo@3".to_string(),
            [("foo.spec".to_string(), Some("md5-old".to_string()))]
                .into_iter()
                .collect(),
        );
        heads.files.insert(
            "home:alice/foo@current".to_string(),
            [("foo.spec".to_string(), Some("md5-new".to_string()))]
                .into_iter()
                .collect(),
        );
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts::default(),
        );
        assert_eq!(view.rows.len(), 1);
        assert!(matches!(view.rows[0].stale, StaleState::Stale { .. }));
        assert!(view.rows[0].note.contains("refile"));
    }

    #[test]
    fn status_detail_failure_is_a_failure_not_a_warning() {
        // A STALE check that cannot run makes the view partial:
        // it lands in `failures` (the verdict degrades), while
        // the row-cap cut stays a warning. An error text that
        // happens to contain "row limit" is still a failure.
        let mut source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let reference = PullRequestRef::Obs(7);
        source = source.with_show(
            "obs:7",
            Err(geectl_error("row limit exceeded on detail read")),
        );
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts::default(),
        );
        assert_eq!(view.failures.len(), 1, "view was: {view:?}");
        assert!(
            view.failures[0].contains("detail fetch failed"),
            "view was: {view:?}"
        );
        assert!(view.warnings.is_empty(), "view was: {view:?}");
        // Truncation alone: warning, no failure.
        let capped = status_view(
            &FakeSource::new(vec![]),
            &heads,
            vec![
                summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Declined),
                summary(PullRequestRef::Obs(2), "alice", PullRequestStatus::Declined),
            ],
            StatusOpts {
                row_limit: Some(1),
                ..StatusOpts::default()
            },
        );
        assert!(capped.truncated);
        assert!(!capped.warnings.is_empty(), "view was: {capped:?}");
        assert!(capped.failures.is_empty(), "view was: {capped:?}");
    }

    #[test]
    fn status_declines_do_not_burn_the_detail_budget() {
        // A decline plus one stale open row with a budget of 3
        // lookups: the decline reads NotChecked without spending
        // a lookup, so the open row still gets its STALE check.
        // Without the skip, the decline would burn the budget
        // and the open row would read "detail budget reached".
        let mut source = FakeSource::new(vec![]);
        let mut heads = FakeHeads::new();
        heads.current.insert(
            "home:alice/foo".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        heads.files.insert(
            "home:alice/foo@3".to_string(),
            [("foo.spec".to_string(), Some("md5-old".to_string()))]
                .into_iter()
                .collect(),
        );
        heads.files.insert(
            "home:alice/foo@current".to_string(),
            [("foo.spec".to_string(), Some("md5-new".to_string()))]
                .into_iter()
                .collect(),
        );
        let reference = PullRequestRef::Obs(2);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
        source = source.with_show("obs:2", Ok(pr));
        let summaries = vec![
            summary(PullRequestRef::Obs(1), "alice", PullRequestStatus::Declined),
            summary(reference, "alice", PullRequestStatus::Open),
        ];
        let view = status_view(
            &source,
            &heads,
            summaries,
            StatusOpts {
                max_detail_lookups: 3,
                ..StatusOpts::default()
            },
        );
        assert_eq!(view.rows.len(), 2);
        // Declines sort first.
        assert_eq!(view.rows[0].status, PullRequestStatus::Declined);
        assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
        assert!(matches!(view.rows[1].stale, StaleState::Stale { .. }));
    }

    #[test]
    fn status_stale_never_runs_on_rows_the_cap_hides() {
        // 45 open rows at the default limit of 40: the cap hides
        // the last 5 in server order. STALE is detail work, so it
        // runs only for the 40 shown rows — the hidden rows are
        // never fetched, even though their details exist.
        // Running the check for every summary before the cap
        // would burn the budget on rows the view never shows.
        let mut source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let mut summaries = Vec::new();
        for id in 1..=45 {
            let reference = PullRequestRef::Obs(id);
            let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
            source = source.with_show(&format!("obs:{id}"), Ok(pr));
            summaries.push(summary(reference, "alice", PullRequestStatus::Open));
        }
        let view = status_view(&source, &heads, summaries, StatusOpts::default());
        assert_eq!(view.total, 45);
        assert_eq!(view.shown, 40);
        assert!(view.truncated);
        let shown = source.shown();
        assert_eq!(shown.len(), 40);
        for id in 41..=45 {
            assert!(
                !shown.contains(&format!("obs:{id}")),
                "hidden row obs:{id} was fetched"
            );
        }
    }

    #[test]
    fn status_stale_check_fetches_the_current_listing_once() {
        // The current listing serves both the revision guard and
        // the file comparison: one detail fetch (the PR), one
        // current listing, one pinned listing — three lookups, not
        // four. A budget of three completes the check.
        let mut source = FakeSource::new(vec![]);
        let mut heads = FakeHeads::new();
        let reference = PullRequestRef::Obs(5);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
        source = source.with_show("obs:5", Ok(pr));
        heads.current.insert(
            "home:alice/foo".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        heads.files.insert(
            "home:alice/foo@3".to_string(),
            [("foo.spec".to_string(), Some("md5-old".to_string()))]
                .into_iter()
                .collect(),
        );
        heads.files.insert(
            "home:alice/foo@current".to_string(),
            [("foo.spec".to_string(), Some("md5-new".to_string()))]
                .into_iter()
                .collect(),
        );
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts {
                row_limit: Some(40),
                max_detail_lookups: 3,
                detail_deadline: std::time::Instant::now()
                    + std::time::Duration::from_secs(STATUS_DETAIL_DEADLINE_SECS),
            },
        );
        assert_eq!(view.rows.len(), 1);
        assert!(matches!(view.rows[0].stale, StaleState::Stale { .. }));
    }

    #[test]
    fn status_same_files_are_fresh_with_numeric_pin() {
        // The pinned revision is numeric in the common case while the
        // current read is the expanded srcmd5: the two are never
        // string-compared, so Fresh here comes from the file
        // comparison alone — identical files, no content change.
        let mut source = FakeSource::new(vec![]);
        let mut heads = FakeHeads::new();
        let reference = PullRequestRef::Obs(6);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
        source = source.with_show("obs:6", Ok(pr));
        heads.current.insert(
            "home:alice/foo".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        heads.files.insert(
            "home:alice/foo@3".to_string(),
            [("foo.spec".to_string(), Some("md5-same".to_string()))]
                .into_iter()
                .collect(),
        );
        heads.files.insert(
            "home:alice/foo@current".to_string(),
            [("foo.spec".to_string(), Some("md5-same".to_string()))]
                .into_iter()
                .collect(),
        );
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts::default(),
        );
        assert_eq!(view.rows[0].stale, StaleState::Fresh);
    }

    #[test]
    fn status_md5_less_file_participates_in_the_comparison() {
        // A file added without an md5 is present, not invisible: the
        // comparison sees it and the source reads STALE.
        let mut source = FakeSource::new(vec![]);
        let mut heads = FakeHeads::new();
        let reference = PullRequestRef::Obs(10);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("3"));
        source = source.with_show("obs:10", Ok(pr));
        heads.current.insert(
            "home:alice/foo".to_string(),
            "0123456789abcdef0123456789abcdef".to_string(),
        );
        heads.files.insert(
            "home:alice/foo@3".to_string(),
            [("foo.spec".to_string(), Some("md5-old".to_string()))]
                .into_iter()
                .collect(),
        );
        heads.files.insert(
            "home:alice/foo@current".to_string(),
            [
                ("foo.spec".to_string(), Some("md5-old".to_string())),
                ("newfile".to_string(), None),
            ]
            .into_iter()
            .collect(),
        );
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts::default(),
        );
        assert!(matches!(view.rows[0].stale, StaleState::Stale { .. }));
    }

    #[test]
    fn status_no_pinned_revision_not_checked() {
        let mut source = FakeSource::new(vec![]);
        let reference = PullRequestRef::Obs(7);
        let pr = pull_request(reference.clone(), "alice", vec![], None);
        source = source.with_show("obs:7", Ok(pr));
        let heads = FakeHeads::new();
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts::default(),
        );
        assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
    }

    #[test]
    fn status_multi_action_not_checked() {
        let mut source = FakeSource::new(vec![]);
        let reference = PullRequestRef::Obs(8);
        let mut item = summary(reference.clone(), "alice", PullRequestStatus::Open);
        item.action_count = 2;
        let pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
        source = source.with_show("obs:8", Ok(pr));
        let heads = FakeHeads::new();
        let view = status_view(&source, &heads, vec![item], StatusOpts::default());
        assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
    }

    #[test]
    fn status_detail_action_count_is_rechecked() {
        // The summary's count gated the fetch; the detail's count
        // decides: a request that grew a second action between the
        // list and the fetch is not checked either.
        let mut source = FakeSource::new(vec![]);
        let reference = PullRequestRef::Obs(14);
        let mut pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
        pr.action_count = 2;
        source = source.with_show("obs:14", Ok(pr));
        let heads = FakeHeads::new();
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts::default(),
        );
        assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
    }

    #[test]
    fn status_detail_budget_reached() {
        let mut source = FakeSource::new(vec![]);
        let reference = PullRequestRef::Obs(9);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
        source = source.with_show("obs:9", Ok(pr));
        let heads = FakeHeads::new();
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts {
                row_limit: Some(40),
                max_detail_lookups: 0,
                detail_deadline: std::time::Instant::now()
                    + std::time::Duration::from_secs(STATUS_DETAIL_DEADLINE_SECS),
            },
        );
        assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
        assert!(view.rows[0].note.contains("detail budget reached"));
    }

    #[test]
    fn status_detail_deadline_reached() {
        let mut source = FakeSource::new(vec![]);
        let reference = PullRequestRef::Obs(9);
        let pr = pull_request(reference.clone(), "alice", vec![], Some("aaa"));
        source = source.with_show("obs:9", Ok(pr));
        let heads = FakeHeads::new();
        let view = status_view(
            &source,
            &heads,
            vec![summary(reference, "alice", PullRequestStatus::Open)],
            StatusOpts {
                row_limit: Some(40),
                max_detail_lookups: 100,
                detail_deadline: std::time::Instant::now(),
            },
        );
        assert!(matches!(view.rows[0].stale, StaleState::NotChecked { .. }));
        assert!(view.rows[0].note.contains("detail deadline reached"));
    }

    #[test]
    fn status_view_huge_detail_deadline_does_not_panic() {
        // The deadline is a caller-built `Instant`: a far-future
        // one (a century out, no practical deadline) renders
        // normally — `status_view` itself does no deadline
        // arithmetic that could overflow or round past it.
        let source = FakeSource::new(vec![]);
        let heads = FakeHeads::new();
        let view = status_view(
            &source,
            &heads,
            vec![],
            StatusOpts {
                row_limit: Some(40),
                max_detail_lookups: 100,
                detail_deadline: std::time::Instant::now()
                    + std::time::Duration::from_secs(3600 * 24 * 365 * 100),
            },
        );
        assert_eq!(view.total, 0);
        assert_eq!(view.shown, 0);
    }

    // -- Dispatch gate -----------------------------------------------

    fn gate_input() -> GateInput {
        GateInput {
            package: "foo".to_string(),
            devel_scmsync: Some(true),
            ..GateInput::default()
        }
    }

    #[test]
    fn gate_precedence_stop_over_incoming_over_landed_over_forward() {
        // STOP beats INCOMING.
        let mut input = gate_input();
        input.outgoing = vec!["obs:1".to_string()];
        input.contributor_incoming = vec!["obs:2".to_string()];
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
        // INCOMING beats landed-STOP.
        let mut input = gate_input();
        input.contributor_incoming = vec!["obs:2".to_string()];
        input.landed = true;
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Incoming);
        // Landed-STOP beats FORWARD.
        let mut input = gate_input();
        input.landed = true;
        input.stranded_forward = true;
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::LandedStop);
        // FORWARD beats PROCEED.
        let mut input = gate_input();
        input.stranded_forward = true;
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Forward);
        // Nothing in flight: PROCEED.
        assert_eq!(dispatch_gate(gate_input()).unwrap().kind, GateKind::Proceed);
    }

    #[test]
    fn gate_foreign_in_flight_stops() {
        let mut input = gate_input();
        input.foreign_in_flight = vec!["obs:3".to_string()];
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::Stop);
    }

    #[test]
    fn gate_cannot_read_inputs_fails_closed() {
        let mut input = gate_input();
        input.devel_scmsync = None;
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
        let mut input = gate_input();
        input.reviewer_role = ReviewerRoleRead::Unknown("timeout".to_string());
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
        let mut input = gate_input();
        input.input_errors = vec!["devel spec Version check failed".to_string()];
        assert_eq!(dispatch_gate(input).unwrap().kind, GateKind::CheckFailed);
    }

    #[test]
    fn gate_usage_errors_are_errors() {
        let input = GateInput::default();
        assert!(dispatch_gate(input).is_err());
        let mut input = gate_input();
        input.devel_scmsync = Some(false);
        input.own_prs = vec!["gitea:a/b#1".to_string()];
        assert!(dispatch_gate(input).is_err());
    }

    #[test]
    fn note_auth_rejections_classifies_legs_not_forge_text() {
        let _ = crate::error::take_auth_rejection();
        let mut discovery = ReviewerDiscovery::default();
        // Forge-influenced text carrying a marker phrase is not
        // a credential rejection: it must not trip the breaker.
        discovery.warnings.push(
            "WARNING: github reviewer-discovery leg truncated on token rejected.example"
                .to_string(),
        );
        discovery.unknown_items.push(UnknownItem {
            handle: "token rejected".to_string(),
            target: "group/project".to_string(),
            reason: "detail reference mismatch: listed auth rejected".to_string(),
        });
        discovery.note_auth_rejections();
        assert!(!crate::error::auth_rejection_noted());
        // A leg failure carrying the marker still trips it.
        discovery.obs_leg = LegOutcome::Unknown("authentication rejected: bad key".to_string());
        discovery.note_auth_rejections();
        assert!(crate::error::auth_rejection_noted());
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn gate_reviewer_role_notice_does_not_change_verdict() {
        let mut input = gate_input();
        input.reviewer_role = ReviewerRoleRead::Present("reviewer on devel:foo/foo".to_string());
        let verdict = dispatch_gate(input).unwrap();
        assert_eq!(verdict.kind, GateKind::Proceed);
        assert_eq!(verdict.notices.len(), 1);
        assert!(verdict.notices[0].contains("do not commit directly"));
    }
}
