use super::*;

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
pub(crate) fn in_scope(repository: &str, scope: Option<&QueuedPackageMembership>) -> bool {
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
pub(crate) fn cap_leg<R: DiscoveryRow>(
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
pub(crate) fn spend_lookup(lookups: &mut usize, max_detail_lookups: usize) -> bool {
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
pub(crate) fn detail<T>(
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
    pub(crate) source: &'a dyn PullRequestSource,
    pub(crate) cached: Option<Result<BTreeSet<String>, String>>,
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
pub(crate) fn groups_of_user(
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
    pub(crate) memberships: std::cell::RefCell<HashMap<(i64, String), bool>>,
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
    pub(crate) memberships: std::cell::RefCell<HashMap<String, BTreeSet<String>>>,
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
pub(crate) fn user_maintains_package(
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
pub(crate) fn detail_is_listed_open(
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
pub(crate) fn classify_obs(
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
pub(crate) enum AskOutcome {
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
pub(crate) fn review_asked_of_user(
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
pub(crate) fn parse_review_target(reviewer: &str) -> Option<(&str, Option<&str>)> {
    let rest = reviewer.strip_prefix("project ")?;
    match rest.split_once("/package ") {
        Some((project, package)) => Some((project, Some(package))),
        None => Some((rest, None)),
    }
}

/// Classify one Gitea summary into bucket C.
#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_gitea(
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
    pub(crate) collector: C,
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
pub(crate) const STALE_LOOKUPS_PER_ROW: usize = 3;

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
pub(crate) fn stale_for(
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
