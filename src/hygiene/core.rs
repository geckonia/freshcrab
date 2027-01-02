use super::*;

/// Days a package must fail everywhere that counts before it is
/// long-broken.
pub const BROKEN_DURATION_DAYS: u64 = 90;

/// The same threshold in seconds, for comparing unix timestamps.
pub const BROKEN_DURATION_SECS: u64 = BROKEN_DURATION_DAYS * 24 * 60 * 60;

/// How many integrated broken packages per project the sweep dates
/// from job history for the aging view. Dating is report-only
/// fan-out (one history read per failing repository, architecture
/// and flavor), so it is capped; integrated packages past the cap
/// are still listed, undated, and counted in the report's
/// `dating_truncated`. The cap never bounds classification: the
/// long-broken subset enforcement reads is judged for every
/// candidate, capped or not.
pub const MAX_INTEGRATED_BROKEN_DATED_PER_PROJECT: usize = 32;

/// How many partial-repository broken packages per project the
/// sweep dates from job history for the aging view. Same bound
/// and rationale as the integrated cap: dating is report-only
/// fan-out, capped; partial packages past the cap are still
/// listed, undated, and counted in `partial_dating_truncated`.
/// Classification is never capped, and no enforcement reads the
/// partial disposition.
pub const MAX_PARTIAL_BROKEN_DATED_PER_PROJECT: usize = 32;

/// How many not-sustained broken packages per project the
/// sweep dates completely for the aging view. Classification
/// stops reading histories at the first repository that
/// vetoes sustained duration; dating past that veto is
/// report-only fan-out, so it is capped like the integrated
/// and partial dating. Not-sustained packages past the cap
/// keep their partial dating, claim no age, and are counted
/// in `not_sustained_dating_truncated`. The cap never bounds
/// classification: a sustained package reads every history
/// either way, so the long-broken subset enforcement reads
/// is judged for every candidate, capped or not.
pub const MAX_NOT_SUSTAINED_BROKEN_DATED_PER_PROJECT: usize = 32;

/// Fail when the sweep deadline has passed: the bounded
/// stage check the sweep loops share (between projects,
/// between candidate packages, and inside every fan-out —
/// obsolete path targets, Tumbleweed indirection hops,
/// job-history reads), so a sweep cannot hold its caller
/// inline unbounded. The error is a plain failure — the
/// cleanup layer backs off and retries later, it never
/// enforces on a partial sweep.
pub(crate) fn check_sweep_deadline(
    deadline: Option<std::time::Instant>,
) -> Result<(), GeectlError> {
    if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            "hygiene sweep deadline exceeded: sweep aborted, no partial report".to_string(),
        ));
    }
    Ok(())
}

/// Project metas read during one sweep run, keyed by project:
/// `None` records a target that answered not-found. Swept
/// projects path to the same targets (the distribution
/// projects, shared devel bases), and a swept project is
/// itself another project's path target, so one cache for
/// the whole run reads each meta once instead of once per
/// project that references it. The obsolete sweep, the
/// Tumbleweed-indirection walk, and the swept project's own
/// meta all share it, so a run judges one snapshot.
pub(crate) type MetaCache = HashMap<String, Option<ProjectMeta>>;

/// Accepted-request searches read during one sweep run, keyed
/// by package: the search names the package alone and the
/// project filter runs locally, so projects carrying the
/// same candidate package share one search.
pub(crate) type SearchCache = HashMap<String, Vec<Request>>;

/// The reads one sweep run shares across projects: project
/// metas, candidate-package searches, and the Factory
/// package list (fetched on first need).
#[derive(Default)]
pub(crate) struct SweepCaches {
    pub(crate) meta: MetaCache,
    pub(crate) search: SearchCache,
    pub(crate) factory: Option<HashSet<String>>,
}

/// The meta for `project` through `cache`: a cached meta is
/// returned as read earlier in the run; a cached not-found
/// answers `Ok(None)`; an uncached project is read once and
/// recorded either way. Any other read failure fails the
/// sweep and records nothing.
pub(crate) fn cached_project_meta(
    obs: &SshObsClient,
    cache: &mut MetaCache,
    project: &str,
) -> Result<Option<ProjectMeta>, GeectlError> {
    if let Some(meta) = cache.get(project) {
        return Ok(meta.clone());
    }
    match obs.project_meta(project) {
        Ok(meta) => {
            cache.insert(project.to_string(), Some(meta.clone()));
            Ok(Some(meta))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            cache.insert(project.to_string(), None);
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The static error a failed maintained-projects lookup resolves
/// to: the lookup's own error can name the login (the OBS search
/// URL carries it) and the error is logged, so the lookup never
/// surfaces its own error — a failed lookup fails the resolution
/// with this string, and the caller prints a static message for it.
pub const MAINTAINED_PROJECTS_LOOKUP_FAILED: &str = "cannot list maintained projects";

/// The static error maintained-project discovery fails with when
/// no login is available: discovery needs the acting login the
/// Signature credential carries, and a refused credential form
/// provides none. The CLI adds the explicit `--project`
/// alternative; the daemon has no such flag, so the shared
/// diagnostic does not name it.
pub const MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY: &str = "cannot discover maintained projects without an OBS login: OBS authentication is SSH-only, configure GEECTL_OBS_USERNAME with GEECTL_OBS_SSH_KEY, or their alias forms";

/// How many job-history entries to read per repository when dating
/// the last success. The entries arrive newest-first — geectl's
/// `job_history` sorts by endtime descending, with entries
/// without an endtime last — so the sustained check
/// reads the latest success as the first success in the list, dated
/// by its endtime, and the window's reach as the earliest endtime in
/// the window. A window that reaches back past the threshold with no
/// success proves no success in the threshold.
pub(crate) const JOB_HISTORY_LIMIT: u32 = 200;

/// A build code that means the package failed to build.
pub fn is_failure_code(code: &str) -> bool {
    matches!(code, "failed" | "unresolvable" | "broken")
}

/// A build code that means the package built.
pub fn is_success_code(code: &str) -> bool {
    code == "succeeded"
}

/// The base package of a status name: multibuild flavors travel as
/// `pkg:flavor`, and the status belongs to `pkg`. Plain package names
/// carry no `:`, so the split is exact.
pub(crate) fn base_package(name: &str) -> &str {
    name.split(':').next().unwrap_or(name)
}

/// A results cell is settled evidence for one package when the cell
/// belongs to the swept project, is not marked dirty, and its
/// repository state is known (published, unpublished, building
/// or publishing, the shared settled-repository vocabulary).
/// A cell from another project is not evidence about this
/// project at all, and a cell in any other repository state —
/// unknown, locked, dispatching, scheduling, disabled, broken,
/// excluded, unrecognized — carries no settled build evidence.
/// A building/publishing repository is aggregate activity from
/// other packages; the dirty flag is the stale marker.
pub(crate) fn cell_is_settled(cell: &BuildResult, project: &str) -> bool {
    cell.project == project
        && !cell.dirty
        && crate::scope::repository_is_settled_evidence(&cell.code)
}

/// One build-matrix entry: the architecture, whether the cell
/// carrying it is settled, and the package status.
pub(crate) type MatrixEntry = (String, bool, PackageBuildStatus);

/// The build matrix: (repository, base package) to the statuses
/// with the architecture each came from and whether the cell
/// carrying them is settled.
pub(crate) type BuildMatrix = HashMap<(String, String), Vec<MatrixEntry>>;

/// Settled failure evidence for one package in one repository: the
/// distinct failure codes, when every status for the package in the
/// repository is a failure code in a settled cell, and there is at
/// least one. Anything else — no status at all (missing), a neutral
/// or waiting status, a success, or any status in an unsettled cell
/// (dirty or waiting) — is unproven: the repository does not carry
/// settled failure evidence.
pub(crate) fn settled_failure_codes(entries: &[MatrixEntry]) -> Option<Vec<String>> {
    if entries.is_empty() {
        return None;
    }
    let mut codes: Vec<String> = Vec::new();
    for (_, settled, status) in entries {
        if !settled || !is_failure_code(&status.code) {
            return None;
        }
        if !codes.contains(&status.code) {
            codes.push(status.code.clone());
        }
    }
    Some(codes)
}

/// One counting repository's settled verdict for one package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SettledRepoState {
    /// Every status a settled failure: the failure codes.
    Failure(Vec<String>),
    /// Settled success evidence and no failure: at least one
    /// `succeeded`, every other status `succeeded`, `excluded`,
    /// or `disabled` (an architecture the package does not
    /// build for does not unbuild the ones it does).
    Healthy,
    /// Anything else — missing, unsettled, neutral or waiting,
    /// mixed success and failure, or only excluded/disabled:
    /// no verdict, and a package with an unproven counting
    /// repository is listed neither as broken everywhere nor
    /// as partial.
    Unproven,
}

pub(crate) fn settled_repo_state(entries: Option<&[MatrixEntry]>) -> SettledRepoState {
    let Some(entries) = entries.filter(|entries| !entries.is_empty()) else {
        return SettledRepoState::Unproven;
    };
    if let Some(codes) = settled_failure_codes(entries) {
        return SettledRepoState::Failure(codes);
    }
    let mut any_success = false;
    for (_, settled, status) in entries {
        if !settled {
            return SettledRepoState::Unproven;
        }
        match status.code.as_str() {
            "succeeded" => any_success = true,
            "excluded" | "disabled" => {}
            _ => return SettledRepoState::Unproven,
        }
    }
    if any_success {
        SettledRepoState::Healthy
    } else {
        SettledRepoState::Unproven
    }
}

/// True when `project` is a Tumbleweed-family build target: the
/// Factory project itself, the Tumbleweed distribution project, or
/// any Factory subproject (`openSUSE:Factory:*` — the ports
/// zSystems, PowerPC, ARM, RISCV, LegacyX86, LegacyARM, their
/// `:NonFree` variants, and any future port). The prefix is
/// deliberate: an allowlist silently misses a port that appears
/// later. `openSUSE:Factory:Live` and `openSUSE:Factory:Staging`
/// also match, but they are not plausible build targets for a swept
/// repo.
/// `openSUSE:Slowroll` is a distinct distribution, not a Tumbleweed
/// build target, so it does not count here.
pub fn is_tumbleweed_path_project(project: &str) -> bool {
    project == "openSUSE:Factory"
        || project == "openSUSE:Tumbleweed"
        || project.starts_with("openSUSE:Factory:")
}

/// True when the repository targets Tumbleweed: its primary build
/// path (the first path) targets the Tumbleweed family. The first
/// path is the repo's primary target; a secondary Factory path on a
/// Leap repo does not make it Tumbleweed.
#[cfg(test)]
pub(crate) fn repo_is_tumbleweed(repo: &Repository) -> bool {
    repo.paths
        .first()
        .map(|(project, _)| is_tumbleweed_path_project(project))
        .unwrap_or(false)
}

/// Whether `repo` (in `project`) targets Tumbleweed, following the
/// first path transitively through the project's own tree. A repo
/// whose first path points at the swept project itself or one of its
/// subprojects builds against that target repo, so the family check
/// applies to the referenced repo's first path instead (e.g. the
/// `py315` repo paths to the backports `py315` repo, which paths to
/// `openSUSE:Tumbleweed`). The walk is bounded by a visited set, so
/// a cycle stops it. An indirection that cannot be resolved — a
/// cycle, a target that is not found, or a referenced repo missing
/// from the target — counts the repo as non-Tumbleweed, so it stays
/// in the must-fail set for a devel-only package: the fail-closed
/// direction (a package is not listed as long-broken when a repo
/// whose target cannot be read shows no settled failure). Any other
/// read failure fails loudly. Target metas are cached in `cache`
/// across repos.
pub(crate) fn repo_is_tumbleweed_resolved(
    obs: &SshObsClient,
    project: &str,
    repo: &Repository,
    cache: &mut MetaCache,
    deadline: Option<std::time::Instant>,
) -> Result<bool, GeectlError> {
    let mut current_project = project.to_string();
    let mut current_name = repo.name.clone();
    let mut current_paths = repo.paths.clone();
    let mut visited: HashSet<(String, String)> = HashSet::new();
    loop {
        // The indirection walk fetches a meta per hop: the
        // sweep deadline bounds it like every other fan-out.
        check_sweep_deadline(deadline)?;
        // A repo with no paths ends the walk as non-Tumbleweed,
        // consistent with the direct check; a pathless repo yields
        // neutral (not failed) build results in practice, so it
        // never contributes a failure to the sweep.
        let Some((path_project, path_repo)) = current_paths.first().cloned() else {
            return Ok(false);
        };
        if is_tumbleweed_path_project(&path_project) {
            return Ok(true);
        }
        // Only follow the indirection inside the swept project's own
        // tree; an external target is a direct build target, not
        // Tumbleweed.
        if path_project != project && !path_project.starts_with(&format!("{project}:")) {
            return Ok(false);
        }
        if !visited.insert((current_project.clone(), current_name.clone())) {
            // Cycle: cannot resolve; count the repo (fail-closed).
            return Ok(false);
        }
        let Some(target_meta) = cached_project_meta(obs, cache, &path_project)? else {
            // Target not found: count the repo (fail-closed).
            return Ok(false);
        };
        let Some(target_repo) = target_meta
            .repositories
            .iter()
            .find(|r| r.name == path_repo)
        else {
            // Referenced repo not in the target: count the repo (fail-closed).
            return Ok(false);
        };
        current_project = path_project;
        current_name = target_repo.name.clone();
        current_paths = target_repo.paths.clone();
    }
}

/// True when `source_project` is `project` itself or a branch of it.
/// A branch carries `:branches:<project>` after the branching user's
/// home (a branch of a branch nests the marker, which the suffix
/// form still matches).
pub fn is_branch_of(source_project: &str, project: &str) -> bool {
    source_project == project || source_project.ends_with(&format!(":branches:{project}"))
}

/// True when the request integrated `package` out of `project`: a
/// submit action whose source is the project or a branch of it.
pub fn request_integrated_package(req: &Request, project: &str, package: &str) -> bool {
    req.actions.iter().any(|action| match action {
        RequestAction::Submit {
            source_project,
            source_package,
            ..
        } => source_package == package && is_branch_of(source_project, project),
        _ => false,
    })
}

/// True when the job history proves no success in the threshold
/// before `now_unix`: the latest success (when there is one) predates
/// the threshold, or the window reaches back past the threshold with
/// no success at all. The entries arrive newest-first — geectl's
/// `job_history` sorts by endtime descending, with entries
/// without an endtime last — so the latest success is
/// the first success in the list, dated by its endtime, and the
/// window's reach is the earliest endtime in the window. An empty
/// history, or a window that does not reach back past the threshold,
/// proves nothing: false (fail-closed). The boundary is exclusive: a
/// success exactly at the 90-day cutoff counts as in the threshold
/// (not sustained).
pub fn sustained_broken(entries: &[JobHistoryEntry], now_unix: u64) -> bool {
    let cutoff = now_unix.saturating_sub(BROKEN_DURATION_SECS);
    // Fail-closed: a success without an endtime cannot be dated, so
    // any endtime-less success vetoes — including one sorted after a
    // dated success (undated entries sort last whatever their
    // starttime is). Only endtime dates an entry: it is the sort key,
    // and a job's starttime and readytime never exceed its endtime.
    if entries
        .iter()
        .filter(|e| is_success_code(&e.code))
        .any(|e| e.endtime.is_none())
    {
        return false;
    }
    // Newest-first is the contract: the first success is the latest
    // success, dated by its endtime.
    match entries.iter().find(|e| is_success_code(&e.code)) {
        Some(first) => {
            let Some(t) = first.endtime else {
                return false;
            };
            t < cutoff
        }
        None => {
            // No success: sustained only when the window reaches
            // back past the cutoff — the earliest endtime in the
            // window.
            match entries.iter().filter_map(|e| e.endtime).min() {
                Some(oldest) => oldest < cutoff,
                None => false,
            }
        }
    }
}

/// One obsolete repository path: a repository in the swept project
/// whose build path targets a project or repository that is not found
/// upstream. A target that answers 404 is either gone or not visible
/// to these credentials — the API does not distinguish the two, so
/// the reason says so rather than asserting non-existence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObsoleteRepository {
    /// The swept project.
    pub project: String,
    /// The repository in the swept project carrying the obsolete path.
    pub repository: String,
    /// The path's target project.
    pub path_project: String,
    /// The path's target repository.
    pub path_repository: String,
    /// Why the path is obsolete.
    pub reason: String,
    /// How many paths the repository has in the swept project meta:
    /// validation qualifies a repository only when every path is
    /// obsolete, so it needs the total, not just the dead ones.
    pub total_paths: usize,
}

/// One repository's failure evidence for a long-broken package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RepoFailure {
    /// The repository.
    pub repository: String,
    /// The failure codes seen across the repository's architectures.
    pub codes: Vec<String>,
    /// The last successful build's unix time in the fetched history
    /// window, when the package succeeded there; None when it did not
    /// succeed in the window (it may have succeeded before it).
    pub last_success_unix: Option<u64>,
}

/// One long-broken never-integrated package: failing in every
/// repository that counts for it, with no success in the threshold,
/// and no accepted submit request ever out of the project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LongBrokenPackage {
    /// The swept project.
    pub project: String,
    /// The package.
    pub package: String,
    /// Whether the package is in Factory (so Tumbleweed counts for
    /// it); false for a devel-only package.
    pub in_factory: bool,
    /// The failure evidence, one entry per repository that counts.
    pub failures: Vec<RepoFailure>,
}

/// Why a broken package is or is not long-broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokenDisposition {
    /// Sustained past the threshold and never integrated: also
    /// listed in `long_broken_packages`, the enforcement subset.
    LongBroken,
    /// Integrated once (an accepted submit request out of the
    /// project exists), so never long-broken however long it
    /// stays broken.
    Integrated,
    /// Never integrated, but the duration is not sustained: a
    /// success inside the threshold, an undated success, or a
    /// history window that does not reach back past it.
    NotSustained,
    /// Failing in only some counting repositories while still
    /// building in the rest: read-only aging surface, never
    /// long-broken and never enforcement input, whatever its
    /// integration history.
    PartialRepository,
}

/// One package currently failing in every repository that counts
/// for it, or in only some of them while still building in the
/// rest (`PartialRepository`), whatever its disposition: the
/// project-health surface the aging view derives from. A
/// package with any counting repository unproven — missing,
/// neutral, waiting, dirty, or mixed success/failure — is not
/// listed: partial means every counting repository judged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokenPackage {
    /// The swept project.
    pub project: String,
    /// The package.
    pub package: String,
    /// Whether the package is in Factory (so Tumbleweed counts
    /// for it); false for a devel-only package.
    pub in_factory: bool,
    /// Why it is or is not long-broken.
    pub disposition: BrokenDisposition,
    /// Whether every failing counting repository's histories
    /// were read to date the last success. False when dating
    /// stopped at a dating cap or at the first repository
    /// that vetoed sustained duration past the not-sustained
    /// cap: the per-repository evidence is then partial and
    /// no age is claimed.
    pub failures_dated: bool,
    /// The failure evidence, one entry per failing counting
    /// repository.
    pub failures: Vec<RepoFailure>,
    /// Counting repositories where the package still builds
    /// (settled success evidence). Empty unless the
    /// disposition is `PartialRepository`.
    pub healthy_repositories: Vec<String>,
}

/// The hygiene findings for one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectHygiene {
    /// The swept project.
    pub project: String,
    /// Obsolete repository paths in the project meta.
    pub obsolete_repositories: Vec<ObsoleteRepository>,
    /// Long-broken never-integrated packages in the project.
    pub long_broken_packages: Vec<LongBrokenPackage>,
    /// Every package failing in every counting repository,
    /// long-broken or not, plus partial-repository failures,
    /// sorted by package.
    pub broken_packages: Vec<BrokenPackage>,
    /// Integrated broken packages listed undated because the
    /// per-project dating cap was reached.
    pub dating_truncated: usize,
    /// Partial-repository broken packages listed undated
    /// because the per-project dating cap was reached.
    pub partial_dating_truncated: usize,
    /// Not-sustained broken packages whose dating stopped at
    /// the sustained-duration veto because the per-project
    /// complete-dating cap was reached: listed with partial
    /// evidence and no age claimed.
    pub not_sustained_dating_truncated: usize,
}

/// The hygiene report: one entry per swept project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HygieneReport {
    /// When the report ran (unix time); the as-of date for the
    /// 90-day threshold in the findings.
    pub generated_unix: u64,
    /// The swept projects, in the order they were given.
    pub projects: Vec<ProjectHygiene>,
    /// The read-only aging view over the broken packages:
    /// oldest first, with age buckets. Derived from the
    /// findings alone, no extra OBS read.
    pub aging: BrokenAgingReport,
}

impl HygieneReport {
    /// A report over `projects` as of `generated_unix`, with
    /// the aging view derived from the findings.
    pub fn new(generated_unix: u64, projects: Vec<ProjectHygiene>) -> Self {
        let aging = BrokenAgingReport::derive(generated_unix, &projects);
        Self {
            generated_unix,
            projects,
            aging,
        }
    }
}

/// One broken package in the aging view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrokenAgingEntry {
    /// The swept project.
    pub project: String,
    /// The package.
    pub package: String,
    /// Whether the package is in Factory.
    pub in_factory: bool,
    /// Why it is or is not long-broken.
    pub disposition: BrokenDisposition,
    /// Days since the most recent dated successful build in a
    /// failing counting repository: a lower bound on how long
    /// the package has been broken there. None when dating
    /// was partial or capped, when no counting repository
    /// dated a success in the fetched window, or when the
    /// dated success is after the report time; the age is
    /// then unknown, never guessed or overstated.
    pub min_age_days: Option<u64>,
    /// The failure codes seen across the failing counting
    /// repositories, sorted and deduplicated.
    pub codes: Vec<String>,
    /// Counting repositories where the package still builds.
    /// Empty unless the disposition is `PartialRepository`.
    pub healthy_repositories: Vec<String>,
}

/// Broken-package counts by minimum-age bucket. Only the
/// long-broken disposition is past the 90-day threshold by
/// construction; integrated, not-sustained, and partial
/// packages age through the same buckets, `under_90_days`
/// included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BrokenAgingBuckets {
    /// Minimum age under 90 days.
    pub under_90_days: usize,
    /// Minimum age 90 to 179 days.
    pub days_90_to_179: usize,
    /// Minimum age 180 to 364 days.
    pub days_180_to_364: usize,
    /// Minimum age 365 days or more.
    pub days_365_plus: usize,
    /// No dated success: age unknown.
    pub unknown_age: usize,
}

/// The aging view over a report's broken packages: every
/// package once, oldest first (unknown age last), plus the
/// bucket counts. Read-only: it judges nothing the sweep did
/// not already prove and feeds no enforcement decision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct BrokenAgingReport {
    /// The broken packages, oldest first.
    pub entries: Vec<BrokenAgingEntry>,
    /// The bucket counts over `entries`.
    pub buckets: BrokenAgingBuckets,
    /// Integrated broken packages listed undated because a
    /// per-project dating cap was reached, summed over the
    /// swept projects. Their age is unknown, not zero.
    pub dating_truncated: usize,
    /// Partial-repository broken packages listed undated
    /// because a per-project dating cap was reached, summed
    /// over the swept projects. Their age is unknown.
    pub partial_dating_truncated: usize,
    /// Not-sustained broken packages whose dating stopped at
    /// the sustained-duration veto because a per-project
    /// complete-dating cap was reached, summed over the
    /// swept projects. Their age is unknown, not zero.
    pub not_sustained_dating_truncated: usize,
}

impl BrokenAgingReport {
    pub(crate) fn derive(generated_unix: u64, projects: &[ProjectHygiene]) -> Self {
        let mut entries: Vec<BrokenAgingEntry> = projects
            .iter()
            .flat_map(|project| &project.broken_packages)
            .map(|package| {
                // A partial dating read only some repositories:
                // their most recent success understates the
                // overall one, so an age from it would overstate
                // how long the package has been broken. Claim
                // no age instead.
                let last_success = package
                    .failures_dated
                    .then(|| {
                        package
                            .failures
                            .iter()
                            .filter_map(|failure| failure.last_success_unix)
                            .max()
                    })
                    .flatten();
                let mut codes: Vec<String> = package
                    .failures
                    .iter()
                    .flat_map(|failure| failure.codes.iter().cloned())
                    .collect();
                codes.sort();
                codes.dedup();
                BrokenAgingEntry {
                    project: package.project.clone(),
                    package: package.package.clone(),
                    in_factory: package.in_factory,
                    disposition: package.disposition,
                    // A success dated after the report time is
                    // inconsistent evidence, not age zero.
                    min_age_days: last_success
                        .filter(|last| *last <= generated_unix)
                        .map(|last| (generated_unix - last) / (24 * 60 * 60)),
                    codes,
                    healthy_repositories: package.healthy_repositories.clone(),
                }
            })
            .collect();
        // Oldest first; unknown age last; ties by project
        // then package, so the order is total.
        entries.sort_by(|a, b| {
            b.min_age_days
                .cmp(&a.min_age_days)
                .then_with(|| a.project.cmp(&b.project))
                .then_with(|| a.package.cmp(&b.package))
        });
        let mut buckets = BrokenAgingBuckets::default();
        for entry in &entries {
            match entry.min_age_days {
                None => buckets.unknown_age += 1,
                Some(days) if days < 90 => buckets.under_90_days += 1,
                Some(days) if days < 180 => buckets.days_90_to_179 += 1,
                Some(days) if days < 365 => buckets.days_180_to_364 += 1,
                Some(_) => buckets.days_365_plus += 1,
            }
        }
        Self {
            entries,
            buckets,
            dating_truncated: projects
                .iter()
                .map(|project| project.dating_truncated)
                .sum(),
            partial_dating_truncated: projects
                .iter()
                .map(|project| project.partial_dating_truncated)
                .sum(),
            not_sustained_dating_truncated: projects
                .iter()
                .map(|project| project.not_sustained_dating_truncated)
                .sum(),
        }
    }
}

/// Require OBS credentials on the client, judged by the same
/// SSH-only policy as the client construction seam
/// ([`crate::credential_policy::obs_credential_refusal`]): only
/// a Signature credential with a non-blank username presents.
/// The client type already proves it; this re-check is
/// defense in depth at the presentation seam. Every
/// presenting entry in this module runs it before any read:
/// the sweeps, maintained-project discovery, and both
/// maintainer-scope lookup legs. The sweeps read
/// authenticated endpoints (build results, request search)
/// and an anonymous read of a hidden project would 404,
/// which the obsolete sweep would misread as a missing
/// target.
pub(crate) fn require_credentials(obs: &SshObsClient) -> Result<(), GeectlError> {
    match crate::credential_policy::obs_credential_refusal(obs.credentials()) {
        None => Ok(()),
        Some(refusal) => Err(GeectlError::new(
            ErrorKind::ConfigError,
            format!("project hygiene needs OBS credentials: {refusal}"),
        )),
    }
}

/// The reason for an obsolete repository whose target project
/// 404'd on an authenticated read: the project is gone, or it is
/// hidden from these credentials — the two are indistinguishable.
/// Ambiguous by its own text, so enforcement must never act on it
/// (notify only); the partition layer matches on this constant.
pub const AMBIGUOUS_TARGET_PROJECT_REASON: &str =
    "target project not found or not visible to these credentials";

/// The obsolete-platforms sweep for one project: every repository
/// path in the project meta whose target project is not found, or
/// whose target repository is not in the target project. Target
/// metas are cached: many repositories share path targets. A
/// non-NotFound failure reading a target fails the sweep loudly
/// instead of listing a live path as obsolete.
pub fn sweep_obsolete_repositories(
    obs: &SshObsClient,
    project: &str,
) -> Result<Vec<ObsoleteRepository>, GeectlError> {
    require_credentials(obs)?;
    let meta = obs.project_meta(project)?;
    sweep_obsolete_repositories_with_meta(obs, project, &meta, &mut MetaCache::new(), None)
}

/// The obsolete sweep over an already-fetched meta. The caller
/// checks credentials and fetches the meta, so `sweep_project` can
/// share one fetch between both sweeps.
pub(crate) fn sweep_obsolete_repositories_with_meta(
    obs: &SshObsClient,
    project: &str,
    meta: &ProjectMeta,
    target_metas: &mut MetaCache,
    deadline: Option<std::time::Instant>,
) -> Result<Vec<ObsoleteRepository>, GeectlError> {
    // Seeded with the swept project's own meta, so a repo pathing to
    // the project itself does not re-fetch it over the API.
    target_metas.insert(project.to_string(), Some(meta.clone()));
    let mut findings: Vec<ObsoleteRepository> = Vec::new();
    for repo in &meta.repositories {
        for (path_project, path_repository) in &repo.paths {
            // One target-meta fetch per distinct path target:
            // the deadline is checked between fetches, so a
            // project with many targets cannot hold the sweep
            // past it.
            check_sweep_deadline(deadline)?;
            match cached_project_meta(obs, target_metas, path_project)? {
                Some(target) => {
                    if !target
                        .repositories
                        .iter()
                        .any(|r| &r.name == path_repository)
                    {
                        findings.push(ObsoleteRepository {
                            project: project.to_string(),
                            repository: repo.name.clone(),
                            path_project: path_project.clone(),
                            path_repository: path_repository.clone(),
                            reason: "target repository does not exist in target project"
                                .to_string(),
                            total_paths: repo.paths.len(),
                        });
                    }
                }
                None => {
                    findings.push(ObsoleteRepository {
                        project: project.to_string(),
                        repository: repo.name.clone(),
                        path_project: path_project.clone(),
                        path_repository: path_repository.clone(),
                        reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                        total_paths: repo.paths.len(),
                    });
                }
            }
        }
    }
    findings.sort_by(|a, b| {
        (
            a.repository.as_str(),
            a.path_project.as_str(),
            a.path_repository.as_str(),
        )
            .cmp(&(
                b.repository.as_str(),
                b.path_project.as_str(),
                b.path_repository.as_str(),
            ))
    });
    findings.dedup();
    Ok(findings)
}

/// Whether the package ever had an accepted submit request out of
/// `project`: an accepted submit action whose source is the project
/// or a branch of it. The search filters to accepted submit requests
/// with the package as a source; the project/branch filter runs here
/// because a same-named package in another project, or a request
/// whose submit action covers another package, must not count.
pub(crate) fn ever_integrated(
    obs: &SshObsClient,
    cache: &mut SearchCache,
    project: &str,
    package: &str,
) -> Result<bool, GeectlError> {
    if !cache.contains_key(package) {
        let search = RequestSearch::new()
            .source_packages(vec![package.to_string()])
            .states(vec![RequestState::Accepted])
            .types(vec!["submit".to_string()]);
        let requests = obs.search_requests(&search)?;
        cache.insert(package.to_string(), requests);
    }
    Ok(cache[package]
        .iter()
        .any(|req| request_integrated_package(req, project, package)))
}

/// The long-broken sweep for one project: packages with settled
/// failure evidence in every repository that counts for them, with
/// no success in the threshold in any of those repositories on any
/// failing architecture or multibuild flavor, and no accepted submit
/// request ever out of the project. A repository without settled
/// failure evidence — missing, neutral, waiting, dirty, or a
/// success — vetoes the listing, as does a duration that is
/// unproven.
/// The shared caches carry the Factory package list slot,
/// fetched on first need and shared across projects. A
/// repository flagged
/// obsolete by the other sweep still counts here: the sweeps do not
/// filter each other by construction, and the report carries both
/// findings, so a reader can tell a platform-caused failure (the
/// path target is gone, which is plausibly what makes the repo's
/// builds fail) from a package-caused one. Integrated and
/// partial broken packages are not dated or listed here: this
/// surface returns only the long-broken subset, so their job
/// histories are never read.
pub fn sweep_long_broken(
    obs: &SshObsClient,
    project: &str,
    factory_packages: &HashSet<String>,
    now_unix: u64,
) -> Result<Vec<LongBrokenPackage>, GeectlError> {
    require_credentials(obs)?;
    let meta = obs.project_meta(project)?;
    Ok(sweep_long_broken_with_meta(
        obs,
        project,
        now_unix,
        &meta,
        &mut SweepCaches {
            factory: Some(factory_packages.clone()),
            ..Default::default()
        },
        None,
        false,
    )?
    .long_broken)
}

/// The broken sweep's outcome for one project: the long-broken
/// enforcement subset, every broken package with its
/// disposition, and how many integrated, partial, and
/// not-sustained packages the dating caps left undated.
#[derive(Debug, Default)]
pub(crate) struct BrokenSweep {
    pub(crate) long_broken: Vec<LongBrokenPackage>,
    pub(crate) broken: Vec<BrokenPackage>,
    pub(crate) dating_truncated: usize,
    pub(crate) partial_dating_truncated: usize,
    pub(crate) not_sustained_dating_truncated: usize,
}

/// Date `failures` from job history: read every failing
/// (architecture, flavor) history in each repository, record
/// the most recent dated success per repository, and judge
/// sustained duration over all of them. With
/// `stop_when_unsustained` the first repository that vetoes
/// sustained duration stops the reads (classification needs
/// no more); the returned completeness is then false unless
/// the vetoing repository was the last one, and the partial
/// evidence claims no age. Without it every repository is
/// read, so the dating is complete.
#[allow(clippy::too_many_arguments)]
pub(crate) fn date_failures(
    obs: &SshObsClient,
    project: &str,
    package: &str,
    by_repo_package: &BuildMatrix,
    failures: &mut [RepoFailure],
    now_unix: u64,
    deadline: Option<std::time::Instant>,
    stop_when_unsustained: bool,
) -> Result<(bool, bool), GeectlError> {
    let mut sustained = true;
    let total = failures.len();
    for (index, failure) in failures.iter_mut().enumerate() {
        check_sweep_deadline(deadline)?;
        let mut failing: Vec<(String, String)> = by_repo_package
            .get(&(failure.repository.clone(), package.to_string()))
            .map(|entries| {
                entries
                    .iter()
                    .filter(|(_, settled, status)| *settled && is_failure_code(&status.code))
                    .map(|(arch, _, status)| (arch.clone(), status.package.clone()))
                    .collect()
            })
            .unwrap_or_default();
        // One history read per distinct (architecture,
        // flavor): a repeated cell must not re-read it.
        failing.sort();
        failing.dedup();
        let mut last_success: Option<u64> = None;
        let flavors = failing.len();
        let mut flavors_complete = true;
        for (flavor_index, (arch, flavor_package)) in failing.into_iter().enumerate() {
            // One job-history read per failing
            // (architecture, flavor): checked between
            // reads, so one package with many cells
            // cannot hold the sweep past the deadline.
            check_sweep_deadline(deadline)?;
            let history = obs.job_history(
                project,
                &failure.repository,
                &arch,
                Some(&flavor_package),
                Some(JOB_HISTORY_LIMIT),
                None,
            )?;
            last_success = last_success.max(
                history
                    .iter()
                    .filter(|entry| is_success_code(&entry.code))
                    .filter_map(|entry| entry.endtime.or(entry.starttime).or(entry.readytime))
                    .max(),
            );
            if !sustained_broken(&history, now_unix) {
                sustained = false;
                if stop_when_unsustained {
                    flavors_complete = flavor_index + 1 == flavors;
                    break;
                }
            }
        }
        failure.last_success_unix = last_success;
        if !sustained && stop_when_unsustained {
            return Ok((false, flavors_complete && index + 1 == total));
        }
    }
    Ok((sustained, true))
}

/// The long-broken sweep over an already-fetched meta. The caller
/// checks credentials and fetches the meta, so `sweep_project` can
/// share one fetch between both sweeps. `date_integrated` dates
/// integrated broken packages, lists/dates partial ones, and
/// dates not-sustained ones completely past the veto, all for
/// the aging view; a caller that discards that surface passes
/// false and none of those report-only histories are read.
pub(crate) fn sweep_long_broken_with_meta(
    obs: &SshObsClient,
    project: &str,
    now_unix: u64,
    meta: &ProjectMeta,
    caches: &mut SweepCaches,
    deadline: Option<std::time::Instant>,
    date_integrated: bool,
) -> Result<BrokenSweep, GeectlError> {
    check_sweep_deadline(deadline)?;
    // No repositories: no package can carry settled failure
    // evidence in every counting repository, so neither the
    // package listing nor the build results are read.
    if meta.repositories.is_empty() {
        return Ok(BrokenSweep::default());
    }
    let packages = obs.list_packages(project)?;
    // Multibuild flavors are separate entries in the listing
    // (`pkg:flavor`), but the matrix below is keyed by base package:
    // normalize to distinct base packages first, so a flavor entry
    // matches its base instead of vetoing, and a flavor-only listing
    // still evaluates the base.
    let mut seen: HashSet<&str> = HashSet::new();
    let mut packages: Vec<String> = packages
        .iter()
        .map(|package| base_package(package))
        .filter(|package| seen.insert(package))
        .map(std::string::ToString::to_string)
        .collect();
    // Sorted, so the dating cap below dates a deterministic
    // prefix of the integrated candidates, not listing order.
    packages.sort();
    // No packages: nothing can be listed, so neither the
    // Factory package list nor the build results are read.
    if packages.is_empty() {
        return Ok(BrokenSweep::default());
    }
    // The Factory package list is fetched on first need and
    // shared for the rest of the run: a run whose projects
    // carry nothing to judge never reads it.
    if caches.factory.is_none() {
        check_sweep_deadline(deadline)?;
        caches.factory = Some(obs.list_packages(FACTORY_PROJECT)?.into_iter().collect());
    }
    // The Factory listing carries multibuild flavors as separate
    // entries too (`pkg:flavor`): normalize the Factory set to base
    // packages the same way, so a Factory package present only as a
    // flavor still counts as in Factory.
    let factory_packages: HashSet<String> = caches
        .factory
        .as_ref()
        .expect("factory packages fetched above")
        .iter()
        .map(|package| base_package(package).to_string())
        .collect();
    // Multibuild flavors are expanded into their own statuses, so
    // a flavor's failure is visible per flavor (`pkg:flavor`) and
    // its history can be checked like the base package's.
    check_sweep_deadline(deadline)?;
    let results = crate::error::guarded_geectl(|| {
        obs.results(
            project,
            &ResultsQuery {
                multibuild: true,
                locallink: true,
                ..Default::default()
            },
        )
    })?;

    // Each repository's Tumbleweed status, resolved once: the check
    // follows the first path transitively through the project's own
    // tree (a repo building against a subproject repo ultimately
    // builds against that repo's target), and may fetch subproject
    // metas, cached in the run's shared meta cache. The cache
    // is seeded with the swept project's own meta, so a repo
    // pathing to the project itself does not re-fetch it.
    caches.meta.insert(project.to_string(), Some(meta.clone()));
    let mut is_tumbleweed: HashMap<String, bool> = HashMap::new();
    for repo in &meta.repositories {
        check_sweep_deadline(deadline)?;
        let tw = repo_is_tumbleweed_resolved(obs, project, repo, &mut caches.meta, deadline)?;
        is_tumbleweed.insert(repo.name.clone(), tw);
    }

    // The build matrix, keyed by (repository, base package): the
    // statuses with the architecture each came from and whether the
    // cell carrying them is settled. Cells from another project are
    // not evidence about this project and are skipped, as are
    // broken/excluded repository cells (OBS-side state, no build
    // evidence either way — skipping, not unsettled, so a healthy
    // cell in the same repository still judges alone, while a
    // repository with only such cells stays unproven). Cells in
    // any other unsettled repository state stay in the matrix as
    // unsettled entries and veto settled failure evidence.
    // Multibuild flavors travel as `pkg:flavor` and belong to `pkg`; the full
    // flavor name stays on the status for the history lookup.
    let mut by_repo_package: BuildMatrix = HashMap::new();
    for cell in &results.results {
        if cell.project != project || crate::scope::repository_carries_no_evidence(&cell.code) {
            continue;
        }
        let settled = cell_is_settled(cell, project);
        for status in &cell.statuses {
            by_repo_package
                .entry((
                    cell.repository.clone(),
                    base_package(&status.package).to_string(),
                ))
                .or_default()
                .push((cell.arch.clone(), settled, status.clone()));
        }
    }

    let mut long_broken: Vec<LongBrokenPackage> = Vec::new();
    let mut broken: Vec<BrokenPackage> = Vec::new();
    let mut dated_integrated = 0usize;
    let mut dating_truncated = 0usize;
    let mut dated_partial = 0usize;
    let mut partial_dating_truncated = 0usize;
    let mut dated_not_sustained = 0usize;
    let mut not_sustained_dating_truncated = 0usize;
    for package in &packages {
        check_sweep_deadline(deadline)?;
        let in_factory = factory_packages.contains(package);
        // Every repository that counts for this package,
        // excluding Tumbleweed for a devel-only package, judged
        // settled: failing, healthy, or unproven. Any unproven
        // counting repository — missing, neutral, waiting,
        // dirty, mixed — lists nothing, neither broken
        // everywhere nor partial: fail closed.
        let mut failures: Vec<RepoFailure> = Vec::new();
        let mut healthy_repositories: Vec<String> = Vec::new();
        let mut unproven = false;
        for repo in &meta.repositories {
            if in_factory || !is_tumbleweed[&repo.name] {
                let entries = by_repo_package.get(&(repo.name.clone(), package.clone()));
                match settled_repo_state(entries.map(Vec::as_slice)) {
                    SettledRepoState::Failure(codes) => failures.push(RepoFailure {
                        repository: repo.name.clone(),
                        codes,
                        last_success_unix: None,
                    }),
                    SettledRepoState::Healthy => healthy_repositories.push(repo.name.clone()),
                    SettledRepoState::Unproven => {
                        unproven = true;
                        break;
                    }
                }
            }
        }
        if unproven || failures.is_empty() {
            continue;
        }
        if !healthy_repositories.is_empty() {
            // Partial-repository failure: still building
            // somewhere that counts, so never long-broken and
            // no enforcement consumer. Report-only dating of
            // the failing repositories under its own cap; a
            // caller discarding the broken surface
            // (`date_integrated` false) skips it entirely, and
            // no integration search is read — the disposition
            // is partial either way.
            if !date_integrated {
                continue;
            }
            let failures_dated = if dated_partial < MAX_PARTIAL_BROKEN_DATED_PER_PROJECT {
                dated_partial += 1;
                date_failures(
                    obs,
                    project,
                    package,
                    &by_repo_package,
                    &mut failures,
                    now_unix,
                    deadline,
                    false,
                )?;
                true
            } else {
                partial_dating_truncated += 1;
                false
            };
            broken.push(BrokenPackage {
                project: project.to_string(),
                package: package.clone(),
                in_factory,
                disposition: BrokenDisposition::PartialRepository,
                failures_dated,
                failures,
                healthy_repositories,
            });
            continue;
        }
        // Never-integrated is the cheap veto: one request search
        // per package, before the per-(repository, architecture,
        // flavor) job-history reads below. A package that was
        // integrated once is never long-broken, and most candidates
        // in a devel project were. It is still listed as broken,
        // dated for the aging view under the per-project cap.
        check_sweep_deadline(deadline)?;
        if ever_integrated(obs, &mut caches.search, project, package)? {
            let failures_dated =
                if date_integrated && dated_integrated < MAX_INTEGRATED_BROKEN_DATED_PER_PROJECT {
                    dated_integrated += 1;
                    date_failures(
                        obs,
                        project,
                        package,
                        &by_repo_package,
                        &mut failures,
                        now_unix,
                        deadline,
                        false,
                    )?;
                    true
                } else {
                    if date_integrated {
                        dating_truncated += 1;
                    }
                    false
                };
            broken.push(BrokenPackage {
                project: project.to_string(),
                package: package.clone(),
                in_factory,
                disposition: BrokenDisposition::Integrated,
                failures_dated,
                failures,
                healthy_repositories: Vec::new(),
            });
            continue;
        }
        // Sustained: no success in the threshold in any counting
        // repository, on any failing architecture or multibuild
        // flavor there. Classification alone stops reading at
        // the first repository that vetoes sustained duration;
        // dating past the veto is report-only fan-out, read
        // completely only while the not-sustained cap lasts
        // and only for a caller that keeps the broken surface.
        // A sustained package reads every history either way,
        // so the cap never bounds classification, and only a
        // not-sustained package consumes it. Past the cap the
        // partial dating claims no age and is counted
        // truncated.
        let complete_dating =
            date_integrated && dated_not_sustained < MAX_NOT_SUSTAINED_BROKEN_DATED_PER_PROJECT;
        let (sustained, failures_dated) = date_failures(
            obs,
            project,
            package,
            &by_repo_package,
            &mut failures,
            now_unix,
            deadline,
            !complete_dating,
        )?;
        let disposition = if sustained {
            BrokenDisposition::LongBroken
        } else {
            if complete_dating {
                dated_not_sustained += 1;
            } else if date_integrated && !failures_dated {
                not_sustained_dating_truncated += 1;
            }
            BrokenDisposition::NotSustained
        };
        if sustained {
            long_broken.push(LongBrokenPackage {
                project: project.to_string(),
                package: package.clone(),
                in_factory,
                failures: failures.clone(),
            });
        }
        broken.push(BrokenPackage {
            project: project.to_string(),
            package: package.clone(),
            in_factory,
            disposition,
            failures_dated,
            failures,
            healthy_repositories: Vec::new(),
        });
    }
    long_broken.sort_by(|a, b| a.package.cmp(&b.package));
    broken.sort_by(|a, b| a.package.cmp(&b.package));
    Ok(BrokenSweep {
        long_broken,
        broken,
        dating_truncated,
        partial_dating_truncated,
        not_sustained_dating_truncated,
    })
}

/// Both sweeps for one project. `factory_packages` is the Factory
/// package list, fetched once by the caller.
pub fn sweep_project(
    obs: &SshObsClient,
    project: &str,
    factory_packages: &HashSet<String>,
    now_unix: u64,
) -> Result<ProjectHygiene, GeectlError> {
    sweep_project_with_deadline(
        obs,
        project,
        now_unix,
        &mut SweepCaches {
            factory: Some(factory_packages.clone()),
            ..Default::default()
        },
        None,
    )
}

pub(crate) fn sweep_project_with_deadline(
    obs: &SshObsClient,
    project: &str,
    now_unix: u64,
    caches: &mut SweepCaches,
    deadline: Option<std::time::Instant>,
) -> Result<ProjectHygiene, GeectlError> {
    require_credentials(obs)?;
    check_sweep_deadline(deadline)?;
    // Through the run's cache: a project another swept
    // project already read as a path target is not re-read.
    // A previously cached not-found re-reads, so the sweep
    // fails with the read's own error instead of a cached
    // verdict; a fresh miss propagates its own error
    // directly, one read in total.
    let meta = match caches.meta.get(project).cloned() {
        Some(Some(meta)) => meta,
        _ => {
            let meta = obs.project_meta(project)?;
            caches.meta.insert(project.to_string(), Some(meta.clone()));
            meta
        }
    };
    let obsolete_repositories =
        sweep_obsolete_repositories_with_meta(obs, project, &meta, &mut caches.meta, deadline)?;
    check_sweep_deadline(deadline)?;
    let sweep = sweep_long_broken_with_meta(obs, project, now_unix, &meta, caches, deadline, true)?;
    Ok(ProjectHygiene {
        project: project.to_string(),
        obsolete_repositories,
        long_broken_packages: sweep.long_broken,
        broken_packages: sweep.broken,
        dating_truncated: sweep.dating_truncated,
        partial_dating_truncated: sweep.partial_dating_truncated,
        not_sustained_dating_truncated: sweep.not_sustained_dating_truncated,
    })
}

/// Both sweeps for each project, in the order given. Duplicate
/// projects are swept once (first occurrence wins). The Factory
/// package list is fetched on first need and shared across
/// the projects.
pub fn run_hygiene(
    obs: &SshObsClient,
    projects: &[String],
    now_unix: u64,
) -> Result<HygieneReport, GeectlError> {
    run_hygiene_with_deadline(obs, projects, now_unix, None)
}

/// [`run_hygiene`] with a sweep deadline: checked between
/// projects, between candidate packages, and inside the
/// per-project fan-outs; past it the sweep fails whole (no
/// partial report to enforce on).
/// An empty project list is the zero-candidate path: it
/// returns an empty report without any OBS read.
pub fn run_hygiene_with_deadline(
    obs: &SshObsClient,
    projects: &[String],
    now_unix: u64,
    deadline: Option<std::time::Instant>,
) -> Result<HygieneReport, GeectlError> {
    require_credentials(obs)?;
    if projects.is_empty() {
        return Ok(HygieneReport::new(now_unix, Vec::new()));
    }
    check_sweep_deadline(deadline)?;
    let mut seen: HashSet<&str> = HashSet::new();
    // One set of shared caches for the whole run: shared
    // path targets and shared candidate packages are read
    // once, however many projects reference them, and the
    // Factory package list is fetched only when a project
    // carries packages to judge.
    let mut caches = SweepCaches::default();
    let mut swept: Vec<ProjectHygiene> = Vec::new();
    for project in projects {
        if crate::error::auth_rejection_noted() {
            return Err(crate::error::auth_guard_error());
        }
        if !seen.insert(project.as_str()) {
            continue;
        }
        check_sweep_deadline(deadline)?;
        swept.push(sweep_project_with_deadline(
            obs,
            project,
            now_unix,
            &mut caches,
            deadline,
        )?);
    }
    Ok(HygieneReport::new(now_unix, swept))
}

/// A membership read-back skipped as AuthFailed is a rejected
/// credential, not a vanished item: the lookup fails with the
/// kind preserved (and the rejection noted), so the sweep or
/// scope stops instead of proceeding on a partial list and
/// presenting the same credential again. The text is static:
/// it must never carry the login.
pub(crate) fn reject_skipped_auth(skipped: &[SkippedMembership]) -> Result<(), GeectlError> {
    if skipped
        .iter()
        .any(|item| item.kind == ErrorKind::AuthFailed)
    {
        let error = GeectlError::new(
            ErrorKind::AuthFailed,
            "membership read-back failed: the forge rejected the credentials",
        );
        crate::error::note_geectl_auth_rejection(&error);
        return Err(error);
    }
    Ok(())
}

/// List the OBS projects where `login` is a project-level
/// maintainer, through geectl's membership list: the
/// role filter keeps maintainer rows and the kind filter keeps
/// projects, so package-level maintainership never qualifies a
/// project. Group-held roles resolve inside the list. A search or
/// meta failure fails the whole list; a 404 skips the item with a
/// report — the list's own fail-closed shape, which the resolution
/// below turns into "enforce nothing this cycle". A read-back
/// skipped as AuthFailed fails the lookup with the kind
/// preserved: a rejected credential is not a vanished project.
pub(crate) fn lookup_maintained_projects(
    obs: &SshObsClient,
    login: &str,
) -> Result<Vec<String>, GeectlError> {
    require_credentials(obs)?;
    let client = MembershipClient::new(Some(obs.as_obs()), None);
    let list = crate::error::guarded_geectl(|| {
        client.list(&MembershipsByPerson {
            login: login.to_string(),
            roles: vec!["maintainer".to_string()],
            kind: Some(MembershipKind::Project),
            backend: Some(PersonBackend::Obs),
        })
    })?;
    // A meta read that 404s skips the project instead of failing
    // the list: the skip is reported, one stderr line each, like
    // the pull-request search reports its skipped items — a
    // vanished project must be visible, never silently missing
    // from the sweep.
    for skipped in &list.skipped_items {
        eprintln!("{}", skipped_maintained_project_line(skipped));
    }
    reject_skipped_auth(&list.skipped_items)?;
    Ok(list
        .rows
        .into_iter()
        // The query already filters to projects; the retain
        // re-checks the invariant at this seam, so a project
        // list can never carry a package row.
        .filter(|row| row.kind == MembershipKind::Project)
        .map(|row| row.name)
        .collect())
}

/// One stderr line for a maintained project skipped on a failed
/// meta read-back: the reference the search carried and the error
/// that skipped it. Newlines are stripped, so a server-supplied
/// reference or error cannot break the log line.
pub(crate) fn skipped_maintained_project_line(skipped: &SkippedMembership) -> String {
    format!(
        "hygiene: skipped maintained project {}: {}",
        crate::notify::strip_newlines(&skipped.reference),
        crate::notify::strip_newlines(&skipped.error)
    )
}

/// One stderr line for a maintained package skipped on a failed
/// meta read-back: the reference the search carried and the error
/// that skipped it. Newlines are stripped, so a server-supplied
/// reference or error cannot break the log line.
pub(crate) fn skipped_maintained_package_line(skipped: &SkippedMembership) -> String {
    format!(
        "maintainer scope: skipped maintained package {}: {}",
        crate::notify::strip_newlines(&skipped.reference),
        crate::notify::strip_newlines(&skipped.error)
    )
}

/// The packages `login` maintains on OBS (role `maintainer`,
/// including roles held through a group): the OBS leg of the
/// maintainer scope for the report-only feed (`--maintainer`, see
/// `docs/report-only-feed.md`). The membership search is the OBS
/// side of maintainership only: a package developed in a scmsync
/// devel project has a stub `_meta` without persons, so its
/// maintainers live in the project git's `_maintainership.json`
/// and never appear here — the git leg
/// (`lookup_git_maintained_packages`) reads those, and the two
/// legs union. A meta read that 404s skips the package instead
/// of failing the list: the skip is reported, one stderr line
/// each, like the project lookup — a vanished package must be
/// visible, never silently missing from the scope. A read-back
/// skipped as AuthFailed fails the lookup with the kind
/// preserved. Any other
/// failure fails the whole lookup: an unexpected response is an
/// error, never a silently partial scope — a failed scope read
/// must not scope the feed to nothing or to everything. A
/// refused credential form refuses before any read, like
/// every presenting entry here.
pub fn lookup_maintained_packages(
    obs: &SshObsClient,
    login: &str,
) -> Result<Vec<String>, GeectlError> {
    require_credentials(obs)?;
    let client = MembershipClient::new(Some(obs.as_obs()), None);
    let list = crate::error::guarded_geectl(|| {
        client.list(&MembershipsByPerson {
            login: login.to_string(),
            roles: vec!["maintainer".to_string()],
            kind: Some(MembershipKind::Package),
            backend: Some(PersonBackend::Obs),
        })
    })?;
    for skipped in &list.skipped_items {
        eprintln!("{}", skipped_maintained_package_line(skipped));
    }
    reject_skipped_auth(&list.skipped_items)?;
    Ok(list
        .rows
        .into_iter()
        // The query already filters to packages; the retain
        // re-checks the invariant at this seam, so a package
        // list can never carry a project row.
        .filter(|row| row.kind == MembershipKind::Package)
        .map(|row| row.name)
        .collect())
}

/// One failed git-maintainership read during maintainer-scope
/// resolution: the devel project whose file could not be read,
/// the Factory packages mapped to it (undetermined — the scope
/// cannot say whether `login` maintains them), and the error.
/// A leg-level failure (the devel-packages index, or no Gitea
/// client at all) names the leg in `project` and carries no
/// packages: the undetermined set is unknown, not empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitScopeFailure {
    pub project: String,
    pub packages: Vec<String>,
    pub error: String,
}

/// The git-maintained scope leg: the packages the git
/// `_maintainership.json` files name `login` for, and the reads
/// that failed (scope partial, never empty).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitMaintainedScope {
    pub packages: Vec<String>,
    pub failures: Vec<GitScopeFailure>,
}

/// One stderr line for a failed git-maintainership read: the
/// project (or leg) that failed and the error. Newlines are
/// stripped, so a server-supplied reference or error cannot
/// break the log line.
pub(crate) fn git_scope_failure_line(failure: &GitScopeFailure) -> String {
    format!(
        "maintainer scope: git maintainership read failed for {}: {}",
        crate::notify::strip_newlines(&failure.project),
        crate::notify::strip_newlines(&failure.error)
    )
}

/// One stderr line for a scmsync devel project skipped with no
/// resolvable git repo: the project and the reason. The skip is
/// reported, never silent — a project the index names but whose
/// repo cannot be found contributes nothing to the git leg.
pub(crate) fn git_scope_skipped_project_line(project: &str, reason: &str) -> String {
    format!(
        "maintainer scope: skipped git-maintained project {}: {}",
        crate::notify::strip_newlines(project),
        crate::notify::strip_newlines(reason)
    )
}

/// Record one scope failure once: exact duplicates by (project,
/// packages, error) are skipped.
pub(crate) fn record_git_scope_failure(scope: &mut GitMaintainedScope, failure: GitScopeFailure) {
    if !scope.failures.contains(&failure) {
        eprintln!("{}", git_scope_failure_line(&failure));
        scope.failures.push(failure);
    }
}

/// Git-maintained packages for `login`: for each scmsync devel
/// project, read each repo group's `_maintainership.json` once
/// per pass and add packages listing the login, directly or via
/// listed `@`-groups (expanded through the OBS group read,
/// cached per pass). Package-direct only: project scope brings
/// nothing in. The devel mapping is read once per pass through
/// geectl's memoized lookup. Repos resolve from project meta
/// `<scmsync>`; without one, per-package URLs are examined and
/// packages group by the repo each syncs from, so one project
/// can resolve several repositories. No resolvable repo skips
/// with a stderr note; a group with no `_maintainership.json`
/// contributes nothing, not a failure. Any other failed read
/// or group expansion records only the affected packages
/// (`group.packages`, the unresolved set, or all mapped
/// packages for a pre-grouping failure) in `failures`:
/// partial scope, never empty. `gitea` None records one
/// leg-level failure and returns no packages; pass `gitea_error`
/// when the client build failed so it is not misreported.
pub fn lookup_git_maintained_packages(
    obs: &SshObsClient,
    gitea: Option<&GiteaClient>,
    gitea_error: Option<&str>,
    factory_packages: &[String],
    login: &str,
) -> GitMaintainedScope {
    lookup_git_maintained_packages_with_deadline(
        obs,
        gitea,
        gitea_error,
        factory_packages,
        login,
        None,
    )
}

/// Consecutive project reads failing with a server-side error
/// (OBS 503 maintenance, timeouts) before the git leg stops:
/// the server is telling us it cannot answer, and crawling
/// the remaining projects at one timeout each stalls the
/// whole cycle for hours (2027-01-02: ~2 min/project).
pub(crate) const GIT_SCOPE_SERVER_ERROR_LIMIT: usize = 5;

/// Whether a scope failure error reads as the server being
/// unable to answer (5xx / timeout), as opposed to a shape
/// problem in one project, which must not stop the leg.
pub(crate) fn git_scope_server_error(error: &str) -> bool {
    let lower = error.to_ascii_lowercase();
    lower.contains("server_error")
        || lower.contains("503")
        || lower.contains("timed out")
        || lower.contains("timeout")
}

/// Deadline-bounded git leg: when `deadline` passes, or
/// `GIT_SCOPE_SERVER_ERROR_LIMIT` consecutive project reads
/// fail server-side, the remaining projects are recorded
/// once as undetermined (partial scope, never silently
/// absent) and the leg returns what it has, so one sick
/// server cannot stall the cycle.
pub fn lookup_git_maintained_packages_with_deadline(
    obs: &SshObsClient,
    gitea: Option<&GiteaClient>,
    gitea_error: Option<&str>,
    factory_packages: &[String],
    login: &str,
    deadline: Option<std::time::Instant>,
) -> GitMaintainedScope {
    let mut scope = GitMaintainedScope::default();
    let Some(gitea) = gitea else {
        // The leg-level failure names the real cause: when the
        // caller could not build a client, the durable warning
        // carries the build error — a configured token whose
        // client failed to build must not read as "no Gitea
        // token configured".
        let error = gitea_error
            .map(|error| error.to_string())
            .unwrap_or_else(|| {
                "no Gitea token configured (GEECTL_GITEA_TOKEN or GEECTL_GITEA_TOKEN_FILE)"
                    .to_string()
            });
        let failure = GitScopeFailure {
            project: "git maintainership (no Gitea client)".to_string(),
            packages: Vec::new(),
            error,
        };
        eprintln!("{}", git_scope_failure_line(&failure));
        scope.failures.push(failure);
        return scope;
    };
    // The leg presents the OBS credential (devel index, group
    // expansion, meta reads): a refused form records one
    // leg-level failure and presents nothing, like every
    // presenting entry here.
    if let Err(error) = require_credentials(obs) {
        record_git_scope_failure(
            &mut scope,
            GitScopeFailure {
                project: "git maintainership".to_string(),
                packages: Vec::new(),
                error: error.to_string(),
            },
        );
        return scope;
    }
    // The devel mapping: package -> devel project, from the
    // memoized index (one fetch per pass). A failed index read
    // fails the whole leg: no project can be enumerated, so no
    // git package can be named — the scope is partial with an
    // unknown undetermined set, never silently OBS-only.
    let mut by_project: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for package in factory_packages {
        match obs.devel_packages_lookup(package) {
            Ok(Some((project, _))) => by_project.entry(project).or_default().push(package.clone()),
            Ok(None) => {}
            Err(e) => {
                crate::error::note_geectl_auth_rejection(&e);
                let failure = GitScopeFailure {
                    project: "devel-packages index".to_string(),
                    packages: Vec::new(),
                    error: e.to_string(),
                };
                eprintln!("{}", git_scope_failure_line(&failure));
                scope.failures.push(failure);
                return scope;
            }
        }
    }
    // Group members, cached per pass: a group expanded for one
    // project is not re-read for the next — a failed group read
    // caches its error the same way, so it is read once, not
    // once per project. Maintainership files, cached per
    // endpoint and repo: one read per repo per pass even if two
    // projects share one, and a file read through one instance
    // never answers for another — a failed file read caches its
    // error the same way. Devel resolutions, cached per Factory
    // package per pass: a matched file name is mapped back
    // through the devel link at most once.
    let mut caches = GitPassCaches {
        group_members: HashMap::new(),
        files: HashMap::new(),
        devel: HashMap::new(),
    };
    let mut consecutive_server_errors = 0usize;
    for (project, packages) in &by_project {
        let stop_reason = if deadline.is_some_and(|d| std::time::Instant::now() >= d) {
            Some("git maintainership scope deadline exceeded; remaining projects undetermined")
        } else if consecutive_server_errors >= GIT_SCOPE_SERVER_ERROR_LIMIT {
            Some(
                "git maintainership reads failing server-side repeatedly; remaining projects undetermined",
            )
        } else {
            None
        };
        if let Some(reason) = stop_reason {
            let remaining: Vec<String> = by_project
                .iter()
                .skip_while(|(name, _)| name.as_str() != project.as_str())
                .flat_map(|(_, packages)| packages.iter().cloned())
                .collect();
            record_git_scope_failure(
                &mut scope,
                GitScopeFailure {
                    project: "git maintainership".to_string(),
                    packages: remaining,
                    error: reason.to_string(),
                },
            );
            break;
        }
        // A noted rejection stops the leg: the next project's
        // reads would present the same rejected credential.
        // The remaining projects are undetermined, recorded
        // once as a leg failure, never silently absent.
        if crate::error::auth_rejection_noted() {
            let remaining: Vec<String> = by_project
                .iter()
                .skip_while(|(name, _)| name.as_str() != project.as_str())
                .flat_map(|(_, packages)| packages.iter().cloned())
                .collect();
            record_git_scope_failure(
                &mut scope,
                GitScopeFailure {
                    project: "git maintainership".to_string(),
                    packages: remaining,
                    error: crate::error::auth_guard_error().to_string(),
                },
            );
            break;
        }
        match git_maintained_packages_for_project(obs, gitea, project, packages, login, &mut caches)
        {
            Ok(outcome) => {
                scope.packages.extend(outcome.packages);
                if outcome
                    .partial_failures
                    .iter()
                    .any(|failure| git_scope_server_error(&failure.error))
                {
                    consecutive_server_errors += 1;
                } else {
                    consecutive_server_errors = 0;
                }
                for failure in outcome.partial_failures {
                    record_git_scope_failure(&mut scope, failure);
                }
            }
            Err(failure) => {
                if git_scope_server_error(&failure.error) {
                    consecutive_server_errors += 1;
                } else {
                    consecutive_server_errors = 0;
                }
                record_git_scope_failure(&mut scope, failure);
            }
        }
    }
    scope.packages.sort();
    scope.packages.dedup();
    scope
}

/// The git-maintained packages of one scmsync devel project,
/// plus the reads that failed for only part of it: a failed
/// group expansion, a foreign-host repo, a failed file read, or
/// an unresolvable package repo names only the packages it
/// affects, while the packages already matched are kept. The
/// caller records the partial failures alongside the packages,
/// so the scope stays partial, never empty.
#[derive(Debug)]
pub(crate) struct GitProjectMaintained {
    pub(crate) packages: Vec<String>,
    pub(crate) partial_failures: Vec<GitScopeFailure>,
}

/// One repo a project's packages sync from: the endpoint, the
/// owner/repo, and the Factory packages whose sources live
/// there. A project whose packages sync from two repos has two
/// groups; a package's maintainership is read from its own
/// group's file, never from the first package's repo.
#[derive(Debug)]
pub(crate) struct GitRepoGroup {
    pub(crate) endpoint: crate::obs_gateway::ScmsyncEndpoint,
    pub(crate) owner: String,
    pub(crate) repo: String,
    pub(crate) packages: Vec<String>,
}

/// The resolved repo groups of a project, plus the packages
/// whose repo could not be resolved and the first error
/// remembered for them. The caller records the unresolved
/// packages as a partial failure — their git scope is unknown,
/// never silently absent.
#[derive(Debug)]
pub(crate) struct GitRepoGroups {
    pub(crate) groups: Vec<GitRepoGroup>,
    pub(crate) unresolved_packages: Vec<String>,
    pub(crate) unresolved_error: Option<String>,
}

/// A Factory package's devel resolution: the (project,
/// package) pair its devel link names, or None when it has no
/// devel mapping — cached per pass so a matched file name is
/// mapped back through the devel link at most once.
pub(crate) type DevelNameCache = HashMap<String, Result<Option<(String, String)>, String>>;

/// The per-pass caches the git leg threads through its project
/// calls: group members, maintainership files, and devel-name
/// resolutions. One struct keeps the call sites short and the
/// caches together for the pass. A failed read caches like a
/// success: the error is stored, so a failing repo or group is
/// read once per pass, not once per project — the caller still
/// records its own partial failure from the cached error, since
/// each project's undetermined set differs.
pub(crate) struct GitPassCaches {
    pub(crate) group_members: HashMap<String, Result<Vec<String>, String>>,
    pub(crate) files: HashMap<
        (String, String, String),
        Result<Option<geectl::maintainership::Maintainership>, String>,
    >,
    pub(crate) devel: DevelNameCache,
}

/// The git-maintained packages for one scmsync devel project:
/// the packages in its `_maintainership.json` files listing
/// `login` (persons, and members of listed `@`-groups). The
/// project's packages are grouped by the repo they actually
/// sync from and each group's file is read once (cached per
/// endpoint and repo, failed reads included); the matched file
/// names are devel names,
/// mapped back to Factory names through the devel link. A
/// missing file reads as no git maintainers for the group
/// (absent, not a failure); any other failed read, an
/// unparsable repo URL, a foreign-host repo, or a failed group
/// expansion fails only the packages it affects, as a partial
/// failure — the packages already matched are kept. A project
/// with no resolvable repo is skipped (empty, no failure).
pub(crate) fn git_maintained_packages_for_project(
    obs: &SshObsClient,
    gitea: &GiteaClient,
    project: &str,
    packages: &[String],
    login: &str,
    caches: &mut GitPassCaches,
) -> Result<GitProjectMaintained, GitScopeFailure> {
    let fail = |error: String| GitScopeFailure {
        project: project.to_string(),
        packages: packages.to_vec(),
        error,
    };
    let resolved = match resolve_git_repo_groups(obs, project, packages, &mut caches.devel) {
        Ok(resolved) => resolved,
        Err(error) => return Err(fail(error)),
    };
    if resolved.groups.is_empty() {
        eprintln!(
            "{}",
            git_scope_skipped_project_line(project, "no scmsync URL resolves a git repo")
        );
        return Ok(GitProjectMaintained {
            packages: Vec::new(),
            partial_failures: Vec::new(),
        });
    }
    let mut outcome = GitProjectMaintained {
        packages: Vec::new(),
        partial_failures: Vec::new(),
    };
    if !resolved.unresolved_packages.is_empty()
        && let Some(error) = resolved.unresolved_error
    {
        let mut affected = resolved.unresolved_packages;
        affected.sort();
        affected.dedup();
        outcome.partial_failures.push(GitScopeFailure {
            project: project.to_string(),
            packages: affected,
            error,
        });
    }
    for group in &resolved.groups {
        if crate::error::auth_rejection_noted() {
            outcome.partial_failures.push(GitScopeFailure {
                project: project.to_string(),
                packages: group.packages.clone(),
                error: crate::error::auth_guard_error().to_string(),
            });
            break;
        }
        let mut group_outcome =
            git_maintained_packages_for_group(obs, gitea, project, group, login, caches);
        outcome.packages.append(&mut group_outcome.packages);
        outcome
            .partial_failures
            .append(&mut group_outcome.partial_failures);
    }
    outcome.packages.sort();
    outcome.packages.dedup();
    Ok(outcome)
}

/// The git-maintained packages of one repo group: the packages
/// in the group's `_maintainership.json` listing `login`.
/// The file's names are devel names; each matched name is
/// mapped back to its Factory package through the devel link
/// before it is reported. A name in this group's file maps
/// only to packages syncing from this repo: another repo's
/// file decides its own packages, never this one. Failures
/// are partial to the group:
/// a foreign host, a failed file read, a failed group
/// expansion, or an unmappable name fails only the packages
/// it affects, never the whole project.
pub(crate) fn git_maintained_packages_for_group(
    obs: &SshObsClient,
    gitea: &GiteaClient,
    project: &str,
    group: &GitRepoGroup,
    login: &str,
    caches: &mut GitPassCaches,
) -> GitProjectMaintained {
    let mut outcome = GitProjectMaintained {
        packages: Vec::new(),
        partial_failures: Vec::new(),
    };
    let partial = |packages: Vec<String>, error: String| GitScopeFailure {
        project: project.to_string(),
        packages,
        error,
    };
    let mut group_packages = group.packages.clone();
    group_packages.sort();
    group_packages.dedup();
    // The repo must live on the Gitea instance this client talks
    // to: a scmsync URL on another endpoint would 404 here and read
    // as "no file" (abstain), silently dropping the git leg. A
    // URL naming no endpoint cannot be checked and is read as-is.
    // A malformed endpoint is not a bare path: it is refused
    // here, before any read, never read as-is the way a bare
    // path legitimately is.
    // A named URL reads only through a client that proves the
    // same endpoint: an unprovable client endpoint defers the leg,
    // exactly like a proven mismatch -- the binding is proven,
    // never assumed.
    match &group.endpoint {
        crate::obs_gateway::ScmsyncEndpoint::Malformed => {
            outcome.partial_failures.push(partial(
                group_packages.clone(),
                format!(
                    "malformed scmsync URL endpoint for {}/{}",
                    group.owner, group.repo
                ),
            ));
            return outcome;
        }
        crate::obs_gateway::ScmsyncEndpoint::Named(url_endpoint) => {
            match crate::obs_gateway::bind_scmsync_endpoint(
                url_endpoint,
                Some(crate::obs_gateway::scmsync_endpoint(gitea.base_url())),
            ) {
                crate::obs_gateway::ScmsyncBinding::Bound => {}
                crate::obs_gateway::ScmsyncBinding::Mismatch(client_endpoint) => {
                    outcome.partial_failures.push(partial(
                        group_packages.clone(),
                        format!(
                            "scmsync URL endpoint {url_endpoint} does not match Gitea client endpoint {client_endpoint}"
                        ),
                    ));
                    return outcome;
                }
                crate::obs_gateway::ScmsyncBinding::Unproven => {
                    outcome.partial_failures.push(partial(
                        group_packages.clone(),
                        format!(
                            "no provable Gitea client endpoint to match scmsync URL endpoint {url_endpoint} for {}/{}",
                            group.owner, group.repo
                        ),
                    ));
                    return outcome;
                }
            }
        }
        crate::obs_gateway::ScmsyncEndpoint::BarePath => {}
    }
    // The endpoint is part of the cache key: two instances may
    // serve the same owner/repo, and a file read through one
    // must never answer for the other.
    let key = (
        group.endpoint.clone().named().unwrap_or_default(),
        group.owner.clone(),
        group.repo.clone(),
    );
    // A failed read caches its error: the next project sharing
    // this repo records its own partial failure from the cached
    // error instead of reading the repo again.
    let read = match caches.files.get(&key) {
        Some(cached) => cached.clone(),
        None => {
            let read = match gitea.maintainership(&group.owner, &group.repo) {
                Ok(file) => Ok(Some(file)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => {
                    crate::error::note_geectl_auth_rejection(&e);
                    // This endpoint can surface HTTP 401 as a network error.
                    crate::error::note_possible_auth_rejection(&e.to_string());
                    Err(e.to_string())
                }
            };
            caches.files.insert(key, read.clone());
            read
        }
    };
    let file = match read {
        Ok(file) => file,
        Err(error) => {
            outcome
                .partial_failures
                .push(partial(group_packages, error));
            return outcome;
        }
    };
    let Some(file) = file else {
        return outcome;
    };
    // Warm the devel-link cache bounded-parallel: the mapping
    // scans below resolve every group package's link, and on
    // the project-scmsync path nothing has read them yet, so
    // without this a large group pays one sequential OBS read
    // per package here instead.
    let mut auth_after_warm = false;
    if !file.packages.is_empty() {
        warm_devel_cache(obs, &group_packages, &mut caches.devel);
        auth_after_warm = crate::error::auth_rejection_noted();
    }
    // The matched names are devel names.
    let mut matched: Vec<String> = Vec::new();
    // Persons: the packages naming the login directly.
    if let Ok(listed) = file.packages_for_user(login) {
        matched.extend(listed);
    }
    // Groups: only the distinct `@`-groups on entries that can
    // belong to this group. An entry whose name reverse-maps
    // to one of this group's Factory packages belongs here --
    // its name is a devel name, and only the devel link can say
    // so: the index lookup below treats the name as a Factory
    // package, which a rename target can also be. An entry that
    // maps nowhere here and is a Factory package of another
    // devel project belongs there -- its own iteration expands
    // it. Anything else expands optimistically: a name that
    // belongs to another group of this project still expands
    // here, but the matched-names loop maps it nowhere in this
    // group, so it contributes nothing. A link that cannot be
    // read expands optimistically too: the matched-names loop
    // records it afterwards. A group the login belongs to
    // contributes its packages.
    let mut groups: Vec<&str> = Vec::new();
    for (name, info) in file.packages.iter() {
        if crate::error::auth_rejection_noted() {
            break;
        }
        let belongs_elsewhere =
            match factory_name_for_devel(obs, project, name, &group_packages, &mut caches.devel) {
                Ok(mapping) if !mapping.found.is_empty() => false,
                Ok(_) => match obs.devel_packages_lookup(name) {
                    Ok(Some((other_project, _))) => other_project != project,
                    Ok(None) => false,
                    Err(e) => {
                        crate::error::note_geectl_auth_rejection(&e);
                        false
                    }
                },
                // A link that cannot be read expands
                // optimistically: the entry may belong here, and
                // the matched-names loop records the unreadable
                // link afterwards. Deferring to the index here
                // would exclude a rename target on a collision.
                Err(_) => false,
            };
        if !belongs_elsewhere {
            groups.extend(info.groups.iter().map(|group| group.as_str()));
        }
    }
    groups.sort();
    groups.dedup();
    for group_name in groups {
        if crate::error::auth_rejection_noted() {
            outcome.partial_failures.push(partial(
                group_packages.clone(),
                crate::error::auth_guard_error().to_string(),
            ));
            break;
        }
        // A failed read caches its error: the next project
        // expanding this group records its own partial failure
        // from the cached error instead of reading it again.
        let read = match caches.group_members.get(group_name) {
            Some(cached) => cached.clone(),
            None => {
                let read = obs.group_members(group_name).map_err(|e| e.to_string());
                caches
                    .group_members
                    .insert(group_name.to_string(), read.clone());
                read
            }
        };
        let members = match read {
            Ok(members) => members,
            Err(error) => {
                // A failed group lookup keeps the direct
                // matches already collected: only the packages
                // this group carried are reported partial. On a
                // noted rejection the affected computation would
                // present the credential again, so the whole
                // group is reported partial instead.
                if crate::error::auth_rejection_noted() {
                    outcome
                        .partial_failures
                        .push(partial(group_packages.clone(), error));
                    break;
                }
                let affected = affected_factory_packages(
                    obs,
                    project,
                    &file,
                    group_name,
                    &group_packages,
                    &mut caches.devel,
                );
                if !affected.is_empty() {
                    outcome.partial_failures.push(partial(affected, error));
                }
                continue;
            }
        };
        if members.iter().any(|member| member == login)
            && let Ok(listed) = file.packages_for_group(group_name)
        {
            matched.extend(listed);
        }
    }
    matched.sort();
    matched.dedup();
    // Map each matched devel name back to its Factory package:
    // the file names the devel name, the scope names the
    // Factory name. A name that maps nowhere belongs to another
    // project, or to another group of this project (handled by
    // its iteration), or left Factory, so it contributes nothing
    // here; a name whose mapping cannot be determined fails the
    // group closed, once; an alias whose link cannot be read is
    // recorded as its own partial failure, while the aliases
    // that resolved stay in scope.
    let mut mapping_error: Option<String> = None;
    let mut mapping_failed: Vec<String> = Vec::new();
    let mut mapping_failed_error: Option<String> = None;
    // The mapping candidates are this group's packages only:
    // a devel name listed in this group's file can only bring
    // in packages syncing from this repo -- a name belonging
    // to a package of another group of the same project is
    // resolved by that group's iteration, never here, so one
    // repo's file cannot put another repo's package in scope.
    // Every alias within this group still maps: a devel name
    // can carry several Factory aliases of this repo.
    for devel in matched {
        if crate::error::auth_rejection_noted() {
            if mapping_error.is_none() {
                mapping_error = Some(crate::error::auth_guard_error().to_string());
            }
            break;
        }
        match factory_name_for_devel(obs, project, &devel, &group_packages, &mut caches.devel) {
            Ok(mapping) => {
                outcome.packages.extend(mapping.found);
                if !mapping.failed.is_empty() {
                    if mapping_failed_error.is_none() {
                        mapping_failed_error = mapping.first_error;
                    }
                    mapping_failed.extend(mapping.failed);
                }
            }
            Err(error) => {
                if mapping_error.is_none() {
                    mapping_error = Some(error);
                }
            }
        }
    }
    if let Some(error) = mapping_error {
        outcome
            .partial_failures
            .push(partial(group_packages.clone(), error));
    }
    if !mapping_failed.is_empty() {
        mapping_failed.sort();
        mapping_failed.dedup();
        outcome.partial_failures.push(partial(
            mapping_failed,
            mapping_failed_error.unwrap_or_default(),
        ));
    }
    // A rejection noted while warming can leave no other
    // trace here: the groups loop breaks on the latch and an
    // empty matched set records no mapping failure, yet the
    // group's git scope is undetermined, never complete.
    if auth_after_warm && outcome.partial_failures.is_empty() {
        outcome.partial_failures.push(partial(
            group_packages,
            crate::error::auth_guard_error().to_string(),
        ));
    }
    outcome
}

/// The Factory packages a failed group expansion affects: the
/// file's packages under the group, mapped back to the
/// group's Factory packages. A name that maps nowhere belongs
/// to another group — its own iteration reports it. A name
/// whose mapping cannot be determined fails the whole group
/// closed: the affected set cannot be enumerated.
pub(crate) fn affected_factory_packages(
    obs: &SshObsClient,
    project: &str,
    file: &geectl::maintainership::Maintainership,
    group: &str,
    group_packages: &[String],
    devel_cache: &mut DevelNameCache,
) -> Vec<String> {
    let Ok(listed) = file.packages_for_group(group) else {
        let mut all = group_packages.to_vec();
        all.sort();
        all.dedup();
        return all;
    };
    let mut affected: Vec<String> = Vec::new();
    for devel in listed {
        if crate::error::auth_rejection_noted() {
            let mut all = group_packages.to_vec();
            all.sort();
            all.dedup();
            return all;
        }
        match factory_name_for_devel(obs, project, &devel, group_packages, devel_cache) {
            Ok(mapping) => {
                affected.extend(mapping.found);
                affected.extend(mapping.failed);
            }
            Err(_) => {
                let mut all = group_packages.to_vec();
                all.sort();
                all.dedup();
                return all;
            }
        }
    }
    affected.sort();
    affected.dedup();
    affected
}

/// The devel link of one Factory package, cached per pass:
/// the (project, package) pair its devel link names, or None
/// when it has no devel mapping. One Factory package meta read
/// per pass, shared by the forward and reverse mapping -- the
/// index maps a Factory package to its devel project only and
/// cannot carry the devel name, so only the pair carries it.
pub(crate) fn resolve_devel_link(
    obs: &SshObsClient,
    factory: &str,
    cache: &mut DevelNameCache,
) -> Result<Option<(String, String)>, String> {
    if let Some(cached) = cache.get(factory) {
        return cached.clone();
    }
    let resolved = match obs.devel_project(FACTORY_PROJECT, factory) {
        Ok(Some(record)) => Ok(Some((record.project, record.package))),
        Ok(None) => Ok(None),
        Err(e) => Err(e.to_string()),
    };
    cache.insert(factory.to_string(), resolved.clone());
    resolved
}

/// The devel name of a Factory package in one devel project:
/// the devel link's package when the link names this project,
/// else the Factory name itself (the unrenamed case, or no
/// link at all -- the index grouped the package here, so the
/// old query is the degraded read). `Err` when the link cannot
/// be read: the caller remembers the failure and tries the
/// next package.
pub(crate) fn devel_name_for_factory(
    obs: &SshObsClient,
    project: &str,
    factory: &str,
    cache: &mut DevelNameCache,
) -> Result<String, String> {
    match resolve_devel_link(obs, factory, cache)? {
        Some((ref other_project, ref other_package)) if other_project == project => {
            Ok(other_package.clone())
        }
        _ => Ok(factory.to_string()),
    }
}

/// The result of mapping one devel name back to Factory
/// packages: the packages it is the devel name of, the
/// candidates whose devel link could not be read, and the
/// first link-read error.
pub(crate) struct DevelMapping {
    pub(crate) found: Vec<String>,
    pub(crate) failed: Vec<String>,
    pub(crate) first_error: Option<String>,
}

/// Map a maintainership-file package name (a devel name) back
/// to every Factory package it is the devel name of, within
/// one repo group of one devel project: a devel name can carry
/// several Factory aliases in that group, and the file naming
/// it brings all of them into scope. The devel link is
/// authoritative for renames: the
/// index maps a Factory package to its devel project only
/// and cannot carry the devel name, so only the pair carries
/// it. Resolutions are cached per pass, so a Factory package's
/// meta is read at most once per pass; the scan covers the
/// group's packages, never the whole project.
///
/// `Ok` with every Factory package the name maps to, plus the
/// candidates whose link could not be read and the first
/// link-read error: a match on any candidate wins over
/// failures on the rest for the found set, but the failed
/// candidates are returned for the caller to report -- on the
/// project-scmsync path nothing else reads their links, so a
/// silent drop here would leave an alias undetermined with
/// no trace. `Err` when nothing maps and a resolution failed:
/// the name may belong to a package whose meta could not be
/// read, so it is unknown, never absent.
pub(crate) fn factory_name_for_devel(
    obs: &SshObsClient,
    project: &str,
    devel: &str,
    mapped: &[String],
    cache: &mut DevelNameCache,
) -> Result<DevelMapping, String> {
    // Candidates: the name itself first when it is one of the
    // mapped Factory packages (the unrenamed case), then the
    // rest in sorted order, so the scan is deterministic.
    let mut candidates: Vec<&String> = mapped.iter().collect();
    candidates.sort();
    if let Some(pos) = candidates.iter().position(|candidate| *candidate == devel) {
        let first = candidates.remove(pos);
        candidates.insert(0, first);
    }
    let mut found: Vec<String> = Vec::new();
    let mut failed: Vec<String> = Vec::new();
    let mut first_error: Option<String> = None;
    for factory in candidates {
        if crate::error::auth_rejection_noted() {
            if first_error.is_none() {
                first_error = Some(crate::error::auth_guard_error().to_string());
            }
            failed.push(factory.clone());
            continue;
        }
        match resolve_devel_link(obs, factory, cache) {
            Ok(Some((ref other_project, ref other_package)))
                if other_project == project && other_package == devel =>
            {
                found.push(factory.clone());
            }
            Ok(_) => {}
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
                failed.push(factory.clone());
            }
        }
    }
    if found.is_empty() {
        match first_error {
            Some(error) => Err(error),
            None => Ok(DevelMapping {
                found,
                failed,
                first_error: None,
            }),
        }
    } else {
        Ok(DevelMapping {
            found,
            failed,
            first_error,
        })
    }
}

/// The repo groups of a scmsync devel project: the project
/// meta's `<scmsync>` URL first — the canonical project-level
/// signal, one group for the whole project — falling back to
/// each package's own scmsync URL (the forward gate's wiring,
/// via the package obsinfo), grouped by the repo it names.
/// A package's maintainership is read from its own group's
/// file, never from the first package's repo.
///
/// `Ok` with no groups when no URL exists anywhere: the
/// project carries no git repo to read. `Err` when a read
/// fails or a URL is present but unparsable — either way the
/// project's git scope cannot be determined, so the caller
/// fails it instead of silently skipping. A project-meta read
/// failure fails at once: the canonical signal cannot be
/// established, so a package URL must not silently stand in
/// for it. A package read failure — and an unparsable package
/// URL — is remembered while the remaining packages are
/// tried; it only fails the project when no package resolves
/// at all, and is otherwise reported as a partial failure for
/// the packages it affects. No raw URL is ever carried in an
/// error: a scmsync URL can hold userinfo and query data, and
/// the failure is printed to stderr and into JSON warnings.
pub(crate) fn resolve_git_repo_groups(
    obs: &SshObsClient,
    project: &str,
    packages: &[String],
    devel_cache: &mut DevelNameCache,
) -> Result<GitRepoGroups, String> {
    match obs.project_meta(project) {
        Ok(meta) => {
            if let Some(url) = meta.scmsync.filter(|url| !url.trim().is_empty()) {
                return match crate::obs_gateway::scmsync_owner_repo(&url) {
                    Some((owner, repo)) => Ok(GitRepoGroups {
                        groups: vec![GitRepoGroup {
                            endpoint: crate::obs_gateway::scmsync_endpoint(&url),
                            owner,
                            repo,
                            packages: packages.to_vec(),
                        }],
                        unresolved_packages: Vec::new(),
                        unresolved_error: None,
                    }),
                    None => Err(format!("unparsable scmsync URL for project {project}")),
                };
            }
        }
        Err(e) => {
            return Err(e.to_string());
        }
    }
    let mut first_error: Option<String> = None;
    let mut unresolved_packages: Vec<String> = Vec::new();
    // The key carries the endpoint tri-state, not its collapsed
    // string: a named endpoint and a bare path naming the same
    // owner/repo must never merge into one group — each group's
    // scope is decided by the read its own endpoint proves.
    let mut by_repo: BTreeMap<(crate::obs_gateway::ScmsyncEndpoint, String, String), GitRepoGroup> =
        BTreeMap::new();
    // Probes run bounded-parallel: each package costs a devel
    // link read plus a scmsync read, and a large devel project
    // holds thousands of packages, so a sequential probe holds
    // the whole scope resolution for tens of minutes. Results
    // merge in package order below, so grouping, the unresolved
    // set and the remembered first error match the sequential
    // outcome for the same per-package results.
    for (package, outcome) in probe_package_scmsyncs(obs, project, packages, devel_cache) {
        match outcome {
            PackageScmsyncProbe::Repo {
                endpoint,
                owner,
                repo,
            } => {
                let key = (endpoint.clone(), owner.clone(), repo.clone());
                by_repo
                    .entry(key)
                    .or_insert_with(|| GitRepoGroup {
                        endpoint,
                        owner,
                        repo,
                        packages: Vec::new(),
                    })
                    .packages
                    .push(package);
            }
            PackageScmsyncProbe::None => {}
            PackageScmsyncProbe::Unresolved(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
                unresolved_packages.push(package);
            }
        }
    }
    let groups: Vec<GitRepoGroup> = by_repo.into_values().collect();
    if groups.is_empty() {
        return match first_error {
            Some(error) => Err(error),
            None => Ok(GitRepoGroups {
                groups: Vec::new(),
                unresolved_packages: Vec::new(),
                unresolved_error: None,
            }),
        };
    }
    Ok(GitRepoGroups {
        groups,
        unresolved_packages,
        unresolved_error: first_error,
    })
}

/// Concurrent package scmsync probes during maintainer-scope
/// resolution. Each probe is two authenticated OBS reads, and
/// every read passes the geectl cross-process auth gate,
/// which admits at most
/// `geectl::auth::MAX_CONCURRENT_CREDENTIALED_REQUESTS`
/// credentialed requests per identity at once. Probe workers
/// past that cap only queue inside the gate until their
/// acquire times out, so the fan-out is the cap itself,
/// derived from geectl rather than restated here: the two
/// numbers cannot drift apart again.
pub(crate) const GIT_SCOPE_PROBE_WORKERS: usize =
    geectl::auth::MAX_CONCURRENT_CREDENTIALED_REQUESTS;

/// One package's scmsync probe outcome.
pub(crate) enum PackageScmsyncProbe {
    Repo {
        endpoint: crate::obs_gateway::ScmsyncEndpoint,
        owner: String,
        repo: String,
    },
    None,
    Unresolved(String),
}

/// One package probe step: a finished outcome, or the stopped
/// marker for a package skipped because a rejection is already
/// noted. The marker carries no reason of its own: the caller
/// formats it after restoring the rejection on its own thread,
/// so a skipped package names the original reason even when
/// only the shared stop reached the worker.
pub(crate) enum PackageProbeStep {
    Done(PackageScmsyncProbe),
    Stopped,
}

/// A worker's first noted auth rejection, with the package
/// index it was noted on: the caller restores the lowest
/// observed index, so the restored reason does not depend on
/// worker scheduling or join order.
pub(crate) type FirstRejection = Option<(usize, crate::error::AuthRejection)>;

/// Record the worker thread's noted rejection against the
/// package index being read, the first time one appears.
fn observe_first_rejection(first: &mut FirstRejection, index: usize) {
    if first.is_none()
        && let Some(rejection) = crate::error::peek_auth_rejection()
    {
        *first = Some((index, rejection));
    }
}

/// Restore the lowest-index worker rejection on the calling
/// thread, shared by the parallel probes and the cache warm.
/// A rejection the caller already noted wins, as the first
/// noted always does.
pub(crate) fn renote_lowest_rejection(firsts: impl IntoIterator<Item = FirstRejection>) {
    if let Some((_, rejection)) = firsts.into_iter().flatten().min_by_key(|(index, _)| *index) {
        crate::error::note_typed_auth_rejection(rejection);
    }
}

/// Format a finished probe step for the caller: a stopped
/// package reports unresolved with the guard error, which
/// names the rejection restored on the calling thread.
fn finish_probe_step(step: PackageProbeStep) -> PackageScmsyncProbe {
    match step {
        PackageProbeStep::Done(outcome) => outcome,
        PackageProbeStep::Stopped => {
            PackageScmsyncProbe::Unresolved(crate::error::auth_guard_error().to_string())
        }
    }
}

/// One probe worker's outcomes, devel-link resolutions and
/// the first auth rejection it noted on its own thread.
pub(crate) type ProbeWorkerOutcome = (
    Vec<(usize, PackageProbeStep)>,
    DevelNameCache,
    FirstRejection,
);

/// Probe every package's scmsync URL bounded-parallel and
/// return the outcomes in package order. A noted auth
/// rejection stops new probes: unprobed packages report
/// unresolved with the guard error, never absent. Devel-link
/// resolutions merge back into `devel_cache`, so later mapping
/// scans stay cache hits exactly as after a sequential probe.
pub(crate) fn probe_package_scmsyncs(
    obs: &SshObsClient,
    project: &str,
    packages: &[String],
    devel_cache: &mut DevelNameCache,
) -> Vec<(String, PackageScmsyncProbe)> {
    let workers = GIT_SCOPE_PROBE_WORKERS.min(packages.len());
    if workers <= 1 {
        return packages
            .iter()
            .map(|package| {
                (
                    package.clone(),
                    finish_probe_step(probe_package_scmsync(
                        obs,
                        project,
                        package,
                        devel_cache,
                        None,
                    )),
                )
            })
            .collect();
    }
    // The auth-rejection latch is thread-local, so workers
    // share this stop flag instead: seeded from the caller's
    // latch, set by any worker that notes a rejection, and
    // checked at every probe head and again before the
    // scmsync read. The lowest-index worker rejection is
    // re-noted on the calling thread after the join, so the
    // daemon breaker and later projects see it exactly as
    // after a sequential probe, and stopped packages are
    // formatted only after that restore. Presentations
    // already in flight when the rejection lands are bounded
    // by the worker count; no new read starts after it.
    let stop = std::sync::atomic::AtomicBool::new(crate::error::auth_rejection_noted());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let seeded: &DevelNameCache = devel_cache;
    let per_worker: Vec<ProbeWorkerOutcome> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    // Seed only this worker's eventual entries
                    // lazily from the shared cache snapshot:
                    // a package resolved in an earlier project
                    // is not re-read.
                    let mut cache = DevelNameCache::new();
                    let mut outcomes = Vec::new();
                    let mut first = None;
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(package) = packages.get(index) else {
                            break;
                        };
                        if let Some(cached) = seeded.get(package) {
                            cache.insert(package.clone(), cached.clone());
                        }
                        outcomes.push((
                            index,
                            probe_package_scmsync(obs, project, package, &mut cache, Some(&stop)),
                        ));
                        observe_first_rejection(&mut first, index);
                        if crate::error::auth_rejection_noted() {
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    (outcomes, cache, first)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(done) => done,
                Err(payload) => std::panic::resume_unwind(payload),
            })
            .collect()
    });
    let mut indexed: Vec<(usize, PackageProbeStep)> = Vec::with_capacity(packages.len());
    let mut firsts = Vec::new();
    for (outcomes, cache, first) in per_worker {
        indexed.extend(outcomes);
        merge_devel_cache(devel_cache, cache);
        firsts.push(first);
    }
    renote_lowest_rejection(firsts);
    indexed.sort_by_key(|(index, _)| *index);
    indexed
        .into_iter()
        .map(|(index, step)| (packages[index].clone(), finish_probe_step(step)))
        .collect()
}

/// Merge worker devel-link resolutions into the pass cache.
/// A resolved link wins over a cached error for the same
/// package, so duplicate names probed concurrently cannot
/// keep an error over a success by merge order.
pub(crate) fn merge_devel_cache(into: &mut DevelNameCache, from: DevelNameCache) {
    for (package, resolved) in from {
        match into.get(&package) {
            Some(Ok(_)) => {}
            _ => {
                into.insert(package, resolved);
            }
        }
    }
}

/// Resolve every package's devel link into the cache
/// bounded-parallel, with the same shared auth stop as the
/// scmsync probes. Already-cached packages are not re-read.
pub(crate) fn warm_devel_cache(
    obs: &SshObsClient,
    packages: &[String],
    devel_cache: &mut DevelNameCache,
) {
    let pending: Vec<&String> = packages
        .iter()
        .filter(|package| !devel_cache.contains_key(*package))
        .collect();
    let workers = GIT_SCOPE_PROBE_WORKERS.min(pending.len());
    if workers <= 1 {
        for package in pending {
            if crate::error::auth_rejection_noted() {
                break;
            }
            let _ = resolve_devel_link(obs, package, devel_cache);
        }
        return;
    }
    // Pending keeps input order, so the lowest pending index
    // is the earliest uncached package: the same lowest-index
    // restore as the probes, over the packages actually read.
    let stop = std::sync::atomic::AtomicBool::new(crate::error::auth_rejection_noted());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let per_worker: Vec<(DevelNameCache, FirstRejection)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut cache = DevelNameCache::new();
                    let mut first = None;
                    loop {
                        let index = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(package) = pending.get(index) else {
                            break;
                        };
                        if stop.load(std::sync::atomic::Ordering::Relaxed)
                            || crate::error::auth_rejection_noted()
                        {
                            break;
                        }
                        let _ = resolve_devel_link(obs, package, &mut cache);
                        observe_first_rejection(&mut first, index);
                        if crate::error::auth_rejection_noted() {
                            stop.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    (cache, first)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| match handle.join() {
                Ok(done) => done,
                Err(payload) => std::panic::resume_unwind(payload),
            })
            .collect()
    });
    let mut firsts = Vec::new();
    for (cache, first) in per_worker {
        merge_devel_cache(devel_cache, cache);
        firsts.push(first);
    }
    renote_lowest_rejection(firsts);
}

/// Probe one package: the scmsync URL is read under the devel
/// name, resolved through the cached devel link — a renamed
/// package syncs from its devel name, never its Factory name.
/// A link that cannot be read is unresolved, like a failed
/// scmsync read. The shared stop is checked at the head and
/// again before the scmsync read: a worker held in its link
/// read while another worker notes a rejection must not
/// present the credential for the second read, and the guard
/// on that read only sees this worker's own latch.
pub(crate) fn probe_package_scmsync(
    obs: &SshObsClient,
    project: &str,
    package: &str,
    devel_cache: &mut DevelNameCache,
    stop: Option<&std::sync::atomic::AtomicBool>,
) -> PackageProbeStep {
    let stopped = || {
        crate::error::auth_rejection_noted()
            || stop.is_some_and(|stop| stop.load(std::sync::atomic::Ordering::Relaxed))
    };
    if stopped() {
        return PackageProbeStep::Stopped;
    }
    let devel = match devel_name_for_factory(obs, project, package, devel_cache) {
        Ok(devel) => devel,
        Err(error) => return PackageProbeStep::Done(PackageScmsyncProbe::Unresolved(error)),
    };
    if stopped() {
        return PackageProbeStep::Stopped;
    }
    PackageProbeStep::Done(match obs.package_scmsync(None, project, &devel) {
        Ok(Some(url)) => match crate::obs_gateway::scmsync_owner_repo(&url) {
            Some((owner, repo)) => PackageScmsyncProbe::Repo {
                endpoint: crate::obs_gateway::scmsync_endpoint(&url),
                owner,
                repo,
            },
            None => PackageScmsyncProbe::Unresolved(format!(
                "unparsable scmsync URL for package {project}/{package}"
            )),
        },
        Ok(None) => PackageScmsyncProbe::None,
        Err(error) => PackageScmsyncProbe::Unresolved(error.to_string()),
    })
}

/// Validate explicit `--project` values: CLI values are user
/// input like the config entries, so each one is checked here
/// and `--project ..` fails fast with a clear error instead of
/// failing deep in the run at the first OBS call. The manual
/// CLI starter runs this before opening the queue, so an input
/// error never arms the cleanup failure backoff the automatic
/// triggers read; resolution runs it again on the same values.
pub fn validate_explicit_hygiene_projects(cli_projects: &[String]) -> Result<(), String> {
    for project in cli_projects {
        if !crate::config::valid_project_name(project) {
            return Err(format!(
                "invalid --project {project:?}: expected a valid OBS project name"
            ));
        }
    }
    Ok(())
}

/// Resolve the projects a hygiene run sweeps: the
/// `--project` flags first, then the authenticated user's
/// project-level maintainerships from OBS, minus the
/// `hygiene_projects` exclusion list from the config. Duplicates
/// are kept here; `run_hygiene` dedupes them.
/// `login` is the acting OBS username the Signature credential
/// carries (None when no identity is proven, so discovery fails
/// with [`MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY`]
/// unless explicit `--project` values are given);
/// `maintained_projects` lists that login's maintained
/// projects and runs only when no CLI override
/// is given and a login exists — taking it as a parameter keeps
/// the resolution hermetically testable instead of depending on
/// the ambient environment or the network. A failed lookup fails
/// the resolution (fail closed): the daemon skips the cycle and
/// the report command exits, instead of sweeping a guessed subset.
/// The lookup runs once per resolution — once per daemon cycle —
/// with no cache: the list is small and freshness beats staleness.
pub fn resolve_hygiene_projects(
    config: &crate::config::Config,
    cli_projects: &[String],
    login: Option<&str>,
    maintained_projects: &dyn Fn(&str) -> Result<Vec<String>, String>,
) -> Result<Vec<String>, String> {
    if !cli_projects.is_empty() {
        validate_explicit_hygiene_projects(cli_projects)?;
        return Ok(cli_projects.to_vec());
    }
    let Some(login) = login.filter(|v| !v.trim().is_empty()) else {
        return Err(MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY.to_string());
    };
    let login = login.trim();
    // The login is a credential: validate it against the
    // server login shape (`valid_obs_login`), not the project
    // shape — a login is not a project name, and a server-valid
    // login is never refused by a narrower local shape. The value
    // never goes into the error: it is a credential, and the
    // error is logged — a static message keeps the login out of
    // every log.
    if !geectl::obs_name::valid_obs_login(login) {
        return Err("invalid GEECTL_OBS_USERNAME: expected a valid OBS username".to_string());
    }
    let maintained = maintained_projects(login)?;
    Ok(maintained
        .into_iter()
        .filter(|project| !config.hygiene_projects.contains(project))
        .collect())
}

/// The same resolution with the maintained projects listed from
/// OBS for the authenticated user: the login comes from the OBS
/// client's credentials, never from the environment, so the
/// resolution stays hermetic — the daemon and the CLI commands pass
/// the client they already built. Discovery presents the
/// credential, so a refused form refuses here before any read,
/// with the policy named; explicit `--project` values present
/// nothing and resolve as given (the sweep itself refuses a
/// refused form). A lookup failure resolves to the static
/// [`MAINTAINED_PROJECTS_LOOKUP_FAILED`]: the lookup's own
/// error can name the login (the OBS search URL carries it) and the
/// error is logged, so it never surfaces.
pub fn resolve_hygiene_projects_for_obs(
    config: &crate::config::Config,
    cli_projects: &[String],
    obs: &SshObsClient,
) -> Result<Vec<String>, String> {
    if cli_projects.is_empty() {
        require_credentials(obs).map_err(|e| e.to_string())?;
    }
    resolve_hygiene_projects(
        config,
        cli_projects,
        obs.credentials().username(),
        &|login| {
            lookup_maintained_projects(obs, login).map_err(|e| {
                // The static string keeps the login out of the
                // log; the auth kind rides as the marker phrase
                // so the daemon's breaker still trips.
                if e.kind() == geectl::error::ErrorKind::AuthFailed {
                    format!(
                        "{MAINTAINED_PROJECTS_LOOKUP_FAILED}: {}",
                        crate::error::AUTH_REJECTED_MARKER
                    )
                } else {
                    MAINTAINED_PROJECTS_LOOKUP_FAILED.to_string()
                }
            })
        },
    )
}
