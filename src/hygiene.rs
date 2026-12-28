//! Project hygiene sweeps: report-only detection of
//! obsolete platforms and long-broken never-integrated packages in
//! OBS devel and home projects.
//!
//! Two sweeps, both report-only: they list findings with the evidence
//! for each entry and change nothing. The long-broken sweep also
//! lists every package currently failing in every repository that
//! counts for it, with why it is or is not long-broken, plus
//! packages failing in only some counting repositories while
//! still building in the rest, so broken and unresolvable
//! packages surface and age in the report even when they were
//! integrated once, succeeded recently, or still build somewhere
//! that counts.
//! Automatic enforcement (removing a repository from a project
//! meta, deleting a package) comes later,
//! only once detection is trusted, and only for entries the maintainer
//! was notified about that stayed qualifying through the grace period.
//!
//! Policy:
//! - Duration threshold: 90 days.
//! - Broken means not building anywhere: the package fails in every
//!   repository that counts for it. For a package in Factory, that
//!   includes Tumbleweed. For a package only in devel, failing on
//!   Tumbleweed is fine as long as it builds on the older releases —
//!   Tumbleweed does not count toward broken for devel-only packages.
//! - Never-integrated means no accepted submit request ever: the
//!   update queue tries to integrate every package it watches, so a
//!   package that never got in was never meant to be in our projects,
//!   which points to deletion.
//! - Scope: both own devel projects and home projects.
//!
//! All OBS reads go through geectl's library (see
//! docs/architecture.md for the rule): project meta, build results,
//! job history, and the request search. A missing geectl surface is
//! a geectl gap, not new OBS logic here. Both sweeps need OBS
//! credentials: without them the calls fail closed instead of
//! reading anonymously or reporting an unchecked result.
//!
//! The package list comes from geectl's authenticated read, so a
//! project that is not publicly visible lists as the credentials
//! see it and is swept like any other. A project the credentials
//! cannot see fails the sweep instead of reporting an unchecked
//! result.

use crate::credential_policy::SshObsClient;
use crate::factory::FACTORY_PROJECT;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::GiteaClient;
use geectl::membership::{
    MembershipClient, MembershipKind, MembershipsByPerson, SkippedMembership,
};
use geectl::obs::{
    BuildResult, JobHistoryEntry, PackageBuildStatus, ProjectMeta, Repository, Request,
    RequestAction, RequestSearch, RequestState, ResultsQuery,
};
use geectl::person::PersonBackend;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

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
fn check_sweep_deadline(deadline: Option<std::time::Instant>) -> Result<(), GeectlError> {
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
type MetaCache = HashMap<String, Option<ProjectMeta>>;

/// Accepted-request searches read during one sweep run, keyed
/// by package: the search names the package alone and the
/// project filter runs locally, so projects carrying the
/// same candidate package share one search.
type SearchCache = HashMap<String, Vec<Request>>;

/// The reads one sweep run shares across projects: project
/// metas, candidate-package searches, and the Factory
/// package list (fetched on first need).
#[derive(Default)]
struct SweepCaches {
    meta: MetaCache,
    search: SearchCache,
    factory: Option<HashSet<String>>,
}

/// The meta for `project` through `cache`: a cached meta is
/// returned as read earlier in the run; a cached not-found
/// answers `Ok(None)`; an uncached project is read once and
/// recorded either way. Any other read failure fails the
/// sweep and records nothing.
fn cached_project_meta(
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
const JOB_HISTORY_LIMIT: u32 = 200;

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
fn base_package(name: &str) -> &str {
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
fn cell_is_settled(cell: &BuildResult, project: &str) -> bool {
    cell.project == project
        && !cell.dirty
        && crate::scope::repository_is_settled_evidence(&cell.code)
}

/// One build-matrix entry: the architecture, whether the cell
/// carrying it is settled, and the package status.
type MatrixEntry = (String, bool, PackageBuildStatus);

/// The build matrix: (repository, base package) to the statuses
/// with the architecture each came from and whether the cell
/// carrying them is settled.
type BuildMatrix = HashMap<(String, String), Vec<MatrixEntry>>;

/// Settled failure evidence for one package in one repository: the
/// distinct failure codes, when every status for the package in the
/// repository is a failure code in a settled cell, and there is at
/// least one. Anything else — no status at all (missing), a neutral
/// or waiting status, a success, or any status in an unsettled cell
/// (dirty or waiting) — is unproven: the repository does not carry
/// settled failure evidence.
fn settled_failure_codes(entries: &[MatrixEntry]) -> Option<Vec<String>> {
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
enum SettledRepoState {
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

fn settled_repo_state(entries: Option<&[MatrixEntry]>) -> SettledRepoState {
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
fn repo_is_tumbleweed(repo: &Repository) -> bool {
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
fn repo_is_tumbleweed_resolved(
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
    fn derive(generated_unix: u64, projects: &[ProjectHygiene]) -> Self {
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
fn require_credentials(obs: &SshObsClient) -> Result<(), GeectlError> {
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
fn sweep_obsolete_repositories_with_meta(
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
fn ever_integrated(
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
struct BrokenSweep {
    long_broken: Vec<LongBrokenPackage>,
    broken: Vec<BrokenPackage>,
    dating_truncated: usize,
    partial_dating_truncated: usize,
    not_sustained_dating_truncated: usize,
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
fn date_failures(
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
fn sweep_long_broken_with_meta(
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

fn sweep_project_with_deadline(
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
fn reject_skipped_auth(skipped: &[SkippedMembership]) -> Result<(), GeectlError> {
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
fn lookup_maintained_projects(obs: &SshObsClient, login: &str) -> Result<Vec<String>, GeectlError> {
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
fn skipped_maintained_project_line(skipped: &SkippedMembership) -> String {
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
fn skipped_maintained_package_line(skipped: &SkippedMembership) -> String {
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
fn git_scope_skipped_project_line(project: &str, reason: &str) -> String {
    format!(
        "maintainer scope: skipped git-maintained project {}: {}",
        crate::notify::strip_newlines(project),
        crate::notify::strip_newlines(reason)
    )
}

/// The git-maintained packages for `login`: for each scmsync
/// devel project in the Factory devel mapping, read the
/// project's `_maintainership.json` once per pass and add the
/// packages listing the login — persons, and members of listed
/// `@`-groups (expanded through the OBS group read, cached per
/// pass, so a group is read once). The project scope of the
/// file does not bring packages into scope: like the OBS leg,
/// this leg is package-direct — a project maintainer is not a
/// package maintainer here, and the OBS leg reads project-level
/// roles the same way.
///
/// The devel mapping is the Factory devel-packages index, read
/// once per pass through geectl's memoized lookup: one index
/// fetch, then an in-memory lookup per Factory package. The
/// project's git repo resolves from the project meta's
/// `<scmsync>` URL first, falling back to a representative
/// package's scmsync URL (the forward gate's wiring); a
/// project with no resolvable repo is skipped with a stderr
/// note, not failed — there is no git file to read. A project
/// with no `_maintainership.json` contributes nothing and is
/// NOT a failure — the file is absent, not unreadable, like
/// the forward gate's abstain. Any other failed read (or a
/// failed group expansion) records the project in `failures`
/// with its mapped packages: the scope is partial, never
/// empty. `gitea` None (no Gitea token configured) records
/// one leg-level failure and returns no packages: the scope
/// cannot know the git half, and must say so instead of
/// silently dropping it.
/// When the caller could not build a client, pass the build
/// error as `gitea_error`: the leg-level failure carries it
/// instead of the no-token wording, so a configured token
/// whose client failed to build is not misreported.
/// Record one scope failure, once: the same undetermined
/// set can reach the lookup through two channels -- discovery
/// records an unreadable devel link as unresolved, and the
/// matched-names loop records the same failed alias again.
/// One fact, one warning, one entry; `GitScopeFailure`
/// compares by (project, packages, error), so only an exact
/// duplicate is skipped.
fn record_git_scope_failure(scope: &mut GitMaintainedScope, failure: GitScopeFailure) {
    if !scope.failures.contains(&failure) {
        eprintln!("{}", git_scope_failure_line(&failure));
        scope.failures.push(failure);
    }
}

pub fn lookup_git_maintained_packages(
    obs: &SshObsClient,
    gitea: Option<&GiteaClient>,
    gitea_error: Option<&str>,
    factory_packages: &[String],
    login: &str,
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
    for (project, packages) in &by_project {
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
                for failure in outcome.partial_failures {
                    record_git_scope_failure(&mut scope, failure);
                }
            }
            Err(failure) => {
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
struct GitProjectMaintained {
    packages: Vec<String>,
    partial_failures: Vec<GitScopeFailure>,
}

/// One repo a project's packages sync from: the endpoint, the
/// owner/repo, and the Factory packages whose sources live
/// there. A project whose packages sync from two repos has two
/// groups; a package's maintainership is read from its own
/// group's file, never from the first package's repo.
#[derive(Debug)]
struct GitRepoGroup {
    endpoint: crate::obs_gateway::ScmsyncEndpoint,
    owner: String,
    repo: String,
    packages: Vec<String>,
}

/// The resolved repo groups of a project, plus the packages
/// whose repo could not be resolved and the first error
/// remembered for them. The caller records the unresolved
/// packages as a partial failure — their git scope is unknown,
/// never silently absent.
#[derive(Debug)]
struct GitRepoGroups {
    groups: Vec<GitRepoGroup>,
    unresolved_packages: Vec<String>,
    unresolved_error: Option<String>,
}

/// A Factory package's devel resolution: the (project,
/// package) pair its devel link names, or None when it has no
/// devel mapping — cached per pass so a matched file name is
/// mapped back through the devel link at most once.
type DevelNameCache = HashMap<String, Result<Option<(String, String)>, String>>;

/// The per-pass caches the git leg threads through its project
/// calls: group members, maintainership files, and devel-name
/// resolutions. One struct keeps the call sites short and the
/// caches together for the pass. A failed read caches like a
/// success: the error is stored, so a failing repo or group is
/// read once per pass, not once per project — the caller still
/// records its own partial failure from the cached error, since
/// each project's undetermined set differs.
struct GitPassCaches {
    group_members: HashMap<String, Result<Vec<String>, String>>,
    files: HashMap<
        (String, String, String),
        Result<Option<geectl::maintainership::Maintainership>, String>,
    >,
    devel: DevelNameCache,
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
fn git_maintained_packages_for_project(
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
fn git_maintained_packages_for_group(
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
            .push(partial(group_packages, error));
    }
    if !mapping_failed.is_empty() {
        mapping_failed.sort();
        mapping_failed.dedup();
        outcome.partial_failures.push(partial(
            mapping_failed,
            mapping_failed_error.unwrap_or_default(),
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
fn affected_factory_packages(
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
fn resolve_devel_link(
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
fn devel_name_for_factory(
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
struct DevelMapping {
    found: Vec<String>,
    failed: Vec<String>,
    first_error: Option<String>,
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
fn factory_name_for_devel(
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
fn resolve_git_repo_groups(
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
    for package in packages {
        if crate::error::auth_rejection_noted() {
            if first_error.is_none() {
                first_error = Some(crate::error::auth_guard_error().to_string());
            }
            unresolved_packages.push(package.clone());
            continue;
        }
        // The scmsync URL is read under the devel name,
        // resolved through the cached devel link: a renamed
        // package syncs from its devel name, never its Factory
        // name. A link that cannot be read remembers its
        // failure and tries the next package, like a failed
        // scmsync read.
        let devel = match devel_name_for_factory(obs, project, package, devel_cache) {
            Ok(devel) => devel,
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e);
                }
                unresolved_packages.push(package.clone());
                continue;
            }
        };
        match obs.package_scmsync(None, project, &devel) {
            Ok(Some(url)) => match crate::obs_gateway::scmsync_owner_repo(&url) {
                Some((owner, repo)) => {
                    let endpoint = crate::obs_gateway::scmsync_endpoint(&url);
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
                        .push(package.clone());
                }
                None => {
                    if first_error.is_none() {
                        first_error = Some(format!(
                            "unparsable scmsync URL for package {project}/{package}"
                        ));
                    }
                    unresolved_packages.push(package.clone());
                }
            },
            Ok(None) => {}
            Err(e) => {
                if first_error.is_none() {
                    first_error = Some(e.to_string());
                }
                unresolved_packages.push(package.clone());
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

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::auth::Credentials;
    use geectl::obs::{JobHistoryEntry, PackageBuildStatus, Repository};

    fn repo_named(name: &str, paths: Vec<(String, String)>) -> Repository {
        Repository {
            name: name.to_string(),
            arch: vec!["x86_64".to_string()],
            paths,
            rebuild: None,
            block: None,
            linkedbuild: None,
            downloads: vec![],
            release_targets: vec![],
            hostsystem: vec![],
        }
    }

    fn status(package: &str, code: &str) -> PackageBuildStatus {
        PackageBuildStatus {
            package: package.to_string(),
            code: code.to_string(),
            details: None,
        }
    }

    fn job(code: &str, endtime: Option<u64>) -> JobHistoryEntry {
        job_full(code, endtime, None, None)
    }

    fn job_full(
        code: &str,
        endtime: Option<u64>,
        starttime: Option<u64>,
        readytime: Option<u64>,
    ) -> JobHistoryEntry {
        JobHistoryEntry {
            repository: None,
            arch: None,
            package: "foo".to_string(),
            rev: None,
            srcmd5: None,
            versrel: None,
            bcnt: None,
            readytime,
            starttime,
            endtime,
            code: code.to_string(),
            uri: None,
            workerid: None,
            hostarch: None,
            reason: None,
            verifymd5: None,
        }
    }

    #[test]
    fn aging_report_orders_oldest_first_with_buckets() {
        const DAY: u64 = 24 * 60 * 60;
        let now = 1_000 * DAY;
        let package = |name: &str, last_success_days_ago: Option<u64>| BrokenPackage {
            project: "devel:example".to_string(),
            package: name.to_string(),
            in_factory: true,
            disposition: BrokenDisposition::LongBroken,
            failures_dated: true,
            healthy_repositories: Vec::new(),
            failures: vec![
                RepoFailure {
                    repository: "openSUSE_Tumbleweed".to_string(),
                    codes: vec!["unresolvable".to_string(), "failed".to_string()],
                    last_success_unix: last_success_days_ago.map(|days| now - days * DAY),
                },
                RepoFailure {
                    repository: "openSUSE_Leap_15.6".to_string(),
                    codes: vec!["failed".to_string()],
                    // An older dated success in another counting
                    // repository does not lower the minimum age:
                    // the most recent success bounds it.
                    last_success_unix: last_success_days_ago.map(|days| now - (days + 30) * DAY),
                },
            ],
        };
        let report = HygieneReport::new(
            now,
            vec![ProjectHygiene {
                project: "devel:example".to_string(),
                obsolete_repositories: Vec::new(),
                long_broken_packages: Vec::new(),
                broken_packages: vec![
                    package("young", Some(100)),
                    package("undated", None),
                    package("ancient", Some(400)),
                    package("middle", Some(200)),
                    // A success dated after the report time is
                    // inconsistent evidence: age unknown.
                    BrokenPackage {
                        failures: vec![RepoFailure {
                            repository: "openSUSE_Tumbleweed".to_string(),
                            codes: vec!["failed".to_string()],
                            last_success_unix: Some(now + DAY),
                        }],
                        ..package("future", Some(10))
                    },
                    // Partial dating claims no age, however old
                    // the dated repository's success is.
                    BrokenPackage {
                        disposition: BrokenDisposition::NotSustained,
                        failures_dated: false,
                        ..package("partial", Some(400))
                    },
                ],
                dating_truncated: 3,
                partial_dating_truncated: 2,
                not_sustained_dating_truncated: 1,
            }],
        );
        let names: Vec<&str> = report
            .aging
            .entries
            .iter()
            .map(|entry| entry.package.as_str())
            .collect();
        assert_eq!(
            names,
            ["ancient", "middle", "young", "future", "partial", "undated"]
        );
        assert_eq!(report.aging.entries[0].min_age_days, Some(400));
        assert_eq!(report.aging.entries[3].min_age_days, None);
        assert_eq!(
            report.aging.entries[0].codes,
            ["failed".to_string(), "unresolvable".to_string()]
        );
        assert_eq!(report.aging.buckets.under_90_days, 0);
        assert_eq!(report.aging.buckets.days_90_to_179, 1);
        assert_eq!(report.aging.buckets.days_180_to_364, 1);
        assert_eq!(report.aging.buckets.days_365_plus, 1);
        assert_eq!(report.aging.buckets.unknown_age, 3);
        assert_eq!(report.aging.dating_truncated, 3);
        assert_eq!(report.aging.partial_dating_truncated, 2);
        assert_eq!(report.aging.not_sustained_dating_truncated, 1);
        assert_eq!(
            report.aging.entries[4].disposition,
            BrokenDisposition::NotSustained
        );
        assert_eq!(report.aging.entries[4].min_age_days, None);
    }

    #[test]
    fn aging_report_empty_without_findings() {
        let report = HygieneReport::new(1000, Vec::new());
        assert!(report.aging.entries.is_empty());
        assert_eq!(report.aging.buckets, BrokenAgingBuckets::default());
    }

    #[test]
    fn require_credentials_accepts_signature() {
        let http = crate::http::FakeHttpClient::new();
        let signature = SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Signature {
                username: "alice".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        assert!(require_credentials(&signature).is_ok());
    }

    #[test]
    fn failure_codes_are_exact() {
        assert!(is_failure_code("failed"));
        assert!(is_failure_code("unresolvable"));
        assert!(is_failure_code("broken"));
        assert!(!is_failure_code("succeeded"));
        assert!(!is_failure_code("disabled"));
        assert!(!is_failure_code("blocked"));
        assert!(is_success_code("succeeded"));
        assert!(!is_success_code("failed"));
    }

    #[test]
    fn settled_failure_needs_every_status_a_settled_failure() {
        let failed = |settled: bool| (String::from("x86_64"), settled, status("foo", "failed"));
        // One settled failure is evidence.
        assert_eq!(
            settled_failure_codes(&[failed(true)]),
            Some(vec!["failed".to_string()])
        );
        // No status at all is missing evidence.
        assert_eq!(settled_failure_codes(&[]), None);
        // A success vetoes, as does a neutral status.
        assert_eq!(
            settled_failure_codes(&[
                failed(true),
                (String::from("aarch64"), true, status("foo", "succeeded"),),
            ]),
            None
        );
        assert_eq!(
            settled_failure_codes(&[
                failed(true),
                (String::from("aarch64"), true, status("foo", "disabled"),),
            ]),
            None
        );
        // A failure in an unsettled cell vetoes.
        assert_eq!(settled_failure_codes(&[failed(false)]), None);
        // Distinct failure codes are collected in order.
        assert_eq!(
            settled_failure_codes(&[
                failed(true),
                (String::from("aarch64"), true, status("foo", "unresolvable"),),
            ]),
            Some(vec!["failed".to_string(), "unresolvable".to_string()])
        );
    }

    #[test]
    fn settled_repo_state_judges_healthy_only_on_settled_success() {
        let entry =
            |settled: bool, code: &str| (String::from("x86_64"), settled, status("foo", code));
        assert_eq!(settled_repo_state(None), SettledRepoState::Unproven);
        assert_eq!(settled_repo_state(Some(&[])), SettledRepoState::Unproven);
        assert_eq!(
            settled_repo_state(Some(&[entry(true, "failed")])),
            SettledRepoState::Failure(vec!["failed".to_string()])
        );
        // Success beside excluded/disabled architectures is
        // healthy; only excluded/disabled is no evidence.
        assert_eq!(
            settled_repo_state(Some(&[
                entry(true, "succeeded"),
                entry(true, "excluded"),
                entry(true, "disabled"),
            ])),
            SettledRepoState::Healthy
        );
        assert_eq!(
            settled_repo_state(Some(&[entry(true, "excluded")])),
            SettledRepoState::Unproven
        );
        // Mixed success/failure, waiting, and unsettled success
        // are all unproven, never healthy or partial evidence.
        assert_eq!(
            settled_repo_state(Some(&[entry(true, "succeeded"), entry(true, "failed"),])),
            SettledRepoState::Unproven
        );
        assert_eq!(
            settled_repo_state(Some(&[entry(true, "succeeded"), entry(true, "blocked"),])),
            SettledRepoState::Unproven
        );
        assert_eq!(
            settled_repo_state(Some(&[entry(false, "succeeded")])),
            SettledRepoState::Unproven
        );
    }

    #[test]
    fn base_package_strips_the_multibuild_flavor() {
        assert_eq!(base_package("foo"), "foo");
        assert_eq!(base_package("foo:flavor"), "foo");
    }

    fn cell(project: &str, code: &str, dirty: bool) -> BuildResult {
        BuildResult {
            project: project.to_string(),
            repository: "r".to_string(),
            arch: "x86_64".to_string(),
            code: code.to_string(),
            state: code.to_string(),
            dirty,
            details: None,
            statuses: vec![],
        }
    }

    #[test]
    fn cell_settled_needs_own_project_clean_and_not_waiting() {
        let project = "devel:languages:python";
        assert!(cell_is_settled(&cell(project, "published", false), project));
        assert!(!cell_is_settled(&cell(project, "published", true), project));
        // A scheduling cell still carries the previous build's
        // statuses, so it is not settled evidence either.
        assert!(!cell_is_settled(
            &cell(project, "scheduling", false),
            project
        ));
        assert!(!cell_is_settled(
            &cell("other:project", "published", false),
            project
        ));
        // A broken or excluded repository cell is OBS-side state:
        // never settled failure evidence, however clean.
        assert!(!cell_is_settled(&cell(project, "broken", false), project));
        assert!(!cell_is_settled(&cell(project, "excluded", false), project));
        // Published, unpublished, building and publishing prove
        // the repository state is known: unknown, locked,
        // dispatching, disabled, empty and unrecognized
        // repository codes are unsettled, however clean the
        // cell. Dirty unsettles a building repository too.
        assert!(!cell_is_settled(&cell(project, "building", true), project));
        assert!(cell_is_settled(
            &cell(project, "unpublished", false),
            project
        ));
        assert!(cell_is_settled(&cell(project, "building", false), project));
        assert!(cell_is_settled(
            &cell(project, "publishing", false),
            project
        ));
        for code in [
            "unknown",
            "locked",
            "dispatching",
            "disabled",
            "frobnicate",
            "",
        ] {
            assert!(
                !cell_is_settled(&cell(project, code, false), project),
                "{code:?}"
            );
        }
    }

    #[test]
    fn tumbleweed_is_the_factory_family_on_the_first_path() {
        // The Factory project itself, the Tumbleweed distribution
        // project, and every Factory subproject count — the ports,
        // the Legacy ports, the NonFree tree, and any future port
        // the prefix covers.
        for project in [
            "openSUSE:Factory",
            "openSUSE:Tumbleweed",
            "openSUSE:Factory:zSystems",
            "openSUSE:Factory:PowerPC",
            "openSUSE:Factory:ARM",
            "openSUSE:Factory:RISCV",
            "openSUSE:Factory:LegacyX86",
            "openSUSE:Factory:LegacyARM",
            "openSUSE:Factory:NonFree",
            "openSUSE:Factory:RISCV:NonFree",
            "openSUSE:Factory:LegacyX86:NonFree",
        ] {
            assert!(
                repo_is_tumbleweed(&repo_named(
                    "repo",
                    vec![(project.to_string(), "standard".to_string())]
                )),
                "{project} should count as Tumbleweed"
            );
        }
        assert!(!repo_is_tumbleweed(&repo_named(
            "openSUSE_Leap_15.6",
            vec![("openSUSE:Leap:15.6".to_string(), "standard".to_string())]
        )));
        // Slowroll is a distinct distribution, not Tumbleweed.
        assert!(!repo_is_tumbleweed(&repo_named(
            "openSUSE_Slowroll",
            vec![("openSUSE:Slowroll".to_string(), "standard".to_string())]
        )));
        assert!(!repo_is_tumbleweed(&repo_named("standard", vec![])));
        // Only the first path decides: a secondary Factory path on a
        // Leap repo does not make it Tumbleweed.
        assert!(!repo_is_tumbleweed(&repo_named(
            "openSUSE_Leap_15.6",
            vec![
                ("openSUSE:Leap:15.6".to_string(), "standard".to_string()),
                ("openSUSE:Factory".to_string(), "standard".to_string()),
            ]
        )));
        // And a Factory first path with a Leap second path is Tumbleweed.
        assert!(repo_is_tumbleweed(&repo_named(
            "openSUSE_Tumbleweed",
            vec![
                ("openSUSE:Tumbleweed".to_string(), "standard".to_string()),
                ("openSUSE:Leap:15.6".to_string(), "standard".to_string()),
            ]
        )));
    }

    #[test]
    fn branch_detection_is_exact() {
        assert!(is_branch_of(
            "devel:languages:python",
            "devel:languages:python"
        ));
        assert!(is_branch_of(
            "home:bob:branches:devel:languages:python",
            "devel:languages:python"
        ));
        assert!(is_branch_of(
            "home:bob:branches:home:bob:branches:devel:languages:python",
            "devel:languages:python"
        ));
        assert!(!is_branch_of(
            "devel:languages:ruby",
            "devel:languages:python"
        ));
        // A subproject of another project is not a branch of this one.
        assert!(!is_branch_of("bar:foo", "foo"));
        assert!(!is_branch_of(
            "home:other:branches:devel:languages:ruby",
            "devel:languages:python"
        ));
    }

    #[test]
    fn sustained_needs_no_success_in_threshold() {
        let now = 1_800_000_000u64;
        let cutoff = now - BROKEN_DURATION_SECS;
        // Last success just inside the threshold: not sustained.
        assert!(!sustained_broken(
            &[job("succeeded", Some(cutoff + 1))],
            now
        ));
        // Last success just outside: sustained.
        assert!(sustained_broken(&[job("succeeded", Some(cutoff - 1))], now));
        // Failures only, window reaching past the cutoff: sustained.
        assert!(sustained_broken(
            &[
                job("failed", Some(cutoff + 100)),
                job("failed", Some(cutoff - 100)),
            ],
            now
        ));
        // Failures only, window not reaching the cutoff: unproven.
        assert!(!sustained_broken(&[job("failed", Some(cutoff + 100))], now));
        // A success exactly at the cutoff counts as in the threshold:
        // not sustained (the boundary is exclusive).
        assert!(!sustained_broken(&[job("succeeded", Some(cutoff))], now));
        // A failure exactly at the cutoff with no success does not
        // reach past it: not sustained either.
        assert!(!sustained_broken(&[job("failed", Some(cutoff))], now));
        // No jobs at all: unproven.
        assert!(!sustained_broken(&[], now));
        // An undated success: unproven.
        assert!(!sustained_broken(&[job("succeeded", None)], now));
    }

    #[test]
    fn sustained_broken_trusts_newest_first() {
        let now = 1_800_000_000u64;
        let cutoff = now - BROKEN_DURATION_SECS;
        // Entries arrive newest-first:
        // the first success is the latest success, dated by its
        // endtime, and the window's reach is the earliest endtime.
        // The order is the contract, not a tolerance — an
        // oldest-first list is a geectl bug, and the job_history
        // contract test pins the order at the boundary.
        // The newest success is inside the threshold and an older
        // success is past it: not sustained.
        assert!(!sustained_broken(
            &[
                job("succeeded", Some(cutoff + 100)),
                job("succeeded", Some(cutoff - 100)),
                job("failed", Some(cutoff - 200)),
            ],
            now
        ));
        // Failures-only: the window reaches past the cutoff, so the
        // break is sustained.
        assert!(sustained_broken(
            &[
                job("failed", Some(cutoff + 100)),
                job("failed", Some(cutoff - 100)),
            ],
            now
        ));
        // An undated latest success vetoes: its time is unknown, so
        // the duration is unproven.
        assert!(!sustained_broken(
            &[job("succeeded", None), job("succeeded", Some(cutoff - 100)),],
            now
        ));
        // An undated entry last does not defeat the no-success
        // proof: an earlier entry past the cutoff already proves the
        // window reaches back.
        assert!(sustained_broken(
            &[
                job("failed", Some(cutoff + 100)),
                job("failed", Some(cutoff - 100)),
                job("failed", None),
            ],
            now
        ));
        // An endtime-less success vetoes even after a dated one:
        // it sorts last whatever its starttime is, so its time is
        // unknown and the duration is unproven. This is the
        // reachable mixed case (undated first can never arrive).
        assert!(!sustained_broken(
            &[job("succeeded", Some(cutoff - 100)), job("succeeded", None),],
            now
        ));
        // A success dated only by starttime vetoes too: only
        // endtime dates a success (the sort key).
        assert!(!sustained_broken(
            &[job_full("succeeded", None, Some(cutoff - 100), None)],
            now
        ));
        // The window's reach is the earliest endtime, not the tail
        // entry's starttime.
        assert!(sustained_broken(
            &[
                job("failed", Some(cutoff + 100)),
                job("failed", Some(cutoff - 100)),
                job_full("failed", None, Some(cutoff + 100), None),
            ],
            now
        ));
    }

    #[test]
    fn resolve_projects_prefers_cli_then_lookup_minus_exclusions() {
        use crate::config::load_config_text;
        // CLI wins over everything — and the lookup never runs.
        let cfg = load_config_text(
            "hygiene_projects:\n  - devel:languages:python\nhome_project: home:bob\n",
        )
        .unwrap();
        let never_called = |_: &str| -> Result<Vec<String>, String> {
            Err("lookup must not run for a CLI override".to_string())
        };
        assert_eq!(
            resolve_hygiene_projects(&cfg, &["home:bob".to_string()], None, &never_called).unwrap(),
            vec!["home:bob".to_string()]
        );
        // Otherwise the lookup supplies the list and the config
        // list excludes from it; the login reaches the lookup
        // trimmed.
        let lookup = |login: &str| {
            assert_eq!(login, "bob");
            Ok(vec![
                "home:bob".to_string(),
                "devel:languages:python".to_string(),
            ])
        };
        assert_eq!(
            resolve_hygiene_projects(&cfg, &[], Some("  bob  "), &lookup).unwrap(),
            vec!["home:bob".to_string()]
        );
        // An empty lookup sweeps nothing: a valid empty answer, not
        // a reason to fall back to the home project.
        let empty = |_: &str| Ok(Vec::new());
        assert!(
            resolve_hygiene_projects(&cfg, &[], Some("bob"), &empty)
                .unwrap()
                .is_empty()
        );
    }

    /// A project that is not publicly visible is swept: the
    /// package listing is geectl's authenticated read, so the
    /// listing URL is fetched with credentials, not anonymously.
    #[test]
    fn sweep_lists_a_private_project_with_credentials() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:bob/_meta",
                "<project name=\"home:bob\"><title>home:bob</title><repository name=\"standard\"><path project=\"openSUSE:Factory\" repository=\"snapshot\"/><arch>x86_64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/source/home:bob",
                "<directory name=\"home:bob\"><entry name=\"foo\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/build/home:bob/_result?multibuild=1&locallink=1",
                "<resultlist state=\"abc\"></resultlist>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let broken = sweep_long_broken(&obs, "home:bob", &HashSet::new(), 1_700_000_000)
            .expect("a private project lists and sweeps");
        assert!(broken.is_empty());
        assert!(
            http.authed_gets()
                .iter()
                .any(|url| url == "https://api.opensuse.org/source/home:bob"),
            "the package listing must carry credentials: {:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn resolve_projects_rejects_an_invalid_cli_project() {
        use crate::config::load_config_text;
        let cfg = load_config_text("").unwrap();
        let never_called = |_: &str| -> Result<Vec<String>, String> {
            Err("lookup must not run for a rejected CLI project".to_string())
        };
        for bad in ["..", ".", "---", "devel::foo", "devel:"] {
            let err = resolve_hygiene_projects(&cfg, &[bad.to_string()], None, &never_called)
                .unwrap_err();
            assert!(err.contains(bad), "invalid CLI project was not rejected");
        }
        // A valid CLI project still resolves.
        assert_eq!(
            resolve_hygiene_projects(&cfg, &["home:bob".to_string()], None, &never_called).unwrap(),
            vec!["home:bob".to_string()]
        );
    }

    #[test]
    fn maintained_projects_lookup_preserves_auth_kind() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=test",
                "<directory></directory>",
            )
            .with_status(
            "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27test%27&limit=1000&offset=0",
            401,
            "unauthorized",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let config = crate::config::Config::default();
        let err = resolve_hygiene_projects_for_obs(&config, &[], &obs).unwrap_err();
        assert_eq!(
            err,
            format!(
                "{MAINTAINED_PROJECTS_LOOKUP_FAILED}: {}",
                crate::error::AUTH_REJECTED_MARKER
            )
        );
        assert!(crate::error::auth_rejection_reason(&err).is_some());
    }

    #[test]
    fn resolve_projects_fails_closed_when_the_lookup_fails() {
        use crate::config::load_config_text;
        let cfg = load_config_text("").unwrap();
        let failing = |_: &str| Err(MAINTAINED_PROJECTS_LOOKUP_FAILED.to_string());
        let err = resolve_hygiene_projects(&cfg, &[], Some("bob"), &failing).unwrap_err();
        assert_eq!(err, MAINTAINED_PROJECTS_LOOKUP_FAILED);
    }

    #[test]
    fn skipped_maintained_project_line_names_the_reference_and_reason() {
        let line = skipped_maintained_project_line(&SkippedMembership {
            reference: "home:gone\n".to_string(),
            kind: ErrorKind::NotFound,
            error: "http status: 404 for https://api.opensuse.org/source/home:gone/_meta\n"
                .to_string(),
        });
        assert_eq!(
            line,
            "hygiene: skipped maintained project home:gone: http status: 404 for https://api.opensuse.org/source/home:gone/_meta"
        );
    }

    #[test]
    fn lookup_maintained_projects_skips_a_404_project_and_keeps_the_live_one() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"2\"><project name=\"home:bob\"><title>home:bob</title></project><project name=\"home:gone\"><title>home:gone</title></project></collection>",
            )
            .with(
                "https://api.opensuse.org/source/home:bob/_meta",
                "<project name=\"home:bob\"><person userid=\"bob\" role=\"maintainer\"/></project>",
            )
            .with_status(
                "https://api.opensuse.org/source/home:gone/_meta",
                404,
                "",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        // The 404 project is skipped, not failed: the lookup
        // succeeds with the live project only. The skip itself is
        // reported on stderr by the lookup (one line per skipped
        // project); stderr is not captured here, so the line's
        // shape is pinned by
        // `skipped_maintained_project_line_names_the_reference_and_reason`
        // above.
        assert_eq!(
            lookup_maintained_projects(&obs, "bob").unwrap(),
            vec!["home:bob".to_string()]
        );
    }

    #[test]
    fn lookup_maintained_projects_auth_skipped_item_fails_with_kind() {
        // A meta read-back skipped as AuthFailed is a rejected
        // credential, not a vanished project: the lookup fails
        // with the kind preserved and the rejection noted, so
        // the sweep stops instead of sweeping the partial list.
        let _ = crate::error::take_auth_rejection();
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"2\"><project name=\"home:bob\"><title>home:bob</title></project><project name=\"home:gone\"><title>home:gone</title></project></collection>",
            )
            .with(
                "https://api.opensuse.org/source/home:bob/_meta",
                "<project name=\"home:bob\"><person userid=\"bob\" role=\"maintainer\"/></project>",
            )
            .with_status(
                "https://api.opensuse.org/source/home:gone/_meta",
                401,
                "unauthorized",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let err = lookup_maintained_projects(&obs, "bob").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err}");
        assert!(crate::error::take_auth_rejection().is_some());
    }

    #[test]
    fn skipped_maintained_package_line_names_the_reference_and_reason() {
        let line = skipped_maintained_package_line(&SkippedMembership {
            reference: "devel:gone/gone\n".to_string(),
            kind: ErrorKind::NotFound,
            error: "http status: 404 for https://api.opensuse.org/source/devel:gone/gone/_meta\n"
                .to_string(),
        });
        assert_eq!(
            line,
            "maintainer scope: skipped maintained package devel:gone/gone: http status: 404 for https://api.opensuse.org/source/devel:gone/gone/_meta"
        );
    }

    #[test]
    fn lookup_maintained_packages_skips_a_404_package_and_keeps_the_live_one() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"2\"><package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package><package name=\"gone\" project=\"devel:gone\"><title>Gone</title></package></collection>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><person userid=\"bob\" role=\"maintainer\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:gone/gone/_meta",
                404,
                "",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        // The 404 package is skipped, not failed: the lookup
        // succeeds with the live package only. The skip itself is
        // reported on stderr by the lookup (one line per skipped
        // package); stderr is not captured here, so the line's
        // shape is pinned by
        // `skipped_maintained_package_line_names_the_reference_and_reason`
        // above.
        assert_eq!(
            lookup_maintained_packages(&obs, "bob").unwrap(),
            vec!["foo".to_string()]
        );
    }

    #[test]
    fn lookup_maintained_packages_auth_skipped_item_fails_with_kind() {
        let _ = crate::error::take_auth_rejection();
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=bob",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                "<collection matches=\"2\"><package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package><package name=\"gone\" project=\"devel:gone\"><title>Gone</title></package></collection>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/foo/_meta",
                "<package name=\"foo\" project=\"devel:foo\"><person userid=\"bob\" role=\"maintainer\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:gone/gone/_meta",
                401,
                "unauthorized",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let err = lookup_maintained_packages(&obs, "bob").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed, "{err}");
        assert!(crate::error::take_auth_rejection().is_some());
    }

    #[test]
    fn lookup_maintained_packages_admits_direct_and_group_grants() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group?login=alice",
                "<directory count=\"1\"><entry name=\"factory-maintainers\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=person%2F%40userid%3D%27alice%27%20or%20group%2F%40groupid%3D%27factory-maintainers%27&limit=1000&offset=0",
                "<collection matches=\"3\"><package name=\"howdy\" project=\"hardware\"><title>Howdy</title></package><package name=\"qux\" project=\"devel:foo\"><title>Qux</title></package><package name=\"nope\" project=\"devel:bar\"><title>Nope</title></package></collection>",
            )
            .with(
                "https://api.opensuse.org/source/hardware/howdy/_meta",
                "<package name=\"howdy\" project=\"hardware\"><person userid=\"alice\" role=\"maintainer\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/qux/_meta",
                "<package name=\"qux\" project=\"devel:foo\"><group groupid=\"factory-maintainers\" role=\"maintainer\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/nope/_meta",
                "<package name=\"nope\" project=\"devel:bar\"><person userid=\"alice\" role=\"reviewer\"/></package>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "alice");
        // howdy: a direct maintainer grant. qux: the grant sits
        // on factory-maintainers, a group alice belongs to.
        // nope: the search names it but its meta gives alice
        // only a reviewer role, so the role filter drops it. The
        // list sorts by project/name, not bare name, so qux
        // (devel:foo) precedes howdy (hardware).
        assert_eq!(
            lookup_maintained_packages(&obs, "alice").unwrap(),
            vec!["qux".to_string(), "howdy".to_string()]
        );
    }

    #[test]
    fn resolve_projects_rejects_an_invalid_login() {
        use crate::config::load_config_text;
        let cfg = load_config_text("").unwrap();
        let never_called = |_: &str| -> Result<Vec<String>, String> {
            Err("lookup must not run for a rejected login".to_string())
        };
        // The rejection stays; the value never reaches the error:
        // it is a credential, and the error is logged — the message
        // names the variable, never the login.
        for bad in ["foo/bar", "foo:bar"] {
            let err = resolve_hygiene_projects(&cfg, &[], Some(bad), &never_called).unwrap_err();
            assert_eq!(
                err,
                "invalid GEECTL_OBS_USERNAME: expected a valid OBS username"
            );
            assert!(!err.contains(bad), "error leaks the invalid login");
        }
    }

    #[test]
    fn resolve_projects_uses_the_login_shape_not_the_project_shape() {
        use crate::config::load_config_text;
        let cfg = load_config_text("").unwrap();
        // `valid_obs_login` is the server login shape, not the
        // project shape: a space is server-valid, so "bad login"
        // must resolve, while a single-character login is not
        // server-valid and must fail — the project shape would
        // have decided both the other way round.
        let lookup = |login: &str| {
            assert_eq!(login, "bad login");
            Ok(vec!["home:bad".to_string()])
        };
        assert_eq!(
            resolve_hygiene_projects(&cfg, &[], Some("bad login"), &lookup).unwrap(),
            vec!["home:bad".to_string()]
        );
        let never_called = |_: &str| -> Result<Vec<String>, String> {
            Err("lookup must not run for a rejected login".to_string())
        };
        let err = resolve_hygiene_projects(&cfg, &[], Some("a"), &never_called).unwrap_err();
        assert_eq!(
            err,
            "invalid GEECTL_OBS_USERNAME: expected a valid OBS username"
        );
    }

    #[test]
    fn resolve_projects_errors_with_no_login() {
        use crate::config::load_config_text;
        let cfg = load_config_text("").unwrap();
        let never_called = |_: &str| -> Result<Vec<String>, String> {
            Err("lookup must not run without a login".to_string())
        };
        // No login: an error, not a guessed project. Hermetic: the
        // login is passed explicitly, so the ambient environment
        // cannot change it. Explicit --project bypasses
        // discovery (below).
        let err = resolve_hygiene_projects(&cfg, &[], None, &never_called).unwrap_err();
        assert_eq!(err, MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY);
        assert!(err.contains("SSH-only"), "{err}");
        assert!(err.contains("GEECTL_OBS_SSH_KEY"), "{err}");
        // The shared diagnostic names no --project: the daemon
        // path has no such flag; the CLI hint adds it.
        assert!(!err.contains("--project"), "{err}");
        // A blank login is the same as unset.
        let err = resolve_hygiene_projects(&cfg, &[], Some("   "), &never_called).unwrap_err();
        assert_eq!(err, MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY);
        // The home project is no fallback either: the lookup is the
        // only source once the CLI is empty.
        let cfg = load_config_text("home_project: home:bob\n").unwrap();
        let err = resolve_hygiene_projects(&cfg, &[], None, &never_called).unwrap_err();
        assert_eq!(err, MISSING_LOGIN_FOR_MAINTAINED_PROJECT_DISCOVERY);
        // A bearer-only client cannot be built: the SSH-only
        // policy refuses the form at construction, so
        // discovery never presents it. Explicit --project
        // values present nothing and resolve as given on a
        // proven client.
        let http = crate::http::FakeHttpClient::new();
        let bearer_err = match SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            Credentials::Bearer {
                token: "probe-secret".into(),
            },
        ) {
            Ok(_) => panic!("Bearer client built"),
            Err(err) => err,
        };
        assert!(bearer_err.to_string().contains("SSH"), "{bearer_err}");
        assert!(!bearer_err.to_string().contains("probe-secret"));
        assert!(http.gets().is_empty());
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        assert_eq!(
            resolve_hygiene_projects_for_obs(&cfg, &["home:bob".to_string()], &obs).unwrap(),
            vec!["home:bob".to_string()]
        );
    }
    /// A package read failure is remembered while the remaining
    /// packages are tried: when none resolves, the project fails
    /// with the FIRST package's error, not a later one.
    #[test]
    fn resolve_git_repo_groups_remembers_first_package_error() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                500,
                "first boom",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                500,
                "second boom",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let err = resolve_git_repo_groups(
            &obs,
            "devel:bar",
            &["bar1".to_string(), "bar2".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("bar1"),
            "first package's error is remembered: {err}"
        );
        assert!(
            !err.contains("bar2"),
            "later package's error does not replace it: {err}"
        );
    }

    /// The remembered error does not fail the project when a later
    /// package resolves: the obsinfo fallback returns `url#revision`
    /// and the repo parses without the fragment. The resolving
    /// package's group is returned, and the failed package is
    /// reported as unresolved with the remembered error.
    #[test]
    fn resolve_git_repo_groups_later_package_resolving_beats_remembered_error() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                500,
                "boom",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar2\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let resolved = resolve_git_repo_groups(
            &obs,
            "devel:bar",
            &["bar1".to_string(), "bar2".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap();
        assert_eq!(resolved.groups.len(), 1);
        assert_eq!(resolved.groups[0].owner, "devel:bar");
        assert_eq!(resolved.groups[0].repo, "bar2");
        assert_eq!(resolved.groups[0].packages, vec!["bar2".to_string()]);
        assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
        assert!(
            resolved
                .unresolved_error
                .as_deref()
                .unwrap_or("")
                .contains("bar1"),
            "remembered error names the failed package: {:?}",
            resolved.unresolved_error
        );
    }

    /// An unparsable package URL is remembered like a read
    /// error: a later package that resolves still wins, and the
    /// remembered unparsable URL is reported for its package,
    /// not failed at once — and without the raw URL.
    #[test]
    fn resolve_git_repo_groups_unparsable_package_url_tried_next() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/onlyone\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar2\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let resolved = resolve_git_repo_groups(
            &obs,
            "devel:bar",
            &["bar1".to_string(), "bar2".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap();
        assert_eq!(resolved.groups.len(), 1);
        assert_eq!(resolved.groups[0].repo, "bar2");
        assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
        let error = resolved.unresolved_error.unwrap();
        assert!(
            error.contains("bar1") && error.contains("unparsable"),
            "first package's unparsable URL is remembered: {error}"
        );
        assert!(
            !error.contains("bar2"),
            "later package's error does not replace it: {error}"
        );
        assert!(
            !error.contains("src.opensuse.org/onlyone"),
            "error must not carry the raw URL: {error}"
        );
    }

    /// A malformed URL names no coordinates geectl accepts, so
    /// its package is unresolved instead of merging into the
    /// bare-path package's group and getting its scope decided
    /// by a read its URL never named.
    #[test]
    fn resolve_git_repo_groups_malformed_url_unresolved_bare_resolves() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: git@host/org/repo\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: org/repo\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let resolved = resolve_git_repo_groups(
            &obs,
            "devel:bar",
            &["bar1".to_string(), "bar2".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap();
        // The malformed URL names no coordinates geectl
        // accepts, so its package is unresolved (partial
        // failure) instead of grouping under a malformed
        // endpoint a read could be decided through; the bare
        // path resolves as its own group.
        assert_eq!(resolved.groups.len(), 1);
        let bare = resolved
            .groups
            .iter()
            .find(|group| group.endpoint == crate::obs_gateway::ScmsyncEndpoint::BarePath)
            .expect("bare-path group");
        assert_eq!(bare.packages, vec!["bar2".to_string()]);
        assert_eq!(resolved.unresolved_packages, vec!["bar1".to_string()]);
        assert!(resolved.unresolved_error.is_some());
    }

    /// When no package resolves, the remembered error is the
    /// FIRST package's unparsable URL, not a later one.
    #[test]
    fn resolve_git_repo_groups_unparsable_package_urls_fail_with_first() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/onlyone\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/alsone\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let err = resolve_git_repo_groups(
            &obs,
            "devel:bar",
            &["bar1".to_string(), "bar2".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap_err();
        assert!(
            err.contains("bar1") && err.contains("unparsable"),
            "first package's unparsable URL is remembered: {err}"
        );
        assert!(
            !err.contains("bar2"),
            "later package's error does not replace it: {err}"
        );
    }

    /// Two package-level repos in one project group separately:
    /// each package's repo is its own group, with its own
    /// packages — never the first package's repo for the whole
    /// project.
    #[test]
    fn resolve_git_repo_groups_split_two_package_repos() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar1/_meta",
                "<package name=\"bar1\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar1\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/bar2/_meta",
                "<package name=\"bar2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar2\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar1/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/one\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar2/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/two\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let resolved = resolve_git_repo_groups(
            &obs,
            "devel:bar",
            &["bar1".to_string(), "bar2".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap();
        assert_eq!(resolved.groups.len(), 2);
        assert_eq!(resolved.groups[0].repo, "one");
        assert_eq!(resolved.groups[0].packages, vec!["bar1".to_string()]);
        assert_eq!(resolved.groups[1].repo, "two");
        assert_eq!(resolved.groups[1].packages, vec!["bar2".to_string()]);
        assert!(resolved.unresolved_packages.is_empty());
        assert!(resolved.unresolved_error.is_none());
    }

    /// Two Factory aliases of one renamed devel package resolve
    /// through the devel name, not the Factory name: `foo` and
    /// `foo2` both devel-link to `devel:bar/bar`, and scmsync
    /// lives only on `bar`. Discovery must query
    /// `devel:bar/bar`, and the reverse mapping must return both
    /// aliases — not just the first.
    #[test]
    fn git_scope_two_aliases_of_a_renamed_devel_package_resolve() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nfoo2 devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
                "<package name=\"foo2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "foo2".to_string()],
            "alice",
        );
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(scope.packages, vec!["foo".to_string(), "foo2".to_string()]);
    }

    /// A rename listed in another repo group's file stays with
    /// its owning repo: `baz` devel-links to `devel:bar/qux`
    /// and syncs from repo-b, and the maintainership file of
    /// repo-a (foo's repo) still lists `qux` for the login --
    /// but repo-b's own file lists nothing, so the login gains
    /// nothing: one repo's file cannot put another repo's
    /// package in scope.
    #[test]
    fn git_scope_cross_group_rename_stays_with_owning_repo() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nbaz devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "baz".to_string()],
            "alice",
        );
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert!(
            scope.packages.is_empty(),
            "another repo's file must not put baz in scope: {:?}",
            scope.packages
        );
    }

    /// The same rename resolves through the owning repo: `baz`
    /// devel-links to `devel:bar/qux` and syncs from repo-b,
    /// and repo-b's own file lists `qux` for the login -- the
    /// listing in repo-a's file contributes nothing, but the
    /// owning repo's listing brings `baz` into scope.
    #[test]
    fn git_scope_cross_group_rename_resolves_through_owning_repo() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nbaz devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "baz".to_string()],
            "alice",
        );
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(scope.packages, vec!["baz".to_string()]);
    }

    /// Overlapping names across two files resolve through the
    /// owning repo only: repo-a's file lists `foo` and `qux`,
    /// repo-b's file lists `qux`; `foo` syncs from repo-a and
    /// `baz` (devel `qux`) from repo-b. Both enter scope --
    /// `foo` through repo-a, `baz` through repo-b -- and the
    /// `qux` listing in repo-a's file adds nothing on its own.
    #[test]
    fn git_scope_overlapping_names_across_two_files() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nbaz devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}, "qux": {"users": ["alice"], "groups": []}}}"#,
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"qux": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "baz".to_string()],
            "alice",
        );
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(scope.packages, vec!["baz".to_string(), "foo".to_string()]);
    }

    /// A failed read of the other repo's file fails only that
    /// repo's packages: repo-b's file 500s, so `baz` is
    /// reported partial with only its own packages, while `foo`
    /// still resolves through repo-a's file.
    #[test]
    fn git_scope_failed_other_repo_read_is_group_scoped() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nbaz devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/baz/_meta",
                "<package name=\"baz\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"qux\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/foo/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-a\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/qux/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/org/repo-b\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo-a/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
            )
            .with_status(
                "https://src.opensuse.org/api/v1/repos/org/repo-b/raw/_maintainership.json",
                500,
                "boom",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "baz".to_string()],
            "alice",
        );
        assert_eq!(scope.packages, vec!["foo".to_string()]);
        assert_eq!(scope.failures.len(), 1);
        assert_eq!(scope.failures[0].packages, vec!["baz".to_string()]);
    }

    /// Two Gitea instances on one host with different ports are
    /// different endpoints: a group on :8443 must not read its
    /// maintainership through a :9443 client, and must proceed
    /// through the :8443 one.
    #[test]
    fn git_scope_group_on_another_port_does_not_share_maintainership() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://host.example:8443/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let group = GitRepoGroup {
            endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
                "https://host.example:8443".to_string(),
            ),
            owner: "org".to_string(),
            repo: "repo".to_string(),
            packages: vec!["foo".to_string()],
        };
        // Wrong port: the leg must refuse, not read through the other instance.
        let wrong = GiteaClient::with_base(
            &http,
            "https://host.example:9443",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let mut caches = GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        };
        let outcome = git_maintained_packages_for_group(
            &obs,
            &wrong,
            "devel:bar",
            &group,
            "alice",
            &mut caches,
        );
        assert!(
            outcome.packages.is_empty(),
            "wrong-port client must not read the file: {:?}",
            outcome.packages
        );
        assert_eq!(outcome.partial_failures.len(), 1);
        assert!(
            outcome.partial_failures[0].error.contains("does not match"),
            "failure must name the host mismatch: {}",
            outcome.partial_failures[0].error
        );
        // Right port: the leg proceeds and maps foo.
        let right = GiteaClient::with_base(
            &http,
            "https://host.example:8443",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let mut caches = GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        };
        let outcome = git_maintained_packages_for_group(
            &obs,
            &right,
            "devel:bar",
            &group,
            "alice",
            &mut caches,
        );
        assert!(
            outcome.partial_failures.is_empty(),
            "failures: {:?}",
            outcome
                .partial_failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(outcome.packages, vec!["foo".to_string()]);
    }

    /// A group whose scmsync URL has a malformed explicit host
    /// never reads its maintainership: the endpoint is
    /// `Malformed`, not a bare path, even though the URL still
    /// parses coordinates (`git@host/...` has no separator colon
    /// but the bare-path rule reads owner/repo from it). The leg
    /// records a partial failure for the group's packages.
    #[test]
    fn git_scope_group_with_malformed_endpoint_does_not_read_maintainership() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let group = GitRepoGroup {
            endpoint: crate::obs_gateway::ScmsyncEndpoint::Malformed,
            owner: "org".to_string(),
            repo: "repo".to_string(),
            packages: vec!["foo".to_string()],
        };
        let client = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let mut caches = GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        };
        let outcome = git_maintained_packages_for_group(
            &obs,
            &client,
            "devel:bar",
            &group,
            "alice",
            &mut caches,
        );
        assert!(
            outcome.packages.is_empty(),
            "malformed-endpoint group must not read the file: {:?}",
            outcome.packages
        );
        assert_eq!(outcome.partial_failures.len(), 1);
        assert!(
            outcome.partial_failures[0].error.contains("malformed"),
            "failure must name the malformed endpoint: {}",
            outcome.partial_failures[0].error
        );
    }

    /// The reverse mapping returns every matching Factory alias:
    /// `foo` and `foo2` both devel-link to `devel:bar/bar`, so a
    /// file naming `bar` brings both into scope -- not just the
    /// first.
    #[test]
    fn factory_name_for_devel_returns_every_matching_factory_alias() {
        use crate::http::FakeHttpClient;
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
                "<package name=\"foo2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let mut cache = DevelNameCache::new();
        let mapping = factory_name_for_devel(
            &obs,
            "devel:bar",
            "bar",
            &["foo".to_string(), "foo2".to_string()],
            &mut cache,
        )
        .unwrap();
        assert_eq!(mapping.found, vec!["foo".to_string(), "foo2".to_string()]);
        assert!(mapping.failed.is_empty());
    }

    /// A rename target whose name collides with a Factory
    /// package of another project still expands its groups
    /// here: the filter must ask the devel link, not the
    /// index, whether the entry belongs to this project.
    /// `bar` is foo's devel name in devel:bar, and also a
    /// Factory package mapped to devel:other; alice reaches
    /// it only through the entry's @-group.
    #[test]
    fn git_scope_group_expansion_uses_the_devel_link_not_the_index() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nbar devel:other\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": [], "groups": ["team-x"]}}}"#,
            )
            .with(
                "https://api.opensuse.org/group/team-x",
                "<group><person userid=\"alice\"/></group>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://host.example",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let group = GitRepoGroup {
            endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
                "https://host.example:443".to_string(),
            ),
            owner: "org".to_string(),
            repo: "repo".to_string(),
            packages: vec!["foo".to_string()],
        };
        let mut caches = GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        };
        let outcome = git_maintained_packages_for_group(
            &obs,
            &gitea,
            "devel:bar",
            &group,
            "alice",
            &mut caches,
        );
        assert!(
            outcome.partial_failures.is_empty(),
            "failures: {:?}",
            outcome
                .partial_failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(outcome.packages, vec!["foo".to_string()]);
    }

    /// A default port spelled out on the scmsync side names
    /// the same endpoint as the bare client base: a project
    /// scmsync URL on :443 resolves through a bare client.
    /// Without effective-port normalisation the leg
    /// partial-fails on a host mismatch.
    #[test]
    fn git_scope_default_port_spelling_resolves_scmsync_side() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example:443/org/repo</scmsync></project>",
            )
            .with(
                "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://host.example",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope =
            lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(scope.packages, vec!["foo".to_string()]);
    }

    /// A default port spelled out on the client side names the
    /// same endpoint as the bare scmsync URL: a bare project
    /// scmsync URL resolves through a :443 client base.
    #[test]
    fn git_scope_default_port_spelling_resolves_client_side() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example/org/repo</scmsync></project>",
            )
            .with(
                "https://host.example:443/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://host.example:443",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope =
            lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(scope.packages, vec!["foo".to_string()]);
    }

    /// A leading-zero port on the client side names the same
    /// endpoint as its numeric spelling: a bare project scmsync
    /// URL resolves through a :0443 client base, because the
    /// parsed port is what compares, never the original
    /// spelling.
    #[test]
    fn git_scope_leading_zero_port_spelling_resolves_client_side() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title><scmsync>https://host.example/org/repo</scmsync></project>",
            )
            .with(
                "https://host.example:0443/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"foo": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://host.example:0443",
            Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .unwrap();
        let scope =
            lookup_git_maintained_packages(&obs, Some(&gitea), None, &["foo".to_string()], "alice");
        assert!(
            scope.failures.is_empty(),
            "failures: {:?}",
            scope
                .failures
                .iter()
                .map(|failure| failure.error.clone())
                .collect::<Vec<_>>()
        );
        assert_eq!(scope.packages, vec!["foo".to_string()]);
    }

    /// An alias whose devel link cannot be read is a partial
    /// failure, not a silent drop: `foo` and `foo2` both
    /// devel-link to `devel:bar/bar`, the file names `bar` for
    /// alice, and `foo2`'s Factory meta read 500s. The scope
    /// keeps `foo` and records `foo2` as failed.
    #[test]
    fn git_scope_alias_with_unreadable_link_is_partial_not_silent() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nfoo2 devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
                500,
                "boom",
            )
            .with(
                "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://host.example",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let group = GitRepoGroup {
            endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
                "https://host.example:443".to_string(),
            ),
            owner: "org".to_string(),
            repo: "repo".to_string(),
            packages: vec!["foo".to_string(), "foo2".to_string()],
        };
        let mut caches = GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        };
        let outcome = git_maintained_packages_for_group(
            &obs,
            &gitea,
            "devel:bar",
            &group,
            "alice",
            &mut caches,
        );
        assert_eq!(outcome.packages, vec!["foo".to_string()]);
        assert_eq!(outcome.partial_failures.len(), 1);
        assert_eq!(
            outcome.partial_failures[0].packages,
            vec!["foo2".to_string()]
        );
    }

    /// A devel-link error in the group-expansion filter expands
    /// optimistically instead of deferring to the index: `bar`
    /// is `foo`'s devel name in `devel:bar` and also a Factory
    /// package of `devel:other`, alice reaches it only through
    /// the entry's @team-x group, and `foo`'s Factory meta read
    /// 500s. The group fails closed with `foo` recorded, never
    /// silently dropped.
    #[test]
    fn git_scope_group_filter_link_error_expands_optimistically() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nbar devel:other\n",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                500,
                "boom",
            )
            .with(
                "https://host.example/api/v1/repos/org/repo/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": [], "groups": ["team-x"]}}}"#,
            )
            .with(
                "https://api.opensuse.org/group/team-x",
                "<group><person userid=\"alice\"/></group>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://host.example",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let group = GitRepoGroup {
            endpoint: crate::obs_gateway::ScmsyncEndpoint::Named(
                "https://host.example:443".to_string(),
            ),
            owner: "org".to_string(),
            repo: "repo".to_string(),
            packages: vec!["foo".to_string()],
        };
        let mut caches = GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        };
        let outcome = git_maintained_packages_for_group(
            &obs,
            &gitea,
            "devel:bar",
            &group,
            "alice",
            &mut caches,
        );
        assert!(outcome.packages.is_empty());
        assert_eq!(outcome.partial_failures.len(), 1);
        assert_eq!(
            outcome.partial_failures[0].packages,
            vec!["foo".to_string()]
        );
    }

    /// An unreadable alias is recorded exactly once on the
    /// package-scmsync path: `foo` and `foo2` both devel-link
    /// to `devel:bar/bar`, the file names `bar` for alice, and
    /// `foo2`'s Factory meta read 500s. Discovery already
    /// records the unreadable link as unresolved, so the
    /// matched-names loop must not record the same failed
    /// alias a second time -- one warning, one failure entry.
    #[test]
    fn git_scope_unreadable_alias_is_recorded_once_on_the_package_path() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:bar\nfoo2 devel:bar\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
                500,
                "boom",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/_meta",
                "<project name=\"devel:bar\"><title>devel:bar</title></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:bar/bar/_scmsync.obsinfo",
                "mtime: 1774534342\ncommit: abcdef1234567890abcdef1234567890abcdef12\nurl: https://src.opensuse.org/devel:bar/bar\nrevision: 345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2\n",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:bar/bar/raw/_maintainership.json",
                r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"bar": {"users": ["alice"], "groups": []}}}"#,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer { token: "t".into() },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "foo2".to_string()],
            "alice",
        );
        assert_eq!(scope.packages, vec!["foo".to_string()]);
        assert_eq!(scope.failures.len(), 1);
        assert_eq!(scope.failures[0].packages, vec!["foo2".to_string()]);
    }
    /// A failed maintainership read is cached like a success:
    /// two devel projects sharing one repo read the file once
    /// per pass, not once per project — while each project still
    /// records its own undetermined packages.
    #[test]
    fn git_scope_failed_file_read_is_cached_across_projects() {
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let http = large_traditional_scope_http().with_status(
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
            500,
            "boom",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".into(),
            },
        )
        .unwrap();
        let packages: Vec<String> = (0..30).map(|i| format!("pkg{i:02}")).collect();
        let scope = lookup_git_maintained_packages(&obs, Some(&gitea), None, &packages, "alice");
        assert!(
            scope.packages.is_empty(),
            "a failed file read contributes no packages: {:?}",
            scope.packages
        );
        assert_eq!(
            scope.failures.len(),
            2,
            "each project records its own undetermined packages: {:?}",
            scope.failures
        );
        assert_eq!(
            get_count(
                &http,
                "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json"
            ),
            1,
            "a failed file read must be read once per pass, not once per project"
        );
    }

    /// A failed group read is cached like a success: two devel
    /// projects sharing one repo and one `@`-group read the group
    /// once per pass, not once per project — while each project
    /// still records its own undetermined packages.
    #[test]
    fn git_scope_failed_group_read_is_cached_across_projects() {
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let packages: Vec<String> = (0..30).map(|i| format!("pkg{i:02}")).collect();
        let http = large_traditional_scope_http()
            .with(
                "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
                &maintainership_json_for(&packages, &[], &["team-x"]),
            )
            .with_status("https://api.opensuse.org/group/team-x", 500, "boom");
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".into(),
            },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(&obs, Some(&gitea), None, &packages, "alice");
        assert!(
            scope.packages.is_empty(),
            "a failed group read contributes no packages: {:?}",
            scope.packages
        );
        assert_eq!(
            scope.failures.len(),
            2,
            "each project records its own undetermined packages: {:?}",
            scope.failures
        );
        assert_eq!(
            get_count(&http, "https://api.opensuse.org/group/team-x"),
            1,
            "a failed group read must be read once per pass, not once per project"
        );
        assert_eq!(
            get_count(
                &http,
                "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json"
            ),
            1,
            "the shared file is read once per pass"
        );
    }

    /// The lookup work on a large traditional project is bounded
    /// by repos and groups, not by packages: thirty packages
    /// across two devel projects sharing one repo read the devel
    /// index once, each package meta once, each project meta
    /// once, and the shared file once.
    #[test]
    fn git_scope_large_traditional_project_bounds_package_lookups() {
        use geectl::auth::Credentials;
        use geectl::gitea::GiteaClient;
        let packages: Vec<String> = (0..30).map(|i| format!("pkg{i:02}")).collect();
        let http = large_traditional_scope_http().with(
            "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json",
            &maintainership_json_for(&packages, &["alice"], &[]),
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".into(),
            },
        )
        .unwrap();
        let scope = lookup_git_maintained_packages(&obs, Some(&gitea), None, &packages, "alice");
        assert_eq!(scope.packages, packages);
        assert!(scope.failures.is_empty(), "failures: {:?}", scope.failures);
        assert_eq!(
            get_count(
                &http,
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages"
            ),
            1,
            "the devel index is fetched once per pass"
        );
        assert_eq!(
            get_count(
                &http,
                "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json"
            ),
            1,
            "the shared file is read once per pass"
        );
        for i in 0..30 {
            assert_eq!(
                get_count(
                    &http,
                    &format!("https://api.opensuse.org/source/openSUSE:Factory/pkg{i:02}/_meta")
                ),
                1,
                "package pkg{i:02} meta is read once per pass"
            );
        }
        for project in ["devel:bar", "devel:baz"] {
            assert_eq!(
                get_count(
                    &http,
                    &format!("https://api.opensuse.org/source/{project}/_meta")
                ),
                1,
                "project {project} meta is read once per pass"
            );
        }
    }

    /// The fake HTTP reads for one URL, across the plain, authed
    /// and bearer lists: the transport a call takes must not
    /// matter to a lookup count.
    fn get_count(http: &crate::http::FakeHttpClient, url: &str) -> usize {
        http.gets()
            .iter()
            .chain(http.authed_gets().iter())
            .chain(http.bearer_gets().iter())
            .filter(|got| got.as_str() == url)
            .count()
    }

    /// A `_maintainership.json` body naming every package in
    /// `packages` with the same users and groups.
    fn maintainership_json_for(packages: &[String], users: &[&str], groups: &[&str]) -> String {
        let users = users
            .iter()
            .map(|user| format!("\"{user}\""))
            .collect::<Vec<_>>()
            .join(",");
        let groups = groups
            .iter()
            .map(|group| format!("\"{group}\""))
            .collect::<Vec<_>>()
            .join(",");
        let entries = packages
            .iter()
            .map(|name| format!("\"{name}\": {{\"users\": [{users}], \"groups\": [{groups}]}}"))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"header\": {{\"document\": \"obs-maintainers\", \"version\": \"1.0\"}}, \"project\": {{\"users\": [], \"groups\": []}}, \"packages\": {{{entries}}}}}"
        )
    }

    /// The canned HTTP state for a large traditional project:
    /// thirty Factory packages across two devel projects sharing
    /// one repo — the devel index, each package's devel link
    /// (unrenamed), and each project's scmsync to the shared
    /// repo. The maintainership file itself is canned per test.
    fn large_traditional_scope_http() -> crate::http::FakeHttpClient {
        use crate::http::FakeHttpClient;
        let mut http = FakeHttpClient::new();
        let mut index = String::new();
        for i in 0..15 {
            index.push_str(&format!("pkg{i:02} devel:bar\n"));
        }
        for i in 15..30 {
            index.push_str(&format!("pkg{i:02} devel:baz\n"));
        }
        http = http.with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            &index,
        );
        for i in 0..30 {
            let project = if i < 15 { "devel:bar" } else { "devel:baz" };
            http = http.with(
                &format!("https://api.opensuse.org/source/openSUSE:Factory/pkg{i:02}/_meta"),
                &format!(
                    "<package name=\"pkg{i:02}\" project=\"openSUSE:Factory\"><devel project=\"{project}\" package=\"pkg{i:02}\"/></package>"
                ),
            );
        }
        for project in ["devel:bar", "devel:baz"] {
            http = http.with(
                &format!("https://api.opensuse.org/source/{project}/_meta"),
                &format!(
                    "<project name=\"{project}\"><title>{project}</title><scmsync>https://src.opensuse.org/org/repo</scmsync></project>"
                ),
            );
        }
        http
    }

    // ---- Mutants batch: direct unit coverage for the sweeps and
    // git-scope helpers the integration suite exercises only
    // through the public entry points. ----

    const MUT_NOW: u64 = 1_800_000_000;
    // 90 days in seconds, spelled out so the fixtures do not move
    // with the constant they help pin.
    const MUT_CUTOFF: u64 = MUT_NOW - 7_776_000;

    fn mut_path(project: &str, repo: &str) -> (String, String) {
        (project.to_string(), repo.to_string())
    }

    fn mut_meta(name: &str, repositories: Vec<Repository>) -> ProjectMeta {
        ProjectMeta {
            name: name.to_string(),
            kind: None,
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel: None,
            persons: Vec::new(),
            groups: Vec::new(),
            repositories,
            maintenance: Vec::new(),
        }
    }

    fn mut_meta_url(project: &str) -> String {
        format!("https://api.opensuse.org/source/{project}/_meta")
    }

    fn mut_meta_xml(name: &str, repos: &[(&str, &[(&str, &str)])]) -> String {
        let mut out = format!("<project name=\"{name}\">");
        for (repo, paths) in repos {
            out.push_str(&format!("<repository name=\"{repo}\">"));
            for (path_project, path_repo) in *paths {
                out.push_str(&format!(
                    "<path project=\"{path_project}\" repository=\"{path_repo}\"/>"
                ));
            }
            out.push_str("<arch>x86_64</arch></repository>");
        }
        out.push_str("</project>");
        out
    }

    fn mut_search_url(package: &str) -> String {
        format!(
            "https://api.opensuse.org/search/request?match=source%5B%40package%3D%27{package}%27%5D%20and%20state%5B%40name%3D%27accepted%27%5D%20and%20action%5B%40type%3D%27submit%27%5D"
        )
    }

    fn mut_accepted_xml(source_project: &str, package: &str) -> String {
        format!(
            "<collection matches=\"1\"><request id=\"1400001\" creator=\"bob\"><action type=\"submit\"><source project=\"{source_project}\" package=\"{package}\"/><target project=\"openSUSE:Factory\" package=\"{package}\"/></action><state name=\"accepted\" who=\"factory-auto\" when=\"2026-01-01T00:00:00\"/></request></collection>"
        )
    }

    #[test]
    fn broken_duration_is_ninety_days_in_seconds() {
        assert_eq!(BROKEN_DURATION_DAYS, 90);
        assert_eq!(BROKEN_DURATION_SECS, 7_776_000);
    }

    #[test]
    fn require_credentials_refuses_refused_forms() {
        // The construction seam judges the credential form
        // itself: a Basic pair, a Bearer key, and a
        // blank-username Signature are refused before a
        // client exists, so a caller that resolved around a
        // policy boundary still cannot sweep with a refused
        // form. `None` and a bare SSH key keep geectl's
        // MissingCredentials refusal. The hygiene gate
        // re-checks the proven client as defense in depth.
        let http = crate::http::FakeHttpClient::new();
        for credentials in [
            Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".into(),
            },
            Credentials::Bearer {
                token: "probe-secret".into(),
            },
            Credentials::Signature {
                username: "  ".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let err = match SshObsClient::with_base_and_credentials(
                &http,
                "https://api.opensuse.org",
                credentials,
            ) {
                Ok(_) => panic!("refused form built a client"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
        }
        assert!(http.gets().is_empty());
        assert!(http.authed_gets().is_empty());
        assert!(http.bearer_gets().is_empty());
        for credentials in [
            Credentials::None,
            Credentials::SshKey {
                path: "id_ed25519".into(),
            },
        ] {
            let err = match SshObsClient::with_base_and_credentials(
                &http,
                "https://api.opensuse.org",
                credentials,
            ) {
                Ok(_) => panic!("client built without usable credentials"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        }
    }

    #[test]
    fn hygiene_discovery_and_maintainer_lookups_refuse_refused_forms() {
        // Defense in depth at the construction seam: a
        // refused form (Basic, Bearer, blank Signature) cannot
        // build the client maintained-project discovery or
        // either maintainer-scope lookup leg takes, so the
        // refused credential is never presented through them.
        for credentials in [
            Credentials::Basic {
                username: "bob".to_string(),
                password: "probe-secret".into(),
            },
            Credentials::Bearer {
                token: "probe-secret".into(),
            },
            Credentials::Signature {
                username: "  ".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let http = crate::http::FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/group?login=bob",
                    "<directory></directory>",
                )
                .with(
                    "https://api.opensuse.org/search/project?match=person%2F%40userid%3D%27bob%27&limit=1000&offset=0",
                    "<collection matches=\"1\"><project name=\"home:bob\"><title>home:bob</title></project></collection>",
                )
                .with(
                    "https://api.opensuse.org/source/home:bob/_meta",
                    "<project name=\"home:bob\"><person userid=\"bob\" role=\"maintainer\"/></project>",
                );
            let err = match SshObsClient::with_base_and_credentials(
                &http,
                "https://api.opensuse.org",
                credentials,
            ) {
                Ok(_) => panic!("refused form built a client"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::ConfigError, "{err}");
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
            assert!(http.gets().is_empty(), "presented: {:?}", http.gets());
            assert!(
                http.authed_gets().is_empty(),
                "presented: {:?}",
                http.authed_gets()
            );
            assert!(
                http.bearer_gets().is_empty(),
                "presented: {:?}",
                http.bearer_gets()
            );
        }
    }

    #[test]
    fn repo_is_tumbleweed_resolved_follows_only_own_tree_indirection() {
        let http = crate::http::FakeHttpClient::new().with(
            &mut_meta_url("devel:foo:backports"),
            &mut_meta_xml(
                "devel:foo:backports",
                &[
                    ("other", &[("openSUSE:Leap:15.6", "standard")]),
                    ("py315", &[("openSUSE:Tumbleweed", "standard")]),
                ],
            ),
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let project = "devel:foo";
        // Direct targets decide at once, and a pathless repo is
        // non-Tumbleweed.
        let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
        assert!(
            repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("tw", vec![mut_path("openSUSE:Tumbleweed", "standard")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
        assert!(
            !repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
        assert!(
            !repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("bare", vec![]),
                &mut cache,
                None
            )
            .unwrap()
        );
        // Indirection through a subproject resolves transitively:
        // the referenced repo is `py315`, not the first repo in
        // the target meta.
        assert!(
            repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("py315", vec![mut_path("devel:foo:backports", "py315")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
        // The fetched target meta is cached: a second walk over
        // the same indirection reads nothing again.
        let fetched = get_count(&http, &mut_meta_url("devel:foo:backports"));
        assert!(
            repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("py315", vec![mut_path("devel:foo:backports", "py315")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
        assert_eq!(
            get_count(&http, &mut_meta_url("devel:foo:backports")),
            fetched
        );
        // Indirection through the project itself resolves too.
        let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
        cache.insert(
            project.to_string(),
            Some(mut_meta(
                project,
                vec![
                    repo_named("a", vec![mut_path(project, "b")]),
                    repo_named("b", vec![mut_path("openSUSE:Factory", "standard")]),
                ],
            )),
        );
        assert!(
            repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("a", vec![mut_path(project, "b")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
        // A referenced repo missing from the target counts the
        // repo (non-Tumbleweed, fail-closed).
        let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
        cache.insert(
            "devel:foo:backports".to_string(),
            Some(mut_meta(
                "devel:foo:backports",
                vec![repo_named(
                    "other",
                    vec![mut_path("openSUSE:Tumbleweed", "standard")],
                )],
            )),
        );
        assert!(
            !repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("gone", vec![mut_path("devel:foo:backports", "py315")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
        // A cycle counts the repo instead of looping.
        let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
        cache.insert(
            project.to_string(),
            Some(mut_meta(
                project,
                vec![repo_named(
                    "loop",
                    vec![mut_path("devel:foo:backports", "loop")],
                )],
            )),
        );
        cache.insert(
            "devel:foo:backports".to_string(),
            Some(mut_meta(
                "devel:foo:backports",
                vec![repo_named("loop", vec![mut_path(project, "loop")])],
            )),
        );
        assert!(
            !repo_is_tumbleweed_resolved(
                &obs,
                project,
                &repo_named("loop", vec![mut_path("devel:foo:backports", "loop")]),
                &mut cache,
                None,
            )
            .unwrap()
        );
    }

    #[test]
    fn repo_is_tumbleweed_resolved_missing_target_counts_server_error_fails() {
        let project = "devel:foo";
        let repo = repo_named("py315", vec![mut_path("devel:foo:backports", "py315")]);
        // A 404 target is unresolvable indirection: the repo
        // counts as non-Tumbleweed and the miss is cached.
        let http = crate::http::FakeHttpClient::new().with_status(
            &mut_meta_url("devel:foo:backports"),
            404,
            "",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
        assert!(!repo_is_tumbleweed_resolved(&obs, project, &repo, &mut cache, None).unwrap());
        assert_eq!(cache.get("devel:foo:backports"), Some(&None));
        // Any other read failure fails loudly, never as a
        // silently counted repo.
        let http = crate::http::FakeHttpClient::new().with_status(
            &mut_meta_url("devel:foo:backports"),
            500,
            "boom",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let mut cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
        assert!(repo_is_tumbleweed_resolved(&obs, project, &repo, &mut cache, None).is_err());
    }

    fn mut_submit(source_project: &str, source_package: &str) -> RequestAction {
        RequestAction::Submit {
            source_project: source_project.to_string(),
            source_package: source_package.to_string(),
            source_rev: None,
            target_project: Some("openSUSE:Factory".to_string()),
            target_package: Some(source_package.to_string()),
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        }
    }

    fn mut_request(actions: Vec<RequestAction>) -> Request {
        Request {
            id: 1400001,
            creator: "bob".to_string(),
            title: None,
            description: String::new(),
            actions,
            action_diffs: Vec::new(),
            priority: None,
            state: geectl::obs::RequestStateInfo {
                name: RequestState::Accepted,
                who: "factory-auto".to_string(),
                when: "2026-01-01T00:00:00".to_string(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: String::new(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        }
    }

    #[test]
    fn request_integrated_package_needs_submit_of_this_package_from_this_project() {
        let project = "devel:foo";
        assert!(request_integrated_package(
            &mut_request(vec![mut_submit(project, "foo")]),
            project,
            "foo"
        ));
        assert!(request_integrated_package(
            &mut_request(vec![mut_submit("home:bob:branches:devel:foo", "foo")]),
            project,
            "foo"
        ));
        // Same package from another project is not integration
        // out of this one, and another package from this project
        // is not integration of this package: both halves matter.
        assert!(!request_integrated_package(
            &mut_request(vec![mut_submit("devel:bar", "foo")]),
            project,
            "foo"
        ));
        assert!(!request_integrated_package(
            &mut_request(vec![mut_submit(project, "bar")]),
            project,
            "foo"
        ));
        // A non-submit action never integrates, and any matching
        // action among several counts.
        assert!(!request_integrated_package(
            &mut_request(vec![RequestAction::Delete {
                target_project: project.to_string(),
                target_package: Some("foo".to_string()),
                target_repository: None,
            }]),
            project,
            "foo"
        ));
        assert!(!request_integrated_package(
            &mut_request(vec![]),
            project,
            "foo"
        ));
        assert!(request_integrated_package(
            &mut_request(vec![
                mut_submit("devel:bar", "foo"),
                mut_submit(project, "foo"),
            ]),
            project,
            "foo"
        ));
    }

    #[test]
    fn ever_integrated_reads_the_accepted_submit_search() {
        let project = "devel:foo";
        let empty = crate::http::FakeHttpClient::new().with(
            &mut_search_url("foo"),
            "<collection matches=\"0\"></collection>",
        );
        let obs = crate::test_support::test_obs_client_as(&empty, "bob");
        assert!(!ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());

        let branch = crate::http::FakeHttpClient::new().with(
            &mut_search_url("foo"),
            &mut_accepted_xml("home:bob:branches:devel:foo", "foo"),
        );
        let obs = crate::test_support::test_obs_client_as(&branch, "bob");
        assert!(ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());

        // An accepted request for the same package out of another
        // project, or for another package out of this project,
        // does not count.
        let other_project = crate::http::FakeHttpClient::new().with(
            &mut_search_url("foo"),
            &mut_accepted_xml("devel:bar", "foo"),
        );
        let obs = crate::test_support::test_obs_client_as(&other_project, "bob");
        assert!(!ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());
        let other_package = crate::http::FakeHttpClient::new()
            .with(&mut_search_url("foo"), &mut_accepted_xml(project, "bar"));
        let obs = crate::test_support::test_obs_client_as(&other_package, "bob");
        assert!(!ever_integrated(&obs, &mut SearchCache::new(), project, "foo").unwrap());

        let failing =
            crate::http::FakeHttpClient::new().with_status(&mut_search_url("foo"), 500, "boom");
        let obs = crate::test_support::test_obs_client_as(&failing, "bob");
        assert!(ever_integrated(&obs, &mut SearchCache::new(), project, "foo").is_err());
    }

    #[test]
    fn sweep_obsolete_with_meta_flags_missing_project_and_repository_only() {
        let project = "devel:foo";
        let meta = mut_meta(
            project,
            vec![
                repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
                repo_named("gone", vec![mut_path("openSUSE:Leap:15.5", "standard")]),
                repo_named("sle", vec![mut_path("SUSE:SLE-15-SP5:Update", "standard")]),
                repo_named("self", vec![mut_path(project, "leap")]),
                repo_named(
                    "multi",
                    vec![
                        mut_path("openSUSE:Leap:15.6", "standard"),
                        mut_path("openSUSE:Leap:15.5", "standard"),
                    ],
                ),
            ],
        );
        let http = crate::http::FakeHttpClient::new()
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with_status(&mut_meta_url("openSUSE:Leap:15.5"), 404, "")
            .with(
                &mut_meta_url("SUSE:SLE-15-SP5:Update"),
                &mut_meta_xml("SUSE:SLE-15-SP5:Update", &[("update", &[])]),
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let findings = sweep_obsolete_repositories_with_meta(
            &obs,
            project,
            &meta,
            &mut MetaCache::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            findings,
            vec![
                ObsoleteRepository {
                    project: project.to_string(),
                    repository: "gone".to_string(),
                    path_project: "openSUSE:Leap:15.5".to_string(),
                    path_repository: "standard".to_string(),
                    reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                    total_paths: 1,
                },
                ObsoleteRepository {
                    project: project.to_string(),
                    repository: "multi".to_string(),
                    path_project: "openSUSE:Leap:15.5".to_string(),
                    path_repository: "standard".to_string(),
                    reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                    total_paths: 2,
                },
                ObsoleteRepository {
                    project: project.to_string(),
                    repository: "sle".to_string(),
                    path_project: "SUSE:SLE-15-SP5:Update".to_string(),
                    path_repository: "standard".to_string(),
                    reason: "target repository does not exist in target project".to_string(),
                    total_paths: 1,
                },
            ]
        );
        // Each distinct target is read once however many paths
        // name it, and the swept project's own meta is never
        // re-fetched for the self path.
        assert_eq!(get_count(&http, &mut_meta_url("openSUSE:Leap:15.5")), 1);
        assert_eq!(get_count(&http, &mut_meta_url(project)), 0);
    }

    #[test]
    fn sweep_obsolete_fails_loudly_on_target_server_error_and_reads_meta() {
        let project = "devel:foo";
        // A 500 reading a target is not a missing target.
        let meta = mut_meta(
            project,
            vec![repo_named(
                "gone",
                vec![mut_path("openSUSE:Leap:15.5", "standard")],
            )],
        );
        let http = crate::http::FakeHttpClient::new().with_status(
            &mut_meta_url("openSUSE:Leap:15.5"),
            500,
            "boom",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        assert!(
            sweep_obsolete_repositories_with_meta(
                &obs,
                project,
                &meta,
                &mut MetaCache::new(),
                None
            )
            .is_err()
        );
        // The public sweep fetches the project meta itself and
        // reports the same finding.
        let http = crate::http::FakeHttpClient::new()
            .with(
                &mut_meta_url(project),
                &mut_meta_xml(project, &[("gone", &[("openSUSE:Leap:15.5", "standard")])]),
            )
            .with_status(&mut_meta_url("openSUSE:Leap:15.5"), 404, "");
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let findings = sweep_obsolete_repositories(&obs, project).unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].repository, "gone");
        assert_eq!(findings[0].reason, AMBIGUOUS_TARGET_PROJECT_REASON);
    }

    fn mut_jobhist_url(repo: &str, package: &str) -> String {
        format!(
            "https://api.opensuse.org/build/devel:foo/{repo}/x86_64/_jobhistory?package={package}&limit=200"
        )
    }

    fn mut_jobhist_xml(jobs: &[(&str, u64)]) -> String {
        let mut out = String::from("<jobhistlist>");
        for (code, endtime) in jobs {
            out.push_str(&format!(
                "<jobhist repository=\"r\" arch=\"x86_64\" package=\"p\" endtime=\"{endtime}\" code=\"{code}\"/>"
            ));
        }
        out.push_str("</jobhistlist>");
        out
    }

    /// Canned state for the long-broken unit scenarios: project
    /// `devel:foo` with a Leap repo and a Tumbleweed repo,
    /// packages `foo` (devel-only) and `bar` (in Factory), old
    /// failure histories everywhere and no accepted requests.
    /// A test overrides one canned answer by re-canning its URL.
    fn mut_long_broken_http(results: &str) -> crate::http::FakeHttpClient {
        let old = mut_jobhist_xml(&[("failed", MUT_CUTOFF - 1000)]);
        crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:foo",
                "<directory><entry name=\"foo\"/><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
                results,
            )
            .with(&mut_jobhist_url("leap", "foo"), &old)
            .with(&mut_jobhist_url("tw", "foo"), &old)
            .with(&mut_jobhist_url("leap", "bar"), &old)
            .with(&mut_jobhist_url("tw", "bar"), &old)
            .with(
                &mut_search_url("foo"),
                "<collection matches=\"0\"></collection>",
            )
            .with(
                &mut_search_url("bar"),
                "<collection matches=\"0\"></collection>",
            )
    }

    fn mut_long_broken_meta() -> ProjectMeta {
        mut_meta(
            "devel:foo",
            vec![
                repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
                repo_named("tw", vec![mut_path("openSUSE:Tumbleweed", "standard")]),
            ],
        )
    }

    fn mut_cell_xml(repo: &str, project: &str, code: &str, statuses: &[(&str, &str)]) -> String {
        let mut out = format!(
            "<result project=\"{project}\" repository=\"{repo}\" arch=\"x86_64\" code=\"{code}\" state=\"{code}\" dirty=\"false\">"
        );
        for (package, status) in statuses {
            out.push_str(&format!(
                "<status package=\"{package}\" code=\"{status}\"/>"
            ));
        }
        out.push_str("</result>");
        out
    }

    #[test]
    fn sweep_long_broken_counts_tumbleweed_only_for_factory_packages() {
        // Both packages fail in both repos. A success cell from
        // another project and a broken-repository cell in the
        // Leap repo carry no evidence about this project and
        // must not veto either listing.
        let results = format!(
            "<resultlist state=\"abc\">{}{}{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
            mut_cell_xml("leap", "other:proj", "published", &[("foo", "succeeded")]),
            mut_cell_xml("leap", "devel:foo", "broken", &[("bar", "failed")]),
        );
        let http = mut_long_broken_http(&results);
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let broken = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(factory.clone()),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        let broken = broken.long_broken;
        assert_eq!(broken.len(), 2, "{broken:?}");
        // foo is devel-only: Tumbleweed does not count for it.
        assert_eq!(broken[0].package, "bar");
        assert!(broken[0].in_factory);
        assert_eq!(
            broken[0]
                .failures
                .iter()
                .map(|failure| failure.repository.as_str())
                .collect::<Vec<_>>(),
            vec!["leap", "tw"]
        );
        assert_eq!(broken[1].package, "foo");
        assert!(!broken[1].in_factory);
        assert_eq!(
            broken[1]
                .failures
                .iter()
                .map(|failure| failure.repository.as_str())
                .collect::<Vec<_>>(),
            vec!["leap"]
        );
        assert_eq!(broken[1].failures[0].codes, vec!["failed".to_string()]);
        assert_eq!(broken[1].failures[0].last_success_unix, None);
    }

    #[test]
    fn aging_surfaces_integrated_and_not_sustained_broken_packages() {
        // foo and bar both fail in every counting repository.
        // foo was integrated once, bar succeeded inside the
        // threshold: neither is long-broken, but both are
        // currently broken everywhere and the aging view must
        // surface them instead of discarding them at the veto.
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "unresolvable"), ("bar", "failed")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "unresolvable"), ("bar", "failed")],
            ),
        );
        let dated_success = mut_jobhist_xml(&[
            ("failed", MUT_NOW - 1000),
            ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
        ]);
        let recent =
            mut_jobhist_xml(&[("failed", MUT_NOW - 1000), ("succeeded", MUT_CUTOFF + 1000)]);
        let http = mut_long_broken_http(&results)
            .with(
                &mut_meta_url("devel:foo"),
                &mut_meta_xml(
                    "devel:foo",
                    &[
                        ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                        ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                    ],
                ),
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(
                &mut_meta_url("openSUSE:Tumbleweed"),
                &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
            )
            .with(&mut_jobhist_url("leap", "foo"), &dated_success)
            .with(
                &mut_search_url("foo"),
                &mut_accepted_xml("devel:foo", "foo"),
            )
            .with(&mut_jobhist_url("leap", "bar"), &recent)
            .with(&mut_jobhist_url("tw", "bar"), &recent);
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let report = HygieneReport::new(
            MUT_NOW,
            vec![sweep_project(&obs, "devel:foo", &factory, MUT_NOW).unwrap()],
        );
        assert!(
            report.projects[0].long_broken_packages.is_empty(),
            "{:?}",
            report.projects[0].long_broken_packages
        );
        let names: Vec<&str> = report
            .aging
            .entries
            .iter()
            .map(|entry| entry.package.as_str())
            .collect();
        assert_eq!(names, ["foo", "bar"], "{:?}", report.aging.entries);
        assert_eq!(report.aging.entries[0].min_age_days, Some(200));
        assert_eq!(report.aging.entries[0].codes, ["unresolvable".to_string()]);
        assert_eq!(
            report.aging.entries[0].disposition,
            BrokenDisposition::Integrated
        );
        assert_eq!(
            report.aging.entries[1].disposition,
            BrokenDisposition::NotSustained
        );
        // bar is dated completely, past the Leap veto, so
        // its age is the days since the recent success both
        // repositories carry.
        assert_eq!(report.aging.entries[1].min_age_days, Some(89));
        assert_eq!(report.projects[0].broken_packages.len(), 2);
        assert_eq!(report.aging.dating_truncated, 0);
        assert_eq!(report.aging.not_sustained_dating_truncated, 0);
    }

    #[test]
    fn aging_surfaces_partial_repository_broken_packages() {
        // bar is in Factory: unresolvable on Tumbleweed while
        // still building on Leap. It is not broken everywhere,
        // so never long-broken, but the partial failure must
        // surface and age in the report. foo is devel-only and
        // builds on Leap, its only counting repository, so its
        // Tumbleweed failure lists nothing.
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "succeeded"), ("bar", "succeeded")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "unresolvable")],
            ),
        );
        let dated_success = mut_jobhist_xml(&[
            ("unresolvable", MUT_NOW - 1000),
            ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
        ]);
        let http = mut_long_broken_http(&results)
            .with(
                &mut_meta_url("devel:foo"),
                &mut_meta_xml(
                    "devel:foo",
                    &[
                        ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                        ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                    ],
                ),
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(
                &mut_meta_url("openSUSE:Tumbleweed"),
                &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
            )
            .with(&mut_jobhist_url("tw", "bar"), &dated_success);
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let report = HygieneReport::new(
            MUT_NOW,
            vec![sweep_project(&obs, "devel:foo", &factory, MUT_NOW).unwrap()],
        );
        assert!(report.projects[0].long_broken_packages.is_empty());
        let names: Vec<&str> = report
            .aging
            .entries
            .iter()
            .map(|entry| entry.package.as_str())
            .collect();
        assert_eq!(names, ["bar"], "{:?}", report.aging.entries);
        assert_eq!(report.aging.entries[0].min_age_days, Some(200));
        assert_eq!(report.aging.entries[0].codes, ["unresolvable".to_string()]);
        assert_eq!(
            report.aging.entries[0].disposition,
            BrokenDisposition::PartialRepository
        );
        assert_eq!(
            report.aging.entries[0].healthy_repositories,
            ["leap".to_string()]
        );
        assert_eq!(report.projects[0].broken_packages.len(), 1);
        assert_eq!(
            report.projects[0].broken_packages[0].healthy_repositories,
            ["leap".to_string()]
        );
        assert_eq!(report.projects[0].partial_dating_truncated, 0);
        assert_eq!(report.aging.partial_dating_truncated, 0);
        // Partial classification needs no integration search:
        // the disposition is partial either way.
        assert_eq!(get_count(&http, &mut_search_url("bar")), 0);
    }

    #[test]
    fn partial_broken_with_an_unproven_repository_lists_nothing() {
        // bar fails on Tumbleweed and builds on Leap, but a
        // third counting repository carries no status for it:
        // partial means every counting repository judged, so
        // nothing lists.
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml("leap", "devel:foo", "published", &[("bar", "succeeded")]),
            mut_cell_xml("tw", "devel:foo", "published", &[("bar", "unresolvable")]),
        );
        let http = mut_long_broken_http(&results);
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let meta = mut_meta(
            "devel:foo",
            vec![
                repo_named("leap", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
                repo_named("tw", vec![mut_path("openSUSE:Tumbleweed", "standard")]),
                repo_named("extra", vec![mut_path("openSUSE:Leap:15.6", "standard")]),
            ],
        );
        let sweep = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &meta,
            &mut SweepCaches {
                factory: Some(["bar".to_string()].into_iter().collect()),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        assert!(sweep.broken.is_empty(), "{:?}", sweep.broken);
        assert!(sweep.long_broken.is_empty());
    }

    #[test]
    fn sweep_long_broken_does_not_read_partial_packages() {
        // bar is partial (unresolvable on Tumbleweed, building
        // on Leap): the long-broken surface discards it before
        // any history or search read.
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "succeeded"), ("bar", "succeeded")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "unresolvable")],
            ),
        );
        let http = mut_long_broken_http(&results)
            .with(
                &mut_meta_url("devel:foo"),
                &mut_meta_xml(
                    "devel:foo",
                    &[
                        ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                        ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                    ],
                ),
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(
                &mut_meta_url("openSUSE:Tumbleweed"),
                &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let broken = sweep_long_broken(&obs, "devel:foo", &factory, MUT_NOW).unwrap();
        assert!(broken.is_empty(), "{broken:?}");
        assert_eq!(get_count(&http, &mut_jobhist_url("tw", "bar")), 0);
        assert_eq!(get_count(&http, &mut_search_url("bar")), 0);
    }

    #[test]
    fn partial_broken_dating_cap_lists_the_rest_undated() {
        // One past the cap: every partial candidate is listed,
        // the sorted prefix is dated, the rest is counted as
        // partial-dating-truncated with no age claimed and its
        // history never read.
        let count = MAX_PARTIAL_BROKEN_DATED_PER_PROJECT + 1;
        let names: Vec<String> = (0..count).map(|index| format!("pkg{index:02}")).collect();
        let directory = format!(
            "<directory>{}</directory>",
            names
                .iter()
                .map(|name| format!("<entry name=\"{name}\"/>"))
                .collect::<String>()
        );
        let healthy: Vec<(&str, &str)> = names
            .iter()
            .map(|name| (name.as_str(), "succeeded"))
            .collect();
        let failing: Vec<(&str, &str)> = names
            .iter()
            .map(|name| (name.as_str(), "unresolvable"))
            .collect();
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml("leap", "devel:foo", "published", &healthy),
            mut_cell_xml("tw", "devel:foo", "published", &failing)
        );
        let dated = mut_jobhist_xml(&[
            ("unresolvable", MUT_NOW - 1000),
            ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
        ]);
        let mut http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/devel:foo", &directory)
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
                &results,
            );
        for name in &names {
            http = http.with(&mut_jobhist_url("tw", name), &dated);
        }
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let sweep = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(names.iter().cloned().collect()),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        assert!(sweep.long_broken.is_empty());
        assert_eq!(sweep.broken.len(), count);
        assert!(sweep.broken.iter().all(|package| package.disposition
            == BrokenDisposition::PartialRepository
            && package.healthy_repositories == ["leap".to_string()]));
        assert_eq!(sweep.partial_dating_truncated, 1);
        assert_eq!(sweep.dating_truncated, 0);
        assert!(
            sweep.broken[..count - 1]
                .iter()
                .all(|package| package.failures_dated)
        );
        let undated = &sweep.broken[count - 1];
        assert_eq!(undated.package, names[count - 1]);
        assert!(!undated.failures_dated);
        assert_eq!(undated.failures[0].last_success_unix, None);
        assert_eq!(
            get_count(&http, &mut_jobhist_url("tw", &names[count - 1])),
            0
        );
    }

    #[test]
    fn integrated_broken_dating_cap_lists_the_rest_undated() {
        // One past the cap: every integrated candidate is
        // listed, the sorted prefix is dated, the rest is
        // counted as dating-truncated with no age claimed.
        let count = MAX_INTEGRATED_BROKEN_DATED_PER_PROJECT + 1;
        let names: Vec<String> = (0..count).map(|index| format!("pkg{index:02}")).collect();
        let directory = format!(
            "<directory>{}</directory>",
            names
                .iter()
                .map(|name| format!("<entry name=\"{name}\"/>"))
                .collect::<String>()
        );
        let statuses: Vec<(&str, &str)> = names
            .iter()
            .map(|name| (name.as_str(), "unresolvable"))
            .collect();
        let results = format!(
            "<resultlist state=\"abc\">{}</resultlist>",
            mut_cell_xml("leap", "devel:foo", "published", &statuses)
        );
        let dated = mut_jobhist_xml(&[
            ("failed", MUT_NOW - 1000),
            ("succeeded", MUT_NOW - 200 * 24 * 60 * 60),
        ]);
        let mut http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/devel:foo", &directory)
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
                &results,
            );
        for name in &names {
            http = http
                .with(&mut_jobhist_url("leap", name), &dated)
                .with(&mut_search_url(name), &mut_accepted_xml("devel:foo", name));
        }
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let meta = mut_meta(
            "devel:foo",
            vec![repo_named(
                "leap",
                vec![mut_path("openSUSE:Leap:15.6", "standard")],
            )],
        );
        let sweep = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &meta,
            &mut SweepCaches {
                factory: Some(HashSet::new()),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        assert!(sweep.long_broken.is_empty());
        assert_eq!(sweep.broken.len(), count);
        assert_eq!(sweep.dating_truncated, 1);
        assert!(
            sweep.broken[..count - 1]
                .iter()
                .all(|package| package.failures_dated)
        );
        let undated = &sweep.broken[count - 1];
        assert_eq!(undated.package, names[count - 1]);
        assert!(!undated.failures_dated);
        assert_eq!(undated.failures[0].last_success_unix, None);
        // The undated package's history was never read.
        assert_eq!(
            get_count(&http, &mut_jobhist_url("leap", &names[count - 1])),
            0
        );
    }

    #[test]
    fn not_sustained_broken_dating_cap_stops_at_the_veto() {
        // One past the cap: every not-sustained candidate is
        // listed, the sorted prefix is dated completely past
        // the Leap veto, and the rest stops at the veto,
        // counted as not-sustained-dating-truncated with no
        // age claimed and its Tumbleweed history never read.
        // None of them is long-broken: the cap bounds dating,
        // never classification.
        let count = MAX_NOT_SUSTAINED_BROKEN_DATED_PER_PROJECT + 1;
        let names: Vec<String> = (0..count).map(|index| format!("pkg{index:02}")).collect();
        let directory = format!(
            "<directory>{}</directory>",
            names
                .iter()
                .map(|name| format!("<entry name=\"{name}\"/>"))
                .collect::<String>()
        );
        let statuses: Vec<(&str, &str)> =
            names.iter().map(|name| (name.as_str(), "failed")).collect();
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml("leap", "devel:foo", "published", &statuses),
            mut_cell_xml("tw", "devel:foo", "published", &statuses)
        );
        let recent =
            mut_jobhist_xml(&[("failed", MUT_NOW - 1000), ("succeeded", MUT_CUTOFF + 1000)]);
        let mut http = crate::http::FakeHttpClient::new()
            .with("https://api.opensuse.org/source/devel:foo", &directory)
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
                &results,
            );
        for name in &names {
            http = http
                .with(&mut_jobhist_url("leap", name), &recent)
                .with(&mut_jobhist_url("tw", name), &recent)
                .with(
                    &mut_search_url(name),
                    "<collection matches=\"0\"></collection>",
                );
        }
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let sweep = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(names.iter().cloned().collect()),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        assert!(sweep.long_broken.is_empty());
        assert_eq!(sweep.broken.len(), count);
        assert!(
            sweep
                .broken
                .iter()
                .all(|package| package.disposition == BrokenDisposition::NotSustained)
        );
        assert_eq!(sweep.not_sustained_dating_truncated, 1);
        assert_eq!(sweep.dating_truncated, 0);
        assert_eq!(sweep.partial_dating_truncated, 0);
        assert!(sweep.broken[..count - 1].iter().all(|package| {
            package.failures_dated
                && package
                    .failures
                    .iter()
                    .all(|failure| failure.last_success_unix == Some(MUT_CUTOFF + 1000))
        }));
        let undated = &sweep.broken[count - 1];
        assert_eq!(undated.package, names[count - 1]);
        assert!(!undated.failures_dated);
        // Dating stopped at the Leap veto: the Tumbleweed
        // history was never read and carries no date.
        assert_eq!(
            get_count(&http, &mut_jobhist_url("tw", &names[count - 1])),
            0
        );
        assert_eq!(undated.failures[1].last_success_unix, None);
    }

    #[test]
    fn sweep_long_broken_does_not_date_integrated_packages() {
        // foo was integrated once: the long-broken surface
        // discards it, so its job history is never read and a
        // history failure there cannot fail the sweep. bar is
        // never-integrated and sustained, and still lists.
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "unresolvable"), ("bar", "failed")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "unresolvable"), ("bar", "failed")],
            ),
        );
        let http = mut_long_broken_http(&results)
            .with(
                &mut_meta_url("devel:foo"),
                &mut_meta_xml(
                    "devel:foo",
                    &[
                        ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                        ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                    ],
                ),
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(
                &mut_meta_url("openSUSE:Tumbleweed"),
                &mut_meta_xml("openSUSE:Tumbleweed", &[("standard", &[])]),
            )
            .with(
                &mut_search_url("foo"),
                &mut_accepted_xml("devel:foo", "foo"),
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let broken = sweep_long_broken(&obs, "devel:foo", &factory, MUT_NOW).unwrap();
        assert_eq!(broken.len(), 1, "{broken:?}");
        assert_eq!(broken[0].package, "bar");
        assert_eq!(get_count(&http, &mut_jobhist_url("leap", "foo")), 0);
        assert_eq!(get_count(&http, &mut_jobhist_url("tw", "foo")), 0);
    }

    #[test]
    fn sweep_long_broken_recent_success_vetoes_but_dates_completely() {
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
        );
        // Both packages succeeded inside the threshold on Leap:
        // neither is sustained, however old the Tumbleweed
        // failure history is.
        let recent = mut_jobhist_xml(&[
            ("failed", MUT_CUTOFF - 1000),
            ("succeeded", MUT_CUTOFF + 1000),
        ]);
        let http = mut_long_broken_http(&results)
            .with(&mut_jobhist_url("leap", "foo"), &recent)
            .with(&mut_jobhist_url("leap", "bar"), &recent);
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let broken = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(factory.clone()),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        assert!(broken.long_broken.is_empty(), "{:?}", broken.long_broken);
        // Both candidates still surface as broken, not-sustained.
        assert_eq!(broken.broken.len(), 2, "{:?}", broken.broken);
        assert!(
            broken
                .broken
                .iter()
                .all(|package| package.disposition == BrokenDisposition::NotSustained)
        );
        // The Leap history already vetoes bar, but dating
        // continues past the veto under the cap, so its
        // Tumbleweed history is read and the dating is
        // complete.
        assert_eq!(get_count(&http, &mut_jobhist_url("tw", "bar")), 1);
        assert!(broken.broken.iter().all(|package| package.failures_dated));
        assert_eq!(broken.not_sustained_dating_truncated, 0);
        // A caller that discards the broken surface reads
        // nothing past the veto: the Tumbleweed history count
        // does not move, the dating stays partial, and the
        // discarded surface counts no truncation.
        let enforcement_only = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(factory),
                ..Default::default()
            },
            None,
            false,
        )
        .unwrap();
        assert!(enforcement_only.long_broken.is_empty());
        assert_eq!(get_count(&http, &mut_jobhist_url("tw", "bar")), 1);
        // bar counts Tumbleweed too, so its dating is the
        // partial one; foo counts only Leap, where the veto
        // is also the last read.
        let bar = enforcement_only
            .broken
            .iter()
            .find(|package| package.package == "bar")
            .unwrap();
        assert!(!bar.failures_dated);
        assert_eq!(enforcement_only.not_sustained_dating_truncated, 0);
    }

    #[test]
    fn sweep_long_broken_reads_a_repeated_failure_cell_history_once() {
        // The same settled failure cell reported twice for one
        // repository is one (architecture, flavor) history:
        // the duplicate must not re-read it.
        let leap = mut_cell_xml(
            "leap",
            "devel:foo",
            "published",
            &[("foo", "failed"), ("bar", "failed")],
        );
        let results = format!(
            "<resultlist state=\"abc\">{leap}{leap}{}</resultlist>",
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
        );
        let http = mut_long_broken_http(&results);
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["bar".to_string()].into_iter().collect();
        let broken = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(factory),
                ..Default::default()
            },
            None,
            true,
        )
        .unwrap();
        assert_eq!(broken.long_broken.len(), 2, "{:?}", broken.long_broken);
        assert_eq!(get_count(&http, &mut_jobhist_url("leap", "foo")), 1);
        assert_eq!(get_count(&http, &mut_jobhist_url("leap", "bar")), 1);
    }

    #[test]
    fn run_hygiene_empty_projects_skips_the_factory_scan() {
        // Zero candidates: no Factory package list fetch, no
        // OBS call at all.
        let http = crate::http::FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(&obs, &[], MUT_NOW).unwrap();
        assert!(report.projects.is_empty());
        assert!(http.gets().is_empty(), "empty sweep presented to OBS");
    }

    #[test]
    fn run_hygiene_deadline_aborts_without_a_partial_report() {
        let http = crate::http::FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let err = run_hygiene_with_deadline(
            &obs,
            &["devel:foo".to_string()],
            MUT_NOW,
            Some(std::time::Instant::now()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("deadline"), "{err}");
        assert!(http.gets().is_empty(), "deadline sweep presented to OBS");
    }

    #[test]
    fn sweep_deadline_bounds_the_obsolete_target_fan_out() {
        // The deadline passes during the first target-meta
        // fetch: the second target is never fetched, however
        // many path targets the project carries.
        let project = "devel:foo";
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory></directory>",
            )
            .with(
                &mut_meta_url(project),
                &mut_meta_xml(
                    project,
                    &[
                        ("leap", &[("target:a", "standard")]),
                        ("tw", &[("target:b", "standard")]),
                    ],
                ),
            )
            .with(
                &mut_meta_url("target:a"),
                &mut_meta_xml("target:a", &[("standard", &[])]),
            )
            .with(
                &mut_meta_url("target:b"),
                &mut_meta_xml("target:b", &[("standard", &[])]),
            )
            .with_delay(
                &mut_meta_url("target:a"),
                std::time::Duration::from_millis(80),
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let err = run_hygiene_with_deadline(
            &obs,
            &[project.to_string()],
            MUT_NOW,
            Some(std::time::Instant::now() + std::time::Duration::from_millis(20)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("deadline"), "{err}");
        assert_eq!(
            get_count(&http, &mut_meta_url("target:b")),
            0,
            "fan-out continued past the deadline"
        );
    }

    #[test]
    fn sweep_deadline_bounds_the_job_history_fan_out() {
        // The deadline passes during the first repository's
        // job-history read: the second repository's history
        // is never read for that package.
        let results = format!(
            "<resultlist state=\"abc\">{}{}</resultlist>",
            mut_cell_xml(
                "leap",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
            mut_cell_xml(
                "tw",
                "devel:foo",
                "published",
                &[("foo", "failed"), ("bar", "failed")],
            ),
        );
        let http = mut_long_broken_http(&results).with_delay(
            &mut_jobhist_url("leap", "foo"),
            std::time::Duration::from_millis(80),
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let factory: HashSet<String> = ["foo".to_string(), "bar".to_string()].into_iter().collect();
        let err = sweep_long_broken_with_meta(
            &obs,
            "devel:foo",
            MUT_NOW,
            &mut_long_broken_meta(),
            &mut SweepCaches {
                factory: Some(factory.clone()),
                ..Default::default()
            },
            Some(std::time::Instant::now() + std::time::Duration::from_millis(20)),
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("deadline"), "{err}");
        assert_eq!(
            get_count(&http, &mut_jobhist_url("tw", "foo")),
            0,
            "fan-out continued past the deadline"
        );
    }

    #[test]
    fn run_hygiene_reports_each_project_once() {
        let project = "devel:foo";
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory></directory>",
            )
            .with(
                &mut_meta_url(project),
                &mut_meta_xml(project, &[("leap", &[("openSUSE:Leap:15.6", "standard")])]),
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(
                "https://api.opensuse.org/source/devel:foo",
                "<directory><entry name=\"foo\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
                &format!(
                    "<resultlist state=\"abc\">{}</resultlist>",
                    mut_cell_xml("leap", project, "published", &[("foo", "failed")])
                ),
            )
            .with(
                &mut_jobhist_url("leap", "foo"),
                &mut_jobhist_xml(&[("failed", MUT_CUTOFF - 1000)]),
            )
            .with(
                &mut_search_url("foo"),
                "<collection matches=\"0\"></collection>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(&obs, &[project.to_string()], MUT_NOW).unwrap();
        assert_eq!(report.generated_unix, MUT_NOW);
        assert_eq!(report.projects.len(), 1);
        assert_eq!(report.projects[0].project, project);
        assert!(report.projects[0].obsolete_repositories.is_empty());
        assert_eq!(report.projects[0].long_broken_packages.len(), 1);
        assert_eq!(report.projects[0].long_broken_packages[0].package, "foo");
        // A duplicate project is swept once, first occurrence wins.
        let report =
            run_hygiene(&obs, &[project.to_string(), project.to_string()], MUT_NOW).unwrap();
        assert_eq!(report.projects.len(), 1);
    }

    #[test]
    fn run_hygiene_zero_work_reads_shared_targets_once() {
        // Zero-work fixture: eight projects, every package
        // succeeding, every path target present, so the sweep
        // finds nothing. The regression bound is the read
        // count, asserted per URL below: shared path-target
        // metas and the Factory list are read once for the
        // whole run, not once per project.
        let mut http = crate::http::FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory",
            "<directory></directory>",
        );
        for target in ["openSUSE:Leap:15.6", "openSUSE:Tumbleweed"] {
            http = http.with(
                &mut_meta_url(target),
                &mut_meta_xml(target, &[("standard", &[])]),
            );
        }
        let mut projects = Vec::new();
        for i in 0..8 {
            let project = format!("devel:p{i}");
            let results = format!(
                "<resultlist state=\"abc\">{}{}</resultlist>",
                mut_cell_xml("leap", &project, "published", &[("foo", "succeeded")],),
                mut_cell_xml("tw", &project, "published", &[("foo", "succeeded")]),
            );
            http = http
                .with(
                    &mut_meta_url(&project),
                    &mut_meta_xml(
                        &project,
                        &[
                            ("leap", &[("openSUSE:Leap:15.6", "standard")]),
                            ("tw", &[("openSUSE:Tumbleweed", "standard")]),
                        ],
                    ),
                )
                .with(
                    &format!("https://api.opensuse.org/source/{project}"),
                    "<directory><entry name=\"foo\"/></directory>",
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1"
                    ),
                    &results,
                );
            projects.push(project);
        }
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(&obs, &projects, MUT_NOW).unwrap();
        assert_eq!(report.projects.len(), 8);
        assert!(
            report
                .projects
                .iter()
                .all(|p| p.obsolete_repositories.is_empty() && p.long_broken_packages.is_empty()),
            "{report:?}"
        );
        for target in ["openSUSE:Leap:15.6", "openSUSE:Tumbleweed"] {
            assert_eq!(
                get_count(&http, &mut_meta_url(target)),
                1,
                "shared target {target} re-read per project"
            );
        }
        // 27 reads in total: the Factory list and the two
        // shared targets once each, plus each project's own
        // meta, package listing, and build results.
        // Re-reading the shared targets per project adds 14.
        assert_eq!(
            get_count(&http, "https://api.opensuse.org/source/openSUSE:Factory"),
            1
        );
        for project in &projects {
            assert_eq!(
                get_count(&http, &mut_meta_url(project)),
                1,
                "{project} meta"
            );
            assert_eq!(
                get_count(&http, &format!("https://api.opensuse.org/source/{project}")),
                1,
                "{project} listing"
            );
            assert_eq!(
                get_count(
                    &http,
                    &format!(
                        "https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1"
                    )
                ),
                1,
                "{project} results"
            );
        }
    }

    #[test]
    fn run_hygiene_searches_a_candidate_package_once() {
        // The accepted-request search is keyed by package
        // alone; the project filter runs locally. Two
        // projects carrying the same failing package share
        // one search, and each project still judges
        // integration against itself.
        let mut http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory></directory>",
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(&mut_search_url("foo"), &mut_accepted_xml("devel:p0", "foo"));
        for project in ["devel:p0", "devel:p1"] {
            let results = format!(
                "<resultlist state=\"abc\">{}</resultlist>",
                mut_cell_xml("leap", project, "published", &[("foo", "failed")]),
            );
            http = http
                .with(
                    &mut_meta_url(project),
                    &mut_meta_xml(
                        project,
                        &[("leap", &[("openSUSE:Leap:15.6", "standard")])],
                    ),
                )
                .with(
                    &format!("https://api.opensuse.org/source/{project}"),
                    "<directory><entry name=\"foo\"/></directory>",
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/build/{project}/_result?multibuild=1&locallink=1"
                    ),
                    &results,
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/build/{project}/leap/x86_64/_jobhistory?package=foo&limit=200"
                    ),
                    &mut_jobhist_xml(&[("failed", MUT_CUTOFF - 1000)]),
                );
        }
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(
            &obs,
            &["devel:p0".to_string(), "devel:p1".to_string()],
            MUT_NOW,
        )
        .unwrap();
        assert!(report.projects[0].long_broken_packages.is_empty());
        assert_eq!(report.projects[1].long_broken_packages.len(), 1);
        assert_eq!(get_count(&http, &mut_search_url("foo")), 1);
    }

    #[test]
    fn sweep_long_broken_skips_reads_with_nothing_to_judge() {
        // No repositories: the package listing, the Factory
        // list, and the build results are not read. No
        // packages (known from the listing, canned empty
        // below): the Factory list and the build results are
        // not read. The results and Factory reads are not
        // canned, so fetching either fails the sweep.
        let http = crate::http::FakeHttpClient::new().with(
            "https://api.opensuse.org/source/devel:empty",
            "<directory></directory>",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let no_repos = mut_meta("devel:empty", Vec::new());
        let broken = sweep_long_broken_with_meta(
            &obs,
            "devel:empty",
            MUT_NOW,
            &no_repos,
            &mut SweepCaches::default(),
            None,
            true,
        )
        .unwrap();
        assert!(broken.long_broken.is_empty() && broken.broken.is_empty());
        let with_repo = mut_meta(
            "devel:empty",
            vec![repo_named(
                "leap",
                vec![mut_path("openSUSE:Leap:15.6", "standard")],
            )],
        );
        let broken = sweep_long_broken_with_meta(
            &obs,
            "devel:empty",
            MUT_NOW,
            &with_repo,
            &mut SweepCaches::default(),
            None,
            true,
        )
        .unwrap();
        assert!(broken.long_broken.is_empty() && broken.broken.is_empty());
    }

    #[test]
    fn run_hygiene_reads_a_swept_target_meta_once() {
        // A project first read as another project's path
        // target is swept from the cache: its own meta is
        // not re-read.
        let http = crate::http::FakeHttpClient::new()
            .with(
                &mut_meta_url("devel:p0"),
                &mut_meta_xml("devel:p0", &[("leap", &[("devel:shared", "standard")])]),
            )
            .with(
                &mut_meta_url("devel:shared"),
                &mut_meta_xml(
                    "devel:shared",
                    &[("standard", &[("openSUSE:Leap:15.6", "standard")])],
                ),
            )
            .with(
                &mut_meta_url("openSUSE:Leap:15.6"),
                &mut_meta_xml("openSUSE:Leap:15.6", &[("standard", &[])]),
            )
            .with(
                "https://api.opensuse.org/source/devel:p0",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/source/devel:shared",
                "<directory></directory>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(
            &obs,
            &["devel:p0".to_string(), "devel:shared".to_string()],
            MUT_NOW,
        )
        .unwrap();
        assert_eq!(report.projects.len(), 2);
        assert_eq!(get_count(&http, &mut_meta_url("devel:shared")), 1);
    }

    #[test]
    fn run_hygiene_rereads_a_cached_not_found_swept_project() {
        // A target that answered not-found is cached as such
        // for path judging, but sweeping that project itself
        // re-reads it and fails with the read's own error.
        let http = crate::http::FakeHttpClient::new()
            .with(
                &mut_meta_url("devel:p0"),
                &mut_meta_xml("devel:p0", &[("leap", &[("devel:gone", "standard")])]),
            )
            .with(
                "https://api.opensuse.org/source/devel:p0",
                "<directory></directory>",
            )
            .with_status(&mut_meta_url("devel:gone"), 404, "not found");
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let err = run_hygiene(
            &obs,
            &["devel:p0".to_string(), "devel:gone".to_string()],
            MUT_NOW,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound, "{err:?}");
        assert_eq!(get_count(&http, &mut_meta_url("devel:gone")), 2);
    }

    #[test]
    fn run_hygiene_reads_a_lone_not_found_swept_project_once() {
        // A swept project answering not-found on its first
        // read fails with that read's error: one meta read,
        // not a cached-None re-read.
        let http = crate::http::FakeHttpClient::new().with_status(
            &mut_meta_url("devel:gone"),
            404,
            "not found",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let err = run_hygiene(&obs, &["devel:gone".to_string()], MUT_NOW).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound, "{err:?}");
        assert_eq!(get_count(&http, &mut_meta_url("devel:gone")), 1);
    }

    #[test]
    fn run_hygiene_tumbleweed_walk_shares_the_run_meta_cache() {
        // The repo paths through a subproject: the obsolete
        // sweep reads the subproject meta as a path target,
        // and the Tumbleweed-indirection walk in the
        // long-broken sweep reuses that read instead of
        // fetching the subproject meta again.
        let results = format!(
            "<resultlist state=\"abc\">{}</resultlist>",
            mut_cell_xml("py", "devel:foo", "published", &[("foo", "failed")]),
        );
        let http = crate::http::FakeHttpClient::new()
            .with(
                &mut_meta_url("devel:foo"),
                &mut_meta_xml("devel:foo", &[("py", &[("devel:foo:backports", "py")])]),
            )
            .with(
                &mut_meta_url("devel:foo:backports"),
                &mut_meta_xml(
                    "devel:foo:backports",
                    &[("py", &[("openSUSE:Tumbleweed", "snapshot")])],
                ),
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo",
                "<directory><entry name=\"foo\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/build/devel:foo/_result?multibuild=1&locallink=1",
                &results,
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(&obs, &["devel:foo".to_string()], MUT_NOW).unwrap();
        // Devel-only package, Tumbleweed repo: not counted,
        // so nothing is long-broken.
        assert!(report.projects[0].long_broken_packages.is_empty());
        assert_eq!(
            get_count(&http, &mut_meta_url("devel:foo:backports")),
            1,
            "subproject meta re-read by the Tumbleweed walk"
        );
    }

    #[test]
    fn run_hygiene_skips_the_factory_list_with_nothing_to_judge() {
        // The only project carries no repositories, so no
        // package can be judged and the Factory package
        // list is never read. It is not canned, so reading
        // it fails the sweep.
        let project = "devel:empty";
        let http = crate::http::FakeHttpClient::new()
            .with(&mut_meta_url(project), &mut_meta_xml(project, &[]));
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let report = run_hygiene(&obs, &[project.to_string()], MUT_NOW).unwrap();
        assert_eq!(report.projects.len(), 1);
        assert!(report.projects[0].long_broken_packages.is_empty());
        assert_eq!(
            get_count(&http, "https://api.opensuse.org/source/openSUSE:Factory"),
            0
        );
    }

    #[test]
    fn reject_skipped_auth_fails_only_on_auth_failed() {
        let _ = crate::error::take_auth_rejection();
        assert!(reject_skipped_auth(&[]).is_ok());
        assert!(
            reject_skipped_auth(&[SkippedMembership {
                reference: "home:gone".to_string(),
                kind: ErrorKind::NotFound,
                error: "not found".to_string(),
            }])
            .is_ok()
        );
        assert!(crate::error::take_auth_rejection().is_none());
        let result = reject_skipped_auth(&[
            SkippedMembership {
                reference: "home:gone".to_string(),
                kind: ErrorKind::NotFound,
                error: "not found".to_string(),
            },
            SkippedMembership {
                reference: "home:secret".to_string(),
                kind: ErrorKind::AuthFailed,
                error: "unauthorized".to_string(),
            },
        ]);
        let noted = crate::error::take_auth_rejection();
        let err = result.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(noted.is_some(), "the rejection is noted for the guard");
    }

    #[test]
    fn git_scope_lines_name_project_and_reason_without_newlines() {
        assert_eq!(
            git_scope_failure_line(&GitScopeFailure {
                project: "devel:bar\n".to_string(),
                packages: vec!["foo".to_string()],
                error: "boom\n".to_string(),
            }),
            "maintainer scope: git maintainership read failed for devel:bar: boom"
        );
        assert_eq!(
            git_scope_skipped_project_line("devel:bar\n", "no repo\n"),
            "maintainer scope: skipped git-maintained project devel:bar: no repo"
        );
    }

    #[test]
    fn lookup_git_maintained_noted_rejection_records_all_remaining_projects() {
        use geectl::gitea::GiteaClient;
        let _ = crate::error::take_auth_rejection();
        let http = crate::http::FakeHttpClient::new().with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "foo devel:bar\nbar devel:baz\n",
        );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".into(),
            },
        )
        .unwrap();
        crate::error::note_geectl_auth_rejection(&GeectlError::new(
            ErrorKind::AuthFailed,
            "unauthorized",
        ));
        let scope = lookup_git_maintained_packages(
            &obs,
            Some(&gitea),
            None,
            &["foo".to_string(), "bar".to_string()],
            "alice",
        );
        let _ = crate::error::take_auth_rejection();
        assert!(scope.packages.is_empty());
        assert_eq!(scope.failures.len(), 1, "{:?}", scope.failures);
        assert_eq!(scope.failures[0].project, "git maintainership");
        // The remaining set starts at the first unprocessed
        // project, not after it.
        assert_eq!(
            scope.failures[0].packages,
            vec!["foo".to_string(), "bar".to_string()]
        );
    }

    fn mut_git_group(packages: &[&str]) -> GitRepoGroup {
        GitRepoGroup {
            endpoint: crate::obs_gateway::ScmsyncEndpoint::BarePath,
            owner: "org".to_string(),
            repo: "repo".to_string(),
            packages: packages.iter().map(|package| package.to_string()).collect(),
        }
    }

    fn mut_git_caches() -> GitPassCaches {
        GitPassCaches {
            group_members: HashMap::new(),
            files: HashMap::new(),
            devel: HashMap::new(),
        }
    }

    fn mut_gitea(http: &crate::http::FakeHttpClient) -> geectl::gitea::GiteaClient<'_> {
        geectl::gitea::GiteaClient::with_base(
            http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "token".into(),
            },
        )
        .unwrap()
    }

    const MUT_MAINTAINERSHIP_URL: &str =
        "https://src.opensuse.org/api/v1/repos/org/repo/raw/_maintainership.json";

    #[test]
    fn git_group_missing_maintainership_file_is_not_a_failure() {
        let http = crate::http::FakeHttpClient::new().with_status(MUT_MAINTAINERSHIP_URL, 404, "");
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = mut_gitea(&http);
        let outcome = git_maintained_packages_for_group(
            &obs,
            &gitea,
            "devel:bar",
            &mut_git_group(&["foo"]),
            "alice",
            &mut mut_git_caches(),
        );
        assert!(outcome.packages.is_empty());
        assert!(
            outcome.partial_failures.is_empty(),
            "an absent file abstains: {:?}",
            outcome.partial_failures
        );
        // Any other read failure is partial, never an abstain.
        let http =
            crate::http::FakeHttpClient::new().with_status(MUT_MAINTAINERSHIP_URL, 500, "boom");
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let gitea = mut_gitea(&http);
        let outcome = git_maintained_packages_for_group(
            &obs,
            &gitea,
            "devel:bar",
            &mut_git_group(&["foo"]),
            "alice",
            &mut mut_git_caches(),
        );
        assert!(outcome.packages.is_empty());
        assert_eq!(outcome.partial_failures.len(), 1);
        assert_eq!(
            outcome.partial_failures[0].packages,
            vec!["foo".to_string()]
        );
    }

    #[test]
    fn git_group_expands_groups_only_for_entries_belonging_here() {
        // The file names `otherpkg` under @team; `foo` is this
        // group's only Factory package and devel-links to
        // `devel:bar/foo`, so `otherpkg` maps nowhere here. The
        // index decides where it belongs: another devel project
        // means its group is not expanded here at all, this
        // project means it is.
        let file = r#"{"header": {"document": "obs-maintainers", "version": "1.0"}, "project": {"users": [], "groups": []}, "packages": {"otherpkg": {"users": [], "groups": ["team"]}}}"#;
        for (index, expands) in [
            ("foo devel:bar\notherpkg devel:other\n", false),
            ("foo devel:bar\notherpkg devel:bar\n", true),
        ] {
            let http = crate::http::FakeHttpClient::new()
                .with(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                    index,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                    "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"foo\"/></package>",
                )
                .with(MUT_MAINTAINERSHIP_URL, file)
                .with(
                    "https://api.opensuse.org/group/team",
                    "<group><person userid=\"alice\"/></group>",
                );
            let obs = crate::test_support::test_obs_client_as(&http, "bob");
            let gitea = mut_gitea(&http);
            let outcome = git_maintained_packages_for_group(
                &obs,
                &gitea,
                "devel:bar",
                &mut_git_group(&["foo"]),
                "alice",
                &mut mut_git_caches(),
            );
            assert!(
                outcome.packages.is_empty(),
                "{index:?}: {:?}",
                outcome.packages
            );
            assert!(
                outcome.partial_failures.is_empty(),
                "{index:?}: {:?}",
                outcome.partial_failures
            );
            assert_eq!(
                get_count(&http, "https://api.opensuse.org/group/team"),
                usize::from(expands),
                "index {index:?}"
            );
        }
    }

    #[test]
    fn affected_factory_packages_maps_group_entries_back_to_factory() {
        use geectl::maintainership::{MaintainerInfo, Maintainership};
        let file = Maintainership {
            version: "1.0".to_string(),
            project: MaintainerInfo::default(),
            packages: BTreeMap::from([
                (
                    "bar".to_string(),
                    MaintainerInfo {
                        users: Vec::new(),
                        groups: vec!["team".to_string()],
                    },
                ),
                (
                    "baz".to_string(),
                    MaintainerInfo {
                        users: Vec::new(),
                        groups: vec!["team".to_string()],
                    },
                ),
            ]),
        };
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo2/_meta",
                "<package name=\"foo2\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/qux/_meta",
                "<package name=\"qux\" project=\"openSUSE:Factory\"><devel project=\"devel:bar\" package=\"baz\"/></package>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let group_packages = vec!["foo".to_string(), "foo2".to_string(), "qux".to_string()];
        assert_eq!(
            affected_factory_packages(
                &obs,
                "devel:bar",
                &file,
                "team",
                &group_packages,
                &mut DevelNameCache::new(),
            ),
            vec!["foo".to_string(), "foo2".to_string(), "qux".to_string()]
        );
        // A group the file does not name affects the whole
        // group, sorted and deduplicated: the affected set
        // cannot be enumerated from the file.
        assert_eq!(
            affected_factory_packages(
                &obs,
                "devel:bar",
                &file,
                "nosuchteam",
                &["foo2".to_string(), "foo".to_string(), "foo".to_string()],
                &mut DevelNameCache::new(),
            ),
            vec!["foo".to_string(), "foo2".to_string()]
        );
    }

    #[test]
    fn devel_name_for_factory_uses_link_only_for_its_own_project() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:other\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><devel project=\"devel:other\" package=\"bar\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/plain/_meta",
                "<package name=\"plain\" project=\"openSUSE:Factory\"></package>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let mut cache = DevelNameCache::new();
        // The link names another project: the Factory name is
        // the degraded read, never the other project's name.
        assert_eq!(
            devel_name_for_factory(&obs, "devel:bar", "foo", &mut cache).unwrap(),
            "foo"
        );
        assert_eq!(
            devel_name_for_factory(&obs, "devel:other", "foo", &mut cache).unwrap(),
            "bar"
        );
        // No link at all reads as the Factory name.
        assert_eq!(
            devel_name_for_factory(&obs, "devel:bar", "plain", &mut cache).unwrap(),
            "plain"
        );
    }

    #[test]
    fn factory_name_for_devel_scans_the_unrenamed_candidate_first() {
        // `zoo` is both a Factory package in the group and the
        // devel name `aaa` renames to: the unrenamed candidate
        // scans first even though it sorts after `aaa`, so the
        // found order is `zoo`, then `aaa`, whatever order the
        // group lists them in.
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/zoo/_meta",
                "<package name=\"zoo\" project=\"openSUSE:Factory\"><devel project=\"devel:zoo\" package=\"zoo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/aaa/_meta",
                "<package name=\"aaa\" project=\"openSUSE:Factory\"><devel project=\"devel:zoo\" package=\"zoo\"/></package>",
            );
        let obs = crate::test_support::test_obs_client_as(&http, "bob");
        let mapping = factory_name_for_devel(
            &obs,
            "devel:zoo",
            "zoo",
            &["aaa".to_string(), "zoo".to_string()],
            &mut DevelNameCache::new(),
        )
        .unwrap();
        assert_eq!(mapping.found, vec!["zoo".to_string(), "aaa".to_string()]);
        assert!(mapping.failed.is_empty());
    }
}
