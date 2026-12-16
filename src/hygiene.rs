//! Project hygiene sweeps: report-only detection of
//! obsolete platforms and long-broken never-integrated packages in
//! OBS devel and home projects.
//!
//! Two sweeps, both report-only: they list findings with the evidence
//! for each entry and change nothing. Automatic enforcement (removing
//! a repository from a project meta, deleting a package) comes later,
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
//! The package list comes from geectl's public read, so a project
//! that is not publicly visible cannot be listed: the sweep fails
//! instead of reporting an unchecked result. A private home project
//! is not swept until geectl grows an authenticated listing.

use crate::factory::FACTORY_PROJECT;
use geectl::auth::Credentials;
use geectl::error::{ErrorKind, GeectlError};
use geectl::membership::{
    MembershipClient, MembershipKind, MembershipsByPerson, SkippedMembership,
};
use geectl::obs::{
    BuildResult, JobHistoryEntry, ObsClient, PackageBuildStatus, ProjectMeta, Repository, Request,
    RequestAction, RequestSearch, RequestState, ResultsQuery,
};
use geectl::person::PersonBackend;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

/// Days a package must fail everywhere that counts before it is
/// long-broken.
pub const BROKEN_DURATION_DAYS: u64 = 90;

/// The same threshold in seconds, for comparing unix timestamps.
pub const BROKEN_DURATION_SECS: u64 = BROKEN_DURATION_DAYS * 24 * 60 * 60;

/// The static error a failed maintained-projects lookup resolves
/// to: the lookup's own error can name the login (the OBS search
/// URL carries it) and the error is logged, so the lookup never
/// surfaces its own error — a failed lookup fails the resolution
/// with this string, and the caller prints a static message for it.
pub const MAINTAINED_PROJECTS_LOOKUP_FAILED: &str = "cannot list maintained projects";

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
/// belongs to the swept project, is not marked dirty, and its state
/// is not a waiting state. A cell from another project is not
/// evidence about this project at all.
fn cell_is_settled(cell: &BuildResult, project: &str) -> bool {
    cell.project == project && !cell.dirty && !geectl::obs::is_pending_code(&cell.code)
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
    obs: &ObsClient,
    project: &str,
    repo: &Repository,
    cache: &mut HashMap<String, Option<ProjectMeta>>,
) -> Result<bool, GeectlError> {
    let mut current_project = project.to_string();
    let mut current_name = repo.name.clone();
    let mut current_paths = repo.paths.clone();
    let mut visited: HashSet<(String, String)> = HashSet::new();
    loop {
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
        if !cache.contains_key(&path_project) {
            match obs.project_meta(&path_project) {
                Ok(target) => {
                    cache.insert(path_project.clone(), Some(target));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    cache.insert(path_project.clone(), None);
                }
                Err(e) => return Err(e),
            }
        }
        let Some(target_meta) = &cache[&path_project] else {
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

/// The hygiene findings for one project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProjectHygiene {
    /// The swept project.
    pub project: String,
    /// Obsolete repository paths in the project meta.
    pub obsolete_repositories: Vec<ObsoleteRepository>,
    /// Long-broken never-integrated packages in the project.
    pub long_broken_packages: Vec<LongBrokenPackage>,
}

/// The hygiene report: one entry per swept project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HygieneReport {
    /// When the report ran (unix time); the as-of date for the
    /// 90-day threshold in the findings.
    pub generated_unix: u64,
    /// The swept projects, in the order they were given.
    pub projects: Vec<ProjectHygiene>,
}

/// Require OBS credentials on the client, naming the variables
/// freshcrab users set. The sweeps read authenticated endpoints
/// (build results, request search) and an anonymous read of a hidden
/// project would 404, which the obsolete sweep would misread as a
/// missing target — so the check runs before any read.
fn require_credentials(obs: &ObsClient) -> Result<(), GeectlError> {
    match obs.credentials() {
        Credentials::Basic { .. } | Credentials::Bearer { .. } => Ok(()),
        _ => Err(GeectlError::new(
            ErrorKind::ConfigError,
            "project hygiene needs OBS credentials (GEECTL_OBS_USERNAME + GEECTL_OBS_PASSWORD)",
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
    obs: &ObsClient,
    project: &str,
) -> Result<Vec<ObsoleteRepository>, GeectlError> {
    require_credentials(obs)?;
    let meta = obs.project_meta(project)?;
    sweep_obsolete_repositories_with_meta(obs, project, &meta)
}

/// The obsolete sweep over an already-fetched meta. The caller
/// checks credentials and fetches the meta, so `sweep_project` can
/// share one fetch between both sweeps.
fn sweep_obsolete_repositories_with_meta(
    obs: &ObsClient,
    project: &str,
    meta: &ProjectMeta,
) -> Result<Vec<ObsoleteRepository>, GeectlError> {
    let mut target_metas: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    // Seeded with the swept project's own meta, so a repo pathing to
    // the project itself does not re-fetch it over the API.
    target_metas.insert(project.to_string(), Some(meta.clone()));
    let mut findings: Vec<ObsoleteRepository> = Vec::new();
    for repo in &meta.repositories {
        for (path_project, path_repository) in &repo.paths {
            if !target_metas.contains_key(path_project) {
                match obs.project_meta(path_project) {
                    Ok(target) => {
                        target_metas.insert(path_project.clone(), Some(target));
                    }
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        target_metas.insert(path_project.clone(), None);
                    }
                    Err(e) => return Err(e),
                }
            }
            match &target_metas[path_project] {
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
fn ever_integrated(obs: &ObsClient, project: &str, package: &str) -> Result<bool, GeectlError> {
    let search = RequestSearch::new()
        .source_packages(vec![package.to_string()])
        .states(vec![RequestState::Accepted])
        .types(vec!["submit".to_string()]);
    let requests = obs.search_requests(&search)?;
    Ok(requests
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
/// `factory_packages` is the Factory package list, fetched once by
/// the caller and shared across projects. A repository flagged
/// obsolete by the other sweep still counts here: the sweeps do not
/// filter each other by construction, and the report carries both
/// findings, so a reader can tell a platform-caused failure (the
/// path target is gone, which is plausibly what makes the repo's
/// builds fail) from a package-caused one.
pub fn sweep_long_broken(
    obs: &ObsClient,
    project: &str,
    factory_packages: &HashSet<String>,
    now_unix: u64,
) -> Result<Vec<LongBrokenPackage>, GeectlError> {
    require_credentials(obs)?;
    let meta = obs.project_meta(project)?;
    sweep_long_broken_with_meta(obs, project, factory_packages, now_unix, &meta)
}

/// The long-broken sweep over an already-fetched meta. The caller
/// checks credentials and fetches the meta, so `sweep_project` can
/// share one fetch between both sweeps.
fn sweep_long_broken_with_meta(
    obs: &ObsClient,
    project: &str,
    factory_packages: &HashSet<String>,
    now_unix: u64,
    meta: &ProjectMeta,
) -> Result<Vec<LongBrokenPackage>, GeectlError> {
    let packages = obs.list_packages(project)?;
    // Multibuild flavors are separate entries in the listing
    // (`pkg:flavor`), but the matrix below is keyed by base package:
    // normalize to distinct base packages first, so a flavor entry
    // matches its base instead of vetoing, and a flavor-only listing
    // still evaluates the base.
    let mut seen: HashSet<&str> = HashSet::new();
    let packages: Vec<String> = packages
        .iter()
        .map(|package| base_package(package))
        .filter(|package| seen.insert(package))
        .map(std::string::ToString::to_string)
        .collect();
    // The Factory listing carries multibuild flavors as separate
    // entries too (`pkg:flavor`): normalize the Factory set to base
    // packages the same way, so a Factory package present only as a
    // flavor still counts as in Factory.
    let factory_packages: HashSet<String> = factory_packages
        .iter()
        .map(|package| base_package(package).to_string())
        .collect();
    // Multibuild flavors are expanded into their own statuses, so
    // a flavor's failure is visible per flavor (`pkg:flavor`) and
    // its history can be checked like the base package's.
    let results = obs.results(
        project,
        &ResultsQuery {
            multibuild: true,
            locallink: true,
            ..Default::default()
        },
    )?;

    // Each repository's Tumbleweed status, resolved once: the check
    // follows the first path transitively through the project's own
    // tree (a repo building against a subproject repo ultimately
    // builds against that repo's target), and may fetch subproject
    // metas, cached. The cache is seeded with the swept project's
    // own meta, so a repo pathing to the project itself does not
    // re-fetch it over the API.
    let mut meta_cache: HashMap<String, Option<ProjectMeta>> = HashMap::new();
    meta_cache.insert(project.to_string(), Some(meta.clone()));
    let mut is_tumbleweed: HashMap<String, bool> = HashMap::new();
    for repo in &meta.repositories {
        let tw = repo_is_tumbleweed_resolved(obs, project, repo, &mut meta_cache)?;
        is_tumbleweed.insert(repo.name.clone(), tw);
    }

    // The build matrix, keyed by (repository, base package): the
    // statuses with the architecture each came from and whether the
    // cell carrying them is settled. Cells from another project are
    // not evidence about this project and are skipped. Multibuild
    // flavors travel as `pkg:flavor` and belong to `pkg`; the full
    // flavor name stays on the status for the history lookup.
    let mut by_repo_package: BuildMatrix = HashMap::new();
    for cell in &results.results {
        if cell.project != project {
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

    let mut broken: Vec<LongBrokenPackage> = Vec::new();
    for package in &packages {
        let in_factory = factory_packages.contains(package);
        // Settled failure evidence in every repository that counts
        // for this package, excluding Tumbleweed for a devel-only
        // package. A repository without it — missing, neutral,
        // waiting, dirty, or a success — vetoes the listing:
        // broken means failing everywhere that counts.
        let mut failures: Vec<RepoFailure> = Vec::new();
        let mut unproven = false;
        for repo in &meta.repositories {
            if in_factory || !is_tumbleweed[&repo.name] {
                let entries = by_repo_package.get(&(repo.name.clone(), package.clone()));
                match entries.and_then(|entries| settled_failure_codes(entries)) {
                    Some(codes) => failures.push(RepoFailure {
                        repository: repo.name.clone(),
                        codes,
                        last_success_unix: None,
                    }),
                    None => {
                        unproven = true;
                        break;
                    }
                }
            }
        }
        if unproven || failures.is_empty() {
            continue;
        }
        // Never-integrated is the cheap veto: one request search
        // per package, before the per-(repository, architecture,
        // flavor) job-history reads below. A package that was
        // integrated once is never long-broken, and most candidates
        // in a devel project were.
        if ever_integrated(obs, project, package)? {
            continue;
        }
        // Sustained: no success in the threshold in any counting
        // repository, on any failing architecture or multibuild
        // flavor there. Every failing (architecture, flavor) history
        // is read: a recent success on another architecture or
        // flavor vetoes the listing, and a history that does not
        // reach back past the threshold with no success does not
        // qualify either.
        let mut sustained = true;
        for failure in &mut failures {
            let failing: Vec<(String, String)> = by_repo_package
                .get(&(failure.repository.clone(), package.clone()))
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|(_, settled, s)| *settled && is_failure_code(&s.code))
                        .map(|(arch, _, s)| (arch.clone(), s.package.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let mut last_success: Option<u64> = None;
            for (arch, flavor_package) in failing {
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
                        .filter(|e| is_success_code(&e.code))
                        .filter_map(|e| e.endtime.or(e.starttime).or(e.readytime))
                        .max(),
                );
                if !sustained_broken(&history, now_unix) {
                    sustained = false;
                    break;
                }
            }
            failure.last_success_unix = last_success;
            if !sustained {
                break;
            }
        }
        if !sustained {
            continue;
        }
        broken.push(LongBrokenPackage {
            project: project.to_string(),
            package: package.clone(),
            in_factory,
            failures,
        });
    }
    broken.sort_by(|a, b| a.package.cmp(&b.package));
    Ok(broken)
}

/// Both sweeps for one project. `factory_packages` is the Factory
/// package list, fetched once by the caller.
pub fn sweep_project(
    obs: &ObsClient,
    project: &str,
    factory_packages: &HashSet<String>,
    now_unix: u64,
) -> Result<ProjectHygiene, GeectlError> {
    require_credentials(obs)?;
    let meta = obs.project_meta(project)?;
    Ok(ProjectHygiene {
        project: project.to_string(),
        obsolete_repositories: sweep_obsolete_repositories_with_meta(obs, project, &meta)?,
        long_broken_packages: sweep_long_broken_with_meta(
            obs,
            project,
            factory_packages,
            now_unix,
            &meta,
        )?,
    })
}

/// Both sweeps for each project, in the order given. Duplicate
/// projects are swept once (first occurrence wins). The Factory
/// package list is fetched once and shared across the projects.
pub fn run_hygiene(
    obs: &ObsClient,
    projects: &[String],
    now_unix: u64,
) -> Result<HygieneReport, GeectlError> {
    require_credentials(obs)?;
    let factory_packages: HashSet<String> =
        obs.list_packages(FACTORY_PROJECT)?.into_iter().collect();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut report = HygieneReport {
        generated_unix: now_unix,
        projects: Vec::new(),
    };
    for project in projects {
        if !seen.insert(project.as_str()) {
            continue;
        }
        report
            .projects
            .push(sweep_project(obs, project, &factory_packages, now_unix)?);
    }
    Ok(report)
}

/// List the OBS projects where `login` is a project-level
/// maintainer, through geectl's membership list: the
/// role filter keeps maintainer rows and the kind filter keeps
/// projects, so package-level maintainership never qualifies a
/// project. Group-held roles resolve inside the list. A search or
/// meta failure fails the whole list; a 404 skips the item with a
/// report — the list's own fail-closed shape, which the resolution
/// below turns into "enforce nothing this cycle".
fn lookup_maintained_projects(obs: &ObsClient, login: &str) -> Result<Vec<String>, GeectlError> {
    let client = MembershipClient::new(Some(obs), None);
    let list = client.list(&MembershipsByPerson {
        login: login.to_string(),
        roles: vec!["maintainer".to_string()],
        kind: Some(MembershipKind::Project),
        backend: Some(PersonBackend::Obs),
    })?;
    // A meta read that 404s skips the project instead of failing
    // the list: the skip is reported, one stderr line each, like
    // the pull-request search reports its skipped items — a
    // vanished project must be visible, never silently missing
    // from the sweep.
    for skipped in &list.skipped_items {
        eprintln!("{}", skipped_maintained_project_line(skipped));
    }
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
/// including roles held through a group): the maintainer scope
/// for the report-only feed (`--maintainer`, see
/// `docs/report-only-feed.md`). The membership search is the OBS
/// side of maintainership — the same maintainer roles the git
/// `_maintainership.json` index mirrors. A meta read that 404s
/// skips the package instead of failing the list: the skip is
/// reported, one stderr line each, like the project lookup — a
/// vanished package must be visible, never silently missing from
/// the scope. Any other failure fails the whole lookup: an
/// unexpected response is an error, never a silently partial
/// scope — a failed scope read must not scope the feed to
/// nothing or to everything.
pub fn lookup_maintained_packages(
    obs: &ObsClient,
    login: &str,
) -> Result<Vec<String>, GeectlError> {
    let client = MembershipClient::new(Some(obs), None);
    let list = client.list(&MembershipsByPerson {
        login: login.to_string(),
        roles: vec!["maintainer".to_string()],
        kind: Some(MembershipKind::Package),
        backend: Some(PersonBackend::Obs),
    })?;
    for skipped in &list.skipped_items {
        eprintln!("{}", skipped_maintained_package_line(skipped));
    }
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

/// Resolve the projects a hygiene run sweeps: the
/// `--project` flags first, then the authenticated user's
/// project-level maintainerships from OBS, minus the
/// `hygiene_projects` exclusion list from the config. Duplicates
/// are kept here; `run_hygiene` dedupes them.
/// `login` is the authenticated OBS username (None when the client
/// carries no Basic credentials); `maintained_projects` lists that
/// login's maintained projects and runs only when no CLI override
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
        // CLI values are user input like the config entries: validate
        // each one here, so `--project ..` fails fast with a clear
        // error instead of failing deep in the run at the first
        // OBS call.
        for project in cli_projects {
            if !geectl::obs_name::valid_obs_name(project) {
                return Err(format!(
                    "invalid --project {project:?}: expected a valid OBS project name"
                ));
            }
        }
        return Ok(cli_projects.to_vec());
    }
    let Some(login) = login.filter(|v| !v.trim().is_empty()) else {
        return Err("missing OBS credentials".to_string());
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
/// the client they already built. A lookup failure resolves to the
/// static [`MAINTAINED_PROJECTS_LOOKUP_FAILED`]: the lookup's own
/// error can name the login (the OBS search URL carries it) and the
/// error is logged, so it never surfaces.
pub fn resolve_hygiene_projects_for_obs(
    config: &crate::config::Config,
    cli_projects: &[String],
    obs: &ObsClient,
) -> Result<Vec<String>, String> {
    resolve_hygiene_projects(
        config,
        cli_projects,
        obs.credentials().username(),
        &|login| {
            lookup_maintained_projects(obs, login)
                .map_err(|_| MAINTAINED_PROJECTS_LOOKUP_FAILED.to_string())
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert!(!cell_is_settled(&cell(project, "building", false), project));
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
        assert!(resolve_hygiene_projects(&cfg, &[], Some("bob"), &empty)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn resolve_projects_rejects_an_invalid_cli_project() {
        use crate::config::load_config_text;
        let cfg = load_config_text("").unwrap();
        let never_called = |_: &str| -> Result<Vec<String>, String> {
            Err("lookup must not run for a rejected CLI project".to_string())
        };
        for bad in ["..", "."] {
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
                "https://api.opensuse.org/group",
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
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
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
                "https://api.opensuse.org/group",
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
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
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
    fn lookup_maintained_packages_admits_direct_and_group_grants() {
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/group",
                "<directory count=\"2\"><entry name=\"factory-maintainers\"/><entry name=\"python-maintainers\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/group/factory-maintainers",
                "<group><title>Factory maintainers</title><person userid=\"alice\"/><person userid=\"carol\"/></group>",
            )
            .with(
                "https://api.opensuse.org/group/python-maintainers",
                "<group><title>Python maintainers</title><person userid=\"bob\"/></group>",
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
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "alice".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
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
        // cannot change it.
        assert!(resolve_hygiene_projects(&cfg, &[], None, &never_called).is_err());
        // A blank login is the same as unset.
        assert!(resolve_hygiene_projects(&cfg, &[], Some("   "), &never_called).is_err());
        // The home project is no fallback either: the lookup is the
        // only source once the CLI is empty.
        let cfg = load_config_text("home_project: home:bob\n").unwrap();
        assert!(resolve_hygiene_projects(&cfg, &[], None, &never_called).is_err());
    }
}
