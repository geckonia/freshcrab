//! The gateway: the seam between freshcrab and geectl.
//!
//! The worker drives the forges through this trait, never through geectl's
//! types directly and never through raw HTTP: every forge operation the
//! worker needs is a typed method here. The shipped implementation
//! delegates to geectl's `ObsClient`/`SrFiling` and to the unified
//! pull-request surface for maintenance filing; tests use a fake
//! that returns canned values, so no test pins geectl's HTTP shapes
//! (URLs, bodies) — geectl's behaviour is tested in geectl, and
//! freshcrab tests only its own logic.

use crate::dry_run::DryRun;
use crate::forward::ReviewerRole;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{
    GiteaClient, GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution,
};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, FiledRequest, MaintainedInstance, MaintenanceBranchOptions,
    MaintenanceBranchResult, NamedRole, ObsClient, Owner, Request, RequestSearch, RevisionSpec,
    SrFiling, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, PullRequestClient, Submitted};
use std::collections::BTreeMap;

/// True when a forge error is transient (a 5xx, a timeout, or a
/// network failure): worth one more attempt after a beat, unlike
/// a refusal or a missing object, which retries fail the same way.
pub(crate) fn is_transient_error(error: &GeectlError) -> bool {
    matches!(
        error.kind(),
        ErrorKind::ServerError | ErrorKind::Timeout | ErrorKind::NetworkError
    )
}

/// Retry a forge read while it fails transiently, up to three
/// attempts with a short backoff between them: a 429 (mapped to
/// ServerError by geectl) retried at once only deepens the rate
/// limit, and a flaky 500 needs a beat to recover. A
/// non-transient failure returns at once, and the last error is
/// the failure — the caller surfaces it, so a retried read never
/// hides its diagnostic.
///
/// This stacks on geectl's own GET retry (geectl retries each
/// GET up to 3 times, 1s/2s/4s backoff): one logical
/// read can cost up to 12 HTTP attempts, and the outer 100/200 ms
/// backoff is small next to the inner one. Bounded and fail-safe,
/// so the layering stands — it is documented here, not hidden.
pub(crate) fn retry_transient<T>(
    mut read: impl FnMut() -> Result<T, GeectlError>,
) -> Result<T, GeectlError> {
    let mut last_error = None;
    for attempt in 0..3 {
        match read() {
            Ok(value) => return Ok(value),
            Err(err) if is_transient_error(&err) => last_error = Some(err),
            Err(err) => return Err(err),
        }
        if attempt < 2 {
            std::thread::sleep(std::time::Duration::from_millis(100 * (attempt + 1)));
        }
    }
    Err(last_error.expect("three attempts leave an error"))
}

/// The forge operations the worker needs, as typed methods. The filing
/// methods take freshcrab's [`DryRun`]: in dry-run they record the
/// would-do plan (via geectl's own dry-run guard) and file nothing;
/// in live mode they file and return the filed submission. Maintenance
/// filing is one operation over both forges: the caller names the
/// forge in the target (OBS incident or Gitea pull request) and the
/// gateway files it through geectl's unified maintenance submission;
/// there is no silent fallback between forges.
pub trait ObsGateway {
    fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError>;
    /// Resolve the changelog target from the server, for a caller
    /// with no checkout: geectl's resolve_changelog_target_server
    /// precedence - the branch package's maintenance link origin
    /// wins, else the supplied devel when it names another project,
    /// else None (a new package has no other project to compare
    /// against; never origin-or-own). `own` is the project the
    /// checkout would commit to, `package` the branch package,
    /// `devel` the already-resolved (devel project, devel package),
    /// or None when the caller resolved none. The devel is an
    /// input, never re-read: re-reading package_meta would lose
    /// the git-index fallback the caller's step-1 resolution
    /// already applied. A failed read is an error: an unresolvable
    /// target is UNKNOWN, never targetless-green.
    fn resolve_changelog_target_server(
        &self,
        own: &str,
        package: &str,
        devel: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, GeectlError>;
    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError>;
    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError>;
    /// The owner entries geectl's `owners` reads for a package
    /// (`GET /search/owner`, one entry per level). The submitter
    /// feeds them to the autoforward gate's first leg.
    fn owners(&self, project: &str, package: &str) -> Result<Vec<Owner>, GeectlError>;
    /// The members of an OBS group, by group id. The submitter
    /// expands `@`-groups from the git maintainership file and
    /// OBS group owners through this before any identity match:
    /// a group id itself never grants.
    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError>;
    /// The reviewer role on a package, at its finest level: a
    /// reviewer person on the package meta is `Package`, a reviewer
    /// group at either level is `Group`, a reviewer person on the
    /// project meta is `Project`, anything else is `None`. Every
    /// non-`None` role blocks the autoforward gate; the level is
    /// diagnostic only. A missing package meta (404) reads as no
    /// package-level reviewers — a package that does not exist yet
    /// has none of its own — while the project reviewers still
    /// count; any other failed read is an error.
    fn reviewer_role(&self, project: &str, package: &str) -> Result<ReviewerRole, GeectlError>;
    /// The scmsync URL a package syncs from, when it is git-backed
    /// (`package_scmsync`, meta-or-obsinfo route). `None` means
    /// the package is not git-backed and the git leg abstains.
    fn package_scmsync(&self, project: &str, package: &str) -> Result<Option<String>, GeectlError>;
    /// The git `_maintainership.json` for a maintainership repo.
    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError>;
    /// The `Reviewers` list from a maintainership repo's
    /// `workflow.config` (JSON with comments): the scmsync-workflow
    /// reviewer leg. A missing file reads as no workflow reviewers
    /// only when the repo itself exists (verified with a repo read);
    /// a file that does not parse is an error — the gate fails
    /// closed, never "no reviewers". A missing or private repo is
    /// an error too: Gitea answers 404 for a repo the token cannot
    /// see, so an empty set on an unverified 404 would fall back
    /// to the OBS role and bypass ScmsyncWorkflow blocking.
    fn workflow_reviewers(&self, owner: &str, repo: &str) -> Result<Vec<String>, GeectlError>;
    /// One request's full document, with history (`withhistory=1`).
    /// The submitter reads it to rebuild a forward's state and
    /// description from the request itself.
    fn show_request(&self, id: &str) -> Result<Request, GeectlError>;
    /// The open request ids for a package.
    fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError>;
    /// Requests matching a search (declined/accepted history for
    /// the forward evaluation).
    fn search_requests(&self, search: &RequestSearch) -> Result<Vec<Request>, GeectlError>;
    /// One source file's content, at a revision when given
    /// (`None` reads the current files). The submitter reads the
    /// latest `.changes` entry from the reviewed revision.
    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError>;
    /// The files of a package, by name, with their source md5s
    /// (a file the listing carries no md5 for reads `"-"`, like
    /// the gate stamp's missing-file mark). The worker reads the
    /// branch tree through this to bind the gate stamp to the exact
    /// tree the filing files.
    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError>;
    /// The files of a package at a revision, by name, with their
    /// source md5s — the rev-aware form of [`source_files`]. The
    /// submitter re-lists the devel tree at the reviewed revision
    /// and refuses a forward whose current tree moved since the
    /// review.
    fn source_files_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<BTreeMap<String, String>, GeectlError>;
    fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError>;
    fn file_submit(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, GeectlError>;
    /// File one forward through geectl's forward entry point
    /// (`SrFiling::file_forward`): like `file_submit`, but the
    /// supersede is scoped to the payload's hop, and a foreign
    /// open forward for the same hop is refused live (naming the
    /// open request) instead of being refused by the server with
    /// a 403. The plain submit entry point runs neither guard,
    /// so forwards never file through it.
    fn file_forward(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, GeectlError>;
    /// File one maintenance update through geectl's unified
    /// maintenance submission: an OBS incident for a
    /// `MaintenanceTarget::Obs` target, a Gitea pull request for a
    /// `MaintenanceTarget::Gitea` target. Returns the filed
    /// submission (backend-neutral handle) in live mode, None in
    /// dry-run. The Gitea arm needs a Gitea client on the gateway
    /// (see `GeectlObsGateway::with_gitea`); without one it fails
    /// closed.
    fn file_maintenance_update(
        &self,
        target: &MaintenanceTarget,
        dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError>;
    /// Resolve the pool repo and codestream branch a Leap release
    /// is maintained on (`pool/<package>` at e.g. `slfo-1.2` for
    /// leap-16.0). A read: it runs in dry-run too. Needs the Gitea
    /// arm; without one it fails closed.
    fn maintenance_pool(&self, package: &str, release: &str)
        -> Result<PoolResolution, GeectlError>;
    /// The login the Gitea token belongs to: the fork owner a
    /// maintenance pull request is filed from. A read: it runs in
    /// dry-run too. Needs the Gitea arm; without one it fails closed.
    fn gitea_login(&self) -> Result<String, GeectlError>;
    /// The files of a Gitea branch, by path, with their content
    /// hashes (the git blob SHAs): the exact-tree read for a pool
    /// pull request, the Gitea arm's equivalent of `source_files`.
    /// The tree key hashes them like the OBS md5s — the two never
    /// mix (one arm, one branch), and the blob SHA is the content
    /// identity either way. A truncated tree listing fails: a cut
    /// listing would stamp a tree that omits files. Needs the Gitea
    /// arm; without one it fails closed.
    fn gitea_branch_files(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError>;
    /// One file's content from a Gitea branch, for the changelog
    /// snapshot of a pool pull request. Needs the Gitea arm; without
    /// one it fails closed.
    fn gitea_file(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        path: &str,
    ) -> Result<String, GeectlError>;
    /// Branch `package` into its maintenance branch project and
    /// return where it landed (None in dry-run: nothing branched).
    /// The branch project defaults to the server-derived
    /// `home:<user>:branches:OBS_Maintained:<package>`; pass a target
    /// project in `options` to land it elsewhere. A target naming a
    /// maintained product is refused. The live executor's branch step
    /// for a Leap plan goes through here, never through geectl's
    /// `ObsClient` directly.
    fn maintenance_branch(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError>;
    /// Branch `package` for a git-maintained Leap release: fork the
    /// pool repo and set up the OBS package behind it (scmsync).
    /// The fix branch itself is created separately, by the live
    /// executor's apply step under the conventional name, before
    /// filing — this call does not create it. Returns where the
    /// fork landed (None in dry-run: nothing branched). Needs the
    /// Gitea arm; without one it fails closed. The live executor's
    /// branch step for a git-maintained Leap plan goes through here,
    /// never through geectl's `GiteaClient` directly.
    fn maintenance_branch_gitea(
        &self,
        package: &str,
        release: &str,
        options: &GiteaMaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError>;
    /// File `payload` as a change-devel request: move the devel
    /// project of a package. Returns the new request id in live mode,
    /// None in dry-run. The admin operation from geectl #18; no
    /// production caller yet (a caller is a separate decision), but
    /// the seam is the complete maintenance-request surface so an
    /// admin flow never reaches past the gateway.
    fn file_change_devel(
        &self,
        payload: &ChangeDevelPayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError>;
    /// File `payload` as a delete request: delete a package, a
    /// repository, or a whole project. Returns the new request id in
    /// live mode, None in dry-run. The admin operation from geectl
    /// #18; no production caller yet (a caller is a separate
    /// decision), but the seam is the complete maintenance-request
    /// surface so an admin flow never reaches past the gateway.
    fn file_delete_request(
        &self,
        payload: &DeletePayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError>;
}

/// The shipped gateway: every operation delegates to geectl. The
/// Gitea arm is optional: without it the OBS operations work and
/// every Gitea operation fails closed (see `with_gitea`).
pub struct GeectlObsGateway<'a> {
    obs: &'a ObsClient<'a>,
    gitea: Option<&'a GiteaClient<'a>>,
}

impl<'a> GeectlObsGateway<'a> {
    pub fn new(obs: &'a ObsClient<'a>) -> Self {
        GeectlObsGateway { obs, gitea: None }
    }

    /// Attach the Gitea client the maintenance Gitea arm files and
    /// reads through. The pipeline wires the sole buildable Gitea
    /// instance here; without it the Gitea arm fails closed instead
    /// of filing to the wrong forge.
    pub fn with_gitea(mut self, gitea: &'a GiteaClient<'a>) -> Self {
        self.gitea = Some(gitea);
        self
    }

    /// One directory listing through geectl: the current files
    /// (`rev` None) or the files at a revision. A file the listing
    /// carries no md5 for reads `"-"`, like the gate stamp's
    /// missing-file mark.
    fn list_source_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        let listing = self.obs.list_files(project, package, rev, false)?;
        Ok(listing
            .entries
            .into_iter()
            .map(|file| (file.name, file.md5.unwrap_or_else(|| "-".to_string())))
            .collect())
    }
}

/// The failure a Gitea-arm operation returns when no Gitea client
/// is wired into the gateway.
fn missing_gitea_arm() -> GeectlError {
    GeectlError::new(ErrorKind::ConfigError, MISSING_GITEA_ARM_MESSAGE)
}

/// The wording of the missing-Gitea-arm refusal, kept next to the
/// constructor that produces it so the matcher below cannot desync
/// from it: the kind alone does not identify the refusal
/// (`ConfigError` also covers other misconfiguration).
const MISSING_GITEA_ARM_MESSAGE: &str =
    "no Gitea client configured for maintenance: no Gitea instance is wired into the gateway";

/// True when `err` is the gateway missing-Gitea-arm refusal: no
/// Gitea client is wired into the gateway, so no Gitea operation
/// can run. The worker fail-closed branches match on this, never
/// on the message text directly.
pub(crate) fn is_missing_gitea_arm(err: &GeectlError) -> bool {
    err.kind() == ErrorKind::ConfigError && err.to_string().contains(MISSING_GITEA_ARM_MESSAGE)
}

impl ObsGateway for GeectlObsGateway<'_> {
    fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        // geectl returns the record; the gateway's contract is the pair.
        self.obs
            .devel_project(project, package)
            .map(|record| record.map(|r| (r.project, r.package)))
    }

    fn resolve_changelog_target_server(
        &self,
        own: &str,
        package: &str,
        devel: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, GeectlError> {
        // The gateway's contract is the borrowed pair; geectl's fn
        // takes the owned pair.
        geectl::changelog::target::resolve_changelog_target_server(
            self.obs,
            own,
            package,
            devel.map(|(project, package)| (project.to_string(), package.to_string())),
        )
    }

    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        self.obs.devel_version(package)
    }

    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        self.obs.has_open_sr(package)
    }

    fn owners(&self, project: &str, package: &str) -> Result<Vec<Owner>, GeectlError> {
        self.obs.owners(project, package)
    }

    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        self.obs.group_members(group)
    }

    fn reviewer_role(&self, project: &str, package: &str) -> Result<ReviewerRole, GeectlError> {
        let project_meta = self.obs.project_meta(project)?;
        let package_meta = match self.obs.package_meta(project, package) {
            Ok(meta) => Some(meta),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let has_reviewer = |roles: &[NamedRole]| roles.iter().any(|role| role.role == "reviewer");
        if let Some(meta) = &package_meta {
            if has_reviewer(&meta.persons) {
                return Ok(ReviewerRole::Package);
            }
            if has_reviewer(&meta.groups) {
                return Ok(ReviewerRole::Group);
            }
        }
        if has_reviewer(&project_meta.persons) {
            return Ok(ReviewerRole::Project);
        }
        if has_reviewer(&project_meta.groups) {
            return Ok(ReviewerRole::Group);
        }
        Ok(ReviewerRole::None)
    }

    fn package_scmsync(&self, project: &str, package: &str) -> Result<Option<String>, GeectlError> {
        self.obs.package_scmsync(None, project, package)
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        gitea.maintainership(owner, repo)
    }

    fn workflow_reviewers(&self, owner: &str, repo: &str) -> Result<Vec<String>, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        match gitea.raw_file(owner, repo, "workflow.config", None) {
            Ok(body) => parse_workflow_reviewers(&body),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // A 404 names either a missing file or a missing or
                // private repo: verify the repo exists before
                // reading "no workflow reviewers" — the empty set
                // falls back to the OBS role, which can bypass
                // ScmsyncWorkflow blocking. A missing or private
                // repo is an error, never an empty set.
                match gitea.repo_get(owner, repo) {
                    Ok(_) => Ok(Vec::new()),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn show_request(&self, id: &str) -> Result<Request, GeectlError> {
        self.obs.show_request(id)
    }

    fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        self.obs.open_requests_for_package(project, package)
    }

    fn search_requests(&self, search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        self.obs.search_requests(search)
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        self.obs.cat(project, package, file, rev)
    }

    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        self.list_source_files(project, package, None)
    }

    fn source_files_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        self.list_source_files(project, package, Some(rev))
    }

    fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        self.obs.maintained_instances(package, options)
    }

    fn file_submit(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let filing = SrFiling::new(self.obs, &geectl_dry);
        let result = filing.file(payload);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }

    fn file_forward(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        // The forward entry point, not the plain submit: its
        // supersede is scoped to the payload's hop, and a foreign
        // open forward for the same hop is refused live, naming
        // the open request. The dry-run handling is the same.
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let filing = SrFiling::new(self.obs, &geectl_dry);
        let result = filing.file_forward(payload);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }

    fn file_maintenance_update(
        &self,
        target: &MaintenanceTarget,
        dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        // The Gitea arm needs a Gitea client on the gateway; refuse
        // locally with the shared missing-arm wording instead of
        // letting geectl refuse with its own message, which the
        // worker fail-closed branches would not recognise as the
        // missing arm. The OBS arm files without one (the dry-run
        // test below files an incident with no client wired).
        if matches!(target, MaintenanceTarget::Gitea { .. }) {
            self.gitea.ok_or_else(missing_gitea_arm)?;
        }
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let filing = PullRequestClient::new(Some(self.obs), self.gitea);
        let result = filing.submit_maintenance(target, &geectl_dry);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }

    fn maintenance_pool(
        &self,
        package: &str,
        release: &str,
    ) -> Result<PoolResolution, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        gitea.pool_resolve(package, release)
    }

    fn gitea_login(&self) -> Result<String, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        Ok(gitea.whoami()?.login)
    }

    fn gitea_branch_files(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        let Some(gitea) = self.gitea else {
            return Err(missing_gitea_arm());
        };
        let head = gitea.branch_head(owner, repo, branch)?;
        let tree = gitea.repo_tree(owner, repo, &head, true)?;
        if tree.truncated {
            return Err(GeectlError::new(
                ErrorKind::ServerError,
                format!("Gitea tree listing for {owner}/{repo}@{branch} is truncated"),
            ));
        }
        Ok(tree
            .entries
            .into_iter()
            .filter(|entry| entry.entry_type == "blob")
            .map(|entry| (entry.path, entry.sha))
            .collect())
    }

    fn gitea_file(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        path: &str,
    ) -> Result<String, GeectlError> {
        let Some(gitea) = self.gitea else {
            return Err(missing_gitea_arm());
        };
        gitea.raw_file(owner, repo, path, Some(branch))
    }

    fn maintenance_branch(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError> {
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let result = self.obs.maintenance_branch(package, options, &geectl_dry);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }

    fn maintenance_branch_gitea(
        &self,
        package: &str,
        release: &str,
        options: &GiteaMaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let result = gitea.maintenance_branch(self.obs, package, release, options, &geectl_dry);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }

    fn file_change_devel(
        &self,
        payload: &ChangeDevelPayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let filing = SrFiling::new(self.obs, &geectl_dry);
        let result = filing.file_change_devel(payload);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }

    fn file_delete_request(
        &self,
        payload: &DeletePayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let filing = SrFiling::new(self.obs, &geectl_dry);
        let result = filing.file_delete_request(payload);
        dry_run.merge_plan(&geectl_dry.plan());
        result
    }
}

/// One recorded `resolve_changelog_target_server` call:
/// (own, package, devel).
#[cfg(test)]
type ChangelogTargetCall = (String, String, Option<(String, String)>);

/// A fake gateway for tests: canned results per operation, returned
/// on every call. The filed-submit result carries the request id and
/// the superseded ids (`FiledRequest` is not `Clone`, so the fake
/// stores the parts and builds it fresh per call). Tests set the
/// fields they need; unset operations return the empty default
/// (no devel project, no devel version, no open SR, no maintained
/// instances, nothing filed).
#[cfg(test)]
pub struct FakeObsGateway {
    pub devel_project: Result<Option<(String, String)>, GeectlError>,
    /// Devel project by Factory package, checked before
    /// `devel_project`: tests that need the devel name to follow
    /// the queried package pin it here instead of the single
    /// canned answer.
    pub devel_project_by_key: BTreeMap<String, (String, String)>,
    pub devel_version: Result<Option<String>, GeectlError>,
    /// The canned resolve_changelog_target_server answer: the
    /// server-side changelog target, or the canned error. The
    /// default is Ok(None) - no resolvable target - so a test
    /// that needs a target pins it here.
    pub resolve_changelog_target_server: Result<Option<(String, String)>, GeectlError>,
    /// (own, package, devel) triples resolve_changelog_target_server
    /// was called with, in call order (test pin: the worker must
    /// resolve the target through the gateway with the plan's
    /// step-1 pair, never re-read it or pass the plan target).
    pub resolve_changelog_target_server_calls: std::cell::RefCell<Vec<ChangelogTargetCall>>,
    pub has_open_sr: Result<bool, GeectlError>,
    pub owners: Result<Vec<Owner>, GeectlError>,
    pub group_members: Result<Vec<String>, GeectlError>,
    pub reviewer_role: Result<ReviewerRole, GeectlError>,
    pub package_scmsync: Result<Option<String>, GeectlError>,
    pub maintainership: Result<Maintainership, GeectlError>,
    pub workflow_reviewers: Result<Vec<String>, GeectlError>,
    pub show_request: Result<Request, GeectlError>,
    pub open_requests_for_package: Result<Vec<String>, GeectlError>,
    pub search_requests: Result<Vec<Request>, GeectlError>,
    pub source_file: Result<String, GeectlError>,
    /// Leading transient failures to inject on `source_file`
    /// reads: each read consumes one and fails with a transient
    /// error before the canned answer, so a test can pin an
    /// inline retry around a flaky read.
    pub source_file_failures: std::cell::RefCell<usize>,
    /// File contents by (project, package, file), checked before
    /// `source_file`: tests that need distinct branch vs target
    /// content pin it here instead of the single canned file.
    pub source_file_by_key: BTreeMap<(String, String, String), String>,
    pub gitea_branch_files: Result<BTreeMap<String, String>, GeectlError>,
    pub gitea_file: Result<String, GeectlError>,
    /// File contents by (owner, repo, branch, path), checked before
    /// `gitea_file`: tests that need distinct spec vs changes
    /// content pin it here instead of the single canned file.
    pub gitea_file_by_key: BTreeMap<(String, String, String, String), String>,
    pub source_files: Result<BTreeMap<String, String>, GeectlError>,
    /// Tree listings by (project, package), checked before
    /// `source_files`: tests that need the listing to depend on
    /// the package pin it here instead of the single canned listing.
    pub source_files_by_key: BTreeMap<(String, String), BTreeMap<String, String>>,
    /// Listing errors by (project, package), checked before
    /// `source_files_by_key`: tests that need one package absent
    /// (a gone devel package) while another is present pin the
    /// NotFound here instead of failing every listing.
    pub source_files_err_by_key: BTreeMap<(String, String), GeectlError>,
    /// Tree listings by (project, package, revision), checked
    /// before `source_files`: tests that need the listing at the
    /// reviewed revision to differ from the current one pin it
    /// here instead of the single canned listing.
    pub source_files_by_rev: BTreeMap<(String, String, String), BTreeMap<String, String>>,
    pub source_files_at_rev_err_by_key: BTreeMap<(String, String, String), GeectlError>,
    pub maintained_instances: Result<Vec<MaintainedInstance>, GeectlError>,
    pub file_submit: Result<Option<(String, Vec<String>)>, GeectlError>,
    /// Hook run at POST time inside `file_submit`: tests pin
    /// pre-POST state through it (e.g. that the filing intent is
    /// already durable on disk when the POST runs).
    pub file_submit_hook: std::cell::RefCell<Option<std::rc::Rc<dyn Fn()>>>,
    /// The canned `file_forward` answer, separate from
    /// `file_submit`: forwards file through `file_forward`
    /// only, so a test that cans only `file_submit` proves the
    /// routing instead of passing on the wrong entry point.
    pub file_forward: Result<Option<(String, Vec<String>)>, GeectlError>,
    pub file_maintenance_update: Result<Option<Submitted>, GeectlError>,
    pub maintenance_pool: Result<PoolResolution, GeectlError>,
    pub gitea_login: Result<String, GeectlError>,
    pub maintenance_branch: Result<Option<MaintenanceBranchResult>, GeectlError>,
    pub maintenance_branch_gitea: Result<Option<GiteaMaintenanceBranchResult>, GeectlError>,
    pub file_change_devel: Result<Option<String>, GeectlError>,
    pub file_delete_request: Result<Option<String>, GeectlError>,
    /// Packages `maintained_instances` was called for, in call order
    /// (test pin: routing must refuse a not-maintained release before
    /// any listing lookup, so no round-trip is spent on it).
    pub maintained_instances_calls: std::cell::RefCell<Vec<String>>,
    /// Packages `maintenance_branch` was called for, in call order
    /// (test pin: the executor's Leap branch step must request the
    /// branch for the plan's package).
    pub maintenance_branch_calls: std::cell::RefCell<Vec<String>>,
    /// (package, release) pairs `maintenance_branch_gitea` was called
    /// for, in call order (test pin: the executor Gitea branch step
    /// must request the branch for the plan package on the plan release — a wrong-codestream bug must fail the test).
    pub maintenance_branch_gitea_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// (package, release) pairs `maintenance_pool` was called for, in
    /// call order (test pin: the pool resolution must be requested
    /// for the plan package on the plan release).
    pub maintenance_pool_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// Maintenance targets `file_maintenance_update` was called with, in call order
    /// (test pin: the filed forge must be pinnable — a Gitea plan must file a Gitea target).
    pub file_maintenance_update_calls: std::cell::RefCell<Vec<MaintenanceTarget>>,
    /// Reject the credentials for this package only (a
    /// test-injected auth failure); `None` answers every package
    /// from `has_open_sr`.
    pub auth_reject_for: Option<String>,
    /// Packages `has_open_sr` was called for, in call order (test
    /// pin: the dispatcher must stop at the first auth rejection,
    /// so a later package is never checked).
    pub has_open_sr_calls: std::cell::RefCell<Vec<String>>,
    /// (owner, repo) pairs `maintainership` was called for, in call
    /// order (test pin: the scmsync owner/repo must reach the
    /// gateway verbatim — a parser that flattens the OBS project
    /// colon must fail the test, not pass on a canned answer).
    pub maintainership_calls: std::cell::RefCell<Vec<(String, String)>>,
    /// (owner, repo) pairs `workflow_reviewers` was called for, in
    /// call order (same pin as `maintainership_calls`).
    pub workflow_reviewers_calls: std::cell::RefCell<Vec<(String, String)>>,
}

#[cfg(test)]
impl FakeObsGateway {
    pub fn new() -> Self {
        FakeObsGateway {
            devel_project: Ok(None),
            devel_project_by_key: BTreeMap::new(),
            devel_version: Ok(None),
            resolve_changelog_target_server: Ok(None),
            resolve_changelog_target_server_calls: std::cell::RefCell::new(Vec::new()),
            has_open_sr: Ok(false),
            owners: Ok(Vec::new()),
            group_members: Ok(Vec::new()),
            reviewer_role: Ok(ReviewerRole::None),
            package_scmsync: Ok(None),
            maintainership: Err(missing_gitea_arm()),
            workflow_reviewers: Ok(Vec::new()),
            show_request: Err(GeectlError::new(ErrorKind::NotFound, "no request canned")),
            open_requests_for_package: Ok(Vec::new()),
            search_requests: Ok(Vec::new()),
            source_file: Err(GeectlError::new(ErrorKind::NotFound, "no file canned")),
            source_file_failures: std::cell::RefCell::new(0),
            source_file_by_key: BTreeMap::new(),
            gitea_branch_files: Ok(BTreeMap::new()),
            gitea_file: Err(GeectlError::new(
                ErrorKind::NotFound,
                "no gitea file canned",
            )),
            gitea_file_by_key: BTreeMap::new(),
            source_files: Ok(BTreeMap::new()),
            source_files_by_key: BTreeMap::new(),
            source_files_err_by_key: BTreeMap::new(),
            source_files_by_rev: BTreeMap::new(),
            source_files_at_rev_err_by_key: BTreeMap::new(),
            maintained_instances: Ok(Vec::new()),
            file_submit: Ok(None),
            file_submit_hook: std::cell::RefCell::new(None),
            file_forward: Ok(None),
            file_maintenance_update: Ok(None),
            maintenance_pool: Err(missing_gitea_arm()),
            gitea_login: Err(missing_gitea_arm()),
            maintenance_branch: Ok(None),
            maintenance_branch_gitea: Err(missing_gitea_arm()),
            file_change_devel: Ok(None),
            file_delete_request: Ok(None),
            auth_reject_for: None,
            has_open_sr_calls: std::cell::RefCell::new(Vec::new()),
            maintainership_calls: std::cell::RefCell::new(Vec::new()),
            workflow_reviewers_calls: std::cell::RefCell::new(Vec::new()),
            maintained_instances_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_gitea_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_pool_calls: std::cell::RefCell::new(Vec::new()),
            file_maintenance_update_calls: std::cell::RefCell::new(Vec::new()),
        }
    }
}

#[cfg(test)]
impl FakeObsGateway {
    /// The canned answer for one SR filing entry point: the filed
    /// id and superseded ids, or the canned error. Shared by
    /// `file_submit` and `file_forward` so the two entry points
    /// answer identically — only the canned field differs.
    fn canned_filed(
        canned: &Result<Option<(String, Vec<String>)>, GeectlError>,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        match canned {
            Ok(Some((id, superseded))) => Ok(Some(FiledRequest {
                id: id.clone(),
                superseded: superseded.clone(),
                // The fake wires no Gitea client into the filing path,
                // so no freshness check runs; the target is a devel
                // project, so no no-recorded-devel outcome applies.
                freshness: geectl::obs::FreshnessOutcome::SkippedNoClient,
                no_recorded_devel: None,
            })),
            Ok(None) => Ok(None),
            Err(e) => Err(e.clone()),
        }
    }

    /// Packages `has_open_sr` was called for, in call order.
    pub fn has_open_sr_calls(&self) -> Vec<String> {
        self.has_open_sr_calls.borrow().clone()
    }

    /// (own, package, devel) triples resolve_changelog_target_server
    /// was called with, in call order.
    pub fn resolve_changelog_target_server_calls(&self) -> Vec<ChangelogTargetCall> {
        self.resolve_changelog_target_server_calls.borrow().clone()
    }

    /// (owner, repo) pairs `maintainership` was called for, in call order.
    pub fn maintainership_calls(&self) -> Vec<(String, String)> {
        self.maintainership_calls.borrow().clone()
    }

    /// (owner, repo) pairs `workflow_reviewers` was called for, in call order.
    pub fn workflow_reviewers_calls(&self) -> Vec<(String, String)> {
        self.workflow_reviewers_calls.borrow().clone()
    }

    /// Packages `maintained_instances` was called for, in call order.
    pub fn maintained_instances_calls(&self) -> Vec<String> {
        self.maintained_instances_calls.borrow().clone()
    }

    /// Packages `maintenance_branch` was called for, in call order.
    pub fn maintenance_branch_calls(&self) -> Vec<String> {
        self.maintenance_branch_calls.borrow().clone()
    }

    /// (package, release) pairs `maintenance_branch_gitea` was called for, in call order.
    pub fn maintenance_branch_gitea_calls(&self) -> Vec<(String, String)> {
        self.maintenance_branch_gitea_calls.borrow().clone()
    }

    /// (package, release) pairs `maintenance_pool` was called for, in call order.
    pub fn maintenance_pool_calls(&self) -> Vec<(String, String)> {
        self.maintenance_pool_calls.borrow().clone()
    }

    /// Maintenance targets `file_maintenance_update` was called with, in call order.
    pub fn file_maintenance_update_calls(&self) -> Vec<MaintenanceTarget> {
        self.file_maintenance_update_calls.borrow().clone()
    }
}

#[cfg(test)]
impl Default for FakeObsGateway {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl ObsGateway for FakeObsGateway {
    fn devel_project(
        &self,
        _project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        if let Some(pair) = self.devel_project_by_key.get(package) {
            return Ok(Some(pair.clone()));
        }
        self.devel_project.clone()
    }

    fn resolve_changelog_target_server(
        &self,
        own: &str,
        package: &str,
        devel: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, GeectlError> {
        self.resolve_changelog_target_server_calls
            .borrow_mut()
            .push((
                own.to_string(),
                package.to_string(),
                devel.map(|(project, package)| (project.to_string(), package.to_string())),
            ));
        self.resolve_changelog_target_server.clone()
    }

    fn devel_version(&self, _package: &str) -> Result<Option<String>, GeectlError> {
        self.devel_version.clone()
    }

    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        self.has_open_sr_calls
            .borrow_mut()
            .push(package.to_string());
        if self.auth_reject_for.as_deref() == Some(package) {
            // A test-injected auth rejection for this package only:
            // the dispatcher must stop at the first one.
            return Err(GeectlError::new(
                geectl::error::ErrorKind::AuthFailed,
                "unauthorized",
            ));
        }
        self.has_open_sr.clone()
    }

    fn owners(&self, _project: &str, _package: &str) -> Result<Vec<Owner>, GeectlError> {
        self.owners.clone()
    }

    fn group_members(&self, _group: &str) -> Result<Vec<String>, GeectlError> {
        self.group_members.clone()
    }

    fn reviewer_role(&self, _project: &str, _package: &str) -> Result<ReviewerRole, GeectlError> {
        self.reviewer_role.clone()
    }

    fn package_scmsync(
        &self,
        _project: &str,
        _package: &str,
    ) -> Result<Option<String>, GeectlError> {
        self.package_scmsync.clone()
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        self.maintainership_calls
            .borrow_mut()
            .push((owner.to_string(), repo.to_string()));
        self.maintainership.clone()
    }

    fn workflow_reviewers(&self, owner: &str, repo: &str) -> Result<Vec<String>, GeectlError> {
        self.workflow_reviewers_calls
            .borrow_mut()
            .push((owner.to_string(), repo.to_string()));
        self.workflow_reviewers.clone()
    }

    fn show_request(&self, _id: &str) -> Result<Request, GeectlError> {
        self.show_request.clone()
    }

    fn open_requests_for_package(
        &self,
        _project: &str,
        _package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        self.open_requests_for_package.clone()
    }

    fn search_requests(&self, _search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        self.search_requests.clone()
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        _rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        {
            let mut failures = self.source_file_failures.borrow_mut();
            if *failures > 0 {
                *failures -= 1;
                return Err(GeectlError::new(ErrorKind::ServerError, "flaky read"));
            }
        }
        if let Some(text) = self.source_file_by_key.get(&(
            project.to_string(),
            package.to_string(),
            file.to_string(),
        )) {
            return Ok(text.clone());
        }
        self.source_file.clone()
    }

    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        if let Some(err) = self
            .source_files_err_by_key
            .get(&(project.to_string(), package.to_string()))
        {
            return Err(err.clone());
        }
        if let Some(listing) = self
            .source_files_by_key
            .get(&(project.to_string(), package.to_string()))
        {
            return Ok(listing.clone());
        }
        self.source_files.clone()
    }

    fn source_files_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        if let Some(err) = self.source_files_at_rev_err_by_key.get(&(
            project.to_string(),
            package.to_string(),
            rev.to_string(),
        )) {
            return Err(err.clone());
        }
        if let Some(listing) = self.source_files_by_rev.get(&(
            project.to_string(),
            package.to_string(),
            rev.to_string(),
        )) {
            return Ok(listing.clone());
        }
        self.source_files(project, package)
    }

    fn gitea_branch_files(
        &self,
        _owner: &str,
        _repo: &str,
        _branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        self.gitea_branch_files.clone()
    }

    fn gitea_file(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        path: &str,
    ) -> Result<String, GeectlError> {
        if let Some(text) = self.gitea_file_by_key.get(&(
            owner.to_string(),
            repo.to_string(),
            branch.to_string(),
            path.to_string(),
        )) {
            return Ok(text.clone());
        }
        self.gitea_file.clone()
    }

    fn maintained_instances(
        &self,
        package: &str,
        _options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        self.maintained_instances_calls
            .borrow_mut()
            .push(package.to_string());
        self.maintained_instances.clone()
    }

    fn file_submit(
        &self,
        _payload: &SrPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        // Clone the hook out first: the borrow ends with this
        // statement, so a hook that touches the hook cell itself
        // (a one-shot hook clearing itself, say) does not panic
        // on a borrow already held while it runs.
        let hook = self.file_submit_hook.borrow().clone();
        if let Some(hook) = hook {
            hook();
        }
        Self::canned_filed(&self.file_submit)
    }

    fn file_forward(
        &self,
        _payload: &SrPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, GeectlError> {
        Self::canned_filed(&self.file_forward)
    }

    fn file_maintenance_update(
        &self,
        target: &MaintenanceTarget,
        _dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        self.file_maintenance_update_calls
            .borrow_mut()
            .push(target.clone());
        self.file_maintenance_update.clone()
    }

    fn maintenance_pool(
        &self,
        package: &str,
        release: &str,
    ) -> Result<PoolResolution, GeectlError> {
        self.maintenance_pool_calls
            .borrow_mut()
            .push((package.to_string(), release.to_string()));
        self.maintenance_pool.clone()
    }

    fn gitea_login(&self) -> Result<String, GeectlError> {
        self.gitea_login.clone()
    }

    fn maintenance_branch(
        &self,
        package: &str,
        _options: &MaintenanceBranchOptions,
        _dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError> {
        self.maintenance_branch_calls
            .borrow_mut()
            .push(package.to_string());
        self.maintenance_branch.clone()
    }

    fn maintenance_branch_gitea(
        &self,
        package: &str,
        release: &str,
        _options: &GiteaMaintenanceBranchOptions,
        _dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        self.maintenance_branch_gitea_calls
            .borrow_mut()
            .push((package.to_string(), release.to_string()));
        self.maintenance_branch_gitea.clone()
    }

    fn file_change_devel(
        &self,
        _payload: &ChangeDevelPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        self.file_change_devel.clone()
    }

    fn file_delete_request(
        &self,
        _payload: &DeletePayload,
        _dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        self.file_delete_request.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use geectl::gitea::PrCreateOptions;
    use geectl::obs::{MaintenanceIncidentPayload, ObsClient};

    #[test]
    fn transient_error_classification() {
        // Server errors, timeouts, and network errors are
        // transient; auth failures, not-found, and invalid input
        // are not — retrying those only burns rate limit.
        assert!(is_transient_error(&GeectlError::new(
            ErrorKind::ServerError,
            "x"
        )));
        assert!(is_transient_error(&GeectlError::new(
            ErrorKind::Timeout,
            "x"
        )));
        assert!(is_transient_error(&GeectlError::new(
            ErrorKind::NetworkError,
            "x"
        )));
        assert!(!is_transient_error(&GeectlError::new(
            ErrorKind::AuthFailed,
            "x"
        )));
        assert!(!is_transient_error(&GeectlError::new(
            ErrorKind::NotFound,
            "x"
        )));
        assert!(!is_transient_error(&GeectlError::new(
            ErrorKind::InvalidInput,
            "x"
        )));
    }

    #[test]
    fn retry_transient_succeeds_after_a_transient_failure() {
        // One transient failure, then success: the read is
        // attempted twice and the value returns.
        let attempts = std::sync::Mutex::new(0);
        let value = retry_transient(|| {
            let mut attempts = attempts.lock().unwrap();
            *attempts += 1;
            if *attempts == 1 {
                Err(GeectlError::new(ErrorKind::ServerError, "flaky"))
            } else {
                Ok(42)
            }
        })
        .expect("retry succeeds");
        assert_eq!(value, 42);
        assert_eq!(*attempts.lock().unwrap(), 2);
    }

    #[test]
    fn retry_transient_returns_a_non_transient_failure_at_once() {
        // A refusal is not retried: one attempt, the same error.
        let attempts = std::sync::Mutex::new(0);
        let err = retry_transient::<()>(|| {
            *attempts.lock().unwrap() += 1;
            Err(GeectlError::new(ErrorKind::InvalidInput, "refused"))
        })
        .expect_err("refusal returns");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert_eq!(*attempts.lock().unwrap(), 1);
    }

    #[test]
    fn retry_transient_gives_up_after_three_transient_failures() {
        // Three transient failures exhaust the retries: the last
        // error returns, after exactly three attempts.
        let attempts = std::sync::Mutex::new(0);
        let err = retry_transient::<()>(|| {
            *attempts.lock().unwrap() += 1;
            Err(GeectlError::new(ErrorKind::NetworkError, "down"))
        })
        .expect_err("exhausted retries return");
        assert_eq!(err.kind(), ErrorKind::NetworkError);
        assert_eq!(*attempts.lock().unwrap(), 3);
    }

    /// The gateway merges geectl's dry-run filing lines into
    /// freshcrab's plan: filing in dry-run returns None and the
    /// would-file lines land in `DryRun::plan()`. Deleting the merge
    /// in `file_submit` / `file_maintenance_update` must fail this.
    /// The submit target is a devel project, not Factory, so the
    /// factory check before the dry-run guard returns
    /// `SkippedDryRunWithoutCredentials` without credentials (no
    /// network); the fake HTTP client carries no responses.
    #[test]
    fn dry_run_filing_lines_reach_freshcrab_plan() {
        let http = FakeHttpClient::new();
        let obs = ObsClient::new(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let dry = DryRun::new(true);

        let payload = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Update foo to 2.0",
            "- Update to version 2.0.",
            &[],
        )
        .unwrap();
        assert_eq!(gateway.file_submit(&payload, &dry).unwrap(), None);
        assert!(
            dry.plan()
                .iter()
                .any(|l| l.contains("file submit request for foo")),
            "submit filing line missing from plan: {:?}",
            dry.plan()
        );

        let incident = MaintenanceIncidentPayload::new(
            "home:scarabeus_iv",
            &["foo.openSUSE_Leap_15.6_Update"],
            "openSUSE:Maintenance",
            "Backport the fix for foo",
        )
        .unwrap();
        assert_eq!(
            gateway
                .file_maintenance_update(&MaintenanceTarget::Obs(incident), &dry)
                .unwrap(),
            None
        );
        assert!(
            dry.plan()
                .iter()
                .any(|l| l.contains("maintenance incident")),
            "incident filing line missing from plan: {:?}",
            dry.plan()
        );

        // The maintenance branch step: in dry-run nothing is
        // branched and the would-branch line lands in the plan.
        assert_eq!(
            gateway
                .maintenance_branch("foo", &MaintenanceBranchOptions::new(), &dry)
                .unwrap(),
            None
        );
        assert!(
            dry.plan()
                .iter()
                .any(|l| l.contains("branch maintained package foo")),
            "maintenance branch line missing from plan: {:?}",
            dry.plan()
        );

        // A target project override names the landing project in
        // the would-branch line: the executor passes the plan's
        // branch project this way.
        let targeted = MaintenanceBranchOptions::new()
            .with_target_project("home:scarabeus_iv:branches:OBS_Maintained:foo")
            .unwrap();
        assert_eq!(
            gateway.maintenance_branch("foo", &targeted, &dry).unwrap(),
            None
        );
        assert!(
            dry.plan().iter().any(|l| l.contains(
                "branch maintained package foo to home:scarabeus_iv:branches:OBS_Maintained:foo"
            )),
            "targeted maintenance branch line missing from plan: {:?}",
            dry.plan()
        );

        // Change-devel and delete go through SrFiling like the
        // submit path: in dry-run they file nothing and the
        // would-file lines land in the plan.
        let change_devel = ChangeDevelPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Move the devel project for foo",
        )
        .unwrap();
        assert_eq!(
            gateway.file_change_devel(&change_devel, &dry).unwrap(),
            None
        );
        assert!(
            dry.plan()
                .iter()
                .any(|l| l.contains("file change devel request for")),
            "change-devel filing line missing from plan: {:?}",
            dry.plan()
        );

        let delete = DeletePayload::new(
            "home:scarabeus_iv",
            geectl::obs::DeleteTarget::Package("foo".to_string()),
            "Delete foo",
        )
        .unwrap();
        assert_eq!(gateway.file_delete_request(&delete, &dry).unwrap(), None);
        assert!(
            dry.plan()
                .iter()
                .any(|l| l.contains("file delete request for")),
            "delete filing line missing from plan: {:?}",
            dry.plan()
        );
    }

    /// A Gitea maintenance target with no Gitea client wired fails
    /// closed locally with the missing-arm refusal: the trait doc
    /// promises the Gitea arm fails closed without one, and the
    /// refusal must match the shared `is_missing_gitea_arm`
    /// predicate (geectl fails closed itself, but with a different
    /// message the worker fail-closed branches would not
    /// recognise). The OBS arm is unaffected: the dry-run test
    /// above files an incident with no client wired.
    #[test]
    fn file_maintenance_update_gitea_target_without_client_fails_closed() {
        let http = FakeHttpClient::new();
        let obs = ObsClient::new(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let dry = DryRun::new(true);
        let options =
            PrCreateOptions::new("scarabeus_iv:foo-leap-16.0", "slfo-1.2", "Backport foo").unwrap();
        let target = MaintenanceTarget::Gitea {
            owner: "pool".to_string(),
            repo: "foo".to_string(),
            options,
        };
        let err = gateway
            .file_maintenance_update(&target, &dry)
            .expect_err("Gitea target without a client must fail");
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string()
                .contains("no Gitea client configured for maintenance"),
            "expected missing-arm refusal, got {err}"
        );
    }

    /// A 404 on the workflow file is a missing file only when the
    /// repo exists: the verification read proves it, and the
    /// reviewers read empty. A 404 on the repo too is an error,
    /// never an empty set — a missing or private repo must not
    /// fall back to the OBS role.
    #[test]
    fn workflow_reviewers_404_with_existing_repo_reads_empty() {
        let http = FakeHttpClient::new()
            .with_status(
                "https://src.opensuse.org/api/v1/repos/pool/foo/raw/workflow.config",
                404,
                "404 page not found",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/pool/foo",
                r#"{"owner": {"login": "pool"}, "name": "foo", "full_name": "pool/foo", "default_branch": "factory", "private": false, "clone_url": "https://src.opensuse.org/pool/foo.git", "ssh_url": "gitea@src.opensuse.org:pool/foo.git"}"#,
            );
        let obs = ObsClient::new(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        assert_eq!(
            gateway.workflow_reviewers("pool", "foo").unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn workflow_reviewers_404_with_missing_repo_errors() {
        let http = FakeHttpClient::new()
            .with_status(
                "https://src.opensuse.org/api/v1/repos/pool/foo/raw/workflow.config",
                404,
                "404 page not found",
            )
            .with_status(
                "https://src.opensuse.org/api/v1/repos/pool/foo",
                404,
                "404 page not found",
            );
        let obs = ObsClient::new(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        let err = gateway
            .workflow_reviewers("pool", "foo")
            .expect_err("a missing repo must fail, never read empty");
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }

    /// The colon-path scmsync leg, end to end through the real
    /// gateway: a colon project name (`devel:foo`) is the Gitea
    /// owner, and the `maintainership` read issues the HTTP call
    /// with the colon verbatim in the URL. The fake answers only
    /// the exact literal-colon URL, so a mangled owner fails here.
    #[test]
    fn scmsync_colon_owner_maintainership_issues_literal_colon_url() {
        let http = FakeHttpClient::new().with(
            "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/_maintainership.json",
            r#"{
                "header": {"document": "obs-maintainers", "version": "1.0"},
                "project": {"users": ["project_owner1", "project_owner2"], "groups": ["project-maintainer-group"]},
                "packages": {
                    "package1": {"users": ["alice", "bob"], "groups": ["pkg1-maintainers"]},
                    "package2": {"users": ["charlie"], "groups": ["pkg2-maintainers"]}
                }
            }"#,
        );
        let obs = ObsClient::new(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        let maintainership = gateway
            .maintainership("devel:foo", "foo")
            .expect("colon owner must reach the server, not fail validation");
        assert_eq!(
            maintainership.project_maintainers(),
            vec![
                "project_owner1",
                "project_owner2",
                "@project-maintainer-group"
            ]
        );
        assert_eq!(
            maintainership.package_maintainers("package1").unwrap(),
            vec!["alice", "bob", "@pkg1-maintainers"]
        );
        assert!(
            http.gets().contains(
                &"https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/_maintainership.json"
                    .to_string()
            ),
            "expected a GET to the literal-colon URL, got {:?}",
            http.gets()
        );
    }

    /// Same leg, second call: the workflow reviewers read goes
    /// out with the colon owner verbatim and the reviewers come back.
    #[test]
    fn scmsync_colon_owner_workflow_reviewers_issues_literal_colon_url() {
        let http = FakeHttpClient::new().with(
            "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config",
            r#"{
                // the reviewers for this repo
                "Reviewers": ["alice", "bob"],
            }"#,
        );
        let obs = ObsClient::new(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        assert_eq!(
            gateway
                .workflow_reviewers("devel:foo", "foo")
                .expect("colon owner must reach the server, not fail validation"),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert!(
            http.gets().contains(
                &"https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config"
                    .to_string()
            ),
            "expected a GET to the literal-colon URL, got {:?}",
            http.gets()
        );
    }

    /// Same leg, fallback arm: a 404 on the colon owner's
    /// workflow file falls back to the repo read, and the
    /// reviewers read empty.
    #[test]
    fn scmsync_colon_owner_workflow_reviewers_404_falls_back_to_repo_get() {
        let http = FakeHttpClient::new()
            .with_status(
                "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config",
                404,
                "404 page not found",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/devel:foo/foo",
                r#"{"owner": {"login": "devel:foo"}, "name": "foo", "full_name": "devel:foo/foo", "default_branch": "factory", "private": false, "clone_url": "https://src.opensuse.org/devel:foo/foo.git", "ssh_url": "gitea@src.opensuse.org:devel:foo/foo.git"}"#,
            );
        let obs = ObsClient::new(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        assert_eq!(
            gateway
                .workflow_reviewers("devel:foo", "foo")
                .expect("colon owner must reach the server, not fail validation"),
            Vec::<String>::new()
        );
        assert!(
            http.gets()
                .contains(&"https://src.opensuse.org/api/v1/repos/devel:foo/foo".to_string()),
            "expected the fallback repo GET, got {:?}",
            http.gets()
        );
    }
}

/// Parse the `Reviewers` list from a `workflow.config` body
/// (JSON with comments and trailing commas, as the scmsync
/// workflow files carry it). The list is an array of plain
/// logins, or a dict whose keys are plain logins; absent means
/// no workflow reviewers. A present list that is not plain
/// logins — an autogits marker (`+`, `-`, `*`, `~`), a
/// non-string entry, a non-object document — is an error: the
/// gate fails closed, never "no reviewers".
pub(crate) fn parse_workflow_reviewers(body: &str) -> Result<Vec<String>, GeectlError> {
    let stripped = strip_json_comments_and_commas(body);
    let value: serde_json::Value = serde_json::from_str(&stripped).map_err(|e| {
        GeectlError::new(
            ErrorKind::InvalidInput,
            format!("workflow.config did not parse: {e}"),
        )
    })?;
    let Some(object) = value.as_object() else {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "workflow.config did not parse: not an object",
        ));
    };
    let Some(reviewers) = object.get("Reviewers") else {
        return Ok(Vec::new());
    };
    let mut names: Vec<String> = Vec::new();
    match reviewers {
        serde_json::Value::Array(items) => {
            for item in items {
                let Some(name) = item.as_str() else {
                    return Err(GeectlError::new(
                        ErrorKind::InvalidInput,
                        "workflow.config did not parse: Reviewers is not plain names",
                    ));
                };
                names.push(plain_login(name)?);
            }
        }
        serde_json::Value::Object(map) => {
            for name in map.keys() {
                names.push(plain_login(name)?);
            }
        }
        _ => {
            return Err(GeectlError::new(
                ErrorKind::InvalidInput,
                "workflow.config did not parse: Reviewers is not a list or a dict",
            ));
        }
    }
    names.sort();
    names.dedup();
    Ok(names)
}

/// A plain login: no autogits marker, no empty name, only login
/// characters. Anything else is a parse failure, never a name.
fn plain_login(name: &str) -> Result<String, GeectlError> {
    let invalid = name.is_empty()
        || name.starts_with(['+', '-', '*', '~'])
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if invalid {
        return Err(GeectlError::new(
            ErrorKind::InvalidInput,
            format!("workflow.config did not parse: {name:?} is not a plain login"),
        ));
    }
    Ok(name.to_string())
}

/// Strip `//` and `/* */` comments and trailing commas from a
/// JSON-with-comments body, tracking strings so a `//` inside a
/// value survives. A trailing comma is a comma followed only by
/// whitespace and then `}` or `]`.
fn strip_json_comments_and_commas(body: &str) -> String {
    let chars: Vec<char> = body.chars().collect();
    let mut out: Vec<char> = Vec::with_capacity(chars.len());
    let mut i = 0;
    let mut in_string = false;
    while i < chars.len() {
        let c = chars[i];
        if in_string {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        match c {
            '"' => {
                in_string = true;
                out.push(c);
                i += 1;
            }
            '/' if i + 1 < chars.len() && chars[i + 1] == '/' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '/' if i + 1 < chars.len() && chars[i + 1] == '*' => {
                i += 2;
                while i + 1 < chars.len() && !(chars[i] == '*' && chars[i + 1] == '/') {
                    i += 1;
                }
                i = (i + 2).min(chars.len());
            }
            ',' => {
                let mut j = i + 1;
                while j < chars.len() && chars[j].is_whitespace() {
                    j += 1;
                }
                if j < chars.len() && (chars[j] == '}' || chars[j] == ']') {
                    i += 1;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out.into_iter().collect()
}

#[cfg(test)]
mod workflow_reviewers_tests {
    use super::parse_workflow_reviewers;

    #[test]
    fn workflow_reviewers_array_and_absent() {
        let body = r#"{
            // the reviewers for this repo
            "Reviewers": ["alice", "bob"],
        }"#;
        assert_eq!(
            parse_workflow_reviewers(body).unwrap(),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert!(parse_workflow_reviewers("{}").unwrap().is_empty());
        assert!(parse_workflow_reviewers(r#"{"Reviewers": []}"#)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn workflow_reviewers_dict_keys_and_markers_fail() {
        let body = r#"{"Reviewers": {"alice": {}, "bob": {}}}"#;
        assert_eq!(
            parse_workflow_reviewers(body).unwrap(),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert!(parse_workflow_reviewers(r#"{"Reviewers": ["+alice"]}"#).is_err());
        assert!(parse_workflow_reviewers(r#"{"Reviewers": "alice"}"#).is_err());
        assert!(parse_workflow_reviewers("not json").is_err());
        assert!(parse_workflow_reviewers("[1, 2]").is_err());
        // A // inside a string survives the strip.
        let body = r#"{"Reviewers": ["a//b"]}"#;
        assert!(parse_workflow_reviewers(body).is_err());
    }
}
