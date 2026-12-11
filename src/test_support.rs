//! Shared test support: the queue/store construction helpers and
//! the fake OBS gateway every suite builds by hand otherwise.
//! Deliberately not `#[cfg(test)]`, like `FakeHttpClient`:
//! integration tests build on these too.

use crate::dry_run::DryRun;
use crate::forward::ReviewerRole;
use crate::obs_gateway::ObsGateway;
use crate::queue::Queue;
#[cfg(test)]
use crate::sources::HostTokens;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, FiledRequest, MaintainedInstance, MaintenanceBranchOptions,
    MaintenanceBranchResult, Owner, Request, RequestSearch, RevisionSpec, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, Submitted};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// A live (non-dry) run for tests.
pub fn live() -> DryRun {
    DryRun::new(false)
}

/// A dry run for tests.
pub fn dry() -> DryRun {
    DryRun::new(true)
}

/// One host's token as a per-host map, for the single-host fixtures.
/// Unit tests only: the daemon ingest fixtures are the only users.
#[cfg(test)]
pub(crate) fn token_map(host: &str, token: &str) -> HostTokens {
    HostTokens::from([(host.to_string(), Some(token.to_string()))])
}

/// A queue store in `dir`, for tests.
pub fn tmp_queue(dir: &Path) -> Queue {
    let path = dir.join("queue.json");
    Queue::open(path.to_str().unwrap()).unwrap()
}

/// A unique temp path for one store file, for tests: the process id,
/// the thread id, and a counter keep parallel tests apart.
pub fn tmp_path(suffix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-review-{}-{:?}-{}-{n}-{nanos}.json",
        std::env::temp_dir().display(),
        std::process::id(),
        std::thread::current().id(),
        suffix
    )
}

/// One recorded `resolve_changelog_target_server` call:
/// (own, package, devel).
pub type ChangelogTargetCall = (String, String, Option<(String, String)>);

/// A fake gateway for tests: canned results per operation, returned
/// on every call. The filed-submit result carries the request id and
/// the superseded ids (`FiledRequest` is not `Clone`, so the fake
/// stores the parts and builds it fresh per call). Tests set the
/// fields they need; unset operations return the empty default
/// (no devel project, no devel version, no open SR, no maintained
/// instances, nothing filed).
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
            maintainership: Err(crate::obs_gateway::missing_gitea_arm()),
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
            maintenance_pool: Err(crate::obs_gateway::missing_gitea_arm()),
            gitea_login: Err(crate::obs_gateway::missing_gitea_arm()),
            maintenance_branch: Ok(None),
            maintenance_branch_gitea: Err(crate::obs_gateway::missing_gitea_arm()),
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

impl Default for FakeObsGateway {
    fn default() -> Self {
        Self::new()
    }
}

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

    #[test]
    fn tmp_paths_are_unique() {
        assert_ne!(tmp_path("a"), tmp_path("a"));
    }
}
