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
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{
    GiteaClient, GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution,
};
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, FiledRequest, MaintainedInstance, MaintenanceBranchOptions,
    MaintenanceBranchResult, ObsClient, SrFiling, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, PullRequestClient, Submitted};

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
    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError>;
    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError>;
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
        self.obs.devel_project(project, package)
    }

    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        self.obs.devel_version(package)
    }

    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        self.obs.has_open_sr(package)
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
    pub devel_version: Result<Option<String>, GeectlError>,
    pub has_open_sr: Result<bool, GeectlError>,
    pub maintained_instances: Result<Vec<MaintainedInstance>, GeectlError>,
    pub file_submit: Result<Option<(String, Vec<String>)>, GeectlError>,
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
}

#[cfg(test)]
impl FakeObsGateway {
    pub fn new() -> Self {
        FakeObsGateway {
            devel_project: Ok(None),
            devel_version: Ok(None),
            has_open_sr: Ok(false),
            maintained_instances: Ok(Vec::new()),
            file_submit: Ok(None),
            file_maintenance_update: Ok(None),
            maintenance_pool: Err(missing_gitea_arm()),
            gitea_login: Err(missing_gitea_arm()),
            maintenance_branch: Ok(None),
            maintenance_branch_gitea: Err(missing_gitea_arm()),
            file_change_devel: Ok(None),
            file_delete_request: Ok(None),
            auth_reject_for: None,
            has_open_sr_calls: std::cell::RefCell::new(Vec::new()),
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
    /// Packages `has_open_sr` was called for, in call order.
    pub fn has_open_sr_calls(&self) -> Vec<String> {
        self.has_open_sr_calls.borrow().clone()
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
        _package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        self.devel_project.clone()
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
        match &self.file_submit {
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
}
