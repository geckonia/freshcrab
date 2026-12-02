//! The OBS gateway: the seam between freshcrab and geectl.
//!
//! The worker drives OBS through this trait, never through geectl's
//! types directly and never through raw HTTP: every OBS operation the
//! worker needs is a typed method here. The shipped implementation
//! delegates to geectl's `ObsClient`/`SrFiling`; tests use a fake
//! that returns canned values, so no test pins geectl's HTTP shapes
//! (URLs, bodies) — geectl's behaviour is tested in geectl, and
//! freshcrab tests only its own logic.

use crate::dry_run::DryRun;
use geectl::error::GeectlError;
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, FiledRequest, MaintainedInstance, MaintenanceBranchOptions,
    MaintenanceBranchResult, MaintenanceIncidentPayload, ObsClient, SrFiling, SrPayload,
};

/// The OBS operations the worker needs, as typed methods. The filing
/// methods take freshcrab's [`DryRun`]: in dry-run they record the
/// would-do plan (via geectl's own dry-run guard) and file nothing;
/// in live mode they file and return the new request id.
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
    fn file_maintenance_incident(
        &self,
        payload: &MaintenanceIncidentPayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError>;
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

/// The shipped gateway: every operation delegates to geectl.
pub struct GeectlObsGateway<'a> {
    obs: &'a ObsClient<'a>,
}

impl<'a> GeectlObsGateway<'a> {
    pub fn new(obs: &'a ObsClient<'a>) -> Self {
        GeectlObsGateway { obs }
    }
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

    fn file_maintenance_incident(
        &self,
        payload: &MaintenanceIncidentPayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
        let filing = SrFiling::new(self.obs, &geectl_dry);
        let result = filing.file_maintenance_incident(payload);
        dry_run.merge_plan(&geectl_dry.plan());
        // geectl 0.3.2 files a typed incident (id plus superseded
        // ids); the gateway contract stays the bare request id.
        result.map(|opt| opt.map(|filed| filed.id))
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
    pub file_maintenance_incident: Result<Option<String>, GeectlError>,
    pub maintenance_branch: Result<Option<MaintenanceBranchResult>, GeectlError>,
    pub file_change_devel: Result<Option<String>, GeectlError>,
    pub file_delete_request: Result<Option<String>, GeectlError>,
    /// Packages `maintenance_branch` was called for, in call order
    /// (test pin: the executor's Leap branch step must request the
    /// branch for the plan's package).
    pub maintenance_branch_calls: std::cell::RefCell<Vec<String>>,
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
            file_maintenance_incident: Ok(None),
            maintenance_branch: Ok(None),
            file_change_devel: Ok(None),
            file_delete_request: Ok(None),
            auth_reject_for: None,
            has_open_sr_calls: std::cell::RefCell::new(Vec::new()),
            maintenance_branch_calls: std::cell::RefCell::new(Vec::new()),
        }
    }
}

#[cfg(test)]
impl FakeObsGateway {
    /// Packages `has_open_sr` was called for, in call order.
    pub fn has_open_sr_calls(&self) -> Vec<String> {
        self.has_open_sr_calls.borrow().clone()
    }

    /// Packages `maintenance_branch` was called for, in call order.
    pub fn maintenance_branch_calls(&self) -> Vec<String> {
        self.maintenance_branch_calls.borrow().clone()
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
        _package: &str,
        _options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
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

    fn file_maintenance_incident(
        &self,
        _payload: &MaintenanceIncidentPayload,
        _dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        self.file_maintenance_incident.clone()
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
    use geectl::obs::ObsClient;

    /// The gateway merges geectl's dry-run filing lines into
    /// freshcrab's plan: filing in dry-run returns None and the
    /// would-file lines land in `DryRun::plan()`. Deleting the merge
    /// in `file_submit` / `file_maintenance_incident` must fail this.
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
            gateway.file_maintenance_incident(&incident, &dry).unwrap(),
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
}
