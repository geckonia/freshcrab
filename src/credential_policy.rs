//! The OBS credential policy: SSH Signature only, with a
//! proven acting identity.
//!
//! Geectl resolves OBS credentials by precedence — Signature,
//! then Bearer, then Basic — for its interactive users.
//! Freshcrab is an unattended daemon and worker spawner: it
//! never presents a password or an API key to OBS, and never
//! forwards one to a worker. A password presentation risks
//! the account lockout a rejected Basic pair can trip, an
//! API key carries no acting login to bind filings, branch
//! placement, and adoption checks to, and both are bearer
//! secrets a worker could replay anywhere. The Signature
//! form carries the acting username and signs a challenge:
//! no reusable secret crosses the wire, and the identity
//! every downstream check judges is the credential's own.
//!
//! The policy is enforced at the client construction seam:
//! [`SshObsClient`] is the only OBS client type freshcrab's
//! presenting surfaces accept, and its constructors refuse
//! every form but a Signature credential with a non-blank
//! username, so no caller can present a refused form by
//! resolving around a policy boundary or by handing a raw
//! geectl client to a presenting entry point. The resolution
//! boundaries (instance enumeration, the daemon and CLI
//! default clients, the worker broker's scoped client — the
//! daemon-side execution path for worker OBS operations;
//! workers receive no OBS credential) still refuse first, so
//! a refused form is named where it resolves and never
//! forwarded. Geectl's unified pull-request client is
//! wrapped the same way: [`SshPullRequestClient`] is the
//! only unified client type freshcrab's presenting surfaces
//! accept, and its OBS arm can only be a proven
//! [`SshObsClient`] (or a raw client judged once by
//! [`SshPullRequestClient::from_raw`]). The Gitea arm
//! is unaffected: a Gitea token is that API's credential
//! form, and its acting identity is proven by `whoami` at
//! use. The anonymous public read presents no credential
//! and is likewise unaffected.

use geectl::auth::{CredentialForm, Credentials, ResolvedCredential};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::GiteaClient;
use geectl::obs::ObsClient;
use geectl::pull_request::{
    MaintenanceTarget, PullRequestClient, PullRequestSearch, PullRequestSearchResult, Submitted,
};

/// Why `credentials` must not be presented to OBS, or `None`
/// when they may: only a Signature credential with a
/// non-blank username passes. `Credentials::None` is the
/// absent case the caller already fails closed on, so it
/// refuses here too — a caller that treats `None` as
/// presentable anonymous access is exactly the fail-open
/// this policy exists to close.
pub fn obs_credential_refusal(credentials: &Credentials) -> Option<String> {
    match credentials {
        Credentials::Signature { username, .. } if !username.trim().is_empty() => None,
        Credentials::Signature { .. } => Some(
            "OBS Signature credential carries no username: the acting identity \
             cannot be proven, so nothing is presented; set GEECTL_OBS_USERNAME \
             (or the alias form) to the login the SSH key is registered to"
                .to_string(),
        ),
        Credentials::Basic { .. } => Some(refusal("a username/password Basic pair")),
        Credentials::Bearer { .. } => Some(refusal("a Bearer API key")),
        Credentials::SshKey { .. } => Some(refusal("a bare SSH key with no username")),
        Credentials::None => Some(refusal("no credential")),
    }
}

/// Why the credential `descriptor` describes must not be
/// presented or forwarded, or `None` when it may: only the
/// Signature form passes. The descriptor carries no username
/// value, so the username leg is judged on the credential
/// itself ([`obs_credential_refusal`]) where one is resolved.
pub fn obs_descriptor_refusal(descriptor: &ResolvedCredential) -> Option<String> {
    match descriptor.winning_form() {
        CredentialForm::ObsSignature => None,
        CredentialForm::ObsBasic => Some(refusal("a username/password Basic pair")),
        CredentialForm::ObsBearer => Some(refusal("a Bearer API key")),
        form => Some(refusal(&format!("a {} credential", form.as_str()))),
    }
}

fn refusal(form: &str) -> String {
    format!(
        "OBS credentials resolve to {form}, which freshcrab refuses: OBS \
         authentication is SSH-only — configure GEECTL_OBS_USERNAME with \
         GEECTL_OBS_SSH_KEY (or the alias forms) and unset the password and \
         API-key variables; the refused credential was not presented"
    )
}

/// The SSH-only OBS client: geectl's `ObsClient` behind the
/// credential-policy gate. Every freshcrab surface that
/// presents an OBS credential takes this type, never the raw
/// geectl client, so the gate cannot be bypassed by
/// constructing a client around a resolution boundary — a
/// Basic pair, a Bearer key, a bare SSH key, a blank-username
/// Signature, and no credential all refuse at construction,
/// before anything is presented. There is no Deref to the
/// raw client: the presenting methods are the guarded
/// wrappers below, each running under `guarded_geectl`, so
/// presenting the credential unguarded is not spellable.
/// The crate-private `as_obs` hands the inner client only
/// to in-crate geectl surfaces that take it directly, each
/// guarding the presentation: the unified pull-request
/// client construction, the maintained-Leap-set read
/// (`maintained_leap_packages` below), the hygiene
/// membership list and
/// the obs-gateway filing/changelog calls (inside their
/// guarded calls, `guarded_geectl` / `guarded_filing`),
/// the review follow-up working copy (checkout/commit
/// under `guarded_geectl`), and the
/// worker-broker working copy, whose checkout/commit run
/// only after the same operation's guarded `server_scmsync`
/// read proved the credential and latched any rejection —
/// the working copy's own git-transport failures
/// deliberately do not latch the broker, and the next
/// operation re-proves through a guarded wrapper before it
/// presents again.
pub struct SshObsClient<'a> {
    inner: ObsClient<'a>,
    /// Operator policy the releaser accept gates judge
    /// with: intentional build cycles and downgrades.
    /// Empty authorizes neither.
    releaser_build_cycle_allowlist: Vec<Vec<String>>,
    releaser_downgrade_overrides: Vec<crate::config::DowngradeOverride>,
}

impl<'a> SshObsClient<'a> {
    /// Wrap a geectl client, refusing a refused credential
    /// form. The client is dropped unpresented on refusal.
    pub fn new(inner: ObsClient<'a>) -> Result<Self, GeectlError> {
        require_signature_obs(&inner)?;
        Ok(SshObsClient {
            inner,
            releaser_build_cycle_allowlist: Vec::new(),
            releaser_downgrade_overrides: Vec::new(),
        })
    }

    /// Build the client for `base` from `credentials`,
    /// refusing a refused form. Geectl construction runs
    /// first, so a form geectl itself refuses (no credential,
    /// a bare SSH key) keeps geectl's `MissingCredentials`
    /// refusal; a form geectl would present (Basic, Bearer,
    /// blank-username Signature) refuses here on policy.
    pub fn with_base_and_credentials(
        http: &'a dyn geectl::http::HttpClient,
        base: &str,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        Self::new(ObsClient::with_base_and_credentials(
            http,
            base,
            credentials,
        )?)
    }

    /// Build the client for the production API base from
    /// `credentials`: [`Self::with_base_and_credentials`] on
    /// geectl's default base.
    pub fn with_credentials(
        http: &'a dyn geectl::http::HttpClient,
        credentials: Credentials,
    ) -> Result<Self, GeectlError> {
        Self::new(ObsClient::with_credentials(http, credentials)?)
    }

    /// Inject the Gitea credential for the Factory
    /// devel-packages index read, as geectl's client does:
    /// the OBS credential is already proven, and the injected
    /// token is the Gitea arm's own form, presented only to
    /// the Gitea index host geectl scopes it to.
    pub fn with_gitea_credentials(self, credentials: Credentials) -> Result<Self, GeectlError> {
        Ok(SshObsClient {
            inner: self.inner.with_gitea_credentials(credentials)?,
            ..self
        })
    }

    /// The acting login the credential names, when it
    /// names a non-empty one: the identity autonomous
    /// releaser sourcing bounds itself to.
    pub fn acting_login(&self) -> Option<String> {
        self.inner
            .credentials()
            .username()
            .map(str::trim)
            .filter(|login| !login.is_empty())
            .map(str::to_string)
    }

    /// Attach the operator policy the releaser accept
    /// gates judge with (config `build_cycle_allowlist`
    /// and `downgrade_overrides`).
    pub fn with_releaser_policy(
        mut self,
        build_cycle_allowlist: Vec<Vec<String>>,
        downgrade_overrides: Vec<crate::config::DowngradeOverride>,
    ) -> Self {
        self.releaser_build_cycle_allowlist = build_cycle_allowlist;
        self.releaser_downgrade_overrides = downgrade_overrides;
        self
    }

    /// Guarded presenting wrappers: every OBS-presenting
    /// method freshcrab calls runs under `guarded_geectl`
    /// (refused without presenting once a rejection is
    /// noted, `AuthFailed` noted at the site). No Deref to
    /// the raw client exists, so presenting unguarded is
    /// not spellable on this type.
    pub fn project_meta(
        &self,
        project: &str,
    ) -> Result<geectl::obs::ProjectMeta, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.project_meta(project))
    }
    /// Guarded staging-workflow wrappers over geectl's
    /// typed staging surface: the releaser staging
    /// decisions judge and execute through these, never
    /// the raw client.
    pub fn staging_project(
        &self,
        workflow_project: &str,
        staging: &str,
    ) -> Result<geectl::obs::StagingProject, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner.staging_project(
                workflow_project,
                staging,
                geectl::obs::StagingReadOptions::default(),
            )
        })
    }
    pub fn list_staging_projects(
        &self,
        workflow_project: &str,
    ) -> Result<Vec<geectl::obs::StagingProject>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .list_staging_projects(workflow_project, geectl::obs::StagingReadOptions::default())
        })
    }
    pub fn excluded_requests(
        &self,
        workflow_project: &str,
    ) -> Result<Vec<geectl::obs::ExcludedRequest>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.excluded_requests(workflow_project))
    }
    pub fn stage_request(
        &self,
        workflow_project: &str,
        staging: &str,
        request: u64,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .stage_request(workflow_project, staging, request, false, dry_run)
        })
    }
    pub fn unstage_request(
        &self,
        workflow_project: &str,
        staging: &str,
        request: u64,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .unstage_request(workflow_project, staging, request, dry_run)
        })
    }
    pub fn accept_staging_project(
        &self,
        workflow_project: &str,
        staging: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        // Never forced: the staging gates judge
        // acceptability, and the server refuses a staging
        // it does not judge acceptable.
        crate::error::guarded_geectl(|| {
            self.inner
                .accept_staging_project(workflow_project, staging, false, dry_run)
        })
    }
    pub fn register_staging_project(
        &self,
        workflow_project: &str,
        staging: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .register_staging_project(workflow_project, staging, dry_run)
        })
    }
    pub fn exclude_request(
        &self,
        workflow_project: &str,
        request: u64,
        description: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .exclude_request(workflow_project, request, description, dry_run)
        })
    }
    pub fn unexclude_request(
        &self,
        workflow_project: &str,
        request: u64,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .unexclude_request(workflow_project, request, dry_run)
        })
    }
    pub fn staging_lock(
        &self,
        target: &geectl::obs::StagingLockTarget,
    ) -> Result<Option<geectl::obs::StagingLock>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.staging_lock(target))
    }
    pub fn set_staging_lock(
        &self,
        target: &geectl::obs::StagingLockTarget,
        lock: &geectl::obs::StagingLock,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.set_staging_lock(target, lock, dry_run))
    }
    pub fn clear_staging_lock(
        &self,
        target: &geectl::obs::StagingLockTarget,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.clear_staging_lock(target, dry_run))
    }
    pub fn list_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&geectl::obs::RevisionSpec>,
        include_deleted: bool,
    ) -> Result<geectl::obs::DirectoryListing, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .list_files(project, package, rev, include_deleted)
        })
    }
    pub fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<geectl::obs::DevelRecord>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.devel_project(project, package))
    }
    pub fn cat(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<geectl::obs::RevisionSpec>,
    ) -> Result<String, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.cat(project, package, file, rev))
    }
    pub fn list_repositories(
        &self,
        project: &str,
    ) -> Result<Vec<geectl::obs::Repository>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.list_repositories(project))
    }
    pub fn list_packages(&self, project: &str) -> Result<Vec<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.list_packages(project))
    }
    pub fn credentials(&self) -> &geectl::auth::Credentials {
        self.inner.credentials()
    }
    pub fn results(
        &self,
        project: &str,
        query: &geectl::obs::ResultsQuery,
    ) -> Result<geectl::obs::BuildResults, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.results(project, query))
    }
    pub fn package_scmsync(
        &self,
        meta_scmsync: Option<String>,
        project: &str,
        package: &str,
    ) -> Result<Option<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.package_scmsync(meta_scmsync, project, package))
    }
    pub fn package_meta(
        &self,
        project: &str,
        package: &str,
    ) -> Result<geectl::obs::PackageMeta, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.package_meta(project, package))
    }
    pub fn list_files_expanded(
        &self,
        project: &str,
        package: &str,
        rev: Option<&geectl::obs::RevisionSpec>,
    ) -> Result<geectl::obs::DirectoryListing, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.list_files_expanded(project, package, rev))
    }
    pub fn group_members(&self, group: &str) -> Result<Vec<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.group_members(group))
    }
    pub fn search_requests(
        &self,
        search: &geectl::obs::RequestSearch,
    ) -> Result<Vec<geectl::obs::Request>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.search_requests(search))
    }
    pub fn maintenance_branch(
        &self,
        package: &str,
        options: &geectl::obs::MaintenanceBranchOptions,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<geectl::obs::MaintenanceBranchResult>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.maintenance_branch(package, options, dry_run))
    }
    pub fn job_history(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
        limit: Option<u32>,
        code: Option<&str>,
    ) -> Result<Vec<geectl::obs::JobHistoryEntry>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .job_history(project, repository, arch, package, limit, code)
        })
    }
    pub fn has_open_sr(&self, package: &str) -> Result<bool, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.has_open_sr(package))
    }
    pub fn devel_version(
        &self,
        package: &str,
    ) -> Result<Option<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.devel_version(package))
    }
    /// The Factory devel-packages index read presents the
    /// injected Gitea token to the Gitea index host, not
    /// the OBS credential, so the OBS auth guard does not
    /// apply: a noted OBS rejection must not block it.
    pub fn devel_packages_lookup(
        &self,
        package: &str,
    ) -> Result<Option<(String, String)>, geectl::error::GeectlError> {
        self.inner.devel_packages_lookup(package)
    }
    /// Strict Factory devel-project membership (the target
    /// `OSRT:Config` `devel-whitelist` or a devel-packages
    /// mapping value). The config read presents the OBS
    /// credential, so the auth guard applies like the
    /// membership read; a read failure is an error, never a
    /// guessed membership verdict.
    pub fn factory_devel_membership_allows(
        &self,
        source_project: &str,
    ) -> Result<bool, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            // Same predicate as geectl's filing guard, judged
            // at the gate instead of only at filing: geectl
            // refuses the forward POST, but without this read
            // the gate verdict is Due (and `forward-check`
            // says proceed), a durable filing intent is
            // recorded, and the refusal retries hourly with
            // no WrongDevel diagnosis. With
            // `devel-project-enforce` off in Factory's config,
            // upstream ignores devel membership and so does
            // the gate; with it on, only a known devel
            // project proceeds.
            let config = self
                .inner
                .sle_routing_config(geectl::obs::FACTORY_PROJECT)?;
            if !config.devel_project_enforce {
                return Ok(true);
            }
            self.inner.is_known_factory_devel_project(source_project)
        })
    }
    pub fn add_repository(
        &self,
        project: &str,
        repository: &geectl::obs::Repository,
        disable_publish: bool,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<geectl::obs::AddRepositoryOutcome, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .add_repository(project, repository, disable_publish, dry_run)
        })
    }
    pub fn whatdependson(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: &str,
    ) -> Result<Vec<geectl::obs::PackageDeps>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner.whatdependson(project, repository, arch, package)
        })
    }
    pub fn source_revision_carries_current(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<bool, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .source_revision_carries_current(project, package, rev)
        })
    }
    pub fn show_request(
        &self,
        id: &str,
    ) -> Result<geectl::obs::Request, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.show_request(id))
    }
    pub fn set_project_config(
        &self,
        project: &str,
        config: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<geectl::obs::PrjconfSetResult, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.set_project_config(project, config, dry_run))
    }
    pub fn search_packages_by_devel_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<geectl::obs::PackageMatch>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .search_packages_by_devel_package(project, package)
        })
    }
    pub fn remove_repository(
        &self,
        project: &str,
        name: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<bool, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.remove_repository(project, name, dry_run))
    }
    pub fn rebuild_package(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .rebuild_package(project, repository, arch, package, dry_run)
        })
    }
    pub fn project_owners(
        &self,
        project: &str,
    ) -> Result<Vec<geectl::obs::Owner>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.project_owners(project))
    }
    pub fn project_config(&self, project: &str) -> Result<String, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.project_config(project))
    }
    pub fn package_log(
        &self,
        project: &str,
        package: &str,
        range: Option<&geectl::obs::RevisionRange>,
        limit: Option<u32>,
    ) -> Result<Vec<geectl::obs::HistoryEntry>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.package_log(project, package, range, limit))
    }
    pub fn owners(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<geectl::obs::Owner>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.owners(project, package))
    }
    pub fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.open_requests_for_package(project, package))
    }
    pub fn sle_membership(
        &self,
        target_project: &str,
        package: &str,
    ) -> Result<geectl::obs::SleMembership, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.sle_membership(target_project, package))
    }
    pub fn project_update_project(
        &self,
        project: &str,
    ) -> Result<Option<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.project_update_project(project))
    }
    pub fn maintained_instances(
        &self,
        package: &str,
        options: &geectl::obs::MaintenanceBranchOptions,
    ) -> Result<Vec<geectl::obs::MaintainedInstance>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.maintained_instances(package, options))
    }
    /// The maintained package set of a git-maintained Leap
    /// release (geectl's `maintained_packages` leaf): the OBS
    /// arm presents this client's Signature credential under
    /// the guard, the Gitea arm reads the component repo
    /// trees with its own token. A release with no recorded
    /// composition and every malformed composition shape
    /// error in geectl, never a partial set.
    pub fn maintained_leap_packages(
        &self,
        gitea: &GiteaClient<'_>,
        release: &str,
    ) -> Result<geectl::leap_maintenance::MaintainedLeapSet, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            geectl::leap_maintenance::LeapMaintenanceClient::new(self.as_obs(), gitea)
                .maintained_packages(release)
        })
    }
    pub fn list_binaries(
        &self,
        project: &str,
        package: Option<&str>,
        repository: &str,
        arch: &str,
    ) -> Result<Vec<geectl::obs::BinaryFile>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner.list_binaries(project, package, repository, arch)
        })
    }
    pub fn job_status(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
    ) -> Result<Option<geectl::obs::JobStatus>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.job_status(project, package, repository, arch))
    }
    pub fn download_binary(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
        filename: &str,
    ) -> Result<Vec<u8>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .download_binary(project, package, repository, arch, filename)
        })
    }
    pub fn download_binary_to_file(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
        filename: &str,
        dest: &std::path::Path,
    ) -> Result<u64, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .download_binary_to_file(project, package, repository, arch, filename, dest)
        })
    }
    pub fn dependson(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
    ) -> Result<Vec<geectl::obs::PackageDeps>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.dependson(project, repository, arch, package))
    }
    pub fn fileinfo(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
        filename: &str,
        ext: bool,
    ) -> Result<geectl::obs::FileInfo, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .fileinfo(project, package, repository, arch, filename, ext)
        })
    }
    pub fn whois(&self, login: &str) -> Result<geectl::obs::Person, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.whois(login))
    }
    /// The login's incoming-request queue (own declined,
    /// maintained-target new, review-requested): a read, like
    /// every wrapper here. The incoming poll escalates what it
    /// finds; it accepts, declines, and comments on nothing.
    pub fn incoming_requests(
        &self,
        login: &str,
    ) -> Result<geectl::obs::IncomingRequests, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.incoming_requests(login))
    }
    /// The authenticated user's notifications for `query`: a
    /// read. Marking a notification read is a write this
    /// client does not expose, so the poll cannot clear the
    /// human's queue by reading it.
    pub fn notifications(
        &self,
        query: &geectl::obs::NotificationQuery,
    ) -> Result<Vec<geectl::obs::Notification>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.notifications(query))
    }
    /// The comments on submit request `id`: a read.
    pub fn list_comments(
        &self,
        id: &str,
    ) -> Result<Vec<geectl::obs::RequestComment>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.list_comments(id))
    }
    pub fn search_published_binaries_checked(
        &self,
        project: &str,
        repository: &str,
        binary: &str,
    ) -> Result<geectl::obs::PublishedBinarySearch, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .search_published_binaries_checked(project, repository, binary)
        })
    }
    pub fn merged_repo_cells_mapped(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[geectl::obs::RepoCellMapping],
    ) -> Result<Vec<geectl::obs::MergedRepoCell>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .merged_repo_cells_mapped(candidate_project, package, mappings)
        })
    }
    pub fn candidate_repo_cells_mapped(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[geectl::obs::RepoCellMapping],
    ) -> Result<Vec<geectl::obs::CandidateRepoCell>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .candidate_repo_cells_mapped(candidate_project, package, mappings)
        })
    }
    pub fn delete_package(
        &self,
        project: &str,
        package: &str,
        options: &geectl::obs::DeletePackageOptions,
        dry_run: &geectl::obs::DryRun,
        bypass: geectl::obs::DevelGuardBypass,
    ) -> Result<(), geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .delete_package(project, package, options, dry_run, bypass)
        })
    }
    pub fn cat_bytes_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<geectl::obs::RevisionSpec>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .cat_bytes_capped(project, package, file, rev, max_bytes)
        })
    }
    pub fn build_status(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
    ) -> Result<Option<String>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.build_status(project, package, repository, arch))
    }
    /// The build log text and truncation flag: geectl's
    /// `BuildLogResult` is not nameable outside geectl, so
    /// the wrapper returns the fields callers read.
    pub fn build_log(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
        query: &geectl::obs::BuildLogQuery,
    ) -> Result<Option<(String, bool)>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .build_log(project, package, repository, arch, query)
                .map(|log| log.map(|log| (log.text, log.truncated)))
        })
    }
    pub fn build_display(
        &self,
        project: &str,
        package: &str,
        revision: &str,
    ) -> Result<geectl::obs::BuildDisplay, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| self.inner.build_display(project, package, revision))
    }
    pub fn branch_package(
        &self,
        project: &str,
        package: &str,
        options: &geectl::obs::BranchOptions,
        dry_run: &geectl::obs::DryRun,
        bypass: geectl::obs::DevelGuardBypass,
    ) -> Result<Option<geectl::obs::BranchResult>, geectl::error::GeectlError> {
        crate::error::guarded_geectl(|| {
            self.inner
                .branch_package(project, package, options, dry_run, bypass)
        })
    }

    /// The hop-scoped request-search URL: a pure URL
    /// builder, presents nothing, so no guard.
    pub fn search_url_for_target(
        &self,
        source_project: &str,
        source_package: &str,
        target_project: &str,
        target_package: &str,
    ) -> Result<String, geectl::error::GeectlError> {
        self.inner.search_url_for_target(
            source_project,
            source_package,
            target_project,
            target_package,
        )
    }

    /// The package request-search URL: pure builder.
    pub fn package_requests_search_url(
        &self,
        project: &str,
        package: &str,
    ) -> Result<String, geectl::error::GeectlError> {
        self.inner.package_requests_search_url(project, package)
    }

    /// The inner geectl client, for geectl surfaces that take
    /// it directly. Its credential is the proven Signature
    /// form, so presenting through it cannot break the
    /// credential policy, but it bypasses the auth guard, so
    /// it stays crate-private like
    /// [`SshPullRequestClient::inner`]: only in-crate call
    /// sites that guard the presentation may take it — the
    /// unified pull-request construction, the hygiene
    /// membership list and obs-gateway filing/changelog
    /// calls inside their guarded calls, the review follow-up
    /// working copy under `guarded_geectl`, and the
    /// worker-broker working copy behind its operation's
    /// guarded latch read (see the struct doc). A new
    /// consumer guards the same way or does not take it.
    pub(crate) fn as_obs(&self) -> &ObsClient<'a> {
        &self.inner
    }
}

/// One accept gate verdict from a gate leg outcome: only
/// a proven Pass passes; Fail fails; Unknown, Note, and
/// Skipped judge UNJUDGED, never a silent pass.
fn accept_verdict(gate: &str, outcome: crate::gates::CheckOutcome) -> crate::releaser::GateVerdict {
    use crate::gates::CheckOutcome;
    use crate::releaser::GateVerdictKind;
    let (verdict, detail) = match outcome {
        CheckOutcome::Pass => (GateVerdictKind::Pass, "judged clean".to_string()),
        CheckOutcome::Fail { reason } => (GateVerdictKind::Fail, reason),
        CheckOutcome::Unknown { reason } => (GateVerdictKind::Unjudged, reason),
        CheckOutcome::Note { detail } => (GateVerdictKind::Unjudged, detail),
        CheckOutcome::Skipped { reason } => (GateVerdictKind::Unjudged, reason),
    };
    crate::releaser::GateVerdict {
        gate: gate.to_string(),
        verdict,
        detail: crate::releaser::clean_forge_error(&detail),
    }
}

fn accept_verdict_detail(
    gate: &str,
    outcome: crate::gates::CheckOutcome,
    pass_detail: Option<String>,
) -> crate::releaser::GateVerdict {
    let mut verdict = accept_verdict(gate, outcome);
    if verdict.verdict == crate::releaser::GateVerdictKind::Pass
        && let Some(detail) = pass_detail
    {
        verdict.detail = crate::releaser::clean_forge_error(&detail);
    }
    verdict
}

fn submit_accept_unjudged(detail: String) -> Vec<crate::releaser::GateVerdict> {
    crate::releaser::SUBMIT_ACCEPT_GATES
        .iter()
        .map(|gate| crate::releaser::GateVerdict {
            gate: gate.to_string(),
            verdict: crate::releaser::GateVerdictKind::Unjudged,
            detail: crate::releaser::clean_forge_error(&detail),
        })
        .collect()
}

/// The submit gates UNJUDGED with `detail`, stating the
/// effects shape when the submit carries accept effects
/// that need their gate: an early refusal still records
/// the shape it refused, never a plain submit.
fn submit_accept_unjudged_for(
    effects: AcceptEffects,
    source_project: &str,
    detail: String,
) -> Vec<crate::releaser::GateVerdict> {
    let mut verdicts = submit_accept_unjudged(detail.clone());
    if effects.states_effects_gate(source_project) {
        verdicts.push(crate::releaser::GateVerdict {
            gate: crate::releaser::SUBMIT_EFFECTS_ACCEPT_GATES[0].to_string(),
            verdict: crate::releaser::GateVerdictKind::Unjudged,
            detail: crate::releaser::clean_forge_error(&detail),
        });
    }
    verdicts
}

/// One single shape gate, UNJUDGED with `detail`: a
/// shape or read its gate cannot judge refuses in its
/// own set, never as a submit shape it is not.
fn single_accept_unjudged(gate: &str, detail: String) -> Vec<crate::releaser::GateVerdict> {
    vec![crate::releaser::GateVerdict {
        gate: gate.to_string(),
        verdict: crate::releaser::GateVerdictKind::Unjudged,
        detail: crate::releaser::clean_forge_error(&detail),
    }]
}

/// The OBS roles an add-role accept may grant, the same
/// set the forge's meta writes validate against.
const KNOWN_ROLES: [&str; 5] = ["maintainer", "bugowner", "reviewer", "downloader", "reader"];

/// A proven-absent read fails its gate; any other failed
/// read judges UNJUDGED, never absent and never present.
fn proven_absent_read_outcome(
    what: &str,
    error: &geectl::error::GeectlError,
) -> crate::gates::CheckOutcome {
    use crate::gates::CheckOutcome;
    if error.kind() == ErrorKind::NotFound {
        CheckOutcome::Fail {
            reason: format!("{what} does not exist"),
        }
    } else {
        CheckOutcome::Unknown {
            reason: format!("{what} unreadable: {error}"),
        }
    }
}

/// The one grantee an add-role or set-bugowner action
/// names: a person login or a group id.
#[derive(Debug, PartialEq, Eq)]
enum AcceptGrantee {
    Person(String),
    Group(String),
}

impl AcceptGrantee {
    fn describe(&self) -> String {
        match self {
            AcceptGrantee::Person(login) => format!("person {login}"),
            AcceptGrantee::Group(group) => format!("group {group}"),
        }
    }
}

/// Judge granting `role` to `grantee` on the target: the
/// target exists (package meta, or project meta for a
/// project-level grant), the grantee does not already
/// hold the role there, and the grantee is live — a
/// `confirmed` person, or a group with members. Reads
/// run in that order and the first failed read decides,
/// so an auth rejection is the last presentation.
fn role_grant_accept_outcome(
    client: &SshObsClient<'_>,
    target_project: &str,
    target_package: Option<&str>,
    grantee: &AcceptGrantee,
    role: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let target = match target_package {
        Some(package) => format!("{target_project}/{package}"),
        None => target_project.to_string(),
    };
    let (persons, groups) = match target_package {
        Some(package) => match client.package_meta(target_project, package) {
            Ok(meta) if meta.project == target_project && meta.name == package => {
                (meta.persons, meta.groups)
            }
            Ok(meta) => {
                return (
                    CheckOutcome::Unknown {
                        reason: format!(
                            "package meta read for {target} answered {}/{}",
                            meta.project, meta.name
                        ),
                    },
                    None,
                );
            }
            Err(error) => {
                return (
                    proven_absent_read_outcome(&format!("target {target}"), &error),
                    None,
                );
            }
        },
        None => match client.project_meta(target_project) {
            Ok(meta) if meta.name == target_project => (meta.persons, meta.groups),
            Ok(meta) => {
                return (
                    CheckOutcome::Unknown {
                        reason: format!("project meta read for {target} answered {}", meta.name),
                    },
                    None,
                );
            }
            Err(error) => {
                return (
                    proven_absent_read_outcome(&format!("target {target}"), &error),
                    None,
                );
            }
        },
    };
    let held = match grantee {
        AcceptGrantee::Person(login) => persons
            .iter()
            .any(|entry| &entry.name == login && entry.role == role),
        AcceptGrantee::Group(group) => groups
            .iter()
            .any(|entry| &entry.name == group && entry.role == role),
    };
    if held {
        return (
            CheckOutcome::Fail {
                reason: format!("{} already holds {role} on {target}", grantee.describe()),
            },
            None,
        );
    }
    let live = match grantee {
        AcceptGrantee::Person(login) => match client.whois(login) {
            Ok(person) if person.login != *login => CheckOutcome::Unknown {
                reason: format!("person read for {login} answered {}", person.login),
            },
            Ok(person) if person.state == "confirmed" => CheckOutcome::Pass,
            Ok(person) => CheckOutcome::Fail {
                reason: format!("person {login} is not confirmed (state {})", person.state),
            },
            Err(error) => proven_absent_read_outcome(&format!("person {login}"), &error),
        },
        AcceptGrantee::Group(group) => match client.group_members(group) {
            Ok(members) if members.iter().all(|member| member.trim().is_empty()) => {
                CheckOutcome::Fail {
                    reason: format!("group {group} has no members"),
                }
            }
            Ok(_) => CheckOutcome::Pass,
            Err(error) => proven_absent_read_outcome(&format!("group {group}"), &error),
        },
    };
    let pass_detail = matches!(live, CheckOutcome::Pass).then(|| {
        format!(
            "{} is live and holds no {role} role on {target}, which exists",
            grantee.describe()
        )
    });
    (live, pass_detail)
}

/// Judge a change-devel accept: source and target
/// packages exist, the source is not the target itself
/// or a home source (a devel project is a maintained
/// project, not a personal project, like the updatelink
/// sibling), and the source is not already the target's
/// recorded devel. Reads run in that order and the first
/// failed read decides.
fn change_devel_accept_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let source = format!("{source_project}/{source_package}");
    let target = format!("{target_project}/{target_package}");
    if source_project == target_project && source_package == target_package {
        return (
            CheckOutcome::Fail {
                reason: format!("{target} cannot be its own devel package"),
            },
            None,
        );
    }
    if source_project.starts_with("home:") {
        return (
            CheckOutcome::Fail {
                reason: format!(
                    "change-devel would make home source {source} the devel package of {target}"
                ),
            },
            None,
        );
    }
    for (project, package, what) in [
        (source_project, source_package, format!("source {source}")),
        (target_project, target_package, format!("target {target}")),
    ] {
        match client.package_meta(project, package) {
            Ok(meta) if meta.project == project && meta.name == package => {}
            Ok(meta) => {
                return (
                    CheckOutcome::Unknown {
                        reason: format!(
                            "package meta read for {what} answered {}/{}",
                            meta.project, meta.name
                        ),
                    },
                    None,
                );
            }
            Err(error) => return (proven_absent_read_outcome(&what, &error), None),
        }
    }
    match client.devel_project(target_project, target_package) {
        Ok(Some(record))
            if record.project == source_project && record.package == source_package =>
        {
            (
                CheckOutcome::Fail {
                    reason: format!("{source} is already the devel package of {target}"),
                },
                None,
            )
        }
        Ok(Some(record)) => (
            CheckOutcome::Pass,
            Some(format!(
                "{source} and {target} exist; current devel of {target} is {}/{}",
                record.project, record.package
            )),
        ),
        Ok(None) => (
            CheckOutcome::Pass,
            Some(format!(
                "{source} and {target} exist; {target} has no recorded devel package"
            )),
        ),
        Err(error) => (
            CheckOutcome::Unknown {
                reason: format!("current devel of {target} unreadable: {error}"),
            },
            None,
        ),
    }
}

/// Combine gate legs into one outcome: a proven failure
/// stands first, then an unjudged leg, then a pass
/// carrying every leg's pass detail. Reasons join in leg
/// order; the audit detail bound truncates the tail,
/// never the first reason.
fn combine_accept_legs(
    legs: Vec<(crate::gates::CheckOutcome, Option<String>)>,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let mut failures: Vec<String> = Vec::new();
    let mut unknowns: Vec<String> = Vec::new();
    let mut passes: Vec<String> = Vec::new();
    for (outcome, pass_detail) in legs {
        match outcome {
            CheckOutcome::Pass => {
                if let Some(detail) = pass_detail {
                    passes.push(detail);
                }
            }
            CheckOutcome::Fail { reason } => failures.push(reason),
            CheckOutcome::Unknown { reason }
            | CheckOutcome::Note { detail: reason }
            | CheckOutcome::Skipped { reason } => unknowns.push(reason),
        }
    }
    if !failures.is_empty() {
        (
            CheckOutcome::Fail {
                reason: failures.join("; "),
            },
            None,
        )
    } else if !unknowns.is_empty() {
        (
            CheckOutcome::Unknown {
                reason: unknowns.join("; "),
            },
            None,
        )
    } else {
        (
            CheckOutcome::Pass,
            (!passes.is_empty()).then(|| passes.join("; ")),
        )
    }
}

/// Read a project meta bound to the project it names: a
/// proven-absent project fails, an unread or
/// wrong-project meta judges UNJUDGED.
fn bound_project_meta(
    client: &SshObsClient<'_>,
    project: &str,
    what: &str,
) -> Result<geectl::obs::ProjectMeta, crate::gates::CheckOutcome> {
    match client.project_meta(project) {
        Ok(meta) if meta.name == project => Ok(meta),
        Ok(meta) => Err(crate::gates::CheckOutcome::Unknown {
            reason: format!(
                "project meta read for {what} {project} answered {}",
                meta.name
            ),
        }),
        Err(error) => Err(proven_absent_read_outcome(
            &format!("{what} {project}"),
            &error,
        )),
    }
}

/// Judge that a package exists, bound to its project and
/// name: proven absent fails, unread or wrong-package
/// meta judges UNJUDGED.
fn package_exists_outcome(
    client: &SshObsClient<'_>,
    project: &str,
    package: &str,
    what: &str,
) -> crate::gates::CheckOutcome {
    use crate::gates::CheckOutcome;
    match client.package_meta(project, package) {
        Ok(meta) if meta.project == project && meta.name == package => CheckOutcome::Pass,
        Ok(meta) => CheckOutcome::Unknown {
            reason: format!(
                "package meta read for {what} {project}/{package} answered {}/{}",
                meta.project, meta.name
            ),
        },
        Err(error) => proven_absent_read_outcome(&format!("{what} {project}/{package}"), &error),
    }
}

/// Judge the pinned source revision an accept lands:
/// evidence reads address the current source tree, so a
/// missing pin or a pin that no longer carries current
/// judges UNJUDGED, never a judged tree the accept does
/// not land.
fn pinned_source_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    source_rev: Option<&str>,
) -> crate::gates::CheckOutcome {
    use crate::gates::CheckOutcome;
    if source_rev.is_none_or(|rev| rev.trim().is_empty()) {
        return CheckOutcome::Unknown {
            reason: format!(
                "action names no pinned source revision for {source_project}/{source_package}; the judged tree cannot be bound to the accepted tree"
            ),
        };
    }
    match client.source_revision_carries_current(source_project, source_package, source_rev) {
        Ok(true) => CheckOutcome::Pass,
        Ok(false) => CheckOutcome::Unknown {
            reason: format!(
                "pinned source revision no longer carries current {source_project}/{source_package}; the pinned tree is not the judged tree"
            ),
        },
        Err(error) => CheckOutcome::Unknown {
            reason: format!(
                "source revision of {source_project}/{source_package} unreadable: {error}"
            ),
        },
    }
}

/// The packages recording `project`/`package` as their
/// devel package, named, excluding the group's
/// deletion set (a devel link inside a deleted project
/// or package dies with it) and the package itself. An
/// unread search judges
/// UNJUDGED, never no record. Every delete shape that
/// removes a package judges this leg: cleanup, package
/// delete, and project delete share it.
fn recorded_devel_packages(
    client: &SshObsClient<'_>,
    project: &str,
    package: &str,
    deletions: &DeletionSet,
) -> Result<Vec<String>, crate::gates::CheckOutcome> {
    match client.search_packages_by_devel_package(project, package) {
        Ok(matches) => Ok(matches
            .iter()
            .filter(|found| {
                !deletions.projects.contains(&found.project)
                    && !deletions
                        .packages
                        .contains(&(found.project.clone(), found.name.clone()))
                    && !(found.project == project && found.name == package)
            })
            .take(5)
            .map(|found| format!("{}/{}", found.project, found.name))
            .collect()),
        Err(error) => Err(crate::gates::CheckOutcome::Unknown {
            reason: format!("packages recording {project}/{package} as devel unreadable: {error}"),
        }),
    }
}

/// The distinct base packages of a raw package listing.
/// The listing carries multibuild flavors as separate
/// `pkg:flavor` entries; the accept legs judge base
/// packages, so flavors fold into their base before any
/// budget charge, devel search, or last-package count,
/// and a base present only as flavors still judges.
fn distinct_base_packages(packages: Vec<String>) -> Vec<String> {
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    packages
        .iter()
        .map(|package| crate::hygiene::base_package(package))
        .filter(|package| seen.insert(package))
        .map(std::string::ToString::to_string)
        .collect()
}

/// What one aggregated accept deletes together: the
/// packages, projects, and repositories its delete
/// actions and cleanup effects name. Aggregated
/// deletes judge against the state after the whole set
/// disappears, so a sibling-deleted dependent is no
/// dependent.
#[derive(Debug, Default)]
struct DeletionSet {
    packages: std::collections::HashSet<(String, String)>,
    projects: std::collections::HashSet<String>,
    repositories: std::collections::HashSet<(String, String)>,
}

impl DeletionSet {
    fn from_actions(actions: &[AcceptAction]) -> Self {
        let mut deletions = Self::default();
        for action in actions {
            // A cleanup effect deletes its source on
            // accept, so aggregated cleanup sources are
            // part of the set the group judges together.
            if let Some((source_project, source_package)) = action.cleanup_source() {
                deletions
                    .packages
                    .insert((source_project.to_string(), source_package.to_string()));
            }
            match action {
                AcceptAction::Delete {
                    target_project,
                    target_package,
                } => {
                    deletions
                        .packages
                        .insert((target_project.clone(), target_package.clone()));
                }
                AcceptAction::DeleteProject { target_project } => {
                    deletions.projects.insert(target_project.clone());
                }
                AcceptAction::DeleteRepository {
                    target_project,
                    target_repository,
                    ..
                } => {
                    deletions
                        .repositories
                        .insert((target_project.clone(), target_repository.clone()));
                }
                _ => {}
            }
        }
        deletions
    }
}

/// Judge the cleanup effect: accepting deletes the source
/// package, and its project with it when it was the last
/// package. Clear only when no package in the source
/// project's judged-arch cells build-requires the source
/// (the shared delete-rdeps judge), no package records
/// the source as its devel package, and the source is
/// not the target itself. The pass detail names the
/// deletion, project included when it goes too.
fn cleanup_effect_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
    deletions: &DeletionSet,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let source = format!("{source_project}/{source_package}");
    if source_project == target_project && source_package == target_package {
        return (
            CheckOutcome::Fail {
                reason: format!("cleanup would delete {source}, the target itself, on accept"),
            },
            None,
        );
    }
    let mut excluded: std::collections::BTreeSet<String> = deletions
        .packages
        .iter()
        .filter(|(project, _)| project == source_project)
        .map(|(_, package)| package.clone())
        .collect();
    excluded.insert(source_package.to_string());
    let judged = crate::rdeps::resolve_rdeps_cells(client, source_project).and_then(|cells| {
        cells.judge_excluding_sources(client, source_project, source_package, &excluded)
    });
    let rdeps = match judged {
        Ok(crate::rdeps::DeleteRdepsOutcome::Clear) => CheckOutcome::Pass,
        Ok(crate::rdeps::DeleteRdepsOutcome::Dependent { reason }) => CheckOutcome::Fail { reason },
        Ok(crate::rdeps::DeleteRdepsOutcome::Unknown { reason }) => {
            CheckOutcome::Unknown { reason }
        }
        Err(error) => CheckOutcome::Unknown {
            reason: format!("cleanup reverse dependencies of {source} unreadable: {error}"),
        },
    };
    if !matches!(rdeps, CheckOutcome::Pass) {
        return (rdeps, None);
    }
    match recorded_devel_packages(client, source_project, source_package, deletions) {
        Ok(named) if !named.is_empty() => {
            return (
                CheckOutcome::Fail {
                    reason: format!(
                        "cleanup would delete {source}, the recorded devel package of {}",
                        named.join(", ")
                    ),
                },
                None,
            );
        }
        Ok(_) => {}
        Err(outcome) => return (outcome, None),
    }
    match client
        .list_packages(source_project)
        .map(distinct_base_packages)
    {
        Ok(packages) if packages.iter().any(|name| name == source_package) => {
            // The project goes with its last package
            // outside the deletion set, except a
            // top-level home project, which the server
            // keeps.
            let project_goes = packages.iter().all(|name| {
                name == source_package
                    || deletions
                        .packages
                        .contains(&(source_project.to_string(), name.clone()))
            }) && !(source_project.starts_with("home:")
                && source_project.matches(':').count() == 1);
            (
                CheckOutcome::Pass,
                Some(if project_goes {
                    format!(
                        "cleanup deletes {source} and its project {source_project} on accept; no judged-arch dependent and no package records it as devel"
                    )
                } else {
                    format!(
                        "cleanup deletes {source} on accept; no judged-arch dependent and no package records it as devel"
                    )
                }),
            )
        }
        Ok(_) => (
            CheckOutcome::Unknown {
                reason: format!(
                    "package list of {source_project} does not name {source_package}; the cleanup deletion is unjudged"
                ),
            },
            None,
        ),
        Err(error) => (
            CheckOutcome::Unknown {
                reason: format!("package list of {source_project} unreadable: {error}"),
            },
            None,
        ),
    }
}

/// Judge the updatelink effect: accepting moves the
/// target package's devel link to the source. The source
/// must exist, must not be the target itself, and must
/// not be a home source (a devel project is a maintained
/// project, not a personal project); the current devel
/// read names what the link moves from. A source already
/// recorded as devel passes as the no-op it is.
fn updatelink_effect_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let source = format!("{source_project}/{source_package}");
    let target = format!("{target_project}/{target_package}");
    if source_project == target_project && source_package == target_package {
        return (
            CheckOutcome::Fail {
                reason: format!("updatelink would make {target} its own devel package"),
            },
            None,
        );
    }
    if source_project.starts_with("home:") {
        return (
            CheckOutcome::Fail {
                reason: format!(
                    "updatelink would make home source {source} the devel package of {target}"
                ),
            },
            None,
        );
    }
    let exists = package_exists_outcome(client, source_project, source_package, "source");
    if !matches!(exists, CheckOutcome::Pass) {
        return (exists, None);
    }
    match client.devel_project(target_project, target_package) {
        Ok(Some(record))
            if record.project == source_project && record.package == source_package =>
        {
            (
                CheckOutcome::Pass,
                Some(format!(
                    "updatelink leaves {source} as the devel package of {target}, already recorded"
                )),
            )
        }
        Ok(Some(record)) => (
            CheckOutcome::Pass,
            Some(format!(
                "updatelink moves the devel package of {target} from {}/{} to {source}",
                record.project, record.package
            )),
        ),
        Ok(None) => (
            CheckOutcome::Pass,
            Some(format!(
                "updatelink records {source} as the devel package of {target}, which has none"
            )),
        ),
        Err(error) => (
            CheckOutcome::Unknown {
                reason: format!("current devel of {target} unreadable: {error}"),
            },
            None,
        ),
    }
}

/// Judge every accept effect an action carries, combined:
/// makeoriginolder judges UNJUDGED (its server effect is
/// not judged here), cleanup and updatelink together fail
/// as conflicting effects, and each named effect judges
/// by its own leg.
fn accept_effects_outcome(
    client: &SshObsClient<'_>,
    effects: AcceptEffects,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    accept_effects_outcome_with_deletions(
        client,
        effects,
        source_project,
        source_package,
        target_project,
        target_package,
        &DeletionSet::default(),
    )
}

/// [`accept_effects_outcome`] judging cleanup against
/// the aggregated group's deletion set: a sibling
/// cleanup-deleted dependent is no dependent.
fn accept_effects_outcome_with_deletions(
    client: &SshObsClient<'_>,
    effects: AcceptEffects,
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_package: &str,
    deletions: &DeletionSet,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let mut legs: Vec<(CheckOutcome, Option<String>)> = Vec::new();
    if effects.cleanup && effects.updatelink {
        legs.push((
            CheckOutcome::Fail {
                reason: format!(
                    "cleanup deletes {source_project}/{source_package} on accept while updatelink makes it the devel package of {target_project}/{target_package}; the effects conflict"
                ),
            },
            None,
        ));
    } else {
        if effects.cleanup {
            legs.push(cleanup_effect_outcome(
                client,
                source_project,
                source_package,
                target_project,
                target_package,
                deletions,
            ));
        }
        if effects.updatelink {
            legs.push(updatelink_effect_outcome(
                client,
                source_project,
                source_package,
                target_project,
                target_package,
            ));
        }
    }
    if effects.makeoriginolder {
        legs.push((
            CheckOutcome::Unknown {
                reason:
                    "action carries makeoriginolder; releaser accept does not judge that effect"
                        .to_string(),
            },
            None,
        ));
    }
    if legs.is_empty() {
        legs.push((CheckOutcome::Pass, Some("no accept effects".to_string())));
    }
    combine_accept_legs(legs)
}

/// The total packages one accept judges across every
/// project-delete action it carries: the devel search
/// per package is the expensive leg, so the bound is on
/// the aggregated group, not per action times the action
/// count.
const MAX_DELETE_PROJECT_PACKAGES: usize = 100;

/// Judge a project-delete accept: the project exists and
/// no package in it is the recorded devel package of a
/// package outside the group's deletion set (a devel
/// link inside a deleted project dies with it).
/// `budget` is the group's remaining
/// judged-package count
/// ([`MAX_DELETE_PROJECT_PACKAGES`] across the accept),
/// spent by this project's packages. Subprojects and
/// projects building against this project's repositories
/// are outside the judged bound, like the package-delete
/// gate's within-project bound.
fn delete_project_accept_outcome(
    client: &SshObsClient<'_>,
    target_project: &str,
    budget: &mut usize,
    deletions: &DeletionSet,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    if let Err(outcome) = bound_project_meta(client, target_project, "target project") {
        return (outcome, None);
    }
    let packages = match client
        .list_packages(target_project)
        .map(distinct_base_packages)
    {
        Ok(packages) => packages,
        Err(error) => {
            return (
                CheckOutcome::Unknown {
                    reason: format!("package list of {target_project} unreadable: {error}"),
                },
                None,
            );
        }
    };
    if packages.len() > *budget {
        return (
            CheckOutcome::Unknown {
                reason: format!(
                    "{target_project} carries {} packages, over the {MAX_DELETE_PROJECT_PACKAGES} packages a project-delete accept judges across its actions; the delete is unjudged",
                    packages.len()
                ),
            },
            None,
        );
    }
    *budget -= packages.len();
    let mut legs: Vec<(CheckOutcome, Option<String>)> = Vec::new();
    for package in &packages {
        match recorded_devel_packages(client, target_project, package, deletions) {
            Ok(outside) if !outside.is_empty() => legs.push((
                CheckOutcome::Fail {
                    reason: format!(
                        "{target_project}/{package} is the recorded devel package of {} outside the deletion set",
                        outside.join(", ")
                    ),
                },
                None,
            )),
            Ok(_) => {}
            Err(outcome) => legs.push((outcome, None)),
        }
    }
    if legs.is_empty() {
        legs.push((
            CheckOutcome::Pass,
            Some(format!(
                "{target_project} exists with {} package(s); none is the recorded devel package of a package outside it",
                packages.len()
            )),
        ));
    }
    combine_accept_legs(legs)
}

/// Judge a repository-delete accept: the project exists,
/// its meta names the repository, and no repository of
/// the project outside the group's deletion set
/// path-depends on it or releases into it. Projects
/// outside it building
/// against the repository are outside the judged bound,
/// like the package-delete gate's within-project bound.
fn delete_repository_accept_outcome(
    client: &SshObsClient<'_>,
    target_project: &str,
    target_repository: &str,
    target_package: Option<&str>,
    deletions: &DeletionSet,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let meta = match bound_project_meta(client, target_project, "target project") {
        Ok(meta) => meta,
        Err(outcome) => return (outcome, None),
    };
    if !meta
        .repositories
        .iter()
        .any(|repository| repository.name == target_repository)
    {
        return (
            CheckOutcome::Fail {
                reason: format!("{target_project} meta names no repository {target_repository}"),
            },
            None,
        );
    }
    let mut legs: Vec<(CheckOutcome, Option<String>)> = Vec::new();
    for repository in &meta.repositories {
        if repository.name == target_repository
            || deletions
                .repositories
                .contains(&(target_project.to_string(), repository.name.clone()))
        {
            continue;
        }
        if repository.paths.iter().any(|(project, name)| {
            name == target_repository && (project.is_empty() || project == target_project)
        }) {
            legs.push((
                CheckOutcome::Fail {
                    reason: format!(
                        "repository {} of {target_project} path-depends on {target_repository}",
                        repository.name
                    ),
                },
                None,
            ));
        }
        if repository.release_targets.iter().any(|target| {
            target.repository == target_repository && target.project == target_project
        }) {
            legs.push((
                CheckOutcome::Fail {
                    reason: format!(
                        "repository {} of {target_project} releases into {target_repository}",
                        repository.name
                    ),
                },
                None,
            ));
        }
    }
    if legs.is_empty() {
        legs.push((
            CheckOutcome::Pass,
            Some(format!(
                "{target_project} meta names repository {target_repository}{}; no other repository of the project path-depends on it or releases into it",
                target_package
                    .map(|package| format!(" (delete names package {package})"))
                    .unwrap_or_default()
            )),
        ));
    }
    combine_accept_legs(legs)
}

/// Judge the downgrade leg of a release-shaped accept:
/// the source spec EVR at the pinned revision against
/// the destination package's current spec, under the
/// operator downgrade overrides. A destination with no
/// package is a first release; a comparison that never
/// ran against a present destination judges UNJUDGED.
fn downgrade_accept_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    source_rev: Option<&str>,
    destination_project: &str,
    destination_package: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    use crate::obs_gateway::ObsGateway as _;
    let gateway = crate::obs_gateway::GeectlObsGateway::new(client);
    let specs = |project: &str,
                 package: &str,
                 rev: Option<&geectl::obs::RevisionSpec>|
     -> Result<Option<Vec<(String, String)>>, GeectlError> {
        let listing = match rev {
            Some(rev) => gateway.source_files_at_rev(project, package, rev),
            None => gateway.source_files(project, package),
        };
        let listing = match listing {
            Ok(listing) => listing,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut files = Vec::new();
        for name in listing
            .keys()
            .filter(|name| crate::gates::is_spec_file(name))
        {
            files.push((
                name.clone(),
                gateway.source_file(project, package, name, rev.cloned())?,
            ));
        }
        Ok(Some(files))
    };
    let new_files = match geectl::obs::RevisionSpec::parse(source_rev.unwrap_or_default())
        .map_err(|error| error.to_string())
        .and_then(|rev| {
            specs(source_project, source_package, Some(&rev)).map_err(|error| error.to_string())
        }) {
        Err(error) => {
            return (
                CheckOutcome::Unknown {
                    reason: format!("source specs at the pinned revision unreadable: {error}"),
                },
                None,
            );
        }
        Ok(None) => {
            return (
                CheckOutcome::Unknown {
                    reason: format!(
                        "source package {source_project}/{source_package} is absent; no spec to judge"
                    ),
                },
                None,
            );
        }
        Ok(Some(files)) if files.is_empty() => {
            return (
                CheckOutcome::Unknown {
                    reason: format!(
                        "source package {source_project}/{source_package} carries no spec to judge"
                    ),
                },
                None,
            );
        }
        Ok(Some(files)) => files,
    };
    let base = match specs(destination_project, destination_package, None) {
        Ok(files) => files,
        Err(error) => {
            return (
                CheckOutcome::Unknown {
                    reason: format!("destination specs unreadable: {error}"),
                },
                None,
            );
        }
    };
    let judgement = crate::downgrade_policy::judge_downgrade(
        &new_files,
        base.as_deref(),
        Some(destination_package),
        Some(destination_project),
        &client.releaser_downgrade_overrides,
    );
    if !judgement.downgrades.is_empty() {
        (
            CheckOutcome::Fail {
                reason: judgement.downgrades.join("; "),
            },
            None,
        )
    } else if !judgement.unknowns.is_empty() {
        (
            CheckOutcome::Unknown {
                reason: judgement.unknowns.join("; "),
            },
            None,
        )
    } else if base.is_some()
        && let Some(skipped) = &judgement.skipped
    {
        (
            CheckOutcome::Unknown {
                reason: skipped.clone(),
            },
            None,
        )
    } else if !judgement.allowed.is_empty() {
        (CheckOutcome::Pass, Some(judgement.allowed.join("; ")))
    } else {
        (CheckOutcome::Pass, None)
    }
}

/// The judged-arch repository candidates of a project
/// meta, grouped by [`crate::scope::repository_identity`]:
/// download-only repositories (downloads with no rebuild
/// paths) are excluded — they mirror another cell and
/// build nothing here — and every spelling of one
/// repository (`standard` beside `Standard`,
/// `openSUSE_Tumbleweed` beside `openSUSE_Factory`) is one
/// candidate group, in first-spelling order. Derivations
/// that pick a single candidate from a meta group here, so
/// exact-name deduplication cannot split one repository
/// into two candidates and refuse it as ambiguous.
fn grouped_repository_candidates<'a>(
    project: &str,
    meta: &'a geectl::obs::ProjectMeta,
) -> Vec<Vec<&'a geectl::obs::Repository>> {
    let mut groups: Vec<(String, Vec<&geectl::obs::Repository>)> = Vec::new();
    for repository in &meta.repositories {
        let download_only = !repository.downloads.is_empty() && repository.paths.is_empty();
        if download_only
            || !repository
                .arch
                .iter()
                .any(|arch| crate::scope::is_default_arch(arch))
        {
            continue;
        }
        let identity = crate::scope::repository_identity(project, &repository.name);
        match groups.iter_mut().find(|(group, _)| *group == identity) {
            Some((_, members)) => {
                if !members.iter().any(|member| member.name == repository.name) {
                    members.push(repository);
                }
            }
            None => groups.push((identity, vec![repository])),
        }
    }
    groups.into_iter().map(|(_, members)| members).collect()
}

/// The spelling a candidate group is read under: the exact
/// `standard` spelling where present, else a case variant
/// of it, else the group's first spelling.
fn preferred_repository<'a>(group: &[&'a geectl::obs::Repository]) -> &'a geectl::obs::Repository {
    group
        .iter()
        .find(|repository| repository.name == "standard")
        .or_else(|| {
            group
                .iter()
                .find(|repository| repository.name.eq_ignore_ascii_case("standard"))
        })
        .copied()
        .unwrap_or(group[0])
}

/// Judge the build evidence of a release-shaped accept:
/// the source package's build cells in the releasing
/// repository on every judged arch that repository
/// carries in the source project, read as the build
/// result matrix so each cell's dirty flag and
/// repository code judge with its package status. The
/// main package and every multibuild flavor status in
/// the cell judge alike: at least one judged arch must
/// stand settled succeeded (not dirty, settled
/// repository code) for the main package, no main or
/// flavor status may stand settled failed, broken, or
/// unresolvable, and a dirty, unsettled, missing,
/// duplicated-conflicting, or unread cell judges
/// UNJUDGED — a dirty succeeded cell is never settled
/// evidence, its binaries predate the tree the
/// downgrade leg judged. Excluded and disabled settled
/// cells release nothing and do not block the archs
/// that did.
fn release_build_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    destination_project: Option<&str>,
    target_project: &str,
    target_repository: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let meta = match bound_project_meta(client, source_project, "source project") {
        Ok(meta) => meta,
        Err(outcome) => return (outcome, None),
    };
    // The action's target repository names a repository
    // of the target project, never of the source: the
    // releasing cell derives from the source meta alone.
    // A repository whose release target names the
    // destination (or, failing that, the target project)
    // is the releasing repository; a lone judged
    // repository is; several with no such release target
    // leave the cell ambiguous and unjudged, never a
    // guessed cell.
    // Candidates group by repository identity, so two
    // spellings of one repository are one candidate, read
    // under the exact `standard` spelling where present.
    let candidates = grouped_repository_candidates(source_project, &meta);
    // A release target binds the destination repository
    // too when the destination is the target project
    // (the action names that repository); a distinct
    // release project leaves the destination repository
    // unnamed, so the project alone establishes it.
    // A release target on any spelling establishes its
    // identity group; the group is still read under its
    // preferred spelling.
    let releasing =
        |project: Option<&str>, repository: Option<&str>| -> Vec<&Vec<&geectl::obs::Repository>> {
            let Some(project) = project else {
                return Vec::new();
            };
            candidates
                .iter()
                .filter(|group| {
                    group.iter().any(|candidate| {
                        candidate.release_targets.iter().any(|target| {
                            target.project == project
                                && repository.is_none_or(|name| target.repository == name)
                        })
                    })
                })
                .collect()
        };
    let named = releasing(
        destination_project,
        (destination_project == Some(target_project)).then_some(target_repository),
    );
    let named = if named.is_empty() {
        releasing(Some(target_project), Some(target_repository))
    } else {
        named
    };
    let cell = match (named.as_slice(), candidates.as_slice()) {
        ([only], _) => preferred_repository(only),
        ([], [only]) => preferred_repository(only),
        ([], []) => {
            return (
                CheckOutcome::Unknown {
                    reason: format!(
                        "source project {source_project} carries no judged-arch repository; the release build cell is unjudged"
                    ),
                },
                None,
            );
        }
        _ => {
            let names: Vec<&str> = candidates
                .iter()
                .flatten()
                .map(|repository| repository.name.as_str())
                .collect();
            return (
                CheckOutcome::Unknown {
                    reason: format!(
                        "source project {source_project} carries several judged-arch repositories ({}) and no single release target establishes the releasing one; the release build cell is ambiguous and unjudged",
                        names.join(", ")
                    ),
                },
                None,
            );
        }
    };
    let repository = cell.name.as_str();
    let archs: Vec<&str> = cell
        .arch
        .iter()
        .map(String::as_str)
        .filter(|arch| crate::scope::is_default_arch(arch))
        .collect();
    if archs.is_empty() {
        return (
            CheckOutcome::Unknown {
                reason: format!(
                    "{source_project}/{repository} carries no judged-arch cell; the release build is unjudged"
                ),
            },
            None,
        );
    }
    let matrix = match client.results(
        source_project,
        &geectl::obs::ResultsQuery {
            package: Some(source_package.to_string()),
            multibuild: true,
            ..geectl::obs::ResultsQuery::default()
        },
    ) {
        Ok(matrix) => matrix,
        Err(error) => {
            return (
                CheckOutcome::Unknown {
                    reason: format!(
                        "{source_project}/{source_package} build results in {repository} unreadable: {error}"
                    ),
                },
                None,
            );
        }
    };
    let mut legs: Vec<(CheckOutcome, Option<String>)> = Vec::new();
    let mut succeeded: Vec<&str> = Vec::new();
    for arch in archs {
        // The cell evidence for this arch: package status,
        // dirty flag, and repository code, bound to the
        // source project, repository, and the main package
        // or one of its multibuild flavors.
        let mut evidence: Vec<(&str, bool, &str)> = Vec::new();
        let mut flavor_evidence: Vec<(&str, &str, bool, &str)> = Vec::new();
        for cell in &matrix.results {
            if cell.project != source_project || cell.repository != repository || cell.arch != arch
            {
                continue;
            }
            for status in &cell.statuses {
                match crate::scope::flavor_suffix(&status.package, source_package) {
                    Some("") => {
                        evidence.push((status.code.as_str(), cell.dirty, cell.code.as_str()));
                    }
                    Some(_) => flavor_evidence.push((
                        status.package.as_str(),
                        status.code.as_str(),
                        cell.dirty,
                        cell.code.as_str(),
                    )),
                    None => {}
                }
            }
        }
        evidence.sort_unstable();
        evidence.dedup();
        flavor_evidence.sort_unstable();
        flavor_evidence.dedup();
        let (status, dirty, repository_code) = match evidence.as_slice() {
            [] => {
                legs.push((
                    CheckOutcome::Unknown {
                        reason: format!(
                            "{source_project}/{source_package} has no known build status in {repository}/{arch}"
                        ),
                    },
                    None,
                ));
                continue;
            }
            [only] => *only,
            _ => {
                legs.push((
                    CheckOutcome::Unknown {
                        reason: format!(
                            "{source_project}/{source_package} build cells in {repository}/{arch} conflict; the release build is unjudged"
                        ),
                    },
                    None,
                ));
                continue;
            }
        };
        let settled = crate::scope::cell_is_settled_evidence(repository_code, status, dirty);
        match status {
            "succeeded" if settled => succeeded.push(arch),
            "failed" | "broken" | "unresolvable" if settled => legs.push((
                CheckOutcome::Fail {
                    reason: format!(
                        "{source_project}/{source_package} build in {repository}/{arch} is {status}"
                    ),
                },
                None,
            )),
            "excluded" | "disabled" if settled => {}
            _ => legs.push((
                CheckOutcome::Unknown {
                    reason: format!(
                        "{source_project}/{source_package} build in {repository}/{arch} is {status}{}, not settled succeeded",
                        if dirty {
                            " in a dirty cell"
                        } else if !crate::scope::repository_is_settled_evidence(repository_code) {
                            " in an unsettled repository"
                        } else {
                            ""
                        }
                    ),
                },
                None,
            )),
        }
        // Every multibuild flavor status in the cell
        // judges with the main package: a settled failed
        // flavor fails the release, an unsettled or
        // conflicting flavor judges UNJUDGED, and a settled
        // succeeded, excluded, or disabled flavor releases
        // or releases nothing beside the main package.
        let mut flavors: Vec<&str> = flavor_evidence
            .iter()
            .map(|(package, ..)| *package)
            .collect();
        flavors.dedup();
        for flavor in flavors {
            let cells: Vec<(&str, bool, &str)> = flavor_evidence
                .iter()
                .filter(|(package, ..)| *package == flavor)
                .map(|(_, code, dirty, repository_code)| (*code, *dirty, *repository_code))
                .collect();
            let (status, dirty, repository_code) = match cells.as_slice() {
                [only] => *only,
                _ => {
                    legs.push((
                        CheckOutcome::Unknown {
                            reason: format!(
                                "{source_project}/{flavor} build cells in {repository}/{arch} conflict; the release build is unjudged"
                            ),
                        },
                        None,
                    ));
                    continue;
                }
            };
            let settled = crate::scope::cell_is_settled_evidence(repository_code, status, dirty);
            match status {
                "succeeded" | "excluded" | "disabled" if settled => {}
                "failed" | "broken" | "unresolvable" if settled => legs.push((
                    CheckOutcome::Fail {
                        reason: format!(
                            "{source_project}/{flavor} build in {repository}/{arch} is {status}"
                        ),
                    },
                    None,
                )),
                _ => legs.push((
                    CheckOutcome::Unknown {
                        reason: format!(
                            "{source_project}/{flavor} build in {repository}/{arch} is {status}{}, not settled succeeded",
                            if dirty {
                                " in a dirty cell"
                            } else if !crate::scope::repository_is_settled_evidence(
                                repository_code,
                            ) {
                                " in an unsettled repository"
                            } else {
                                ""
                            }
                        ),
                    },
                    None,
                )),
            }
        }
    }
    if succeeded.is_empty() && legs.is_empty() {
        legs.push((
            CheckOutcome::Unknown {
                reason: format!(
                    "{source_project}/{source_package} succeeded on no judged arch in {repository}; nothing judged to release"
                ),
            },
            None,
        ));
    }
    if legs.is_empty() {
        legs.push((
            CheckOutcome::Pass,
            Some(format!(
                "{source_project}/{source_package} build succeeded in {repository} on {}",
                succeeded.join(", ")
            )),
        ));
    }
    combine_accept_legs(legs)
}

/// Judge a maintenance-incident accept: the source
/// package exists at its pinned revision, the target is
/// a maintenance project, a named target repository
/// stands in its meta, a named release project exists,
/// and the accept effects judge. Accepting copies the
/// source into a new incident project; the merged-repo
/// landing gates judge the later release, not the
/// incident creation.
#[allow(clippy::too_many_arguments)]
fn maintenance_incident_accept_outcome(
    client: &SshObsClient<'_>,
    source_project: &str,
    source_package: &str,
    source_rev: Option<&str>,
    target_project: &str,
    target_package: &str,
    target_repository: Option<&str>,
    target_release_project: Option<&str>,
    effects: AcceptEffects,
    deletions: &DeletionSet,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let mut legs: Vec<(CheckOutcome, Option<String>)> = vec![
        (
            package_exists_outcome(client, source_project, source_package, "source"),
            None,
        ),
        (
            pinned_source_outcome(client, source_project, source_package, source_rev),
            None,
        ),
    ];
    match bound_project_meta(client, target_project, "target project") {
        Ok(meta) => {
            legs.push(maintenance_kind_leg(&meta, target_project));
            if let Some(repository) = target_repository
                && !meta
                    .repositories
                    .iter()
                    .any(|candidate| candidate.name == repository)
            {
                legs.push((
                    CheckOutcome::Fail {
                        reason: format!("{target_project} meta names no repository {repository}"),
                    },
                    None,
                ));
            }
        }
        Err(outcome) => legs.push((outcome, None)),
    }
    match target_release_project {
        Some(release_project) if release_project.trim().is_empty() => legs.push((
            CheckOutcome::Unknown {
                reason: format!(
                    "action names a blank release project for {target_project}; the release destination is unjudged"
                ),
            },
            None,
        )),
        Some(release_project) => {
            if let Err(outcome) = bound_project_meta(client, release_project, "release project") {
                legs.push((outcome, None));
            }
        }
        None => {}
    }
    legs.push(accept_effects_outcome_with_deletions(
        client,
        effects,
        source_project,
        source_package,
        target_project,
        target_package,
        deletions,
    ));
    let (outcome, detail) = combine_accept_legs(legs);
    let detail = match (outcome.clone(), detail) {
        (CheckOutcome::Pass, detail) => Some(
            [
                Some(format!(
                    "{source_project}/{source_package} at its pinned revision into maintenance project {target_project} as {target_package}"
                )),
                detail,
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; "),
        ),
        (_, detail) => detail,
    };
    (outcome, detail)
}

/// The maintenance-kind leg: a maintenance target's meta
/// kind must state `maintenance`; another kind fails and
/// an unstated kind judges UNJUDGED, never a guessed
/// maintenance project.
fn maintenance_kind_leg(
    meta: &geectl::obs::ProjectMeta,
    target_project: &str,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    match meta.kind.as_deref() {
        Some("maintenance") => (CheckOutcome::Pass, None),
        Some(kind) => (
            CheckOutcome::Fail {
                reason: format!("target project {target_project} kind is {kind}, not maintenance"),
            },
            None,
        ),
        None => (
            CheckOutcome::Unknown {
                reason: format!(
                    "target project {target_project} meta states no kind; the maintenance target is unjudged"
                ),
            },
            None,
        ),
    }
}

/// Judge a release-shaped accept (maintenance release or
/// plain release): the source package exists at its
/// pinned revision and built settled succeeded in the
/// releasing repository derived from the source meta,
/// the target project and repository
/// stand, the release destination exists, the downgrade
/// leg judges against the destination package, and the
/// accept effects judge. The destination is the named
/// release project when the action names one (plain
/// release included), else the maintenance target's
/// update project, else the target project itself. A
/// maintenance release also requires the maintenance
/// target kind; an unresolved or blank destination
/// judges UNJUDGED.
#[allow(clippy::too_many_arguments)]
fn release_accept_outcome(
    client: &SshObsClient<'_>,
    maintenance: bool,
    source_project: &str,
    source_package: &str,
    source_rev: Option<&str>,
    target_project: &str,
    target_package: &str,
    target_repository: Option<&str>,
    target_release_project: Option<&str>,
    effects: AcceptEffects,
    deletions: &DeletionSet,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let mut legs: Vec<(CheckOutcome, Option<String>)> = vec![
        (
            package_exists_outcome(client, source_project, source_package, "source"),
            None,
        ),
        (
            pinned_source_outcome(client, source_project, source_package, source_rev),
            None,
        ),
    ];
    let repository = match target_repository {
        Some(repository) if !repository.trim().is_empty() => Some(repository),
        _ => {
            legs.push((
                CheckOutcome::Unknown {
                    reason: format!(
                        "action names no target repository in {target_project}; the release cell is unjudged"
                    ),
                },
                None,
            ));
            None
        }
    };
    match bound_project_meta(client, target_project, "target project") {
        Ok(meta) => {
            if maintenance {
                legs.push(maintenance_kind_leg(&meta, target_project));
            }
            if let Some(repository) = repository
                && !meta
                    .repositories
                    .iter()
                    .any(|candidate| candidate.name == repository)
            {
                legs.push((
                    CheckOutcome::Fail {
                        reason: format!("{target_project} meta names no repository {repository}"),
                    },
                    None,
                ));
            }
        }
        Err(outcome) => legs.push((outcome, None)),
    }
    // The destination the binaries land in: the named
    // release project, the maintenance target's update
    // project, or the target project itself for a plain
    // release naming none.
    let destination = match target_release_project {
        Some(release_project) if !release_project.trim().is_empty() => {
            Some(release_project.to_string())
        }
        Some(_) => {
            legs.push((
                CheckOutcome::Unknown {
                    reason: format!(
                        "action names a blank release project for {target_project}; the release destination is unjudged"
                    ),
                },
                None,
            ));
            None
        }
        None if maintenance => match client.project_update_project(target_project) {
            Ok(Some(update_project)) => Some(update_project),
            Ok(None) => {
                legs.push((
                        CheckOutcome::Unknown {
                            reason: format!(
                                "{target_project} names no update project and the action names no release project; the release destination is unjudged"
                            ),
                        },
                        None,
                    ));
                None
            }
            Err(error) => {
                legs.push((
                    CheckOutcome::Unknown {
                        reason: format!("update project of {target_project} unreadable: {error}"),
                    },
                    None,
                ));
                None
            }
        },
        None => Some(target_project.to_string()),
    };
    if let Some(destination) = &destination
        && destination != target_project
        && let Err(outcome) = bound_project_meta(client, destination, "release project")
    {
        legs.push((outcome, None));
    }
    if let Some(repository) = repository {
        legs.push(release_build_outcome(
            client,
            source_project,
            source_package,
            destination.as_deref(),
            target_project,
            repository,
        ));
    }
    if let Some(destination) = &destination {
        legs.push(downgrade_accept_outcome(
            client,
            source_project,
            source_package,
            source_rev,
            destination,
            target_package,
        ));
    }
    legs.push(accept_effects_outcome_with_deletions(
        client,
        effects,
        source_project,
        source_package,
        target_project,
        target_package,
        deletions,
    ));
    let (outcome, detail) = combine_accept_legs(legs);
    let detail = match (outcome.clone(), detail, &destination, repository) {
        (CheckOutcome::Pass, detail, Some(destination), Some(repository)) => Some(
            [
                Some(format!(
                    "{source_project}/{source_package} releases into {destination}/{target_package} via {target_project}/{repository}"
                )),
                detail,
            ]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("; "),
        ),
        (_, detail, _, _) => detail,
    };
    (outcome, detail)
}

/// Judge a package-delete accept: the target package
/// exists, no package outside the group's deletion set
/// in the target project's judged-arch cells
/// build-requires it (the shared delete-rdeps judge
/// over the group's shared cell resolution), and no
/// package outside the deletion set records it as its
/// devel package — the same recorded-devel leg the
/// cleanup and project-delete siblings judge. Reads run
/// in that order and the first non-pass decides.
/// Dependents outside the target project are outside
/// the judged bound.
fn delete_accept_outcome(
    client: &SshObsClient<'_>,
    target_project: &str,
    target_package: &str,
    deletions: &DeletionSet,
    cells: Option<&Result<crate::rdeps::RdepsCells, String>>,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    let target = format!("{target_project}/{target_package}");
    let exists = package_exists_outcome(client, target_project, target_package, "target");
    if !matches!(exists, CheckOutcome::Pass) {
        return (exists, None);
    }
    let excluded: std::collections::BTreeSet<String> = deletions
        .packages
        .iter()
        .filter(|(project, _)| project == target_project)
        .map(|(_, package)| package.clone())
        .collect();
    let judged = match cells {
        Some(Ok(cells)) => cells
            .judge_excluding_sources(client, target_project, target_package, &excluded)
            .map_err(|error| error.to_string()),
        Some(Err(error)) => Err(error.clone()),
        None => crate::rdeps::resolve_rdeps_cells(client, target_project)
            .and_then(|cells| {
                cells.judge_excluding_sources(client, target_project, target_package, &excluded)
            })
            .map_err(|error| error.to_string()),
    };
    let rdeps = match judged {
        Ok(crate::rdeps::DeleteRdepsOutcome::Clear) => CheckOutcome::Pass,
        Ok(crate::rdeps::DeleteRdepsOutcome::Dependent { reason }) => CheckOutcome::Fail { reason },
        Ok(crate::rdeps::DeleteRdepsOutcome::Unknown { reason }) => {
            CheckOutcome::Unknown { reason }
        }
        Err(error) => CheckOutcome::Unknown {
            reason: format!("delete reverse dependencies of {target} unreadable: {error}"),
        },
    };
    if !matches!(rdeps, CheckOutcome::Pass) {
        return (rdeps, None);
    }
    match recorded_devel_packages(client, target_project, target_package, deletions) {
        Ok(named) if !named.is_empty() => (
            CheckOutcome::Fail {
                reason: format!(
                    "delete would remove {target}, the recorded devel package of {}",
                    named.join(", ")
                ),
            },
            None,
        ),
        Ok(_) => (
            CheckOutcome::Pass,
            Some(format!(
                "{target} exists; no package in the judged-arch cells of {target_project} build-requires {target_package} and no package records it as devel"
            )),
        ),
        Err(outcome) => (outcome, None),
    }
}

/// Judge one non-submit accept action by its shape gate.
/// A submit never reaches here: its merged-repo gates
/// judge in `accept_gates` itself.
fn judge_accept_action(
    client: &SshObsClient<'_>,
    action: &AcceptAction,
    delete_project_budget: &mut usize,
    deletions: &DeletionSet,
    delete_cells: &std::collections::HashMap<String, Result<crate::rdeps::RdepsCells, String>>,
) -> (crate::gates::CheckOutcome, Option<String>) {
    use crate::gates::CheckOutcome;
    match action {
        AcceptAction::Submit { .. } => (
            CheckOutcome::Unknown {
                reason: "submit accept judges by its merged-repo gates, not a shape gate"
                    .to_string(),
            },
            None,
        ),
        AcceptAction::Delete {
            target_project,
            target_package,
        } => delete_accept_outcome(
            client,
            target_project,
            target_package,
            deletions,
            delete_cells.get(target_project),
        ),
        AcceptAction::DeleteProject { target_project } => {
            delete_project_accept_outcome(client, target_project, delete_project_budget, deletions)
        }
        AcceptAction::DeleteRepository {
            target_project,
            target_repository,
            target_package,
        } => delete_repository_accept_outcome(
            client,
            target_project,
            target_repository,
            target_package.as_deref(),
            deletions,
        ),
        AcceptAction::AddRole {
            target_project,
            target_package,
            grantee,
            role,
        } => role_grant_accept_outcome(
            client,
            target_project,
            target_package.as_deref(),
            grantee,
            role,
        ),
        AcceptAction::SetBugowner {
            target_project,
            target_package,
            grantee,
        } => role_grant_accept_outcome(
            client,
            target_project,
            target_package.as_deref(),
            grantee,
            "bugowner",
        ),
        AcceptAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => change_devel_accept_outcome(
            client,
            source_project,
            source_package,
            target_project,
            target_package,
        ),
        AcceptAction::MaintenanceIncident {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            effects,
        } => maintenance_incident_accept_outcome(
            client,
            source_project,
            source_package,
            source_rev.as_deref(),
            target_project,
            target_package,
            target_repository.as_deref(),
            target_release_project.as_deref(),
            *effects,
            deletions,
        ),
        AcceptAction::MaintenanceRelease {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            effects,
        } => release_accept_outcome(
            client,
            true,
            source_project,
            source_package,
            source_rev.as_deref(),
            target_project,
            target_package,
            target_repository.as_deref(),
            target_release_project.as_deref(),
            *effects,
            deletions,
        ),
        AcceptAction::Release {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            effects,
        } => release_accept_outcome(
            client,
            false,
            source_project,
            source_package,
            source_rev.as_deref(),
            target_project,
            target_package,
            target_repository.as_deref(),
            target_release_project.as_deref(),
            *effects,
            deletions,
        ),
    }
}

/// Conflicts between several actions of one shape that
/// per-action judging against current state cannot see:
/// duplicate actions, two actions writing the same
/// target differently (two bugowners, two devel sources,
/// two sources for one release target, two deletes of
/// one repository whatever package field they carry),
/// two actions landing in one release destination
/// whatever their targets, and a cleanup deleting a
/// source a sibling action still releases from, targets,
/// or releases into. A conflict fails the aggregated
/// gate naming both subjects.
fn accept_action_conflicts(actions: &[AcceptAction]) -> Vec<String> {
    let mut conflicts: Vec<String> = Vec::new();
    for (index, action) in actions.iter().enumerate() {
        for other in &actions[index + 1..] {
            if action == other {
                conflicts.push(format!(
                    "duplicate {} action for {}",
                    action.shape(),
                    action.subject()
                ));
                continue;
            }
            let same_write_target = match (action, other) {
                (
                    AcceptAction::SetBugowner {
                        target_project: a_project,
                        target_package: a_package,
                        ..
                    },
                    AcceptAction::SetBugowner {
                        target_project: b_project,
                        target_package: b_package,
                        ..
                    },
                ) => a_project == b_project && a_package == b_package,
                (
                    AcceptAction::ChangeDevel {
                        target_project: a_project,
                        target_package: a_package,
                        ..
                    },
                    AcceptAction::ChangeDevel {
                        target_project: b_project,
                        target_package: b_package,
                        ..
                    },
                ) => a_project == b_project && a_package == b_package,
                (
                    AcceptAction::MaintenanceIncident {
                        target_project: a_project,
                        target_package: a_package,
                        ..
                    },
                    AcceptAction::MaintenanceIncident {
                        target_project: b_project,
                        target_package: b_package,
                        ..
                    },
                )
                | (
                    AcceptAction::MaintenanceRelease {
                        target_project: a_project,
                        target_package: a_package,
                        ..
                    },
                    AcceptAction::MaintenanceRelease {
                        target_project: b_project,
                        target_package: b_package,
                        ..
                    },
                )
                | (
                    AcceptAction::Release {
                        target_project: a_project,
                        target_package: a_package,
                        ..
                    },
                    AcceptAction::Release {
                        target_project: b_project,
                        target_package: b_package,
                        ..
                    },
                ) => a_project == b_project && a_package == b_package,
                (
                    AcceptAction::DeleteRepository {
                        target_project: a_project,
                        target_repository: a_repository,
                        ..
                    },
                    AcceptAction::DeleteRepository {
                        target_project: b_project,
                        target_repository: b_repository,
                        ..
                    },
                ) => a_project == b_project && a_repository == b_repository,
                _ => false,
            };
            if same_write_target {
                conflicts.push(format!(
                    "conflicting {} actions for one target: {} and {}",
                    action.shape(),
                    action.subject(),
                    other.subject()
                ));
                continue;
            }
            // Two actions landing in one release
            // destination judge the downgrade against the
            // same current destination package; the second
            // landing is unjudged whatever their targets.
            if let Some(destination) = action.release_destination()
                && other.release_destination() == Some(destination)
            {
                conflicts.push(format!(
                    "conflicting {} actions for one release destination {}/{}: {} and {}",
                    action.shape(),
                    destination.0,
                    destination.1,
                    action.subject(),
                    other.subject()
                ));
                continue;
            }
            // A cleanup deletes its source on accept; a
            // sibling action releasing from, targeting,
            // releasing into, or also cleaning up that
            // source judges against state the cleanup
            // removes.
            for (cleaning, sibling) in [(action, other), (other, action)] {
                if let Some((source_project, source_package)) = cleaning.cleanup_source()
                    && (sibling.source() == Some((source_project, source_package))
                        || sibling.target() == Some((source_project, source_package))
                        || sibling.release_destination() == Some((source_project, source_package)))
                {
                    conflicts.push(format!(
                        "conflicting {} actions: cleanup deletes {source_project}/{source_package} on accept while a sibling action uses it: {} and {}",
                        action.shape(),
                        action.subject(),
                        other.subject()
                    ));
                    break;
                }
            }
        }
    }
    conflicts
}

/// Judge several actions of one non-submit shape into the
/// shape's one gate verdict: every action judges by the
/// shape gate, conflicts between actions fail, and the
/// aggregated verdict is the worst action verdict, its
/// detail naming the action count and the first standing
/// reason or the judged subjects.
fn judge_accept_actions(
    client: &SshObsClient<'_>,
    actions: &[AcceptAction],
) -> crate::releaser::GateVerdict {
    use crate::gates::CheckOutcome;
    let gate = actions[0]
        .single_gate()
        .expect("non-submit actions state a shape gate");
    let mut delete_project_budget = MAX_DELETE_PROJECT_PACKAGES;
    // Aggregated deletes judge the group's deletion set
    // together, and package deletes from one project
    // share one cell resolution instead of re-reading
    // the project meta per action.
    let deletions = DeletionSet::from_actions(actions);
    let mut delete_cells: std::collections::HashMap<
        String,
        Result<crate::rdeps::RdepsCells, String>,
    > = std::collections::HashMap::new();
    for action in actions {
        if let AcceptAction::Delete { target_project, .. } = action
            && !delete_cells.contains_key(target_project)
        {
            delete_cells.insert(
                target_project.clone(),
                crate::rdeps::resolve_rdeps_cells(client, target_project)
                    .map_err(|error| error.to_string()),
            );
        }
    }
    if actions.len() == 1 {
        let (outcome, pass_detail) = judge_accept_action(
            client,
            &actions[0],
            &mut delete_project_budget,
            &deletions,
            &delete_cells,
        );
        return accept_verdict_detail(gate, outcome, pass_detail);
    }
    let mut legs: Vec<(CheckOutcome, Option<String>)> = accept_action_conflicts(actions)
        .into_iter()
        .map(|reason| (CheckOutcome::Fail { reason }, None))
        .collect();
    for action in actions {
        legs.push(judge_accept_action(
            client,
            action,
            &mut delete_project_budget,
            &deletions,
            &delete_cells,
        ));
    }
    let (outcome, pass_detail) = combine_accept_legs(legs);
    let count = actions.len();
    let shape = actions[0].shape();
    match outcome {
        CheckOutcome::Pass => accept_verdict_detail(
            gate,
            CheckOutcome::Pass,
            Some(format!(
                "{count} {shape} actions judged: {}",
                pass_detail.unwrap_or_else(|| "judged clean".to_string())
            )),
        ),
        CheckOutcome::Fail { reason } => accept_verdict(
            gate,
            CheckOutcome::Fail {
                reason: format!("{count} {shape} actions judged: {reason}"),
            },
        ),
        other => {
            let reason = match other {
                CheckOutcome::Unknown { reason }
                | CheckOutcome::Note { detail: reason }
                | CheckOutcome::Skipped { reason } => reason,
                _ => unreachable!("pass and fail handled"),
            };
            accept_verdict(
                gate,
                CheckOutcome::Unknown {
                    reason: format!("{count} {shape} actions judged: {reason}"),
                },
            )
        }
    }
}

/// Pair gate outcomes with
/// [`crate::releaser::SUBMIT_ACCEPT_GATES`] in order. A
/// count mismatch refuses every gate unjudged rather than
/// dropping the unpaired gate.
fn submit_accept_verdicts(
    outcomes: Vec<(crate::gates::CheckOutcome, Option<String>)>,
) -> Vec<crate::releaser::GateVerdict> {
    if outcomes.len() != crate::releaser::SUBMIT_ACCEPT_GATES.len() {
        return submit_accept_unjudged(format!(
            "accept gate producer stated {} outcomes for {} gates",
            outcomes.len(),
            crate::releaser::SUBMIT_ACCEPT_GATES.len()
        ));
    }
    crate::releaser::SUBMIT_ACCEPT_GATES
        .iter()
        .zip(outcomes)
        .map(|(gate, (outcome, pass_detail))| accept_verdict_detail(gate, outcome, pass_detail))
        .collect()
}

/// Judge duplicated binaries by searching the target
/// repository once per candidate binary name. An
/// authentication failure stops the search: further
/// presentations would only repeat the refusal. Failed
/// searches keep their binary and project context after
/// the verdict reason, so the bounded audit detail keeps
/// the reason first.
fn duplicated_accept_outcome(
    candidate: &crate::duplicated_binaries::CandidateBinaries,
    target_project: &str,
    target_repository: &str,
    target_package: &str,
    mut search: impl FnMut(
        &str,
    ) -> Result<
        (Vec<crate::duplicated_binaries::PublishedBinaryRow>, bool),
        GeectlError,
    >,
) -> crate::gates::CheckOutcome {
    use crate::gates::CheckOutcome;
    let names: std::collections::BTreeSet<&str> = candidate
        .binaries
        .iter()
        .map(|binary| binary.name.as_str())
        .collect();
    let mut rows = Vec::new();
    let mut partial = false;
    let mut reads_ok = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for name in names {
        match search(name) {
            Ok((found, complete)) => {
                reads_ok += 1;
                rows.extend(found);
                partial |= !complete;
            }
            Err(error) => {
                partial = true;
                failures.push(format!(
                    "published-binary search for {name} in {target_project}/{target_repository} failed ({error})"
                ));
                if error.kind() == ErrorKind::AuthFailed {
                    break;
                }
            }
        }
    }
    let listing = if reads_ok == 0 {
        crate::duplicated_binaries::RepoListing::Unread
    } else if partial {
        crate::duplicated_binaries::RepoListing::Partial(rows)
    } else {
        crate::duplicated_binaries::RepoListing::Complete(rows)
    };
    let outcome = crate::duplicated_binaries::duplicated_binaries_outcome(
        &[target_package.to_string()],
        Some(candidate),
        &listing,
    );
    match outcome {
        CheckOutcome::Unknown { reason } if !failures.is_empty() => CheckOutcome::Unknown {
            reason: format!("{reason}; {}", failures.join("; ")),
        },
        outcome => outcome,
    }
}

/// Judge build cycles for an accept: the target graph with
/// the candidate entry substituted, on one arch, never
/// pooled. The judged cell is the derived landing
/// repository on `x86_64` where a
/// non-empty target graph is readable there — that graph
/// stands even when the candidate entry cannot be read, so
/// the failure stays Unknown. Only when no non-empty
/// `x86_64` graph is readable (an aarch64-only instance
/// carries no such cell) is the same evidence read on
/// `aarch64`; a fallback that answers no better keeps the
/// primary Unknown. An auth failure stops the read: further
/// presentations would only repeat the refusal.
type BuildDepsRead<'a> = dyn FnMut(&str, &str, &str, Option<&str>) -> Result<Vec<geectl::obs::PackageDeps>, GeectlError>
    + 'a;

fn build_cycles_accept_outcome(
    source_project: &str,
    source_package: &str,
    target_project: &str,
    target_repository: &str,
    target_package: &str,
    allowlist: &[Vec<String>],
    mut read: impl FnMut(
        &str,
        &str,
        &str,
        Option<&str>,
    ) -> Result<Vec<geectl::obs::PackageDeps>, GeectlError>,
) -> crate::gates::CheckOutcome {
    use crate::gates::CheckOutcome;
    let judge_arch = |arch: &str, read: &mut BuildDepsRead<'_>| -> (CheckOutcome, bool) {
        let graph = match read(target_project, target_repository, arch, None) {
            Ok(graph) if !graph.is_empty() => graph,
            Ok(_) => {
                return (
                    CheckOutcome::Unknown {
                        reason: format!(
                            "target build graph unreadable: {target_project}/{target_repository}/{arch} graph is empty"
                        ),
                    },
                    false,
                );
            }
            Err(error) => {
                let auth = error.kind() == ErrorKind::AuthFailed;
                return (
                    CheckOutcome::Unknown {
                        reason: format!("target build graph unreadable: {error}"),
                    },
                    auth,
                );
            }
        };
        let mut entry = None;
        let mut last_error = None;
        // Candidate evidence binds to the landing identity:
        // identity-matching spellings first, then the
        // unscoped same-name shape a branch copy carries.
        // A wrong-arm parity entry never substitutes for
        // the landing cell, so a Leap target reads the
        // candidate's Leap entry even when its Factory
        // entry answers first.
        let spellings =
            crate::scope::candidate_repository_spellings(target_project, target_repository);
        let mut candidate_repositories: Vec<(u8, &str)> = Vec::new();
        for repository in &spellings {
            if let Some(rank) = candidate_evidence_rank(
                source_project,
                repository,
                target_project,
                target_repository,
            ) {
                candidate_repositories.push((rank, repository.as_str()));
            }
        }
        candidate_repositories.sort_by_key(|(rank, _)| *rank);
        let candidate_repositories: Vec<&str> = candidate_repositories
            .into_iter()
            .map(|(_, repository)| repository)
            .collect();
        for repository in candidate_repositories {
            match read(source_project, repository, arch, Some(source_package)) {
                Ok(entries) => {
                    let mut matching = entries
                        .into_iter()
                        .filter(|entry| entry.name == source_package);
                    match (matching.next(), matching.next()) {
                        (Some(found), None) => {
                            entry = Some(found);
                            break;
                        }
                        (Some(_), Some(_)) => {
                            last_error = Some(format!(
                                "candidate build dependencies list {source_package} twice"
                            ));
                            break;
                        }
                        _ => {
                            last_error = Some(format!(
                                "{source_project}/{repository} build dependencies name no {source_package}"
                            ));
                        }
                    }
                }
                Err(error) => {
                    let auth = error.kind() == ErrorKind::AuthFailed;
                    last_error = Some(error.to_string());
                    if auth {
                        break;
                    }
                }
            }
        }
        match entry {
            Some(entry) => {
                let aliases = if source_package == target_package {
                    Vec::new()
                } else {
                    vec![source_package.to_string()]
                };
                (
                    crate::build_cycle::build_cycle_outcome(
                        &graph,
                        target_package,
                        &entry.dependencies,
                        &entry.subpackages,
                        &aliases,
                        allowlist,
                    ),
                    true,
                )
            }
            None => (
                CheckOutcome::Unknown {
                    reason: format!(
                        "candidate build dependencies unreadable: {}",
                        last_error.unwrap_or_else(|| {
                            format!(
                                "no candidate repository supplied an entry for {source_package}"
                            )
                        })
                    ),
                },
                true,
            ),
        }
    };
    let (primary, primary_stands) = judge_arch("x86_64", &mut read);
    if primary_stands {
        return primary;
    }
    let (fallback, fallback_stands) = judge_arch("aarch64", &mut read);
    if fallback_stands { fallback } else { primary }
}

/// How candidate evidence in `candidate_repository` of
/// `source_project` binds to the landing cell
/// `target_project`/`target_repository`: `Some(0)` when
/// the repository identities match (every spelling of one
/// judged arm, a specified repository beside its release
/// project's `standard`, a custom name beside itself),
/// `Some(1)` for the unscoped same-name shape a branch
/// copy carries (the candidate repository is named as the
/// landing repository and belongs to no judged arm), and
/// `None` otherwise. A wrong-arm parity cell and a
/// differently-named unscoped cell never substitute for
/// landing-cell evidence: judging them against the
/// landing repository could pass a cell that never built
/// there. The one binding rule the build-cycle candidate
/// entry and the installcheck mappings share.
fn candidate_evidence_rank(
    source_project: &str,
    candidate_repository: &str,
    target_project: &str,
    target_repository: &str,
) -> Option<u8> {
    if crate::scope::repository_identity(source_project, candidate_repository)
        == crate::scope::repository_identity(target_project, target_repository)
    {
        return Some(0);
    }
    if crate::scope::repository_arm(source_project, candidate_repository).is_none()
        && candidate_repository.eq_ignore_ascii_case(target_repository)
    {
        return Some(1);
    }
    None
}

/// Derive the landing repository of a non-Factory submit
/// target from its project meta: the repositories carrying
/// a judged arch (x86_64/aarch64) are the candidates,
/// download-only repositories (downloads with no rebuild
/// paths) excluded — they mirror another cell and build
/// nothing here. Candidates group by
/// [`crate::scope::repository_identity`], so every spelling
/// of one repository (`openSUSE_Tumbleweed` beside
/// `openSUSE_Factory`, `Standard` beside `standard`) is one
/// candidate, read under its `standard` spelling when the
/// group carries one (the exact spelling preferred over a
/// case variant), else its first spelling. Exactly
/// one identity is the landing repository; among several,
/// a single `standard` is, matched case-insensitively as
/// the grouping folds case and returned under the group's
/// actual spelling (a release project's own repo
/// beside its download-on-demand and port repositories).
/// No candidate, or several identities with no single
/// `standard`, is ambiguous: the caller refuses UNJUDGED
/// naming the candidates, never a guessed cell.
fn landing_repository(
    target_project: &str,
    meta: &geectl::obs::ProjectMeta,
) -> Result<String, String> {
    if meta.name != target_project {
        return Err(format!(
            "project meta read for {target_project} answered {}; the landing repository is unjudged",
            meta.name
        ));
    }
    let groups = grouped_repository_candidates(target_project, meta);
    match groups.as_slice() {
        [only] => Ok(preferred_repository(only).name.clone()),
        [] => Err(format!(
            "target {target_project} carries no repository on a judged arch; the landing repository is unjudged"
        )),
        several => {
            let standard: Vec<&Vec<&geectl::obs::Repository>> = several
                .iter()
                .filter(|group| {
                    group
                        .iter()
                        .any(|repository| repository.name.eq_ignore_ascii_case("standard"))
                })
                .collect();
            match standard.as_slice() {
                [only] => Ok(preferred_repository(only).name.clone()),
                _ => Err(format!(
                    "target {target_project} carries several judged-arch repositories ({}) with no single standard; the landing repository is ambiguous and unjudged",
                    several
                        .iter()
                        .flatten()
                        .map(|repository| repository.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )),
            }
        }
    }
}

/// The installcheck mappings for a non-Factory submit:
/// succeeded judged-arch candidate cells landing in the
/// derived target cell, bound by
/// [`candidate_evidence_rank`]. Identity-matching cells
/// (a Leap `16.0` candidate into the release project's
/// `standard`, a Tumbleweed candidate into a devel
/// Tumbleweed repository) are the landing cells; when no
/// succeeded cell carries that identity, only the
/// unscoped same-name branch shape maps. A wrong-arm
/// parity cell maps nothing: installcheck never passes
/// on evidence from a cell that does not land here. No
/// mapped cell reads Unknown in the leg.
fn derived_installcheck_mappings(
    matrix: &crate::waits::BuildMatrix,
    source_package: &str,
    target_project: &str,
    target_repository: &str,
) -> Vec<crate::installcheck::RepoCellMapping> {
    let mut identity_mappings = std::collections::BTreeSet::new();
    let mut fallback_mappings = std::collections::BTreeSet::new();
    for cell in &matrix.results.results {
        if cell.project != matrix.project
            || cell.dirty
            || !crate::scope::is_default_arch(&cell.arch)
            || !crate::scope::repository_is_settled_evidence(&cell.code)
            || !cell.statuses.iter().any(|status| {
                status.code == "succeeded"
                    && crate::scope::flavor_suffix(&status.package, source_package).is_some()
            })
        {
            continue;
        }
        let mapping = crate::installcheck::RepoCellMapping {
            candidate_repository: cell.repository.clone(),
            arch: cell.arch.clone(),
            target_project: target_project.to_string(),
            target_repository: target_repository.to_string(),
        };
        match candidate_evidence_rank(
            &cell.project,
            &cell.repository,
            target_project,
            target_repository,
        ) {
            Some(0) => {
                identity_mappings.insert(mapping);
            }
            Some(_) => {
                fallback_mappings.insert(mapping);
            }
            None => {}
        }
    }
    if identity_mappings.is_empty() {
        fallback_mappings.into_iter().collect()
    } else {
        identity_mappings.into_iter().collect()
    }
}

/// The accept effects a submit, maintenance, or release
/// action carries beside its landing: what accepting does
/// to the source and the devel link. The effects judge
/// beside the landing gates, never silently inherited
/// from the request options.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct AcceptEffects {
    /// The target package's devel link moves to the
    /// source project/package on accept.
    updatelink: bool,
    /// The source package is deleted on accept (and its
    /// project with it, when it was the last package).
    cleanup: bool,
    /// The origin is made older on accept. Its exact
    /// server effect is not judged, so a request carrying
    /// it refuses UNJUDGED in its effects gate.
    makeoriginolder: bool,
}

impl AcceptEffects {
    /// Whether the effects need their own gate beside a
    /// submit's merged-repo gates: cleanup of a home
    /// branch source is the branch-death default the
    /// plain submit set already carries, so only
    /// updatelink, makeoriginolder, or cleanup of a
    /// source that is not a home branch states the
    /// effects shape.
    fn states_effects_gate(self, source_project: &str) -> bool {
        self.updatelink
            || self.makeoriginolder
            || (self.cleanup && !crate::worker::is_home_branch_project(source_project))
    }
}

/// One action an accept judges, by shape: a submit
/// (source and target project/package, pinned revision,
/// accept effects), a package, project, or repository
/// delete, an add-role or set-bugowner (target, exactly
/// one grantee, a known role), a change-devel (source
/// and target package), or a maintenance incident,
/// maintenance release, or release naming its source
/// package. Any other action shape (a submit naming no
/// target, a role grant naming no or several grantees or
/// an unknown role, a maintenance or release action
/// naming no source package, an empty name) is not
/// judgeable and refuses unjudged naming the shape, in
/// the gate set of the shape it names. Several actions
/// judge only when every action is the one non-submit
/// shape; several submits or mixed shapes refuse
/// unjudged, because per-candidate evidence does not
/// judge sibling submits landing together.
#[derive(Debug, PartialEq, Eq)]
enum AcceptAction {
    Submit {
        source_project: String,
        source_package: String,
        source_rev: Option<String>,
        target_project: String,
        target_package: String,
        effects: AcceptEffects,
    },
    Delete {
        target_project: String,
        target_package: String,
    },
    DeleteProject {
        target_project: String,
    },
    DeleteRepository {
        target_project: String,
        target_repository: String,
        target_package: Option<String>,
    },
    AddRole {
        target_project: String,
        target_package: Option<String>,
        grantee: AcceptGrantee,
        role: String,
    },
    SetBugowner {
        target_project: String,
        target_package: Option<String>,
        grantee: AcceptGrantee,
    },
    ChangeDevel {
        source_project: String,
        source_package: String,
        target_project: String,
        target_package: String,
    },
    MaintenanceIncident {
        source_project: String,
        source_package: String,
        source_rev: Option<String>,
        target_project: String,
        target_package: String,
        target_repository: Option<String>,
        target_release_project: Option<String>,
        effects: AcceptEffects,
    },
    MaintenanceRelease {
        source_project: String,
        source_package: String,
        source_rev: Option<String>,
        target_project: String,
        target_package: String,
        target_repository: Option<String>,
        target_release_project: Option<String>,
        effects: AcceptEffects,
    },
    Release {
        source_project: String,
        source_package: String,
        source_rev: Option<String>,
        target_project: String,
        target_package: String,
        target_repository: Option<String>,
        target_release_project: Option<String>,
        effects: AcceptEffects,
    },
}

impl AcceptAction {
    /// The shape name aggregation and refusal details use.
    fn shape(&self) -> &'static str {
        match self {
            AcceptAction::Submit { .. } => "submit",
            AcceptAction::Delete { .. } => "delete",
            AcceptAction::DeleteProject { .. } => "delete-project",
            AcceptAction::DeleteRepository { .. } => "delete-repository",
            AcceptAction::AddRole { .. } => "add-role",
            AcceptAction::SetBugowner { .. } => "set-bugowner",
            AcceptAction::ChangeDevel { .. } => "change-devel",
            AcceptAction::MaintenanceIncident { .. } => "maintenance-incident",
            AcceptAction::MaintenanceRelease { .. } => "maintenance-release",
            AcceptAction::Release { .. } => "release",
        }
    }

    /// The one shape gate a non-submit action states.
    /// A submit states the merged-repo set instead, so it
    /// has no single gate.
    fn single_gate(&self) -> Option<&'static str> {
        match self {
            AcceptAction::Submit { .. } => None,
            AcceptAction::Delete { .. } => Some(crate::releaser::DELETE_ACCEPT_GATES[0]),
            AcceptAction::DeleteProject { .. } => {
                Some(crate::releaser::DELETE_PROJECT_ACCEPT_GATES[0])
            }
            AcceptAction::DeleteRepository { .. } => {
                Some(crate::releaser::DELETE_REPOSITORY_ACCEPT_GATES[0])
            }
            AcceptAction::AddRole { .. } => Some(crate::releaser::ADD_ROLE_ACCEPT_GATES[0]),
            AcceptAction::SetBugowner { .. } => Some(crate::releaser::SET_BUGOWNER_ACCEPT_GATES[0]),
            AcceptAction::ChangeDevel { .. } => Some(crate::releaser::CHANGE_DEVEL_ACCEPT_GATES[0]),
            AcceptAction::MaintenanceIncident { .. } => {
                Some(crate::releaser::MAINTENANCE_INCIDENT_ACCEPT_GATES[0])
            }
            AcceptAction::MaintenanceRelease { .. } => {
                Some(crate::releaser::MAINTENANCE_RELEASE_ACCEPT_GATES[0])
            }
            AcceptAction::Release { .. } => Some(crate::releaser::RELEASE_ACCEPT_GATES[0]),
        }
    }

    /// The subject an aggregated verdict names for this
    /// action: the target it acts on, with its source
    /// where the shape carries one.
    fn subject(&self) -> String {
        match self {
            AcceptAction::Submit {
                source_project,
                source_package,
                target_project,
                target_package,
                ..
            } => format!("{source_project}/{source_package} -> {target_project}/{target_package}"),
            AcceptAction::Delete {
                target_project,
                target_package,
            } => format!("{target_project}/{target_package}"),
            AcceptAction::DeleteProject { target_project } => target_project.clone(),
            AcceptAction::DeleteRepository {
                target_project,
                target_repository,
                target_package,
            } => match target_package {
                Some(package) => {
                    format!("{target_project}/{target_repository} (package {package})")
                }
                None => format!("{target_project}/{target_repository}"),
            },
            AcceptAction::AddRole {
                target_project,
                target_package,
                grantee,
                role,
            } => format!(
                "{} {role} on {}",
                grantee.describe(),
                target_subject(target_project, target_package.as_deref())
            ),
            AcceptAction::SetBugowner {
                target_project,
                target_package,
                grantee,
            } => format!(
                "{} bugowner on {}",
                grantee.describe(),
                target_subject(target_project, target_package.as_deref())
            ),
            AcceptAction::ChangeDevel {
                source_project,
                source_package,
                target_project,
                target_package,
            } => format!(
                "{source_project}/{source_package} devel of {target_project}/{target_package}"
            ),
            AcceptAction::MaintenanceIncident {
                source_project,
                source_package,
                target_project,
                target_package,
                target_release_project,
                ..
            }
            | AcceptAction::MaintenanceRelease {
                source_project,
                source_package,
                target_project,
                target_package,
                target_release_project,
                ..
            }
            | AcceptAction::Release {
                source_project,
                source_package,
                target_project,
                target_package,
                target_release_project,
                ..
            } => match target_release_project {
                Some(release_project) if !release_project.trim().is_empty() => format!(
                    "{source_project}/{source_package} -> {target_project}/{target_package} \
                     (release project {release_project})"
                ),
                _ => {
                    format!(
                        "{source_project}/{source_package} -> {target_project}/{target_package}"
                    )
                }
            },
        }
    }

    /// The source project/package this action reads
    /// from, where the shape carries one.
    fn source(&self) -> Option<(&str, &str)> {
        match self {
            AcceptAction::Submit {
                source_project,
                source_package,
                ..
            }
            | AcceptAction::ChangeDevel {
                source_project,
                source_package,
                ..
            }
            | AcceptAction::MaintenanceIncident {
                source_project,
                source_package,
                ..
            }
            | AcceptAction::MaintenanceRelease {
                source_project,
                source_package,
                ..
            }
            | AcceptAction::Release {
                source_project,
                source_package,
                ..
            } => Some((source_project, source_package)),
            _ => None,
        }
    }

    /// The target project/package this action writes,
    /// where the shape names a package.
    fn target(&self) -> Option<(&str, &str)> {
        match self {
            AcceptAction::Submit {
                target_project,
                target_package,
                ..
            }
            | AcceptAction::Delete {
                target_project,
                target_package,
            }
            | AcceptAction::ChangeDevel {
                target_project,
                target_package,
                ..
            }
            | AcceptAction::MaintenanceIncident {
                target_project,
                target_package,
                ..
            }
            | AcceptAction::MaintenanceRelease {
                target_project,
                target_package,
                ..
            }
            | AcceptAction::Release {
                target_project,
                target_package,
                ..
            } => Some((target_project, target_package)),
            _ => None,
        }
    }

    /// The release destination project/package this
    /// action lands in, where the action states it: the
    /// named release project, or a plain release's target
    /// project when it names none. A maintenance release
    /// or incident naming none states no destination
    /// here — its update project is read at judging, not
    /// carried by the action — and a blank named release
    /// project judges UNJUDGED, never a destination.
    fn release_destination(&self) -> Option<(&str, &str)> {
        match self {
            AcceptAction::Release {
                target_project,
                target_package,
                target_release_project,
                ..
            } => match target_release_project {
                Some(release_project) if !release_project.trim().is_empty() => {
                    Some((release_project, target_package))
                }
                Some(_) => None,
                None => Some((target_project, target_package)),
            },
            AcceptAction::MaintenanceIncident {
                target_package,
                target_release_project,
                ..
            }
            | AcceptAction::MaintenanceRelease {
                target_package,
                target_release_project,
                ..
            } => match target_release_project {
                Some(release_project) if !release_project.trim().is_empty() => {
                    Some((release_project, target_package))
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// The source this action's cleanup effect deletes
    /// on accept, when it carries one.
    fn cleanup_source(&self) -> Option<(&str, &str)> {
        let effects = match self {
            AcceptAction::Submit { effects, .. }
            | AcceptAction::MaintenanceIncident { effects, .. }
            | AcceptAction::MaintenanceRelease { effects, .. }
            | AcceptAction::Release { effects, .. } => effects,
            _ => return None,
        };
        effects.cleanup.then(|| self.source()).flatten()
    }
}

/// A project or project/package subject line.
fn target_subject(project: &str, package: Option<&str>) -> String {
    match package {
        Some(package) => format!("{project}/{package}"),
        None => project.to_string(),
    }
}

/// Why an accept shape is not judgeable, and which gate
/// set states the refusal: a single-gate shape refuses
/// in its own set, every other shape in the submit set.
#[derive(Debug)]
struct AcceptShapeRefusal {
    single_gate: Option<&'static str>,
    detail: String,
}

/// The actions an accept judges: one action of any
/// judged shape, or several actions all of the one
/// non-submit shape, aggregated in that shape's gate.
/// No action, several submits, or mixed shapes refuse
/// unjudged naming the shapes: per-candidate evidence
/// does not judge sibling submits landing together, and
/// a mixed request's interactions are not judged by
/// per-shape gates. The group's evidence reads are
/// bounded by this cap: each action reads its shape
/// gate's fixed evidence set (meta, matrix, spec, and
/// effects reads, no sweep over packages), and the one
/// per-package sweep, the project-delete devel search,
/// is group-budgeted ([`MAX_DELETE_PROJECT_PACKAGES`])
/// across the group, so one accept reads at most the
/// cap's worth of shape evidence sets.
const MAX_ACCEPT_ACTIONS: usize = 128;

fn accept_actions(request: &geectl::obs::Request) -> Result<Vec<AcceptAction>, AcceptShapeRefusal> {
    let submit_refusal = |detail: String| AcceptShapeRefusal {
        single_gate: None,
        detail,
    };
    if request.actions.is_empty() {
        return Err(submit_refusal(format!(
            "request {} carries no actions; releaser accept judges a submit, delete, add-role, set-bugowner, change-devel, maintenance-incident, maintenance-release, or release action",
            request.id
        )));
    }
    if request.actions.len() > MAX_ACCEPT_ACTIONS {
        return Err(submit_refusal(format!(
            "request {} carries {} actions, over the {MAX_ACCEPT_ACTIONS} an accept judges; the group is unjudged",
            request.id,
            request.actions.len()
        )));
    }
    let mut actions = Vec::with_capacity(request.actions.len());
    for action in &request.actions {
        actions.push(accept_one_action(request.id, action)?);
    }
    if actions.len() > 1 {
        let shape = actions[0].shape();
        if shape == "submit" || actions.iter().any(|action| action.shape() != shape) {
            let shapes: Vec<&str> = actions.iter().map(AcceptAction::shape).collect();
            return Err(submit_refusal(format!(
                "request {} carries {} actions ({}); releaser accept judges several actions only when every action is the one non-submit shape, never several submits or mixed shapes",
                request.id,
                actions.len(),
                shapes.join(", ")
            )));
        }
    }
    Ok(actions)
}

/// One action's judged shape, or why it is not judgeable
/// and which gate set states the refusal.
fn accept_one_action(
    request_id: u64,
    action: &geectl::obs::RequestAction,
) -> Result<AcceptAction, AcceptShapeRefusal> {
    let submit_refusal = |detail: String| AcceptShapeRefusal {
        single_gate: None,
        detail,
    };
    let single_refusal = |gate: &'static str, detail: String| AcceptShapeRefusal {
        single_gate: Some(gate),
        detail,
    };
    let effects = |sourceupdate: &Option<geectl::obs::SourceUpdate>,
                   updatelink: bool,
                   makeoriginolder: bool| AcceptEffects {
        updatelink,
        cleanup: matches!(sourceupdate, Some(geectl::obs::SourceUpdate::Cleanup)),
        makeoriginolder,
    };
    match action {
        geectl::obs::RequestAction::Submit {
            source_project,
            source_package,
            source_rev,
            target_project: Some(target_project),
            target_package,
            sourceupdate,
            updatelink,
            makeoriginolder,
            ..
        } => Ok(AcceptAction::Submit {
            source_project: source_project.clone(),
            source_package: source_package.clone(),
            source_rev: source_rev.clone(),
            target_project: target_project.clone(),
            target_package: target_package
                .clone()
                .unwrap_or_else(|| source_package.clone()),
            effects: effects(sourceupdate, *updatelink, *makeoriginolder),
        }),
        geectl::obs::RequestAction::Submit { .. } => Err(submit_refusal(format!(
            "request {request_id} submit action names no target project"
        ))),
        geectl::obs::RequestAction::Delete {
            target_project,
            target_package: Some(target_package),
            target_repository: None,
        } => Ok(AcceptAction::Delete {
            target_project: target_project.clone(),
            target_package: target_package.clone(),
        }),
        geectl::obs::RequestAction::Delete {
            target_project,
            target_package,
            target_repository: Some(repository),
        } => Ok(AcceptAction::DeleteRepository {
            target_project: target_project.clone(),
            target_repository: repository.clone(),
            target_package: target_package.clone(),
        }),
        geectl::obs::RequestAction::Delete {
            target_project,
            target_package: None,
            target_repository: None,
        } => Ok(AcceptAction::DeleteProject {
            target_project: target_project.clone(),
        }),
        geectl::obs::RequestAction::AddRole {
            target_project,
            target_package,
            person,
            group,
        } => {
            let gate = crate::releaser::ADD_ROLE_ACCEPT_GATES[0];
            let (grantee, role) = match (person, group) {
                (Some((login, role)), None) => (AcceptGrantee::Person(login.clone()), role),
                (None, Some((name, role))) => (AcceptGrantee::Group(name.clone()), role),
                _ => {
                    return Err(single_refusal(
                        gate,
                        format!(
                            "request {request_id} add-role names {} grantees; releaser accept judges exactly one",
                            usize::from(person.is_some()) + usize::from(group.is_some())
                        ),
                    ));
                }
            };
            let name = match &grantee {
                AcceptGrantee::Person(login) | AcceptGrantee::Group(login) => login,
            };
            if name.trim().is_empty()
                || target_project.trim().is_empty()
                || target_package
                    .as_deref()
                    .is_some_and(|package| package.trim().is_empty())
            {
                return Err(single_refusal(
                    gate,
                    format!("request {request_id} add-role names an empty target or grantee"),
                ));
            }
            if !KNOWN_ROLES.contains(&role.as_str()) {
                return Err(single_refusal(
                    gate,
                    format!(
                        "request {request_id} grants unknown role {role:?}; releaser accept judges {}",
                        KNOWN_ROLES.join(", ")
                    ),
                ));
            }
            Ok(AcceptAction::AddRole {
                target_project: target_project.clone(),
                target_package: target_package.clone(),
                grantee,
                role: role.clone(),
            })
        }
        geectl::obs::RequestAction::SetBugowner {
            target_project,
            target_package,
            person_name,
            group_name,
        } => {
            let gate = crate::releaser::SET_BUGOWNER_ACCEPT_GATES[0];
            let grantee = match (person_name, group_name) {
                (Some(login), None) => AcceptGrantee::Person(login.clone()),
                (None, Some(name)) => AcceptGrantee::Group(name.clone()),
                _ => {
                    return Err(single_refusal(
                        gate,
                        format!(
                            "request {request_id} set-bugowner names {} grantees; releaser accept judges exactly one",
                            usize::from(person_name.is_some()) + usize::from(group_name.is_some())
                        ),
                    ));
                }
            };
            let name = match &grantee {
                AcceptGrantee::Person(login) | AcceptGrantee::Group(login) => login,
            };
            if name.trim().is_empty()
                || target_project.trim().is_empty()
                || target_package
                    .as_deref()
                    .is_some_and(|package| package.trim().is_empty())
            {
                return Err(single_refusal(
                    gate,
                    format!("request {request_id} set-bugowner names an empty target or grantee"),
                ));
            }
            Ok(AcceptAction::SetBugowner {
                target_project: target_project.clone(),
                target_package: target_package.clone(),
                grantee,
            })
        }
        geectl::obs::RequestAction::ChangeDevel {
            source_project,
            source_package,
            target_project,
            target_package,
        } => {
            if [
                source_project,
                source_package,
                target_project,
                target_package,
            ]
            .iter()
            .any(|name| name.trim().is_empty())
            {
                return Err(single_refusal(
                    crate::releaser::CHANGE_DEVEL_ACCEPT_GATES[0],
                    format!("request {request_id} change-devel names an empty source or target"),
                ));
            }
            Ok(AcceptAction::ChangeDevel {
                source_project: source_project.clone(),
                source_package: source_package.clone(),
                target_project: target_project.clone(),
                target_package: target_package.clone(),
            })
        }
        geectl::obs::RequestAction::MaintenanceIncident {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            sourceupdate,
            makeoriginolder,
            ..
        } => {
            let gate = crate::releaser::MAINTENANCE_INCIDENT_ACCEPT_GATES[0];
            let source_package = named_source_package(
                request_id,
                "maintenance-incident",
                gate,
                source_project,
                source_package,
                target_project,
            )?;
            Ok(AcceptAction::MaintenanceIncident {
                source_project: source_project.clone(),
                target_package: target_package
                    .clone()
                    .unwrap_or_else(|| source_package.clone()),
                source_package,
                source_rev: source_rev.clone(),
                target_project: target_project.clone(),
                target_repository: target_repository.clone(),
                target_release_project: target_release_project.clone(),
                effects: effects(sourceupdate, false, *makeoriginolder),
            })
        }
        geectl::obs::RequestAction::MaintenanceRelease {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            sourceupdate,
            makeoriginolder,
            ..
        } => {
            let gate = crate::releaser::MAINTENANCE_RELEASE_ACCEPT_GATES[0];
            let source_package = named_source_package(
                request_id,
                "maintenance-release",
                gate,
                source_project,
                source_package,
                target_project,
            )?;
            Ok(AcceptAction::MaintenanceRelease {
                source_project: source_project.clone(),
                target_package: target_package
                    .clone()
                    .unwrap_or_else(|| source_package.clone()),
                source_package,
                source_rev: source_rev.clone(),
                target_project: target_project.clone(),
                target_repository: target_repository.clone(),
                target_release_project: target_release_project.clone(),
                effects: effects(sourceupdate, false, *makeoriginolder),
            })
        }
        geectl::obs::RequestAction::Release {
            source_project,
            source_package,
            source_rev,
            target_project,
            target_package,
            target_repository,
            target_release_project,
            sourceupdate,
            makeoriginolder,
            ..
        } => {
            let gate = crate::releaser::RELEASE_ACCEPT_GATES[0];
            let source_package = named_source_package(
                request_id,
                "release",
                gate,
                source_project,
                source_package,
                target_project,
            )?;
            Ok(AcceptAction::Release {
                source_project: source_project.clone(),
                target_package: target_package
                    .clone()
                    .unwrap_or_else(|| source_package.clone()),
                source_package,
                source_rev: source_rev.clone(),
                target_project: target_project.clone(),
                target_repository: target_repository.clone(),
                target_release_project: target_release_project.clone(),
                effects: effects(sourceupdate, false, *makeoriginolder),
            })
        }
    }
}

/// The source package a maintenance or release action
/// names, or the shape refusal when it names none (a
/// whole-project action, whose packages the gate does
/// not judge one by one) or an empty source or target.
fn named_source_package(
    request_id: u64,
    shape: &str,
    gate: &'static str,
    source_project: &str,
    source_package: &Option<String>,
    target_project: &str,
) -> Result<String, AcceptShapeRefusal> {
    let refusal = |detail: String| AcceptShapeRefusal {
        single_gate: Some(gate),
        detail,
    };
    if source_project.trim().is_empty() || target_project.trim().is_empty() {
        return Err(refusal(format!(
            "request {request_id} {shape} names an empty source or target project"
        )));
    }
    match source_package {
        Some(package) if !package.trim().is_empty() => Ok(package.clone()),
        Some(_) => Err(refusal(format!(
            "request {request_id} {shape} names an empty source package"
        ))),
        None => Err(refusal(format!(
            "request {request_id} {shape} names no source package; releaser accept judges a named package, not a whole-project {shape}"
        ))),
    }
}

/// Where a workflow staging lock lives: the staging
/// container beside the workflow project
/// (`openSUSE:Factory` -> `openSUSE:Factory:Staging`) and
/// the workflow top namespace (`openSUSE`).
fn staging_lock_target(workflow_project: &str) -> geectl::obs::StagingLockTarget {
    geectl::obs::StagingLockTarget {
        project: format!("{workflow_project}:Staging"),
        namespace: workflow_project
            .split(':')
            .next()
            .unwrap_or(workflow_project)
            .to_string(),
    }
}

/// The workflow project a staging decision acts on.
fn staging_workflow(decision: &crate::releaser::ReleaserDecision) -> Option<&str> {
    use crate::releaser::ReleaserDecision;
    match decision {
        ReleaserDecision::Stage {
            workflow_project, ..
        }
        | ReleaserDecision::Unstage {
            workflow_project, ..
        }
        | ReleaserDecision::AcceptStaging {
            workflow_project, ..
        }
        | ReleaserDecision::Exclude {
            workflow_project, ..
        }
        | ReleaserDecision::Unexclude {
            workflow_project, ..
        }
        | ReleaserDecision::RegisterStaging {
            workflow_project, ..
        } => Some(workflow_project),
        _ => None,
    }
}

/// How many verification reads prove (or refute) exact
/// staging-lock ownership before the outcome is reported
/// as unknown. The attribute write is not conditional, so
/// ownership is only ever the exact signature read back.
const STAGING_LOCK_VERIFY_ATTEMPTS: usize = 3;

/// The written signature of a staging lock, as an operator
/// reconciling a possibly outstanding lock reads it.
fn staging_lock_signature(lock: &geectl::obs::StagingLock) -> String {
    format!("{}#{}@{}", lock.user, lock.reason, lock.timestamp)
}

/// What verification reads established about the lock we
/// wrote: the exact signature stands, no lock stands, a
/// different signature stands, or the reads never answered.
enum StagingLockObservation {
    Exact,
    Absent,
    Replaced(geectl::obs::StagingLock),
    Unknown(String),
}

/// Read the lock back until the exact signature stands, a
/// different signature proves replacement, or the bounded
/// attempts run out on absent/error answers (a write not
/// yet visible reads absent, so absent retries like an
/// error). A different signature is definitive and never
/// retries: our write was overwritten.
fn observe_staging_lock(
    lock: &geectl::obs::StagingLock,
    read: &mut dyn FnMut() -> Result<Option<geectl::obs::StagingLock>, String>,
    pause: &mut dyn FnMut(),
) -> StagingLockObservation {
    let mut last = StagingLockObservation::Absent;
    for attempt in 0..STAGING_LOCK_VERIFY_ATTEMPTS {
        if attempt > 0 {
            pause();
        }
        match read() {
            Ok(Some(held)) if held == *lock => return StagingLockObservation::Exact,
            Ok(Some(held)) => return StagingLockObservation::Replaced(held),
            Ok(None) => last = StagingLockObservation::Absent,
            Err(error) => last = StagingLockObservation::Unknown(error),
        }
    }
    last
}

/// Take the staging lock: re-read immediately before the
/// unconditional write and refuse any standing lock —
/// foreign, manual hold, or another invocation under the
/// acting login — rather than overwriting it, then verify
/// the exact signature written. The read cannot make the
/// write conditional, so it narrows the race to the
/// write itself; a replacement landing after the write
/// refuses at verification and is never cleared. A failed write or
/// verification that may have left our signature standing
/// names the project and signature for reconciliation;
/// a write that landed despite its error is verified
/// exact and cleared before the error returns.
fn acquire_staging_lock(
    project: &str,
    lock: &geectl::obs::StagingLock,
    read: &mut dyn FnMut() -> Result<Option<geectl::obs::StagingLock>, String>,
    set: &mut dyn FnMut() -> Result<(), String>,
    clear: &mut dyn FnMut() -> Result<(), String>,
    pause: &mut dyn FnMut(),
) -> Result<(), String> {
    match read() {
        Ok(None) => {}
        Ok(Some(existing)) => {
            return Err(format!(
                "staging lock on {project} already held by {} ({}) since {}; \
                 refusing to overwrite it",
                existing.user, existing.reason, existing.timestamp
            ));
        }
        Err(error) => {
            return Err(format!(
                "read staging lock on {project} before taking it: {error}; \
                 refusing to overwrite an unread lock"
            ));
        }
    }
    if let Err(set_error) = set() {
        return Err(match observe_staging_lock(lock, read, pause) {
            StagingLockObservation::Exact => match clear() {
                Ok(()) => format!(
                    "set staging lock on {project}: {set_error}; the written lock \
                     was verified exact and cleared"
                ),
                Err(clear_error) => format!(
                    "set staging lock on {project}: {set_error}; clearing the \
                     verified lock failed: {clear_error}; lock {} may still stand \
                     on {project}",
                    staging_lock_signature(lock)
                ),
            },
            StagingLockObservation::Absent => format!(
                "set staging lock on {project}: {set_error}; no lock was standing \
                 on verification"
            ),
            StagingLockObservation::Replaced(held) => format!(
                "set staging lock on {project}: {set_error}; the lock now standing \
                 is {} and was not cleared",
                staging_lock_signature(&held)
            ),
            StagingLockObservation::Unknown(error) => format!(
                "set staging lock on {project}: {set_error}; verification failed: \
                 {error}; lock {} may stand on {project} and needs reconciliation",
                staging_lock_signature(lock)
            ),
        });
    }
    match observe_staging_lock(lock, read, pause) {
        StagingLockObservation::Exact => Ok(()),
        StagingLockObservation::Replaced(held) => Err(format!(
            "staging lock on {project} not owned after taking it: {} stands \
             instead of {}; the standing lock was not cleared",
            staging_lock_signature(&held),
            staging_lock_signature(lock)
        )),
        StagingLockObservation::Absent => Err(format!(
            "staging lock on {project} not visible after taking it; lock {} may \
             stand on {project} and needs reconciliation",
            staging_lock_signature(lock)
        )),
        StagingLockObservation::Unknown(error) => Err(format!(
            "verify staging lock on {project} after taking it failed after \
             {STAGING_LOCK_VERIFY_ATTEMPTS} attempts: {error}; lock {} may stand \
             on {project} and needs reconciliation",
            staging_lock_signature(lock)
        )),
    }
}

/// Release the staging lock only while the exact acquired
/// signature still stands: a replacement holder or hold
/// is never erased, an unverifiable lock is never cleared
/// blind, and a lock that vanished during the mutation
/// surfaces as lost ownership instead of a clean release.
fn release_staging_lock(
    project: &str,
    lock: &geectl::obs::StagingLock,
    read: &mut dyn FnMut() -> Result<Option<geectl::obs::StagingLock>, String>,
    clear: &mut dyn FnMut() -> Result<(), String>,
    pause: &mut dyn FnMut(),
) -> Result<(), String> {
    match observe_staging_lock(lock, read, pause) {
        StagingLockObservation::Exact => clear().map_err(|error| {
            format!(
                "clear staging lock on {project}: {error}; lock {} may still stand",
                staging_lock_signature(lock)
            )
        }),
        StagingLockObservation::Replaced(held) => Err(format!(
            "staging lock on {project} was replaced by {} during execution; \
             not clearing another holder's lock",
            staging_lock_signature(&held)
        )),
        StagingLockObservation::Absent => Err(format!(
            "staging lock on {project} ({}) no longer stands; ownership was \
             lost during execution",
            staging_lock_signature(lock)
        )),
        StagingLockObservation::Unknown(error) => Err(format!(
            "verify staging lock on {project} before clearing failed after \
             {STAGING_LOCK_VERIFY_ATTEMPTS} attempts: {error}; not clearing an \
             unverified lock, {} may still stand",
            staging_lock_signature(lock)
        )),
    }
}

/// The mutation outcome with its lock cleanup: neither
/// error hides the other, and a successful mutation whose
/// cleanup failed reads as exactly that, never as a failed
/// mutation.
fn combine_mutation_and_cleanup(
    outcome: Result<(), String>,
    cleanup: Result<(), String>,
) -> Result<(), String> {
    match (outcome, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(cleanup)) => Err(format!(
            "staging mutation succeeded but lock cleanup failed: {cleanup}"
        )),
        (Err(outcome), Ok(())) => Err(outcome),
        (Err(outcome), Err(cleanup)) => {
            Err(format!("{outcome}; lock cleanup also failed: {cleanup}"))
        }
    }
}

/// One staging gate verdict from a check outcome, in the
/// accept gates' shape.
fn staging_verdict(
    gate: &str,
    outcome: crate::gates::CheckOutcome,
    pass_detail: String,
) -> crate::releaser::GateVerdict {
    accept_verdict_detail(gate, outcome, Some(pass_detail))
}

/// Parse a staging decision's request id: the typed
/// staging leaves take the numeric id, so a non-numeric
/// id judges unjudged, never a guessed request.
fn staging_request_id(request: &str) -> Result<u64, String> {
    request
        .parse::<u64>()
        .map_err(|_| format!("request {request} is not a numeric request id"))
}

/// Judge an accept-staging decision from the staging
/// project's status sections: acceptable state, staged
/// requests present, and no missing review, building
/// repository, broken package, or missing check, with
/// every reported check successful. An absent section
/// (`None`) is unjudged, never an empty one.
fn staging_acceptable_outcome(
    project: &geectl::obs::StagingProject,
    staging: &str,
) -> crate::gates::CheckOutcome {
    use crate::gates::CheckOutcome;
    if project.name != staging {
        return CheckOutcome::Unknown {
            reason: format!(
                "staging read answered {} for {staging}; the staging is unjudged",
                project.name
            ),
        };
    }
    let sections = [
        ("staged requests", project.staged_requests.is_some()),
        ("missing reviews", project.missing_reviews.is_some()),
        (
            "building repositories",
            project.building_repositories.is_some(),
        ),
        ("broken packages", project.broken_packages.is_some()),
        ("missing checks", project.missing_checks.is_some()),
        ("checks", project.checks.is_some()),
    ];
    if let Some((name, _)) = sections.iter().find(|(_, present)| !present) {
        return CheckOutcome::Unknown {
            reason: format!("staging {staging} read carries no {name} section; unjudged"),
        };
    }
    let mut blockers: Vec<String> = Vec::new();
    match project.state.as_deref() {
        Some("acceptable") => {}
        Some(state) => blockers.push(format!("state is {state}, not acceptable")),
        None => {
            return CheckOutcome::Unknown {
                reason: format!("staging {staging} read carries no state; unjudged"),
            };
        }
    }
    if project
        .staged_requests
        .as_ref()
        .is_some_and(|requests| requests.is_empty())
    {
        blockers.push("no staged requests".to_string());
    }
    let count = |name: &str, len: usize, blockers: &mut Vec<String>| {
        if len > 0 {
            blockers.push(format!("{len} {name}"));
        }
    };
    count(
        "missing reviews",
        project.missing_reviews.as_ref().map_or(0, Vec::len),
        &mut blockers,
    );
    count(
        "building repositories",
        project.building_repositories.as_ref().map_or(0, Vec::len),
        &mut blockers,
    );
    count(
        "broken packages",
        project.broken_packages.as_ref().map_or(0, Vec::len),
        &mut blockers,
    );
    count(
        "missing checks",
        project.missing_checks.as_ref().map_or(0, Vec::len),
        &mut blockers,
    );
    for check in project.checks.as_ref().map_or(&[][..], Vec::as_slice) {
        match check.state.as_deref() {
            Some("success") => {}
            Some(state) => blockers.push(format!("check {} is {state}", check.name)),
            None => {
                return CheckOutcome::Unknown {
                    reason: format!(
                        "staging {staging} check {} carries no state; unjudged",
                        check.name
                    ),
                };
            }
        }
    }
    if blockers.is_empty() {
        CheckOutcome::Pass
    } else {
        CheckOutcome::Fail {
            reason: format!(
                "staging {staging} is not acceptable: {}",
                blockers.join("; ")
            ),
        }
    }
}

/// The releaser forge over OBS: state reads, merged-repo
/// accept evidence, and decision writes through the
/// guarded geectl leaves and the gateway evidence reads.
/// Accept never forces past open reviews. Every
/// presentation runs under the auth guard through the
/// wrappers above.
impl crate::releaser::ReleaserForge for SshObsClient<'_> {
    fn request_state(&self, request: &str) -> Result<String, String> {
        self.show_request(request)
            .map(|request| request.state.name.as_str().to_string())
            .map_err(|error| error.to_string())
    }

    fn rebuild_target(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arch: &str,
    ) -> Result<bool, String> {
        self.build_status(project, package, repository, arch)
            .map(|status| status.is_some())
            .map_err(|error| error.to_string())
    }

    fn accept_gates(&self, request: &str) -> Vec<crate::releaser::GateVerdict> {
        use crate::gates::CheckOutcome;
        use crate::obs_gateway::ObsGateway as _;
        let shown = match self.show_request(request) {
            Ok(shown) => shown,
            Err(error) => {
                return submit_accept_unjudged(format!("request {request} unreadable: {error}"));
            }
        };
        let (source_project, source_package, source_rev, target_project, target_package, effects) =
            match accept_actions(&shown) {
                Ok(actions)
                    if actions.len() > 1 || !matches!(actions[0], AcceptAction::Submit { .. }) =>
                {
                    // One non-submit action, or several of the
                    // one non-submit shape aggregated in its
                    // gate.
                    return vec![judge_accept_actions(self, &actions)];
                }
                Ok(mut actions) => match actions.pop() {
                    Some(AcceptAction::Submit {
                        source_project,
                        source_package,
                        source_rev,
                        target_project,
                        target_package,
                        effects,
                    }) => (
                        source_project,
                        source_package,
                        source_rev,
                        target_project,
                        target_package,
                        effects,
                    ),
                    _ => unreachable!("single submit checked above"),
                },
                Err(refusal) if refusal.single_gate.is_some() => {
                    return single_accept_unjudged(
                        refusal.single_gate.expect("checked"),
                        refusal.detail,
                    );
                }
                Err(refusal) => return submit_accept_unjudged(refusal.detail),
            };
        // The merged-repo evidence reads judge the derived
        // landing cell. A Factory target keeps its staging
        // derivation (`standard`, with the ARM project for
        // aarch64 installcheck cells) and reads no meta;
        // another target derives its landing repository
        // from its project meta, and an ambiguous or
        // unreadable derivation refuses UNJUDGED.
        let factory_target = target_project == "openSUSE:Factory";
        let landing_repository = if factory_target {
            "standard".to_string()
        } else {
            match self.project_meta(&target_project) {
                Ok(meta) => match landing_repository(&target_project, &meta) {
                    Ok(repository) => repository,
                    Err(detail) => {
                        return submit_accept_unjudged_for(effects, &source_project, detail);
                    }
                },
                Err(error) => {
                    return submit_accept_unjudged_for(
                        effects,
                        &source_project,
                        format!(
                            "target {target_project} project meta unreadable: {error}; the landing repository is unjudged"
                        ),
                    );
                }
            }
        };
        // A non-Factory pass names the derived cell it was
        // judged against; a Factory pass keeps its detail.
        let landing_detail = (!factory_target)
            .then(|| format!("judged against {target_project}/{landing_repository}"));
        // Evidence reads address the current source tree;
        // accept lands the pinned revision. A pin that no
        // longer carries current refuses UNJUDGED.
        if source_rev
            .as_deref()
            .is_none_or(|rev| rev.trim().is_empty())
        {
            return submit_accept_unjudged_for(
                effects,
                &source_project,
                format!(
                    "request {request} names no pinned source revision; the judged tree cannot be bound to the accepted tree"
                ),
            );
        }
        match self.source_revision_carries_current(
            &source_project,
            &source_package,
            source_rev.as_deref(),
        ) {
            Ok(true) => {}
            Ok(false) => {
                return submit_accept_unjudged_for(
                    effects,
                    &source_project,
                    format!(
                        "request {request} pins a source revision that no longer carries current {source_project}/{source_package}; the pinned tree is not the judged tree"
                    ),
                );
            }
            Err(error) => {
                return submit_accept_unjudged_for(
                    effects,
                    &source_project,
                    format!("request {request} source revision unreadable: {error}"),
                );
            }
        }
        let gateway = crate::obs_gateway::GeectlObsGateway::new(self);
        // Installcheck over the merged repo the candidate
        // lands in, mapped per cell from the candidate's
        // own build matrix: a Factory target keeps the
        // shared staging derivation, another target maps
        // only candidate cells bound to the derived
        // landing identity (the unscoped same-name branch
        // shape beside it), never a wrong-arm parity cell.
        // An unread matrix or no mapped succeeded cell
        // reads Unknown, like a failed merged read.
        let installcheck = match gateway.build_results(&source_project, &source_package) {
            Ok(results) => {
                let matrix = crate::waits::BuildMatrix::new(source_project.clone(), results);
                let mappings = if factory_target {
                    crate::worker::installcheck_mappings(
                        &crate::target::Target::Factory,
                        None,
                        None,
                        Some(&matrix),
                        &source_package,
                    )
                } else {
                    Ok(derived_installcheck_mappings(
                        &matrix,
                        &source_package,
                        &target_project,
                        &landing_repository,
                    ))
                };
                match mappings {
                    Ok(mappings) if !mappings.is_empty() => {
                        match gateway.merged_repo_cells(&source_project, &source_package, &mappings)
                        {
                            Ok(cells)
                                if cells.is_empty()
                                    || crate::installcheck::snapshot_bound(
                                        &cells,
                                        &mappings,
                                        &source_package,
                                    ) =>
                            {
                                crate::installcheck::installcheck_outcome(Some(&cells))
                            }
                            Ok(_) => CheckOutcome::Unknown {
                                reason: format!(
                                    "merged-repo snapshot does not name the mapped landing repositories for {target_project} with a judged candidate cell for source {source_package}"
                                ),
                            },
                            Err(error) => CheckOutcome::Unknown {
                                reason: format!("merged-repo read failed: {error}"),
                            },
                        }
                    }
                    Ok(_) => CheckOutcome::Unknown {
                        reason: format!(
                            "no installcheck repository mapping derived for {source_package}: no succeeded judged build cell names a landing repository"
                        ),
                    },
                    Err(reason) => CheckOutcome::Unknown { reason },
                }
            }
            Err(error) => CheckOutcome::Unknown {
                reason: format!("candidate build matrix unreadable: {error}"),
            },
        };
        // Duplicated binaries: candidate binaries against
        // the target repository's published rows.
        let duplicated = match gateway.candidate_binaries(
            &source_project,
            &source_package,
            crate::scope::ValidationContext::Devel,
            None,
        ) {
            Ok(candidate) => duplicated_accept_outcome(
                &candidate,
                &target_project,
                &landing_repository,
                &target_package,
                |name| gateway.published_binary_sources(&target_project, &landing_repository, name),
            ),
            Err(error) => CheckOutcome::Unknown {
                reason: format!("candidate binaries unreadable: {error}"),
            },
        };
        // Build cycles in the target graph with the
        // candidate's resolved dependencies substituted.
        let build_cycles = build_cycles_accept_outcome(
            &source_project,
            &source_package,
            &target_project,
            &landing_repository,
            &target_package,
            &self.releaser_build_cycle_allowlist,
            |project, repository, arch, package| {
                gateway.build_dependencies(project, repository, arch, package)
            },
        );
        // Downgrade guard over the spec EVRs both sides,
        // judged by the shared release-shaped leg.
        let (downgrade, downgrade_pass_detail) = downgrade_accept_outcome(
            self,
            &source_project,
            &source_package,
            source_rev.as_deref(),
            &target_project,
            &target_package,
        );
        // A non-Factory pass names the derived cell on
        // every gate, downgrade-guard included: its own
        // authorized-downgrade detail stands beside the
        // cell, never instead of it.
        let downgrade_detail = match (downgrade_pass_detail, landing_detail.clone()) {
            (Some(detail), Some(cell)) => Some(format!("{detail}; {cell}")),
            (detail, cell) => detail.or(cell),
        };
        let mut verdicts = submit_accept_verdicts(vec![
            (installcheck, landing_detail.clone()),
            (build_cycles, landing_detail.clone()),
            (duplicated, landing_detail),
            (downgrade, downgrade_detail),
        ]);
        // Accept effects judge beside the landing: a
        // submit carrying updatelink, cleanup of a
        // source that is not a home branch, or
        // makeoriginolder states the effects gate, so
        // the effect is judged, never
        // inherited silently from the request options.
        if effects.states_effects_gate(&source_project) {
            let (outcome, pass_detail) = accept_effects_outcome(
                self,
                effects,
                &source_project,
                &source_package,
                &target_project,
                &target_package,
            );
            verdicts.push(accept_verdict_detail(
                crate::releaser::SUBMIT_EFFECTS_ACCEPT_GATES[0],
                outcome,
                pass_detail,
            ));
        }
        verdicts
    }

    fn staging_gates(
        &self,
        decision: &crate::releaser::ReleaserDecision,
    ) -> Vec<crate::releaser::GateVerdict> {
        use crate::gates::CheckOutcome;
        use crate::releaser::ReleaserDecision;
        let unjudged = |gates: &[&str], detail: String| -> Vec<crate::releaser::GateVerdict> {
            gates
                .iter()
                .map(|gate| {
                    staging_verdict(
                        gate,
                        CheckOutcome::Unknown {
                            reason: detail.clone(),
                        },
                        String::new(),
                    )
                })
                .collect()
        };
        let request_state_gate = |request: &str| -> crate::releaser::GateVerdict {
            let outcome = match self.show_request(request) {
                Ok(shown) if matches!(shown.state.name.as_str(), "new" | "review") => {
                    CheckOutcome::Pass
                }
                Ok(shown) => CheckOutcome::Fail {
                    reason: format!(
                        "request {request} is {}, not new/review",
                        shown.state.name.as_str()
                    ),
                },
                Err(error) => proven_absent_read_outcome(&format!("request {request}"), &error),
            };
            staging_verdict(
                "request-state",
                outcome,
                format!("request {request} is open for staging"),
            )
        };
        let mut verdicts = match decision {
            ReleaserDecision::Stage {
                workflow_project,
                staging,
                request,
            } => {
                let id = match staging_request_id(request) {
                    Ok(id) => id,
                    Err(detail) => {
                        return unjudged(&crate::releaser::STAGE_REQUIRED_GATES, detail);
                    }
                };
                let target = match self.staging_project(workflow_project, staging) {
                    Ok(project) if project.name != *staging => CheckOutcome::Unknown {
                        reason: format!(
                            "staging read answered {} for {staging}; unjudged",
                            project.name
                        ),
                    },
                    Ok(project) => match project.staged_requests.as_ref() {
                        None => CheckOutcome::Unknown {
                            reason: format!(
                                "staging {staging} read carries no staged requests; unjudged"
                            ),
                        },
                        Some(staged) if staged.iter().any(|entry| entry.id == id) => {
                            CheckOutcome::Fail {
                                reason: format!("request {request} is already staged in {staging}"),
                            }
                        }
                        Some(_) => match self.excluded_requests(workflow_project) {
                            Ok(excluded) if excluded.iter().any(|entry| entry.id == id) => {
                                CheckOutcome::Fail {
                                    reason: format!(
                                        "request {request} is excluded from the {workflow_project} backlog; unexclude it first"
                                    ),
                                }
                            }
                            Ok(_) => CheckOutcome::Pass,
                            Err(error) => proven_absent_read_outcome(
                                &format!("excluded requests of {workflow_project}"),
                                &error,
                            ),
                        },
                    },
                    Err(error) => proven_absent_read_outcome(&format!("staging {staging}"), &error),
                };
                vec![
                    request_state_gate(request),
                    staging_verdict(
                        "staging-target",
                        target,
                        format!("{staging} stages request {request} for {workflow_project}"),
                    ),
                ]
            }
            ReleaserDecision::Unstage {
                workflow_project,
                staging,
                request,
            } => {
                let id = match staging_request_id(request) {
                    Ok(id) => id,
                    Err(detail) => {
                        return unjudged(&crate::releaser::UNSTAGE_REQUIRED_GATES, detail);
                    }
                };
                let outcome = match self.staging_project(workflow_project, staging) {
                    Ok(project) if project.name != *staging => CheckOutcome::Unknown {
                        reason: format!(
                            "staging read answered {} for {staging}; unjudged",
                            project.name
                        ),
                    },
                    Ok(project) => match project.staged_requests.as_ref() {
                        None => CheckOutcome::Unknown {
                            reason: format!(
                                "staging {staging} read carries no staged requests; unjudged"
                            ),
                        },
                        Some(staged) if staged.iter().any(|entry| entry.id == id) => {
                            CheckOutcome::Pass
                        }
                        Some(_) => CheckOutcome::Fail {
                            reason: format!("request {request} is not staged in {staging}"),
                        },
                    },
                    Err(error) => proven_absent_read_outcome(&format!("staging {staging}"), &error),
                };
                vec![staging_verdict(
                    "staging-membership",
                    outcome,
                    format!("request {request} is staged in {staging}"),
                )]
            }
            ReleaserDecision::AcceptStaging {
                workflow_project,
                staging,
            } => {
                let outcome = match self.staging_project(workflow_project, staging) {
                    Ok(project) => staging_acceptable_outcome(&project, staging),
                    Err(error) => proven_absent_read_outcome(&format!("staging {staging}"), &error),
                };
                vec![staging_verdict(
                    "staging-acceptable",
                    outcome,
                    format!("staging {staging} is acceptable into {workflow_project}"),
                )]
            }
            ReleaserDecision::Exclude {
                workflow_project,
                request,
                ..
            } => {
                let id = match staging_request_id(request) {
                    Ok(id) => id,
                    Err(detail) => {
                        return unjudged(&crate::releaser::EXCLUDE_REQUIRED_GATES, detail);
                    }
                };
                let outcome = match self.excluded_requests(workflow_project) {
                    Ok(excluded) if excluded.iter().any(|entry| entry.id == id) => {
                        CheckOutcome::Fail {
                            reason: format!(
                                "request {request} is already excluded from {workflow_project}"
                            ),
                        }
                    }
                    Ok(_) => CheckOutcome::Pass,
                    Err(error) => proven_absent_read_outcome(
                        &format!("excluded requests of {workflow_project}"),
                        &error,
                    ),
                };
                vec![
                    request_state_gate(request),
                    staging_verdict(
                        "staging-exclusion",
                        outcome,
                        format!("request {request} is in the {workflow_project} backlog"),
                    ),
                ]
            }
            ReleaserDecision::Unexclude {
                workflow_project,
                request,
            } => {
                let id = match staging_request_id(request) {
                    Ok(id) => id,
                    Err(detail) => {
                        return unjudged(&crate::releaser::UNEXCLUDE_REQUIRED_GATES, detail);
                    }
                };
                let outcome = match self.excluded_requests(workflow_project) {
                    Ok(excluded) if excluded.iter().any(|entry| entry.id == id) => {
                        CheckOutcome::Pass
                    }
                    Ok(_) => CheckOutcome::Fail {
                        reason: format!(
                            "request {request} is not excluded from {workflow_project}"
                        ),
                    },
                    Err(error) => proven_absent_read_outcome(
                        &format!("excluded requests of {workflow_project}"),
                        &error,
                    ),
                };
                vec![staging_verdict(
                    "staging-exclusion",
                    outcome,
                    format!("request {request} is excluded from {workflow_project}"),
                )]
            }
            ReleaserDecision::RegisterStaging {
                workflow_project,
                staging,
            } => {
                let outcome = match self.list_staging_projects(workflow_project) {
                    Ok(projects) if projects.iter().any(|project| project.name == *staging) => {
                        CheckOutcome::Fail {
                            reason: format!(
                                "{staging} is already a staging project of {workflow_project}"
                            ),
                        }
                    }
                    Ok(_) => match self.project_meta(staging) {
                        Ok(meta) if meta.name == *staging => CheckOutcome::Pass,
                        Ok(meta) => CheckOutcome::Unknown {
                            reason: format!(
                                "project meta read answered {} for {staging}; unjudged",
                                meta.name
                            ),
                        },
                        Err(error) => {
                            proven_absent_read_outcome(&format!("project {staging}"), &error)
                        }
                    },
                    Err(error) => proven_absent_read_outcome(
                        &format!("staging projects of {workflow_project}"),
                        &error,
                    ),
                };
                vec![staging_verdict(
                    "staging-registration",
                    outcome,
                    format!("{staging} exists and is not yet staging for {workflow_project}"),
                )]
            }
            _ => Vec::new(),
        };
        if let Some(workflow_project) = staging_workflow(decision) {
            let target = staging_lock_target(workflow_project);
            // Any standing lock fails, the acting login's
            // included: execution takes the lock by exact
            // signature, so a lock from another invocation
            // under the same account is another holder, and
            // a manual hold fails even when it is ours.
            let outcome = match self.staging_lock(&target) {
                Ok(None) => CheckOutcome::Pass,
                Ok(Some(lock)) if lock.reason.starts_with("hold") => CheckOutcome::Fail {
                    reason: format!(
                        "staging lock on {} is a manual hold by {} ({}) since {}",
                        target.project, lock.user, lock.reason, lock.timestamp
                    ),
                },
                Ok(Some(lock)) => CheckOutcome::Fail {
                    reason: format!(
                        "staging lock on {} held by {} ({}) since {}",
                        target.project, lock.user, lock.reason, lock.timestamp
                    ),
                },
                Err(error) => proven_absent_read_outcome(
                    &format!("staging lock on {}", target.project),
                    &error,
                ),
            };
            verdicts.push(staging_verdict(
                "staging-lock",
                outcome,
                format!("no staging lock on {}", target.project),
            ));
        }
        verdicts
    }

    fn execute_decision(&self, decision: &crate::releaser::ReleaserDecision) -> Result<(), String> {
        // Staging decisions run under a staging lock whose
        // signature is minted here, once: user, decision
        // kind, and the taking instant. Ownership through
        // acquisition, mutation, and release is that exact
        // signature, never the login alone.
        let lock = match staging_workflow(decision) {
            Some(_) => {
                let user = self
                    .inner
                    .credentials()
                    .username()
                    .ok_or("staging lock needs an acting login")?
                    .to_string();
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|error| error.to_string())?;
                let dt = time::OffsetDateTime::from_unix_timestamp_nanos(
                    i128::from(now.as_secs()) * 1_000_000_000 + i128::from(now.subsec_nanos()),
                )
                .map_err(|error| error.to_string())?;
                Some(geectl::obs::StagingLock {
                    user,
                    reason: format!("freshcrab-{}", decision.kind()),
                    timestamp: format!(
                        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}",
                        dt.year(),
                        u8::from(dt.month()),
                        dt.day(),
                        dt.hour(),
                        dt.minute(),
                        dt.second(),
                        dt.microsecond()
                    ),
                })
            }
            None => None,
        };
        self.execute_decision_with_lock(decision, lock)
    }
}

impl SshObsClient<'_> {
    /// Execute `decision`, taking `lock` first when it is
    /// a staging decision: re-read and refuse a standing
    /// lock, write, verify the exact signature, mutate,
    /// then clear only while that signature still stands.
    /// The lock is a parameter so the exact-signature
    /// lifecycle is testable end to end; the trait method
    /// mints it. A non-staging decision carries no lock.
    fn execute_decision_with_lock(
        &self,
        decision: &crate::releaser::ReleaserDecision,
        lock: Option<geectl::obs::StagingLock>,
    ) -> Result<(), String> {
        use crate::releaser::ReleaserDecision;
        let live = geectl::obs::DryRun::new(false);
        let lock_target = staging_workflow(decision).map(staging_lock_target);
        let acquired = match (&lock_target, &lock) {
            (Some(target), Some(lock)) => {
                let mut read = || self.staging_lock(target).map_err(|error| error.to_string());
                let mut set = || {
                    self.set_staging_lock(target, lock, &live)
                        .map_err(|error| error.to_string())
                };
                let mut clear = || {
                    self.clear_staging_lock(target, &live)
                        .map_err(|error| error.to_string())
                };
                let mut pause = || std::thread::sleep(std::time::Duration::from_millis(250));
                acquire_staging_lock(
                    &target.project,
                    lock,
                    &mut read,
                    &mut set,
                    &mut clear,
                    &mut pause,
                )?;
                Some((target.clone(), lock.clone()))
            }
            (None, None) => None,
            _ => {
                return Err("staging lock signature does not match the decision".to_string());
            }
        };
        let result = match decision {
            // Accept never forces past open reviews: a
            // request still in review refuses at the server
            // and records as a forge failure.
            ReleaserDecision::Accept { request } => crate::error::guarded_geectl(|| {
                self.inner.accept_request(
                    request,
                    "releaser accept: required gates passed",
                    false,
                    &live,
                )
            }),
            ReleaserDecision::Decline { request, reason } => {
                crate::error::guarded_geectl(|| self.inner.decline_request(request, reason, &live))
            }
            ReleaserDecision::Supersede {
                request,
                superseded_by,
            } => crate::error::guarded_geectl(|| {
                self.inner.supersede_request(request, superseded_by, &live)
            }),
            ReleaserDecision::Rebuild {
                project,
                package,
                repository,
                arch,
            } => self.rebuild_package(project, repository, arch, package, &live),
            ReleaserDecision::Stage {
                workflow_project,
                staging,
                request,
            } => staging_request_id(request)
                .map_err(|detail| {
                    geectl::error::GeectlError::new(geectl::error::ErrorKind::InvalidInput, detail)
                })
                .and_then(|id| self.stage_request(workflow_project, staging, id, &live)),
            ReleaserDecision::Unstage {
                workflow_project,
                staging,
                request,
            } => staging_request_id(request)
                .map_err(|detail| {
                    geectl::error::GeectlError::new(geectl::error::ErrorKind::InvalidInput, detail)
                })
                .and_then(|id| self.unstage_request(workflow_project, staging, id, &live)),
            ReleaserDecision::AcceptStaging {
                workflow_project,
                staging,
            } => self.accept_staging_project(workflow_project, staging, &live),
            ReleaserDecision::Exclude {
                workflow_project,
                request,
                reason,
            } => staging_request_id(request)
                .map_err(|detail| {
                    geectl::error::GeectlError::new(geectl::error::ErrorKind::InvalidInput, detail)
                })
                .and_then(|id| self.exclude_request(workflow_project, id, reason.trim(), &live)),
            ReleaserDecision::Unexclude {
                workflow_project,
                request,
            } => staging_request_id(request)
                .map_err(|detail| {
                    geectl::error::GeectlError::new(geectl::error::ErrorKind::InvalidInput, detail)
                })
                .and_then(|id| self.unexclude_request(workflow_project, id, &live)),
            ReleaserDecision::RegisterStaging {
                workflow_project,
                staging,
            } => self.register_staging_project(workflow_project, staging, &live),
        };
        let outcome = result.map_err(|error| error.to_string());
        match acquired {
            Some((target, lock)) => {
                let mut read = || {
                    self.staging_lock(&target)
                        .map_err(|error| error.to_string())
                };
                let mut clear = || {
                    self.clear_staging_lock(&target, &live)
                        .map_err(|error| error.to_string())
                };
                let mut pause = || std::thread::sleep(std::time::Duration::from_millis(250));
                let cleanup =
                    release_staging_lock(&target.project, &lock, &mut read, &mut clear, &mut pause);
                combine_mutation_and_cleanup(outcome, cleanup)
            }
            None => outcome,
        }
    }
}

/// The SSH-only unified pull-request client: geectl's
/// `PullRequestClient` behind the credential-policy gate.
/// The OBS arm can only be a proven [`SshObsClient`], so no
/// presenting method over this type re-judges the credential
/// form, and the presenting methods freshcrab calls directly
/// (`search_result`, `submit_maintenance`) run under the
/// auth guard: a credential already rejected this cycle is
/// refused without presenting, and an `AuthFailed` answer is
/// noted at the site. There is no `Deref` to the raw client:
/// presenting through it would bypass both gates.
pub struct SshPullRequestClient<'a> {
    inner: PullRequestClient<'a>,
}

impl<'a> SshPullRequestClient<'a> {
    /// Build from the proven OBS arm and the Gitea arm.
    /// Either arm may be absent; a unified call that needs
    /// the absent arm refuses inside geectl.
    pub fn new(obs: Option<&'a SshObsClient<'a>>, gitea: Option<&'a GiteaClient<'a>>) -> Self {
        SshPullRequestClient {
            inner: PullRequestClient::new(obs.map(|obs| obs.as_obs()), gitea),
        }
    }

    /// Wrap a raw geectl client, refusing a refused OBS
    /// credential form. The client is dropped unpresented
    /// on refusal.
    pub fn from_raw(inner: PullRequestClient<'a>) -> Result<Self, GeectlError> {
        require_signature_pull_request(&inner)?;
        Ok(SshPullRequestClient { inner })
    }

    /// The inner geectl client, for the `PullRequestSource`
    /// implementation that presents through it under the
    /// auth guard. Crate-private: handing it out would
    /// reopen the unguarded presenting path.
    pub(crate) fn inner(&self) -> &PullRequestClient<'a> {
        &self.inner
    }

    /// The OBS arm, when present. Its credential is the
    /// proven Signature form. Crate-private like
    /// [`Self::inner`]: presenting through the raw arm would
    /// bypass the auth guard.
    pub(crate) fn obs(&self) -> Option<&ObsClient<'a>> {
        self.inner.obs()
    }

    /// The Gitea arm, when present. Crate-private like
    /// [`Self::inner`]: presenting through the raw arm would
    /// bypass the auth guard.
    pub(crate) fn gitea(&self) -> Option<&GiteaClient<'a>> {
        self.inner.gitea()
    }

    /// Search through geectl's unified client under the
    /// auth guard, returning the full result (summaries,
    /// skipped arms, skipped items) for the callers that
    /// judge completeness themselves.
    pub fn search_result(
        &self,
        query: &PullRequestSearch,
    ) -> Result<PullRequestSearchResult, GeectlError> {
        crate::error::guarded_geectl(|| self.inner.search(query))
    }

    /// File a maintenance submission through geectl's
    /// unified client under the auth guard.
    pub fn submit_maintenance(
        &self,
        target: &MaintenanceTarget,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        crate::error::guarded_geectl(|| self.inner.submit_maintenance(target, dry_run))
    }
}

/// Refuse a raw geectl OBS client whose credential the
/// policy refuses: the shared presentation gate for the
/// surfaces that still see the raw type (wrapping it in
/// [`SshObsClient`] or [`SshPullRequestClient`]). Only a
/// Signature credential with a non-blank username passes;
/// the refusal names the form, never the secret.
pub fn require_signature_obs(obs: &ObsClient) -> Result<(), GeectlError> {
    match obs_credential_refusal(obs.credentials()) {
        None => Ok(()),
        Some(refusal) => Err(GeectlError::new(ErrorKind::ConfigError, refusal)),
    }
}

/// Refuse a unified pull-request client whose OBS arm
/// carries a refused credential form. A client with no OBS
/// arm passes: its Gitea arm presents that API's own token
/// form, which the OBS policy does not judge. A mixed client
/// is judged on its OBS arm, because a unified call may
/// present it.
pub fn require_signature_pull_request(client: &PullRequestClient) -> Result<(), GeectlError> {
    match client.obs() {
        Some(obs) => require_signature_obs(obs),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::auth::SignatureKey;

    #[test]
    fn duplicated_search_auth_failure_stops_and_keeps_context() {
        let candidate = crate::duplicated_binaries::CandidateBinaries {
            binaries: ["aaa", "bbb"]
                .into_iter()
                .map(|name| crate::duplicated_binaries::CandidateBinary {
                    name: name.to_string(),
                    arch: "x86_64".to_string(),
                })
                .collect(),
            complete: true,
        };
        let mut calls = Vec::new();
        let outcome =
            duplicated_accept_outcome(&candidate, "openSUSE:Factory", "standard", "foo", |name| {
                calls.push(name.to_string());
                Err(GeectlError::new(ErrorKind::AuthFailed, "x".repeat(600)))
            });
        assert_eq!(calls, ["aaa"], "auth failure stops the search");
        let verdict = accept_verdict("duplicated-binaries", outcome);
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        assert!(
            verdict.detail.contains("aaa") && verdict.detail.contains("openSUSE:Factory"),
            "inconclusive search keeps binary and project: {}",
            verdict.detail
        );
        assert!(
            !verdict.detail.starts_with("published-binary search"),
            "verdict reason precedes bounded search detail: {}",
            verdict.detail
        );
    }

    fn cycle_pkg(name: &str, deps: &[&str]) -> geectl::obs::PackageDeps {
        geectl::obs::PackageDeps {
            name: name.to_string(),
            source: None,
            dependencies: deps.iter().map(|dep| dep.to_string()).collect(),
            subpackages: Vec::new(),
        }
    }

    #[test]
    fn build_cycles_accept_falls_back_to_aarch64_graph() {
        use crate::gates::CheckOutcome;
        let mut arches = Vec::new();
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "standard",
            "foo",
            &[],
            |project, _repository, arch, package| {
                arches.push(arch.to_string());
                if arch == "x86_64" {
                    return Err(GeectlError::new(ErrorKind::NotFound, "no x86_64 cell"));
                }
                match package {
                    None => Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
                    Some(_) if project == "devel:foo" => Ok(vec![cycle_pkg("foo", &["bar"])]),
                    Some(_) => Ok(Vec::new()),
                }
            },
        );
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "aarch64 graph judges the closed cycle: {outcome:?}"
        );
        assert_eq!(arches.first().map(String::as_str), Some("x86_64"));
        assert!(arches.iter().any(|arch| arch == "aarch64"));
    }

    #[test]
    fn build_cycles_accept_readable_x86_64_graph_stands() {
        use crate::gates::CheckOutcome;
        let mut arches = Vec::new();
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "standard",
            "foo",
            &[],
            |_project, _repository, arch, package| {
                arches.push(arch.to_string());
                match package {
                    None => Ok(vec![cycle_pkg("foo", &[])]),
                    Some(_) => Err(GeectlError::new(ErrorKind::NotFound, "no entry")),
                }
            },
        );
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "candidate failure beside a readable graph stays Unknown: {outcome:?}"
        );
        assert!(
            arches.iter().all(|arch| arch == "x86_64"),
            "no arch swap beside a readable graph: {arches:?}"
        );
    }

    #[test]
    fn build_cycles_accept_auth_failure_stops_the_read() {
        use crate::gates::CheckOutcome;
        let mut calls = 0;
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "standard",
            "foo",
            &[],
            |_project, _repository, _arch, _package| {
                calls += 1;
                Err(GeectlError::new(ErrorKind::AuthFailed, "refused"))
            },
        );
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        assert_eq!(calls, 1, "auth failure stops the read");
    }

    #[test]
    fn build_cycles_accept_empty_x86_64_graph_falls_back() {
        use crate::gates::CheckOutcome;
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "standard",
            "foo",
            &[],
            |_project, _repository, arch, package| {
                if arch == "x86_64" {
                    return Ok(Vec::new());
                }
                match package {
                    None => Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
                    Some(_) => Ok(vec![cycle_pkg("foo", &["bar"])]),
                }
            },
        );
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "empty x86_64 graph judges on aarch64: {outcome:?}"
        );
    }

    #[test]
    fn build_cycles_accept_fallback_no_better_keeps_primary() {
        use crate::gates::CheckOutcome;
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "standard",
            "foo",
            &[],
            |_project, _repository, arch, _package| {
                Err(GeectlError::new(
                    ErrorKind::NotFound,
                    format!("no {arch} cell"),
                ))
            },
        );
        let CheckOutcome::Unknown { reason } = outcome else {
            panic!("both graphs unreadable stays Unknown: {outcome:?}");
        };
        assert!(
            reason.contains("no x86_64 cell"),
            "primary Unknown stands: {reason}"
        );
    }

    #[test]
    fn only_signature_with_a_username_passes() {
        assert_eq!(
            obs_credential_refusal(&Credentials::Signature {
                username: "alice".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            }),
            None
        );
        for credentials in [
            Credentials::Signature {
                username: "  ".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
            Credentials::Basic {
                username: "alice".to_string(),
                password: "secret".into(),
            },
            Credentials::Bearer {
                token: "token".into(),
            },
            Credentials::SshKey {
                path: "id_ed25519".into(),
            },
            Credentials::None,
        ] {
            let refusal = obs_credential_refusal(&credentials)
                .unwrap_or_else(|| panic!("{credentials:?} must refuse"));
            assert!(
                refusal.contains("SSH") || refusal.contains("username"),
                "{refusal}"
            );
            assert!(!refusal.contains("  "), "{refusal}");
            assert!(!refusal.contains("secret"), "{refusal}");
            assert!(!refusal.contains("token"), "{refusal}");
        }
    }

    #[test]
    fn ssh_obs_client_construction_refuses_refused_forms() {
        // The construction seam: every presenting surface
        // takes SshObsClient, so a refused form refuses here,
        // before anything is presented, with no secret echoed.
        // Geectl's own refusal kinds survive for the forms
        // geectl refuses itself.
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
                key: SignatureKey::File("id_ed25519".into()),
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
        for credentials in [
            Credentials::None,
            Credentials::SshKey {
                path: "id_ed25519".into(),
            },
        ] {
            let err = match SshObsClient::with_credentials(&http, credentials) {
                Ok(_) => panic!("client built without usable credentials"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::MissingCredentials);
        }
        assert!(http.gets().is_empty());
        assert!(http.authed_gets().is_empty());
        assert!(http.bearer_gets().is_empty());
        // A Signature credential with a username builds, and
        // wrapping a raw geectl client judges it the same way.
        let client = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "alice".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        assert_eq!(client.credentials().username(), Some("alice"));
        assert_eq!(client.as_obs().credentials().username(), Some("alice"));
        let raw = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".into(),
            },
        )
        .unwrap();
        let err = match SshObsClient::new(raw) {
            Ok(_) => panic!("raw Basic client wrapped"),
            Err(err) => err,
        };
        assert!(err.to_string().contains("SSH"), "{err}");
        assert!(!err.to_string().contains("probe-secret"), "{err}");
    }

    #[test]
    fn pull_request_gate_judges_the_obs_arm_only() {
        // The unified client wraps once: a raw client with a
        // refused OBS arm refuses at `from_raw`, before any
        // presenting method can run. A Gitea-only client
        // passes (its token is that API's own form); a mixed
        // client with a refused OBS arm refuses.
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
                key: SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let obs = ObsClient::with_credentials(&http, credentials).unwrap();
            let client = PullRequestClient::new(Some(&obs), None);
            let err = match SshPullRequestClient::from_raw(client) {
                Ok(_) => panic!("refused OBS arm wrapped"),
                Err(err) => err,
            };
            assert_eq!(err.kind(), ErrorKind::ConfigError);
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
        }
        let gitea = geectl::gitea::GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            Credentials::Bearer {
                token: "probe-secret".into(),
            },
        )
        .unwrap();
        let client = SshPullRequestClient::new(None, Some(&gitea));
        assert!(client.obs().is_none());
        assert!(client.gitea().is_some());
        let obs = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "alice".to_string(),
                key: SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let client = SshPullRequestClient::new(Some(&obs), Some(&gitea));
        assert_eq!(
            client.obs().unwrap().credentials().username(),
            Some("alice")
        );
        assert!(http.gets().is_empty());
        assert!(http.authed_gets().is_empty());
        assert!(http.bearer_gets().is_empty());
    }

    #[test]
    fn descriptor_refusal_passes_only_the_signature_form() {
        // The descriptor leg of the policy: a resolved form
        // other than Signature refuses before it is presented
        // or forwarded, whatever surface resolved it.
        fn descriptor(form: CredentialForm) -> ResolvedCredential {
            let signature = form == CredentialForm::ObsSignature;
            let source_var = match form {
                CredentialForm::ObsSignature => "GEECTL_OBS_SSH_KEY",
                CredentialForm::ObsBasic => "GEECTL_OBS_PASSWORD",
                CredentialForm::ObsBearer => "GEECTL_OBS_APIKEY",
                _ => "GEECTL_GITEA_TOKEN",
            };
            let username_var = matches!(
                form,
                CredentialForm::ObsSignature | CredentialForm::ObsBasic
            )
            .then_some(serde_json::json!(
                {"name": "GEECTL_OBS_USERNAME", "origin": "caller-supplied"}
            ));
            serde_json::from_value(serde_json::json!({
                "version": 1,
                "effective_scope": "plain",
                "winning_form": form.as_str(),
                "source_var": {"name": source_var, "origin": "caller-supplied"},
                "username_var": username_var,
                "file_path": signature.then_some("/home/alice/.ssh/id_ed25519.pub"),
                "key_fingerprint": null,
                "key_kind": signature.then_some("public-key-file"),
            }))
            .unwrap()
        }
        assert_eq!(
            obs_descriptor_refusal(&descriptor(CredentialForm::ObsSignature)),
            None
        );
        for (form, named) in [
            (CredentialForm::ObsBasic, "username/password Basic pair"),
            (CredentialForm::ObsBearer, "Bearer"),
            (CredentialForm::GiteaBearer, "gitea"),
        ] {
            let refusal = obs_descriptor_refusal(&descriptor(form))
                .unwrap_or_else(|| panic!("{form:?} descriptor must refuse"));
            // The refusal names the refused form itself, not
            // just the policy: a deleted match arm falling
            // through to the catch-all would name it
            // differently.
            assert!(refusal.contains("SSH"), "{refusal}");
            assert!(refusal.contains(named), "{refusal}");
        }
    }

    #[test]
    fn guarded_wrapper_refuses_after_noted_rejection_without_presenting() {
        // No Deref: presenting goes through the guarded
        // wrapper, so once a rejection is noted the next
        // presentation is refused before any HTTP request.
        let _ = crate::error::take_auth_rejection();
        let http = crate::http::FakeHttpClient::new();
        let client = crate::test_support::test_obs_client(&http);
        crate::error::note_auth_rejection("rejected".to_string());
        let err = client.project_meta("openSUSE:Factory").unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(http.gets().is_empty(), "{:?}", http.gets());
        // Signature credentials record in authed_gets, not
        // gets: both must be empty to prove nothing was
        // presented.
        assert!(http.authed_gets().is_empty(), "{:?}", http.authed_gets());
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn accept_actions_judge_every_shape_and_aggregate_one_shape() {
        let submit = |target: Option<&str>| geectl::obs::RequestAction::Submit {
            source_project: "devel:foo".to_string(),
            source_package: "foo".to_string(),
            source_rev: None,
            target_project: target.map(str::to_string),
            target_package: None,
            sourceupdate: None,
            updatelink: false,
            makeoriginolder: false,
            acceptinfo: None,
        };
        let request = |actions| geectl::obs::Request {
            id: 123,
            creator: "alice".to_string(),
            title: None,
            description: String::new(),
            actions,
            action_diffs: Vec::new(),
            priority: None,
            state: geectl::obs::RequestStateInfo {
                name: geectl::obs::RequestState::New,
                who: "alice".to_string(),
                when: String::new(),
                created: None,
                superseded_by: None,
                approver: None,
                comment: String::new(),
            },
            reviews: Vec::new(),
            history: Vec::new(),
            accept_at: None,
        };
        let one = |actions| {
            let mut judged = accept_actions(&request(actions)).unwrap();
            assert_eq!(judged.len(), 1);
            judged.pop().unwrap()
        };
        assert_eq!(
            one(vec![submit(Some("openSUSE:Factory"))]),
            AcceptAction::Submit {
                source_project: "devel:foo".to_string(),
                source_package: "foo".to_string(),
                source_rev: None,
                target_project: "openSUSE:Factory".to_string(),
                target_package: "foo".to_string(),
                effects: AcceptEffects::default(),
            }
        );
        // Accept effects ride the submit shape: updatelink,
        // makeoriginolder, and cleanup of a source that is
        // not a home branch state the effects gate; cleanup
        // of a home branch is the plain submit shape.
        let mut optioned = submit(Some("openSUSE:Factory"));
        if let geectl::obs::RequestAction::Submit { updatelink, .. } = &mut optioned {
            *updatelink = true;
        }
        let judged = one(vec![optioned]);
        assert!(matches!(
            judged,
            AcceptAction::Submit {
                effects: AcceptEffects {
                    updatelink: true,
                    ..
                },
                ..
            }
        ));
        let mut optioned = submit(Some("openSUSE:Factory"));
        if let geectl::obs::RequestAction::Submit { sourceupdate, .. } = &mut optioned {
            *sourceupdate = Some(geectl::obs::SourceUpdate::Cleanup);
        }
        let judged = one(vec![optioned.clone()]);
        assert!(matches!(
            judged,
            AcceptAction::Submit {
                effects: AcceptEffects { cleanup: true, .. },
                ..
            }
        ));
        if let AcceptAction::Submit {
            effects,
            source_project,
            ..
        } = &judged
        {
            assert!(effects.states_effects_gate(source_project));
        }
        if let geectl::obs::RequestAction::Submit { source_project, .. } = &mut optioned {
            *source_project = "home:alice:branches:devel:foo".to_string();
        }
        let judged = one(vec![optioned.clone()]);
        if let AcceptAction::Submit {
            effects,
            source_project,
            ..
        } = &judged
        {
            assert!(!effects.states_effects_gate(source_project));
        }
        // Cleanup of a home source that is not a home
        // branch states the effects gate: only the branch
        // shape is the plain submit.
        for source in [
            "home:alice",
            "home:alice:myproject",
            "home:alice:branches",
            "home:alice:branches:",
            "home:alice:branches::devel:foo",
            "home:alice:branches:devel:",
            "home:alice:branches:devel::foo",
        ] {
            let mut optioned = optioned.clone();
            if let geectl::obs::RequestAction::Submit { source_project, .. } = &mut optioned {
                *source_project = source.to_string();
            }
            let judged = one(vec![optioned]);
            if let AcceptAction::Submit {
                effects,
                source_project,
                ..
            } = &judged
            {
                assert!(
                    effects.states_effects_gate(source_project),
                    "cleanup of {source} states the effects gate"
                );
            }
        }
        // Package, project, and repository deletes judge as
        // their own shapes: a repository named with or
        // without a package is a repository delete.
        let delete =
            |package: Option<&str>, repository: Option<&str>| geectl::obs::RequestAction::Delete {
                target_project: "devel:foo".to_string(),
                target_package: package.map(str::to_string),
                target_repository: repository.map(str::to_string),
            };
        assert_eq!(
            one(vec![delete(Some("foo"), None)]),
            AcceptAction::Delete {
                target_project: "devel:foo".to_string(),
                target_package: "foo".to_string(),
            }
        );
        assert_eq!(
            one(vec![delete(None, None)]),
            AcceptAction::DeleteProject {
                target_project: "devel:foo".to_string(),
            }
        );
        assert_eq!(
            one(vec![delete(Some("foo"), Some("standard"))]),
            AcceptAction::DeleteRepository {
                target_project: "devel:foo".to_string(),
                target_repository: "standard".to_string(),
                target_package: Some("foo".to_string()),
            }
        );
        // Several actions of one non-submit shape judge
        // aggregated; several submits, mixed shapes, no
        // action, and a targetless submit refuse in the
        // submit set.
        let judged = accept_actions(&request(vec![
            delete(Some("foo"), None),
            delete(Some("bar"), None),
        ]))
        .unwrap();
        assert_eq!(judged.len(), 2);
        for actions in [
            Vec::new(),
            vec![
                submit(Some("openSUSE:Factory")),
                submit(Some("openSUSE:Factory")),
            ],
            vec![submit(None)],
            vec![submit(Some("openSUSE:Factory")), delete(Some("foo"), None)],
            vec![delete(Some("foo"), None), delete(None, None)],
        ] {
            let refusal = accept_actions(&request(actions)).unwrap_err();
            assert_eq!(refusal.single_gate, None, "{}", refusal.detail);
        }
        // Add-role, set-bugowner, and change-devel judge
        // as their own shapes; malformed variants refuse
        // in their own gate set.
        let add_role = |person: Option<(&str, &str)>, group: Option<(&str, &str)>| {
            geectl::obs::RequestAction::AddRole {
                target_project: "devel:foo".to_string(),
                target_package: Some("foo".to_string()),
                person: person.map(|(name, role)| (name.to_string(), role.to_string())),
                group: group.map(|(name, role)| (name.to_string(), role.to_string())),
            }
        };
        assert_eq!(
            one(vec![add_role(Some(("alice", "maintainer")), None)]),
            AcceptAction::AddRole {
                target_project: "devel:foo".to_string(),
                target_package: Some("foo".to_string()),
                grantee: AcceptGrantee::Person("alice".to_string()),
                role: "maintainer".to_string(),
            }
        );
        for action in [
            add_role(None, None),
            add_role(Some(("alice", "maintainer")), Some(("team", "maintainer"))),
            add_role(Some(("alice", "wizard")), None),
            add_role(Some(("", "maintainer")), None),
        ] {
            let refusal = accept_actions(&request(vec![action])).unwrap_err();
            assert_eq!(refusal.single_gate, Some("add-role"), "{}", refusal.detail);
        }
        let set_bugowner =
            |person: Option<&str>, group: Option<&str>| geectl::obs::RequestAction::SetBugowner {
                target_project: "devel:foo".to_string(),
                target_package: None,
                person_name: person.map(str::to_string),
                group_name: group.map(str::to_string),
            };
        assert_eq!(
            one(vec![set_bugowner(None, Some("team"))]),
            AcceptAction::SetBugowner {
                target_project: "devel:foo".to_string(),
                target_package: None,
                grantee: AcceptGrantee::Group("team".to_string()),
            }
        );
        for action in [
            set_bugowner(None, None),
            set_bugowner(Some("alice"), Some("team")),
            set_bugowner(Some(" "), None),
        ] {
            let refusal = accept_actions(&request(vec![action])).unwrap_err();
            assert_eq!(
                refusal.single_gate,
                Some("set-bugowner"),
                "{}",
                refusal.detail
            );
        }
        let change_devel = |source_package: &str| geectl::obs::RequestAction::ChangeDevel {
            source_project: "devel:bar".to_string(),
            source_package: source_package.to_string(),
            target_project: "openSUSE:Factory".to_string(),
            target_package: "foo".to_string(),
        };
        assert_eq!(
            one(vec![change_devel("bar")]),
            AcceptAction::ChangeDevel {
                source_project: "devel:bar".to_string(),
                source_package: "bar".to_string(),
                target_project: "openSUSE:Factory".to_string(),
                target_package: "foo".to_string(),
            }
        );
        let refusal = accept_actions(&request(vec![change_devel("")])).unwrap_err();
        assert_eq!(
            refusal.single_gate,
            Some("change-devel"),
            "{}",
            refusal.detail
        );
        // Maintenance incident, maintenance release, and
        // release judge as their own shapes naming their
        // source package; a whole-project action refuses
        // in its own gate set.
        let incident = |package: Option<&str>| geectl::obs::RequestAction::MaintenanceIncident {
            source_project: "home:alice:branches:openSUSE:Leap:16.0:Update".to_string(),
            source_package: package.map(str::to_string),
            source_rev: Some("7".to_string()),
            target_project: "openSUSE:Maintenance".to_string(),
            target_package: None,
            target_repository: Some("openSUSE_Leap_16.0_Update".to_string()),
            target_release_project: None,
            sourceupdate: None,
            makeoriginolder: false,
            acceptinfo: None,
        };
        assert!(matches!(
            one(vec![incident(Some("foo"))]),
            AcceptAction::MaintenanceIncident {
                target_package,
                ..
            } if target_package == "foo"
        ));
        let refusal = accept_actions(&request(vec![incident(None)])).unwrap_err();
        assert_eq!(
            refusal.single_gate,
            Some("maintenance-incident"),
            "{}",
            refusal.detail
        );
        assert!(
            refusal.detail.contains("whole-project"),
            "{}",
            refusal.detail
        );
        // Conflicts between aggregated actions fail naming
        // both subjects: duplicates and two writes of one
        // target.
        let judged = accept_actions(&request(vec![
            set_bugowner(Some("alice"), None),
            set_bugowner(Some("bob"), None),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].contains("alice"), "{}", conflicts[0]);
        assert!(conflicts[0].contains("bob"), "{}", conflicts[0]);
        let judged = accept_actions(&request(vec![
            delete(Some("foo"), None),
            delete(Some("foo"), None),
        ]))
        .unwrap();
        assert!(
            accept_action_conflicts(&judged)[0].contains("duplicate"),
            "{:?}",
            accept_action_conflicts(&judged)
        );
        // Two repository deletes of one repository conflict
        // even when their package fields differ.
        let judged = accept_actions(&request(vec![
            delete(Some("foo"), Some("standard")),
            delete(Some("bar"), Some("standard")),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].contains("standard"), "{}", conflicts[0]);
        // A cleanup deleting a source a sibling action
        // releases from conflicts across the aggregated set.
        let release = |target: &str, cleanup: bool| geectl::obs::RequestAction::Release {
            source_project: "devel:foo".to_string(),
            source_package: Some("foo".to_string()),
            source_rev: Some("7".to_string()),
            target_project: target.to_string(),
            target_package: Some("foo".to_string()),
            target_repository: Some("standard".to_string()),
            target_release_project: None,
            sourceupdate: cleanup.then_some(geectl::obs::SourceUpdate::Cleanup),
            makeoriginolder: false,
            acceptinfo: None,
        };
        let judged = accept_actions(&request(vec![
            release("openSUSE:Leap:16.0:Update", true),
            release("openSUSE:Leap:15.6:Update", false),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].contains("cleanup"), "{}", conflicts[0]);
        assert!(conflicts[0].contains("devel:foo/foo"), "{}", conflicts[0]);
        // Two releases landing in one release destination
        // conflict even when their targets differ: both
        // judge the downgrade against the current
        // destination package, so the second landing is
        // unjudged. The subjects name the release project.
        let release_into = |source_project: &str,
                            source_package: &str,
                            target: &str,
                            target_package: &str,
                            release_project: Option<&str>,
                            cleanup: bool| {
            geectl::obs::RequestAction::Release {
                source_project: source_project.to_string(),
                source_package: Some(source_package.to_string()),
                source_rev: Some("7".to_string()),
                target_project: target.to_string(),
                target_package: Some(target_package.to_string()),
                target_repository: Some("standard".to_string()),
                target_release_project: release_project.map(str::to_string),
                sourceupdate: cleanup.then_some(geectl::obs::SourceUpdate::Cleanup),
                makeoriginolder: false,
                acceptinfo: None,
            }
        };
        let judged = accept_actions(&request(vec![
            release_into(
                "devel:a",
                "foo",
                "openSUSE:Leap:16.0:Update",
                "foo",
                Some("devel:destination"),
                false,
            ),
            release_into(
                "devel:b",
                "foo",
                "openSUSE:Leap:15.6:Update",
                "foo",
                Some("devel:destination"),
                false,
            ),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts[0].contains("devel:destination/foo"),
            "{}",
            conflicts[0]
        );
        // A plain release naming no release project lands
        // in its target, so it conflicts with a sibling
        // naming that target as its release project.
        let judged = accept_actions(&request(vec![
            release_into("devel:a", "foo", "devel:destination", "foo", None, false),
            release_into(
                "devel:b",
                "foo",
                "openSUSE:Leap:15.6:Update",
                "foo",
                Some("devel:destination"),
                false,
            ),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts[0].contains("devel:destination/foo"),
            "{}",
            conflicts[0]
        );
        // A cleanup deleting a sibling's release
        // destination conflicts: the sibling releases into
        // a package the cleanup removes.
        let judged = accept_actions(&request(vec![
            release_into(
                "devel:foo",
                "foo",
                "openSUSE:Leap:16.0:Update",
                "foo",
                Some("devel:elsewhere"),
                true,
            ),
            release_into(
                "devel:bar",
                "bar",
                "openSUSE:Leap:15.6:Update",
                "foo",
                Some("devel:foo"),
                false,
            ),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(conflicts[0].contains("cleanup"), "{}", conflicts[0]);
        assert!(conflicts[0].contains("devel:foo/foo"), "{}", conflicts[0]);
        // Maintenance releases landing in one named
        // release destination conflict the same way.
        let maintenance_release =
            |source_project: &str, target: &str| geectl::obs::RequestAction::MaintenanceRelease {
                source_project: source_project.to_string(),
                source_package: Some("foo".to_string()),
                source_rev: Some("7".to_string()),
                target_project: target.to_string(),
                target_package: Some("foo".to_string()),
                target_repository: Some("standard".to_string()),
                target_release_project: Some("devel:destination".to_string()),
                sourceupdate: None,
                makeoriginolder: false,
                acceptinfo: None,
            };
        let judged = accept_actions(&request(vec![
            maintenance_release("openSUSE:Maintenance:1", "openSUSE:Maintenance"),
            maintenance_release("openSUSE:Maintenance:2", "openSUSE:Maintenance:Other"),
        ]))
        .unwrap();
        let conflicts = accept_action_conflicts(&judged);
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts[0].contains("devel:destination/foo"),
            "{}",
            conflicts[0]
        );
        // Gate details record bounded and format-stripped.
        let verdicts = submit_accept_unjudged(format!("bad\u{202e}detail{}", "x".repeat(600)));
        assert!(verdicts.iter().all(|verdict| {
            verdict.detail.chars().count() <= 512 && !verdict.detail.contains('\u{202e}')
        }));
    }

    #[test]
    fn accept_gates_delete_branch_maps_rdeps_outcomes() {
        use crate::releaser::ReleaserForge as _;
        let _ = crate::error::take_auth_rejection();
        let request_url = "https://api.opensuse.org/request/123?withhistory=1";
        let request_xml = "<request id=\"123\" creator=\"alice\">\
            <action type=\"delete\"><target project=\"devel:foo\" package=\"foo\" /></action>\
            <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>";
        let meta_url = "https://api.opensuse.org/source/devel:foo/_meta";
        let meta = "<project name=\"devel:foo\"><repository name=\"standard\">\
            <arch>x86_64</arch></repository></project>";
        let cell_url = "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
            _builddepinfo?view=revpkgnames&package=foo";
        let base = || {
            crate::http::FakeHttpClient::new()
                .with(request_url, request_xml)
                .with(meta_url, meta)
                .with(
                    "https://api.opensuse.org/source/devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package>",
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                     devel%2F%40package%3D%27foo%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                    "other devel:other\n",
                )
        };
        let judged = |http: &crate::http::FakeHttpClient| {
            let client = crate::test_support::test_obs_client(http);
            let verdicts = client.accept_gates("123");
            assert_eq!(verdicts.len(), 1, "{verdicts:?}");
            assert_eq!(verdicts[0].gate, "delete-rdeps");
            verdicts.into_iter().next().unwrap()
        };
        // Clear judged-arch cells pass, qualified as such.
        let verdict = judged(&base().with(cell_url, "<builddepinfo/>"));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        assert!(
            verdict.detail.contains("judged-arch cells of devel:foo"),
            "{}",
            verdict.detail
        );
        // A proven dependent fails, naming it.
        let verdict = judged(&base().with(
            cell_url,
            "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
        ));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("bar"), "{}", verdict.detail);
        // A recorded devel package fails even with clear
        // cells, and a proven-absent target fails.
        let devel_search = "https://api.opensuse.org/search/package?match=\
             devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
             devel%2F%40package%3D%27foo%27";
        let package_meta = "https://api.opensuse.org/source/devel:foo/foo/_meta";
        let verdict = judged(&base().with(cell_url, "<builddepinfo/>").with(
            devel_search,
            "<collection matches=\"1\">\
                     <package project=\"openSUSE:Factory\" name=\"foo\"/></collection>",
        ));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict
                .detail
                .contains("recorded devel package of openSUSE:Factory/foo"),
            "{}",
            verdict.detail
        );
        let verdict = judged(&base().with(cell_url, "<builddepinfo/>").with_status(
            package_meta,
            404,
            "",
        ));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("does not exist"),
            "{}",
            verdict.detail
        );
        // Aggregated deletes judge the deletion set
        // together: a sibling-deleted package that
        // build-requires and records as devel the other
        // deleted package is no dependent, both disappear
        // on accept.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(
                    request_url,
                    "<request id=\"123\" creator=\"alice\">\
                     <action type=\"delete\"><target project=\"devel:foo\" package=\"foo\" /></action>\
                     <action type=\"delete\"><target project=\"devel:foo\" package=\"bar\" /></action>\
                     <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>",
                )
                .with(meta_url, meta)
                .with(
                    "https://api.opensuse.org/source/devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/bar/_meta",
                    "<package name=\"bar\" project=\"devel:foo\"><title>Bar</title></package>",
                )
                .with(
                    cell_url,
                    "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
                     _builddepinfo?view=revpkgnames&package=bar",
                    "<builddepinfo/>",
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                     devel%2F%40package%3D%27foo%27",
                    "<collection matches=\"1\">\
                     <package project=\"devel:foo\" name=\"bar\"/></collection>",
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                     devel%2F%40package%3D%27bar%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                    "other devel:other\n",
                ),
        );
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // An unread cell judges UNJUDGED, never clear.
        let verdict = judged(&base());
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        // An auth rejection on the cell read judges
        // UNJUDGED from the refused read, never a verdict.
        let verdict = judged(&base().with_status(cell_url, 401, ""));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        assert!(verdict.detail.contains("unreadable"), "{}", verdict.detail);
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn accept_gates_role_and_devel_branches_judge_from_reads() {
        use crate::releaser::ReleaserForge as _;
        let _ = crate::error::take_auth_rejection();
        let request_url = "https://api.opensuse.org/request/123?withhistory=1";
        let request = |action: &str| {
            format!(
                "<request id=\"123\" creator=\"alice\">{action}\
                <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>"
            )
        };
        let judged = |http: &crate::http::FakeHttpClient| {
            let client = crate::test_support::test_obs_client(http);
            let verdicts = client.accept_gates("123");
            assert_eq!(verdicts.len(), 1, "{verdicts:?}");
            verdicts.into_iter().next().unwrap()
        };
        let package_meta = "https://api.opensuse.org/source/devel:foo/foo/_meta";
        let person = "https://api.opensuse.org/person/alice";
        let add_role = request(
            "<action type=\"add_role\"><target project=\"devel:foo\" package=\"foo\" />\
            <person name=\"alice\" role=\"maintainer\" /></action>",
        );
        let base = || {
            crate::http::FakeHttpClient::new()
                .with(request_url, &add_role)
                .with(
                    package_meta,
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title>\
                    <person userid=\"bob\" role=\"maintainer\" /></package>",
                )
        };
        // A confirmed grantee not holding the role passes,
        // bound to the target and grantee in the detail.
        let verdict = judged(&base().with(
            person,
            "<person><login>alice</login><state>confirmed</state></person>",
        ));
        assert_eq!(verdict.gate, "add-role");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        assert!(verdict.detail.contains("alice"), "{}", verdict.detail);
        assert!(
            verdict.detail.contains("devel:foo/foo"),
            "{}",
            verdict.detail
        );
        // A locked grantee fails; a missing grantee fails;
        // an unread grantee judges UNJUDGED.
        let verdict = judged(&base().with(
            person,
            "<person><login>alice</login><state>locked</state></person>",
        ));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("locked"), "{}", verdict.detail);
        let verdict = judged(&base().with_status(person, 404, ""));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        let verdict = judged(&base().with_status(person, 500, ""));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        // Already holding the role fails without a grantee
        // read; an unread target judges UNJUDGED.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &add_role)
                .with(
                    package_meta,
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title>\
                    <person userid=\"alice\" role=\"maintainer\" /></package>",
                ),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("already holds"),
            "{}",
            verdict.detail
        );
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &add_role)
                .with_status(package_meta, 500, ""),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        // An unknown role refuses UNJUDGED in its own set,
        // before any evidence read.
        let verdict = judged(&crate::http::FakeHttpClient::new().with(
            request_url,
            &request(
                "<action type=\"add_role\"><target project=\"devel:foo\" package=\"foo\" />\
                <person name=\"alice\" role=\"wizard\" /></action>",
            ),
        ));
        assert_eq!(verdict.gate, "add-role");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        assert!(verdict.detail.contains("wizard"), "{}", verdict.detail);
        // Set-bugowner to a group with members passes at
        // project level; an empty group fails.
        let set_bugowner = request(
            "<action type=\"set_bugowner\"><target project=\"devel:foo\" />\
            <group name=\"team\" /></action>",
        );
        let project_meta = "https://api.opensuse.org/source/devel:foo/_meta";
        let group = "https://api.opensuse.org/group/team";
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &set_bugowner)
                .with(
                    project_meta,
                    "<project name=\"devel:foo\"><title>Foo</title></project>",
                )
                .with(
                    group,
                    "<group><title>team</title><person userid=\"carol\" /></group>",
                ),
        );
        assert_eq!(verdict.gate, "set-bugowner");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &set_bugowner)
                .with(
                    project_meta,
                    "<project name=\"devel:foo\"><title>Foo</title></project>",
                )
                .with(group, "<group><title>team</title></group>"),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("no members"), "{}", verdict.detail);
        // Change-devel passes when source and target exist
        // and the source is not the current devel; the
        // current devel fails; a missing source fails.
        let change_devel = request(
            "<action type=\"change_devel\"><source project=\"devel:bar\" package=\"bar\" />\
            <target project=\"openSUSE:Factory\" package=\"foo\" /></action>",
        );
        let source_meta = "https://api.opensuse.org/source/devel:bar/bar/_meta";
        let target_meta = "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta";
        let devel_base = |current: &str| {
            crate::http::FakeHttpClient::new()
                .with(request_url, &change_devel)
                .with(
                    source_meta,
                    "<package name=\"bar\" project=\"devel:bar\"><title>Bar</title></package>",
                )
                .with(
                    target_meta,
                    &format!(
                        "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo</title>\
                        <devel project=\"{current}\" package=\"foo\" /></package>"
                    ),
                )
        };
        let verdict = judged(&devel_base("devel:foo"));
        assert_eq!(verdict.gate, "change-devel");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        assert!(
            verdict.detail.contains("devel:foo/foo"),
            "{}",
            verdict.detail
        );
        // The source named as the current devel package
        // (same project and package) fails.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &change_devel)
                .with(
                    source_meta,
                    "<package name=\"bar\" project=\"devel:bar\"><title>Bar</title></package>",
                )
                .with(
                    target_meta,
                    "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo</title>\
                    <devel project=\"devel:bar\" package=\"bar\" /></package>",
                ),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("already the devel"),
            "{}",
            verdict.detail
        );
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &change_devel)
                .with_status(source_meta, 404, ""),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("does not exist"),
            "{}",
            verdict.detail
        );
        // The target as its own devel fails before any
        // evidence read.
        let verdict = judged(&crate::http::FakeHttpClient::new().with(
            request_url,
            &request(
                "<action type=\"change_devel\"><source project=\"openSUSE:Factory\" package=\"foo\" />\
                <target project=\"openSUSE:Factory\" package=\"foo\" /></action>",
            ),
        ));
        assert_eq!(verdict.gate, "change-devel");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("its own devel"),
            "{}",
            verdict.detail
        );
        // A home source as the new devel fails, like the
        // updatelink sibling, before any evidence read.
        let verdict = judged(&crate::http::FakeHttpClient::new().with(
            request_url,
            &request(
                "<action type=\"change_devel\"><source project=\"home:alice:branches:devel:foo\" package=\"foo\" />\
                <target project=\"openSUSE:Factory\" package=\"foo\" /></action>",
            ),
        ));
        assert_eq!(verdict.gate, "change-devel");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("home"), "{}", verdict.detail);
        // A target meta answering another package judges
        // UNJUDGED, never existence of the named target.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &add_role)
                .with(
                    package_meta,
                    "<package name=\"other\" project=\"devel:foo\"><title>Other</title></package>",
                ),
        );
        assert_eq!(verdict.gate, "add-role");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        assert!(
            verdict.detail.contains("answered devel:foo/other"),
            "{}",
            verdict.detail
        );
        // A group already holding the role fails without a
        // group read.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &set_bugowner)
                .with(
                    project_meta,
                    "<project name=\"devel:foo\"><title>Foo</title>\
                    <group groupid=\"team\" role=\"bugowner\" /></project>",
                ),
        );
        assert_eq!(verdict.gate, "set-bugowner");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("already holds"),
            "{}",
            verdict.detail
        );
        let _ = crate::error::take_auth_rejection();
    }
    #[test]
    fn accept_gates_delete_project_and_repository_judge_from_reads() {
        use crate::releaser::ReleaserForge as _;
        let _ = crate::error::take_auth_rejection();
        let request_url = "https://api.opensuse.org/request/123?withhistory=1";
        let request = |action: &str| {
            format!(
                "<request id=\"123\" creator=\"alice\">{action}\
                <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>"
            )
        };
        let judged = |http: &crate::http::FakeHttpClient| {
            let client = crate::test_support::test_obs_client(http);
            let verdicts = client.accept_gates("123");
            assert_eq!(verdicts.len(), 1, "{verdicts:?}");
            verdicts.into_iter().next().unwrap()
        };
        let meta_url = "https://api.opensuse.org/source/devel:foo/_meta";
        let meta = "<project name=\"devel:foo\"><repository name=\"standard\">\
            <arch>x86_64</arch></repository></project>";
        let list_url = "https://api.opensuse.org/source/devel:foo";
        let devel_search = |package: &str| {
            format!(
                "https://api.opensuse.org/search/package?match=\
                 devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                 devel%2F%40package%3D%27{package}%27"
            )
        };
        let index_url =
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages";
        let delete_project =
            request("<action type=\"delete\"><target project=\"devel:foo\" /></action>");
        let base = || {
            crate::http::FakeHttpClient::new()
                .with(request_url, &delete_project)
                .with(meta_url, meta)
                .with(
                    list_url,
                    "<directory><entry name=\"foo\"/><entry name=\"bar\"/></directory>",
                )
                .with(index_url, "other devel:other\n")
        };
        // No package is devel for a package outside the
        // project: pass, naming the package count.
        let verdict = judged(
            &base()
                .with(
                    &devel_search("foo"),
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    &devel_search("bar"),
                    "<collection matches=\"0\"></collection>",
                ),
        );
        assert_eq!(verdict.gate, "delete-project");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        assert!(
            verdict.detail.contains("2 package(s)"),
            "{}",
            verdict.detail
        );
        // Multibuild flavors fold into their base package:
        // a flavor beside its base charges the budget once,
        // a base present only as a flavor still judges, and
        // no devel search runs for a flavor name (the fake
        // answers no flavor search, so one would judge
        // UNJUDGED instead of passing).
        let verdict = judged(
            &base()
                .with(
                    list_url,
                    "<directory><entry name=\"foo\"/><entry name=\"foo:flavor\"/>\
                     <entry name=\"bar:onlyflavor\"/></directory>",
                )
                .with(
                    &devel_search("foo"),
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    &devel_search("bar"),
                    "<collection matches=\"0\"></collection>",
                ),
        );
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        assert!(
            verdict.detail.contains("2 package(s)"),
            "{}",
            verdict.detail
        );
        // A package recording an outside devel link fails,
        // naming the outside package.
        let verdict = judged(
            &base()
                .with(
                    &devel_search("foo"),
                    "<collection matches=\"1\">\
                     <package project=\"openSUSE:Factory\" name=\"foo\"/></collection>",
                )
                .with(
                    &devel_search("bar"),
                    "<collection matches=\"0\"></collection>",
                ),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(
            verdict.detail.contains("openSUSE:Factory/foo"),
            "{}",
            verdict.detail
        );
        // An unread package list judges UNJUDGED.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &delete_project)
                .with(meta_url, meta),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        // Repository delete: named in meta with no dependent
        // repository passes; a path-dependent repository
        // fails; an absent repository fails.
        let delete_repository = request(
            "<action type=\"delete\"><target project=\"devel:foo\" \
             repository=\"standard\" /></action>",
        );
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &delete_repository)
                .with(meta_url, meta),
        );
        assert_eq!(verdict.gate, "delete-repository");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        let dependent_meta = "<project name=\"devel:foo\">\
            <repository name=\"standard\"><arch>x86_64</arch></repository>\
            <repository name=\"images\">\
            <path project=\"devel:foo\" repository=\"standard\"/>\
            <arch>x86_64</arch></repository></project>";
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &delete_repository)
                .with(meta_url, dependent_meta),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("images"), "{}", verdict.detail);
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(
                    request_url,
                    &request(
                        "<action type=\"delete\"><target project=\"devel:foo\" \
                         repository=\"absent\" /></action>",
                    ),
                )
                .with(meta_url, meta),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("absent"), "{}", verdict.detail);
        // Aggregated repository deletes judge the
        // deletion set together: a sibling-deleted
        // repository path-depending on the other deleted
        // repository is no dependent.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(
                    request_url,
                    &request(
                        "<action type=\"delete\"><target project=\"devel:foo\" \
                         repository=\"standard\" /></action>\
                         <action type=\"delete\"><target project=\"devel:foo\" \
                         repository=\"images\" /></action>",
                    ),
                )
                .with(meta_url, dependent_meta),
        );
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // Aggregated project deletes judge the deletion
        // set together: a package in a sibling-deleted
        // project recording a deleted project's package
        // as devel is no outside dependent.
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(
                    request_url,
                    &request(
                        "<action type=\"delete\"><target project=\"devel:foo\" /></action>\
                         <action type=\"delete\"><target project=\"devel:bar\" /></action>",
                    ),
                )
                .with(meta_url, meta)
                .with(
                    "https://api.opensuse.org/source/devel:bar/_meta",
                    "<project name=\"devel:bar\"><repository name=\"standard\">\
                     <arch>x86_64</arch></repository></project>",
                )
                .with(list_url, "<directory><entry name=\"foo\"/></directory>")
                .with(
                    "https://api.opensuse.org/source/devel:bar",
                    "<directory><entry name=\"bar\"/></directory>",
                )
                .with(
                    &devel_search("foo"),
                    "<collection matches=\"1\">\
                     <package project=\"devel:bar\" name=\"bar\"/></collection>",
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Abar%27%20and%20\
                     devel%2F%40package%3D%27bar%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(index_url, "other devel:other\n"),
        );
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // Aggregated project deletes judge a bounded
        // total package count across the group, not the
        // per-action bound times the action count.
        let mut http = crate::http::FakeHttpClient::new()
            .with(
                request_url,
                &request(
                    "<action type=\"delete\"><target project=\"devel:foo\" /></action>\
                     <action type=\"delete\"><target project=\"devel:bar\" /></action>",
                ),
            )
            .with(index_url, "other devel:other\n");
        for project in ["devel:foo", "devel:bar"] {
            http = http.with(
                &format!("https://api.opensuse.org/source/{project}/_meta"),
                &format!(
                    "<project name=\"{project}\"><repository name=\"standard\">\
                     <arch>x86_64</arch></repository></project>"
                ),
            );
            let entries: String = (0..60)
                .map(|index| format!("<entry name=\"pkg{index}\"/>"))
                .collect();
            http = http.with(
                &format!("https://api.opensuse.org/source/{project}"),
                &format!("<directory>{entries}</directory>"),
            );
            for index in 0..60 {
                http = http.with(
                    &format!(
                        "https://api.opensuse.org/search/package?match=\
                         devel%2F%40project%3D%27{}%27%20and%20\
                         devel%2F%40package%3D%27pkg{index}%27",
                        project.replace(':', "%3A")
                    ),
                    "<collection matches=\"0\"></collection>",
                );
            }
        }
        let verdict = judged(&http);
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Unjudged,
            "{}",
            verdict.detail
        );
        assert!(verdict.detail.contains("100"), "{}", verdict.detail);
        // The aggregated count leads the detail, so the
        // bounded audit truncation cannot lose it behind
        // the joined leg reasons.
        assert!(
            verdict
                .detail
                .starts_with("2 delete-project actions judged: "),
            "{}",
            verdict.detail
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn accept_gates_maintenance_and_release_judge_from_reads() {
        use crate::releaser::ReleaserForge as _;
        let _ = crate::error::take_auth_rejection();
        let request_url = "https://api.opensuse.org/request/123?withhistory=1";
        let request = |action: &str| {
            format!(
                "<request id=\"123\" creator=\"alice\">{action}\
                <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>"
            )
        };
        let judged = |http: &crate::http::FakeHttpClient| {
            let client = crate::test_support::test_obs_client(http);
            let verdicts = client.accept_gates("123");
            assert_eq!(verdicts.len(), 1, "{verdicts:?}");
            verdicts.into_iter().next().unwrap()
        };
        let rev = "a".repeat(32);
        let listing = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{rev}\">\
             <entry name=\"foo.spec\" md5=\"{}\" size=\"100\" mtime=\"1700000000\"/>\
             </directory>",
            "b".repeat(32)
        );
        let spec = |version: &str| {
            format!(
                "Name: foo\nVersion: {version}\nRelease: 1\nSummary: Foo\n\
                 License: MIT\n\n%description\nFoo.\n"
            )
        };
        let maintenance_meta = "<project name=\"openSUSE:Maintenance\" kind=\"maintenance\">\
            <repository name=\"openSUSE_Leap_16.0_Update\">\
            <arch>x86_64</arch></repository></project>";
        // Maintenance incident: pinned source into a
        // maintenance project passes; a non-maintenance
        // target kind fails.
        let incident = request(&format!(
            "<action type=\"maintenance_incident\">\
             <source project=\"home:alice:branches:devel:foo\" package=\"foo\" rev=\"{rev}\" />\
             <target project=\"openSUSE:Maintenance\" package=\"foo\" \
             repository=\"openSUSE_Leap_16.0_Update\" /></action>"
        ));
        let incident_base = || {
            crate::http::FakeHttpClient::new()
                .with(request_url, &incident)
                .with(
                    "https://api.opensuse.org/source/home:alice:branches:devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"home:alice:branches:devel:foo\">\
                     <title>Foo</title></package>",
                )
                .with(
                    "https://api.opensuse.org/source/home:alice:branches:devel:foo/foo",
                    &listing,
                )
        };
        let verdict = judged(&incident_base().with(
            "https://api.opensuse.org/source/openSUSE:Maintenance/_meta",
            maintenance_meta,
        ));
        assert_eq!(verdict.gate, "maintenance-incident");
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Pass);
        let verdict = judged(&incident_base().with(
            "https://api.opensuse.org/source/openSUSE:Maintenance/_meta",
            "<project name=\"openSUSE:Maintenance\">\
             <repository name=\"openSUSE_Leap_16.0_Update\">\
             <arch>x86_64</arch></repository></project>",
        ));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        assert!(verdict.detail.contains("no kind"), "{}", verdict.detail);
        // Maintenance release: succeeded build and a newer
        // spec than the release project passes; a failed
        // build fails; no named repository judges UNJUDGED.
        let release = |repository: &str| {
            request(&format!(
                "<action type=\"maintenance_release\">\
                 <source project=\"openSUSE:Maintenance:1234\" package=\"foo\" rev=\"{rev}\" />\
                 <target project=\"openSUSE:Maintenance\" package=\"foo\"{repository} \
                 releaseproject=\"openSUSE:Leap:16.0:Update\" /></action>"
            ))
        };
        let release_base = |action: &str| {
            crate::http::FakeHttpClient::new()
                .with(request_url, action)
                .with(
                    "https://api.opensuse.org/source/openSUSE:Maintenance:1234/foo/_meta",
                    "<package name=\"foo\" project=\"openSUSE:Maintenance:1234\">\
                     <title>Foo</title></package>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Maintenance:1234/foo",
                    &listing,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Maintenance/_meta",
                    maintenance_meta,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/_meta",
                    "<project name=\"openSUSE:Leap:16.0:Update\">\
                     <repository name=\"standard\"><arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Maintenance:1234/_meta",
                    "<project name=\"openSUSE:Maintenance:1234\" kind=\"maintenance_incident\">\
                     <repository name=\"openSUSE_Leap_16.0_Update\">\
                     <arch>x86_64</arch></repository></project>",
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/source/openSUSE:Maintenance:1234/foo?rev={rev}"
                    ),
                    &listing,
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/source/openSUSE:Maintenance:1234/foo/foo.spec?rev={rev}"
                    ),
                    &spec("1.1"),
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo",
                    &listing,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo/foo.spec",
                    &spec("1.0"),
                )
        };
        let results_url = "https://api.opensuse.org/build/openSUSE:Maintenance:1234/_result?package=foo&multibuild=1";
        let result_matrix = |code: &str| {
            format!(
                "<resultlist state=\"abc\"><result project=\"openSUSE:Maintenance:1234\" \
                 repository=\"openSUSE_Leap_16.0_Update\" arch=\"x86_64\" \
                 code=\"published\" state=\"published\">\
                 <status package=\"foo\" code=\"{code}\"/></result></resultlist>"
            )
        };
        let verdict = judged(
            &release_base(&release(" repository=\"openSUSE_Leap_16.0_Update\""))
                .with(results_url, &result_matrix("succeeded")),
        );
        assert_eq!(verdict.gate, "maintenance-release");
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        assert!(
            verdict.detail.contains("openSUSE:Leap:16.0:Update/foo"),
            "{}",
            verdict.detail
        );
        let verdict = judged(
            &release_base(&release(" repository=\"openSUSE_Leap_16.0_Update\""))
                .with(results_url, &result_matrix("failed")),
        );
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Fail);
        assert!(verdict.detail.contains("failed"), "{}", verdict.detail);
        let verdict = judged(&release_base(&release("")));
        assert_eq!(verdict.verdict, crate::releaser::GateVerdictKind::Unjudged);
        assert!(
            verdict.detail.contains("no target repository"),
            "{}",
            verdict.detail
        );
        // Plain release into a target repository judges the
        // same build and downgrade legs.
        let plain = request(&format!(
            "<action type=\"release\">\
             <source project=\"devel:foo\" package=\"foo\" rev=\"{rev}\" />\
             <target project=\"openSUSE:Leap:16.0:Update\" package=\"foo\" \
             repository=\"standard\" /></action>"
        ));
        let verdict = judged(
            &crate::http::FakeHttpClient::new()
                .with(request_url, &plain)
                .with(
                    "https://api.opensuse.org/source/devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package>",
                )
                .with("https://api.opensuse.org/source/devel:foo/foo", &listing)
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/_meta",
                    "<project name=\"openSUSE:Leap:16.0:Update\">\
                     <repository name=\"standard\"><arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/_meta",
                    "<project name=\"devel:foo\"><repository name=\"standard\">\
                     <arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/_result?package=foo&multibuild=1",
                    "<resultlist state=\"abc\"><result project=\"devel:foo\" \
                     repository=\"standard\" arch=\"x86_64\" code=\"published\" \
                     state=\"published\"><status package=\"foo\" code=\"succeeded\"/>\
                     </result></resultlist>",
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/foo?rev={rev}"),
                    &listing,
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/foo/foo.spec?rev={rev}"),
                    &spec("1.1"),
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo",
                    &listing,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo/foo.spec",
                    &spec("1.0"),
                ),
        );
        assert_eq!(verdict.gate, "release");
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // The target repository names a repository of
        // the target project, not of the source: a plain
        // release into `update` judges the source cell
        // derived from the source meta (its one judged
        // repository `standard`), never requiring the
        // destination name in the source meta.
        let renamed = |source_meta: &str, results: &str| {
            crate::http::FakeHttpClient::new()
                .with(
                    request_url,
                    &request(&format!(
                        "<action type=\"release\">\
                         <source project=\"devel:foo\" package=\"foo\" rev=\"{rev}\" />\
                         <target project=\"openSUSE:Leap:16.0:Update\" package=\"foo\" \
                         repository=\"update\" /></action>"
                    )),
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package>",
                )
                .with("https://api.opensuse.org/source/devel:foo/foo", &listing)
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/_meta",
                    "<project name=\"openSUSE:Leap:16.0:Update\">\
                     <repository name=\"update\"><arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/_meta",
                    source_meta,
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/_result?package=foo&multibuild=1",
                    results,
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/foo?rev={rev}"),
                    &listing,
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/foo/foo.spec?rev={rev}"),
                    &spec("1.1"),
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo",
                    &listing,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo/foo.spec",
                    &spec("1.0"),
                )
        };
        let verdict = judged(&renamed(
            "<project name=\"devel:foo\"><repository name=\"standard\">\
             <arch>x86_64</arch></repository></project>",
            "<resultlist state=\"abc\"><result project=\"devel:foo\" \
             repository=\"standard\" arch=\"x86_64\" code=\"published\" \
             state=\"published\"><status package=\"foo\" code=\"succeeded\"/>\
             </result></resultlist>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // Several judged source repositories with no
        // release target naming the destination leave the
        // releasing cell ambiguous: UNJUDGED, never a
        // guessed cell.
        let verdict = judged(&renamed(
            "<project name=\"devel:foo\">\
             <repository name=\"standard\"><arch>x86_64</arch></repository>\
             <repository name=\"images\"><arch>x86_64</arch></repository></project>",
            "<resultlist state=\"abc\"><result project=\"devel:foo\" \
             repository=\"standard\" arch=\"x86_64\" code=\"published\" \
             state=\"published\"><status package=\"foo\" code=\"succeeded\"/>\
             </result></resultlist>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Unjudged,
            "{}",
            verdict.detail
        );
        assert!(verdict.detail.contains("ambiguous"), "{}", verdict.detail);
        // Spellings of one repository identity are one
        // releasing candidate, read under the exact
        // `standard` spelling: `Standard` beside `standard`
        // does not make the cell ambiguous, and the failed
        // case-variant cell does not judge.
        let verdict = judged(&renamed(
            "<project name=\"devel:foo\">\
             <repository name=\"Standard\"><arch>x86_64</arch></repository>\
             <repository name=\"standard\"><arch>x86_64</arch></repository></project>",
            "<resultlist state=\"abc\">\
             <result project=\"devel:foo\" repository=\"Standard\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"failed\"/></result>\
             <result project=\"devel:foo\" repository=\"standard\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"succeeded\"/></result></resultlist>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // A release target carried by a case-variant
        // spelling establishes its identity group among
        // several, still read under the exact `standard`
        // spelling.
        let verdict = judged(&renamed(
            "<project name=\"devel:foo\">\
             <repository name=\"Standard\">\
             <releasetarget project=\"openSUSE:Leap:16.0:Update\" repository=\"update\"/>\
             <arch>x86_64</arch></repository>\
             <repository name=\"standard\"><arch>x86_64</arch></repository>\
             <repository name=\"images\"><arch>x86_64</arch></repository></project>",
            "<resultlist state=\"abc\">\
             <result project=\"devel:foo\" repository=\"standard\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"succeeded\"/></result>\
             <result project=\"devel:foo\" repository=\"images\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"failed\"/></result></resultlist>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // A release target naming the destination
        // establishes the releasing cell among several:
        // that cell judges, a failed sibling cell does
        // not.
        let verdict = judged(&renamed(
            "<project name=\"devel:foo\">\
             <repository name=\"standard\"><arch>x86_64</arch></repository>\
             <repository name=\"images\">\
             <releasetarget project=\"openSUSE:Leap:16.0:Update\" repository=\"update\"/>\
             <arch>x86_64</arch></repository></project>",
            "<resultlist state=\"abc\">\
             <result project=\"devel:foo\" repository=\"standard\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"failed\"/></result>\
             <result project=\"devel:foo\" repository=\"images\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"succeeded\"/></result></resultlist>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // A release target into a different repository
        // of the destination does not establish the
        // releasing cell for the named target repository:
        // the repository releasing into `update` judges,
        // the one releasing into `other` does not.
        let verdict = judged(&renamed(
            "<project name=\"devel:foo\">\
             <repository name=\"standard\">\
             <releasetarget project=\"openSUSE:Leap:16.0:Update\" repository=\"other\"/>\
             <arch>x86_64</arch></repository>\
             <repository name=\"images\">\
             <releasetarget project=\"openSUSE:Leap:16.0:Update\" repository=\"update\"/>\
             <arch>x86_64</arch></repository></project>",
            "<resultlist state=\"abc\">\
             <result project=\"devel:foo\" repository=\"standard\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"failed\"/></result>\
             <result project=\"devel:foo\" repository=\"images\" arch=\"x86_64\" \
             code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"succeeded\"/></result></resultlist>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // Aggregated releases carrying cleanup judge the
        // deletion set together: a sibling cleanup source
        // build-requiring and recording as devel the
        // other cleanup source is no dependent, both
        // disappear on accept.
        let cleanup_release = |package: &str| {
            format!(
                "<action type=\"release\">\
                 <source project=\"devel:foo\" package=\"{package}\" rev=\"{rev}\" />\
                 <target project=\"openSUSE:Leap:16.0:Update\" package=\"{package}\" \
                 repository=\"update\" />\
                 <options><sourceupdate>cleanup</sourceupdate></options></action>"
            )
        };
        let mut http = crate::http::FakeHttpClient::new()
            .with(
                request_url,
                &request(&format!(
                    "{}{}",
                    cleanup_release("foo"),
                    cleanup_release("bar")
                )),
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/_meta",
                "<project name=\"openSUSE:Leap:16.0:Update\">\
                 <repository name=\"update\"><arch>x86_64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\"><repository name=\"standard\">\
                 <arch>x86_64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/source/devel:foo",
                "<directory><entry name=\"foo\"/><entry name=\"bar\"/></directory>",
            )
            .with(
                "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
                 _builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            )
            .with(
                "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
                 _builddepinfo?view=revpkgnames&package=bar",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=\
                 devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                 devel%2F%40package%3D%27foo%27",
                "<collection matches=\"1\">\
                 <package project=\"devel:foo\" name=\"bar\"/></collection>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=\
                 devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                 devel%2F%40package%3D%27bar%27",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "other devel:other\n",
            );
        for package in ["foo", "bar"] {
            http = http
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/{package}/_meta"),
                    &format!(
                        "<package name=\"{package}\" project=\"devel:foo\">\
                         <title>{package}</title></package>"
                    ),
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/{package}"),
                    &listing,
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/build/devel:foo/_result?package={package}&multibuild=1"
                    ),
                    &format!(
                        "<resultlist state=\"abc\"><result project=\"devel:foo\" \
                         repository=\"standard\" arch=\"x86_64\" code=\"published\" \
                         state=\"published\"><status package=\"{package}\" \
                         code=\"succeeded\"/></result></resultlist>"
                    ),
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/{package}?rev={rev}"),
                    &listing,
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/source/devel:foo/{package}/foo.spec?rev={rev}"
                    ),
                    &spec("1.1"),
                )
                .with(
                    &format!("https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/{package}"),
                    &listing,
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/{package}/foo.spec"
                    ),
                    &spec("1.0"),
                );
        }
        let verdict = judged(&http);
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        // A plain release naming a release project judges
        // the downgrade against that destination, not the
        // target project: a newer destination spec fails
        // even though the target spec is older. A dirty
        // succeeded build cell is not settled evidence.
        let plain_named = request(&format!(
            "<action type=\"release\">\
             <source project=\"devel:foo\" package=\"foo\" rev=\"{rev}\" />\
             <target project=\"openSUSE:Leap:16.0:Update\" package=\"foo\" \
             repository=\"standard\" releaseproject=\"devel:destination\" /></action>"
        ));
        let plain_http = |destination_version: &str, dirty: &str, flavor: &str| {
            crate::http::FakeHttpClient::new()
                .with(request_url, &plain_named)
                .with(
                    "https://api.opensuse.org/source/devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package>",
                )
                .with("https://api.opensuse.org/source/devel:foo/foo", &listing)
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/_meta",
                    "<project name=\"openSUSE:Leap:16.0:Update\">\
                     <repository name=\"standard\"><arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:destination/_meta",
                    "<project name=\"devel:destination\">\
                     <repository name=\"standard\"><arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/_meta",
                    "<project name=\"devel:foo\"><repository name=\"standard\">\
                     <arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/_result?package=foo&multibuild=1",
                    &format!(
                        "<resultlist state=\"abc\"><result project=\"devel:foo\" \
                         repository=\"standard\" arch=\"x86_64\" code=\"published\" \
                         state=\"published\"{dirty}>\
                         <status package=\"foo\" code=\"succeeded\"/>{flavor}</result></resultlist>"
                    ),
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/foo?rev={rev}"),
                    &listing,
                )
                .with(
                    &format!("https://api.opensuse.org/source/devel:foo/foo/foo.spec?rev={rev}"),
                    &spec("1.1"),
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo",
                    &listing,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0:Update/foo/foo.spec",
                    &spec("1.0"),
                )
                .with(
                    "https://api.opensuse.org/source/devel:destination/foo",
                    &listing,
                )
                .with(
                    "https://api.opensuse.org/source/devel:destination/foo/foo.spec",
                    &spec(destination_version),
                )
        };
        let verdict = judged(&plain_http("1.2", "", ""));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Fail,
            "{}",
            verdict.detail
        );
        let verdict = judged(&plain_http("1.0", " dirty=\"true\"", ""));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Unjudged,
            "{}",
            verdict.detail
        );
        assert!(verdict.detail.contains("dirty"), "{}", verdict.detail);
        let verdict = judged(&plain_http("1.0", "", ""));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        assert!(
            verdict.detail.contains("devel:destination/foo"),
            "{}",
            verdict.detail
        );
        // Multibuild flavor statuses judge with the main
        // package: a settled failed flavor fails beside a
        // settled succeeded main package, an unsettled
        // flavor judges UNJUDGED, and a settled succeeded
        // flavor passes.
        let verdict = judged(&plain_http(
            "1.0",
            "",
            "<status package=\"foo:flavor\" code=\"failed\"/>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Fail,
            "{}",
            verdict.detail
        );
        assert!(verdict.detail.contains("foo:flavor"), "{}", verdict.detail);
        let verdict = judged(&plain_http(
            "1.0",
            "",
            "<status package=\"foo:flavor\" code=\"building\"/>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Unjudged,
            "{}",
            verdict.detail
        );
        assert!(verdict.detail.contains("foo:flavor"), "{}", verdict.detail);
        let verdict = judged(&plain_http(
            "1.0",
            "",
            "<status package=\"foo:flavor\" code=\"succeeded\"/>",
        ));
        assert_eq!(
            verdict.verdict,
            crate::releaser::GateVerdictKind::Pass,
            "{}",
            verdict.detail
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn accept_effects_and_aggregated_actions_judge_from_reads() {
        use crate::gates::CheckOutcome;
        use crate::releaser::ReleaserForge as _;
        let _ = crate::error::take_auth_rejection();
        let request_url = "https://api.opensuse.org/request/123?withhistory=1";
        let request = |action: &str| {
            format!(
                "<request id=\"123\" creator=\"alice\">{action}\
                <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>"
            )
        };
        // Updatelink moves the devel link from the recorded
        // devel; a home-branch source fails; cleanup with a
        // dependent fails; makeoriginolder judges UNJUDGED;
        // cleanup plus updatelink conflicts.
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/devel:bar/bar/_meta",
                "<package name=\"bar\" project=\"devel:bar\"><title>Bar</title></package>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>Foo</title>\
                 <devel project=\"devel:foo\" package=\"foo\" /></package>",
            );
        let client = crate::test_support::test_obs_client(&http);
        let (outcome, detail) = accept_effects_outcome(
            &client,
            AcceptEffects {
                updatelink: true,
                ..AcceptEffects::default()
            },
            "devel:bar",
            "bar",
            "openSUSE:Factory",
            "foo",
        );
        assert_eq!(outcome, CheckOutcome::Pass);
        assert!(
            detail.unwrap().contains("devel:foo/foo to devel:bar/bar"),
            "updatelink detail"
        );
        let (outcome, _) = accept_effects_outcome(
            &client,
            AcceptEffects {
                updatelink: true,
                ..AcceptEffects::default()
            },
            "home:alice:branches:devel:foo",
            "foo",
            "openSUSE:Factory",
            "foo",
        );
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        let (outcome, _) = accept_effects_outcome(
            &client,
            AcceptEffects {
                makeoriginolder: true,
                ..AcceptEffects::default()
            },
            "devel:bar",
            "bar",
            "openSUSE:Factory",
            "foo",
        );
        assert!(
            matches!(outcome, CheckOutcome::Unknown { .. }),
            "{outcome:?}"
        );
        let (outcome, _) = accept_effects_outcome(
            &client,
            AcceptEffects {
                updatelink: true,
                cleanup: true,
                ..AcceptEffects::default()
            },
            "devel:bar",
            "bar",
            "openSUSE:Factory",
            "foo",
        );
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        // Cleanup of a devel source with a dependent in
        // its own project fails through the shared rdeps
        // judge; clear cells plus no devel record passes
        // naming the deletion.
        let cleanup_http = |cell: &str| {
            crate::http::FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/devel:foo/_meta",
                    "<project name=\"devel:foo\"><repository name=\"standard\">\
                     <arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
                     _builddepinfo?view=revpkgnames&package=foo",
                    cell,
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                     devel%2F%40package%3D%27foo%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                    "other devel:other\n",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo",
                    "<directory><entry name=\"foo\"/><entry name=\"bar\"/></directory>",
                )
        };
        let http = cleanup_http(
            "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
        );
        let client = crate::test_support::test_obs_client(&http);
        let (outcome, _) = accept_effects_outcome(
            &client,
            AcceptEffects {
                cleanup: true,
                ..AcceptEffects::default()
            },
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "foo",
        );
        assert!(matches!(outcome, CheckOutcome::Fail { .. }), "{outcome:?}");
        let http = cleanup_http("<builddepinfo/>");
        let client = crate::test_support::test_obs_client(&http);
        let (outcome, detail) = accept_effects_outcome(
            &client,
            AcceptEffects {
                cleanup: true,
                ..AcceptEffects::default()
            },
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "foo",
        );
        assert_eq!(outcome, CheckOutcome::Pass);
        assert!(
            detail.unwrap().contains("cleanup deletes devel:foo/foo"),
            "cleanup detail"
        );
        // A source present only as multibuild flavors is
        // still the project's one base package: the
        // cleanup names it and its project goes with it.
        let http = cleanup_http("<builddepinfo/>").with(
            "https://api.opensuse.org/source/devel:foo",
            "<directory><entry name=\"foo:flavor\"/><entry name=\"foo:other\"/></directory>",
        );
        let client = crate::test_support::test_obs_client(&http);
        let (outcome, detail) = accept_effects_outcome(
            &client,
            AcceptEffects {
                cleanup: true,
                ..AcceptEffects::default()
            },
            "devel:foo",
            "foo",
            "openSUSE:Factory",
            "foo",
        );
        assert_eq!(outcome, CheckOutcome::Pass);
        assert!(
            detail
                .unwrap()
                .contains("cleanup deletes devel:foo/foo and its project devel:foo"),
            "cleanup flavor detail"
        );
        // A submit carrying updatelink states the effects
        // set even when an early leg refuses: the audit
        // shape names the effects, never a plain submit.
        let http = crate::http::FakeHttpClient::new().with(
            request_url,
            &request(
                "<action type=\"submit\">\
                 <source project=\"devel:foo\" package=\"foo\" />\
                 <target project=\"openSUSE:Factory\" package=\"foo\" />\
                 <options><updatelink>1</updatelink></options></action>",
            ),
        );
        let client = crate::test_support::test_obs_client(&http);
        let verdicts = client.accept_gates("123");
        assert_eq!(verdicts.len(), 5, "{verdicts:?}");
        assert_eq!(verdicts[4].gate, "accept-effects");
        assert_eq!(
            verdicts[4].verdict,
            crate::releaser::GateVerdictKind::Unjudged
        );
        // A submit cleaning up a home source that is not
        // a home branch states the effects set even when
        // an early leg refuses.
        let http = crate::http::FakeHttpClient::new().with(
            request_url,
            &request(
                "<action type=\"submit\">\
                 <source project=\"home:alice\" package=\"foo\" />\
                 <target project=\"openSUSE:Factory\" package=\"foo\" />\
                 <options><sourceupdate>cleanup</sourceupdate></options></action>",
            ),
        );
        let client = crate::test_support::test_obs_client(&http);
        let verdicts = client.accept_gates("123");
        assert_eq!(verdicts.len(), 5, "{verdicts:?}");
        assert_eq!(verdicts[4].gate, "accept-effects");
        // Several deletes aggregate in the one gate: clear
        // cells pass naming the count, a dependent in one
        // action fails the aggregated verdict.
        let deletes = request(
            "<action type=\"delete\"><target project=\"devel:foo\" package=\"foo\" /></action>\
             <action type=\"delete\"><target project=\"devel:foo\" package=\"bar\" /></action>",
        );
        let delete_http = |bar_cell: &str| {
            crate::http::FakeHttpClient::new()
                .with(request_url, &deletes)
                .with(
                    "https://api.opensuse.org/source/devel:foo/_meta",
                    "<project name=\"devel:foo\"><repository name=\"standard\">\
                     <arch>x86_64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/foo/_meta",
                    "<package name=\"foo\" project=\"devel:foo\"><title>Foo</title></package>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:foo/bar/_meta",
                    "<package name=\"bar\" project=\"devel:foo\"><title>Bar</title></package>",
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                     devel%2F%40package%3D%27foo%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://api.opensuse.org/search/package?match=\
                     devel%2F%40project%3D%27devel%3Afoo%27%20and%20\
                     devel%2F%40package%3D%27bar%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                    "other devel:other\n",
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
                     _builddepinfo?view=revpkgnames&package=foo",
                    "<builddepinfo/>",
                )
                .with(
                    "https://api.opensuse.org/build/devel:foo/standard/x86_64/\
                     _builddepinfo?view=revpkgnames&package=bar",
                    bar_cell,
                )
        };
        let http = delete_http("<builddepinfo/>");
        let client = crate::test_support::test_obs_client(&http);
        let verdicts = client.accept_gates("123");
        assert_eq!(verdicts.len(), 1, "{verdicts:?}");
        assert_eq!(verdicts[0].gate, "delete-rdeps");
        assert_eq!(verdicts[0].verdict, crate::releaser::GateVerdictKind::Pass);
        assert!(
            verdicts[0].detail.contains("2 delete actions judged"),
            "{}",
            verdicts[0].detail
        );
        let http = delete_http(
            "<builddepinfo><package name=\"baz\"><pkgdep>bar</pkgdep></package></builddepinfo>",
        );
        let client = crate::test_support::test_obs_client(&http);
        let verdicts = client.accept_gates("123");
        assert_eq!(verdicts[0].verdict, crate::releaser::GateVerdictKind::Fail);
        // The aggregated count leads the detail, so the
        // bounded audit truncation cannot lose it behind
        // the joined leg reasons.
        assert!(
            verdicts[0].detail.starts_with("2 delete actions judged: "),
            "{}",
            verdicts[0].detail
        );
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn landing_repository_derivation_shapes() {
        let meta = |repositories: &[(&str, &[&str])]| geectl::obs::ProjectMeta {
            name: "devel:foo".to_string(),
            kind: None,
            title: None,
            description: None,
            url: None,
            scmsync: None,
            devel: None,
            persons: Vec::new(),
            groups: Vec::new(),
            repositories: repositories
                .iter()
                .map(|(name, arches)| geectl::obs::Repository {
                    name: (*name).to_string(),
                    arch: arches.iter().map(|arch| (*arch).to_string()).collect(),
                    paths: Vec::new(),
                    rebuild: None,
                    block: None,
                    linkedbuild: None,
                    downloads: Vec::new(),
                    release_targets: Vec::new(),
                    hostsystem: Vec::new(),
                })
                .collect(),
            maintenance: Vec::new(),
        };
        // Exactly one judged-arch repository is the landing
        // repository; unjudged-arch repositories do not
        // make it ambiguous.
        assert_eq!(
            landing_repository(
                "devel:foo",
                &meta(&[
                    ("openSUSE_Tumbleweed", &["x86_64"]),
                    ("images", &["ppc64le"]),
                ])
            )
            .unwrap(),
            "openSUSE_Tumbleweed"
        );
        // Among several, the single standard is.
        assert_eq!(
            landing_repository(
                "devel:foo",
                &meta(&[("standard", &["x86_64"]), ("dod", &["x86_64"])])
            )
            .unwrap(),
            "standard"
        );
        // A lone case variant of `standard` among several
        // is the single standard, returned under its actual
        // spelling: grouping folds case, so selection must
        // too.
        assert_eq!(
            landing_repository(
                "devel:foo",
                &meta(&[("Standard", &["x86_64"]), ("dod", &["x86_64"])])
            )
            .unwrap(),
            "Standard"
        );
        // Grouped with another spelling of its identity, the
        // case variant is still the group's standard read
        // name when no exact `standard` is carried.
        let mut factory_meta = meta(&[
            ("openSUSE_Tumbleweed", &["x86_64"]),
            ("Standard", &["x86_64"]),
            ("dod", &["x86_64"]),
        ]);
        factory_meta.name = "openSUSE:Factory".to_string();
        assert_eq!(
            landing_repository("openSUSE:Factory", &factory_meta).unwrap(),
            "Standard"
        );
        // Several with no standard, and none judged, refuse.
        let ambiguous = landing_repository(
            "devel:foo",
            &meta(&[("openSUSE_Tumbleweed", &["x86_64"]), ("16.0", &["aarch64"])]),
        )
        .unwrap_err();
        assert!(ambiguous.contains("ambiguous"), "{ambiguous}");
        assert!(ambiguous.contains("16.0"), "{ambiguous}");
        let none = landing_repository("devel:foo", &meta(&[("images", &["s390x"])])).unwrap_err();
        assert!(none.contains("no repository"), "{none}");
        // Spellings of one identity are one candidate, read
        // under the first spelling; two spellings of
        // `standard` read under the exact spelling.
        assert_eq!(
            landing_repository(
                "devel:foo",
                &meta(&[
                    ("openSUSE_Tumbleweed", &["x86_64"]),
                    ("openSUSE_Factory", &["x86_64"]),
                ])
            )
            .unwrap(),
            "openSUSE_Tumbleweed"
        );
        assert_eq!(
            landing_repository(
                "devel:foo",
                &meta(&[("Standard", &["x86_64"]), ("standard", &["x86_64"])])
            )
            .unwrap(),
            "standard"
        );
        // A download-only repository (downloads, no rebuild
        // paths) is no candidate: beside `standard` it does
        // not make the derivation ambiguous, and alone it
        // leaves no repository. Downloads beside rebuild
        // paths still build here and stay a candidate.
        let download = || geectl::obs::RepositoryDownload {
            arch: Some("x86_64".to_string()),
            url: "https://example.com/repo".to_string(),
            repotype: Some("rpmmd".to_string()),
            archfilter: None,
            pubkey: None,
            master: None,
        };
        let mut beside = meta(&[("standard", &["x86_64"]), ("dod", &["x86_64"])]);
        beside.repositories[1].downloads.push(download());
        assert_eq!(
            landing_repository("devel:foo", &beside).unwrap(),
            "standard"
        );
        // Beside a non-standard candidate the exclusion is
        // what keeps the derivation unambiguous, and a
        // grouped `standard` still wins among identities.
        let mut beside_tumbleweed =
            meta(&[("openSUSE_Tumbleweed", &["x86_64"]), ("dod", &["x86_64"])]);
        beside_tumbleweed.repositories[1].downloads.push(download());
        assert_eq!(
            landing_repository("devel:foo", &beside_tumbleweed).unwrap(),
            "openSUSE_Tumbleweed"
        );
        assert_eq!(
            landing_repository(
                "devel:foo",
                &meta(&[
                    ("Standard", &["x86_64"]),
                    ("standard", &["x86_64"]),
                    ("dod", &["x86_64"]),
                ])
            )
            .unwrap(),
            "standard"
        );
        let mut alone = meta(&[("dod", &["x86_64"])]);
        alone.repositories[0].downloads.push(download());
        let none = landing_repository("devel:foo", &alone).unwrap_err();
        assert!(none.contains("no repository"), "{none}");
        let mut building = meta(&[("dod", &["x86_64"])]);
        building.repositories[0].downloads.push(download());
        building.repositories[0]
            .paths
            .push(("openSUSE:Factory".to_string(), "standard".to_string()));
        assert_eq!(landing_repository("devel:foo", &building).unwrap(), "dod");
        // A meta answering another project refuses.
        let mut wrong = meta(&[("standard", &["x86_64"])]);
        wrong.name = "devel:bar".to_string();
        assert!(
            landing_repository("devel:foo", &wrong)
                .unwrap_err()
                .contains("answered devel:bar")
        );
    }

    /// A minimal RPM header fixture: identity, provides and
    /// one owned file, the shape the merged-repo read
    /// verifies co-owner identity from.
    fn libfoo_rpm(version: &str) -> Vec<u8> {
        let mut store: Vec<u8> = Vec::new();
        let mut entries: Vec<(u32, u32, u32, u32)> = Vec::new();
        fn put_string(
            store: &mut Vec<u8>,
            entries: &mut Vec<(u32, u32, u32, u32)>,
            tag: u32,
            value: &str,
        ) {
            let offset = store.len() as u32;
            store.extend_from_slice(value.as_bytes());
            store.push(0);
            entries.push((tag, 6, offset, 1));
        }
        fn put_array(
            store: &mut Vec<u8>,
            entries: &mut Vec<(u32, u32, u32, u32)>,
            tag: u32,
            values: &[&str],
        ) {
            let offset = store.len() as u32;
            for value in values {
                store.extend_from_slice(value.as_bytes());
                store.push(0);
            }
            entries.push((tag, 8, offset, values.len() as u32));
        }
        put_string(&mut store, &mut entries, 1000, "libfoo1");
        put_string(&mut store, &mut entries, 1001, version);
        put_string(&mut store, &mut entries, 1002, "1");
        put_string(&mut store, &mut entries, 1022, "x86_64");
        put_array(
            &mut store,
            &mut entries,
            1047,
            &["libfoo1", "libfoo.so.1()(64bit)"],
        );
        put_array(&mut store, &mut entries, 1117, &["libfoo.so.1"]);
        put_array(&mut store, &mut entries, 1118, &["/usr/lib64/"]);
        while !store.len().is_multiple_of(4) {
            store.push(0);
        }
        let offset = store.len() as u32;
        store.extend_from_slice(&0i32.to_be_bytes());
        entries.push((1116, 4, offset, 1));
        let offset = store.len() as u32;
        store.extend_from_slice(&(0o100644u16 as i16).to_be_bytes());
        entries.push((1030, 3, offset, 1));
        while !store.len().is_multiple_of(4) {
            store.push(0);
        }
        let offset = store.len() as u32;
        store.extend_from_slice(&0i32.to_be_bytes());
        entries.push((1037, 4, offset, 1));
        put_array(&mut store, &mut entries, 1036, &[""]);
        put_array(&mut store, &mut entries, 1039, &["root"]);
        put_array(&mut store, &mut entries, 1040, &["root"]);
        put_array(&mut store, &mut entries, 1035, &["aaa111"]);
        let write_header = |out: &mut Vec<u8>, entries: &[(u32, u32, u32, u32)], store: &[u8]| {
            out.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0]);
            out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            out.extend_from_slice(&(store.len() as u32).to_be_bytes());
            for (tag, typ, offset, count) in entries {
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&typ.to_be_bytes());
                out.extend_from_slice(&offset.to_be_bytes());
                out.extend_from_slice(&count.to_be_bytes());
            }
            out.extend_from_slice(store);
        };
        let mut out = vec![0xed, 0xab, 0xee, 0xdb];
        out.resize(96, 0);
        write_header(&mut out, &[], &[]);
        write_header(&mut out, &entries, &store);
        out.extend_from_slice(&[0u8; 8]);
        out
    }

    /// One synthetic non-Factory submit accept over fake
    /// HTTP: request, target meta, candidate build matrix
    /// and binaries, merged-repo repodata, published-binary
    /// search, build graphs, and both spec trees.
    struct SubmitFixture {
        source: &'static str,
        candidate_repository: &'static str,
        target: &'static str,
        target_meta: String,
        landing: &'static str,
        target_version: &'static str,
        published_package: &'static str,
        candidate_dependency: &'static str,
    }

    fn submit_accept_verdicts(fixture: &SubmitFixture) -> Vec<crate::releaser::GateVerdict> {
        use crate::releaser::ReleaserForge as _;
        use sha2::Digest as _;
        let _ = crate::error::take_auth_rejection();
        let rev = "a".repeat(32);
        let request = format!(
            "<request id=\"123\" creator=\"alice\">\
             <action type=\"submit\">\
             <source project=\"{}\" package=\"foo\" rev=\"{rev}\" />\
             <target project=\"{}\" package=\"foo\" /></action>\
             <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>",
            fixture.source, fixture.target
        );
        let results = format!(
            "<resultlist state=\"abc\"><result project=\"{}\" repository=\"{}\" \
             arch=\"x86_64\" code=\"published\" state=\"published\">\
             <status package=\"foo\" code=\"succeeded\"/></result></resultlist>",
            fixture.source, fixture.candidate_repository
        );
        let target_rpm = libfoo_rpm("0.9");
        let target_pkgid = sha2::Sha256::digest(&target_rpm)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let primary = format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" ",
                "xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"2\">",
                "<package type=\"rpm\"><name>libfoo1</name><arch>x86_64</arch>",
                "<version epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
                "<checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>",
                "<location href=\"x86_64/libfoo1-0.9-1.x86_64.rpm\"/>",
                "<format><rpm:provides>",
                "<rpm:entry name=\"libfoo1\" flags=\"EQ\" epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
                "<rpm:entry name=\"libfoo.so.1()(64bit)\"/></rpm:provides>",
                "<file>/usr/lib64/libfoo.so.1</file></format></package>",
                "<package type=\"rpm\"><name>glibc</name><arch>x86_64</arch>",
                "<version epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
                "<checksum type=\"sha256\" pkgid=\"YES\">bbb</checksum>",
                "<location href=\"x86_64/glibc-2.40-1.x86_64.rpm\"/>",
                "<format><rpm:provides>",
                "<rpm:entry name=\"glibc\" flags=\"EQ\" epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
                "<rpm:entry name=\"libc.so.6()(64bit)\"/></rpm:provides>",
                "</format></package></metadata>"
            ),
            target_pkgid
        );
        let filelists = format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                "<filelists xmlns=\"http://linux.duke.edu/metadata/filelists\" packages=\"2\">",
                "<package pkgid=\"{}\" name=\"libfoo1\" arch=\"x86_64\">",
                "<version epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
                "<file>/usr/lib64/libfoo.so.1</file></package>",
                "<package pkgid=\"bbb\" name=\"glibc\" arch=\"x86_64\">",
                "<version epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
                "<file>/usr/lib64/libc.so.6</file></package></filelists>"
            ),
            target_pkgid
        );
        let primary_zst = zstd::stream::encode_all(primary.as_bytes(), 3).unwrap();
        let sha512 = |bytes: &[u8]| {
            sha2::Sha512::digest(bytes)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let repomd = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <repomd xmlns=\"http://linux.duke.edu/metadata/repo\">\
             <revision>1700000000</revision>\
             <data type=\"primary\"><checksum type=\"sha512\">{}</checksum>\
             <location href=\"repodata/abc-primary.xml.zst\"/><size>{}</size></data>\
             <data type=\"filelists\"><checksum type=\"sha512\">{}</checksum>\
             <location href=\"repodata/abc-filelists.xml\"/><size>{}</size></data></repomd>",
            sha512(&primary_zst),
            primary_zst.len(),
            sha512(filelists.as_bytes()),
            filelists.len()
        );
        let base = "https://download.example.com/repo";
        let spec = |version: &str| {
            format!(
                "Name: foo\nVersion: {version}\nRelease: 1\nSummary: Foo\n\
                 License: MIT\n\n%description\nFoo.\n"
            )
        };
        let listing = |srcmd5: &str| {
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{srcmd5}\">\
                 <entry name=\"foo.spec\" md5=\"{}\" size=\"100\" mtime=\"1700000000\"/>\
                 </directory>",
                "b".repeat(32)
            )
        };
        let encoded_target = fixture.target.replace(':', "%3A");
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/request/123?withhistory=1",
                &request,
            )
            .with(
                &format!("https://api.opensuse.org/source/{}/_meta", fixture.target),
                &fixture.target_meta,
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                &format!(
                    "<project name=\"openSUSE:Factory\">\
                     <repository name=\"standard\">\
                     <path project=\"openSUSE:Factory\" repository=\"dod\"/>\
                     <arch>x86_64</arch></repository>\
                     <repository name=\"dod\">\
                     <download arch=\"x86_64\" url=\"{base}\" repotype=\"rpmmd\"/>\
                     <arch>x86_64</arch></repository></project>"
                ),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{}/_result?package=foo&multibuild=1",
                    fixture.source
                ),
                &results,
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{}/_result?package=foo&multibuild=1&locallink=1",
                    fixture.source
                ),
                &results,
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{}/{}/x86_64/foo",
                    fixture.source, fixture.candidate_repository
                ),
                "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" \
                 size=\"1000\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" \
                 size=\"100\" mtime=\"1\"/></binarylist>",
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{}/{}/x86_64/foo/\
                     libfoo1-1.0-1.x86_64.rpm?view=fileinfo&withfilelist=1",
                    fixture.source, fixture.candidate_repository
                ),
                "<fileinfo filename=\"libfoo1-1.0-1.x86_64.rpm\">\
                 <name>libfoo1</name><version>1.0</version><release>1</release>\
                 <arch>x86_64</arch><provides>libfoo1 = 1.0-1</provides>\
                 <provides>libfoo.so.1()(64bit)</provides>\
                 <requires>libc.so.6()(64bit)</requires>\
                 <filelist>/usr/lib64/libfoo.so.1</filelist></fileinfo>",
            )
            .with_bytes(
                &format!(
                    "https://api.opensuse.org/build/{}/{}/x86_64/foo/libfoo1-1.0-1.x86_64.rpm",
                    fixture.source, fixture.candidate_repository
                ),
                200,
                libfoo_rpm("1.0"),
            )
            .with_bytes(&format!("{base}/repodata/repomd.xml"), 200, repomd.into_bytes())
            .with_bytes(
                &format!("{base}/repodata/abc-primary.xml.zst"),
                200,
                primary_zst,
            )
            .with_bytes(
                &format!("{base}/repodata/abc-filelists.xml"),
                200,
                filelists.into_bytes(),
            )
            .with_bytes(
                &format!("{base}/x86_64/libfoo1-0.9-1.x86_64.rpm"),
                200,
                target_rpm,
            )
            .with(
                &format!(
                    "https://api.opensuse.org/search/published/binary/id?match=\
                     %40name%3D%27libfoo1%27%20and%20%40project%3D%27{encoded_target}%27\
                     %20and%20%40repository%3D%27{}%27",
                    fixture.landing
                ),
                &format!(
                    "<collection matches=\"1\"><binary name=\"libfoo1\" project=\"{}\" \
                     repository=\"{}\" arch=\"x86_64\" package=\"{}\"/></collection>",
                    fixture.target, fixture.landing, fixture.published_package
                ),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{}/{}/x86_64/_builddepinfo?view=pkgnames",
                    fixture.target, fixture.landing
                ),
                "<builddepinfo><package name=\"foo\"/>\
                 <package name=\"bar\"><pkgdep>foo</pkgdep></package>\
                 <package name=\"glibc\"/></builddepinfo>",
            )
            .with(
                &format!(
                    "https://api.opensuse.org/build/{}/{}/x86_64/_builddepinfo?view=pkgnames&package=foo",
                    fixture.source, fixture.candidate_repository
                ),
                &format!(
                    "<builddepinfo><package name=\"foo\"><pkgdep>{}</pkgdep>\
                     </package></builddepinfo>",
                    fixture.candidate_dependency
                ),
            )
            .with(
                &format!("https://api.opensuse.org/source/{}/foo", fixture.source),
                &listing(&rev),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/source/{}/foo?expand=1",
                    fixture.source
                ),
                &listing(&rev),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/source/{}/foo?rev={rev}",
                    fixture.source
                ),
                &listing(&rev),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/source/{}/foo/foo.spec?rev={rev}",
                    fixture.source
                ),
                &spec("1.0"),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/source/{}/foo/foo.spec",
                    fixture.source
                ),
                &spec("1.0"),
            )
            .with(
                &format!("https://api.opensuse.org/source/{}/foo", fixture.target),
                &listing(&"c".repeat(32)),
            )
            .with(
                &format!(
                    "https://api.opensuse.org/source/{}/foo/foo.spec",
                    fixture.target
                ),
                &spec(fixture.target_version),
            );
        let client = crate::test_support::test_obs_client(&http);
        let verdicts = client.accept_gates("123");
        assert_eq!(
            verdicts.len(),
            4,
            "{verdicts:?}\ngets: {:?}\nauthed: {:?}",
            http.gets(),
            http.authed_gets()
        );
        verdicts
    }

    fn devel_fixture() -> SubmitFixture {
        SubmitFixture {
            source: "home:alice:branches:devel:foo",
            candidate_repository: "openSUSE_Tumbleweed",
            target: "devel:foo",
            target_meta: "<project name=\"devel:foo\">\
                <repository name=\"openSUSE_Tumbleweed\">\
                <path project=\"openSUSE:Factory\" repository=\"dod\"/>\
                <arch>x86_64</arch></repository>\
                <repository name=\"images\"><arch>ppc64le</arch></repository>\
                </project>"
                .to_string(),
            landing: "openSUSE_Tumbleweed",
            target_version: "0.9",
            published_package: "foo",
            candidate_dependency: "glibc",
        }
    }

    fn leap_fixture() -> SubmitFixture {
        SubmitFixture {
            source: "devel:foo",
            candidate_repository: "16.0",
            target: "openSUSE:Leap:16.0",
            target_meta: "<project name=\"openSUSE:Leap:16.0\">\
                <repository name=\"standard\">\
                <path project=\"openSUSE:Leap:16.0\" repository=\"dod\"/>\
                <arch>x86_64</arch><arch>aarch64</arch></repository>\
                <repository name=\"dod\">\
                <download arch=\"x86_64\" url=\"https://download.example.com/repo\" \
                repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>"
                .to_string(),
            landing: "standard",
            target_version: "0.9",
            published_package: "foo",
            candidate_dependency: "glibc",
        }
    }

    #[test]
    fn accept_gates_non_factory_submit_judges_derived_cell() {
        use crate::releaser::GateVerdictKind;
        // Devel target: the one judged-arch repository is
        // the landing cell; all four gates pass against it
        // and name it.
        let verdicts = submit_accept_verdicts(&devel_fixture());
        assert!(
            verdicts.iter().all(|v| v.verdict == GateVerdictKind::Pass),
            "{verdicts:?}"
        );
        assert!(
            verdicts
                .iter()
                .all(|v| v.detail.contains("devel:foo/openSUSE_Tumbleweed")),
            "{verdicts:?}"
        );
        // Leap target: standard among several judged-arch
        // repositories is the landing cell.
        let verdicts = submit_accept_verdicts(&leap_fixture());
        assert!(
            verdicts.iter().all(|v| v.verdict == GateVerdictKind::Pass),
            "{verdicts:?}"
        );
        assert!(
            verdicts
                .iter()
                .all(|v| v.detail.contains("openSUSE:Leap:16.0/standard")),
            "{verdicts:?}"
        );
        // A downgrade into the devel target fails its gate
        // while the derived-cell gates still pass.
        let mut downgrade = devel_fixture();
        downgrade.target_version = "2.0";
        let verdicts = submit_accept_verdicts(&downgrade);
        assert_eq!(verdicts[3].gate, "downgrade-guard");
        assert_eq!(verdicts[3].verdict, GateVerdictKind::Fail, "{verdicts:?}");
        assert!(
            verdicts[..3]
                .iter()
                .all(|v| v.verdict == GateVerdictKind::Pass),
            "{verdicts:?}"
        );
        // A foreign producer of the candidate binary in the
        // Leap landing repository fails duplicated-binaries.
        let mut duplicated = leap_fixture();
        duplicated.published_package = "bar";
        let verdicts = submit_accept_verdicts(&duplicated);
        let gate = verdicts
            .iter()
            .find(|v| v.gate == "duplicated-binaries")
            .unwrap();
        assert_eq!(gate.verdict, GateVerdictKind::Fail, "{verdicts:?}");
        // A candidate dependency closing a cycle in the
        // devel target graph fails build-cycles.
        let mut cycle = devel_fixture();
        cycle.candidate_dependency = "bar";
        let verdicts = submit_accept_verdicts(&cycle);
        let gate = verdicts.iter().find(|v| v.gate == "build-cycles").unwrap();
        assert_eq!(gate.verdict, GateVerdictKind::Fail, "{verdicts:?}");
        // The same cycle in the Leap candidate's own
        // `16.0` entry fails build-cycles: the entry binds
        // to the landing identity, never the source's
        // Factory or `standard` entry.
        let mut leap_cycle = leap_fixture();
        leap_cycle.candidate_dependency = "bar";
        let verdicts = submit_accept_verdicts(&leap_cycle);
        let gate = verdicts.iter().find(|v| v.gate == "build-cycles").unwrap();
        assert_eq!(gate.verdict, GateVerdictKind::Fail, "{verdicts:?}");
        // A Leap submit whose only succeeded candidate cell
        // is the Factory parity cell maps no installcheck
        // cell: wrong-arm evidence never passes the gate.
        let mut wrong_arm = leap_fixture();
        wrong_arm.candidate_repository = "openSUSE_Factory";
        let verdicts = submit_accept_verdicts(&wrong_arm);
        let gate = verdicts.iter().find(|v| v.gate == "installcheck").unwrap();
        assert_eq!(gate.verdict, GateVerdictKind::Unjudged, "{verdicts:?}");
    }

    #[test]
    fn candidate_evidence_binds_landing_identity_not_parity_arm() {
        // Leap landing: Leap spellings bind first, the
        // unscoped same-name shape beside them, Factory
        // spellings never.
        assert_eq!(
            candidate_evidence_rank("devel:foo", "16.0", "openSUSE:Leap:16.0", "standard"),
            Some(0)
        );
        assert_eq!(
            candidate_evidence_rank(
                "devel:foo",
                "openSUSE_Leap_16.0",
                "openSUSE:Leap:16.0",
                "standard"
            ),
            Some(0)
        );
        assert_eq!(
            candidate_evidence_rank("devel:foo", "standard", "openSUSE:Leap:16.0", "standard"),
            Some(1)
        );
        for parity in ["openSUSE_Factory", "openSUSE_Tumbleweed"] {
            assert_eq!(
                candidate_evidence_rank("devel:foo", parity, "openSUSE:Leap:16.0", "standard"),
                None,
                "{parity} must not bind a Leap landing"
            );
        }
        // Devel Tumbleweed landing: Factory spellings bind,
        // Leap and a differently-named unscoped cell do not.
        assert_eq!(
            candidate_evidence_rank(
                "home:alice:branches:devel:foo",
                "openSUSE_Tumbleweed",
                "devel:foo",
                "openSUSE_Tumbleweed"
            ),
            Some(0)
        );
        assert_eq!(
            candidate_evidence_rank(
                "home:alice:branches:devel:foo",
                "16.0",
                "devel:foo",
                "openSUSE_Tumbleweed"
            ),
            None
        );
        assert_eq!(
            candidate_evidence_rank(
                "home:alice:branches:devel:foo",
                "standard",
                "devel:foo",
                "openSUSE_Tumbleweed"
            ),
            None
        );
        // Build cycles read the Leap entry before the
        // Factory and `standard` entries: differing deps
        // judge the Leap graph, not the parity graph.
        use crate::gates::CheckOutcome;
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Leap:16.0",
            "standard",
            "foo",
            &[],
            |project, repository, _arch, package| match package {
                None => Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
                Some(_) if project == "devel:foo" && repository == "16.0" => {
                    Ok(vec![cycle_pkg("foo", &["bar"])])
                }
                Some(_) => Ok(vec![cycle_pkg("foo", &["glibc"])]),
            },
        );
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "Leap entry closes the cycle: {outcome:?}"
        );
        // A Leap 16.1 landing derives its candidate
        // spellings from the target: the bare `16.1`
        // repository is requested and binds before the
        // prefixed and `standard` entries, exactly as
        // `16.0` does for a 16.0 landing.
        assert_eq!(
            candidate_evidence_rank("devel:foo", "16.1", "openSUSE:Leap:16.1", "standard"),
            Some(0)
        );
        let outcome = build_cycles_accept_outcome(
            "devel:foo",
            "foo",
            "openSUSE:Leap:16.1",
            "standard",
            "foo",
            &[],
            |project, repository, _arch, package| match package {
                None => Ok(vec![cycle_pkg("foo", &[]), cycle_pkg("bar", &["foo"])]),
                Some(_) if project == "devel:foo" && repository == "16.1" => {
                    Ok(vec![cycle_pkg("foo", &["bar"])])
                }
                Some(_) => Ok(vec![cycle_pkg("foo", &["glibc"])]),
            },
        );
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "Leap 16.1 entry closes the cycle: {outcome:?}"
        );
    }

    #[test]
    fn staging_decisions_judge_and_execute_through_typed_surface() {
        use crate::releaser::{GateVerdictKind, ReleaserDecision, ReleaserForge as _};
        let _ = crate::error::take_auth_rejection();
        let workflow = "openSUSE:Factory";
        let staging = "openSUSE:Factory:Staging:A";
        let staging_url = "https://api.opensuse.org/staging/openSUSE:Factory/\
            staging_projects/openSUSE:Factory:Staging:A?requests=1&status=1";
        let acceptable = "<staging_project name=\"openSUSE:Factory:Staging:A\" \
            state=\"acceptable\"><staged_requests count=\"1\">\
            <request id=\"123\" type=\"submit\" creator=\"alice\" state=\"new\" \
            package=\"foo\"/></staged_requests><untracked_requests count=\"0\"/>\
            <obsolete_requests count=\"0\"/><missing_reviews/>\
            <building_repositories/><broken_packages/><missing_checks/>\
            <checks><check name=\"installcheck\"><state>success</state></check></checks>\
            </staging_project>";
        let request = "<request id=\"123\" creator=\"alice\">\
            <action type=\"submit\"><source project=\"devel:foo\" package=\"foo\" \
            rev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"/><target \
            project=\"openSUSE:Factory\" package=\"foo\"/></action>\
            <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\"/></request>";
        let http = crate::http::FakeHttpClient::new()
            .with(staging_url, acceptable)
            .with(
                "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects/openSUSE:Factory:Staging:A?requests=1",
                acceptable,
            )
            .with(
                "https://api.opensuse.org/request/123?withhistory=1",
                request,
            )
            .with(
                "https://api.opensuse.org/staging/openSUSE:Factory/excluded_requests",
                "<excluded_requests><request id=\"124\" description=\"broken\"/></excluded_requests>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging/_meta",
                "<project name=\"openSUSE:Factory:Staging\"/>",
            )
            .with(
                "https://api.opensuse.org/attribute/openSUSE/LockedBy/_meta",
                "<attribute name=\"LockedBy\" namespace=\"openSUSE\"/>",
            )
            // The lock reads in order: gate, then per
            // execution the pre-write recheck, the exact
            // signature verification, and the release
            // verification, with the gate reads between.
            .with_sequence(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute/openSUSE:LockedBy",
                &[
                    "<attributes/>",
                    "<attributes/>",
                    "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>test#freshcrab-accept-staging@2027-01-01T08:00:00.000000</value></attribute></attributes>",
                    "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>test#freshcrab-accept-staging@2027-01-01T08:00:00.000000</value></attribute></attributes>",
                    "<attributes/>",
                    "<attributes/>",
                    "<attributes/>",
                    "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>test#freshcrab-unstage@2027-01-01T08:00:00.000000</value></attribute></attributes>",
                    "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>test#freshcrab-unstage@2027-01-01T08:00:00.000000</value></attribute></attributes>",
                    "<attributes/>",
                    "<attributes/>",
                    "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>test#freshcrab-unexclude@2027-01-01T08:00:00.000000</value></attribute></attributes>",
                    "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>test#freshcrab-unexclude@2027-01-01T08:00:00.000000</value></attribute></attributes>",
                ],
            )
            .with_post(
                "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute",
                "<status code=\"ok\"/>",
            )
            .with_post(
                "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects/openSUSE:Factory:Staging:A/accept",
                "<status code=\"ok\"/>",
            )
            .with_post(
                "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects/openSUSE:Factory:Staging:A/staged_requests",
                "<status code=\"ok\"/>",
            )
            .with_delete(
                "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects/openSUSE:Factory:Staging:A/staged_requests",
                "<status code=\"ok\"/>",
            )
            .with_delete(
                "https://api.opensuse.org/staging/openSUSE:Factory/excluded_requests",
                "<status code=\"ok\"/>",
            );
        let client = crate::test_support::test_obs_client(&http);
        let accept = ReleaserDecision::AcceptStaging {
            workflow_project: workflow.to_string(),
            staging: staging.to_string(),
        };
        let gates = client.staging_gates(&accept);
        assert!(
            gates.iter().all(|v| v.verdict == GateVerdictKind::Pass),
            "{gates:?}"
        );
        let known_lock = |reason: &str| geectl::obs::StagingLock {
            user: "test".to_string(),
            reason: reason.to_string(),
            timestamp: "2027-01-01T08:00:00.000000".to_string(),
        };
        client
            .execute_decision_with_lock(&accept, Some(known_lock("freshcrab-accept-staging")))
            .unwrap();
        // Already staged: stage fails its target gate,
        // unstage passes membership and executes the
        // body-carrying DELETE.
        let stage = ReleaserDecision::Stage {
            workflow_project: workflow.to_string(),
            staging: staging.to_string(),
            request: "123".to_string(),
        };
        let gates = client.staging_gates(&stage);
        assert_eq!(gates[1].gate, "staging-target");
        assert_eq!(gates[1].verdict, GateVerdictKind::Fail, "{gates:?}");
        let unstage = ReleaserDecision::Unstage {
            workflow_project: workflow.to_string(),
            staging: staging.to_string(),
            request: "123".to_string(),
        };
        let gates = client.staging_gates(&unstage);
        assert!(
            gates.iter().all(|v| v.verdict == GateVerdictKind::Pass),
            "{gates:?}"
        );
        client
            .execute_decision_with_lock(&unstage, Some(known_lock("freshcrab-unstage")))
            .unwrap();
        // Excluded request: exclude fails, unexclude passes
        // and executes.
        let unexclude = ReleaserDecision::Unexclude {
            workflow_project: workflow.to_string(),
            request: "124".to_string(),
        };
        let gates = client.staging_gates(&unexclude);
        assert!(
            gates.iter().all(|v| v.verdict == GateVerdictKind::Pass),
            "{gates:?}"
        );
        client
            .execute_decision_with_lock(&unexclude, Some(known_lock("freshcrab-unexclude")))
            .unwrap();
        let posted: Vec<String> = http.posted().into_iter().map(|(url, _)| url).collect();
        assert!(
            posted.iter().any(|url| url.ends_with("/accept")),
            "{posted:?}"
        );
        assert_eq!(http.deletes().len(), 2, "{:?}", http.deletes());
        assert_eq!(http.deleted_bodies().len(), 2);
        // A staging still testing with a broken package
        // fails accept-staging naming the blockers; an
        // absent status section is unjudged, never empty.
        let testing = acceptable
            .replace("acceptable", "testing")
            .replace(
                "<broken_packages/>",
                "<broken_packages><package package=\"foo\" repository=\"standard\" state=\"failed\"/></broken_packages>",
            );
        let http = crate::http::FakeHttpClient::new().with(staging_url, &testing);
        let client = crate::test_support::test_obs_client(&http);
        let gates = client.staging_gates(&accept);
        assert_eq!(gates[0].verdict, GateVerdictKind::Fail, "{gates:?}");
        assert!(gates[0].detail.contains("broken"), "{gates:?}");
        let bare = "<staging_project name=\"openSUSE:Factory:Staging:A\" \
            state=\"acceptable\"><staged_requests count=\"0\"/></staging_project>";
        let http = crate::http::FakeHttpClient::new().with(staging_url, bare);
        let client = crate::test_support::test_obs_client(&http);
        let gates = client.staging_gates(&accept);
        assert_eq!(gates[0].verdict, GateVerdictKind::Unjudged, "{gates:?}");
        // A proven-absent staging project fails its gate,
        // never UNJUDGED: stage, unstage, and accept-staging
        // alike. A server error stays UNJUDGED.
        for (status, expected) in [
            (404, GateVerdictKind::Fail),
            (500, GateVerdictKind::Unjudged),
        ] {
            let http = crate::http::FakeHttpClient::new()
                .with_status(staging_url, status, "")
                .with(
                    "https://api.opensuse.org/request/123?withhistory=1",
                    request,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory:Staging/_meta",
                    "<project name=\"openSUSE:Factory:Staging\"/>",
                )
                .with(
                    "https://api.opensuse.org/attribute/openSUSE/LockedBy/_meta",
                    "<attribute name=\"LockedBy\" namespace=\"openSUSE\"/>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute/openSUSE:LockedBy",
                    "<attributes/>",
                );
            let client = crate::test_support::test_obs_client(&http);
            for decision in [&stage, &unstage, &accept] {
                let gates = client.staging_gates(decision);
                assert!(
                    gates.iter().any(|v| v.verdict == expected),
                    "{status} {decision:?}: {gates:?}"
                );
                assert!(
                    !gates.iter().any(|v| v.verdict
                        == if expected == GateVerdictKind::Fail {
                            GateVerdictKind::Unjudged
                        } else {
                            GateVerdictKind::Fail
                        }),
                    "{status} {decision:?}: {gates:?}"
                );
            }
        }
        // A foreign lock and a manual hold fail the
        // staging-lock gate naming the holder.
        for (value, needle) in [
            ("bob#select@2027-01-01T08:00:00.000000", "held by bob"),
            (
                "test#hold: freeze@2027-01-01T08:00:00.000000",
                "manual hold",
            ),
        ] {
            let lock_doc = format!(
                "<attributes><attribute namespace=\"openSUSE\" name=\"LockedBy\"><value>{value}</value></attribute></attributes>"
            );
            let http = crate::http::FakeHttpClient::new()
                .with(staging_url, acceptable)
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory:Staging/_meta",
                    "<project name=\"openSUSE:Factory:Staging\"/>",
                )
                .with(
                    "https://api.opensuse.org/attribute/openSUSE/LockedBy/_meta",
                    "<attribute name=\"LockedBy\" namespace=\"openSUSE\"/>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory:Staging/_attribute/openSUSE:LockedBy",
                    &lock_doc,
                );
            let client = crate::test_support::test_obs_client(&http);
            let gates = client.staging_gates(&accept);
            let lock_gate = gates.iter().find(|v| v.gate == "staging-lock").unwrap();
            assert_eq!(lock_gate.verdict, GateVerdictKind::Fail, "{gates:?}");
            assert!(lock_gate.detail.contains(needle), "{gates:?}");
        }
        // Register-staging: a proven-absent project fails
        // registration; a server error stays UNJUDGED.
        let register = ReleaserDecision::RegisterStaging {
            workflow_project: workflow.to_string(),
            staging: staging.to_string(),
        };
        for (status, expected) in [
            (404, GateVerdictKind::Fail),
            (500, GateVerdictKind::Unjudged),
        ] {
            let http = crate::http::FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/staging/openSUSE:Factory/staging_projects?requests=1&status=1",
                    "<staging_projects/>",
                )
                .with_status(
                    "https://api.opensuse.org/source/openSUSE:Factory:Staging:A/_meta",
                    status,
                    "",
                );
            let client = crate::test_support::test_obs_client(&http);
            let gates = client.staging_gates(&register);
            assert_eq!(gates[0].verdict, expected, "{status}: {gates:?}");
        }
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn staging_lock_lifecycle_owns_the_full_signature() {
        use std::cell::RefCell;
        use std::collections::VecDeque;
        type Read = Result<Option<geectl::obs::StagingLock>, String>;
        let lock = |user: &str, reason: &str, timestamp: &str| geectl::obs::StagingLock {
            user: user.to_string(),
            reason: reason.to_string(),
            timestamp: timestamp.to_string(),
        };
        let ours = lock("test", "freshcrab-stage", "2027-01-01T08:00:00.000000");
        let project = "openSUSE:Factory:Staging";
        // One scripted lifecycle: reads answer in order
        // (the last repeats), writes and clears record or
        // fail as scripted, the mutation records and
        // answers as scripted.
        struct Script {
            reads: RefCell<VecDeque<Read>>,
            read_count: RefCell<usize>,
            writes: RefCell<Vec<geectl::obs::StagingLock>>,
            write_error: Option<String>,
            clears: RefCell<usize>,
            clear_error: Option<String>,
            mutated: RefCell<bool>,
            mutate_error: Option<String>,
        }
        let run = |script: &Script| {
            let mut read = || {
                *script.read_count.borrow_mut() += 1;
                let mut reads = script.reads.borrow_mut();
                if reads.len() > 1 {
                    reads.pop_front().unwrap()
                } else {
                    reads.front().cloned().unwrap_or(Ok(None))
                }
            };
            let mut set = || {
                script.writes.borrow_mut().push(ours.clone());
                match &script.write_error {
                    Some(error) => Err(error.clone()),
                    None => Ok(()),
                }
            };
            let mut clear = || {
                *script.clears.borrow_mut() += 1;
                match &script.clear_error {
                    Some(error) => Err(error.clone()),
                    None => Ok(()),
                }
            };
            let mut pause = || {};
            acquire_staging_lock(project, &ours, &mut read, &mut set, &mut clear, &mut pause)?;
            *script.mutated.borrow_mut() = true;
            let outcome = match &script.mutate_error {
                Some(error) => Err(error.clone()),
                None => Ok(()),
            };
            let cleanup = release_staging_lock(project, &ours, &mut read, &mut clear, &mut pause);
            combine_mutation_and_cleanup(outcome, cleanup)
        };
        let script = |reads: Vec<Read>| Script {
            reads: RefCell::new(reads.into()),
            read_count: RefCell::new(0),
            writes: RefCell::new(Vec::new()),
            write_error: None,
            clears: RefCell::new(0),
            clear_error: None,
            mutated: RefCell::new(false),
            mutate_error: None,
        };
        // Happy path: unlocked, written, verified by full
        // signature, mutated, verified again, cleared.
        let happy = script(vec![
            Ok(None),
            Ok(Some(ours.clone())),
            Ok(Some(ours.clone())),
        ]);
        run(&happy).unwrap();
        assert_eq!(*happy.writes.borrow(), vec![ours.clone()]);
        assert!(*happy.mutated.borrow());
        assert_eq!(*happy.clears.borrow(), 1);
        // A foreign lock or a manual hold appearing after
        // gate evaluation refuses before any write: the
        // live recheck never overwrites it. An own hold
        // and another own invocation refuse too.
        for existing in [
            lock("bob", "select", "2027-01-01T08:00:00.000000"),
            lock("bob", "hold: freeze", "2027-01-01T08:00:00.000000"),
            lock("test", "hold: freeze", "2027-01-01T08:00:00.000000"),
            lock("test", "freshcrab-stage", "2027-01-01T07:00:00.000000"),
        ] {
            let refused = script(vec![Ok(Some(existing))]);
            let err = run(&refused).unwrap_err();
            assert!(err.contains(project), "{err}");
            assert!(refused.writes.borrow().is_empty(), "{err}");
            assert!(!*refused.mutated.borrow());
            assert_eq!(*refused.clears.borrow(), 0);
        }
        // An unreadable live lock refuses before any write.
        let unreadable = script(vec![Err("server error".to_string())]);
        assert!(run(&unreadable).is_err());
        assert!(unreadable.writes.borrow().is_empty());
        // A same-login replacement after the write is not
        // ownership: the full signature (reason and
        // timestamp) must match, the mutation does not
        // run, and the replacement is not cleared.
        for replacement in [
            lock("test", "freshcrab-stage", "2027-01-01T09:00:00.000000"),
            lock("test", "hold: freeze", "2027-01-01T08:00:00.000000"),
            lock("test", "select", "2027-01-01T08:00:00.000000"),
        ] {
            let replaced = script(vec![Ok(None), Ok(Some(replacement))]);
            let err = run(&replaced).unwrap_err();
            assert!(err.contains("not owned"), "{err}");
            assert!(!*replaced.mutated.borrow());
            assert_eq!(*replaced.clears.borrow(), 0, "{err}");
        }
        // Verification reads retry within the bound: two
        // failures then the exact signature proceeds.
        let flaky = script(vec![
            Ok(None),
            Err("server error".to_string()),
            Err("server error".to_string()),
            Ok(Some(ours.clone())),
            Ok(Some(ours.clone())),
        ]);
        run(&flaky).unwrap();
        assert!(*flaky.mutated.borrow());
        assert_eq!(*flaky.clears.borrow(), 1);
        // Verification never confirming ownership: bounded
        // retries, no mutation, no blind clear, and the
        // project plus possible outstanding lock named for
        // operator reconciliation.
        let unknown = script(vec![Ok(None), Err("server error".to_string())]);
        let err = run(&unknown).unwrap_err();
        assert!(err.contains(project), "{err}");
        assert!(err.contains("may stand"), "{err}");
        assert!(err.contains("reconciliation"), "{err}");
        assert!(!*unknown.mutated.borrow());
        assert_eq!(*unknown.clears.borrow(), 0);
        assert_eq!(*unknown.read_count.borrow(), 1 + 3, "bounded retries");
        // A replacement during the mutation is not erased
        // by the clear, and the successful mutation stays
        // distinguishable from a failed one.
        let swapped = script(vec![
            Ok(None),
            Ok(Some(ours.clone())),
            Ok(Some(lock(
                "bob",
                "hold: freeze",
                "2027-01-01T09:00:00.000000",
            ))),
        ]);
        let err = run(&swapped).unwrap_err();
        assert!(err.contains("succeeded"), "{err}");
        assert!(err.contains("bob"), "{err}");
        assert_eq!(*swapped.clears.borrow(), 0);
        // Double failure preserves the mutation error
        // beside the cleanup failure.
        let mut double = script(vec![
            Ok(None),
            Ok(Some(ours.clone())),
            Ok(Some(ours.clone())),
        ]);
        double.mutate_error = Some("mutation exploded".to_string());
        double.clear_error = Some("clear exploded".to_string());
        let err = run(&double).unwrap_err();
        assert!(err.contains("mutation exploded"), "{err}");
        assert!(err.contains("clear exploded"), "{err}");
        // A failed mutation with a clean release reports
        // only the mutation error.
        let mut failed = script(vec![
            Ok(None),
            Ok(Some(ours.clone())),
            Ok(Some(ours.clone())),
        ]);
        failed.mutate_error = Some("mutation exploded".to_string());
        assert_eq!(run(&failed).unwrap_err(), "mutation exploded");
        assert_eq!(*failed.clears.borrow(), 1);
        // An unverifiable release read does not clear
        // blind and names the possible outstanding lock,
        // preserving the mutation outcome.
        let release_unknown = script(vec![
            Ok(None),
            Ok(Some(ours.clone())),
            Err("server error".to_string()),
        ]);
        let err = run(&release_unknown).unwrap_err();
        assert!(err.contains("succeeded"), "{err}");
        assert!(err.contains("may still stand"), "{err}");
        assert_eq!(*release_unknown.clears.borrow(), 0);
        // A write that fails after landing is verified and
        // cleared; a write whose landing is unknown names
        // the possible outstanding lock.
        let mut landed = script(vec![Ok(None), Ok(Some(ours.clone()))]);
        landed.write_error = Some("write exploded".to_string());
        let err = run(&landed).unwrap_err();
        assert!(err.contains("write exploded"), "{err}");
        assert_eq!(*landed.clears.borrow(), 1);
        assert!(!*landed.mutated.borrow());
        let mut unlanded = script(vec![Ok(None), Err("server error".to_string())]);
        unlanded.write_error = Some("write exploded".to_string());
        let err = run(&unlanded).unwrap_err();
        assert!(err.contains("write exploded"), "{err}");
        assert!(err.contains("may stand"), "{err}");
        assert_eq!(*unlanded.clears.borrow(), 0);
    }

    #[test]
    fn accept_gates_ambiguous_landing_repository_refuses_unjudged() {
        use crate::releaser::{GateVerdictKind, ReleaserForge as _};
        let _ = crate::error::take_auth_rejection();
        let request = "<request id=\"123\" creator=\"alice\">\
            <action type=\"submit\">\
            <source project=\"home:alice:branches:devel:foo\" package=\"foo\" \
            rev=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" />\
            <target project=\"devel:foo\" package=\"foo\" /></action>\
            <state name=\"new\" when=\"2010-12-27T01:36:29\" who=\"alice\" /></request>";
        let judged = |http: &crate::http::FakeHttpClient| {
            let client = crate::test_support::test_obs_client(http);
            client.accept_gates("123")
        };
        // Several judged-arch repositories, no standard:
        // every gate UNJUDGED naming the ambiguity, before
        // any evidence read.
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/request/123?withhistory=1",
                request,
            )
            .with(
                "https://api.opensuse.org/source/devel:foo/_meta",
                "<project name=\"devel:foo\">\
                 <repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch></repository>\
                 <repository name=\"16.0\"><arch>x86_64</arch></repository></project>",
            );
        let verdicts = judged(&http);
        assert_eq!(verdicts.len(), 4, "{verdicts:?}");
        assert!(
            verdicts
                .iter()
                .all(|v| v.verdict == GateVerdictKind::Unjudged && v.detail.contains("ambiguous")),
            "{verdicts:?}"
        );
        // An unread target meta is UNJUDGED, never a guess.
        let verdicts = judged(
            &crate::http::FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/request/123?withhistory=1",
                    request,
                )
                .with_status("https://api.opensuse.org/source/devel:foo/_meta", 500, ""),
        );
        assert!(
            verdicts
                .iter()
                .all(|v| v.verdict == GateVerdictKind::Unjudged && v.detail.contains("unreadable")),
            "{verdicts:?}"
        );
        let _ = crate::error::take_auth_rejection();
    }
}
