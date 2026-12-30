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
fn accept_read_outcome(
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
                    accept_read_outcome(&format!("target {target}"), &error),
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
                    accept_read_outcome(&format!("target {target}"), &error),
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
            Err(error) => accept_read_outcome(&format!("person {login}"), &error),
        },
        AcceptGrantee::Group(group) => match client.group_members(group) {
            Ok(members) if members.iter().all(|member| member.trim().is_empty()) => {
                CheckOutcome::Fail {
                    reason: format!("group {group} has no members"),
                }
            }
            Ok(_) => CheckOutcome::Pass,
            Err(error) => accept_read_outcome(&format!("group {group}"), &error),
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
/// packages exist, the source is not the target itself,
/// and the source is not already the target's recorded
/// devel. Reads run in that order and the first failed
/// read decides.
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
            Err(error) => return (accept_read_outcome(&what, &error), None),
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
                    "published-binary search for {name} in {target_project}/standard failed ({error})"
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
/// pooled. The judged cell is `standard`/`x86_64` where a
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
        let graph = match read(target_project, "standard", arch, None) {
            Ok(graph) if !graph.is_empty() => graph,
            Ok(_) => {
                return (
                    CheckOutcome::Unknown {
                        reason: format!(
                            "target build graph unreadable: {target_project}/standard/{arch} graph is empty"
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
        for repository in ["openSUSE_Factory", "openSUSE_Tumbleweed", "standard"] {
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

/// The single action an accept judges, by shape: a submit
/// (source and target project/package, pinned revision),
/// a package delete (target project/package), an add-role
/// or set-bugowner (target, exactly one grantee, a known
/// role), or a change-devel (source and target package).
/// Any other request shape (no action, several actions,
/// another action type, a submit naming no target,
/// updatelink/makeoriginolder, cleanup of a non-home
/// source, a project or repository delete, a role grant
/// naming no or several grantees or an unknown role) is
/// not judgeable and refuses unjudged naming the shape,
/// in the gate set of the shape it names.
#[derive(Debug, PartialEq, Eq)]
enum AcceptAction {
    Submit {
        source_project: String,
        source_package: String,
        source_rev: Option<String>,
        target_project: String,
        target_package: String,
    },
    Delete {
        target_project: String,
        target_package: String,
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
}

/// Why an accept shape is not judgeable, and which gate
/// set states the refusal: a single-gate shape refuses
/// in its own set, every other shape in the submit set.
#[derive(Debug)]
struct AcceptShapeRefusal {
    single_gate: Option<&'static str>,
    detail: String,
}

fn accept_action(request: &geectl::obs::Request) -> Result<AcceptAction, AcceptShapeRefusal> {
    let submit_refusal = |detail: String| AcceptShapeRefusal {
        single_gate: None,
        detail,
    };
    let single_refusal = |gate: &'static str, detail: String| AcceptShapeRefusal {
        single_gate: Some(gate),
        detail,
    };
    let [action] = request.actions.as_slice() else {
        return Err(submit_refusal(format!(
            "request {} carries {} actions; releaser accept judges a single submit, delete, add-role, set-bugowner, or change-devel action",
            request.id,
            request.actions.len()
        )));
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
        } => {
            // Accept-effect options are judged, never
            // silently inherited: a devel-link rewrite or
            // make-origin-older is outside the merged-repo
            // gates, and source cleanup deletes the source
            // package (and project) — judged only for a
            // home branch source, the shape cleanup exists
            // for.
            if *updatelink || *makeoriginolder {
                return Err(submit_refusal(format!(
                    "request {} carries updatelink/makeoriginolder; releaser accept does not judge those effects",
                    request.id
                )));
            }
            if matches!(sourceupdate, Some(geectl::obs::SourceUpdate::Cleanup))
                && !source_project.starts_with("home:")
            {
                return Err(submit_refusal(format!(
                    "request {} cleanup would delete non-home source {source_project}/{source_package}; releaser accept does not judge that effect",
                    request.id
                )));
            }
            Ok(AcceptAction::Submit {
                source_project: source_project.clone(),
                source_package: source_package.clone(),
                source_rev: source_rev.clone(),
                target_project: target_project.clone(),
                target_package: target_package
                    .clone()
                    .unwrap_or_else(|| source_package.clone()),
            })
        }
        geectl::obs::RequestAction::Submit { .. } => Err(submit_refusal(format!(
            "request {} submit action names no target project",
            request.id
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
            target_repository: Some(repository),
            ..
        } => Err(single_refusal(
            crate::releaser::DELETE_ACCEPT_GATES[0],
            format!(
                "request {} deletes repository {repository} of {target_project}; releaser accept judges package deletes, not repository deletes",
                request.id
            ),
        )),
        geectl::obs::RequestAction::Delete {
            target_project,
            target_package: None,
            ..
        } => Err(single_refusal(
            crate::releaser::DELETE_ACCEPT_GATES[0],
            format!(
                "request {} deletes project {target_project}; releaser accept judges package deletes, not project deletes",
                request.id
            ),
        )),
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
                            "request {} add-role names {} grantees; releaser accept judges exactly one",
                            request.id,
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
                    format!(
                        "request {} add-role names an empty target or grantee",
                        request.id
                    ),
                ));
            }
            if !KNOWN_ROLES.contains(&role.as_str()) {
                return Err(single_refusal(
                    gate,
                    format!(
                        "request {} grants unknown role {role:?}; releaser accept judges {}",
                        request.id,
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
                            "request {} set-bugowner names {} grantees; releaser accept judges exactly one",
                            request.id,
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
                    format!(
                        "request {} set-bugowner names an empty target or grantee",
                        request.id
                    ),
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
                    format!(
                        "request {} change-devel names an empty source or target",
                        request.id
                    ),
                ));
            }
            Ok(AcceptAction::ChangeDevel {
                source_project: source_project.clone(),
                source_package: source_package.clone(),
                target_project: target_project.clone(),
                target_package: target_package.clone(),
            })
        }
        other => Err(submit_refusal(format!(
            "request {} action is {}; releaser accept judges submit, delete, add-role, set-bugowner, and change-devel requests",
            request.id,
            other.type_name()
        ))),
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
        let (source_project, source_package, source_rev, target_project, target_package) =
            match accept_action(&shown) {
                Ok(AcceptAction::Submit {
                    source_project,
                    source_package,
                    source_rev,
                    target_project,
                    target_package,
                }) => (
                    source_project,
                    source_package,
                    source_rev,
                    target_project,
                    target_package,
                ),
                Ok(AcceptAction::Delete {
                    target_project,
                    target_package,
                }) => {
                    // The delete gate is the shared
                    // reverse-dependency judge every delete
                    // surface owns: clear only when every
                    // repository cell of the target project
                    // on a judged arch was read and none
                    // names a dependent.
                    // An auth rejection is the last read
                    // either way; it records UNJUDGED, never
                    // a verdict from a refused read.
                    let outcome = match crate::rdeps::delete_rdeps_outcome(
                        self,
                        &target_project,
                        &target_package,
                    ) {
                        Ok(crate::rdeps::DeleteRdepsOutcome::Clear) => CheckOutcome::Pass,
                        Ok(crate::rdeps::DeleteRdepsOutcome::Dependent { reason }) => {
                            CheckOutcome::Fail { reason }
                        }
                        Ok(crate::rdeps::DeleteRdepsOutcome::Unknown { reason }) => {
                            CheckOutcome::Unknown { reason }
                        }
                        Err(error) => CheckOutcome::Unknown {
                            reason: format!(
                                "delete reverse dependencies of {target_project}/{target_package} unreadable: {error}"
                            ),
                        },
                    };
                    return vec![accept_verdict_detail(
                        crate::releaser::DELETE_ACCEPT_GATES[0],
                        outcome,
                        Some(format!(
                            "no package in the judged-arch cells of {target_project} build-requires {target_package}"
                        )),
                    )];
                }
                Ok(AcceptAction::AddRole {
                    target_project,
                    target_package,
                    grantee,
                    role,
                }) => {
                    let (outcome, pass_detail) = role_grant_accept_outcome(
                        self,
                        &target_project,
                        target_package.as_deref(),
                        &grantee,
                        &role,
                    );
                    return vec![accept_verdict_detail(
                        crate::releaser::ADD_ROLE_ACCEPT_GATES[0],
                        outcome,
                        pass_detail,
                    )];
                }
                Ok(AcceptAction::SetBugowner {
                    target_project,
                    target_package,
                    grantee,
                }) => {
                    let (outcome, pass_detail) = role_grant_accept_outcome(
                        self,
                        &target_project,
                        target_package.as_deref(),
                        &grantee,
                        "bugowner",
                    );
                    return vec![accept_verdict_detail(
                        crate::releaser::SET_BUGOWNER_ACCEPT_GATES[0],
                        outcome,
                        pass_detail,
                    )];
                }
                Ok(AcceptAction::ChangeDevel {
                    source_project,
                    source_package,
                    target_project,
                    target_package,
                }) => {
                    let (outcome, pass_detail) = change_devel_accept_outcome(
                        self,
                        &source_project,
                        &source_package,
                        &target_project,
                        &target_package,
                    );
                    return vec![accept_verdict_detail(
                        crate::releaser::CHANGE_DEVEL_ACCEPT_GATES[0],
                        outcome,
                        pass_detail,
                    )];
                }
                Err(refusal) if refusal.single_gate.is_some() => {
                    return single_accept_unjudged(
                        refusal.single_gate.expect("checked"),
                        refusal.detail,
                    );
                }
                Err(refusal) => return submit_accept_unjudged(refusal.detail),
            };
        // The merged-repo evidence reads judge the
        // Factory staging accept; another target's
        // repository resolution is not judged here.
        if target_project != "openSUSE:Factory" {
            return submit_accept_unjudged(format!(
                "merged-repo gates judge openSUSE:Factory accepts; target {target_project} is not judged"
            ));
        }
        // Evidence reads address the current source tree;
        // accept lands the pinned revision. A pin that no
        // longer carries current refuses UNJUDGED.
        if source_rev
            .as_deref()
            .is_none_or(|rev| rev.trim().is_empty())
        {
            return submit_accept_unjudged(format!(
                "request {request} names no pinned source revision; the judged tree cannot be bound to the accepted tree"
            ));
        }
        match self.source_revision_carries_current(
            &source_project,
            &source_package,
            source_rev.as_deref(),
        ) {
            Ok(true) => {}
            Ok(false) => {
                return submit_accept_unjudged(format!(
                    "request {request} pins a source revision that no longer carries current {source_project}/{source_package}; the pinned tree is not the judged tree"
                ));
            }
            Err(error) => {
                return submit_accept_unjudged(format!(
                    "request {request} source revision unreadable: {error}"
                ));
            }
        }
        let gateway = crate::obs_gateway::GeectlObsGateway::new(self);
        // Installcheck over the merged repo the candidate
        // lands in, mapped per cell from the candidate's
        // own build matrix: branch/devel repository names
        // land in the target project/repository the
        // shared derivation names, never a shared-name
        // guess. An unread matrix, a succeeded cell with
        // no landing mapping, or no succeeded judged cell
        // reads Unknown, like a failed merged read.
        let installcheck = match gateway.build_results(&source_project, &source_package) {
            Ok(results) => {
                let matrix = crate::waits::BuildMatrix::new(source_project.clone(), results);
                match crate::worker::installcheck_mappings(
                    &crate::target::Target::Factory,
                    None,
                    None,
                    Some(&matrix),
                    &source_package,
                ) {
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
            Ok(candidate) => {
                duplicated_accept_outcome(&candidate, &target_project, &target_package, |name| {
                    gateway.published_binary_sources(&target_project, "standard", name)
                })
            }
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
            &target_package,
            &self.releaser_build_cycle_allowlist,
            |project, repository, arch, package| {
                gateway.build_dependencies(project, repository, arch, package)
            },
        );
        // Downgrade guard over the spec EVRs both sides.
        let (downgrade, downgrade_pass_detail) = {
            // Listing absence is a first submission; a
            // listed spec that cannot be read is unreadable
            // evidence, never absence.
            let specs = |project: &str, package: &str, rev: Option<&geectl::obs::RevisionSpec>| {
                let listing = match rev {
                    Some(rev) => gateway.source_files_at_rev(project, package, rev),
                    None => gateway.source_files(project, package),
                };
                let listing = match listing {
                    Ok(listing) => listing,
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        return Ok::<_, GeectlError>(None);
                    }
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
                Ok::<_, GeectlError>(Some(files))
            };
            match geectl::obs::RevisionSpec::parse(source_rev.as_deref().unwrap_or_default())
                .map_err(|error| error.to_string())
                .and_then(|rev| {
                    specs(&source_project, &source_package, Some(&rev))
                        .map_err(|error| error.to_string())
                }) {
                Err(error) => (
                    CheckOutcome::Unknown {
                        reason: format!("source specs at the pinned revision unreadable: {error}"),
                    },
                    None,
                ),
                Ok(None) => (
                    CheckOutcome::Unknown {
                        reason: format!(
                            "source package {source_project}/{source_package} is absent; no spec to judge"
                        ),
                    },
                    None,
                ),
                Ok(Some(new_files)) if new_files.is_empty() => (
                    CheckOutcome::Unknown {
                        reason: format!(
                            "source package {source_project}/{source_package} carries no spec to judge"
                        ),
                    },
                    None,
                ),
                Ok(Some(new_files)) => {
                    let base = match specs(&target_project, &target_package, None) {
                        Ok(files) => files,
                        Err(error) => {
                            return submit_accept_verdicts(vec![
                                (installcheck, None),
                                (build_cycles, None),
                                (duplicated, None),
                                (
                                    CheckOutcome::Unknown {
                                        reason: format!("target specs unreadable: {error}"),
                                    },
                                    None,
                                ),
                            ]);
                        }
                    };
                    let judgement = crate::downgrade_policy::judge_downgrade(
                        &new_files,
                        base.as_deref(),
                        Some(&target_package),
                        Some(&target_project),
                        &self.releaser_downgrade_overrides,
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
                        // A comparison that never ran
                        // against a present target (spec-less
                        // or disjoint specs) is unjudged.
                        (
                            CheckOutcome::Unknown {
                                reason: skipped.clone(),
                            },
                            None,
                        )
                    } else if !judgement.allowed.is_empty() {
                        // Authorized downgrade passes, and
                        // the audit detail names the decision.
                        (CheckOutcome::Pass, Some(judgement.allowed.join("; ")))
                    } else {
                        (CheckOutcome::Pass, None)
                    }
                }
            }
        };
        submit_accept_verdicts(vec![
            (installcheck, None),
            (build_cycles, None),
            (duplicated, None),
            (downgrade, downgrade_pass_detail),
        ])
    }

    fn execute_decision(&self, decision: &crate::releaser::ReleaserDecision) -> Result<(), String> {
        use crate::releaser::ReleaserDecision;
        let live = geectl::obs::DryRun::new(false);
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
        };
        result.map_err(|error| error.to_string())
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
        let outcome = duplicated_accept_outcome(&candidate, "openSUSE:Factory", "foo", |name| {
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
    fn accept_action_judges_a_single_submit_or_delete() {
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
        assert_eq!(
            accept_action(&request(vec![submit(Some("openSUSE:Factory"))])).unwrap(),
            AcceptAction::Submit {
                source_project: "devel:foo".to_string(),
                source_package: "foo".to_string(),
                source_rev: None,
                target_project: "openSUSE:Factory".to_string(),
                target_package: "foo".to_string(),
            }
        );
        // A single package delete judges as the delete
        // shape, in any target project.
        let delete =
            |package: Option<&str>, repository: Option<&str>| geectl::obs::RequestAction::Delete {
                target_project: "devel:foo".to_string(),
                target_package: package.map(str::to_string),
                target_repository: repository.map(str::to_string),
            };
        assert_eq!(
            accept_action(&request(vec![delete(Some("foo"), None)])).unwrap(),
            AcceptAction::Delete {
                target_project: "devel:foo".to_string(),
                target_package: "foo".to_string(),
            }
        );
        // Project and repository deletes refuse in the
        // delete gate set, naming the shape: a repository
        // named with no package is a repository delete,
        // not a project delete.
        for (action, named) in [
            (delete(None, None), "deletes project devel:foo"),
            (
                delete(None, Some("standard")),
                "deletes repository standard of devel:foo",
            ),
            (
                delete(Some("foo"), Some("standard")),
                "deletes repository standard of devel:foo",
            ),
        ] {
            let refusal = accept_action(&request(vec![action])).unwrap_err();
            assert_eq!(
                refusal.single_gate,
                Some("delete-rdeps"),
                "{}",
                refusal.detail
            );
            assert!(refusal.detail.contains(named), "{}", refusal.detail);
            let verdicts = single_accept_unjudged("delete-rdeps", refusal.detail);
            assert_eq!(verdicts.len(), 1);
            assert_eq!(verdicts[0].gate, "delete-rdeps");
            assert_eq!(
                verdicts[0].verdict,
                crate::releaser::GateVerdictKind::Unjudged
            );
        }
        // Accept-effect options refuse: updatelink,
        // makeoriginolder, cleanup of a non-home source.
        // Cleanup of a home branch judges.
        let mut optioned = submit(Some("openSUSE:Factory"));
        if let geectl::obs::RequestAction::Submit { updatelink, .. } = &mut optioned {
            *updatelink = true;
        }
        assert!(accept_action(&request(vec![optioned])).is_err());
        let mut optioned = submit(Some("openSUSE:Factory"));
        if let geectl::obs::RequestAction::Submit {
            makeoriginolder, ..
        } = &mut optioned
        {
            *makeoriginolder = true;
        }
        assert!(accept_action(&request(vec![optioned])).is_err());
        let mut optioned = submit(Some("openSUSE:Factory"));
        if let geectl::obs::RequestAction::Submit { sourceupdate, .. } = &mut optioned {
            *sourceupdate = Some(geectl::obs::SourceUpdate::Cleanup);
        }
        assert!(accept_action(&request(vec![optioned.clone()])).is_err());
        if let geectl::obs::RequestAction::Submit { source_project, .. } = &mut optioned {
            *source_project = "home:alice:branches:devel:foo".to_string();
        }
        assert!(accept_action(&request(vec![optioned])).is_ok());
        for actions in [
            Vec::new(),
            vec![
                submit(Some("openSUSE:Factory")),
                submit(Some("openSUSE:Factory")),
            ],
            vec![submit(None)],
            vec![submit(Some("openSUSE:Factory")), delete(Some("foo"), None)],
        ] {
            let refusal = accept_action(&request(actions)).unwrap_err();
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
            accept_action(&request(vec![add_role(
                Some(("alice", "maintainer")),
                None
            )]))
            .unwrap(),
            AcceptAction::AddRole {
                target_project: "devel:foo".to_string(),
                target_package: Some("foo".to_string()),
                grantee: AcceptGrantee::Person("alice".to_string()),
                role: "maintainer".to_string(),
            }
        );
        assert!(matches!(
            accept_action(&request(vec![add_role(
                None,
                Some(("factory-maintainers", "reviewer"))
            )]))
            .unwrap(),
            AcceptAction::AddRole {
                grantee: AcceptGrantee::Group(_),
                ..
            }
        ));
        for action in [
            add_role(None, None),
            add_role(Some(("alice", "maintainer")), Some(("team", "maintainer"))),
            add_role(Some(("alice", "wizard")), None),
            add_role(Some(("", "maintainer")), None),
        ] {
            let refusal = accept_action(&request(vec![action])).unwrap_err();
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
            accept_action(&request(vec![set_bugowner(None, Some("team"))])).unwrap(),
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
            let refusal = accept_action(&request(vec![action])).unwrap_err();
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
            accept_action(&request(vec![change_devel("bar")])).unwrap(),
            AcceptAction::ChangeDevel {
                source_project: "devel:bar".to_string(),
                source_package: "bar".to_string(),
                target_project: "openSUSE:Factory".to_string(),
                target_package: "foo".to_string(),
            }
        );
        let refusal = accept_action(&request(vec![change_devel("")])).unwrap_err();
        assert_eq!(
            refusal.single_gate,
            Some("change-devel"),
            "{}",
            refusal.detail
        );
        // A judged shape beside another action refuses in
        // the submit set: several actions state no shape.
        let refusal = accept_action(&request(vec![
            add_role(Some(("alice", "maintainer")), None),
            change_devel("bar"),
        ]))
        .unwrap_err();
        assert_eq!(refusal.single_gate, None, "{}", refusal.detail);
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
}
