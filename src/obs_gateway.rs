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
use bstr::ByteSlice;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{
    GiteaClient, GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution,
};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    ChangeDevelPayload, DeletePayload, FiledRequest, HistoryEntry, MaintainedInstance,
    MaintenanceBranchOptions, MaintenanceBranchResult, NamedRole, ObsClient, Owner, Request,
    RequestSearch, RevisionSpec, SrFiling, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, PullRequestClient, Submitted};
use std::borrow::Cow;
use std::collections::BTreeMap;

// Forge reads carry no freshcrab-side retry layer: geectl's
// HTTP client is the one retry layer (idempotent methods,
// transient statuses, `Retry-After` honoured on 429/503).
// An outer retry here stacked multiplicatively on geectl's
// (up to 12 HTTP attempts per logical read) and re-asked a
// throttling server on a 100/200 ms cadence. Callers that
// can defer do so on the returned error (queue backoff,
// next daemon cycle); they do not re-issue inline.

/// The forge operations the worker needs, as typed methods. The filing
/// methods take freshcrab's [`DryRun`]: in dry-run they record the
/// would-do plan (via geectl's own dry-run guard) and file nothing;
/// in live mode they file and return the filed submission. Maintenance
/// filing is one operation over both forges: the caller names the
/// forge in the target (OBS incident or Gitea pull request) and the
/// gateway files it through geectl's unified maintenance submission;
/// there is no silent fallback between forges.
/// The instance a label resolves to, for the worker URL and
/// credentials together: the label the entry carries is not the
/// key — an unlabeled entry resolves to the filing alias, and a
/// label naming the default alias on another URL resolves to that
/// alias without the default's plain credentials. `is_default` is
/// true only when the resolved instance is the filing (default)
/// instance: only then do the plain OBS credential names apply
/// (geectl's own resolver reads the plain variables for the
/// default URL only — see `resolve_obs_for_url` — so a worker
/// for another URL must never receive them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInstance {
    /// The alias the worker URL and credential variables select
    /// by: the filing alias for an unlabeled entry, the label
    /// itself for a tagged one.
    pub alias: String,
    /// True when the alias is literally configured in geectl's
    /// `[instances]` table. The synthesized `default` for the
    /// effective URL is not configured: geectl reads no
    /// `..._DEFAULT` variables for it, so credential selection
    /// must not treat a stray alias variable as its scope. A
    /// configured alias spelled `default` does read them.
    pub alias_configured: bool,
    /// True when the resolved instance is the filing (default)
    /// instance.
    pub is_default: bool,
    /// The OBS API URL the instance's client was built for,
    /// verified at construction: the alias alone never selects
    /// a server, because two instances can share an alias on
    /// different URLs. Empty when the gateway was never given
    /// a URL to verify.
    pub url: String,
}

/// The OBS credential sources, named in credential errors: the
/// geectl config file's `[instances]` table and the environment —
/// the plain pair, the per-instance alias variables, the `_FILE`
/// variants, and the API key. A failure can come from any of them,
/// so every credential error names all of them instead of only the
/// plain pair. One wording, shared by the invalid-credentials
/// error and the auth-rejected hints, so the two paths can never
/// drift on what the operator should check.
pub const OBS_CREDENTIAL_SOURCES: &str = "geectl config file, GEECTL_OBS_USERNAME/GEECTL_OBS_PASSWORD, GEECTL_OBS_USERNAME/GEECTL_OBS_SSH_KEY, GEECTL_OBS_*_<ALIAS>, _FILE variants, or GEECTL_OBS_APIKEY";

/// The refusal for a label with no OBS client: the instance is
/// not scannable from the configured instances, so the work
/// escalates instead of filing through another instance's
/// credentials. One constructor so `for_instance` and
/// `resolve_instance` can never desync on the wording.
pub(crate) fn no_obs_client_error(instance: &str) -> GeectlError {
    GeectlError::new(
        ErrorKind::ConfigError,
        format!(
            "no OBS client for instance {instance:?}: the instance is not scannable from the configured instances, so the filing escalates instead of filing through another instance's credentials"
        ),
    )
}

/// Inject an instance's recorded devel-packages credentials
/// into its OBS client for the Factory devel-packages index
/// read: geectl 0.4.2 reads that index as an authenticated
/// Gitea raw read on src.opensuse.org. The caller passes only
/// `Instance::devel_gitea_credentials` — the token enumeration
/// proved belongs to src.opensuse.org (the dual-host account:
/// production OBS host, src.opensuse.org as the configured
/// Gitea default) — never the instance's raw Gitea
/// credentials, whose host may be another Gitea server; a
/// token for another host is never forwarded to the index.
/// Only a Bearer token can authenticate the Gitea API: any
/// other shape (or none) leaves the client uninjected. The
/// index read then resolves strictly at consult time in
/// geectl, scoped to src.opensuse.org with the same dual-host
/// pairing: a token configured for that host succeeds;
/// without one, a plain token configured for another Gitea
/// default refuses `CredentialsNotForwarded`, and with no
/// plain token either the read refuses `MissingCredentials`.
/// A foreign OBS base never fetches the index.
pub fn with_devel_gitea_credentials<'a>(
    obs: ObsClient<'a>,
    gitea: Option<&geectl::auth::Credentials>,
) -> Result<ObsClient<'a>, GeectlError> {
    match gitea {
        Some(credentials @ geectl::auth::Credentials::Bearer { .. }) => {
            obs.with_gitea_credentials(credentials.clone())
        }
        _ => Ok(obs),
    }
}

/// A filing error: the geectl error that refused the filing, plus
/// the validator refusal it carries, if any. When geectl refuses a
/// filing on an error-severity validator finding, the rule id of the
/// first such finding travels with the error, so the submitter keys
/// its refusal streak on the rule without parsing the error string.
/// Any other filing error carries no rule.
#[derive(Debug, Clone)]
pub struct FilingError {
    pub error: GeectlError,
    pub validator_refusal_rule: Option<String>,
}

impl FilingError {
    /// A filing error carrying no validator refusal.
    pub fn from_error(error: GeectlError) -> Self {
        Self {
            error,
            validator_refusal_rule: None,
        }
    }
}

/// Run one filing call under the auth guard, in the filing
/// error shape: refused without presenting when a rejection is
/// already noted, and an `AuthFailed` filing is noted at the
/// presentation site.
fn guarded_filing<T>(call: impl FnOnce() -> Result<T, FilingError>) -> Result<T, FilingError> {
    if let Err(error) = crate::error::auth_guard() {
        return Err(FilingError::from_error(error));
    }
    let result = call();
    if let Err(filing) = &result {
        crate::error::note_geectl_auth_rejection(&filing.error);
    }
    result
}

/// A bounded anonymous source read. Callers cannot supply an origin or a raw URL.
pub struct PublicDisplayFile {
    url: String,
    limit: usize,
}

impl PublicDisplayFile {
    pub(crate) const MAX_BYTES: usize = 256 * 1024;

    pub(crate) fn new(
        project: &str,
        package: &str,
        name: &str,
        revision: &str,
        limit: usize,
    ) -> Option<Self> {
        if !(1..=Self::MAX_BYTES).contains(&limit)
            || revision.len() != 32
            || !revision.bytes().all(|b| b.is_ascii_hexdigit())
            || [project, package, name].iter().any(|s| {
                matches!(*s, "" | "." | "..")
                    || s.contains(['/', '\\', '%', '#'])
                    || s.chars().any(char::is_control)
            })
        {
            return None;
        }
        let url = geectl::url::UrlBuilder::new(geectl::obs::OBS_API_BASE)
            .ok()?
            .segment("public")
            .segment("source")
            .segment(project)
            .segment(package)
            .segment(name)
            .query("rev", revision)
            .build();
        Some(Self { url, limit })
    }

    pub fn url(&self) -> &str {
        &self.url
    }
    pub fn limit(&self) -> usize {
        self.limit
    }
}

/// The credential-presenting seam. The production gateway
/// (`GeectlObsGateway`) runs every credential-presenting method
/// under the auth guard: refused without presenting once a
/// rejection is noted this cycle, and an `AuthFailed` answer
/// noted at the site — so no caller sequence can present a
/// rejected credential again within an item. The local
/// routing/identity answers and the anonymous public read are
/// not guarded.
pub trait ObsGateway {
    /// The gateway view for one instance alias: filings and
    /// reads for work tagged with that instance go through its
    /// own client. An empty label is explicitly default work: it
    /// resolves to the default instance's view when one exists,
    /// else to the gateway's own (default) client. A label naming
    /// the default alias resolves the same way. Any other alias
    /// with no client is an error, never a fallback to the
    /// default client: a filing routed through another
    /// instance's credentials would land on the wrong build
    /// service. A gateway built for a single client has only
    /// that client: an empty label routes to it, as does a label
    /// naming the default alias — the single client IS the
    /// default client. Any other named alias is an error: an
    /// empty scan never silently routes tagged work through the
    /// default client.
    fn for_instance(&self, instance: &str) -> Result<&dyn ObsGateway, GeectlError>;
    /// Resolve `instance` to the alias the worker URL and
    /// credentials select by, with whether the plain default
    /// credentials apply: the same routing as [`for_instance`],
    /// answered as data. An empty label resolves to the filing
    /// alias (or the default client when none is known); a label
    /// naming the default alias on another URL resolves to that
    /// alias with `is_default` false, so the worker receives the
    /// alias's own variables and never the plain pair. A view
    /// answers with the instance it was resolved for. A label
    /// with no client is an error, like [`for_instance`]: the
    /// caller fails closed instead of routing through another
    /// instance's credentials.
    fn resolve_instance(&self, instance: &str) -> Result<ResolvedInstance, GeectlError>;
    /// The acting OBS login on this view's client: the Basic or
    /// Signature username the view authenticates as, for the
    /// branch project and the forward self-check. None when the
    /// selected credentials provide no username (a bearer token
    /// alone authenticates but provides no username, a configured
    /// API key in the same credential scope takes precedence over
    /// username credentials in that scope, and an
    /// anonymous view names none): the caller then has no login
    /// to prove, never another instance's.
    fn acting_login(&self) -> Option<String>;
    /// The endpoint of the Gitea instance this view reads
    /// maintainership through: the endpoint of its Gitea
    /// client's base URL -- scheme, host and effective port --
    /// as the tri-state, or None when the view carries no Gitea
    /// client. The tri-state stays distinct: an unparsable
    /// client base is `Malformed`, never `None`, so a caller
    /// cannot mistake it for no binding. A caller holding a
    /// scmsync URL binds its endpoint against this before
    /// reusing the view's maintainership -- a URL on another
    /// endpoint must not read (or 404 into an abstain on) this
    /// instance's file for that repo, and a named URL with no
    /// provable client identity defers, never reads.
    fn gitea_endpoint(&self) -> Option<ScmsyncEndpoint>;
    /// The packages a branch subproject holds, for the
    /// per-submission subproject collision check
    /// (`Worker::resolve_branch_project`): `None` when the project
    /// does not exist (a 404 reads as unoccupied, never an error),
    /// `Some(packages)` when it does — the entry names, exactly as
    /// the project listing carries them (multibuild flavors are
    /// separate `package:flavor` entries). A failed read is an
    /// error: the caller escalates instead of guessing whether the
    /// subproject is free.
    fn branch_subproject_packages(&self, project: &str)
    -> Result<Option<Vec<String>>, GeectlError>;
    fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError>;
    /// The Factory packages whose devel is this pair — the current
    /// reverse mapping (`devel_project` answers Factory-to-devel
    /// for one name; this answers devel-to-Factory for the pair):
    /// the names Factory currently holds this source under. A
    /// rename from a previous devel name leaves its forwards under
    /// that name, invisible to a source-package search, but the
    /// live mapping still names the pair — so a held-under-other-
    /// name check that only reads forwards would miss it. Sorted,
    /// deduplicated, Factory only. A failed read is an error, never
    /// an empty list: an unread mapping must not read as unheld.
    fn factory_packages_for_devel(
        &self,
        devel_project: &str,
        devel_package: &str,
    ) -> Result<Vec<String>, GeectlError>;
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
    /// Whether the source revision of a declined forward still
    /// carries the package's current tree: true when the revision
    /// is the current srcmd5 or expands to the current files, so
    /// the package has not changed since the decline. A declined
    /// revision that no longer carries the tree means the decline
    /// is fixed. No revision reads nothing and is not carried; an
    /// absent package is not carried either. An unparsable
    /// revision, or a revision whose listing cannot be read,
    /// fails closed with an error instead of guessing.
    fn source_revision_carries_current(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<bool, GeectlError>;
    /// The package's history, newest first: the first revision's
    /// request id names the request that filed the package. The
    /// forward evaluation reads it for new-to-Factory packages
    /// only.
    fn package_log(&self, project: &str, package: &str) -> Result<Vec<HistoryEntry>, GeectlError>;
    /// Current, authenticated listing, not proof of public visibility. Resolve
    /// the public instance first and pin subsequent reads to this listing's srcmd5.
    fn display_listing(
        &self,
        _project: &str,
        _package: &str,
    ) -> Option<geectl::obs::DirectoryListing> {
        None
    }
    /// Fetch only the pinned public file, anonymously, without redirects and
    /// within its limit. The caller must check size and MD5 against the listing,
    /// validated bytes against both snapshots, and branch files against the gate.
    fn public_display_bytes(&self, _file: &PublicDisplayFile) -> Option<Vec<u8>> {
        None
    }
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
    ) -> Result<Option<FiledRequest>, FilingError>;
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
    ) -> Result<Option<FiledRequest>, FilingError>;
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
    /// identity either way. The listing is read complete through
    /// geectl's paged tree read: a cut or inconsistent listing
    /// fails instead of stamping a tree that omits files. Needs
    /// the Gitea arm; without one it fails closed.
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
    /// None in dry-run. The admin operation has no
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
    /// live mode, None in dry-run. The admin operation has no
    /// production caller yet (a caller is a separate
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
    display_client: std::sync::OnceLock<Option<geectl::http::UreqClient>>,
    gitea: Option<&'a GiteaClient<'a>>,
    /// One gateway view per scannable instance, keyed by instance
    /// alias: each view files and reads through that instance's
    /// own client. Empty on a gateway built for a single client,
    /// which routes every call through itself.
    by_instance: BTreeMap<String, GeectlObsGateway<'a>>,
    /// The alias an empty instance label resolves to: entries
    /// written before the queue carried an instance tag have no
    /// label and file through the default instance's client.
    /// None when the pipeline could not determine a filing
    /// instance; an unlabeled entry then files through the
    /// gateway's own (default) client, which is the default
    /// instance's client by construction.
    default_alias: Option<String>,
    /// Whether `default_alias` is literally configured in
    /// geectl's `[instances]` table, as opposed to the
    /// synthesized `default` for the effective URL. Carried
    /// into every root resolution of the default instance so
    /// credential selection never reads `..._DEFAULT`
    /// variables for a synthesized alias.
    default_alias_configured: bool,
    /// The instance this gateway resolves to, when it IS a
    /// per-instance view: the alias and default-ness
    /// [`from_instance_clients`] stamped at construction. None
    /// on the root gateway, which resolves labels through
    /// `by_instance` instead. A view answers
    /// [`resolve_instance`] from this field: it holds no alias
    /// map of its own, so without it the view could not say
    /// which instance it is.
    resolved: Option<ResolvedInstance>,
    /// The OBS API URL the gateway's own (default) client was
    /// built for, pinned by the pipeline at construction: the
    /// URL the filing client actually talks to. None when no
    /// URL was ever pinned; a resolution from such a gateway
    /// reports an empty URL rather than one it did not verify.
    obs_url: Option<String>,
}

impl<'a> GeectlObsGateway<'a> {
    pub fn new(obs: &'a ObsClient<'a>) -> Self {
        GeectlObsGateway {
            obs,
            display_client: Default::default(),
            gitea: None,
            by_instance: BTreeMap::new(),
            default_alias: None,
            default_alias_configured: false,
            resolved: None,
            obs_url: None,
        }
    }

    /// A gateway routing filings by instance alias: one view per
    /// scannable instance, each holding that instance's own
    /// client, plus the default client for the gateway itself.
    /// The Gitea client attaches to the gateway itself and to
    /// every view, so a view that is not the filing alias
    /// evaluates its forwards instead of deferring them for a
    /// missing arm — but a scmsync read serves only the server
    /// the scmsync URL names (see `scmsync_endpoint` and
    /// `bind_scmsync_endpoint`): a URL naming another server
    /// abstains before any read, never answered from this
    /// client's server.
    pub fn from_instance_clients(
        default_obs: &'a ObsClient<'a>,
        clients: impl IntoIterator<Item = (String, String, bool, &'a ObsClient<'a>)>,
        default_alias: Option<(String, bool)>,
        gitea: Option<&'a GiteaClient<'a>>,
    ) -> Self {
        let (default_alias, default_alias_configured) = match default_alias {
            Some((alias, configured)) => (Some(alias), configured),
            None => (None, false),
        };
        let mut by_instance = BTreeMap::new();
        for (alias, url, alias_configured, client) in clients {
            let mut view = GeectlObsGateway::new(client);
            // The view IS this alias: stamp the resolution it
            // answers with, so the worker URL and credentials
            // select together from the resolved client. Only
            // the filing alias's view is the default instance —
            // a view literally named `default` on another URL
            // is not, so its worker never receives the plain
            // default credentials.
            view.resolved = Some(ResolvedInstance {
                alias: alias.clone(),
                alias_configured,
                is_default: Some(alias.as_str()) == default_alias.as_deref(),
                url,
            });
            // The maintenance Gitea client attaches to every
            // view, so a production view that is not the filing
            // alias evaluates its forwards instead of deferring
            // them for a missing arm. The attachment alone
            // serves nothing: a scmsync read is bound to the
            // URL's endpoint (see `scmsync_endpoint` and `bind_scmsync_endpoint`), so a
            // view reads only its own server's repos through it.
            if let Some(gitea) = gitea {
                view = view.with_gitea(gitea);
            }
            by_instance.insert(alias, view);
        }
        GeectlObsGateway {
            obs: default_obs,
            display_client: Default::default(),
            gitea,
            by_instance,
            default_alias,
            default_alias_configured,
            resolved: None,
            obs_url: None,
        }
    }

    /// Attach the Gitea client the maintenance Gitea arm files and
    /// reads through. The pipeline wires the sole buildable Gitea
    /// instance here; without it the Gitea arm fails closed instead
    /// of filing to the wrong forge.
    pub fn with_gitea(mut self, gitea: &'a GiteaClient<'a>) -> Self {
        self.gitea = Some(gitea);
        self
    }

    /// Pin the OBS API URL the gateway's own client was built
    /// for: the pipeline knows it from the filing client, and
    /// the client itself exposes no URL to read back. A
    /// resolution from the root gateway reports this URL for
    /// the default instance, so callers can bind the filing
    /// identity to the verified server instead of the alias.
    pub fn with_obs_url(mut self, url: String) -> Self {
        self.obs_url = Some(url);
        self
    }

    /// The root gateway's resolution of the default instance:
    /// the filing alias when one is known, else the synthesized
    /// `default` — which is never a configured alias, so its
    /// `alias_configured` is false and no `..._DEFAULT`
    /// variable is read for it.
    fn default_resolved(&self, url: String) -> ResolvedInstance {
        ResolvedInstance {
            alias: self
                .default_alias
                .clone()
                .unwrap_or_else(|| "default".to_string()),
            alias_configured: self.default_alias.is_some() && self.default_alias_configured,
            is_default: true,
            url,
        }
    }

    /// The verified OBS URL of the gateway's own (default)
    /// client, when the pipeline pinned it: empty when no URL
    /// was ever given, so a resolution without a pinned URL
    /// never claims a URL it did not verify.
    fn root_url(&self) -> String {
        self.obs_url.clone().unwrap_or_default()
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
pub(crate) fn missing_gitea_arm() -> GeectlError {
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

/// What a scmsync URL's endpoint is: a well-formed endpoint,
/// a bare path (no host at all), or a malformed explicit host.
/// The three cases must stay distinct: a bare path names no
/// endpoint and is read as-is, but a malformed host names an
/// endpoint that cannot be spelled — collapsing it to "no
/// endpoint" would let a caller read through a client the URL
/// never named, and collapsing it to a kept-whole string would
/// let it compare equal to the same garbage spelled in config.
/// Callers fail closed on `Malformed`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScmsyncEndpoint {
    /// A well-formed endpoint: `scheme://host[:port]` for a
    /// `scheme://` URL, or the bare host of a scp-like URL.
    Named(String),
    /// A bare OBS path (`devel:foo/foo`): no host, no endpoint.
    BarePath,
    /// An explicit host that is malformed: a bracket that never
    /// closes, garbage after a closing bracket, an empty host,
    /// an invalid port, or a `user@host` with no separator
    /// colon.
    Malformed,
}

impl ScmsyncEndpoint {
    /// The endpoint string when the URL names a well-formed one.
    pub fn named(self) -> Option<String> {
        match self {
            ScmsyncEndpoint::Named(endpoint) => Some(endpoint),
            _ => None,
        }
    }
}

/// The verdict when a named scmsync endpoint is bound against
/// the Gitea client it would read maintainership through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScmsyncBinding {
    /// The client endpoint is proven to be the URL's endpoint.
    Bound,
    /// The client endpoint is proven but is a different endpoint:
    /// the client endpoint it proved.
    Mismatch(String),
    /// The client names no provable endpoint: no client, or its
    /// base URL is malformed or names no endpoint.
    Unproven,
}

/// Bind a named scmsync endpoint against the Gitea client it
/// would read through: only a proven match binds. A proven
/// mismatch and a missing client identity both refuse -- the
/// caller defers, never reads through an endpoint the URL did
/// not name. The two refusals stay distinct so the caller can
/// report which one deferred the leg.
pub fn bind_scmsync_endpoint(
    url_endpoint: &str,
    client_endpoint: Option<ScmsyncEndpoint>,
) -> ScmsyncBinding {
    match client_endpoint {
        Some(ScmsyncEndpoint::Named(client)) if client.as_str() == url_endpoint => {
            ScmsyncBinding::Bound
        }
        Some(ScmsyncEndpoint::Named(client)) => ScmsyncBinding::Mismatch(client),
        _ => ScmsyncBinding::Unproven,
    }
}

/// The URL without a query or fragment: the first `?` or `#`
/// ends the input, in every URL form. `?` and `#` cannot appear
/// in an OBS project or package name, so they never belong to
/// the endpoint or the coordinates — and a URL-valued suffix
/// carries its own `://`, which would otherwise read as a
/// scheme delimiter and misclassify the URL. Endpoint and
/// coordinates are both parsed from this suffix-free input (see
/// [`scmsync_endpoint`], [`scmsync_path`]).
fn strip_url_suffix(url: &str) -> &str {
    match url.find(['?', '#']) {
        Some(at) => &url[..at],
        None => url,
    }
}

/// True when a `[user@]host[:port]` authority names a bracketed
/// host that is malformed: the bracket never closes, or garbage
/// follows the closing bracket instead of an optional `:port`.
/// Such a host is not a host at all: it must never compare equal
/// to a well-formed endpoint, and must never be read as a bare
/// path either.
fn bracket_host_malformed(hostport: &str) -> bool {
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.find(']') {
            Some(close) => {
                let after = &hostport[close + 2..];
                !(after.is_empty() || after.starts_with(':'))
            }
            None => true,
        };
    }
    false
}

/// The endpoint of a scmsync URL: the scheme, host and effective
/// port of a `scheme://` URL (`https://forge` and
/// `https://forge:443` are the same endpoint; `http://forge:80`
/// is a different one -- the scheme is part of the identity, per
/// geectl's same_api_url), or the bare host of a scp-like URL,
/// which names no scheme and no port. Two instances on one host
/// with different ports are different endpoints and must never
/// share maintainership; a default port spelled out names the
/// same endpoint as the bare host (`:443` for https, `:80` for
/// http) -- the effective port is what compares. A leading-zero
/// spelling (`:0443`) is the same port as `:443`: the parsed
/// number formats, never the original spelling. A bracketed IPv6
/// host is kept whole: the colons inside `[2001:db8::1]` are
/// address data, never a port separator, so two addresses in one
/// prefix never collapse to the same host. Scheme and host are
/// lowercased: DNS hosts are case-insensitive, so the identity
/// compares with plain equality. An scp-like URL carries no
/// scheme, so its endpoint is the bare host: it matches no
/// `scheme://` endpoint, and a scmsync URL in that form reports
/// partial coverage instead of reading through an endpoint it
/// cannot prove is the same service.
///
/// Endpoint and coordinates are parsed from the same suffix-free
/// input: a query or fragment is stripped first, so a URL-valued
/// suffix (`?next=https://...`) can neither masquerade as a
/// scheme nor smuggle its host into the endpoint.
pub fn scmsync_endpoint(url: &str) -> ScmsyncEndpoint {
    let url = strip_url_suffix(url);
    if let Some((scheme, rest)) = url.split_once("://") {
        let authority = rest.split('/').next().unwrap_or("");
        let hostport = authority.rsplit('@').next().unwrap_or(authority);
        if hostport.is_empty() || bracket_host_malformed(hostport) {
            return ScmsyncEndpoint::Malformed;
        }
        let (host, port) = split_host_port(hostport);
        if host.is_empty() {
            return ScmsyncEndpoint::Malformed;
        }
        // A port is a 16-bit number: non-numeric text and an
        // out-of-range value are both malformed, not an
        // endpoint a client could ever spell. The parsed number
        // is what formats: a leading-zero spelling (`:0443`) is
        // the same port as `:443`, never a different endpoint.
        let port = match port.filter(|port| !port.is_empty()) {
            Some(port) => match port.parse::<u16>() {
                Ok(port) => Some(port),
                Err(_) => return ScmsyncEndpoint::Malformed,
            },
            None => None,
        };
        // The effective port is what compares: a default port
        // spelled out names the same endpoint as the bare host.
        // The rule mirrors geectl's same_api_url -- its
        // split_api_url and effective_port are not exported,
        // so only the default-port rule lives here, not the
        // parsing.
        let scheme = scheme.to_ascii_lowercase();
        let port = port.or(match scheme.as_str() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        });
        return ScmsyncEndpoint::Named(match port {
            Some(port) => format!("{scheme}://{}:{port}", host.to_ascii_lowercase()),
            None => format!("{scheme}://{}", host.to_ascii_lowercase()),
        });
    }
    if let Some((prefix, _)) = scp_split(url)
        && (prefix.contains('@') || prefix.contains('.'))
    {
        let hostport = prefix.rsplit('@').next().unwrap_or(prefix);
        if hostport.is_empty() || bracket_host_malformed(hostport) {
            return ScmsyncEndpoint::Malformed;
        }
        let host = host_without_port(hostport);
        return if host.is_empty() {
            ScmsyncEndpoint::Malformed
        } else {
            ScmsyncEndpoint::Named(host.to_ascii_lowercase())
        };
    }
    // No separator colon: a string that still names a user (`@`)
    // or a bracketed host (`[`) before its first `/` attempted an
    // explicit host and failed — it is malformed, not a bare path.
    // A bare path never carries either: an OBS project name
    // contains neither `@` nor `[`.
    if url
        .split('/')
        .next()
        .is_some_and(|head| head.contains('@') || head.contains('['))
    {
        return ScmsyncEndpoint::Malformed;
    }
    ScmsyncEndpoint::BarePath
}

/// The host and explicit port of a `[user@]host[:port]`
/// authority: a bracketed IPv6 host runs to its closing
/// bracket, so the colons inside `[2001:db8::1]` are address
/// data, never a port separator. The caller rejects a
/// malformed bracketed host first (see
/// [`bracket_host_malformed`]); the keep-whole branches below
/// are the second layer, so a malformed authority can never
/// compare equal to a well-formed host even if it reaches
/// this split.
fn split_host_port(hostport: &str) -> (&str, Option<&str>) {
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.find(']') {
            Some(close) => {
                let after = &hostport[close + 2..];
                if after.is_empty() || after.starts_with(':') {
                    let host = &hostport[..close + 2];
                    (host, after.strip_prefix(':'))
                } else {
                    // Garbage after the closing bracket is
                    // malformed: the whole authority is kept as
                    // the host with no port, so it can never
                    // compare equal to a well-formed host.
                    (hostport, None)
                }
            }
            None => (hostport, None),
        };
    }
    match hostport.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (hostport, None),
    }
}

/// The host of a `[user@]host[:port]` authority without its
/// port: a bracketed IPv6 host runs to its closing bracket.
/// The caller rejects a malformed bracketed host first (see
/// [`bracket_host_malformed`]); the keep-whole branches below
/// are the second layer. In scp form the separator colon was
/// already cut, so anything after the bracket is garbage, not
/// a port.
fn host_without_port(hostport: &str) -> &str {
    if let Some(rest) = hostport.strip_prefix('[') {
        return match rest.find(']') {
            Some(close) => {
                if hostport[close + 2..].is_empty() {
                    &hostport[..close + 2]
                } else {
                    hostport
                }
            }
            None => hostport,
        };
    }
    hostport.split(':').next().unwrap_or(hostport)
}

/// Split a scp-like URL at its separator colon: the colon after
/// the host, not a colon inside a bracketed IPv6 host
/// (`git@[2001:db8::1]:owner/repo` separates after the bracket).
/// A `[` before the first colon opens the bracketed host; any
/// other `[` is path data and the first colon separates.
fn scp_split(url: &str) -> Option<(&str, &str)> {
    let first_colon = url.find(':')?;
    if let Some(open) = url.find('[')
        && open < first_colon
        && let Some(close) = url[open..].find(']')
    {
        let after = open + close + 1;
        return url[after..]
            .find(':')
            .map(|i| (&url[..after + i], &url[after + i + 1..]));
    }
    url.split_once(':')
}

/// The owner/repo of a scmsync URL: the last two path segments,
/// without a trailing `.git`. An unparsable URL fails the gate
/// closed — the git leg cannot be resolved, so it is unknown, not
/// absent.
///
/// Only the path segments travel verbatim, so an OBS project name
/// keeps its colon: `https://src.opensuse.org/devel:foo/foo` is
/// owner `devel:foo`, repo `foo`. A colon inside the path is never
/// a separator — flattening it drops the project segment and the
/// downstream repo read 404s on the mangled coordinate. The colon
/// lives in the owner position only: a colon in the last segment
/// is malformed (`a.b/c:d` is not owner `a.b`, repo `c:d`) and
/// fails closed, since a package name never contains one.
pub fn scmsync_owner_repo(url: &str) -> Option<(String, String)> {
    let path = scmsync_path(url)?;
    let path = path.strip_suffix(".git").unwrap_or(&path);
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    let repo = segments.next_back()?;
    let owner = segments.next_back()?;
    // A colon in the repo is malformed, not a pair: the repo is an
    // OBS package name, which never contains one — a colon belongs
    // to the project (owner) position. Without this, `a.b/c:d`
    // yields the bogus pair ("a.b", "c:d") and the git leg reads a
    // repo that cannot exist. Fail closed instead.
    if repo.contains(':') {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

/// The path of a scmsync URL, parsed by `gix-url` — git's own URL
/// grammar — so the scheme, userinfo, host, port and scp-like
/// `user@host:path` forms are the library's job, not string
/// splits. A query or fragment never reaches the repo name, in
/// any form: the first `?` or `#` ends the path before
/// classification and parsing, so the same URL spells the same
/// owner/repo whichever form it arrives in — the library never
/// sees a suffix, and a URL-valued suffix never masquerades as a
/// scheme. An scp-like IPv6 literal fails closed: git requires
/// `ssh://` for IPv6, and OBS emits DNS hostnames.
///
/// A bare `devel:foo/foo` never reaches the library either.
/// Git reads `devel` as a host there (`git ls-remote devel:foo/foo`
/// fails resolving host `devel`), but an OBS scmsync URL spells a
/// project that way, and the project name — colon included — is
/// the owner. So a bare string whose first colon names neither a
/// user (`@`), a dotted host, nor a bracketed host is a path, not
/// `host:path`, and travels verbatim. That routing is the OBS domain
/// rule, not URL parsing: everything else with a scheme or a
/// host goes through the library. A non-UTF-8 path fails closed.
pub fn scmsync_path(url: &str) -> Option<Cow<'_, str>> {
    // A query or fragment never reaches classification or parsing:
    // `?` and `#` cannot appear in an OBS project or package name,
    // so the first of either ends the path. Stripping first matters
    // because a URL-valued suffix carries its own `://`: classifying
    // the whole input reads that as a scheme delimiter, so
    // `devel:foo/foo.git?next=https://example.org/x` falls through
    // to the library and misparses instead of staying the bare path
    // `devel:foo/foo.git`.
    let url = strip_url_suffix(url);
    // A bracketed host without a scheme is scp-like IPv6, which
    // git does not accept (ssh:// is required there). gix-url
    // 0.41 parses some of these forms, so reject them here:
    // coordinates from a form git refuses must fail closed.
    if !url.contains("://")
        && url
            .split('/')
            .next()
            .is_some_and(|head| head.starts_with('[') || head.contains("@["))
    {
        return None;
    }
    if is_bare_obs_path(url) {
        Some(Cow::Borrowed(url))
    } else {
        let parsed = gix_url::parse(bstr::BStr::new(url.as_bytes())).ok()?;
        Some(Cow::Owned(parsed.path.to_str().ok()?.to_string()))
    }
}

/// True when `url` is a bare OBS path, not a git URL: no scheme,
/// and its first colon — if any — names neither a user, a dotted
/// host, nor a bracketed host, so the colon is project data
/// (`devel:foo/foo`), not a `host:path` separator. A bracketed host
/// literal is never a bare path: an OBS project name cannot contain
/// `[`, so `[::1]:pool/foo` is a host coordinate, never a bare
/// path returning a host-prefixed owner. `scmsync_path` rejects
/// the scp-like form (git requires `ssh://` there); the schemed
/// form goes to the library.
fn is_bare_obs_path(url: &str) -> bool {
    if url.contains("://") || url.starts_with('[') {
        return false;
    }
    match url.split_once(':') {
        Some((prefix, _)) => {
            !prefix.contains('@') && !prefix.contains('.') && !prefix.contains('[')
        }
        None => true,
    }
}

/// The warning-severity findings of a filing, rendered one line
/// each (`warning: rule: message`). Error-severity findings refuse
/// the filing inside geectl, so a filed change carries only
/// warnings — the operator's signal that the filed change is worth
/// a look, surfaced on the filing log rather than dropped.
fn validator_warnings(findings: &[geectl::validators::Finding]) -> Vec<String> {
    findings
        .iter()
        .filter(|finding| matches!(finding.severity, geectl::validators::Severity::Warning))
        .map(|finding| finding.render())
        .collect()
}

/// The filing-log lines for a filing's warning-severity findings,
/// one per warning (`validator warning filing <src>:<pkg> ->
/// <target>: warning: <rule>: <message>`). Both filing entry
/// points print these: in dry-run geectl notes the findings on
/// the plan itself, but live the filing log is the only place a
/// warning surfaces — a forward that prints nothing drops the
/// signal the submit path keeps.
fn filing_warning_lines(
    payload: &SrPayload,
    findings: &[geectl::validators::Finding],
) -> Vec<String> {
    validator_warnings(findings)
        .into_iter()
        .map(|warning| {
            format!(
                "validator warning filing {}:{} -> {}: {}",
                payload.source_project(),
                payload.source_package(),
                payload.target_project(),
                warning
            )
        })
        .collect()
}

/// Surface a filing's warning-severity findings on the filing
/// log: the one surfacing rule the submit and forward entry
/// points both read. The filing went through (live, or planned
/// in dry-run): surface its warning-severity findings, which
/// nothing else reads — error findings refuse the filing inside
/// geectl, so only warnings can reach here. A failed filing
/// returns its error unchanged; the refusal is the signal, and
/// no warning is surfaced from it. The lines surfaced are
/// returned (empty on Err), so the Ok/Err split is observable
/// to tests — the eprintln output itself is not.
/// The validator refusal a failed filing carries, if any: the
/// rule id of the first error-severity finding in the filing's
/// report. The report is populated on the refusal path, so a
/// refusal on an error finding names its rule; any other failure
/// carries no rule, and the streak resets (fail-closed toward
/// retry, never escalation).
fn filing_refusal_rule(filing: &SrFiling<'_>) -> Option<String> {
    filing
        .validator_report()
        .findings
        .iter()
        .find(|finding| finding.severity == geectl::validators::Severity::Error)
        .map(|finding| finding.rule.to_string())
}

fn surface_filing_warnings<E>(
    filing: &SrFiling<'_>,
    payload: &SrPayload,
    result: &Result<Option<FiledRequest>, E>,
) -> Vec<String> {
    let lines = if result.is_ok() {
        filing_warning_lines(payload, &filing.validator_report().findings)
    } else {
        Vec::new()
    };
    for line in &lines {
        eprintln!("{line}");
    }
    lines
}

impl ObsGateway for GeectlObsGateway<'_> {
    fn for_instance(&self, instance: &str) -> Result<&dyn ObsGateway, GeectlError> {
        // A view answers for the instance it was resolved for:
        // the worker it was resolved for selects its client from
        // this, never from the raw entry label — so a view asked
        // about its own alias answers itself, from the same
        // stamped resolution `resolve_instance` answers with.
        // Any other named alias has no client here, so it errors
        // instead of silently filing through the wrong instance.
        if let Some(resolved) = &self.resolved {
            if instance.is_empty() || instance == "default" || instance == resolved.alias {
                return Ok(self);
            }
            return Err(no_obs_client_error(instance));
        }
        if self.by_instance.is_empty() {
            // One client only: explicitly default work routes to
            // it, as does a label naming the default alias — the
            // single client IS the default client. Any other named
            // alias has no client here, so it errors instead of
            // silently filing through the default.
            if instance.is_empty()
                || instance == "default"
                || Some(instance) == self.default_alias.as_deref()
            {
                return Ok(self);
            }
            return Err(no_obs_client_error(instance));
        }
        if instance.is_empty() {
            // Explicitly default work: the default view when one
            // exists, else the gateway's own (default) client —
            // a default with only legacy credentials has no view
            // of its own, and its routine work must not strand.
            if let Some(alias) = &self.default_alias
                && let Some(view) = self.by_instance.get(alias)
            {
                return Ok(view);
            }
            return Ok(self);
        }
        match self.by_instance.get(instance) {
            Some(view) => Ok(view),
            // A label naming the default alias is explicitly
            // default work too: it takes the default client when
            // no view exists for it.
            None if Some(instance) == self.default_alias.as_deref() => Ok(self),
            None => Err(no_obs_client_error(instance)),
        }
    }
    fn resolve_instance(&self, instance: &str) -> Result<ResolvedInstance, GeectlError> {
        // A view answers with the instance it was resolved for:
        // the worker it was resolved for selects its URL and
        // credentials from this, never from the raw entry label.
        if let Some(resolved) = &self.resolved {
            return Ok(resolved.clone());
        }
        // The root gateway: the same routing as `for_instance`,
        // answered as data. The default alias is the filing
        // alias when one is known, else the synthesized
        // `default`; `default_resolved` preserves whether that
        // alias was actually configured. A view's stamped
        // resolution is returned as stamped, so its configured
        // flag and URL travel with the alias.
        if self.by_instance.is_empty() {
            // One client only: it IS the default client.
            if instance.is_empty()
                || instance == "default"
                || Some(instance) == self.default_alias.as_deref()
            {
                return Ok(self.default_resolved(self.root_url()));
            }
            return Err(no_obs_client_error(instance));
        }
        if instance.is_empty() {
            // Explicitly default work: the filing alias's view
            // when one exists, else the gateway's own (default)
            // client.
            if let Some(alias) = &self.default_alias
                && let Some(view) = self.by_instance.get(alias)
                && let Some(resolved) = &view.resolved
            {
                return Ok(resolved.clone());
            }
            return Ok(self.default_resolved(self.root_url()));
        }
        if let Some(view) = self.by_instance.get(instance)
            && let Some(resolved) = &view.resolved
        {
            return Ok(resolved.clone());
        }
        // A label naming the default alias is explicitly default
        // work too: it takes the default client when no view
        // exists for it.
        if Some(instance) == self.default_alias.as_deref() {
            return Ok(self.default_resolved(self.root_url()));
        }
        Err(no_obs_client_error(instance))
    }
    fn acting_login(&self) -> Option<String> {
        self.obs.credentials().username().map(str::to_string)
    }
    fn gitea_endpoint(&self) -> Option<ScmsyncEndpoint> {
        self.gitea.map(|gitea| scmsync_endpoint(gitea.base_url()))
    }
    fn branch_subproject_packages(
        &self,
        project: &str,
    ) -> Result<Option<Vec<String>>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // The credentialed route reads the subproject as its owner
            // sees it: the public listing 404s on a project that exists
            // but is not publicly visible, which would read as
            // unoccupied.
            match self.obs.list_packages(project) {
                Ok(packages) => Ok(Some(packages)),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e),
            }
        })
    }
    fn devel_project(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Option<(String, String)>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // geectl returns the record; the gateway's contract is the pair.
            self.obs
                .devel_project(project, package)
                .map(|record| record.map(|r| (r.project, r.package)))
        })
    }

    fn factory_packages_for_devel(
        &self,
        devel_project: &str,
        devel_package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // geectl searches every project; only the Factory matches
            // name this source's Factory packages (see `devel_packages`
            // in geectl for the same filter).
            let mut names: Vec<String> = self
                .obs
                .search_packages_by_devel_package(devel_project, devel_package)?
                .into_iter()
                .filter(|match_| match_.project.as_str() == crate::factory::FACTORY_PROJECT)
                .map(|match_| match_.name)
                .collect();
            names.sort();
            names.dedup();
            Ok(names)
        })
    }

    fn resolve_changelog_target_server(
        &self,
        own: &str,
        package: &str,
        devel: Option<(&str, &str)>,
    ) -> Result<Option<(String, String)>, GeectlError> {
        crate::error::guarded_geectl(|| {
            // The gateway's contract is the borrowed pair; geectl's fn
            // takes the owned pair.
            geectl::changelog::target::resolve_changelog_target_server(
                self.obs,
                own,
                package,
                devel.map(|(project, package)| (project.to_string(), package.to_string())),
            )
        })
    }

    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.devel_version(package))
    }

    fn has_open_sr(&self, package: &str) -> Result<bool, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.has_open_sr(package))
    }

    fn owners(&self, project: &str, package: &str) -> Result<Vec<Owner>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.owners(project, package))
    }

    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.group_members(group))
    }

    fn reviewer_role(&self, project: &str, package: &str) -> Result<ReviewerRole, GeectlError> {
        crate::error::guarded_geectl(|| {
            let project_meta = self.obs.project_meta(project)?;
            let package_meta = match self.obs.package_meta(project, package) {
                Ok(meta) => Some(meta),
                Err(e) if e.kind() == ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let has_reviewer =
                |roles: &[NamedRole]| roles.iter().any(|role| role.role == "reviewer");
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
        })
    }

    fn package_scmsync(&self, project: &str, package: &str) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.package_scmsync(None, project, package))
    }

    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            gitea.maintainership(owner, repo)
        })
    }

    fn workflow_reviewers(&self, owner: &str, repo: &str) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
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
        })
    }

    fn show_request(&self, id: &str) -> Result<Request, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.show_request(id))
    }

    fn open_requests_for_package(
        &self,
        project: &str,
        package: &str,
    ) -> Result<Vec<String>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.open_requests_for_package(project, package))
    }

    fn search_requests(&self, search: &RequestSearch) -> Result<Vec<Request>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.search_requests(search))
    }

    fn source_revision_carries_current(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<bool, GeectlError> {
        crate::error::guarded_geectl(|| {
            self.obs
                .source_revision_carries_current(project, package, rev)
        })
    }

    fn package_log(&self, project: &str, package: &str) -> Result<Vec<HistoryEntry>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.package_log(project, package, None, None))
    }

    fn source_file(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<RevisionSpec>,
    ) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.cat(project, package, file, rev))
    }
    fn display_listing(
        &self,
        project: &str,
        package: &str,
    ) -> Option<geectl::obs::DirectoryListing> {
        // Authenticated listing: refused without presenting
        // once a rejection is noted, and a rejection here is
        // noted instead of swallowed into None. The anonymous
        // public read below is not guarded.
        if crate::error::auth_rejection_noted() {
            return None;
        }
        match self.obs.list_files(project, package, None, false) {
            Ok(listing) => Some(listing),
            Err(error) => {
                crate::error::note_geectl_auth_rejection(&error);
                None
            }
        }
    }
    fn public_display_bytes(&self, file: &PublicDisplayFile) -> Option<Vec<u8>> {
        use geectl::http::{HttpClient, Timeout, UreqClient};
        use std::time::Duration;

        self.display_client
            .get_or_init(|| {
                let timeout = Timeout::new(
                    Duration::from_secs(2),
                    Duration::from_secs(3),
                    Duration::from_secs(5),
                )
                .ok()?;
                UreqClient::new(timeout).ok()
            })
            .as_ref()?
            .get_bytes_with_headers(
                file.url(),
                &geectl::auth::Credentials::None,
                &[],
                file.limit(),
            )
            .ok()
    }

    fn source_files(
        &self,
        project: &str,
        package: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_files(project, package, None))
    }

    fn source_files_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_files(project, package, Some(rev)))
    }

    fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.maintained_instances(package, options))
    }

    fn file_submit(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        guarded_filing(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs,
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file(payload);
            // The filing went through (live, or planned in dry-run):
            // surface its warning-severity findings, which nothing
            // else reads — error findings refuse the filing inside
            // geectl, so only warnings can reach here. A failed filing
            // returns its error with the refusal rule the report
            // names, if any; the refusal is the signal.
            surface_filing_warnings(&filing, payload, &result);
            dry_run.merge_plan(&geectl_dry.plan());
            result.map_err(|error| FilingError {
                validator_refusal_rule: filing_refusal_rule(&filing),
                error,
            })
        })
    }

    fn file_forward(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        guarded_filing(|| {
            // The forward entry point, not the plain submit: its
            // supersede is scoped to the payload's hop, and a foreign
            // open forward for the same hop is refused live, naming
            // the open request. The dry-run handling is the same.
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs,
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_forward(payload);
            // The forward files through the same registry as the
            // submit: surface its warnings the same way, or the
            // forward path drops the signal the submit path keeps.
            // Errors still refuse inside geectl and are never
            // double-surfaced. A failed forward returns its error
            // with the refusal rule the report names, if any.
            surface_filing_warnings(&filing, payload, &result);
            dry_run.merge_plan(&geectl_dry.plan());
            result.map_err(|error| FilingError {
                validator_refusal_rule: filing_refusal_rule(&filing),
                error,
            })
        })
    }

    fn file_maintenance_update(
        &self,
        target: &MaintenanceTarget,
        dry_run: &DryRun,
    ) -> Result<Option<Submitted>, GeectlError> {
        crate::error::guarded_geectl(|| {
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
        })
    }

    fn maintenance_pool(
        &self,
        package: &str,
        release: &str,
    ) -> Result<PoolResolution, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            gitea.pool_resolve(package, release)
        })
    }

    fn gitea_login(&self) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            Ok(gitea.whoami()?.login)
        })
    }

    fn gitea_branch_files(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<BTreeMap<String, String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            let head = gitea.branch_head(owner, repo, branch)?;
            let tree = gitea.repo_tree_complete(owner, repo, &head, true)?;
            Ok(tree
                .entries
                .into_iter()
                .filter(|entry| entry.entry_type == "blob")
                .map(|entry| (entry.path, entry.sha))
                .collect())
        })
    }

    fn gitea_file(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        path: &str,
    ) -> Result<String, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            gitea.raw_file(owner, repo, path, Some(branch))
        })
    }

    fn maintenance_branch(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<MaintenanceBranchResult>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let result = self.obs.maintenance_branch(package, options, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn maintenance_branch_gitea(
        &self,
        package: &str,
        release: &str,
        options: &GiteaMaintenanceBranchOptions,
        dry_run: &DryRun,
    ) -> Result<Option<GiteaMaintenanceBranchResult>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let gitea = self.gitea.ok_or_else(missing_gitea_arm)?;
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let result = gitea.maintenance_branch(self.obs, package, release, options, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn file_change_devel(
        &self,
        payload: &ChangeDevelPayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs,
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_change_devel(payload);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn file_delete_request(
        &self,
        payload: &DeletePayload,
        dry_run: &DryRun,
    ) -> Result<Option<String>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs,
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_delete_request(payload);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }
}

/// The fake OBS gateway lives in the shared test support now; this
/// re-export keeps existing `use crate::obs_gateway::FakeObsGateway`
/// imports working.
#[cfg(test)]
pub use crate::test_support::FakeObsGateway;

#[cfg(test)]
mod tests {

    #[test]
    fn devel_gitea_bearer_injection_lets_the_index_read_resolve() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        // The injected instance Bearer <redacted> is what the
        // index read presents; the canned index serves only
        // that token.
        let http = FakeHttpClient::new().with_bearer(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
            "instance-token",
            "foo devel:bar\n",
        );
        let obs = geectl::obs::ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: crate::test_support::fake_password(),
            },
        )
        .unwrap();
        let obs = super::with_devel_gitea_credentials(
            obs,
            Some(&Credentials::Bearer {
                token: "instance-token".to_string(),
            }),
        )
        .unwrap();
        assert_eq!(
            obs.devel_packages_lookup("foo").unwrap(),
            Some(("devel:bar".to_string(), "foo".to_string()))
        );
    }

    #[test]
    fn devel_gitea_non_bearer_leaves_the_obs_client_building() {
        use crate::http::FakeHttpClient;
        use geectl::auth::Credentials;
        // Only a Bearer token authenticates the Gitea index read:
        // a Basic pair (or no recorded devel credential at all)
        // must not fail the OBS client build — the OBS arm still
        // serves, and the index read resolves strictly at
        // consult time in geectl.
        let http = FakeHttpClient::new();
        for gitea in [
            None,
            Some(Credentials::Basic {
                username: "bob".to_string(),
                password: crate::test_support::fake_password(),
            }),
            Some(Credentials::None),
        ] {
            let obs = geectl::obs::ObsClient::with_credentials(
                &http,
                Credentials::Basic {
                    username: "bob".to_string(),
                    password: crate::test_support::fake_password(),
                },
            )
            .unwrap();
            assert!(super::with_devel_gitea_credentials(obs, gitea.as_ref()).is_ok());
        }
    }

    #[test]
    fn scmsync_owner_repo_parses_https_and_ssh() {
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/pool/foo.git"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/foo.git"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        // An OBS project name keeps its colon: the owner is the
        // project, not the last colon-free segment.
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/devel:foo/foo"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/devel:foo/foo.git"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:devel:foo/foo.git"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("ssh://git@src.opensuse.org/devel:foo/foo.git"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://user:pass@src.opensuse.org/devel:foo/foo"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        // A bare scp-like host without a user still strips: the
        // dotted prefix names the host, not the project.
        assert_eq!(
            scmsync_owner_repo("src.opensuse.org:pool/foo"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        // The obsinfo fallback returns `url#revision`: the fragment
        // is the pinned revision, not part of the repo name.
        assert_eq!(
            scmsync_owner_repo(
                "https://src.opensuse.org/devel:foo/foo#345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2"
            ),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/devel:foo/foo.git#deadbeef"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        // A query is stripped like the fragment: neither is part
        // of the repo name.
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/devel:foo/foo?token=secret"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/pool/foo.git?x=1#deadbeef"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        // Degenerate inputs fail closed, never a wrong pair.
        assert_eq!(scmsync_owner_repo(""), None);
        assert_eq!(scmsync_owner_repo("https://src.opensuse.org"), None);
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/devel:foo/foo/"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(scmsync_owner_repo("not-a-url"), None);
        // A query is never a path: content after a slash inside
        // the query names no repo, and a query before any path
        // ends the URL.
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org?x=/owner/repo"),
            None
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/owner/repo?x=/other/repo2"),
            Some(("owner".to_string(), "repo".to_string()))
        );
        // A query or fragment never reaches the repo name, in
        // any URL form: `scmsync_path` strips it before
        // classification and parsing — the same URL spells the
        // same owner/repo whichever form it arrives in. No real
        // scmsync URL carries one.
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/foo.git?x=1"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/foo.git#frag"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/foo?x=1"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:owner/repo?x=/other"),
            Some(("owner".to_string(), "repo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo.git?x=1"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo#frag"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        // A URL-valued query or fragment must not change the
        // classification: `?next=https://...` carries a `://`
        // inside the suffix, and classifying the whole input
        // first reads it as a scheme delimiter — the bare form
        // falls through to the library and misparses. The strip
        // runs before classification, so the owner/repo stay
        // `devel:foo` / `foo` (or `pool` / `foo`) whatever the
        // suffix spells, in every URL form.
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo.git?next=https://example.org/x"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo.git#frag=https://example.org/x"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo?next=https://example.org/x"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("pool/foo.git?next=https://example.org/x"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/foo.git?next=https://example.org/x"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/foo.git#frag=https://example.org/x"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/pool/foo.git?next=https://example.org/x"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        // Bracketed IPv6 hosts (#792): a bracketed host is never a
        // bare path, with or without a username — the scp-like form
        // fails closed (git requires `ssh://` for IPv6) instead of
        // returning a host-prefixed owner, and the schemed form
        // parses to the same owner/repo.
        assert_eq!(scmsync_owner_repo("[::1]:pool/foo"), None);
        assert_eq!(scmsync_owner_repo("[::1]:pool/foo.git"), None);
        assert_eq!(scmsync_owner_repo("user@[::1]:pool/foo"), None);
        assert_eq!(scmsync_owner_repo("git@[::1]:pool/foo"), None);
        assert_eq!(scmsync_owner_repo("[::1]pool/foo"), None);
        assert_eq!(
            scmsync_owner_repo("ssh://git@[::1]:22/pool/foo"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("ssh://git@[::1]/pool/foo"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        // A colon in the repo segment is malformed — a package
        // name never contains one — and fails closed, never yields
        // a bogus pair. One shape per URL form: bare, schemed,
        // scp-like, and a colon project with a colon repo.
        assert_eq!(scmsync_owner_repo("a.b/c:d"), None);
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/pool/fo:o"),
            None
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:pool/fo:o.git"),
            None
        );
        assert_eq!(scmsync_owner_repo("devel:foo/bar:baz"), None);
        // The library owns the grammar: an explicit port, a
        // multi-colon project, and a leading-slash scp-like path
        // all parse to the same owner/repo.
        assert_eq!(
            scmsync_owner_repo("ssh://git@src.opensuse.org:22/devel:foo/foo.git"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/devel:languages:python/foo"),
            Some(("devel:languages:python".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("git@src.opensuse.org:/pool/foo.git"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        // Deliberate divergence, pinned: a query or fragment
        // never reaches a real scmsync URL, and keeping it as
        // part of the repo name (`foo.git?x=1`) would be wrong;
        // the library drops it, so the repo is `foo`.
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/pool/foo.git?x=1"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_owner_repo("https://src.opensuse.org/pool/foo.git#frag"),
            Some(("pool".to_string(), "foo".to_string()))
        );
    }

    /// Finding (1) on the ported parser: a malformed explicit
    /// host is `Malformed`, never a bare path and never a
    /// kept-whole endpoint. Probe evidence (2026-12-17): every
    /// malformed host below yields `owner_repo` None, so no
    /// maintainership read can occur for it — the ported
    /// `gix-url` parser already rejects the named
    /// `git@[::1]garbage/owner/repo` case outright. The
    /// endpoint still distinguishes the case, so no caller can
    /// silently skip the endpoint binding the way a bare path
    /// legitimately does.
    #[test]
    fn scmsync_endpoint_distinguishes_malformed_hosts_from_bare_paths() {
        for url in [
            "git@[::1]garbage/owner/repo",
            "https://[::1]garbage/owner/repo",
            "git@[::1]garbage:owner/repo",
            "https://[::1/owner/repo",
            "git@[::1/owner/repo",
            "git@[::1:owner/repo",
            "https://[::1]:abc/owner/repo",
            "https://src.opensuse.org:abc/pool/foo",
            "https://src.opensuse.org:99999/pool/foo",
            "https://src.opensuse.org:443:80/pool/foo",
            "https://:443/owner/repo",
            "https:///owner/repo",
            "git@:owner/repo",
            "[::1]pool/foo",
        ] {
            assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::Malformed, "{url}");
            assert_eq!(scmsync_owner_repo(url), None, "{url}");
        }
        // A `user@host` with no separator colon is a malformed
        // explicit host too — but the bare-path rule still reads
        // its coordinates, so the endpoint check (not the
        // coordinate parse) is what stops the read there.
        assert_eq!(
            scmsync_endpoint("git@host/owner/repo"),
            ScmsyncEndpoint::Malformed
        );
        assert_eq!(
            scmsync_owner_repo("git@host/owner/repo"),
            Some(("owner".to_string(), "repo".to_string()))
        );
        // A well-formed bracketed host is an endpoint, not a
        // malformed one — even though scp-like IPv6 coordinates
        // fail closed (git needs `ssh://`): the endpoint names
        // the host.
        assert_eq!(
            scmsync_endpoint("git@[::1]:owner/repo"),
            ScmsyncEndpoint::Named("[::1]".to_string())
        );
        assert_eq!(scmsync_owner_repo("git@[::1]:owner/repo"), None);
        for url in ["devel:foo/foo", "pool/foo", "owner/repo", ""] {
            assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::BarePath, "{url}");
        }
    }

    /// Endpoint and coordinates come from the same suffix-free
    /// input: a URL-valued query or fragment must not change the
    /// endpoint, and a plain suffix must not reach the repo name.
    #[test]
    fn scmsync_endpoint_and_owner_repo_share_the_suffix_free_input() {
        assert_eq!(
            scmsync_endpoint("git@src.opensuse.org:pool/foo.git?next=https://example.org/x"),
            ScmsyncEndpoint::Named("src.opensuse.org".to_string())
        );
        assert_eq!(
            scmsync_endpoint("devel:foo/foo.git?next=https://example.org/x"),
            ScmsyncEndpoint::BarePath
        );
        assert_eq!(
            scmsync_endpoint("pool/foo.git?next=https://example.org/x"),
            ScmsyncEndpoint::BarePath
        );
        assert_eq!(
            scmsync_endpoint("git@evil.example:pool/foo?next=https://src.opensuse.org/x"),
            ScmsyncEndpoint::Named("evil.example".to_string())
        );
        assert_eq!(
            scmsync_owner_repo("git@evil.example:pool/foo?next=https://src.opensuse.org/x"),
            Some(("pool".to_string(), "foo".to_string()))
        );
    }

    /// A bracketed IPv6 host is the host, not its first colon
    /// segment: `[2001:db8::1]` and `[2001:db8::2]` are different
    /// endpoints, and the port after the bracket is part of the endpoint.
    #[test]
    fn scmsync_endpoint_keeps_bracketed_ipv6_whole() {
        assert_eq!(
            scmsync_endpoint("https://[2001:db8::1]:8443/owner/repo"),
            ScmsyncEndpoint::Named("https://[2001:db8::1]:8443".to_string())
        );
        assert_eq!(
            scmsync_endpoint("https://user:pass@[2001:db8::1]/owner/repo"),
            ScmsyncEndpoint::Named("https://[2001:db8::1]:443".to_string())
        );
        assert_eq!(
            scmsync_endpoint("git@[2001:db8::1]:owner/repo"),
            ScmsyncEndpoint::Named("[2001:db8::1]".to_string())
        );
        assert_ne!(
            scmsync_endpoint("https://[2001:db8::1]/owner/repo"),
            scmsync_endpoint("https://[2001:db8::2]/owner/repo")
        );
        // A plain host with a port keeps the port: the endpoint
        // is the identity, and two ports on one host differ.
        assert_eq!(
            scmsync_endpoint("https://src.opensuse.org:8443/owner/repo"),
            ScmsyncEndpoint::Named("https://src.opensuse.org:8443".to_string())
        );
    }

    /// Garbage after a closing bracket is malformed, not the
    /// bare bracketed host and not a kept-whole endpoint string:
    /// `https://[::1]garbage/...` names no endpoint a client
    /// could ever spell, so it is `Malformed` — distinct from a
    /// bare path, which legitimately names none. The endpoint
    /// check rejects it instead of reading through it as-is.
    #[test]
    fn scmsync_endpoint_rejects_garbage_after_closing_bracket() {
        assert_eq!(
            scmsync_endpoint("https://[::1]garbage/team/pkg"),
            ScmsyncEndpoint::Malformed
        );
        assert_ne!(
            scmsync_endpoint("https://[::1]garbage/team/pkg"),
            scmsync_endpoint("https://[::1]/team/pkg")
        );
        assert_ne!(
            scmsync_endpoint("https://[::1]garbage:8443/team/pkg"),
            scmsync_endpoint("https://[::1]:8443/team/pkg")
        );
        assert_eq!(
            scmsync_endpoint("git@[::1]garbage:owner/repo"),
            ScmsyncEndpoint::Malformed
        );
        assert_ne!(
            scmsync_endpoint("git@[::1]garbage:owner/repo"),
            scmsync_endpoint("git@[::1]:owner/repo")
        );
    }

    /// An explicit port is part of the endpoint: two instances
    /// on one host with different ports are different endpoints,
    /// and the same host without a port is the same endpoint.
    #[test]
    fn scmsync_endpoint_keeps_explicit_ports_distinct() {
        assert_eq!(
            scmsync_endpoint("https://host.example:8443/owner/repo"),
            ScmsyncEndpoint::Named("https://host.example:8443".to_string())
        );
        assert_ne!(
            scmsync_endpoint("https://host.example:8443/owner/repo"),
            scmsync_endpoint("https://host.example:9443/owner/repo")
        );
        assert_eq!(
            scmsync_endpoint("https://host.example/owner/repo"),
            scmsync_endpoint("https://host.example/owner/other")
        );
    }

    /// A default port spelled out names the same endpoint as
    /// the bare host: the effective port is what compares, per
    /// geectl's same_api_url -- https :443 and http :80 are
    /// the scheme defaults, any other explicit port stays
    /// distinct. The scheme itself is part of the identity:
    /// http on :80 and https on :443 are different services on
    /// one host, never the same endpoint.
    #[test]
    fn scmsync_endpoint_default_port_spelling_is_the_same_endpoint() {
        assert_eq!(
            scmsync_endpoint("https://host.example:443/owner/repo"),
            scmsync_endpoint("https://host.example/owner/repo")
        );
        assert_eq!(
            scmsync_endpoint("http://host.example:80/owner/repo"),
            scmsync_endpoint("http://host.example/owner/repo")
        );
        assert_eq!(
            scmsync_endpoint("https://[2001:db8::1]:443/owner/repo"),
            scmsync_endpoint("https://[2001:db8::1]/owner/repo")
        );
        assert_ne!(
            scmsync_endpoint("https://host.example:8443/owner/repo"),
            scmsync_endpoint("https://host.example/owner/repo")
        );
        assert_ne!(
            scmsync_endpoint("http://host.example:443/owner/repo"),
            scmsync_endpoint("http://host.example/owner/repo")
        );
        assert_ne!(
            scmsync_endpoint("http://host.example/owner/repo"),
            scmsync_endpoint("https://host.example/owner/repo")
        );
        assert_ne!(
            scmsync_endpoint("http://host.example:80/owner/repo"),
            scmsync_endpoint("https://host.example:443/owner/repo")
        );
        // Scheme and host fold case: the identity is
        // lowercased, so a mixed-case spelling still matches.
        assert_eq!(
            scmsync_endpoint("HTTPS://HOST.EXAMPLE/owner/repo"),
            scmsync_endpoint("https://host.example/owner/repo")
        );
        // A bare path names no host and no endpoint.
        assert_eq!(scmsync_endpoint("owner/repo"), ScmsyncEndpoint::BarePath);
        assert_eq!(scmsync_endpoint(""), ScmsyncEndpoint::BarePath);
    }

    /// A port with leading zeros names the same endpoint as its
    /// numeric spelling: `:0443` is `:443`, `:080` is `:80`, and
    /// `:08443` is `:8443` -- the parsed port is what compares,
    /// never the original spelling.
    #[test]
    fn scmsync_endpoint_normalises_leading_zero_ports() {
        assert_eq!(
            scmsync_endpoint("https://host.example:0443/owner/repo"),
            scmsync_endpoint("https://host.example:443/owner/repo")
        );
        assert_eq!(
            scmsync_endpoint("https://host.example:0443/owner/repo"),
            scmsync_endpoint("https://host.example/owner/repo")
        );
        assert_eq!(
            scmsync_endpoint("http://host.example:080/owner/repo"),
            scmsync_endpoint("http://host.example:80/owner/repo")
        );
        assert_eq!(
            scmsync_endpoint("https://host.example:08443/owner/repo"),
            scmsync_endpoint("https://host.example:8443/owner/repo")
        );
        assert_ne!(
            scmsync_endpoint("https://host.example:0443/owner/repo"),
            scmsync_endpoint("https://host.example:8443/owner/repo")
        );
    }

    /// The binding verdict: only a proven match binds. A proven
    /// mismatch names the client endpoint it proved; a missing
    /// client identity -- no client, a malformed base, or a base
    /// naming no endpoint -- is unproven, never a match.
    #[test]
    fn scmsync_endpoint_binding_verdicts() {
        assert_eq!(
            bind_scmsync_endpoint(
                "https://host.example:443",
                Some(ScmsyncEndpoint::Named(
                    "https://host.example:443".to_string()
                ))
            ),
            ScmsyncBinding::Bound
        );
        assert_eq!(
            bind_scmsync_endpoint(
                "https://host.example:443",
                Some(ScmsyncEndpoint::Named(
                    "https://other.example:443".to_string()
                ))
            ),
            ScmsyncBinding::Mismatch("https://other.example:443".to_string())
        );
        assert_eq!(
            bind_scmsync_endpoint("https://host.example:443", None),
            ScmsyncBinding::Unproven
        );
        assert_eq!(
            bind_scmsync_endpoint("https://host.example:443", Some(ScmsyncEndpoint::Malformed)),
            ScmsyncBinding::Unproven
        );
        assert_eq!(
            bind_scmsync_endpoint("https://host.example:443", Some(ScmsyncEndpoint::BarePath)),
            ScmsyncBinding::Unproven
        );
    }
    use super::*;
    use crate::http::FakeHttpClient;
    use geectl::gitea::PrCreateOptions;
    use geectl::obs::{MaintenanceIncidentPayload, ObsClient};

    #[test]
    fn display_reads_fix_the_origin_revision_and_limit() {
        let rev = "a".repeat(32);
        let request =
            PublicDisplayFile::new("devel:tools", "foo", "a?rev=other.spec", &rev, 42).unwrap();
        assert_eq!(
            request.url(),
            format!(
                "https://api.opensuse.org/public/source/devel:tools/foo/a%3Frev%3Dother.spec?rev={rev}"
            )
        );
        assert_eq!(request.limit(), 42);
        for project in [
            "https://private.invalid",
            "//private.invalid",
            "..",
            "a\\b",
            "%2e%2e",
            "x%2Fy",
            "a#b",
        ] {
            assert!(PublicDisplayFile::new(project, "foo", "a.spec", &rev, 42).is_none());
            assert!(PublicDisplayFile::new("devel", project, "a.spec", &rev, 42).is_none());
            assert!(PublicDisplayFile::new("devel", "foo", project, &rev, 42).is_none());
        }
        for (revision, limit) in [
            ("latest", 42),
            (rev.as_str(), 0),
            (rev.as_str(), 256 * 1024 + 1),
        ] {
            assert!(PublicDisplayFile::new("devel", "foo", "a.spec", revision, limit).is_none());
        }
    }

    #[test]
    fn public_display_transport_is_anonymous_bounded_and_does_not_redirect() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for path in ["ok", "large", "redirect"] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut lines = BufReader::new(&socket).lines().map(Result::unwrap);
                assert!(lines.next().unwrap().starts_with(&format!("GET /{path} ")));
                for header in lines.take_while(|line| !line.is_empty()) {
                    let name = header.split(':').next().unwrap().to_ascii_lowercase();
                    assert!(!matches!(
                        name.as_str(),
                        "authorization" | "cookie" | "proxy-authorization"
                    ));
                }
                let status = if path == "redirect" {
                    "302 Found"
                } else {
                    "200 OK"
                };
                write!(socket, "HTTP/1.1 {status}\r\nLocation: http://{addr}/follow\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc").unwrap();
            }
            listener
        });
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let read = |path, limit| {
            gateway.public_display_bytes(&PublicDisplayFile {
                url: format!("http://{addr}/{path}"),
                limit,
            })
        };
        assert_eq!(read("ok", 3).as_deref(), Some(b"abc".as_slice()));
        assert!(read("large", 2).is_none());
        assert!(read("redirect", 3).is_none());
        let listener = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn for_instance_routes_reads_through_the_instance_client() {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "default spec",
            )
            .with(
                "https://api.suse.example/source/SUSE:SLE-15-SP6/foo/foo.spec",
                "suse spec",
            );
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (
                geectl::obs::OBS_API_BASE.to_string(),
                crate::test_support::test_obs_client(&http),
            ),
        );
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            None,
        );
        assert_eq!(
            gateway
                .for_instance("suse")
                .unwrap()
                .source_file("SUSE:SLE-15-SP6", "foo", "foo.spec", None)
                .unwrap(),
            "suse spec"
        );
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .source_file("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "default spec"
        );
        // An unlabeled entry files through the default instance's client.
        assert_eq!(
            gateway
                .for_instance("")
                .unwrap()
                .source_file("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "default spec"
        );
    }

    #[test]
    fn for_instance_on_a_view_answers_for_its_own_alias() {
        // A view is its instance's client: asked about its own
        // alias it answers itself, like `resolve_instance` does;
        // asked about another alias it errors instead of filing
        // through the wrong instance.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "default spec",
            )
            .with(
                "https://api.suse.example/source/SUSE:SLE-15-SP6/foo/foo.spec",
                "suse spec",
            );
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (
                geectl::obs::OBS_API_BASE.to_string(),
                crate::test_support::test_obs_client(&http),
            ),
        );
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            None,
        );
        let view = gateway.for_instance("suse").unwrap();
        assert_eq!(
            view.for_instance("suse")
                .unwrap()
                .source_file("SUSE:SLE-15-SP6", "foo", "foo.spec", None)
                .unwrap(),
            "suse spec"
        );
        assert_eq!(
            view.for_instance("")
                .unwrap()
                .source_file("SUSE:SLE-15-SP6", "foo", "foo.spec", None)
                .unwrap(),
            "suse spec"
        );
        assert_eq!(
            view.for_instance("default")
                .unwrap()
                .source_file("SUSE:SLE-15-SP6", "foo", "foo.spec", None)
                .unwrap(),
            "suse spec"
        );
        assert!(view.for_instance("missing").is_err());
    }

    #[test]
    fn maintenance_gitea_client_attaches_to_every_instance_view() {
        // The maintenance Gitea client attaches to every view:
        // a production view that is not the filing alias reads
        // through it instead of deferring for a missing arm —
        // for the login, which names no foreign coordinates. A
        // scmsync read is bound to its URL's endpoint instead
        // (see the `scmsync_foreign_host_*` tests), so the
        // attachment alone never serves another server's repos.
        let http = FakeHttpClient::new().with(
            "https://src.opensuse.org/api/v1/user",
            r#"{"login": "scarabeus_iv", "full_name": "Tomas Chvatal", "email": "tomas.chvatal@gmail.com"}"#,
        );
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (
                geectl::obs::OBS_API_BASE.to_string(),
                crate::test_support::test_obs_client(&http),
            ),
        );
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
            ),
        );
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            Some(&gitea),
        );
        assert_eq!(
            gateway.for_instance("suse").unwrap().gitea_login().unwrap(),
            "scarabeus_iv"
        );
    }

    #[test]
    fn gitea_branch_files_reads_a_paged_tree_complete() {
        // Page one is truncated with one of two entries; the
        // complete read follows the page and stamps both files,
        // where the page-one read refused the cut listing.
        let sha = "d0c6c7f90b3073d4768ae8eebb4fb2431e467c4173b0540ff17b29443bede98d";
        let blob = "e9d88efa9ba08b057d39be1afbb3a08e1f0d448fc2ea79c000cd8f1e8a972afd";
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
                &format!(
                    r#"{{"name": "factory", "commit": {{"id": "{sha}"}}, "protected": false}}"#
                ),
            )
            .with(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/pool/foo/git/trees/{sha}?recursive=1"
                ),
                &format!(
                    r#"{{"sha": "{sha}", "tree": [{{"path": "foo.spec", "mode": "100644", "type": "blob", "size": 1, "sha": "{blob}"}}], "truncated": true, "total_count": 2}}"#
                ),
            )
            .with(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/pool/foo/git/trees/{sha}?recursive=1&page=2"
                ),
                &format!(
                    r#"{{"sha": "{sha}", "tree": [{{"path": "foo.changes", "mode": "100644", "type": "blob", "size": 1, "sha": "{blob}"}}], "truncated": false, "total_count": 2}}"#
                ),
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "token".to_string(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        let files = gateway
            .gitea_branch_files("pool", "foo", "factory")
            .unwrap();
        assert_eq!(
            files,
            BTreeMap::from([
                ("foo.changes".to_string(), blob.to_string()),
                ("foo.spec".to_string(), blob.to_string()),
            ])
        );
    }

    #[test]
    fn resolve_instance_reports_the_routed_alias_and_defaultness() {
        // The routing answer, not just the read through it: a
        // named alias resolves to itself and is not the default,
        // the filing alias resolves to itself and is, an unlabeled
        // entry resolves to the filing alias, and a view answers
        // with the instance it was resolved for, whatever label it
        // is asked about.
        let http = FakeHttpClient::new();
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (
                geectl::obs::OBS_API_BASE.to_string(),
                crate::test_support::test_obs_client(&http),
            ),
        );
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            None,
        );
        assert_eq!(
            gateway.resolve_instance("suse").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: "https://api.suse.example".to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway
                .for_instance("suse")
                .unwrap()
                .resolve_instance("default")
                .unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: false,
                url: "https://api.suse.example".to_string(),
            }
        );
        assert_eq!(
            gateway
                .for_instance("")
                .unwrap()
                .resolve_instance("suse")
                .unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: true,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        let err = match gateway.resolve_instance("missing") {
            Ok(resolved) => panic!("resolve_instance routed an alias with no client: {resolved:?}"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string()
                .contains("no OBS client for instance \"missing\""),
            "wrong refusal: {err}"
        );
    }

    #[test]
    fn resolve_instance_on_a_named_filing_alias() {
        // The filing alias is `suse`: an unlabeled entry resolves
        // to it, and a view literally named `default` on another
        // URL is not the default instance.
        let http = FakeHttpClient::new();
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (
                geectl::obs::OBS_API_BASE.to_string(),
                crate::test_support::test_obs_client(&http),
            ),
        );
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("suse".to_string(), true)),
            None,
        );
        assert_eq!(
            gateway.resolve_instance("").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: true,
                url: "https://api.suse.example".to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: false,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("suse").unwrap(),
            ResolvedInstance {
                alias: "suse".to_string(),
                alias_configured: true,
                is_default: true,
                url: "https://api.suse.example".to_string(),
            }
        );
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .resolve_instance("")
                .unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: true,
                is_default: false,
                url: geectl::obs::OBS_API_BASE.to_string(),
            }
        );
    }

    #[test]
    fn resolve_instance_on_a_single_client_gateway() {
        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        // One client only: it IS the default client, so the empty
        // label and the `default` label both resolve to it. The
        // URL is empty: this gateway never pinned one, and a
        // resolution reports no URL it did not verify.
        assert_eq!(
            gateway.resolve_instance("").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: false,
                is_default: true,
                url: String::new(),
            }
        );
        assert_eq!(
            gateway.resolve_instance("default").unwrap(),
            ResolvedInstance {
                alias: "default".to_string(),
                alias_configured: false,
                is_default: true,
                url: String::new(),
            }
        );
        let err = match gateway.resolve_instance("suse") {
            Ok(resolved) => panic!(
                "resolve_instance routed a tagged entry through the single client: {resolved:?}"
            ),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string()
                .contains("no OBS client for instance \"suse\""),
            "wrong refusal: {err}"
        );
    }

    #[test]
    fn resolve_instance_preserves_whether_default_alias_is_configured() {
        // A synthesized `default` (the effective URL's instance,
        // no `[instances]` entry) resolves with
        // `alias_configured: false`, from its view and from the
        // root alike; a literally configured `default` resolves
        // true. Credential selection keys the `_DEFAULT` scope
        // on this flag.
        let http = FakeHttpClient::new();
        let default_obs = crate::test_support::test_obs_client(&http);
        let suse_obs =
            crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example");
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            [
                (
                    "default".to_string(),
                    geectl::obs::OBS_API_BASE.to_string(),
                    false,
                    &default_obs,
                ),
                (
                    "suse".to_string(),
                    "https://api.suse.example".to_string(),
                    true,
                    &suse_obs,
                ),
            ],
            Some(("default".to_string(), false)),
            None,
        );
        for label in ["", "default"] {
            let resolved = gateway.resolve_instance(label).unwrap();
            assert_eq!(resolved.alias, "default");
            assert!(!resolved.alias_configured, "{label:?}: {resolved:?}");
            assert!(resolved.is_default);
        }
        assert!(gateway.resolve_instance("suse").unwrap().alias_configured);
        // No view for the filing alias: the root answer still
        // preserves the synthesized flag.
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            [(
                "suse".to_string(),
                "https://api.suse.example".to_string(),
                true,
                &suse_obs,
            )],
            Some(("default".to_string(), false)),
            None,
        );
        for label in ["", "default"] {
            let resolved = gateway.resolve_instance(label).unwrap();
            assert_eq!(resolved.alias, "default");
            assert!(!resolved.alias_configured, "{label:?}: {resolved:?}");
            assert!(resolved.is_default);
        }
        // The configured spelling resolves true on the same paths.
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            [(
                "suse".to_string(),
                "https://api.suse.example".to_string(),
                true,
                &suse_obs,
            )],
            Some(("default".to_string(), true)),
            None,
        );
        assert!(gateway.resolve_instance("").unwrap().alias_configured);
        assert!(
            gateway
                .resolve_instance("default")
                .unwrap()
                .alias_configured
        );
    }

    #[test]
    fn for_instance_refuses_an_alias_with_no_client() {
        let http = FakeHttpClient::new();
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (
                geectl::obs::OBS_API_BASE.to_string(),
                crate::test_support::test_obs_client(&http),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            None,
        );
        let err = match gateway.for_instance("missing") {
            Ok(_) => panic!("for_instance routed an alias with no client"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string()
                .contains("no OBS client for instance \"missing\""),
            "wrong refusal: {err}"
        );
    }

    #[test]
    fn for_instance_on_a_single_client_gateway_refuses_a_named_alias() {
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "default spec",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        // One client only: an empty label routes to it, as
        // does a label naming the default alias — the single
        // client IS the default client. Any other named alias has
        // no client here, so it errors instead of silently
        // routing through the default.
        assert_eq!(
            gateway
                .for_instance("")
                .unwrap()
                .source_file("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "default spec"
        );
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .source_file("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "default spec"
        );
        let err = match gateway.for_instance("suse") {
            Ok(_) => panic!("for_instance routed a tagged entry through the single client"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::ConfigError);
        assert!(
            err.to_string()
                .contains("no OBS client for instance \"suse\""),
            "wrong refusal: {err}"
        );
    }

    #[test]
    fn for_instance_empty_label_falls_back_to_the_default_client_without_a_default_view() {
        // A populated scan whose default alias has no view (the
        // default carries only legacy credentials): explicitly
        // default work still files through the default client,
        // while a named alias without a view refuses.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "default spec",
        );
        let default_obs = crate::test_support::test_obs_client(&http);
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                crate::test_support::test_obs_client_with_base(&http, "https://api.suse.example"),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &default_obs,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            None,
        );
        assert_eq!(
            gateway
                .for_instance("")
                .unwrap()
                .source_file("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "default spec"
        );
        // An entry explicitly tagged with the default alias takes
        // the same fallback.
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .source_file("openSUSE:Factory", "foo", "foo.spec", None)
                .unwrap(),
            "default spec"
        );
        assert!(gateway.for_instance("missing").is_err());
    }

    #[test]
    fn acting_login_comes_from_each_instances_own_client() {
        let http = FakeHttpClient::new();
        let default_obs = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            geectl::auth::Credentials::Basic {
                username: "default-user".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let mut clients = std::collections::HashMap::new();
        clients.insert(
            "default".to_string(),
            (geectl::obs::OBS_API_BASE.to_string(), default_obs),
        );
        clients.insert(
            "suse".to_string(),
            (
                "https://api.suse.example".to_string(),
                ObsClient::with_base_and_credentials(
                    &http,
                    "https://api.suse.example",
                    geectl::auth::Credentials::Basic {
                        username: "suse-user".to_string(),
                        password: "secret".to_string(),
                    },
                )
                .unwrap(),
            ),
        );
        let gateway = GeectlObsGateway::from_instance_clients(
            &clients.get("default").unwrap().1,
            clients
                .iter()
                .map(|(alias, (url, client))| (alias.clone(), url.clone(), true, client)),
            Some(("default".to_string(), true)),
            None,
        );
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .acting_login()
                .as_deref(),
            Some("default-user")
        );
        assert_eq!(
            gateway
                .for_instance("suse")
                .unwrap()
                .acting_login()
                .as_deref(),
            Some("suse-user")
        );
        assert_eq!(
            gateway.for_instance("").unwrap().acting_login().as_deref(),
            Some("default-user")
        );
        // A Bearer-only view names no login.
        let bearer_obs = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "tok".to_string(),
            },
        )
        .unwrap();
        let bearer_gateway = GeectlObsGateway::new(&bearer_obs);
        assert_eq!(bearer_gateway.acting_login(), None);
        // Signature credentials carry the username too.
        let signature_obs = ObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            geectl::auth::Credentials::Signature {
                username: "signature-user".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let signature_gateway = GeectlObsGateway::new(&signature_obs);
        assert_eq!(
            signature_gateway.acting_login().as_deref(),
            Some("signature-user")
        );
    }

    /// Warning-severity findings render, error-severity findings
    /// do not: `file_submit` surfaces only warnings (errors refuse
    /// the filing inside geectl), so the filter is the whole
    /// surfacing contract.
    #[test]
    fn validator_warnings_keep_warnings_only() {
        use geectl::validators::Finding;
        let findings = vec![
            Finding::warning(
                "source-url-unreachable",
                "cannot reach https://example.invalid/x".to_string(),
            ),
            Finding::error("copyright-missing", "no copyright holder".to_string()),
            Finding::warning("changelog-shape", "entry lacks a detail line".to_string()),
        ];
        assert_eq!(
            validator_warnings(&findings),
            vec![
                "warning: source-url-unreachable: cannot reach https://example.invalid/x"
                    .to_string(),
                "warning: changelog-shape: entry lacks a detail line".to_string(),
            ]
        );
    }

    /// The shared surfacing lines render the submit path's exact
    /// format — `file_forward` prints these, so a forward warning
    /// reads exactly like a submit warning on the filing log, and
    /// error-severity findings never render (they refuse inside
    /// geectl).
    #[test]
    fn filing_warning_lines_render_like_file_submit() {
        use geectl::validators::Finding;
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
        let findings = vec![
            Finding::warning(
                "source-url-unreachable",
                "cannot reach https://example.invalid/x".to_string(),
            ),
            Finding::error("copyright-missing", "no copyright holder".to_string()),
        ];
        assert_eq!(
            filing_warning_lines(&payload, &findings),
            vec![
                "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: source-url-unreachable: cannot reach https://example.invalid/x"
                    .to_string(),
            ]
        );
    }

    /// The source and target files for the forward-warning
    /// fixtures: the source spec drops the Ioda-Net holder the
    /// target spec carries, so the registry records one warning
    /// (`copyright-holder-removed`) on the filing — the same shape
    /// as geectl's own `validator_http` fixture, re-homed to the
    /// forward hop (home:scarabeus_iv/foo ->
    /// devel:languages:python/foo). The changes files are
    /// well-formed on both sides, so the changelog validator stays
    /// quiet and the warning is the filing's only finding.
    fn forward_warning_http() -> FakeHttpClient {
        const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
        const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
        const SOURCE_SPEC: &str =
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n";
        const TARGET_SPEC: &str = "# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\n%changelog\n";
        fn directory_xml(project: &str, package: &str) -> String {
            format!(
                "<directory name=\"{project}/{package}\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"{package}.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"{package}.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>"
            )
        }
        FakeHttpClient::new()
            .with(
                &forward_guard_search_url(),
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                &directory_xml("home:scarabeus_iv", "foo"),
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                SOURCE_SPEC,
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.changes",
                CHANGES_NEW,
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo",
                &directory_xml("devel:languages:python", "foo"),
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                TARGET_SPEC,
            )
            .with(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                CHANGES_BASE,
            )
    }

    /// The request-search URL the forward guard reads: the same
    /// `RequestSearch` the guard builds, rendered through geectl's
    /// own `UrlBuilder`, so the stub matches the read byte for
    /// byte instead of hand-encoding the match expression.
    fn forward_guard_search_url() -> String {
        let search = geectl::obs::RequestSearch::new()
            .source_projects(vec!["home:scarabeus_iv".to_string()])
            .source_packages(vec!["foo".to_string()])
            .target_projects(vec!["devel:languages:python".to_string()])
            .target_packages(vec!["foo".to_string()])
            .types(vec!["submit".to_string()])
            .states(geectl::obs::RequestState::OPEN_STATES.to_vec());
        geectl::url::UrlBuilder::new("https://api.opensuse.org")
            .unwrap()
            .segment("search")
            .segment("request")
            .query("match", &search.match_expr().unwrap())
            .build()
    }

    /// A forward filing whose report carries a real warning
    /// renders exactly the filing-log line the forward path
    /// prints: the source drops the Ioda-Net holder the target
    /// carries, so the registry records `copyright-holder-removed`
    /// on the filing and the shared helper renders it. This is
    /// the pin the credential-less dry-run smoke test cannot
    /// carry — without credentials the validator check is skipped
    /// and the surfacing loop iterates zero findings, so it proves
    /// the loop runs over a non-empty report here. The `eprintln!`
    /// statement itself is the one thing tests cannot observe; the
    /// loop, the report, and the line are all pinned here.
    #[test]
    fn forward_filing_warning_renders_as_filing_log_line() {
        use geectl::auth::Credentials;
        let http = forward_warning_http();
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let geectl_dry = geectl::obs::DryRun::new(true);
        let filing = SrFiling::new(
            &obs,
            &geectl_dry,
            geectl::validators::ValidatorRegistry::new(),
        );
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
        assert_eq!(filing.file_forward(&payload).unwrap(), None);
        assert_eq!(
            filing_warning_lines(&payload, &filing.validator_findings()),
            vec![
                "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: copyright-holder-removed: foo.spec: base copyright holder \"# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\" has no line in the new spec"
                    .to_string(),
            ]
        );
    }

    #[test]
    fn surface_filing_warnings_reads_the_filing_on_ok_and_nothing_on_err() {
        // The one surfacing rule: on an Ok filing the helper
        // returns (and prints) the filing's warning lines; on an
        // Err filing it returns nothing and does not panic. The
        // returned lines pin the helper's Ok/Err split — the test
        // fails if the guard is inverted or the helper body is
        // emptied — and the exact line rendering is pinned by the
        // test above.
        use geectl::auth::Credentials;
        let http = forward_warning_http();
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
        let geectl_dry = geectl::obs::DryRun::new(true);
        let filing = SrFiling::new(
            &obs,
            &geectl_dry,
            geectl::validators::ValidatorRegistry::new(),
        );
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
        let result = filing.file_forward(&payload);
        assert!(result.is_ok());
        assert_eq!(
            surface_filing_warnings(&filing, &payload, &result),
            vec![
                "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: copyright-holder-removed: foo.spec: base copyright holder \"# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\" has no line in the new spec"
                    .to_string(),
            ]
        );
        let err: Result<Option<FiledRequest>, GeectlError> =
            Err(GeectlError::new(geectl::error::ErrorKind::NotFound, "gone"));
        assert_eq!(
            surface_filing_warnings(&filing, &payload, &err),
            Vec::<String>::new()
        );
    }

    /// The production forward path runs the registry over real
    /// files: the same holder-drop fixture filed through the
    /// gateway in dry-run files nothing, lands the warning render
    /// and the supersede note in the plan. This pins the forward
    /// path's report carries the warning — the surfacing loop's
    /// real input; the exact filing-log line is pinned by the test
    /// above.
    #[test]
    fn dry_run_forward_filing_reports_warning_in_plan() {
        use geectl::auth::Credentials;
        let http = forward_warning_http();
        let obs = ObsClient::with_credentials(
            &http,
            Credentials::Basic {
                username: "bob".to_string(),
                password: "secret".to_string(),
            },
        )
        .unwrap();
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
        assert_eq!(gateway.file_forward(&payload, &dry).unwrap(), None);
        assert!(
            dry.plan()
                .iter()
                .any(|l| l.contains("copyright-holder-removed") && l.contains("Ioda-Net")),
            "forward warning missing from plan: {:?}",
            dry.plan()
        );
        assert!(
            dry.plan().iter().any(|l| l.contains(
                "supersede the open forward from home:scarabeus_iv/foo to devel:languages:python/foo"
            )),
            "forward supersede note missing from plan: {:?}",
            dry.plan()
        );
    }

    /// The gateway merges geectl's dry-run filing lines into
    /// freshcrab's plan: filing in dry-run returns None and the
    /// would-file lines land in `DryRun::plan()`. Deleting the merge
    /// in `file_submit` / `file_maintenance_update` must fail this.
    /// The client carries credentials in geectl 0.4.0, so the
    /// Factory-record check before the dry-run guard reads the
    /// Factory meta; the fake carries the record naming the
    /// target as the recorded devel, and the filing proceeds.
    #[test]
    fn dry_run_filing_lines_reach_freshcrab_plan() {
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
            )
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                "<directory></directory>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27maintenance_incident%27%20and%20action%5Bsource%2F%40package%3D%27foo.openSUSE_Leap_15.6_Update%27%20and%20target%2F%40project%3D%27openSUSE%3AMaintenance%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27change_devel%27%20and%20action%5Btarget%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27delete%27%20and%20action%5Btarget%2F%40project%3D%27home%3Ascarabeus_iv%27%5D",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://api.opensuse.org/search/package?match=devel%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20devel%2F%40package%3D%27foo%27",
                "<collection matches=\"0\"></collection>",
            )
            .with(
                "https://src.opensuse.org/api/v1/repos/openSUSE/Factory/raw/pkgs/_meta/devel_packages",
                "foo devel:languages:python\n",
            );
        let obs = crate::test_support::test_obs_client(&http);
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
        let obs = crate::test_support::test_obs_client(&http);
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
        let obs = crate::test_support::test_obs_client(&http);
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
        let obs = crate::test_support::test_obs_client(&http);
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
        let obs = crate::test_support::test_obs_client(&http);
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
            http.bearer_gets().contains(
                &"https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/_maintainership.json"
                    .to_string()
            ),
            "expected a GET to the literal-colon URL, got {:?}",
            http.bearer_gets()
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
        let obs = crate::test_support::test_obs_client(&http);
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
                .workflow_reviewers("devel:foo", "foo",)
                .expect("colon owner must reach the server, not fail validation"),
            vec!["alice".to_string(), "bob".to_string()]
        );
        assert!(
            http.bearer_gets().contains(
                &"https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config"
                    .to_string()
            ),
            "expected a GET to the literal-colon URL, got {:?}",
            http.bearer_gets()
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
        let obs = crate::test_support::test_obs_client(&http);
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
                .workflow_reviewers("devel:foo", "foo",)
                .expect("colon owner must reach the server, not fail validation"),
            Vec::<String>::new()
        );
        assert!(
            http.bearer_gets()
                .contains(&"https://src.opensuse.org/api/v1/repos/devel:foo/foo".to_string()),
            "expected the fallback repo GET, got {:?}",
            http.bearer_gets()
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
        assert!(
            parse_workflow_reviewers(r#"{"Reviewers": []}"#)
                .unwrap()
                .is_empty()
        );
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
