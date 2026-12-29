//! The gateway: the seam between freshcrab and geectl.
//!
//! The worker drives the forges through this trait, never through geectl's
//! types directly and never through raw HTTP: every forge operation the
//! worker needs is a typed method here. The shipped implementation
//! delegates to freshcrab's `SshObsClient`, geectl's `SrFiling`, and the unified
//! pull-request surface for maintenance filing; tests use a fake
//! that returns canned values, so no test pins geectl's HTTP shapes
//! (URLs, bodies) — geectl's behaviour is tested in geectl, and
//! freshcrab tests only its own logic.

use crate::abi_symbols::{
    MAX_SYMBOL_BINARIES, MAX_TOTAL_ENTRIES, SymbolSurface, canonical_sonames_bounded,
    symbols_from_rpm,
};
use crate::config::DowngradeOverride;
use crate::credential_policy::{SshObsClient, SshPullRequestClient};
use crate::dry_run::DryRun;
use crate::duplicated_binaries::{CandidateBinaries, PublishedBinaryRow, parse_rpm_file_name};
use crate::forward::ReviewerRole;
use crate::gates::{
    BinaryAbi, CandidateRpm, CandidateRpms, CheckOutcome, GroupLookup, OwnershipHolder,
    OwnershipRead, PersonLookup, is_non_abi_binary, judged_soname, ownership_outcome,
};
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::{
    GiteaClient, GiteaMaintenanceBranchOptions, GiteaMaintenanceBranchResult, PoolResolution,
};
use geectl::maintainership::Maintainership;
use geectl::obs::{
    AddRepositoryOutcome, BuildResults, ChangeDevelPayload, CreateRequestPayload, DeletePayload,
    FiledRequest, HistoryEntry, MaintainedInstance, MaintenanceBranchOptions,
    MaintenanceBranchResult, NamedRole, Owner, PackageDeps, Person, Repository, Request,
    RequestSearch, ResultsQuery, RevisionSpec, SleMembershipKind, SrFiling, SrPayload,
};
use geectl::pull_request::{MaintenanceTarget, Submitted};
use std::collections::{BTreeMap, BTreeSet};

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
/// The instance a label resolves to, stamped into the worker
/// broker scope at spawn: the label the entry carries is not
/// the key — an unlabeled entry resolves to the filing alias,
/// and a label naming the default alias on another URL
/// resolves to that alias without the default's plain
/// credentials. `is_default` is true only when the resolved
/// instance is the filing (default) instance: only then do
/// the plain OBS credential names apply when the broker
/// resolves the daemon credential (geectl's own resolver
/// reads the plain variables for the default URL only, so
/// another URL never resolves through them). Workers receive
/// no OBS credential; the broker executes daemon-side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedInstance {
    /// The resolved alias: the filing alias for an unlabeled
    /// entry, the label itself for a tagged one.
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
/// the plain username/SSH-key variables and the per-instance
/// alias forms; password and API-key credentials are refused
/// (SSH-only policy). A failure can come from any of them, so
/// every credential error names all of them instead of only the
/// plain variables. One wording, shared by the invalid-credentials
/// error and the auth-rejected hints, so the two paths can never
/// drift on what the operator should check.
pub const OBS_CREDENTIAL_SOURCES: &str = "geectl config file or GEECTL_OBS_USERNAME/GEECTL_OBS_SSH_KEY (or the GEECTL_OBS_USERNAME_<ALIAS>/GEECTL_OBS_SSH_KEY_<ALIAS> alias forms); OBS authentication is SSH-only, password and API-key credentials are refused";

/// Read one person for holder liveness, through the caller's
/// cache: `confirmed` is active, any other named state is
/// inactive, a 404 is missing, any other failure is unread.
/// An auth failure propagates. The one liveness rule the
/// ownership leg and the forward gate share: a holder counts
/// only when live, proven-dead holders never count, and an
/// unread holder counts for nothing proven either way.
pub(crate) fn person_liveness(
    gateway: &dyn ObsGateway,
    cache: &mut BTreeMap<String, PersonLookup>,
    login: &str,
) -> Result<PersonLookup, GeectlError> {
    if let Some(lookup) = cache.get(login) {
        return Ok(lookup.clone());
    }
    // Normalize once before classifying: a padded
    // `confirmed` is confirmed, a padded inactive state
    // names its trimmed state, and blank is unread.
    let lookup = match gateway.person(login) {
        Ok(person) if person.state.trim() == "confirmed" => PersonLookup::Active,
        Ok(person) if person.state.trim().is_empty() => PersonLookup::Unread {
            reason: "person read carries no account state".to_string(),
        },
        Ok(person) => PersonLookup::Inactive {
            state: person.state.trim().to_string(),
        },
        Err(e) if e.kind() == ErrorKind::NotFound => PersonLookup::Missing,
        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
        Err(e) => PersonLookup::Unread {
            reason: e.to_string(),
        },
    };
    cache.insert(login.to_string(), lookup.clone());
    Ok(lookup)
}

/// Read one group for holder liveness, through the caller's
/// caches: a group is a live holder when at least one member
/// is active; inactive or missing members beside an active
/// one are ignored, and unread members beside no proven-active
/// one leave the group unread. A 404 is missing, any other
/// failure is unread, an auth failure propagates.
pub(crate) fn group_liveness(
    gateway: &dyn ObsGateway,
    person_cache: &mut BTreeMap<String, PersonLookup>,
    group_cache: &mut BTreeMap<String, GroupLookup>,
    name: &str,
) -> Result<GroupLookup, GeectlError> {
    if let Some(lookup) = group_cache.get(name) {
        return Ok(lookup.clone());
    }
    let lookup = match gateway.group_members(name) {
        Ok(members) => {
            let members: Vec<&String> = members.iter().filter(|m| !m.trim().is_empty()).collect();
            if members.is_empty() {
                GroupLookup::Empty
            } else {
                let mut unread: Option<String> = None;
                let mut active = false;
                for member in &members {
                    match person_liveness(gateway, person_cache, member)? {
                        PersonLookup::Active => {
                            active = true;
                            break;
                        }
                        PersonLookup::Unread { reason } => {
                            unread.get_or_insert(reason);
                        }
                        PersonLookup::Inactive { .. } | PersonLookup::Missing => {}
                    }
                }
                if active {
                    GroupLookup::Members(
                        std::num::NonZeroUsize::new(members.len()).expect("non-empty member list"),
                    )
                } else if let Some(reason) = unread {
                    GroupLookup::Unread { reason }
                } else {
                    GroupLookup::NoActiveMembers
                }
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => GroupLookup::Missing,
        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
        Err(e) => GroupLookup::Unread {
            reason: e.to_string(),
        },
    };
    group_cache.insert(name.to_string(), lookup.clone());
    Ok(lookup)
}

/// The `ownership` outcome for a package new to Factory,
/// judged on the devel pair's effective ownership: the
/// package- and project-scoped owner entries' bugowner and
/// maintainer holders, read package-scoped first and only
/// until each role carries a live holder
/// ([`ownership_outcome`] judges). The one judge the worker
/// gate leg and the forward introduction path share: the
/// worker reaches it only for a package Factory's meta
/// already names, the forward candidate knows its devel
/// pair independently of a Factory package, so a package
/// absent from Factory is judged where its introduction is
/// actually filed. `acting_login` needs no read:
/// authentication already proves that holder live. An auth
/// failure on any holder read propagates.
pub(crate) fn ownership_outcome_for_owners(
    gateway: &dyn ObsGateway,
    owners: &[Owner],
    devel_package: &str,
    acting_login: Option<&str>,
) -> Result<CheckOutcome, GeectlError> {
    // Effective holders: package-scoped entries for this
    // package plus project-scoped entries (the devel project
    // and its ancestors, as the owner search walks them).
    // Entries for another package name someone else's
    // ownership. Package-scoped holders read first — the
    // metadata the submitter controls — and each role stops
    // reading at its first live holder, so a large ancestor
    // list behind a live package holder costs no reads and
    // cannot red the filing. Holders dedupe by (role, kind,
    // name): a name holding a role at both levels reads once.
    let mut ordered: Vec<(&str, bool, String)> = Vec::new();
    let mut seen: std::collections::BTreeSet<(&str, bool, String)> =
        std::collections::BTreeSet::new();
    for package_scoped in [true, false] {
        for owner in owners {
            let scoped = owner.package.as_deref() == Some(devel_package);
            if owner.package.is_some() && !scoped {
                continue;
            }
            if scoped != package_scoped {
                continue;
            }
            for (is_group, roles) in [(false, &owner.persons), (true, &owner.groups)] {
                for role in roles {
                    if role.role != "bugowner" && role.role != "maintainer" {
                        continue;
                    }
                    if role.name.trim().is_empty() {
                        continue;
                    }
                    let key = (
                        if role.role == "bugowner" {
                            "bugowner"
                        } else {
                            "maintainer"
                        },
                        is_group,
                        role.name.clone(),
                    );
                    if seen.insert(key.clone()) {
                        ordered.push(key);
                    }
                }
            }
        }
    }
    let mut person_cache: BTreeMap<String, PersonLookup> = BTreeMap::new();
    // The acting login is known live by authentication, so it
    // seeds the shared person cache: a group whose only
    // member is that holder is live without a whois read,
    // exactly as the direct holder below needs none. Without
    // the seed, an unavailable whois left such a group
    // unread beside a direct holder already proven live.
    if let Some(login) = acting_login {
        person_cache.insert(login.to_string(), PersonLookup::Active);
    }
    let mut group_cache: BTreeMap<String, GroupLookup> = BTreeMap::new();
    let mut read_role = |wanted: &str| -> Result<Vec<OwnershipHolder>, GeectlError> {
        let mut holders = Vec::new();
        for (role, is_group, name) in ordered.iter().filter(|(role, _, _)| *role == wanted) {
            let _ = role;
            let (holder, live) = if *is_group {
                let lookup = group_liveness(gateway, &mut person_cache, &mut group_cache, name)?;
                let live = matches!(lookup, GroupLookup::Members(_));
                (
                    OwnershipHolder::Group {
                        name: name.clone(),
                        lookup,
                    },
                    live,
                )
            } else if acting_login == Some(name.as_str()) {
                (
                    OwnershipHolder::Person {
                        login: name.clone(),
                        lookup: PersonLookup::Active,
                    },
                    true,
                )
            } else {
                let lookup = person_liveness(gateway, &mut person_cache, name)?;
                let live = lookup == PersonLookup::Active;
                (
                    OwnershipHolder::Person {
                        login: name.clone(),
                        lookup,
                    },
                    live,
                )
            };
            holders.push(holder);
            if live {
                break;
            }
        }
        Ok(holders)
    };
    let bugowners = read_role("bugowner")?;
    let maintainers = read_role("maintainer")?;
    Ok(ownership_outcome(&OwnershipRead {
        bugowners,
        maintainers,
    }))
}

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
    obs: SshObsClient<'a>,
    gitea: Option<&geectl::auth::Credentials>,
) -> Result<SshObsClient<'a>, GeectlError> {
    match gitea {
        Some(credentials @ geectl::auth::Credentials::Bearer { .. }) => {
            obs.with_gitea_credentials(credentials.clone())
        }
        _ => Ok(obs),
    }
}

/// A filing error: the geectl error that refused the filing,
/// plus what the submitter must do with it beyond the error
/// text. A validator refusal carries the first error
/// finding's rule id, so the submitter keys its refusal
/// streak on the rule without parsing the error string. A
/// filed-unwaived landing carries the request id it landed
/// as: the downgrade-waiver post-check found an unwaived
/// finding demoted by the forced retry, so the submitter
/// records the id (cap, self-filed) and escalates for a
/// human to revoke it, like a filed-foreign landing; it
/// never retries and never counts a refusal streak.
#[derive(Debug, Clone)]
pub struct FilingError {
    pub error: GeectlError,
    outcome: FilingErrorOutcome,
}

#[derive(Debug, Clone)]
enum FilingErrorOutcome {
    Other,
    ValidatorRefusal(Box<str>),
    FiledUnwaived(Box<str>),
    /// The forced filing failed ambiguously after the
    /// create may have landed, carrying an unwaived
    /// finding: the id is unknown, but the escalation
    /// signal must not be lost to a retry/adoption.
    FiledUnwaivedUnknown,
    /// The forced filing landed beside a foreign duplicate
    /// (geectl's `FiledForeignDuplicate`) carrying an
    /// unwaived finding: the exact id still reconciles
    /// through the foreign-duplicate arm, and this reason
    /// (the unwaived findings and the revoke instruction)
    /// rides that reconciliation — durably on the retained
    /// intent when the id cannot yet be recovered — instead
    /// of dropping at the duplicate branch.
    FiledUnwaivedForeignDuplicate(Box<str>),
}

impl FilingError {
    /// A filing error carrying no validator refusal.
    pub fn from_error(error: GeectlError) -> Self {
        Self {
            error,
            outcome: FilingErrorOutcome::Other,
        }
    }

    /// A filing error carrying the validator refusal rule
    /// it names, if any.
    pub fn refusal(error: GeectlError, rule: Option<Box<str>>) -> Self {
        Self {
            error,
            outcome: match rule {
                Some(rule) => FilingErrorOutcome::ValidatorRefusal(rule),
                None => FilingErrorOutcome::Other,
            },
        }
    }

    /// A filing that landed as `filed_id` with an unwaived
    /// finding demoted by the downgrade waiver.
    pub fn filed_unwaived(error: GeectlError, filed_id: Box<str>) -> Self {
        Self {
            error,
            outcome: FilingErrorOutcome::FiledUnwaived(filed_id),
        }
    }

    /// A forced filing that failed ambiguously with an
    /// unwaived finding demoted: possibly landed, id
    /// unknown, escalate instead of retrying.
    pub fn filed_unwaived_unknown(error: GeectlError) -> Self {
        Self {
            error,
            outcome: FilingErrorOutcome::FiledUnwaivedUnknown,
        }
    }

    /// A forced filing that landed beside a foreign
    /// duplicate with an unwaived finding demoted: the
    /// exact id reconciles as a filed-foreign duplicate,
    /// carrying `reason` through that reconciliation.
    pub fn filed_unwaived_foreign_duplicate(error: GeectlError, reason: Box<str>) -> Self {
        Self {
            error,
            outcome: FilingErrorOutcome::FiledUnwaivedForeignDuplicate(reason),
        }
    }

    pub fn filed_unwaived_unknown_landing(&self) -> bool {
        matches!(self.outcome, FilingErrorOutcome::FiledUnwaivedUnknown)
    }

    pub fn validator_refusal_rule(&self) -> Option<&str> {
        match &self.outcome {
            FilingErrorOutcome::ValidatorRefusal(rule) => Some(rule),
            _ => None,
        }
    }

    /// The unwaived reason a filed-foreign-duplicate
    /// landing carries through reconciliation, if any.
    pub fn unwaived_foreign_duplicate_reason(&self) -> Option<&str> {
        match &self.outcome {
            FilingErrorOutcome::FiledUnwaivedForeignDuplicate(reason) => Some(reason),
            _ => None,
        }
    }

    pub fn filed_id(&self) -> Option<&str> {
        match &self.outcome {
            FilingErrorOutcome::FiledUnwaived(id) => Some(id),
            _ => None,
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
            || !is_srcmd5_digest(revision)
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

/// One OBS package listing with its expanded identity: the
/// plain listing's files by name with their source md5s, and
/// the expanded source md5 of the revision they belong to.
/// The plain listing's own `srcmd5` is the unexpanded
/// revision — a link target move or a service rerun leaves
/// it unchanged — so `srcmd5` here is read from the expanded
/// listing bound to that unexpanded revision, never copied
/// from the plain listing. `None` when no expanded identity
/// can be proved (a broken link, an unsettled service, a
/// listing carrying no digest): no pin can be captured or
/// proved from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceTree {
    pub files: BTreeMap<String, String>,
    pub srcmd5: Option<String>,
    /// True when the package is linked or serviced: its
    /// expanded identity floats with the link target or the
    /// service result, so only a binding naming the expanded
    /// digest itself freezes the reviewed expansion. A
    /// numeric revision or the unexpanded digest names the
    /// plain revision, whose expansion is recomputed
    /// whenever it is read.
    pub expansion_floats: bool,
}

/// One Gitea branch listing with its head identity: the files
/// by path with their blob SHAs, read at `head_sha`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GiteaBranchTree {
    pub files: BTreeMap<String, String>,
    pub head_sha: String,
}

/// True when `value` is a source md5 digest: exactly 32 hex
/// digits. A pin that is not a digest proves nothing.
pub(crate) fn is_srcmd5_digest(value: &str) -> bool {
    crate::digest::is_hex_digest(value, 32)
}

/// True when `value` is a git commit SHA: exactly 40
/// (SHA-1) or 64 (SHA-256) hex digits, the shapes geectl's
/// forge reads accept. A pin that is neither proves nothing.
pub(crate) fn is_commit_sha(value: &str) -> bool {
    crate::digest::is_hex_digest(value, 40) || crate::digest::is_hex_digest(value, 64)
}

/// True when a listing's service state is settled: no
/// serviceinfo (no run recorded), or a `succeeded` code with
/// no error text. A contradictory listing — `succeeded`
/// beside an error — is not settled and names no expanded
/// identity. One rule for the stamp identity producer, the
/// daemon capture, and the build display expansion, so no
/// leg pins what another refuses.
pub(crate) fn service_settled(listing: &geectl::obs::DirectoryListing) -> bool {
    listing.serviceinfo.as_ref().is_none_or(|service| {
        service.code == geectl::obs::ServiceCode::Succeeded && service.error.is_none()
    })
}

/// Whether a resolved view answers for `instance`: its own
/// alias always; the empty/`default` labels only when the view
/// IS the default (filing) instance — an unlabeled entry
/// resolved to a named filing alias still answers, but a
/// non-default view asked about default work (or any other
/// alias) errors instead of silently serving it through the
/// wrong instance's credentials.
pub(crate) fn view_answers_label(resolved: &ResolvedInstance, instance: &str) -> bool {
    instance == resolved.alias
        || (resolved.is_default && (instance.is_empty() || instance == "default"))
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
    /// Resolve `instance` to its alias, URL, and whether the
    /// plain default credentials apply at the broker: the same
    /// routing as [`for_instance`], answered as data for the
    /// broker scope stamp. An empty label resolves to the
    /// filing alias (or the default client when none is
    /// known); a label naming the default alias on another URL
    /// resolves to that alias with `is_default` false, so the
    /// broker resolves the alias's own variables and never the
    /// plain pair. On a resolved view the label is checked
    /// against the view's own alias: the view answers with
    /// its stamped resolution only for that alias, and the
    /// empty/`default` labels are accepted only when the view
    /// IS the default instance — any other label on a view is
    /// a mismatched-view error (`no_obs_client_error`), never
    /// the stamped resolution served for another instance's
    /// work. A label with no client on the root gateway is
    /// the same error, like [`for_instance`]: the caller
    /// fails closed instead of routing through another
    /// instance's credentials.
    fn resolve_instance(&self, instance: &str) -> Result<ResolvedInstance, GeectlError>;
    /// The acting OBS login on this view's client: the Signature
    /// username the view authenticates as (OBS authentication
    /// is SSH-only), for the branch project and the forward
    /// self-check. None when the view's credentials name no
    /// username: the caller then has no login to prove, never
    /// another instance's.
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
    /// The build-results matrix for one package in one
    /// project, multibuild flavors included. The submitter
    /// judges the candidate branch package against the
    /// previous version before filing: parity over the judged
    /// subset for a devel update, 100% 1:1 across every arch,
    /// cell and flavor of the specified repository for a
    /// maintenance incident. A failed read is an error: the
    /// caller fails closed instead of filing unjudged.
    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError>;
    /// The solver-resolved build dependency graph of one
    /// repository/arch cell (`_builddepinfo`, geectl's typed
    /// `dependson` leaf): the whole table when `package` is
    /// `None`, else that package's entry. The build-cycle gate
    /// leg judges the target table with the candidate entry's
    /// dependencies substituted. A failed read is an error:
    /// the caller reads Unknown, never an acyclic graph.
    fn build_dependencies(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
    ) -> Result<Vec<PackageDeps>, GeectlError>;
    /// The `rdeps` gate outcome for the binary/subpackage
    /// names a filing drops, one set per target project
    /// aligned with `projects`: geectl's typed `whatdependson`
    /// leaf over every repository cell on a judged arch of
    /// each name's own project, judged by the shared
    /// reverse-dependency judge (`crate::rdeps`). A proven
    /// dependent is Fail, an unread meta or cell is Unknown,
    /// never Pass; dropped sets that do not align with
    /// `projects` are Unknown, never Pass over unjudged names;
    /// an auth rejection is an error the caller stops on.
    fn dropped_name_rdeps(
        &self,
        projects: &[String],
        submitted: &str,
        dropped_per_project: &[Vec<String>],
    ) -> Result<CheckOutcome, GeectlError>;
    /// The ABI surface of one package's built binaries in one
    /// project and repository (geectl `list_binaries` +
    /// `fileinfo` per cell): binary names, soname provides,
    /// Obsoletes entries, EVRs. `arches` names exactly the
    /// cells to read — the candidate side passes its settled
    /// judged cells, so a locked, excluded or out-of-scope
    /// arch cell is never listed and its retained stale
    /// binaries never enter the surface; `None` reads every
    /// architecture the repository builds (the shipped
    /// previous side, which has no candidate matrix). A
    /// named arch the repository does not build is missing
    /// evidence, an error. The soname-abi gate leg judges
    /// candidate against previous from this. Confirmed
    /// absence is distinguished from unread evidence: on
    /// the previous side (`arches` unnamed) a package
    /// absent from some declared repository architectures
    /// simply is not carried on those arches — the surface
    /// is the binaries the present arches carry, judged
    /// over the arches both sides share — and absent from
    /// every read cell of an existing project it is a new
    /// package (`None`). On the candidate side every named
    /// cell was judged settled-succeeded, so absence,
    /// emptiness or an unread listing/fileinfo in a named
    /// cell is partial evidence: the readable cells'
    /// surface still returns, and the caller names every
    /// settled arch it lacks Unknown beside it, so a
    /// proven loss on a readable arch dominates. On the
    /// previous side an unread cell is an error, never a
    /// partial surface that could prove a false loss; an
    /// auth failure propagates on either side. Source RPMs (`.src.rpm`, `.nosrc.rpm`) are
    /// never part of the surface: only installed binary
    /// RPMs carry ABI, and a requested candidate cell whose
    /// listing is present but carries zero installed
    /// binaries (empty, or source RPMs only) counts absent
    /// from that cell, partial evidence like a `NotFound`
    /// listing. On the previous side such a cell is a
    /// present package with no binaries to judge against,
    /// never a new package.
    fn binary_abi(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arches: Option<&BTreeSet<String>>,
    ) -> Result<Option<Vec<BinaryAbi>>, GeectlError>;
    /// The exported-symbol surface of one package's built
    /// binaries in one project and repository, for the
    /// abi-symbols warning leg: the RPMs of exactly the
    /// binaries in `binaries` (the surface `binary_abi`
    /// read for the same cell) that provide judged sonames
    /// are downloaded (geectl `download_binary`, bounded),
    /// their payloads extracted and their libraries' ELF
    /// dynamic symbols parsed (`crate::abi_symbols`).
    /// Binaries providing no judged soname, and the
    /// `-devel`/`-debuginfo`/`-debugsource` siblings, are
    /// never downloaded. The caller passes the leg's
    /// remaining download/extracted byte budgets; once spent, further
    /// binaries are unjudgeable rather than downloaded. A
    /// failed download or an unjudgeable RPM is an
    /// unjudgeable reason on the surface, never an empty
    /// symbol set; only an auth failure is an error, which
    /// the caller stops on.
    fn binary_symbols(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        binaries: &[BinaryAbi],
        download_budget_bytes: usize,
        extracted_budget_bytes: u64,
    ) -> Result<SymbolSurface, GeectlError>;
    /// The binaries the candidate build produced in its judged
    /// cells — the same cell discipline as the build leg: the
    /// devel subset for a devel update, the specified
    /// repository only for a maintenance incident — every RPM
    /// file name in every succeeded, non-dirty judged cell for
    /// the package (multibuild flavors included), parsed to
    /// name and arch. `complete` is false when a judged cell
    /// did not succeed (locked included: unsettled, its
    /// binaries unread), a repository carries no settled
    /// evidence, or an RPM file name does not parse — the
    /// duplicated-binaries leg then reads Unknown unless a
    /// duplicate is already proven. Cells outside the judged
    /// scope neither complete nor incomplete the set. A
    /// succeeded cell whose listing cannot be read likewise
    /// incompletes the set beside the readable cells' rows,
    /// never discarding them; only an auth failure (or the
    /// build-results read itself) is an error.
    fn candidate_binaries(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
    ) -> Result<CandidateBinaries, GeectlError>;
    /// The built RPMs the candidate build produced in its
    /// judged cells — the same cell discipline as
    /// [`ObsGateway::candidate_binaries`] — downloaded into
    /// `dest_dir` (one subdirectory per cell) for the daemon
    /// rpmcrab leg. Every listed `.rpm` is downloaded,
    /// source RPMs included: the leg judges the spec notices
    /// over the whole built set, like the worker's broker
    /// download. The set is complete only when every judged
    /// cell settled succeeded, listed, and downloaded within
    /// bounds, each file's bytes verified against the size
    /// its listing reported and digested; anything else —
    /// an unsettled or unread cell, an empty cell, an unsafe
    /// or duplicate name, a missing size, a count or total
    /// size over bound, a short download — returns the set
    /// incomplete naming why, and the leg reads NOT-PROVEN
    /// over it. Only an auth failure (or the build-results
    /// read itself) is an error.
    fn candidate_rpms(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
        dest_dir: &std::path::Path,
    ) -> Result<CandidateRpms, GeectlError>;
    /// The published rows for one binary name in one project
    /// repository (geectl's published-binary search): name, arch
    /// and the source package each row was built from, when the
    /// row carries it — plus whether the listing is proven
    /// complete. The checked geectl leaf
    /// (`search_published_binaries_checked`) reports whether
    /// the response was incomplete — a malformed row skipped,
    /// the result set truncated, or the advertised match
    /// count contradicting the parsed rows — and completeness
    /// is exactly its negation: an incomplete listing cannot
    /// prove the absence of a foreign source row, so the leg
    /// stays Unknown rather than passing on a listing that
    /// may have been truncated.
    fn published_binary_sources(
        &self,
        project: &str,
        repository: &str,
        binary: &str,
    ) -> Result<(Vec<PublishedBinaryRow>, bool), GeectlError>;
    /// The merged-repo installcheck snapshot for one
    /// submission: per judged cell, the candidate binaries
    /// built in `candidate_project` and the target
    /// repository binaries in `target_project` they land
    /// among, with provides/requires/conflicts/obsoletes
    /// and owned files ([`crate::installcheck::RepoCell`]),
    /// read through geectl's merged-repo leaf: candidate
    /// succeeded cells only, the target side the whole
    /// published repository, checksum-verified. A cell that
    /// cannot be fully read is an error, never a partial
    /// cell; no succeeded candidate cell is an empty list,
    /// which the judge reads Unknown. A failed read is an
    /// error; the caller fails closed the same way.
    fn merged_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        target_project: &str,
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError>;
    /// The candidate-only installcheck snapshot for one
    /// submission: per judged cell, the candidate binaries
    /// and the target snapshot identity, read through
    /// geectl's candidate-only leaf without reading target
    /// repodata. The returned cells carry an empty target:
    /// they judge only against a cached snapshot index
    /// naming that identity
    /// ([`crate::installcheck::installcheck_outcome_if_cached`]),
    /// and a cache miss falls back to `merged_repo_cells`,
    /// which reads the target whole. No succeeded candidate
    /// cell is an empty list; a failed read is an error.
    fn candidate_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        target_project: &str,
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError>;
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
    /// One OBS person by login, with account state. Holder
    /// liveness reads through this: a
    /// missing login is `NotFound`, an inactive account carries
    /// its state, and any other failed read is an error the
    /// caller reads Unknown — never "exists". (The owner search
    /// enriches persons itself but masks a 404 as no email, so
    /// existence and state need this explicit read.)
    fn person(&self, login: &str) -> Result<Person, GeectlError>;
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
    /// One source file's raw bytes, capped at `max_bytes`:
    /// the byte-judged evidence read (patches, zips,
    /// signatures, keyrings), where a text read would refuse
    /// or mangle binary content. Over the cap is an error,
    /// never truncated bytes judged as whole.
    fn source_file_bytes(
        &self,
        project: &str,
        package: &str,
        file: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError>;
    /// One Gitea git blob's raw bytes by its listing SHA,
    /// capped at `max_bytes` decoded bytes: the Gitea arm's
    /// byte-judged evidence read, pinned to the exact tree
    /// the listing stamped. The cap is the caller's
    /// remaining aggregate budget, enforced at read time —
    /// over the cap is an error, never bytes fetched whole
    /// and discarded. Needs the Gitea arm; without one it
    /// fails closed.
    fn gitea_blob_bytes(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError>;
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
    /// The plain files of a package plus its expanded source
    /// md5: the checked revision a filing pins, captured with
    /// the listing that stamps the gate tree. The expanded
    /// identity moves on a `_link` retarget or a service rerun
    /// even when the gate tree key (which drops `_link` and
    /// `_service:*`) does not change. `srcmd5` is `None` when
    /// no expanded identity can be proved: no pin can be
    /// captured or proved.
    fn source_tree(&self, project: &str, package: &str) -> Result<SourceTree, GeectlError>;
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
    /// The rev-aware form of [`source_tree`]: the plain files
    /// at a revision plus that revision's expanded source md5.
    /// The submitter compares a forward's current expanded
    /// identity against the reviewed revision's: the plain
    /// listings alone cannot see a link target move.
    fn source_tree_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<SourceTree, GeectlError>;
    fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError>;
    /// The SLE/SLFO membership verdict for `package` in the
    /// target project (geectl's `sle_membership` leaf over the
    /// target's `OSRT:Config` routing): `NotSle` only when the
    /// config was read (or proven absent) and neither decline
    /// applies. A failed or malformed read is an error, never
    /// `NotSle`: the caller refuses filing fail-closed instead
    /// of defaulting to the Factory/community Leap route.
    fn sle_membership_kind(
        &self,
        target_project: &str,
        package: &str,
    ) -> Result<SleMembershipKind, GeectlError>;
    /// The server-recorded `OBS:UpdateProject` of `project`
    /// (geectl's `project_update_project` proof leaf): `Some`
    /// names what the server itself records, `None` proves no
    /// update project is recorded. A failed or malformed read
    /// is an error, never `None`: the SLE incident target
    /// proof fails closed instead of judging on the project
    /// name alone.
    fn project_update_project(&self, project: &str) -> Result<Option<String>, GeectlError>;
    /// Whether Factory devel membership allows a filing from
    /// `source_project` with no recorded devel: a known
    /// Factory devel project (the `devel-whitelist` or a
    /// devel-packages mapping value), or membership not
    /// enforced in Factory's config — the same predicate
    /// geectl's filing guard applies at the POST, judged at
    /// the forward gate so the verdict is WrongDevel instead
    /// of Due-then-hourly-filing-refusal. A failed read is
    /// an error, never a guessed
    /// verdict: the forward gate fails closed instead of
    /// treating a plausible devel-shaped name as membership.
    fn factory_devel_membership_allows(&self, source_project: &str) -> Result<bool, GeectlError>;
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
    /// File one multi-action create request through geectl's
    /// `SrFiling::file_create_request`: the batched
    /// coordinated release's one submission, one submit action
    /// per member under the one description. Unforced only:
    /// the downgrade waiver's registry-wide force cannot scope
    /// to one action of many, so a validator refusal stands
    /// and the batch escalates on its refusal streak instead
    /// of filing demoted findings for sibling members.
    fn file_create_request(
        &self,
        payload: &CreateRequestPayload,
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
    /// The files of a Gitea branch plus the head commit they
    /// were read at: the checked head a maintenance filing
    /// pins, captured from the same read that stamps the gate
    /// tree. The tree is read at the head commit, so the files
    /// are that commit's even when the branch moves mid-read.
    fn gitea_branch_tree(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<GiteaBranchTree, GeectlError>;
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
    /// `SshObsClient` directly.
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
    /// The repositories of one project: names, architectures
    /// and rebuild paths (geectl's `list_repositories`). The
    /// maintenance worker route reads the release project's
    /// `standard` architectures and verifies the candidate
    /// branch project carries the specified repository
    /// building against it. A failed read is an error: an
    /// unread repository set proves nothing.
    fn list_repositories(&self, project: &str) -> Result<Vec<Repository>, GeectlError>;
    /// Add one repository to a project (geectl's
    /// `add_repository`, publishing left enabled). The
    /// maintenance worker route adds the specified repository
    /// to the candidate branch project when the branch step
    /// created none — the Gitea maintenance branch copies no
    /// repositories. Dry-run records the plan and adds
    /// nothing.
    fn add_repository(
        &self,
        project: &str,
        repository: &Repository,
        dry_run: &DryRun,
    ) -> Result<AddRepositoryOutcome, GeectlError>;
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
    /// A package delete is judged by the shared reverse-dependency
    /// judge (`crate::rdeps`) before filing, dry-run included: a
    /// dependent in any repository of the target project on a
    /// judged arch, or an unread cell, refuses. The two refusals
    /// stay distinct by error kind — a proven dependent is
    /// `ValidationFailed` (a policy refusal), unavailable rdeps
    /// evidence is `ServerError` — so a caller never parses the
    /// message to tell them apart. Repository and whole-project
    /// deletes name no single package the judge can clear, so
    /// they refuse unjudged (`InvalidInput`) rather than file
    /// past the gate.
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
    obs: &'a SshObsClient<'a>,
    /// The Factory-role project: `openSUSE:Factory`, or the
    /// bounded home-lab `factory_project` subproject.
    factory_project: String,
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
    /// The operator's recorded intentional-downgrade
    /// decisions: a filing whose exact package, target, and
    /// EVR pair one names earns a waiver scoped to that
    /// downgrade's own validator findings (see
    /// `downgrade_waiver`), so the filing-time validator
    /// does not refuse what the gate already allowed on
    /// the recorded decision — and no other
    /// finding is waived with it. Empty waives nothing.
    downgrade_overrides: Vec<DowngradeOverride>,
}

/// The downgrade-waiver wiring over any gateway: read the
/// source specs at the payload's pinned revision (listing
/// and content) and the target specs current, then judge
/// the pure decision. `Some(specs)` names every authorized
/// version-lower spec, the exact findings the waiver may
/// cover; any read failure, or a pinned revision that does
/// not parse, waives nothing.
fn downgrade_waiver_for(
    gateway: &dyn ObsGateway,
    downgrade_overrides: &[DowngradeOverride],
    payload: &SrPayload,
    announce: bool,
) -> Option<Vec<crate::downgrade_policy::DowngradeSpec>> {
    if downgrade_overrides.is_empty() {
        return None;
    }
    let read_specs = |project: &str, package: &str, rev: Option<RevisionSpec>| {
        let listing = match &rev {
            Some(rev) => gateway.source_files_at_rev(project, package, rev).ok()?,
            None => gateway.source_files(project, package).ok()?,
        };
        let mut pairs = Vec::new();
        for name in listing
            .keys()
            .filter(|name| crate::gates::is_spec_file(name))
        {
            let text = gateway
                .source_file(project, package, name, rev.clone())
                .ok()?;
            pairs.push((name.clone(), text));
        }
        Some(pairs)
    };
    let source_rev = match payload.source_rev() {
        Some(rev) => match RevisionSpec::parse(rev) {
            Ok(rev) => Some(rev),
            Err(_) => return None,
        },
        None => None,
    };
    let source = read_specs(
        payload.source_project(),
        payload.source_package(),
        source_rev,
    )?;
    let target = read_specs(payload.target_project(), payload.target_package(), None)?;
    let judgement = crate::downgrade_policy::judge_downgrade(
        &source,
        Some(&target),
        Some(payload.target_package()),
        Some(payload.target_project()),
        downgrade_overrides,
    );
    if !judgement.fully_authorized() {
        return None;
    }
    if announce {
        eprintln!(
            "filing {} to {} on a recorded downgrade decision: {}",
            payload.target_package(),
            payload.target_project(),
            judgement.allowed.join("; "),
        );
    }
    Some(judgement.authorized_specs)
}

/// The version an EVR spelling names: epoch and release
/// stripped. An RPM version carries no `-`, so the first
/// dash opens the release.
fn evr_version(evr: &str) -> &str {
    let without_epoch = match evr.split_once(':') {
        Some((epoch, rest)) if !epoch.is_empty() && epoch.chars().all(|c| c.is_ascii_digit()) => {
            rest
        }
        _ => evr,
    };
    without_epoch.split('-').next().unwrap_or(without_epoch)
}

/// Whether one validator error finding is exactly an
/// authorized downgrade's own finding: the
/// `version-downgrade` refusal naming an authorized spec's
/// filed/target EVR pair, or the changelog
/// `upstream-releases` OLDER refusal naming its versions.
/// The same rules' other errors — a macro or missing
/// version, an invalid epoch, a missing release, a
/// changelog range problem — are not the downgrade and
/// never match. Matching is the validator's exact message
/// shape, so a reworded finding fails closed (the filing
/// refuses) instead of waiving by rule alone.
fn authorized_downgrade_finding(
    finding: &geectl::validators::Finding,
    specs: &[crate::downgrade_policy::DowngradeSpec],
) -> bool {
    // Both spellings of a zero epoch match: the authorized
    // pair carries the validator's spelling, and a finding
    // rendering the other spelling of the same pair is
    // still its own.
    let variants = |evr: &str| {
        if evr.contains(':') {
            vec![evr.to_string()]
        } else {
            vec![evr.to_string(), format!("0:{evr}")]
        }
    };
    specs.iter().any(|spec| match finding.rule {
        "version-downgrade" => variants(&spec.filed_evr).iter().any(|filed| {
            variants(&spec.target_evr).iter().any(|target| {
                finding.message
                    == format!(
                        "{}: filed EVR {filed} is older than {target} in the target \u{2014} a downgrade",
                        spec.file
                    )
            })
        }),
        "upstream-releases" => {
            finding.message
                == format!(
                    "{} here is older than {} in the target: a downgrade, or a checkout the target has moved past",
                    evr_version(&spec.filed_evr),
                    evr_version(&spec.target_evr)
                )
        }
        _ => false,
    })
}

/// Whether a refused filing's error findings are only the
/// authorized downgrade's own: at least one error, and
/// every error an authorized finding. A refusal carrying
/// any unrelated error — source-url mechanism included —
/// is not waived.
fn refusal_is_only_authorized_downgrade(
    findings: &[geectl::validators::Finding],
    specs: &[crate::downgrade_policy::DowngradeSpec],
) -> bool {
    let mut errors = findings
        .iter()
        .filter(|finding| finding.severity == geectl::validators::Severity::Error)
        .peekable();
    errors.peek().is_some() && errors.all(|finding| authorized_downgrade_finding(finding, specs))
}

/// Findings a forced attempt carries that the unforced
/// refusal did not and the waiver does not authorize: an
/// unrelated error arising after the refusal (target or
/// source moving in that window) demoted by the
/// registry-wide force, or a new warning beside it. Force
/// demotes severity, so identity is rule plus message; a
/// finding already present unforced, warning or authorized
/// error, is not new.
fn unwaived_forced_findings<'f>(
    first: &[geectl::validators::Finding],
    forced: &'f [geectl::validators::Finding],
    specs: &[crate::downgrade_policy::DowngradeSpec],
) -> Vec<&'f geectl::validators::Finding> {
    forced
        .iter()
        .filter(|finding| {
            !authorized_downgrade_finding(finding, specs)
                && !first
                    .iter()
                    .any(|seen| seen.rule == finding.rule && seen.message == finding.message)
        })
        .collect()
}

/// The unwaived finding whose rule keys a refusal streak:
/// the first error-severity one, never a warning ahead of
/// it in registry order. Reasons name every finding via
/// unwaived_reason; this only picks the streak rule.
fn primary_unwaived<'f>(
    unwaived: &[&'f geectl::validators::Finding],
) -> &'f geectl::validators::Finding {
    unwaived
        .iter()
        .find(|finding| finding.severity == geectl::validators::Severity::Error)
        .unwrap_or(&unwaived[0])
}

fn unwaived_reason(unwaived: &[&geectl::validators::Finding]) -> String {
    // Name every unwaived finding: force demotes severity
    // in the report, so no primary can be picked on the
    // forced arms and an unnamed demoted error must not
    // hide behind a warning.
    let named: Vec<String> = unwaived
        .iter()
        .map(|finding| format!("{}: {}", finding.rule, finding.message))
        .collect();
    format!("unwaived findings [{}]", named.join("; "))
}

/// Whether a filing POST failure of this kind is
/// ambiguous: the request may have landed server-side
/// before the failure surfaced. Ambiguous failures retain
/// the durable intent unresolved; the next cycle
/// reconciles exactly before any re-POST. The one shared
/// classification: the gateway's forced-unwaived mapping
/// and the submitter's intent retention both read it, so
/// the two decision paths cannot diverge. The match is
/// exhaustive over geectl's kinds, so a new kind forces
/// the audit instead of silently reading as a proven
/// refusal: transport, timeout, 5xx, redirect, internal
/// and TLS failures surface after the request went out,
/// and the response-side kinds — an oversized or
/// undecodable response, a post-create search refusal
/// — mean the filing may have landed while its
/// answer could not be read, and a filed-unchecked-head
/// stands open on an unchecked tree. Everything else is
/// a proven refusal or a local failure that never
/// reached the POST: a validator refusal, auth,
/// duplicate, invalid input, rate limit or permission
/// refusal proves nothing landed.
pub(crate) fn ambiguous_filing_error_kind(kind: ErrorKind) -> bool {
    match kind {
        ErrorKind::NetworkError
        | ErrorKind::Timeout
        | ErrorKind::ServerError
        | ErrorKind::Redirect
        | ErrorKind::InternalError
        | ErrorKind::TlsError
        | ErrorKind::ContentTooLarge
        | ErrorKind::UndecodableContent
        | ErrorKind::UnsupportedContentEncoding
        | ErrorKind::ResultLimitExceeded
        | ErrorKind::SearchTooBroad
        | ErrorKind::FiledUncheckedHead => true,
        ErrorKind::NotFound
        | ErrorKind::AuthFailed
        | ErrorKind::InvalidInput
        | ErrorKind::UnsupportedFlagForBackend
        | ErrorKind::AlreadyExists
        | ErrorKind::FiledForeignDuplicate
        | ErrorKind::ConfigError
        | ErrorKind::MissingCredentials
        | ErrorKind::RateLimited
        | ErrorKind::CredentialsNotForwarded
        | ErrorKind::ValidationFailed
        | ErrorKind::BuildFailed
        | ErrorKind::BuildTimeout
        | ErrorKind::BuildInProgress
        | ErrorKind::UntrustedProject
        | ErrorKind::MultibuildFlavorRequired
        | ErrorKind::UnsupportedArch
        | ErrorKind::UnsupportedOs
        | ErrorKind::ImageUnavailable
        | ErrorKind::CgroupUnavailable
        | ErrorKind::ProcfsUnavailable
        | ErrorKind::CacheCorrupt
        | ErrorKind::BuildRootInUse
        | ErrorKind::NotAGeectlBuildRoot
        | ErrorKind::ServiceFailed
        | ErrorKind::SpecCleanerFailed
        | ErrorKind::PrecheckinFailed
        | ErrorKind::PrecheckinNotIdempotent
        | ErrorKind::WorkingCopyNotFound
        | ErrorKind::WorkingCopyOutdated
        | ErrorKind::WorkingCopyInconsistent
        | ErrorKind::ProjectMetaChanged
        | ErrorKind::PrePushCheckFailed
        | ErrorKind::FileConflict
        | ErrorKind::NothingToCommit
        | ErrorKind::CommitInputsChanged
        | ErrorKind::NoGit
        | ErrorKind::TooManyRepositories
        | ErrorKind::MaintainedProductWrite
        | ErrorKind::ScmsyncFedTarget
        | ErrorKind::SleRoutedTarget
        | ErrorKind::DevelProjectWrite
        | ErrorKind::DerivedDirectoryRedirected => false,
    }
}

/// Whether a filing error may have landed server-side
/// (see `ambiguous_filing_error_kind`).
fn ambiguous_filing_error(error: &GeectlError) -> bool {
    ambiguous_filing_error_kind(error.kind())
}

/// Whether `error` is an actual validator refusal: geectl
/// refuses validator errors as `InvalidInput` /
/// `ValidationFailed` before the create POST, so only those
/// kinds prove nothing landed. Any other error carrying
/// findings — a warning beside a timed-out create, an auth
/// or read failure beside the authorized downgrade — is not
/// a refusal, and assigning it a refusal rule would clear
/// the durable intent over a possible landing.
fn is_validator_refusal(error: &GeectlError) -> bool {
    matches!(
        error.kind(),
        ErrorKind::InvalidInput | ErrorKind::ValidationFailed
    )
}

/// The refusal rule a failed filing carries: the first
/// error finding's rule, but only for an actual validator
/// refusal (see `is_validator_refusal`).
fn filing_refusal_rule_for(
    error: &GeectlError,
    findings: &[geectl::validators::Finding],
) -> Option<Box<str>> {
    if is_validator_refusal(error) {
        filing_refusal_rule(findings)
    } else {
        None
    }
}

/// Map a forced attempt's error carrying unwaived findings
/// to the filing error the submitter acts on. Dry-run cannot
/// land, so it refuses naming the findings. A
/// filed-foreign-duplicate landed beside a foreign request:
/// the unwaived reason and revoke instruction ride the
/// foreign-duplicate reconciliation. An ambiguous failure
/// may have landed demoted: escalate, id unknown. Anything
/// else is a proven refusal or a failure that never landed,
/// keeping its shape (and a refusal rule only for an actual
/// validator refusal).
fn forced_unwaived_error(
    error: GeectlError,
    unwaived: &[&geectl::validators::Finding],
    forced_findings: &[geectl::validators::Finding],
    live: bool,
) -> FilingError {
    if !live {
        return FilingError::refusal(
            GeectlError::new(
                error.kind(),
                format!(
                    "{error}; downgrade waiver dry-run refused: {}",
                    unwaived_reason(unwaived)
                ),
            ),
            Some(primary_unwaived(unwaived).rule.into()),
        );
    }
    if error.kind() == ErrorKind::FiledForeignDuplicate {
        let reason = format!(
            "downgrade waiver forced filing landed with {}; revoke it",
            unwaived_reason(unwaived)
        );
        return FilingError::filed_unwaived_foreign_duplicate(
            GeectlError::new(error.kind(), format!("{error}; {reason}")),
            reason.into_boxed_str(),
        );
    }
    if ambiguous_filing_error(&error) {
        return FilingError::filed_unwaived_unknown(GeectlError::new(
            error.kind(),
            format!(
                "{error}; downgrade waiver forced filing may have landed with {}; check and revoke it",
                unwaived_reason(unwaived)
            ),
        ));
    }
    let rule = filing_refusal_rule_for(&error, forced_findings);
    FilingError::refusal(error, rule)
}

impl<'a> GeectlObsGateway<'a> {
    pub fn new(obs: &'a SshObsClient<'a>) -> Self {
        GeectlObsGateway {
            obs,
            display_client: Default::default(),
            gitea: None,
            by_instance: BTreeMap::new(),
            default_alias: None,
            default_alias_configured: false,
            resolved: None,
            obs_url: None,
            downgrade_overrides: Vec::new(),
            factory_project: crate::factory::FACTORY_PROJECT.to_string(),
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
        default_obs: &'a SshObsClient<'a>,
        clients: impl IntoIterator<Item = (String, String, bool, &'a SshObsClient<'a>)>,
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
            // answers with, so the broker scope and the client
            // select together. Only the filing alias's view is
            // the default instance — a view literally named
            // `default` on another URL is not, so its broker
            // never resolves the plain default credentials.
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
            downgrade_overrides: Vec::new(),
            factory_project: crate::factory::FACTORY_PROJECT.to_string(),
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

    /// Attach the recorded downgrade decisions to this
    /// gateway and every per-instance view, so a filing
    /// through any view judges the same entries.
    /// Attach the lab Factory-role project to this gateway
    /// and every per-instance view, so devel reads through
    /// any view name the lab project. Empty keeps the real
    /// Factory.
    pub fn with_factory_project(mut self, factory_project: &str) -> Self {
        if !factory_project.is_empty() {
            self.factory_project = factory_project.to_string();
            for view in self.by_instance.values_mut() {
                view.factory_project = factory_project.to_string();
            }
        }
        self
    }

    pub fn with_downgrade_overrides(mut self, overrides: &[DowngradeOverride]) -> Self {
        self.downgrade_overrides = overrides.to_vec();
        for view in self.by_instance.values_mut() {
            view.downgrade_overrides = overrides.to_vec();
        }
        self
    }

    /// The authorized downgrade specs of this filing, when
    /// it is the exact downgrade a recorded entry
    /// authorizes: package, target project, and both EVRs
    /// read live from the source (at its pinned revision)
    /// and target specs, judged by the shared policy over
    /// the validator's full-EVR verdict. The source specs are read
    /// at the payload's pinned revision (listing and
    /// content); the target reads current, as the filing's
    /// own reads do. Any read failure, or a pinned revision
    /// that does not parse, waives nothing — the registry
    /// then refuses as it always has, fail-closed.
    fn downgrade_waiver(
        &self,
        payload: &SrPayload,
    ) -> Option<Vec<crate::downgrade_policy::DowngradeSpec>> {
        downgrade_waiver_for(self, &self.downgrade_overrides, payload, true)
    }

    /// The same waiver recomputed without announcing it:
    /// the bracket re-check inside one filing must not print
    /// the recorded-decision line a second time.
    fn downgrade_waiver_quiet(
        &self,
        payload: &SrPayload,
    ) -> Option<Vec<crate::downgrade_policy::DowngradeSpec>> {
        downgrade_waiver_for(self, &self.downgrade_overrides, payload, false)
    }

    /// File one submit/forward payload with the downgrade
    /// waiver scoped to the authorized findings. geectl and
    /// the validator offer only registry-wide force, which
    /// demotes every error — source-url mechanism included —
    /// so the filing first runs unforced: it files as-is
    /// when no downgrade finding fires, and only a refusal
    /// whose every error finding is the authorized
    /// downgrade's own retries forced, where the demoted
    /// findings surface as warnings. A refusal carrying any
    /// unrelated error stands, exactly as an unwaived
    /// filing's would. The refused first attempt files
    /// nothing: geectl runs the validator check before the
    /// create POST and supersedes only after it.
    ///
    /// The forced retry is bracketed against the source or
    /// target moving after the refusal: the waiver is
    /// recomputed (quietly) and must name the same specs,
    /// then a second unforced attempt must refuse on the
    /// authorized downgrade alone with no new finding,
    /// before anything files forced. The bracket attempt
    /// is unforced, so a live filing prints no dry-run
    /// dump for it; when it files instead, the downgrade
    /// finding no longer fires and that filing stands.
    /// A change arising inside the final forced attempt
    /// itself is caught by the same comparison after it
    /// and escalated with the filed id recorded, never
    /// silently demoted. A target move after the final
    /// validator run but before the create POST produces
    /// no finding at all, so nothing here catches it; that
    /// is the inherent filing race every filing carries,
    /// and closing the demotion window itself needs
    /// scoped force in the validator registry.
    fn file_with_scoped_downgrade_waiver(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
        file: impl Fn(&SrFiling<'_>) -> Result<Option<FiledRequest>, GeectlError>,
    ) -> Result<Option<FiledRequest>, FilingError> {
        guarded_filing(|| {
            let waiver = self.downgrade_waiver(payload);
            // One attempt, reduced to owned evidence: the
            // validator findings, the dry-run plan lines and
            // the result. The filing object borrows its
            // dry-run guard, so neither leaves the attempt.
            let attempt = |force: bool, dry: bool| {
                let geectl_dry = geectl::obs::DryRun::new(dry);
                let filing = SrFiling::new(
                    self.obs.as_obs(),
                    &geectl_dry,
                    geectl::validators::ValidatorRegistry::new().with_force(force),
                );
                let result = file(&filing);
                (
                    filing.validator_report().findings,
                    geectl_dry.plan(),
                    result,
                )
            };
            let (findings, plan, result) = attempt(false, dry_run.enabled());
            // Only a validator refusal retries forced
            // (geectl refuses validator errors as
            // InvalidInput): an auth/read/server error
            // carrying authorized findings stops here,
            // never another attempt.
            let waivable = match (&waiver, &result) {
                (Some(specs), Err(error)) => {
                    matches!(
                        error.kind(),
                        ErrorKind::InvalidInput | ErrorKind::ValidationFailed
                    ) && refusal_is_only_authorized_downgrade(&findings, specs)
                }
                _ => false,
            };
            if !waivable {
                surface_filing_warnings(&findings, payload, &result);
                dry_run.merge_plan(&plan);
                return result.map_err(|error| {
                    FilingError::refusal(error.clone(), filing_refusal_rule_for(&error, &findings))
                });
            }
            let specs = waiver.as_deref().unwrap_or_default();
            // Bracket the retry: a waiver recomputed after
            // the refusal must still authorize the same
            // specs, and a second unforced attempt must
            // refuse on the authorized downgrade alone with
            // no new finding, before anything files forced.
            if self.downgrade_waiver_quiet(payload).as_deref() != Some(specs) {
                dry_run.merge_plan(&plan);
                return result.map_err(|error| {
                    FilingError::refusal(
                        GeectlError::new(
                            error.kind(),
                            format!(
                                "{error}; downgrade waiver bracket: waiver no longer authorizes the same specs (source or target moved after the refusal)"
                            ),
                        ),
                        filing_refusal_rule_for(&error, &findings),
                    )
                });
            }
            let (bracket_findings, bracket_plan, bracket_result) =
                attempt(false, dry_run.enabled());
            if bracket_result.is_ok() {
                // The downgrade finding no longer fires: the
                // unforced attempt filed (or planned) as-is,
                // no waiver needed.
                surface_filing_warnings(&bracket_findings, payload, &bracket_result);
                dry_run.merge_plan(&bracket_plan);
                return bracket_result.map_err(|error| {
                    FilingError::refusal(
                        error.clone(),
                        filing_refusal_rule_for(&error, &bracket_findings),
                    )
                });
            }
            let bracket_unwaived = unwaived_forced_findings(&findings, &bracket_findings, specs);
            // Proceed forced only when the bracket refused
            // on the authorized downgrade alone: any other
            // bracket error (auth/read/server before the
            // validators, or a new finding) stands named,
            // never another authenticated attempt.
            let bracket_clean = matches!(&bracket_result, Err(error) if matches!(error.kind(), ErrorKind::InvalidInput | ErrorKind::ValidationFailed))
                && refusal_is_only_authorized_downgrade(&bracket_findings, specs)
                && bracket_unwaived.is_empty();
            if !bracket_clean {
                // A refusal rule only for an actual validator
                // refusal: a new warning beside a bracket
                // attempt that passed validation and timed out
                // on the create POST may have landed, so the
                // intent must stay unresolved for exact
                // reconciliation instead of clearing as a
                // proven refusal.
                let bracket_refused =
                    matches!(&bracket_result, Err(error) if is_validator_refusal(error));
                let rule = if !bracket_refused {
                    None
                } else if bracket_unwaived.is_empty() {
                    filing_refusal_rule(&bracket_findings)
                } else {
                    Some(primary_unwaived(&bracket_unwaived).rule.into())
                };
                dry_run.merge_plan(&plan);
                dry_run.merge_plan(&bracket_plan);
                return Err(FilingError::refusal(
                    match bracket_result {
                        Err(error) => GeectlError::new(
                            error.kind(),
                            if bracket_unwaived.is_empty() {
                                format!(
                                    "{error}; downgrade waiver bracket refused: bracket attempt did not refuse on the authorized downgrade alone"
                                )
                            } else if is_validator_refusal(&error) {
                                format!(
                                    "{error}; downgrade waiver bracket refused: {}",
                                    unwaived_reason(&bracket_unwaived)
                                )
                            } else {
                                format!(
                                    "{error}; downgrade waiver bracket attempt failed with {}; the filing may have landed and must reconcile before any retry",
                                    unwaived_reason(&bracket_unwaived)
                                )
                            },
                        ),
                        Ok(_) => unreachable!("bracket Ok returned above"),
                    },
                    rule,
                ));
            }
            let (forced_findings, plan, result) = attempt(true, dry_run.enabled());
            let unwaived = unwaived_forced_findings(&findings, &forced_findings, specs);
            surface_filing_warnings(&forced_findings, payload, &result);
            dry_run.merge_plan(&plan);
            if !unwaived.is_empty()
                && let Ok(filed) = &result
            {
                return Err(match filed {
                    // Landed: escalate with the id recorded,
                    // never a refusal streak or a retry.
                    Some(request) => FilingError::filed_unwaived(
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "downgrade waiver forced request {} with {}; revoke it",
                                request.id,
                                unwaived_reason(&unwaived)
                            ),
                        ),
                        request.id.clone().into_boxed_str(),
                    ),
                    None => FilingError::refusal(
                        GeectlError::new(
                            ErrorKind::InternalError,
                            format!(
                                "downgrade waiver dry-run refused: {}",
                                unwaived_reason(&unwaived)
                            ),
                        ),
                        Some(primary_unwaived(&unwaived).rule.into()),
                    ),
                });
            }
            // A forced attempt failing ambiguously with an
            // unwaived finding may have landed demoted:
            // escalate with the finding named, id unknown,
            // never a retry whose adoption loses the signal.
            // A proven pre-create refusal keeps its shape.
            result.map_err(|error| {
                if unwaived.is_empty() {
                    let rule = filing_refusal_rule_for(&error, &forced_findings);
                    FilingError::refusal(error, rule)
                } else {
                    forced_unwaived_error(error, &unwaived, &forced_findings, dry_run.live())
                }
            })
        })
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

    fn list_source_tree(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<SourceTree, GeectlError> {
        let mut listing = self.obs.list_files(project, package, rev, false)?;
        let expansion_floats = listing_expansion_floats(&listing);
        let mut srcmd5 = self.expanded_srcmd5(project, package, &listing)?;
        if expansion_floats && srcmd5.is_some() {
            // Bracket the capture: the expanded identity floats
            // with the link target or the service result while
            // the plain listing stands still, so one expanded
            // read after the plain read can pin an expansion
            // the stamped listing was never captured against.
            // Re-read the plain listing and the expansion, and
            // return the re-read listing: the files this capture
            // reports sit between the two expanded reads, and
            // the pin stands only when the listing re-reads
            // unchanged and the expansion re-reads as the same
            // identity on both sides of it. A move inside the
            // window carries no pin (fail closed), never the
            // moved identity.
            let reread = self.obs.list_files(project, package, rev, false)?;
            let again = if reread == listing {
                self.expanded_srcmd5(project, package, &reread)?
            } else {
                None
            };
            if !matches!(
                (&srcmd5, &again),
                (Some(first), Some(second)) if first.eq_ignore_ascii_case(second)
            ) {
                srcmd5 = None;
            }
            listing = reread;
        }
        Ok(SourceTree {
            srcmd5,
            expansion_floats,
            files: listing
                .entries
                .into_iter()
                .map(|file| (file.name, file.md5.unwrap_or_else(|| "-".to_string())))
                .collect(),
        })
    }

    /// The expanded source md5 of a plain listing, or `None`
    /// when it cannot be proved. The plain listing's `srcmd5`
    /// is the unexpanded revision: for a package with no link
    /// and no service that is also the expanded identity. A
    /// linked or serviced package reads its expanded identity
    /// from the expanded listing pinned at the unexpanded
    /// revision, so the expansion judged is that revision's —
    /// a link target move or service rerun since the gate
    /// stamped moves the expanded md5 even though the plain
    /// listing (and the gate tree key over it) stands still.
    /// A broken link or an unsettled service proves nothing.
    fn expanded_srcmd5(
        &self,
        project: &str,
        package: &str,
        listing: &geectl::obs::DirectoryListing,
    ) -> Result<Option<String>, GeectlError> {
        let Some(plain) = listing
            .srcmd5
            .as_deref()
            .filter(|srcmd5| is_srcmd5_digest(srcmd5))
        else {
            return Ok(None);
        };
        if listing.link_error.is_some() {
            return Ok(None);
        }
        if !service_settled(listing) {
            return Ok(None);
        }
        // Every binding the plain listing carries must name
        // its own revision: a link or service binding naming
        // another revision means this listing's expansion
        // belongs to that revision, not the one whose files
        // stamp the tree — whatever the expanded listing
        // later binds to.
        let plain_bindings = [
            listing.link_lsrcmd5.as_deref(),
            listing
                .serviceinfo
                .as_ref()
                .and_then(|service| service.lsrcmd5.as_deref()),
        ];
        if plain_bindings
            .into_iter()
            .flatten()
            .any(|digest| !digest.eq_ignore_ascii_case(plain))
        {
            return Ok(None);
        }
        if !listing_expansion_floats(listing) {
            return Ok(Some(plain.to_string()));
        }
        // The plain listing itself must name the expanded
        // identity it is captured against: a `_link` with no
        // `<linkinfo>`, a `_service` with no `<serviceinfo>`,
        // or a `<linkinfo>` without `xsrcmd5` names none, and
        // an unnamed identity vacuously agrees with whatever
        // the expanded reads return — a retarget or rerun
        // before the first expanded read would pin the moved
        // tree with every leg standing still. No named
        // identity, no pin.
        let plain_named = [
            listing.link_xsrcmd5.as_deref(),
            listing
                .serviceinfo
                .as_ref()
                .and_then(|service| service.xsrcmd5.as_deref()),
        ];
        if !plain_named.into_iter().flatten().any(is_srcmd5_digest) {
            return Ok(None);
        }
        let Ok(rev) = RevisionSpec::parse(plain) else {
            return Ok(None);
        };
        let expanded = match self.obs.list_files_expanded(project, package, Some(&rev)) {
            Ok(expanded) => expanded,
            // An unresolved link has no expanded identity to
            // pin, and an expanded listing whose binding names
            // another revision (or none) permanently contradicts
            // the pinned revision: both carry no pin, told by
            // geectl's typed signals. Every other failure (auth,
            // transport, a transient 5xx) is a failed read the
            // caller defers on, not a proof.
            Err(err) if err.unresolved_link() || err.expansion_binding_mismatch() => {
                return Ok(None);
            }
            Err(err) => return Err(err),
        };
        if expanded.link_error.is_some() {
            return Ok(None);
        }
        // An unsettled service in the expanded listing proves no
        // expanded identity, exactly like one in the plain
        // listing: its srcmd5 is not the settled tree's.
        if !service_settled(&expanded) {
            return Ok(None);
        }
        // The expanded listing must bind to the plain listing's
        // revision: every link/service binding it carries names
        // that revision, or it expanded some other revision than
        // the one whose files stamp the tree — one matching field
        // does not excuse a contradicting binding. A listing
        // carrying no binding evidences the revision only by its
        // expanded identity equalling it.
        let service = expanded.serviceinfo.as_ref();
        let bindings = [
            expanded.link_lsrcmd5.as_deref(),
            service.and_then(|service| service.lsrcmd5.as_deref()),
        ];
        let bound = bindings
            .into_iter()
            .flatten()
            .all(|digest| digest.eq_ignore_ascii_case(plain))
            && (bindings.into_iter().flatten().next().is_some()
                || expanded
                    .srcmd5
                    .as_deref()
                    .is_some_and(|digest| digest.eq_ignore_ascii_case(plain)));
        if !bound {
            return Ok(None);
        }
        let expanded_srcmd5 = expanded.srcmd5.filter(|srcmd5| is_srcmd5_digest(srcmd5));
        // Every expanded identity either listing carries —
        // the link's and the service's, plain and expanded —
        // must agree with the expanded identity: listings
        // naming two expanded identities prove neither, and a
        // link retarget or service rerun between the plain
        // and expanded reads must not let the pin capture an
        // identity the plain listing never named — the plain
        // listing names one by the check above, and that named
        // identity is the only leg that sees a retarget before
        // the first expanded read: the plain re-read stands
        // still and both expanded reads return the moved
        // identity.
        let expanded_identities = [
            listing.link_xsrcmd5.as_deref(),
            expanded.link_xsrcmd5.as_deref(),
            listing
                .serviceinfo
                .as_ref()
                .and_then(|service| service.xsrcmd5.as_deref()),
            service.and_then(|service| service.xsrcmd5.as_deref()),
        ];
        if expanded_identities.into_iter().flatten().any(|xsrcmd5| {
            expanded_srcmd5
                .as_deref()
                .is_some_and(|srcmd5| !srcmd5.eq_ignore_ascii_case(xsrcmd5))
        }) {
            return Ok(None);
        }
        Ok(expanded_srcmd5)
    }
}

/// True when a plain listing is linked or serviced, so its
/// expanded identity floats with the link target or the
/// service result instead of being frozen by the plain
/// revision: a `<linkinfo>` or a `_link` entry, a
/// `<serviceinfo>` or a `_service` / `_service:*` entry. A
/// `_service` entry is a serviced package even when the
/// listing carries no `<serviceinfo>` yet.
fn listing_expansion_floats(listing: &geectl::obs::DirectoryListing) -> bool {
    listing.link_present
        || listing.linkinfo.is_some()
        || listing.serviceinfo.is_some()
        || listing.entries.iter().any(|entry| {
            entry.name == "_link" || entry.name == "_service" || entry.name.starts_with("_service:")
        })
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
/// a bare path (no host at all), or a malformed URL. The three
/// cases must stay distinct: a bare path names no endpoint and
/// is read as-is, but a malformed URL names an endpoint that
/// cannot be spelled — collapsing it to "no endpoint" would
/// let a caller read through a client the URL never named, and
/// collapsing it to a kept-whole string would let it compare
/// equal to the same garbage spelled in config. Callers fail
/// closed on `Malformed`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScmsyncEndpoint {
    /// A well-formed endpoint, always spelled
    /// `scheme://host:port` with the effective port: a
    /// scmsync URL geectl accepts, or a client base URL.
    Named(String),
    /// A bare OBS path naming a valid owner/repo pair
    /// (`devel:foo/foo`), or the empty string: no host, no
    /// endpoint.
    BarePath,
    /// A URL that names no usable endpoint: one geectl's
    /// scmsync parse rejects (extra path segments, invalid
    /// names, an ssh/scp form, a malformed authority), a
    /// bare-shaped path that is not exactly two valid names,
    /// or a base URL carrying a path or a malformed
    /// authority.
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
/// bare-path classification reads this suffix-free input, so a
/// URL-valued suffix never masquerades as a scheme.
fn strip_url_suffix(url: &str) -> &str {
    match url.find(['?', '#']) {
        Some(at) => &url[..at],
        None => url,
    }
}

/// The endpoint of a scmsync URL: the scheme, host and
/// effective port (`https://forge` and `https://forge:443`
/// are the same endpoint; `http://forge:80` is a different
/// one — the scheme is part of the identity). The URL form
/// routes through geectl's `parse_scmsync_url`: the endpoint
/// derives from its normalized authority (userinfo stripped,
/// host lowercased, default port folded), so the endpoint and
/// the coordinates can never disagree about which URL they
/// read. A URL geectl rejects — extra path segments, invalid
/// names, an ssh/scp form, a malformed authority — is
/// `Malformed`, never a kept-whole endpoint. The one local
/// reading left is the client base URL (scheme plus authority,
/// no owner/repo path for geectl to parse) and the bare OBS
/// path, which names no endpoint at all — but only a bare
/// path that names a valid owner/repo pair (see
/// [`bare_scmsync_owner_repo`]): a bare-shaped string with
/// extra segments or invalid names is `Malformed`, like the
/// URL form geectl rejects. The empty string names no
/// endpoint and stays `BarePath`.
pub fn scmsync_endpoint(url: &str) -> ScmsyncEndpoint {
    let stripped = strip_url_suffix(url);
    if is_bare_obs_path(stripped) {
        return if stripped.is_empty() || bare_scmsync_owner_repo(stripped).is_some() {
            ScmsyncEndpoint::BarePath
        } else {
            ScmsyncEndpoint::Malformed
        };
    }
    if let Ok(parsed) = geectl::gitea::parse_scmsync_url(url) {
        let scheme = normalized_scheme(stripped);
        return ScmsyncEndpoint::Named(endpoint_string(scheme, &parsed.authority));
    }
    // No owner/repo path: the client base URL form. Its
    // endpoint is the local scheme/authority reading; anything
    // carrying a path geectl rejected is malformed.
    match base_url_endpoint(stripped) {
        Some(endpoint) => ScmsyncEndpoint::Named(endpoint),
        None => ScmsyncEndpoint::Malformed,
    }
}

/// The scheme of a `scheme://` URL as geectl normalizes it:
/// lowercased, `git+` prefix stripped. Only called on a URL
/// geectl already accepted, so the delimiter is present.
fn normalized_scheme(url: &str) -> String {
    let scheme = url
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .unwrap_or("");
    let scheme = scheme.to_ascii_lowercase();
    scheme.strip_prefix("git+").unwrap_or(&scheme).to_string()
}

/// `scheme://authority` with the effective port spelled out:
/// geectl's authority folds a default port away, so it is
/// restored here — the endpoint identity compares effective
/// ports, and `https://forge` must equal `https://forge:443`.
fn endpoint_string(scheme: String, authority: &str) -> String {
    let (_, port) = split_host_port(authority);
    match port {
        Some(_) => format!("{scheme}://{authority}"),
        None => match scheme.as_str() {
            "https" => format!("{scheme}://{authority}:443"),
            "http" => format!("{scheme}://{authority}:80"),
            _ => format!("{scheme}://{authority}"),
        },
    }
}

/// The endpoint of a client base URL (`scheme://host[:port]`,
/// no path): the local reading for the one form geectl's
/// scmsync parse cannot take, because it names no owner/repo.
/// `None` when the input carries a path or a malformed
/// authority — that is a rejected scmsync URL, not a base.
fn base_url_endpoint(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let scheme = scheme.strip_prefix("git+").unwrap_or(&scheme);
    if scheme != "https" && scheme != "http" {
        return None;
    }
    // A base names no path: at most the trailing slash.
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    if hostport.is_empty() || bracket_host_malformed(hostport) {
        return None;
    }
    let (host, port) = split_host_port(hostport);
    if host.is_empty() {
        return None;
    }
    let port = match port.filter(|port| !port.is_empty()) {
        Some(port) => Some(port.parse::<u16>().ok()?),
        None => None,
    };
    let authority = match port {
        Some(port) => format!("{}:{port}", host.to_ascii_lowercase()),
        None => host.to_ascii_lowercase(),
    };
    Some(endpoint_string(scheme.to_string(), &authority))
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

/// The owner/repo of a scmsync URL. The URL form routes
/// through geectl's `parse_scmsync_url` — exactly one owner
/// and repo, valid names, http/https — so a weaker local
/// reading (extra segments taken as the last two, ssh/scp
/// forms, invalid names) fails closed instead of naming a
/// repo geectl would refuse. The bare OBS path
/// (`devel:foo/foo`) stays local under the same discipline
/// (see [`bare_scmsync_owner_repo`]): geectl's parse requires
/// a scheme, and the project name — colon included — is the
/// owner there. An unparsable URL fails the gate closed: the
/// git leg cannot be resolved, so it is unknown, not absent.
pub fn scmsync_owner_repo(url: &str) -> Option<(String, String)> {
    let stripped = strip_url_suffix(url);
    if !is_bare_obs_path(stripped) {
        let parsed = geectl::gitea::parse_scmsync_url(url).ok()?;
        return Some((parsed.owner, parsed.repo));
    }
    bare_scmsync_owner_repo(stripped)
}

/// The owner/repo of a bare OBS path, under the URL form's
/// discipline: exactly two segments (empty segments filter
/// out, as geectl's parse filters them), a trailing `.git`
/// stripped from the repo, and geectl's name rules — the
/// owner may carry the project colon, the repo may not, and
/// neither is `.` or `..`. Extra segments are never dropped
/// to the last two, and an invalid name names no repo.
fn bare_scmsync_owner_repo(path: &str) -> Option<(String, String)> {
    let mut segments = path.split('/').filter(|segment| !segment.is_empty());
    let owner = segments.next()?;
    let repo = segments.next()?;
    if segments.next().is_some() {
        return None;
    }
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    if !valid_scmsync_owner_name(owner) || !valid_scmsync_repo_name(repo) {
        return None;
    }
    Some((owner.to_string(), repo.to_string()))
}

/// Geectl's scmsync owner rule: alphanumerics plus `-_.:`,
/// never `.` or `..` — the colon is the OBS project name.
fn valid_scmsync_owner_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Geectl's repo rule: alphanumerics plus `-_.`, never `.`
/// or `..` — a package name carries no colon.
fn valid_scmsync_repo_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// True when `url` is a bare OBS path, not a git URL: no scheme,
/// and its first colon — if any — names neither a user, a dotted
/// host, nor a bracketed host, so the colon is project data
/// (`devel:foo/foo`), not a `host:path` separator. A bracketed host
/// literal is never a bare path: an OBS project name cannot contain
/// `[`, so `[::1]:pool/foo` is a host coordinate, never a bare
/// path returning a host-prefixed owner.
fn is_bare_obs_path(url: &str) -> bool {
    if url.contains("://") || url.starts_with('[') {
        return false;
    }
    // A user or bracketed host before the first `/` attempted
    // an explicit host (`git@host/owner/repo`): never a bare
    // path, whose project name carries neither.
    if url
        .split('/')
        .next()
        .is_some_and(|head| head.contains('@') || head.contains('['))
    {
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
fn filing_refusal_rule(findings: &[geectl::validators::Finding]) -> Option<Box<str>> {
    findings
        .iter()
        .find(|finding| finding.severity == geectl::validators::Severity::Error)
        .map(|finding| finding.rule.into())
}

fn surface_filing_warnings<E>(
    findings: &[geectl::validators::Finding],
    payload: &SrPayload,
    result: &Result<Option<FiledRequest>, E>,
) -> Vec<String> {
    let lines = if result.is_ok() {
        filing_warning_lines(payload, findings)
    } else {
        Vec::new()
    };
    for line in &lines {
        eprintln!("{line}");
    }
    lines
}

/// Whether a listed RPM is an installed binary whose
/// metadata belongs on the ABI surface. Source RPMs —
/// `.src.rpm` and `.nosrc.rpm` alike — carry source
/// metadata, never an installed ABI, and a non-RPM listing
/// entry is no binary at all.
fn is_installed_binary_rpm(name: &str) -> bool {
    name.ends_with(".rpm") && !name.ends_with(".src.rpm") && !name.ends_with(".nosrc.rpm")
}

/// One architecture cell's binary listing, with confirmed
/// absence distinguished from unread evidence: a
/// `NotFound` listing is the package absent from that
/// cell (`None`); any other failed read stays an error,
/// so unread evidence never reads as absence.
fn binary_listing<T>(listing: Result<T, GeectlError>) -> Result<Option<T>, GeectlError> {
    match listing {
        Ok(binaries) => Ok(Some(binaries)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// How the per-cell listings of one `binary_abi` read
/// landed: confirmed-absent cells, present-but-empty cells
/// (zero installed binaries), and cells read in total.
#[derive(Debug, Clone, Copy)]
struct BinaryAbiCellCounts {
    absent: usize,
    empty: usize,
    read: usize,
}

/// The surface one `binary_abi` read proves from its
/// per-cell listings: absent from every read cell is
/// `None` (a new package on the previous side, no surface
/// on the candidate side); absent from some cells is the
/// present cells' surface on both sides. On the previous
/// side (`requested` false) the package is not carried on
/// the absent arches, and the judge compares the arches
/// both sides carry. On the candidate side every requested
/// cell was judged settled-succeeded, so a missing or
/// empty cell is partial evidence — but the readable
/// cells' rows still stand: the worker names every settled
/// arch the surface lacks as Unknown beside the judged
/// surface, so a proven soname loss on a readable arch
/// dominates instead of the whole read collapsing to
/// Unknown. A cell whose listing is present but carries
/// zero installed binaries (an empty listing, or source
/// RPMs only) counts absent on the candidate side, the
/// same partial evidence as a `NotFound` listing; on the
/// previous side it is a present package with no binaries
/// to judge against — the empty surface, never `None`'s
/// new-package Pass.
fn binary_abi_surface(
    requested: bool,
    counts: BinaryAbiCellCounts,
    surface: Vec<BinaryAbi>,
) -> Option<Vec<BinaryAbi>> {
    let absent_cells = if requested {
        counts.absent + counts.empty
    } else {
        counts.absent
    };
    if absent_cells == counts.read {
        return None;
    }
    Some(surface)
}

/// The architecture cells one `binary_abi` read lists: the
/// caller's named cells in repository-definition order, or
/// every architecture the repository builds when unnamed.
/// A named arch the repository does not build is missing
/// evidence, never silently dropped — the settled cell the
/// caller judged has no listing to read.
fn binary_abi_arches(
    project: &str,
    repository: &str,
    repo_arch: &[String],
    requested: Option<&BTreeSet<String>>,
) -> Result<Vec<String>, GeectlError> {
    let Some(requested) = requested else {
        return Ok(repo_arch.to_vec());
    };
    if requested.is_empty() {
        return Err(GeectlError::new(
            ErrorKind::InternalError,
            format!("no architecture cells named to read in {project}/{repository}"),
        ));
    }
    for arch in requested {
        if !repo_arch.contains(arch) {
            return Err(GeectlError::new(
                ErrorKind::InternalError,
                format!("repository {repository} in {project} builds no {arch} cell to read"),
            ));
        }
    }
    Ok(repo_arch
        .iter()
        .filter(|arch| requested.contains(*arch))
        .cloned()
        .collect())
}

/// The most built RPM files one daemon rpmcrab leg
/// downloads across its judged cells. A package past the
/// bound reads NOT-PROVEN naming it, never a partial set.
const MAX_CANDIDATE_RPMS: usize = 4096;
/// The most listed bytes one daemon rpmcrab leg downloads
/// across its judged cells, verified per file against the
/// listing. The bound covers a large package's judged cell
/// set (debuginfo included, per architecture) while
/// keeping a runaway listing from filling the daemon disk.
/// The bound judges the listed sizes before any download
/// and each downloaded file is verified against its
/// listing, but the geectl download itself streams
/// unbounded: a body larger than the listing claims lands
/// on disk in full before the size check refuses it. The
/// bounded download is geectl#1475; this leg passes the
/// listed size once it lands.
const MAX_CANDIDATE_RPM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The judged candidate cells whose binaries the
/// duplicated-binaries leg reads, with whether the set is
/// complete: `(repository, arch, cell package)` per succeeded,
/// non-dirty judged cell (multibuild flavors as their own
/// cells), and false when a judged cell did not succeed —
/// locked included, its binaries are unread — or no judged
/// cell succeeded at all. The cell discipline is the build
/// leg's: devel judges the scope subset and skips off and
/// no-evidence repositories; maintenance judges the specified
/// repository only (every repository when it is unknown, the
/// fail-closed shape) and skips no repository state. A judged
/// excluded/disabled package status is not built there by
/// design and neither completes nor incompletes the set.
/// Foreign-project cells earn no credit. A skipped
/// repository row (disabled, broken or excluded repository
/// state, devel context) vanishes alone, but beside a
/// retained row of the same repository/arch/package — in
/// either order — it conflicts, the build waiter's
/// duplicate discipline: the succeeded row is not trusted
/// over contradictory evidence and the set is incomplete.
fn candidate_cells(
    results: &BuildResults,
    project: &str,
    package: &str,
    context: crate::scope::ValidationContext,
    specified_repository: Option<&str>,
) -> (Vec<(String, String, String)>, bool) {
    use crate::scope::{
        Scope, ValidationContext, flavor_suffix, is_off, repository_carries_no_evidence,
        repository_is_settled_evidence,
    };
    let scope = Scope::default();
    let mut cells = Vec::new();
    let mut complete = true;
    let mut any_succeeded = false;
    // Conflicting duplicate statuses for one cell identity read
    // as unknown evidence, never a coin flip: the cell is not
    // read and the set is incomplete.
    let mut seen: std::collections::BTreeMap<(String, String, String), (String, bool, String)> =
        std::collections::BTreeMap::new();
    let mut conflicted: BTreeSet<(String, String, String)> = BTreeSet::new();
    // Identities a skipped repository row named with no
    // retained row yet: alone it vanishes, but a retained
    // row of the same identity arriving later conflicts
    // with it instead of standing on the surviving half.
    let mut skipped: BTreeSet<(String, String, String)> = BTreeSet::new();
    for cell in &results.results {
        if cell.project != project {
            continue;
        }
        let in_scope = match context {
            ValidationContext::Devel => scope.judged(&cell.project, &cell.repository, &cell.arch),
            ValidationContext::Maintenance => {
                specified_repository.is_none_or(|specified| cell.repository == specified)
            }
        };
        if !in_scope {
            continue;
        }
        // A disabled/broken/excluded repository row is
        // skipped evidence, reconciled against retained
        // rows of the same identity before either is
        // trusted — never filtered away before the
        // duplicate check, which hid the conflict.
        if matches!(context, ValidationContext::Devel)
            && (is_off(&cell.code) || repository_carries_no_evidence(&cell.code))
        {
            for status in &cell.statuses {
                if flavor_suffix(&status.package, package).is_none() {
                    continue;
                }
                let key = (
                    cell.repository.clone(),
                    cell.arch.clone(),
                    status.package.clone(),
                );
                if seen.contains_key(&key) {
                    conflicted.insert(key.clone());
                    complete = false;
                }
                skipped.insert(key);
            }
            continue;
        }
        let mut matched = false;
        for status in &cell.statuses {
            if flavor_suffix(&status.package, package).is_none() {
                continue;
            }
            matched = true;
            let key = (
                cell.repository.clone(),
                cell.arch.clone(),
                status.package.clone(),
            );
            // Duplicate evidence must agree on the whole cell
            // state, not the status alone: a dirty or
            // unsettled-repository duplicate of a clean settled
            // cell is conflicting evidence, never first-wins.
            let evidence = (status.code.clone(), cell.dirty, cell.code.clone());
            if skipped.contains(&key) {
                conflicted.insert(key.clone());
                complete = false;
            }
            match seen.get(&key) {
                Some(previous) if *previous != evidence => {
                    conflicted.insert(key);
                    complete = false;
                    continue;
                }
                Some(_) => continue,
                None => {
                    seen.insert(key, evidence);
                }
            }
            match status.code.as_str() {
                // Only a settled, non-dirty excluded/disabled
                // status is by-design absence; a dirty or
                // unsettled-repository one is stale evidence
                // whose binaries are unread.
                "excluded" | "disabled"
                    if !cell.dirty && repository_is_settled_evidence(&cell.code) =>
                {
                    continue;
                }
                "succeeded" if !cell.dirty && repository_is_settled_evidence(&cell.code) => {
                    any_succeeded = true;
                    cells.push((
                        cell.repository.clone(),
                        cell.arch.clone(),
                        status.package.clone(),
                    ));
                }
                _ => complete = false,
            }
        }
        // A judged cell carrying no status for the package is
        // absent evidence, not by-design absence: its candidate
        // output is unread.
        if !matched {
            complete = false;
        }
    }
    cells.retain(|cell| !conflicted.contains(cell));
    if !any_succeeded {
        complete = false;
    }
    (cells, complete)
}

/// One geectl merged-repo cell as the installcheck judge's
/// snapshot cell: the source identity is the package the
/// candidate cells were read for, bound independently of
/// binary names; completeness and judged scope are geectl's
/// own verdicts on the read, carried whole.
fn repo_cell(
    cell: geectl::obs::MergedRepoCell,
    source_package: &str,
) -> crate::installcheck::RepoCell {
    crate::installcheck::RepoCell {
        project: cell.target_project,
        source_package: source_package.to_string(),
        repository: cell.repository,
        arch: cell.arch,
        complete: cell.complete,
        judged: cell.judged,
        target_identity: Some(snapshot_identity(cell.target_identity)),
        candidate: cell.candidate.into_iter().map(binary_package).collect(),
        target: cell.target.into_iter().map(binary_package).collect(),
    }
}

/// One geectl candidate-only cell as the judge's cell: the
/// candidate binaries beside the target snapshot identity,
/// with no target binaries supplied. `complete` carries the
/// candidate leaf's guarantee — the candidate side fully
/// read and the identity whole — and the judge still
/// refuses the cell unless a cached index names that
/// identity, so completeness here never passes an unread
/// target.
fn candidate_repo_cell(
    cell: geectl::obs::CandidateRepoCell,
    source_package: &str,
) -> crate::installcheck::RepoCell {
    crate::installcheck::RepoCell {
        project: cell.target_project,
        source_package: source_package.to_string(),
        repository: cell.repository,
        arch: cell.arch,
        complete: true,
        judged: cell.judged,
        target_identity: Some(snapshot_identity(cell.target_identity)),
        candidate: cell.candidate.into_iter().map(binary_package).collect(),
        target: Vec::new(),
    }
}

/// One geectl snapshot identity as the judge's cache key:
/// project, repository, arch and every serving source
/// with its repomd revision and verified primary/filelists
/// checksums, carried whole so a changed snapshot can
/// never judge against a stale cached index.
fn snapshot_identity(
    identity: geectl::obs::RepoSnapshotIdentity,
) -> crate::installcheck::SnapshotIdentity {
    crate::installcheck::SnapshotIdentity {
        project: identity.project,
        repository: identity.repository,
        arch: identity.arch,
        sources: identity
            .sources
            .into_iter()
            .map(|source| crate::installcheck::SnapshotSource {
                url: source.url,
                arch: source.arch,
                archfilter: source.archfilter,
                repomd_revision: source.repomd_revision,
                primary_checksum: crate::installcheck::SnapshotChecksum {
                    algorithm: source.primary_checksum.algorithm,
                    value: source.primary_checksum.value,
                },
                filelists_checksum: crate::installcheck::SnapshotChecksum {
                    algorithm: source.filelists_checksum.algorithm,
                    value: source.filelists_checksum.value,
                },
            })
            .collect(),
    }
}

fn binary_package(binary: geectl::obs::RepoBinary) -> crate::installcheck::BinaryPackage {
    crate::installcheck::BinaryPackage {
        name: binary.name,
        arch: binary.arch,
        evr: binary.evr,
        source: binary
            .source
            .map(|source| crate::installcheck::SourceIdentity {
                name: source.name,
                version: Some(source.version),
                release: Some(source.release),
            }),
        provides: binary.provides,
        requires: binary.requires,
        conflicts: binary.conflicts,
        obsoletes: binary.obsoletes,
        files: binary.files.into_iter().map(package_file).collect(),
    }
}

fn package_file(file: geectl::obs::RepoFile) -> crate::installcheck::PackageFile {
    crate::installcheck::PackageFile {
        path: file.path,
        // Kind metadata the source does not report reads as
        // a regular owned file: an unknown kind never earns
        // the shared-directory exemption.
        is_dir: file.is_dir.unwrap_or(false),
        ghost: file.ghost.unwrap_or(false),
        digest: file.digest,
        link_target: file.link_target,
        mode: file.mode,
        owner: file.owner,
    }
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
            if view_answers_label(resolved, instance) {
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
        // Only for its own alias (plus empty/`default` when it
        // is the default instance): any other label is a
        // misroute and errors, never the stamped resolution.
        if let Some(resolved) = &self.resolved {
            if view_answers_label(resolved, instance) {
                return Ok(resolved.clone());
            }
            return Err(no_obs_client_error(instance));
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
                .filter(|match_| match_.project.as_str() == self.factory_project.as_str())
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
                self.obs.as_obs(),
                own,
                package,
                devel.map(|(project, package)| (project.to_string(), package.to_string())),
            )
        })
    }

    fn binary_abi(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        arches: Option<&BTreeSet<String>>,
    ) -> Result<Option<Vec<BinaryAbi>>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let repositories = self.obs.list_repositories(project)?;
            // The judged repository is the caller's credited
            // cell, verified to exist: a missing repository is
            // missing evidence, never a guessed first entry.
            let repo = repositories
                .iter()
                .find(|repo| repo.name == repository)
                .ok_or_else(|| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("project {project} carries no repository {repository}"),
                    )
                })?;
            if repo.arch.is_empty() {
                return Err(GeectlError::new(
                    ErrorKind::InternalError,
                    format!("repository {repository} in {project} builds for no architecture"),
                ));
            }
            let requested = arches.is_some();
            let read_arches = binary_abi_arches(project, repository, &repo.arch, arches)?;
            let mut surface: Vec<BinaryAbi> = Vec::new();
            let mut absent_cells = 0usize;
            let mut empty_cells = 0usize;
            'cells: for arch in &read_arches {
                // Confirmed absence from this cell is
                // counted and distinguished below. An unread
                // cell on the candidate side counts absent
                // the same way: the readable cells' surface
                // stands and the worker names this arch
                // partial, so a proven loss elsewhere is
                // not discarded with it. On the previous
                // side an unread cell stays an error — a
                // partial previous surface could prove a
                // loss the unread arch never made. An auth
                // failure propagates on either side.
                let binaries = match binary_listing(self.obs.list_binaries(
                    project,
                    Some(package),
                    repository,
                    arch,
                )) {
                    Ok(Some(binaries)) => binaries,
                    Ok(None) => {
                        absent_cells += 1;
                        continue;
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(_) if requested => {
                        absent_cells += 1;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                let installed: Vec<_> = binaries
                    .iter()
                    .filter(|binary| is_installed_binary_rpm(&binary.name))
                    .collect();
                if installed.is_empty() {
                    // Present listing, zero installed
                    // binaries (empty, or source RPMs
                    // only): counted apart from confirmed
                    // absence, judged in `binary_abi_surface`.
                    empty_cells += 1;
                }
                for binary in installed {
                    // A fileinfo read that fails (or names
                    // no package) on the candidate side
                    // unreads the whole arch cell: its rows
                    // leave the surface and the cell counts
                    // absent, so the worker names the arch
                    // partial beside the readable arches
                    // instead of the read discarding them.
                    // Keeping the arch's other rows would
                    // hide the gap — no missing-arch signal
                    // would stand. Previous side and auth
                    // failures stay errors, as above.
                    let info = match self.obs.fileinfo(
                        project,
                        package,
                        repository,
                        arch,
                        &binary.name,
                        false,
                    ) {
                        Ok(info) => info,
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(_) if requested => {
                            surface.retain(|row| row.arch != *arch);
                            absent_cells += 1;
                            continue 'cells;
                        }
                        Err(e) => return Err(e),
                    };
                    let Some(name) = info.name else {
                        if requested {
                            surface.retain(|row| row.arch != *arch);
                            absent_cells += 1;
                            continue 'cells;
                        }
                        return Err(GeectlError::new(
                            ErrorKind::InternalError,
                            format!("fileinfo for {} carries no package name", binary.name),
                        ));
                    };
                    let evr = match (&info.version, &info.release) {
                        (Some(version), Some(release)) => Some(match info.epoch {
                            Some(epoch) if epoch > 0 => format!("{epoch}:{version}-{release}"),
                            _ => format!("{version}-{release}"),
                        }),
                        _ => None,
                    };
                    surface.push(BinaryAbi {
                        name,
                        filename: binary.name.clone(),
                        sonames: info
                            .provides
                            .iter()
                            .filter_map(|provide| judged_soname(provide))
                            .collect(),
                        obsoletes: info.obsoletes.clone(),
                        evr,
                        arch: arch.clone(),
                    });
                }
            }
            Ok(binary_abi_surface(
                requested,
                BinaryAbiCellCounts {
                    absent: absent_cells,
                    empty: empty_cells,
                    read: read_arches.len(),
                },
                surface,
            ))
        })
    }

    fn binary_symbols(
        &self,
        project: &str,
        package: &str,
        repository: &str,
        binaries: &[BinaryAbi],
        download_budget_bytes: usize,
        extracted_budget_bytes: u64,
    ) -> Result<SymbolSurface, GeectlError> {
        let mut surface = SymbolSurface {
            binaries: binaries.len(),
            ..SymbolSurface::default()
        };
        for binary in binaries {
            if surface.arches.len() >= MAX_TOTAL_ENTRIES && !surface.arches.contains(&binary.arch) {
                surface.bound_exceeded = true;
                break;
            }
            surface.arches.insert(binary.arch.clone());
        }
        // Only binaries providing judged sonames are
        // downloaded, and never the non-ABI siblings: their
        // soname provides are not runtime surface. Judged
        // keys and canonical sets are retained bounded
        // before expansion, however much metadata is
        // claimed.
        let judged: Vec<&BinaryAbi> = binaries
            .iter()
            .filter(|binary| !binary.sonames.is_empty() && !is_non_abi_binary(&binary.name))
            .collect();
        let canonical_of =
            |binary: &BinaryAbi| canonical_sonames_bounded(&binary.sonames, MAX_TOTAL_ENTRIES);
        for binary in &judged {
            let (canonical, overflow) = canonical_of(binary);
            surface.add_judged_keys(&binary.arch, &canonical, overflow);
            if surface.bound_exceeded {
                break;
            }
        }
        if judged.len() > MAX_SYMBOL_BINARIES {
            // Nothing downloads; every judged binary is
            // unjudged, scoped per soname so the shared
            // previous surface pollutes no spelling
            // retaining none of them. Reasons are bounded
            // before expansion: past the retained bound the
            // scoped summary carries the rest.
            let reason = format!(
                "{} soname-providing binaries in {project}/{repository}, over the {MAX_SYMBOL_BINARIES}-binary symbol bound",
                judged.len()
            );
            for binary in &judged {
                let (canonical, overflow) = canonical_of(binary);
                surface.add_scoped_unjudgeable(&binary.arch, &canonical, overflow, &reason);
                if surface.bound_exceeded {
                    break;
                }
            }
            surface.bound_metadata();
            return Ok(surface);
        }
        for (index, binary) in judged.iter().enumerate() {
            let binary = *binary;
            if surface.bound_exceeded {
                // The aggregate symbol bound already
                // unjudges the comparison; further downloads
                // cannot change the outcome.
                break;
            }
            if surface.downloaded_bytes >= download_budget_bytes
                || surface.extracted_bytes >= extracted_budget_bytes
            {
                // Every remaining binary is unjudged, scoped
                // per judged soname, bounded before
                // expansion like the worker byte bound.
                for remaining in &judged[index..] {
                    let (canonical, overflow) = canonical_of(remaining);
                    surface.add_scoped_unjudgeable(
                        &remaining.arch,
                        &canonical,
                        overflow,
                        &format!(
                            "abi-symbols leg download/extracted byte bound spent before {} ({}) in {project}/{repository}",
                            remaining.name, remaining.arch
                        ),
                    );
                    if surface.bound_exceeded {
                        break;
                    }
                }
                break;
            }
            // Each download presents the credential through
            // the guarded wrapper, like every gateway read:
            // an auth failure propagates and stops the run,
            // any other failure unjudges this binary alone.
            let bytes = match self.obs.download_binary(
                project,
                package,
                repository,
                &binary.arch,
                &binary.filename,
            ) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                Err(e) => {
                    // Scope the failure per canonical soname
                    // the binary provides, so a comparison
                    // retaining only some of them (another
                    // credited spelling's retained set in the
                    // shared previous surface) reads it for
                    // its retained sonames alone.
                    let (canonical, overflow) = canonical_of(binary);
                    surface.add_scoped_unjudgeable(
                        &binary.arch,
                        &canonical,
                        overflow,
                        &format!("{} ({}) RPM download failed: {e}", binary.name, binary.arch),
                    );
                    continue;
                }
            };
            surface.downloaded_bytes += bytes.len();
            let (entries, reasons, extracted) =
                symbols_from_rpm(&bytes, &binary.sonames, &binary.arch, &binary.name);
            surface.absorb(SymbolSurface {
                entries,
                unjudgeable: reasons,
                extracted_bytes: extracted,
                ..SymbolSurface::default()
            });
        }
        surface.bound_metadata();
        Ok(surface)
    }

    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError> {
        crate::error::guarded_geectl(|| {
            self.obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )
        })
    }

    fn build_dependencies(
        &self,
        project: &str,
        repository: &str,
        arch: &str,
        package: Option<&str>,
    ) -> Result<Vec<PackageDeps>, GeectlError> {
        self.obs.dependson(project, repository, arch, package)
    }

    fn candidate_binaries(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
    ) -> Result<CandidateBinaries, GeectlError> {
        crate::error::guarded_geectl(|| {
            let results = self.obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )?;
            let (cells, mut complete) =
                candidate_cells(&results, project, package, context, specified_repository);
            let mut binaries = BTreeSet::new();
            for (repository, arch, cell_package) in cells {
                // A cell whose listing cannot be read
                // incompletes the set; it never discards
                // the readable cells beside it — a
                // duplicate proven on those still fails,
                // and only the unproven remainder reads
                // Unknown. An auth failure propagates: the
                // run stops instead of judging on partial
                // evidence under a rejected credential.
                let files =
                    match self
                        .obs
                        .list_binaries(project, Some(&cell_package), &repository, &arch)
                    {
                        Ok(files) => files,
                        Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                        Err(_) => {
                            complete = false;
                            continue;
                        }
                    };
                // A succeeded cell yielding no installable RPM
                // is absent candidate evidence, not an empty
                // output to pass over.
                let mut cell_binaries = 0usize;
                for file in files {
                    if !is_installed_binary_rpm(&file.name) {
                        continue;
                    }
                    match parse_rpm_file_name(&file.name) {
                        Some(binary) => {
                            cell_binaries += 1;
                            binaries.insert(binary);
                        }
                        None => complete = false,
                    }
                }
                if cell_binaries == 0 {
                    complete = false;
                }
            }
            Ok(CandidateBinaries {
                binaries: binaries.into_iter().collect(),
                complete,
            })
        })
    }

    fn candidate_rpms(
        &self,
        project: &str,
        package: &str,
        context: crate::scope::ValidationContext,
        specified_repository: Option<&str>,
        dest_dir: &std::path::Path,
    ) -> Result<CandidateRpms, GeectlError> {
        crate::error::guarded_geectl(|| {
            let incomplete = |reason: String| CandidateRpms {
                files: Vec::new(),
                complete: false,
                incomplete_reason: Some(reason),
            };
            let results = self.obs.results(
                project,
                &ResultsQuery {
                    package: Some(package.to_string()),
                    multibuild: true,
                    ..ResultsQuery::default()
                },
            )?;
            let (cells, complete) =
                candidate_cells(&results, project, package, context, specified_repository);
            if !complete || cells.is_empty() {
                return Ok(incomplete(format!(
                    "judged build cells for {package} in {project} are not all settled succeeded, so the built RPM set is incomplete"
                )));
            }
            // List and validate every cell before downloading
            // any: an unread cell, an empty cell, an unsafe or
            // duplicate name, a missing size, or a set over
            // bound refuses the whole set, never a partial
            // download under a proven label.
            let mut planned: Vec<(String, String, String, String, u64)> = Vec::new();
            let mut total_bytes = 0u64;
            for (repository, arch, cell_package) in &cells {
                let files = match self.obs.list_binaries(
                    project,
                    Some(cell_package),
                    repository,
                    arch,
                ) {
                    Ok(files) => files,
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(e) => {
                        return Ok(incomplete(format!(
                            "built RPM listing for {cell_package} in {project} {repository}/{arch} could not be read ({e})"
                        )));
                    }
                };
                let mut cell_rpms = 0usize;
                for file in files {
                    if !file.name.ends_with(".rpm") {
                        continue;
                    }
                    if !geectl::download::is_safe_download_name(&file.name) {
                        return Ok(incomplete(format!(
                            "binary name {:?} in {project} {repository}/{arch} is not a safe download name; refusing",
                            file.name
                        )));
                    }
                    if planned.iter().any(|(repo, cell_arch, cell_pkg, name, _)| {
                        repo == repository
                            && cell_arch == arch
                            && cell_pkg == cell_package
                            && name == &file.name
                    }) {
                        return Ok(incomplete(format!(
                            "binary name {:?} is listed twice in {project} {repository}/{arch}; refusing",
                            file.name
                        )));
                    }
                    let Some(size) = file.size else {
                        return Ok(incomplete(format!(
                            "binary {:?} in {project} {repository}/{arch} carries no listed size to verify the download against",
                            file.name
                        )));
                    };
                    total_bytes = total_bytes.saturating_add(size);
                    if planned.len() >= MAX_CANDIDATE_RPMS || total_bytes > MAX_CANDIDATE_RPM_BYTES
                    {
                        return Ok(incomplete(format!(
                            "built RPM set for {package} in {project} exceeds the daemon download bound ({MAX_CANDIDATE_RPMS} files, {MAX_CANDIDATE_RPM_BYTES} bytes)"
                        )));
                    }
                    cell_rpms += 1;
                    planned.push((
                        repository.clone(),
                        arch.clone(),
                        cell_package.clone(),
                        file.name,
                        size,
                    ));
                }
                if cell_rpms == 0 {
                    return Ok(incomplete(format!(
                        "judged cell {repository}/{arch} for {cell_package} in {project} lists no built RPMs"
                    )));
                }
            }
            // Download into one subdirectory per cell, in
            // cell order, verifying each file against its
            // listed size and digesting the bytes the leg
            // will judge.
            let mut downloaded: Vec<CandidateRpm> = Vec::new();
            let mut cell_index = 0usize;
            let mut current_cell: Option<(&str, &str, &str)> = None;
            for (repository, arch, cell_package, name, size) in &planned {
                let cell = (repository.as_str(), arch.as_str(), cell_package.as_str());
                if current_cell != Some(cell) {
                    if current_cell.is_some() {
                        cell_index += 1;
                    }
                    current_cell = Some(cell);
                }
                let cell_dir = dest_dir.join(format!("cell-{cell_index}"));
                if let Err(e) = std::fs::create_dir_all(&cell_dir) {
                    return Ok(CandidateRpms {
                        files: downloaded,
                        complete: false,
                        incomplete_reason: Some(format!(
                            "cannot stage built RPMs for {package} in {project}: {e}"
                        )),
                    });
                }
                let dest = cell_dir.join(name);
                match self.obs.download_binary_to_file(
                    project,
                    cell_package,
                    repository,
                    arch,
                    name,
                    &dest,
                ) {
                    Ok(bytes) if bytes == *size => {}
                    Ok(bytes) => {
                        return Ok(CandidateRpms {
                            files: downloaded,
                            complete: false,
                            incomplete_reason: Some(format!(
                                "downloaded RPM {name} from {project} {repository}/{arch} is {bytes} bytes, listing reported {size}"
                            )),
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::AuthFailed => return Err(e),
                    Err(e) => {
                        return Ok(CandidateRpms {
                            files: downloaded,
                            complete: false,
                            incomplete_reason: Some(format!(
                                "built RPM {name} from {project} {repository}/{arch} could not be downloaded ({e})"
                            )),
                        });
                    }
                }
                let (sha256, staged_size) = match crate::gates::sha256_file(&dest) {
                    Ok(digest) => digest,
                    Err(e) => {
                        return Ok(CandidateRpms {
                            files: downloaded,
                            complete: false,
                            incomplete_reason: Some(format!(
                                "cannot read downloaded RPM {name} from {project} {repository}/{arch}: {e}"
                            )),
                        });
                    }
                };
                if staged_size != *size {
                    return Ok(CandidateRpms {
                        files: downloaded,
                        complete: false,
                        incomplete_reason: Some(format!(
                            "downloaded RPM {name} from {project} {repository}/{arch} is {staged_size} bytes on disk, listing reported {size}"
                        )),
                    });
                }
                downloaded.push(CandidateRpm {
                    repository: repository.clone(),
                    arch: arch.clone(),
                    package: cell_package.clone(),
                    name: name.clone(),
                    path: dest,
                    sha256,
                    size: *size,
                });
            }
            Ok(CandidateRpms {
                files: downloaded,
                complete: true,
                incomplete_reason: None,
            })
        })
    }

    fn published_binary_sources(
        &self,
        project: &str,
        repository: &str,
        binary: &str,
    ) -> Result<(Vec<PublishedBinaryRow>, bool), GeectlError> {
        crate::error::guarded_geectl(|| {
            let search = self
                .obs
                .search_published_binaries_checked(project, repository, binary)?;
            Ok((
                search
                    .binaries
                    .into_iter()
                    .map(|row| PublishedBinaryRow {
                        name: row.name,
                        arch: row.arch,
                        source: row.package,
                    })
                    .collect(),
                !search.incomplete,
            ))
        })
    }

    fn dropped_name_rdeps(
        &self,
        projects: &[String],
        submitted: &str,
        dropped_per_project: &[Vec<String>],
    ) -> Result<CheckOutcome, GeectlError> {
        crate::rdeps::dropped_names_outcome(self.obs, projects, submitted, dropped_per_project)
    }

    fn merged_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        target_project: &str,
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        crate::error::guarded_geectl(|| {
            Ok(self
                .obs
                .merged_repo_cells(candidate_project, package, target_project)?
                .into_iter()
                .map(|cell| repo_cell(cell, package))
                .collect())
        })
    }

    fn candidate_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        target_project: &str,
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError> {
        crate::error::guarded_geectl(|| {
            Ok(self
                .obs
                .candidate_repo_cells(candidate_project, package, target_project)?
                .into_iter()
                .map(|cell| candidate_repo_cell(cell, package))
                .collect())
        })
    }

    fn devel_version(&self, package: &str) -> Result<Option<String>, GeectlError> {
        if self.factory_project == crate::factory::FACTORY_PROJECT {
            return self.obs.devel_version(package);
        }
        // Home lab: geectl's leaf names the real Factory, so
        // compose the same two typed reads against the lab
        // project — devel mapping, then the devel spec's
        // Version through the shared spec reader.
        let Some((project, devel_package)) =
            ObsGateway::devel_project(self, &self.factory_project, package)?
        else {
            return Ok(None);
        };
        let spec = self.obs.cat(
            &project,
            &devel_package,
            &format!("{devel_package}.spec"),
            None,
        )?;
        Ok(crate::factory::parse_spec_version(&spec))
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

    fn person(&self, login: &str) -> Result<Person, GeectlError> {
        crate::error::guarded_geectl(|| self.obs.whois(login))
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
        self.obs.package_scmsync(None, project, package)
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
        self.obs.package_log(project, package, None, None)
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
    fn source_file_bytes(
        &self,
        project: &str,
        package: &str,
        file: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        crate::error::guarded_geectl(|| {
            self.obs
                .cat_bytes_capped(project, package, file, None, max_bytes)
        })
    }
    fn gitea_blob_bytes(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            gitea.repo_blob_capped(owner, repo, sha, max_bytes)
        })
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
        self.obs.list_files(project, package, None, false).ok()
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

    fn source_tree(&self, project: &str, package: &str) -> Result<SourceTree, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_tree(project, package, None))
    }

    fn source_tree_at_rev(
        &self,
        project: &str,
        package: &str,
        rev: &RevisionSpec,
    ) -> Result<SourceTree, GeectlError> {
        crate::error::guarded_geectl(|| self.list_source_tree(project, package, Some(rev)))
    }

    fn maintained_instances(
        &self,
        package: &str,
        options: &MaintenanceBranchOptions,
    ) -> Result<Vec<MaintainedInstance>, GeectlError> {
        self.obs.maintained_instances(package, options)
    }

    fn sle_membership_kind(
        &self,
        target_project: &str,
        package: &str,
    ) -> Result<SleMembershipKind, GeectlError> {
        Ok(self.obs.sle_membership(target_project, package)?.kind)
    }

    fn project_update_project(&self, project: &str) -> Result<Option<String>, GeectlError> {
        self.obs.project_update_project(project)
    }

    fn factory_devel_membership_allows(&self, source_project: &str) -> Result<bool, GeectlError> {
        self.obs.factory_devel_membership_allows(source_project)
    }

    fn file_submit(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        self.file_with_scoped_downgrade_waiver(payload, dry_run, |filing| filing.file(payload))
    }

    fn file_forward(
        &self,
        payload: &SrPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        // The forward entry point, not the plain submit: its
        // supersede is scoped to the payload's hop, and a
        // foreign open forward for the same hop is refused
        // live, naming the open request. The scoped-waiver
        // and dry-run handling are the same.
        self.file_with_scoped_downgrade_waiver(payload, dry_run, |filing| {
            filing.file_forward(payload)
        })
    }

    fn file_create_request(
        &self,
        payload: &CreateRequestPayload,
        dry_run: &DryRun,
    ) -> Result<Option<FiledRequest>, FilingError> {
        guarded_filing(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs.as_obs(),
                &geectl_dry,
                geectl::validators::ValidatorRegistry::new(),
            );
            let result = filing.file_create_request(payload);
            let findings = filing.validator_report().findings;
            dry_run.merge_plan(&geectl_dry.plan());
            match result {
                Ok(outcome) => Ok(outcome.id.map(|id| FiledRequest {
                    id,
                    superseded: outcome.superseded,
                    no_recorded_devel: outcome.no_recorded_devel.into_iter().next(),
                    freshness: outcome
                        .freshness
                        .into_iter()
                        .next()
                        .unwrap_or(geectl::obs::FreshnessOutcome::SkippedNoClient),
                })),
                Err(error) => Err(FilingError::refusal(
                    error.clone(),
                    filing_refusal_rule_for(&error, &findings),
                )),
            }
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
            let filing = SshPullRequestClient::new(Some(self.obs), self.gitea);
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
        // The one branch read: files and head validation are
        // shared with `gitea_branch_tree`, so a head that
        // reader rejects never slips through here.
        Ok(self.gitea_branch_tree(owner, repo, branch)?.files)
    }

    fn gitea_branch_tree(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<GiteaBranchTree, GeectlError> {
        crate::error::guarded_geectl(|| {
            let Some(gitea) = self.gitea else {
                return Err(missing_gitea_arm());
            };
            let head = gitea.branch_head(owner, repo, branch)?;
            if !is_commit_sha(&head) {
                return Err(GeectlError::new(
                    ErrorKind::ServerError,
                    format!(
                        "the fork branch {owner}/{repo}@{branch} head {head:?} is not a commit SHA to pin"
                    ),
                ));
            }
            let tree = gitea.repo_tree_complete(owner, repo, &head, true)?;
            Ok(GiteaBranchTree {
                head_sha: head,
                files: tree
                    .entries
                    .into_iter()
                    .filter(|entry| entry.entry_type == "blob")
                    .map(|entry| (entry.path, entry.sha))
                    .collect(),
            })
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
            let result =
                gitea.maintenance_branch(self.obs.as_obs(), package, release, options, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            result
        })
    }

    fn list_repositories(&self, project: &str) -> Result<Vec<Repository>, GeectlError> {
        self.obs.list_repositories(project)
    }

    fn add_repository(
        &self,
        project: &str,
        repository: &Repository,
        dry_run: &DryRun,
    ) -> Result<AddRepositoryOutcome, GeectlError> {
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let outcome = self
                .obs
                .add_repository(project, repository, false, &geectl_dry);
            dry_run.merge_plan(&geectl_dry.plan());
            outcome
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
                self.obs.as_obs(),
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
        match payload.target() {
            geectl::obs::DeleteTarget::Package(package) => {
                match crate::rdeps::delete_rdeps_outcome(
                    self.obs,
                    payload.target_project(),
                    package,
                )? {
                    crate::rdeps::DeleteRdepsOutcome::Clear => {}
                    // A proven dependent is a policy refusal;
                    // unavailable evidence is not — the kinds
                    // keep them apart for the caller, and both
                    // block filing.
                    crate::rdeps::DeleteRdepsOutcome::Dependent { reason } => {
                        return Err(GeectlError::new(
                            ErrorKind::ValidationFailed,
                            format!(
                                "refusing to file delete request for {}/{package}: {reason}",
                                payload.target_project()
                            ),
                        ));
                    }
                    crate::rdeps::DeleteRdepsOutcome::Unknown { reason } => {
                        return Err(GeectlError::new(
                            ErrorKind::ServerError,
                            format!(
                                "refusing to file delete request for {}/{package}: {reason}",
                                payload.target_project()
                            ),
                        ));
                    }
                }
            }
            geectl::obs::DeleteTarget::Repository(repository) => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to file delete request for repository {}/{repository}: delete-rdeps judges package deletes only, so this delete is unjudged",
                        payload.target_project()
                    ),
                ));
            }
            geectl::obs::DeleteTarget::WholeProject => {
                return Err(GeectlError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "refusing to file delete request for project {}: delete-rdeps judges package deletes only, so this delete is unjudged",
                        payload.target_project()
                    ),
                ));
            }
        }
        crate::error::guarded_geectl(|| {
            let geectl_dry = geectl::obs::DryRun::new(dry_run.enabled());
            let filing = SrFiling::new(
                self.obs.as_obs(),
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
    use super::*;
    use crate::test_support::FakeObsGateway;

    #[test]
    fn person_liveness_normalizes_the_account_state() {
        // The state is trimmed once before classifying: a
        // padded confirmed is active, a padded inactive state
        // names its trimmed state, blank is unread.
        let mut gateway = FakeObsGateway::new();
        for (login, state) in [
            ("padded", " confirmed "),
            ("locked", " locked "),
            ("blank", "  "),
        ] {
            gateway.persons.insert(
                login.to_string(),
                Ok(geectl::obs::Person {
                    login: login.to_string(),
                    email: None,
                    realname: None,
                    state: state.to_string(),
                }),
            );
        }
        let mut cache = BTreeMap::new();
        assert_eq!(
            person_liveness(&gateway, &mut cache, "padded").unwrap(),
            PersonLookup::Active
        );
        assert_eq!(
            person_liveness(&gateway, &mut cache, "locked").unwrap(),
            PersonLookup::Inactive {
                state: "locked".to_string()
            }
        );
        assert!(matches!(
            person_liveness(&gateway, &mut cache, "blank").unwrap(),
            PersonLookup::Unread { .. }
        ));
        assert_eq!(
            person_liveness(&gateway, &mut cache, "ghost").unwrap(),
            PersonLookup::Missing
        );
    }

    #[test]
    fn acting_login_seeds_group_liveness_without_a_whois_read() {
        // The acting login is known live by authentication:
        // a group whose only member is that holder is live
        // even when whois is unavailable, exactly as the
        // direct holder needs no read. Without the acting
        // login the same group is unread, never live.
        let role = |name: &str, role: &str| NamedRole {
            name: name.to_string(),
            role: role.to_string(),
            email: None,
            realname: None,
        };
        let owners = vec![Owner {
            root_project: "openSUSE:Factory".to_string(),
            project: "devel:languages:python".to_string(),
            package: Some("foo".to_string()),
            persons: Vec::new(),
            groups: vec![role("team", "bugowner"), role("team", "maintainer")],
        }];
        let mut gateway = FakeObsGateway::new();
        gateway.group_members = Ok(vec!["alice".to_string()]);
        gateway.persons.insert(
            "alice".to_string(),
            Err(GeectlError::new(
                ErrorKind::ServerError,
                "whois unavailable",
            )),
        );
        assert_eq!(
            ownership_outcome_for_owners(&gateway, &owners, "foo", Some("alice")).unwrap(),
            CheckOutcome::Pass
        );
        assert_eq!(gateway.person_calls.get(), 0, "seeded cache reads no whois");
        assert!(matches!(
            ownership_outcome_for_owners(&gateway, &owners, "foo", None).unwrap(),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn judged_soname_strict_grammar() {
        for provide in [
            "libfoo.so.1",
            "libfoo.so.1()(64bit)",
            "libfoo.so.1()(32bit)",
            "libfoo.so.1(V1)(64bit)",
            "libfoo.so.1(GLIBC_2.2.5)(64bit)",
            "libfoo.so.1.2.3()(64bit)",
            "libfoo.so()(64bit)",
            "libfoo.so()(32bit)",
            "libfoo.so(V1)(64bit)",
            "libfoo.socket.so.1()(64bit)",
            "libstdc++.so.6()(64bit)",
            "libpython3.11.so.1.0()(64bit)",
            "libfoo.so.1()(64bit) = 2.0-1",
        ] {
            assert_eq!(
                crate::gates::judged_soname(provide).as_deref(),
                Some(provide.split_whitespace().next().unwrap()),
                "{provide:?} is a soname"
            );
        }
        for provide in [
            "/usr/lib64/libfoo.so.1",
            "foo.so.txt",
            "/usr/lib64/foo/plugins/bar.so",
            "libfoo.so",
            "libfoo.so()",
            "libfoo.so.1()",
            "libfoo.so.1(64bit)(V1)",
            "libfoo.so.1()(64bit)extra",
            "libfoo.so.1()(128bit)",
            ".so.1",
            "libfoo.so.txt.1",
            "libfoo.so.1a",
            "foo = 1.0",
            "libfoo.so.1()(64bit)(32bit)",
        ] {
            assert_eq!(
                crate::gates::judged_soname(provide),
                None,
                "{provide:?} is no soname"
            );
        }
    }

    #[test]
    fn binary_abi_arches_reads_exactly_the_named_cells() {
        let repo_arch = vec![
            "x86_64".to_string(),
            "aarch64".to_string(),
            "ppc64le".to_string(),
        ];
        // Unnamed: every repository arch (previous side).
        assert_eq!(
            super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, None).unwrap(),
            repo_arch
        );
        // Named settled cells only, repository order: the
        // locked/excluded/out-of-scope cells are never
        // listed, so their stale binaries cannot enter.
        let settled: std::collections::BTreeSet<String> =
            ["aarch64".to_string()].into_iter().collect();
        assert_eq!(
            super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, Some(&settled))
                .unwrap(),
            vec!["aarch64".to_string()]
        );
        // A named arch the repository does not build, and
        // an empty named set, are missing evidence.
        let foreign: std::collections::BTreeSet<String> =
            ["s390x".to_string()].into_iter().collect();
        assert!(
            super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, Some(&foreign))
                .is_err()
        );
        let empty = std::collections::BTreeSet::new();
        assert!(
            super::binary_abi_arches("home:alice", "openSUSE_Factory", &repo_arch, Some(&empty))
                .is_err()
        );
    }

    #[test]
    fn installed_binary_rpm_excludes_source_rpms() {
        for name in [
            "libfoo1-1.0-1.x86_64.rpm",
            "foo-1.0-1.noarch.rpm",
            "libfoo1-32bit-1.0-1.x86_64.rpm",
        ] {
            assert!(super::is_installed_binary_rpm(name), "{name}");
        }
        // Both source-RPM spellings stay off the ABI
        // surface, as does any non-RPM listing entry.
        for name in [
            "foo-1.0-1.src.rpm",
            "foo-1.0-1.nosrc.rpm",
            "foo.spec",
            "foo-1.0.tar.gz",
            "rpmlint.log",
        ] {
            assert!(!super::is_installed_binary_rpm(name), "{name}");
        }
    }

    #[test]
    fn binary_listing_distinguishes_absence_from_unread() {
        // Confirmed absence is `None`; an actual read
        // error stays an error, never absence.
        assert_eq!(
            super::binary_listing::<Vec<String>>(Ok(vec!["a".to_string()])).unwrap(),
            Some(vec!["a".to_string()])
        );
        assert_eq!(
            super::binary_listing::<Vec<String>>(Err(geectl::error::GeectlError::new(
                geectl::error::ErrorKind::NotFound,
                "no such package",
            )))
            .unwrap(),
            None
        );
        let unread = super::binary_listing::<Vec<String>>(Err(geectl::error::GeectlError::new(
            geectl::error::ErrorKind::InternalError,
            "read failed",
        )));
        assert_eq!(
            unread.unwrap_err().kind(),
            geectl::error::ErrorKind::InternalError
        );
    }

    #[test]
    fn binary_abi_surface_mixed_listing_judges_present_arches() {
        let surface = vec![crate::gates::BinaryAbi {
            name: "libfoo1".to_string(),
            filename: "libfoo1-1.0-1.x86_64.rpm".to_string(),
            sonames: vec!["libfoo.so.1()(64bit)".to_string()],
            obsoletes: Vec::new(),
            evr: Some("1.0-1".to_string()),
            arch: "x86_64".to_string(),
        }];
        // Binaries on one arch, confirmed absence on
        // another: the present surface is judged on both
        // sides. Previous side, the package is not carried
        // on the absent arch; candidate side, the readable
        // rows stand and the worker names the missing
        // settled arch Unknown beside them, so a proven
        // loss on the readable arch is never discarded
        // with the partial cell.
        for requested in [false, true] {
            assert_eq!(
                super::binary_abi_surface(
                    requested,
                    super::BinaryAbiCellCounts {
                        absent: 1,
                        empty: 0,
                        read: 2,
                    },
                    surface.clone(),
                ),
                Some(surface.clone())
            );
        }
        // Absent from every read cell is `None` on both
        // sides; present everywhere is the surface.
        for requested in [false, true] {
            assert_eq!(
                super::binary_abi_surface(
                    requested,
                    super::BinaryAbiCellCounts {
                        absent: 2,
                        empty: 0,
                        read: 2,
                    },
                    Vec::new(),
                ),
                None
            );
            assert_eq!(
                super::binary_abi_surface(
                    requested,
                    super::BinaryAbiCellCounts {
                        absent: 0,
                        empty: 0,
                        read: 2,
                    },
                    surface.clone(),
                ),
                Some(surface.clone())
            );
        }
    }

    #[test]
    fn binary_abi_surface_zero_installed_requested_cell_keeps_readable_rows() {
        let surface = vec![crate::gates::BinaryAbi {
            name: "libfoo1".to_string(),
            filename: "libfoo1-1.0-1.x86_64.rpm".to_string(),
            sonames: vec!["libfoo.so.1()(64bit)".to_string()],
            obsoletes: Vec::new(),
            evr: Some("1.0-1".to_string()),
            arch: "x86_64".to_string(),
        }];
        // Candidate side: a requested settled cell whose
        // listing is present but carries zero installed
        // binaries (empty, or source RPMs only) counts
        // absent beside the readable arch's rows, which
        // still return; no surface when every requested
        // cell is empty or absent.
        assert_eq!(
            super::binary_abi_surface(
                true,
                super::BinaryAbiCellCounts {
                    absent: 0,
                    empty: 1,
                    read: 2,
                },
                surface.clone(),
            ),
            Some(surface.clone())
        );
        assert_eq!(
            super::binary_abi_surface(
                true,
                super::BinaryAbiCellCounts {
                    absent: 0,
                    empty: 2,
                    read: 2,
                },
                Vec::new(),
            ),
            None
        );
        assert_eq!(
            super::binary_abi_surface(
                true,
                super::BinaryAbiCellCounts {
                    absent: 1,
                    empty: 1,
                    read: 2,
                },
                Vec::new(),
            ),
            None
        );
        // Previous side: a present-but-empty cell is a
        // package with no binaries to judge against, never
        // a new package — alone, beside an absent arch, and
        // beside a present arch's surface.
        assert_eq!(
            super::binary_abi_surface(
                false,
                super::BinaryAbiCellCounts {
                    absent: 0,
                    empty: 2,
                    read: 2,
                },
                Vec::new(),
            ),
            Some(Vec::new())
        );
        assert_eq!(
            super::binary_abi_surface(
                false,
                super::BinaryAbiCellCounts {
                    absent: 1,
                    empty: 1,
                    read: 2,
                },
                Vec::new(),
            ),
            Some(Vec::new())
        );
        assert_eq!(
            super::binary_abi_surface(
                false,
                super::BinaryAbiCellCounts {
                    absent: 1,
                    empty: 1,
                    read: 2,
                },
                surface.clone(),
            ),
            Some(surface)
        );
    }

    /// The production `binary_abi` adapter over fake HTTP:
    /// a requested arch that is absent, empty or unread
    /// keeps the readable arch's rows (the worker judges
    /// them and names the missing arch Unknown), an auth
    /// failure propagates, and an unread previous-side cell
    /// stays an error instead of a partial surface.
    #[test]
    fn binary_abi_adapter_keeps_readable_arches_beside_a_partial_cell() {
        use crate::http::FakeHttpClient;
        let meta = "<project name=\"home:alice\"><repository name=\"openSUSE_Factory\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>";
        let read = |aarch64: FakeHttpClient, arches: Option<&BTreeSet<String>>| {
            let http = aarch64
                .with(
                    "https://api.opensuse.org/source/home:alice/_meta",
                    meta,
                )
                .with(
                    "https://api.opensuse.org/build/home:alice/openSUSE_Factory/x86_64/foo",
                    "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
                )
                .with(
                    "https://api.opensuse.org/build/home:alice/openSUSE_Factory/x86_64/foo/libfoo1-1.0-1.x86_64.rpm?view=fileinfo",
                    "<fileinfo filename=\"libfoo1-1.0-1.x86_64.rpm\"><name>libfoo1</name><version>1.0</version><release>1</release><provides>libfoo.so.1()(64bit)</provides></fileinfo>",
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            gateway.binary_abi("home:alice", "foo", "openSUSE_Factory", arches)
        };
        let settled: BTreeSet<String> = ["x86_64".to_string(), "aarch64".to_string()]
            .into_iter()
            .collect();
        let aarch64_listing =
            "https://api.opensuse.org/build/home:alice/openSUSE_Factory/aarch64/foo";
        // Absent, empty and unread requested cells alike:
        // the x86_64 row survives.
        for http in [
            FakeHttpClient::new().with_status(aarch64_listing, 404, "no such package"),
            FakeHttpClient::new().with(aarch64_listing, "<binarylist></binarylist>"),
            FakeHttpClient::new().with_status(aarch64_listing, 500, "boom"),
        ] {
            let surface = read(http, Some(&settled)).unwrap().unwrap();
            assert_eq!(surface.len(), 1, "{surface:?}");
            assert_eq!(surface[0].arch, "x86_64");
            assert_eq!(surface[0].sonames, vec!["libfoo.so.1()(64bit)".to_string()]);
        }
        // An unread fileinfo unreads its arch the same way:
        // aarch64 lists a binary whose fileinfo fails, and
        // only the x86_64 row returns.
        let http = FakeHttpClient::new()
            .with(
                aarch64_listing,
                "<binarylist><binary filename=\"libfoo1-1.0-1.aarch64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
            )
            .with_status(
                "https://api.opensuse.org/build/home:alice/openSUSE_Factory/aarch64/foo/libfoo1-1.0-1.aarch64.rpm?view=fileinfo",
                500,
                "boom",
            );
        let surface = read(http, Some(&settled)).unwrap().unwrap();
        assert_eq!(surface.len(), 1, "{surface:?}");
        assert_eq!(surface[0].arch, "x86_64");
        // Previous side: an unread cell is an error, never
        // the partial surface.
        let err = read(
            FakeHttpClient::new().with_status(aarch64_listing, 500, "boom"),
            None,
        )
        .unwrap_err();
        assert_ne!(err.kind(), ErrorKind::AuthFailed);
        // Auth failure propagates on the candidate side.
        let err = read(
            FakeHttpClient::new().with_status(aarch64_listing, 401, "unauthorized"),
            Some(&settled),
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let _ = crate::error::take_auth_rejection();
    }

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
        let obs = crate::credential_policy::SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "bob".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let obs = super::with_devel_gitea_credentials(
            obs,
            Some(&Credentials::Bearer {
                token: "instance-token".into(),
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
                password: "secret".into(),
            }),
            Some(Credentials::None),
        ] {
            let obs = crate::credential_policy::SshObsClient::with_credentials(
                &http,
                Credentials::Signature {
                    username: "bob".to_string(),
                    key: geectl::auth::SignatureKey::File("id_ed25519".into()),
                },
            )
            .unwrap();
            assert!(super::with_devel_gitea_credentials(obs, gitea.as_ref()).is_ok());
        }
    }

    #[test]
    fn scmsync_owner_repo_parses_https_and_bare_path() {
        // The https form is geectl's parse; the bare OBS path
        // stays local, colon project and all.
        for (url, owner, repo) in [
            ("https://src.opensuse.org/pool/foo.git", "pool", "foo"),
            ("https://src.opensuse.org/devel:foo/foo", "devel:foo", "foo"),
            (
                "https://src.opensuse.org/devel:foo/foo.git",
                "devel:foo",
                "foo",
            ),
            (
                "https://user:pass@src.opensuse.org/devel:foo/foo",
                "devel:foo",
                "foo",
            ),
            ("devel:foo/foo", "devel:foo", "foo"),
            (
                "https://src.opensuse.org/devel:foo/foo#345ba614c05cdf125665cd2733c7ba3873b9a9a9d9f46efdad002e3844e3bbf2",
                "devel:foo",
                "foo",
            ),
            (
                "https://src.opensuse.org/devel:foo/foo.git#deadbeef",
                "devel:foo",
                "foo",
            ),
            (
                "https://src.opensuse.org/devel:foo/foo?token=secret",
                "devel:foo",
                "foo",
            ),
            (
                "https://src.opensuse.org/pool/foo.git?x=1#deadbeef",
                "pool",
                "foo",
            ),
            (
                "https://src.opensuse.org/devel:foo/foo/",
                "devel:foo",
                "foo",
            ),
            (
                "https://src.opensuse.org/owner/repo?x=/other/repo2",
                "owner",
                "repo",
            ),
            ("devel:foo/foo.git?x=1", "devel:foo", "foo"),
            ("devel:foo/foo#frag", "devel:foo", "foo"),
            // A URL-valued suffix must not change the bare-path
            // classification: the strip runs before it.
            (
                "devel:foo/foo.git?next=https://example.org/x",
                "devel:foo",
                "foo",
            ),
            ("pool/foo.git?next=https://example.org/x", "pool", "foo"),
            (
                "https://src.opensuse.org/pool/foo.git?next=https://example.org/x",
                "pool",
                "foo",
            ),
            (
                "https://src.opensuse.org/devel:languages:python/foo",
                "devel:languages:python",
                "foo",
            ),
        ] {
            assert_eq!(
                scmsync_owner_repo(url),
                Some((owner.to_string(), repo.to_string())),
                "{url}"
            );
        }
        // Degenerate and non-https forms fail closed, never a
        // wrong pair: ssh/scp spellings are not scmsync URLs
        // geectl accepts, and a colon in the repo segment is
        // malformed in every form.
        for url in [
            "",
            "https://src.opensuse.org",
            "not-a-url",
            "https://src.opensuse.org?x=/owner/repo",
            "git@src.opensuse.org:pool/foo.git",
            "git@src.opensuse.org:devel:foo/foo.git",
            "ssh://git@src.opensuse.org/devel:foo/foo.git",
            "src.opensuse.org:pool/foo",
            "git@src.opensuse.org:pool/foo.git?x=1",
            "[::1]:pool/foo",
            "user@[::1]:pool/foo",
            "ssh://git@[::1]:22/pool/foo",
            "a.b/c:d",
            "https://src.opensuse.org/pool/fo:o",
            "devel:foo/bar:baz",
            "git@src.opensuse.org:/pool/foo.git",
        ] {
            assert_eq!(scmsync_owner_repo(url), None, "{url}");
        }
    }

    #[test]
    fn scmsync_url_form_routes_through_geectl_parse() {
        // The URL form is geectl's parse, not a local weaker
        // one: exactly one owner and repo with valid names,
        // http/https (git+https included). Extra segments,
        // invalid names, and ssh/scp forms fail closed; the
        // bare OBS path stays local.
        assert_eq!(
            scmsync_owner_repo("git+https://src.opensuse.org/pool/foo.git"),
            Some(("pool".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_endpoint("git+https://src.opensuse.org/pool/foo"),
            ScmsyncEndpoint::Named("https://src.opensuse.org:443".to_string())
        );
        for url in [
            "https://src.opensuse.org/extra/pool/foo",
            "https://src.opensuse.org/pool/foo bar",
            "https://src.opensuse.org/pool/../foo",
            "ssh://git@src.opensuse.org/pool/foo.git",
            "git@src.opensuse.org:pool/foo.git",
            "src.opensuse.org:pool/foo",
        ] {
            assert_eq!(scmsync_owner_repo(url), None, "{url}");
            assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::Malformed, "{url}");
        }
        // The bare path and the client base URL keep their
        // local readings.
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        assert_eq!(
            scmsync_endpoint("https://src.opensuse.org"),
            ScmsyncEndpoint::Named("https://src.opensuse.org:443".to_string())
        );
    }

    #[test]
    fn bare_scmsync_requires_exactly_two_valid_names() {
        // The bare path gets the URL form's discipline: exactly
        // one owner and one repo, with geectl's name rules
        // (owner may carry the project colon, repo may not).
        // Extra segments are not silently dropped to the last
        // two, and an invalid name names no repo.
        assert_eq!(
            scmsync_owner_repo("devel:foo/foo.git/"),
            Some(("devel:foo".to_string(), "foo".to_string()))
        );
        for url in [
            "extra/pool/foo",
            "pool",
            "pool/foo bar",
            "pool bar/foo",
            "../foo",
            "pool/..",
            "./foo",
            "pool/.",
            "pool/foo+bar",
            "pool/.git",
        ] {
            assert_eq!(scmsync_owner_repo(url), None, "{url}");
            assert_eq!(scmsync_endpoint(url), ScmsyncEndpoint::Malformed, "{url}");
        }
    }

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
        // explicit host too, and names no coordinates either.
        assert_eq!(
            scmsync_endpoint("git@host/owner/repo"),
            ScmsyncEndpoint::Malformed
        );
        assert_eq!(scmsync_owner_repo("git@host/owner/repo"), None);
        // The scp-like form is not a scmsync URL geectl
        // accepts, bracketed host or not: malformed, no
        // coordinates.
        assert_eq!(
            scmsync_endpoint("git@[::1]:owner/repo"),
            ScmsyncEndpoint::Malformed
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
            ScmsyncEndpoint::Malformed
        );
        assert_eq!(
            scmsync_endpoint("devel:foo/foo.git?next=https://example.org/x"),
            ScmsyncEndpoint::BarePath
        );
        assert_eq!(
            scmsync_endpoint("pool/foo.git?next=https://example.org/x"),
            ScmsyncEndpoint::BarePath
        );
        // A URL-valued suffix cannot smuggle its host into a
        // rejected form either: still malformed, no pair.
        assert_eq!(
            scmsync_endpoint("git@evil.example:pool/foo?next=https://src.opensuse.org/x"),
            ScmsyncEndpoint::Malformed
        );
        assert_eq!(
            scmsync_owner_repo("git@evil.example:pool/foo?next=https://src.opensuse.org/x"),
            None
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
            ScmsyncEndpoint::Malformed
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
        assert_eq!(
            scmsync_endpoint("git@[::1]:owner/repo"),
            ScmsyncEndpoint::Malformed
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
    use crate::credential_policy::SshObsClient;
    use crate::http::FakeHttpClient;
    use geectl::gitea::PrCreateOptions;
    use geectl::obs::MaintenanceIncidentPayload;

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
    fn source_tree_pin_is_the_expanded_srcmd5_not_the_plain_listing() {
        // The plain listing's srcmd5 is the unexpanded revision:
        // a link target move leaves it (and the `_link` entry)
        // unchanged. The pin must be the expanded identity from
        // the expanded listing bound to that unexpanded revision,
        // for a link and for a server-side service alike, while
        // the files stay the plain listing's (the gate tree key
        // hashes those).
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for (label, plain_body, expanded_body) in [
            (
                "link",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" srcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" baserev=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
            (
                "service",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(
                    &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                    &expanded_body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5.as_deref(), Some(expanded), "{label}");
            assert!(tree.expansion_floats, "{label}");
            assert!(
                tree.files.contains_key("_link") || tree.files.contains_key("_service"),
                "{label}: files stay the plain listing's: {:?}",
                tree.files
            );
        }
    }

    #[test]
    fn source_tree_pin_is_none_when_expansion_cannot_be_proved() {
        // A broken link, a running service, and a plain listing
        // whose srcmd5 is not a digest carry no expanded identity
        // a filing may pin: the pin is None (fail closed), never
        // the unexpanded srcmd5 dressed as expanded.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for (label, body) in [
            (
                "broken link",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" error=\"patch failed\"/></directory>"
                ),
            ),
            (
                "running service",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"running\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
            (
                "garbage srcmd5",
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"not-a-digest\"><entry name=\"foo.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>"
                    .to_string(),
            ),
        ] {
            let http = FakeHttpClient::new().with(
                "https://api.opensuse.org/source/home:alice/foo",
                &body,
            );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            if label == "garbage srcmd5" {
                // Geectl's parser already refuses a non-digest
                // srcmd5 as a malformed listing: fail closed at
                // the read, never a pin.
                assert!(gateway.source_tree("home:alice", "foo").is_err());
                continue;
            }
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5, None, "{label}");
            assert!(!tree.files.is_empty(), "{label}");
        }
    }

    #[test]
    fn source_tree_service_error_with_succeeded_code_carries_no_pin() {
        // A contradictory listing — service code `succeeded`
        // beside an error text — is not a settled service: the
        // stamp identity producer refuses it, so the daemon
        // capture must refuse it too, on the plain listing and
        // on the expanded one, or that shape appearing after
        // the stamp pins and files instead of escalating.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let settled = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
        );
        let errored_plain = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"><error>boom</error></serviceinfo></directory>"
        );
        let expanded_body = |error: &str| {
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\">{error}</serviceinfo></directory>"
            )
        };
        for (label, plain_body, expanded_body) in [
            ("plain error", errored_plain, expanded_body("")),
            (
                "expanded error",
                settled,
                expanded_body("<error>boom</error>"),
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(
                    &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                    &expanded_body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5, None, "{label}: no pin");
        }
    }

    #[test]
    fn source_tree_service_entries_without_serviceinfo_read_expanded() {
        // A `_service` entry with no `<serviceinfo>` is still a
        // serviced package: the plain srcmd5 is the unexpanded
        // revision, never the pin. The plain listing names no
        // expanded identity, so even a settled expanded listing
        // bound to it proves no pin — a rerun before the first
        // expanded read is invisible to every leg.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let plain_body = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
        );
        for (label, expanded_body, want) in [
            (
                "settled",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
                None,
            ),
            (
                "running",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"running\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
                None,
            ),
            (
                "inconsistent",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\" lsrcmd5=\"{plain}\"/></directory>"
                ),
                None,
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(
                    &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                    &expanded_body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5.as_deref(), want, "{label}");
        }
    }

    #[test]
    fn source_tree_pin_is_none_when_expanded_binding_contradicts() {
        // The expanded listing must bind to the plain listing's
        // revision in every binding it carries: one field naming
        // the plain revision does not excuse another naming a
        // different one — that listing expanded some other
        // revision, whatever its expanded identity happens to
        // equal. No pin, fail closed.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let other = "cccccccccccccccccccccccccccccccc";
        let link_plain = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
        );
        let service_plain = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/></directory>"
        );
        for (label, plain_body, expanded_body) in [
            (
                // Link binding names another revision; the
                // expanded identity equalling the plain revision
                // does not bind it.
                "link binding contradicts identity match",
                link_plain.clone(),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{plain}\" lsrcmd5=\"{other}\"/></directory>"
                ),
            ),
            (
                // Service binding names another revision; its
                // expanded identity equalling the plain revision
                // does not bind it.
                "service binding contradicts identity match",
                service_plain.clone(),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{plain}\" lsrcmd5=\"{other}\"/></directory>"
                ),
            ),
            (
                // Link and service bindings disagree with each
                // other: the matching one does not excuse the
                // contradicting one.
                "link and service bindings disagree",
                link_plain,
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{other}\"/></directory>"
                ),
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(
                    &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                    &expanded_body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5, None, "{label}");
        }
    }

    #[test]
    fn source_tree_pin_is_none_when_plain_binding_contradicts() {
        // Every binding the plain listing carries must name
        // its own revision: a link or service binding naming
        // another revision means the listing's expansion
        // belongs to that revision, not the one whose files
        // stamp the tree. No pin, fail closed.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let expanded = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let other = "cccccccccccccccccccccccccccccccc";
        for (label, plain_body, expanded_body) in [
            (
                "link binding contradicts",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{other}\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
            (
                "service binding contradicts",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{other}\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{expanded}\"><entry name=\"_service\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{expanded}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(
                    &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                    &expanded_body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5, None, "{label}");
            assert!(tree.expansion_floats, "{label}");
        }
    }

    #[test]
    fn source_tree_pin_is_none_when_expansion_moves_during_capture() {
        // The pin must name the expansion the stamped plain
        // listing was captured against: a link target move or
        // service rerun between the plain read and the expanded
        // read leaves the plain listing (and the gate tree key
        // over it) unchanged, so an unbracketed capture pins an
        // expanded tree nobody checked. The expanded identity
        // is read on both sides of the stamped listing and the
        // two must agree, or there is no pin.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let checked = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let moved = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let plain_body = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{checked}\" lsrcmd5=\"{plain}\"/></directory>"
        );
        let expanded_body = |identity: &str| {
            format!(
                "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{identity}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{identity}\" lsrcmd5=\"{plain}\"/></directory>"
            )
        };
        let expanded_url =
            format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}");
        // Expansion moves during capture: no pin.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with_sequence(
                &expanded_url,
                &[&expanded_body(checked), &expanded_body(moved)],
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "moved expansion carries no pin");
        assert!(tree.files.contains_key("_link"));
        // Expansion moves before the first expanded read: the
        // plain listing's linkinfo names the checked identity,
        // both expanded reads return the moved one, and the
        // plain re-read stands still — the bracket alone sees
        // no move, so the plain listing's link identity must
        // agree with the captured pin or there is no pin.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(&expanded_url, &expanded_body(moved));
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(
            tree.srcmd5, None,
            "expansion moved before the first expanded read carries no pin"
        );
        // The expanded listing's own link identity contradicts
        // its srcmd5: two expanded identities prove neither.
        let contradicting = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{checked}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
        );
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(&expanded_url, &contradicting);
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(
            tree.srcmd5, None,
            "expanded listing naming two identities carries no pin"
        );
        // Expansion stable across capture: the pin is that
        // identity.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with(&expanded_url, &expanded_body(checked));
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5.as_deref(), Some(checked));
        // Plain listing moves during capture: no pin, even
        // when the expansion stands still.
        let moved_plain = format!(
            "<directory name=\"foo\" rev=\"6\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{checked}\" lsrcmd5=\"{moved}\"/></directory>"
        );
        let http = FakeHttpClient::new()
            .with_sequence(
                "https://api.opensuse.org/source/home:alice/foo",
                &[&plain_body, &moved_plain],
            )
            .with(&expanded_url, &expanded_body(checked));
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5, None, "moved plain listing carries no pin");
    }

    #[test]
    fn source_tree_pin_is_none_when_plain_listing_names_no_identity() {
        // A floating expansion pins only when the plain listing
        // itself names the expanded identity: a `_link` with no
        // `<linkinfo>`, a `_service` with no `<serviceinfo>`, and
        // a `<linkinfo>` without `xsrcmd5` name none, so a
        // retarget or rerun before the first expanded read is
        // invisible to every leg — both expanded reads return
        // the moved identity and the plain re-read stands still.
        // No pin, fail closed, never the moved identity.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let moved = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        for (label, plain_body, expanded_body) in [
            (
                "link without linkinfo",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
            (
                "service without serviceinfo",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"_service:tar_scm:foo.tar.gz\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"_service\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><serviceinfo code=\"succeeded\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
            (
                "linkinfo without xsrcmd5",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" lsrcmd5=\"{plain}\"/></directory>"
                ),
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"ffffffffffffffffffffffffffffffff\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{plain}\"/></directory>"
                ),
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(
                    &format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}"),
                    &expanded_body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5, None, "{label}");
            assert!(tree.expansion_floats, "{label}");
            assert!(!tree.files.is_empty(), "{label}");
        }
    }

    #[test]
    fn source_tree_binding_mismatch_carries_no_pin_but_transient_errors() {
        // Geectl rejects an expanded listing whose binding names
        // another revision, or carries no binding, before the
        // gateway sees it: that permanent contradiction carries
        // no pin (the submitter drops stale), told by geectl's
        // typed signal. A transient 5xx on the same read is a
        // failed read the caller defers on, never a no-pin.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let moved = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        let other = "cccccccccccccccccccccccccccccccc";
        let plain_body = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"_link\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" lsrcmd5=\"{plain}\"/></directory>"
        );
        let expanded_url =
            format!("https://api.opensuse.org/source/home:alice/foo?expand=1&rev={plain}");
        for (label, expanded_body) in [
            (
                "contradicting binding",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/><linkinfo project=\"devel:example\" package=\"foo\" xsrcmd5=\"{moved}\" lsrcmd5=\"{other}\"/></directory>"
                ),
            ),
            (
                "no binding",
                format!(
                    "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{moved}\"><entry name=\"foo.spec\" md5=\"{other}\" size=\"100\" mtime=\"1700000000\"/></directory>"
                ),
            ),
        ] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/source/home:alice/foo",
                    &plain_body,
                )
                .with(&expanded_url, &expanded_body);
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let tree = gateway.source_tree("home:alice", "foo").unwrap();
            assert_eq!(tree.srcmd5, None, "{label}");
        }
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:alice/foo",
                &plain_body,
            )
            .with_status(&expanded_url, 500, "server error");
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        assert!(
            gateway.source_tree("home:alice", "foo").is_err(),
            "transient 5xx defers, never no-pin"
        );
    }

    #[test]
    fn pin_digest_shapes_are_exact_hex_lengths() {
        // A pin proves a tree only in its exact digest shape:
        // 32 hex digits for an expanded srcmd5, 40 for a head
        // commit. Short, long, and non-hex values prove
        // nothing, whatever a listing echoes.
        assert!(is_srcmd5_digest("0123456789abcdef0123456789abcdef"));
        assert!(is_srcmd5_digest("0123456789ABCDEF0123456789ABCDEF"));
        assert!(!is_srcmd5_digest("0123456789abcdef0123456789abcde"));
        assert!(!is_srcmd5_digest("0123456789abcdef0123456789abcdef0"));
        assert!(!is_srcmd5_digest("0123456789abcdef0123456789abcdeg"));
        assert!(!is_srcmd5_digest(""));
        assert!(is_commit_sha("0123456789abcdef0123456789abcdef01234567"));
        assert!(is_commit_sha(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ));
        assert!(!is_commit_sha("0123456789abcdef0123456789abcdef"));
        assert!(!is_commit_sha("0123456789abcdef0123456789abcdef012345678"));
        assert!(!is_commit_sha("not-a-sha"));
    }

    #[test]
    fn source_tree_plain_package_pins_its_own_srcmd5() {
        // No link, no service: the plain listing's srcmd5 is
        // the expanded identity, the pin is that digest, and
        // the expansion does not float — a numeric binding
        // freezes this tree.
        let plain = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let body = format!(
            "<directory name=\"foo\" rev=\"5\" vrev=\"1\" srcmd5=\"{plain}\"><entry name=\"foo.spec\" md5=\"cccccccccccccccccccccccccccccccc\" size=\"100\" mtime=\"1700000000\"/><entry name=\"foo.changes\" md5=\"dddddddddddddddddddddddddddddddd\" size=\"100\" mtime=\"1700000000\"/></directory>"
        );
        let http =
            FakeHttpClient::new().with("https://api.opensuse.org/source/home:alice/foo", &body);
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let tree = gateway.source_tree("home:alice", "foo").unwrap();
        assert_eq!(tree.srcmd5.as_deref(), Some(plain));
        assert!(!tree.expansion_floats);
        assert_eq!(tree.files.len(), 2);
    }

    #[test]
    fn gitea_branch_tree_reads_files_at_the_head_it_reports() {
        // The files and the head come from one read: the tree
        // is read at the head commit, non-blob entries are not
        // files, and the reported head is the commit the
        // filing pins. A head that is not a commit SHA, and a
        // gateway with no Gitea arm, refuse instead of
        // reporting a pin nothing can judge.
        let head = crate::test_support::TEST_GITEA_HEAD_SHA;
        let blob = "e9d88efa9ba08b057d39be1afbb3a08e1f0d448f";
        let http = FakeHttpClient::new()
            .with(
                "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
                &format!(
                    r#"{{"name": "factory", "commit": {{"id": "{head}"}}, "protected": false}}"#
                ),
            )
            .with(
                &format!(
                    "https://src.opensuse.org/api/v1/repos/pool/foo/git/trees/{head}?recursive=1"
                ),
                &format!(
                    r#"{{"sha": "{head}", "tree": [{{"path": "foo.spec", "mode": "100644", "type": "blob", "size": 1, "sha": "{blob}"}}, {{"path": "sub", "mode": "040000", "type": "tree", "sha": "{blob}"}}], "truncated": false, "total_count": 2}}"#
                ),
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        let tree = gateway.gitea_branch_tree("pool", "foo", "factory").unwrap();
        assert_eq!(tree.head_sha, head);
        assert_eq!(
            tree.files,
            BTreeMap::from([("foo.spec".to_string(), blob.to_string())])
        );

        let http = FakeHttpClient::new().with(
            "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
            r#"{"name": "factory", "commit": {"id": "not-a-sha"}, "protected": false}"#,
        );
        let obs = crate::test_support::test_obs_client(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "test-token".into(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        let err = gateway
            .gitea_branch_tree("pool", "foo", "factory")
            .unwrap_err();
        assert!(err.to_string().contains("not a commit SHA"), "{err}");

        let http = FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        assert!(
            gateway.gitea_branch_tree("pool", "foo", "factory").is_err(),
            "no Gitea arm, no head pin"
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
        // The suse view is not the default instance: default
        // work asked of it is a misroute, not an answer.
        assert!(view.for_instance("").is_err());
        assert!(view.for_instance("default").is_err());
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
                token: "test-token".into(),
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
    fn gitea_branch_files_rejects_a_head_that_is_not_a_commit_sha() {
        // The files-only reader shares the tree reader's head
        // validation: a head `gitea_branch_tree` rejects must
        // not slip through `gitea_branch_files`.
        let http = FakeHttpClient::new().with(
            "https://src.opensuse.org/api/v1/repos/pool/foo/branches/factory",
            r#"{"name": "factory", "commit": {"id": "not-a-sha"}, "protected": false}"#,
        );
        let obs = crate::test_support::test_obs_client(&http);
        let gitea = GiteaClient::with_base(
            &http,
            "https://src.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "tok".into(),
            },
        )
        .expect("gitea client");
        let gateway = GeectlObsGateway::new(&obs).with_gitea(&gitea);
        let err = gateway
            .gitea_branch_files("pool", "foo", "factory")
            .unwrap_err();
        assert!(err.to_string().contains("not a commit SHA"), "{err}");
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
                token: "token".into(),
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
        // A view answers only its own label: the non-default
        // suse view refuses `default`, the default view refuses
        // `suse` — never the stamped resolution for a misroute.
        assert!(
            gateway
                .for_instance("suse")
                .unwrap()
                .resolve_instance("default")
                .is_err()
        );
        assert!(
            gateway
                .for_instance("")
                .unwrap()
                .resolve_instance("suse")
                .is_err()
        );
        assert_eq!(
            gateway
                .for_instance("suse")
                .unwrap()
                .resolve_instance("suse")
                .unwrap()
                .alias,
            "suse"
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
        // The literal `default` view is not the filing
        // instance here: an empty label asked of it errors,
        // its own alias answers.
        assert!(
            gateway
                .for_instance("default")
                .unwrap()
                .resolve_instance("")
                .is_err()
        );
        assert_eq!(
            gateway
                .for_instance("default")
                .unwrap()
                .resolve_instance("default")
                .unwrap()
                .alias,
            "default"
        );
        // The filing-alias view answers the empty label: an
        // unlabeled entry resolved to it.
        assert_eq!(
            gateway
                .for_instance("")
                .unwrap()
                .resolve_instance("")
                .unwrap()
                .alias,
            "suse"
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
        let default_obs = SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            geectl::auth::Credentials::Signature {
                username: "default-user".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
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
                SshObsClient::with_base_and_credentials(
                    &http,
                    "https://api.suse.example",
                    geectl::auth::Credentials::Signature {
                        username: "suse-user".to_string(),
                        key: geectl::auth::SignatureKey::File("id_ed25519".into()),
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
        // A Bearer-only client cannot be built at all: the
        // SSH-only policy refuses the form at construction,
        // so no view ever names a login from it.
        let bearer_err = match SshObsClient::with_base_and_credentials(
            &http,
            "https://api.opensuse.org",
            geectl::auth::Credentials::Bearer {
                token: "secret".into(),
            },
        ) {
            Ok(_) => panic!("Bearer client built"),
            Err(err) => err,
        };
        assert!(bearer_err.to_string().contains("SSH"), "{bearer_err}");
        // Signature credentials carry the username too.
        let signature_obs = SshObsClient::with_base_and_credentials(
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
    fn downgrade_waiver_wiring_reads_source_at_the_pin() {
        // The gateway wiring behind the pure decision: the
        // source specs read at the payload's pinned revision,
        // the target current; a failed read or a bad
        // pin forces nothing.
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "devel:languages:python".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let payload = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Downgrade foo to 1.0",
            "- Downgrade to 1.0.",
            &[],
        )
        .unwrap()
        .with_source_rev("7")
        .unwrap();
        let gateway = || {
            let mut gateway = FakeObsGateway::new();
            gateway.source_file_by_key.insert(
                (
                    "home:scarabeus_iv".to_string(),
                    "foo".to_string(),
                    "foo.spec".to_string(),
                ),
                "Name: foo\nVersion: 1.0\nRelease: 0\n".to_string(),
            );
            gateway.source_file_by_key.insert(
                (
                    "devel:languages:python".to_string(),
                    "foo".to_string(),
                    "foo.spec".to_string(),
                ),
                "Name: foo\nVersion: 2.0\nRelease: 0\n".to_string(),
            );
            gateway
        };
        let gw = gateway();
        let waiver = downgrade_waiver_for(&gw, std::slice::from_ref(&entry), &payload, true)
            .expect("authorized downgrade waives");
        assert_eq!(waiver.len(), 1);
        assert_eq!(waiver[0].file, "foo.spec");
        assert_eq!(waiver[0].filed_evr, "1.0-0");
        assert_eq!(waiver[0].target_evr, "2.0-0");
        // Source content read at the pin, target current.
        assert_eq!(
            gw.source_file_revs.borrow().as_slice(),
            [Some("7".to_string()), None]
        );
        // No entry, wrong pair: no waiver.
        assert!(downgrade_waiver_for(&gw, &[], &payload, true).is_none());
        let mut wrong = entry.clone();
        wrong.filed_evr = "0.9-0".to_string();
        assert!(downgrade_waiver_for(&gw, std::slice::from_ref(&wrong), &payload, true).is_none());
        // Source listing at the pin fails: no waiver.
        let mut gw = gateway();
        gw.source_files_at_rev_err_by_key.insert(
            (
                "home:scarabeus_iv".to_string(),
                "foo".to_string(),
                "7".to_string(),
            ),
            GeectlError::new(ErrorKind::ServerError, "boom"),
        );
        assert!(downgrade_waiver_for(&gw, std::slice::from_ref(&entry), &payload, true).is_none());
        // Target read fails: no waiver.
        let mut gw = gateway();
        gw.source_files_err_by_key.insert(
            ("devel:languages:python".to_string(), "foo".to_string()),
            GeectlError::new(ErrorKind::ServerError, "boom"),
        );
        assert!(downgrade_waiver_for(&gw, std::slice::from_ref(&entry), &payload, true).is_none());
    }

    /// The downgrade waiver is scoped to the authorized
    /// findings in both filing paths: an authorized
    /// downgrade alone files (dry-run), the same downgrade
    /// beside an unrelated blocking validator error refuses
    /// with that error's rule — registry-wide force never
    /// demotes it. The unrelated error is an unresolved
    /// `Source:` entry; without the waiver entry the
    /// downgrade itself refuses.
    #[test]
    fn downgrade_waiver_scopes_force_to_authorized_findings_both_paths() {
        const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Downgrade to 1.0 (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
        const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
        fn directory_xml(project: &str, package: &str) -> String {
            format!(
                "<directory name=\"{project}/{package}\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"{package}.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"{package}.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>"
            )
        }
        // `unrelated` adds a Source: entry resolving to no
        // committed file: a blocking source-files error
        // beside the downgrade finding.
        let http_for = |unrelated: bool, filed_spec: &str, target_spec: &str| {
            let source_spec = if unrelated {
                format!("{filed_spec}Source0: foo-1.0.tar.gz\n%changelog\n")
            } else {
                format!("{filed_spec}%changelog\n")
            };
            let target_spec = format!("{target_spec}%changelog\n");
            FakeHttpClient::new()
                .with(
                    &forward_guard_search_url(),
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                    "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
                )
                .with(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                    &directory_xml("home:scarabeus_iv", "foo"),
                )
                .with(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                    &source_spec,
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
                    &target_spec,
                )
                .with(
                    "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                    CHANGES_BASE,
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
                )
                .with(
                    "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                    "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:languages:python/_meta",
                    "<project name=\"devel:languages:python\"><title>Python</title></project>",
                )
                .with(
                    "https://api.opensuse.org/search/request?match=action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D%20and%20%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                    "<builddepinfo/>",
                )
                .with(
                    "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/aarch64/_builddepinfo?view=revpkgnames&package=foo",
                    "<builddepinfo/>",
                )
        };
        // Version, release-only and epoch-drop downgrades
        // are all waivable: the waiver list must not filter
        // to version-lower alone.
        for (filed_spec, target_spec, filed_evr, target_evr) in [
            (
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\nRelease: 0\n",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n",
                "1.0-0",
                "2.0-0",
            ),
            (
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 1\n",
                "2.0-0",
                "2.0-1",
            ),
            (
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n",
                "# Copyright (c) 2024 SUSE LLC\nName: foo\nEpoch: 1\nVersion: 1.0\nRelease: 0\n",
                "2.0-0",
                "1:1.0-0",
            ),
        ] {
            let entry = DowngradeOverride {
                package: "foo".to_string(),
                target_project: "devel:languages:python".to_string(),
                filed_evr: filed_evr.to_string(),
                target_evr: target_evr.to_string(),
                decided_by: "tom".to_string(),
                reason: "bad upstream release".to_string(),
            };
            let payload = SrPayload::new(
                "home:scarabeus_iv",
                "foo",
                "devel:languages:python",
                "foo",
                "Downgrade foo to 1.0",
                "- Downgrade to 1.0.",
                &[],
            )
            .unwrap();
            for forward in [false, true] {
                let file = |unrelated: bool, waived: bool| {
                    let http = http_for(unrelated, filed_spec, target_spec);
                    let obs = crate::test_support::test_obs_client(&http);
                    let gateway = GeectlObsGateway::new(&obs);
                    let gateway = if waived {
                        gateway.with_downgrade_overrides(std::slice::from_ref(&entry))
                    } else {
                        gateway
                    };
                    let dry = DryRun::new(true);
                    if forward {
                        gateway.file_forward(&payload, &dry)
                    } else {
                        gateway.file_submit(&payload, &dry)
                    }
                };
                // Authorized downgrade alone: files.
                assert_eq!(
                    file(false, true).unwrap(),
                    None,
                    "forward={forward}: authorized downgrade must file"
                );
                // No waiver entry: the downgrade refuses.
                let refused = file(false, false).unwrap_err();
                assert_eq!(
                    refused.validator_refusal_rule(),
                    Some("version-downgrade"),
                    "forward={forward}: {refused:?}"
                );
                // Authorized downgrade beside an unrelated
                // blocking error: refuses on the unrelated
                // error, never demoted by the waiver.
                let refused = file(true, true).unwrap_err();
                assert_eq!(
                    refused.validator_refusal_rule(),
                    Some("source-entry-unresolved"),
                    "forward={forward}: {refused:?}"
                );
                assert!(
                    refused
                        .error
                        .to_string()
                        .contains("source-entry-unresolved"),
                    "forward={forward} {filed_evr} vs {target_evr}: {refused:?}"
                );
                // Source moves after the unforced refusal:
                // an unrelated error arising before the
                // forced retry is caught by the bracket and
                // nothing files forced. The clean spec serves
                // the waiver reads and the first attempt; the
                // moved spec (unresolved Source:) serves from
                // the bracket attempt on.
                let clean_spec = format!("{filed_spec}%changelog\n");
                let moved_spec = format!("{filed_spec}Source0: foo-1.0.tar.gz\n%changelog\n");
                let mut bodies = vec![clean_spec.as_str(); 3];
                bodies.push(moved_spec.as_str());
                let http = http_for(false, filed_spec, target_spec).with_sequence(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                    &bodies,
                );
                let obs = crate::test_support::test_obs_client(&http);
                let gateway = GeectlObsGateway::new(&obs)
                    .with_downgrade_overrides(std::slice::from_ref(&entry));
                let dry = DryRun::new(true);
                let refused = if forward {
                    gateway.file_forward(&payload, &dry)
                } else {
                    gateway.file_submit(&payload, &dry)
                }
                .unwrap_err();
                assert_eq!(
                    refused.validator_refusal_rule(),
                    Some("source-entry-unresolved"),
                    "forward={forward}: {refused:?}"
                );
                assert!(
                    refused.error.to_string().contains("bracket refused"),
                    "forward={forward}: {refused:?}"
                );
            }
        }
    }

    /// Live waiver outcomes past the bracket: a bracket
    /// attempt that passes validation with a new warning and
    /// then fails ambiguously on the create POST carries no
    /// refusal rule (the intent must reconcile, never clear
    /// as a proven refusal), and a forced attempt carrying a
    /// new unwaived finding escalates with the filed id when
    /// the create returns one and as an unknown landing when
    /// it fails ambiguously — one create POST either way,
    /// never a repeat.
    #[test]
    fn downgrade_waiver_live_bracket_and_forced_outcomes() {
        const CHANGES_NEW: &str = "-------------------------------------------------------------------\nTue Jun  2 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Downgrade to 1.0 (boo#123456)\n\n-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
        const CHANGES_BASE: &str = "-------------------------------------------------------------------\nWed May 27 16:31:48 UTC 2026 - Jane Packager <jane@example.com>\n\n- Update to 2.0\n  * Fix a crash (boo#123456)\n\n-------------------------------------------------------------------\nTue May 26 10:00:00 UTC 2026 - Jane Packager <jane@example.com>\n\n- Initial package\n";
        fn directory_xml(project: &str, package: &str) -> String {
            format!(
                "<directory name=\"{project}/{package}\" rev=\"1\" vrev=\"1\" srcmd5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"><entry name=\"{package}.spec\" md5=\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\" size=\"100\" mtime=\"1700000000\"/><entry name=\"{package}.changes\" md5=\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\" size=\"100\" mtime=\"1700000000\"/></directory>"
            )
        }
        let filed_spec = "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\nRelease: 0\n";
        let target_spec = "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n";
        let http_for = |source_spec: &str, target_spec: &str| {
            FakeHttpClient::new()
                .with(
                    &forward_guard_search_url(),
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://api.opensuse.org/search/request?match=action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D%20and%20%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://api.opensuse.org/search/request?match=%28state%2F%40name%3D%27new%27%20or%20state%2F%40name%3D%27review%27%29%20and%20action%2F%40type%3D%27submit%27%20and%20action%5Bsource%2F%40project%3D%27home%3Ascarabeus_iv%27%20and%20source%2F%40package%3D%27foo%27%20and%20target%2F%40project%3D%27devel%3Alanguages%3Apython%27%20and%20target%2F%40package%3D%27foo%27%5D",
                    "<collection matches=\"0\"></collection>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Factory/foo/_meta",
                    "<package name=\"foo\" project=\"openSUSE:Factory\"><title>foo</title><devel project=\"devel:languages:python\" package=\"foo\"/></package>",
                )
                .with(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo",
                    &directory_xml("home:scarabeus_iv", "foo"),
                )
                .with(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                    source_spec,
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
                    target_spec,
                )
                .with(
                    "https://api.opensuse.org/source/devel:languages:python/foo/foo.changes",
                    CHANGES_BASE,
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
                )
                .with(
                    "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                    "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
                )
                .with(
                    "https://api.opensuse.org/source/devel:languages:python/_meta",
                    "<project name=\"devel:languages:python\"><title>python</title></project>",
                )
                .with(
                    "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                    "<builddepinfo/>",
                )
                .with(
                    "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/aarch64/_builddepinfo?view=revpkgnames&package=foo",
                    "<builddepinfo/>",
                )
        };
        let entry = DowngradeOverride {
            package: "foo".to_string(),
            target_project: "devel:languages:python".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
            decided_by: "tom".to_string(),
            reason: "bad upstream release".to_string(),
        };
        let payload = SrPayload::new(
            "home:scarabeus_iv",
            "foo",
            "devel:languages:python",
            "foo",
            "Downgrade foo to 1.0",
            "- Downgrade to 1.0.",
            &[],
        )
        .unwrap();
        let clean_source = format!("{filed_spec}%changelog\n");
        let clean_target = format!("{target_spec}%changelog\n");
        // Bracket passes validation with a new warning, then
        // the create POST fails ambiguously: the target moves
        // between the quiet waiver recompute and the bracket
        // validator read (downgrade gone, a copyright holder
        // the source drops), so the bracket attempt files
        // unforced and the create answer is a server error.
        let moved_target = "# Copyright (c) 2016 Ioda-Net\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 1.0\nRelease: 0\n%changelog\n";
        let http = http_for(&clean_source, &clean_target)
            .with_sequence(
                "https://api.opensuse.org/source/devel:languages:python/foo/foo.spec",
                &[
                    clean_target.as_str(),
                    clean_target.as_str(),
                    clean_target.as_str(),
                    moved_target,
                ],
            )
            .with_post_status(
                "https://api.opensuse.org/request?cmd=create&addrevision=1",
                500,
                "boom",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway =
            GeectlObsGateway::new(&obs).with_downgrade_overrides(std::slice::from_ref(&entry));
        let refused = gateway
            .file_submit(&payload, &DryRun::new(false))
            .unwrap_err();
        assert_eq!(
            refused.validator_refusal_rule(),
            None,
            "a new warning beside an ambiguous create is no refusal: {refused:?}"
        );
        assert!(
            refused
                .error
                .to_string()
                .contains("copyright-holder-removed"),
            "{refused:?}"
        );
        assert!(
            refused.error.to_string().contains("must reconcile"),
            "{refused:?}"
        );
        assert_eq!(http.posted().len(), 1, "one create POST, never a repeat");
        // Forced attempt with a new unwaived finding: the
        // source moves between the bracket and forced reads
        // (an unresolved Source: the force demotes). A
        // returned id records with the revoke escalation; an
        // ambiguous create escalates as an unknown landing.
        let moved_source = format!("{filed_spec}Source0: foo-1.0.tar.gz\n%changelog\n");
        for (status, body) in [
            (
                200,
                "<request id=\"1400001\" creator=\"scarabeus_iv\"></request>",
            ),
            (500, "boom"),
        ] {
            let http = http_for(&clean_source, &clean_target)
                .with_sequence(
                    "https://api.opensuse.org/source/home:scarabeus_iv/foo/foo.spec",
                    &[
                        clean_source.as_str(),
                        clean_source.as_str(),
                        clean_source.as_str(),
                        clean_source.as_str(),
                        moved_source.as_str(),
                    ],
                )
                .with_post_status(
                    "https://api.opensuse.org/request?cmd=create&addrevision=1",
                    status,
                    body,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway =
                GeectlObsGateway::new(&obs).with_downgrade_overrides(std::slice::from_ref(&entry));
            let refused = gateway
                .file_submit(&payload, &DryRun::new(false))
                .unwrap_err();
            assert!(
                refused
                    .error
                    .to_string()
                    .contains("source-entry-unresolved"),
                "status {status}: {refused:?}"
            );
            assert!(
                refused.error.to_string().contains("revoke"),
                "status {status}: {refused:?}"
            );
            assert_eq!(refused.validator_refusal_rule(), None, "status {status}");
            if status == 200 {
                assert_eq!(refused.filed_id(), Some("1400001"), "{refused:?}");
                assert!(!refused.filed_unwaived_unknown_landing());
            } else {
                assert_eq!(refused.filed_id(), None, "{refused:?}");
                assert!(refused.filed_unwaived_unknown_landing(), "{refused:?}");
            }
            assert_eq!(http.posted().len(), 1, "status {status}: one create POST");
        }
    }

    /// The shared ambiguous-POST classification: every kind
    /// that can surface after the create may have landed is
    /// ambiguous, proven refusals are not. This is the one
    /// list both the gateway's forced-unwaived mapping and
    /// the submitter's intent retention read.
    #[test]
    fn ambiguous_filing_error_kind_pins_the_shared_list() {
        for kind in [
            ErrorKind::NetworkError,
            ErrorKind::Timeout,
            ErrorKind::ServerError,
            ErrorKind::Redirect,
            ErrorKind::InternalError,
            ErrorKind::TlsError,
            ErrorKind::ContentTooLarge,
            ErrorKind::UndecodableContent,
            ErrorKind::UnsupportedContentEncoding,
            ErrorKind::ResultLimitExceeded,
            ErrorKind::SearchTooBroad,
            ErrorKind::FiledUncheckedHead,
        ] {
            assert!(
                ambiguous_filing_error_kind(kind),
                "{kind:?} must be ambiguous"
            );
            assert!(ambiguous_filing_error(&GeectlError::new(
                kind,
                "post failed"
            )));
        }
        for kind in [
            ErrorKind::InvalidInput,
            ErrorKind::AuthFailed,
            ErrorKind::AlreadyExists,
            ErrorKind::FiledForeignDuplicate,
            ErrorKind::RateLimited,
            ErrorKind::NotFound,
            ErrorKind::ValidationFailed,
            ErrorKind::ConfigError,
            ErrorKind::MissingCredentials,
            ErrorKind::CredentialsNotForwarded,
            ErrorKind::UnsupportedFlagForBackend,
        ] {
            assert!(
                !ambiguous_filing_error_kind(kind),
                "{kind:?} must be a refusal"
            );
            assert!(!ambiguous_filing_error(&GeectlError::new(
                kind,
                "post refused"
            )));
        }
    }

    /// The forced-error mapping preserves the unwaived reason
    /// through a filed-foreign-duplicate landing, and only an
    /// actual validator refusal carries a refusal rule.
    #[test]
    fn forced_unwaived_error_preserves_reason_by_kind() {
        use geectl::validators::Finding;
        let unwaived = Finding::warning(
            "source-entry-unresolved",
            "Source0 resolves to no committed file".to_string(),
        );
        let forced = vec![unwaived.clone()];
        let unwaived_refs: Vec<&Finding> = forced.iter().collect();
        let foreign = forced_unwaived_error(
            GeectlError::new(
                ErrorKind::FiledForeignDuplicate,
                "filed submit request 1005: duplicates foreign open submit request 1003",
            ),
            &unwaived_refs,
            &forced,
            true,
        );
        assert_eq!(foreign.error.kind(), ErrorKind::FiledForeignDuplicate);
        let reason = foreign
            .unwaived_foreign_duplicate_reason()
            .expect("unwaived reason rides the foreign duplicate");
        assert!(reason.contains("source-entry-unresolved"), "{reason}");
        assert!(reason.contains("revoke"), "{reason}");
        assert!(foreign.error.to_string().contains("revoke"), "{foreign:?}");
        assert_eq!(foreign.validator_refusal_rule(), None);
        // A timed-out forced create is an unknown landing,
        // never a refusal.
        let timed_out = forced_unwaived_error(
            GeectlError::new(ErrorKind::Timeout, "create timed out"),
            &unwaived_refs,
            &forced,
            true,
        );
        assert!(timed_out.filed_unwaived_unknown_landing());
        assert_eq!(timed_out.validator_refusal_rule(), None);
        // An actual validator refusal keeps its rule, keyed
        // on the error finding.
        let error_finding = Finding::error(
            "source-entry-unresolved",
            "Source0 resolves to no committed file".to_string(),
        );
        let forced = vec![error_finding];
        let unwaived_refs: Vec<&Finding> = forced.iter().collect();
        let refused = forced_unwaived_error(
            GeectlError::new(ErrorKind::InvalidInput, "validator refused"),
            &unwaived_refs,
            &forced,
            true,
        );
        assert_eq!(
            refused.validator_refusal_rule(),
            Some("source-entry-unresolved")
        );
        // A non-refusal error carrying findings carries no
        // rule at all.
        assert_eq!(
            filing_refusal_rule_for(
                &GeectlError::new(ErrorKind::Timeout, "create timed out"),
                &forced
            ),
            None
        );
    }

    /// The waiver matcher names only the authorized
    /// downgrade's own findings: the same rules' other
    /// errors, and a downgrade finding for another EVR
    /// pair, never match.
    #[test]
    fn authorized_downgrade_finding_matches_only_the_authorized_pair() {
        use geectl::validators::Finding;
        let specs = vec![crate::downgrade_policy::DowngradeSpec {
            file: "foo.spec".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
        }];
        for (rule, message, expected) in [
            (
                "version-downgrade",
                "foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target \u{2014} a downgrade",
                true,
            ),
            (
                "version-downgrade",
                "foo.spec: filed EVR 0:1.0-0 is older than 0:2.0-0 in the target \u{2014} a downgrade",
                true,
            ),
            (
                "version-downgrade",
                "foo.spec: filed EVR 0.9-0 is older than 2.0-0 in the target \u{2014} a downgrade",
                false,
            ),
            (
                "version-downgrade",
                "foo.spec: cannot compare versions: the filed Version \"%{version}\" contains a macro, so no ordering exists",
                false,
            ),
            (
                "upstream-releases",
                "1.0 here is older than 2.0 in the target: a downgrade, or a checkout the target has moved past",
                true,
            ),
            (
                "upstream-releases",
                "1.0 here is older than 3.0 in the target: a downgrade, or a checkout the target has moved past",
                false,
            ),
            ("source-url-mechanism", "download failed", false),
        ] {
            let finding = Finding::error(rule, message.to_string());
            assert_eq!(
                authorized_downgrade_finding(&finding, &specs),
                expected,
                "{rule}: {message}"
            );
            assert_eq!(
                refusal_is_only_authorized_downgrade(std::slice::from_ref(&finding), &specs),
                expected,
                "{rule}: {message}"
            );
        }
        // No error at all is not a waivable refusal, and a
        // warning beside the authorized error does not
        // block the waiver.
        assert!(!refusal_is_only_authorized_downgrade(&[], &specs));
        assert!(refusal_is_only_authorized_downgrade(
            &[
                Finding::warning("copyright-holder-removed", "holder dropped".to_string()),
                Finding::error(
                    "version-downgrade",
                    "foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target \u{2014} a downgrade"
                        .to_string(),
                ),
            ],
            &specs
        ));
    }

    /// A forced attempt's new findings are unwaived unless
    /// they are the authorized downgrade's own or were
    /// already present in the unforced refusal: an
    /// unrelated error arising between refusal and retry
    /// is named, never silently demoted.
    #[test]
    fn unwaived_forced_findings_names_only_new_unrelated() {
        use geectl::validators::Finding;
        let specs = vec![crate::downgrade_policy::DowngradeSpec {
            file: "foo.spec".to_string(),
            filed_evr: "1.0-0".to_string(),
            target_evr: "2.0-0".to_string(),
        }];
        let downgrade = Finding::error(
            "version-downgrade",
            "foo.spec: filed EVR 1.0-0 is older than 2.0-0 in the target \u{2014} a downgrade"
                .to_string(),
        );
        let seen_warning =
            Finding::warning("copyright-holder-removed", "holder dropped".to_string());
        let first = vec![downgrade.clone(), seen_warning.clone()];
        // Force demotes severity; identity is rule+message.
        let mut demoted = downgrade.clone();
        demoted.severity = geectl::validators::Severity::Warning;
        let forced = vec![demoted, seen_warning];
        assert!(unwaived_forced_findings(&first, &forced, &specs).is_empty());
        let unrelated = Finding::warning(
            "source-entry-unresolved",
            "Source0 resolves to no committed file".to_string(),
        );
        let forced = vec![unrelated];
        let unwaived = unwaived_forced_findings(&first, &forced, &specs);
        assert_eq!(unwaived.len(), 1);
        assert_eq!(unwaived[0].rule, "source-entry-unresolved");
    }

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
            "# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n%changelog\n";
        const TARGET_SPEC: &str = "# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\n# Copyright (c) 2024 SUSE LLC\nName: foo\nVersion: 2.0\nRelease: 0\n%changelog\n";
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
        let obs = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "bob".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let geectl_dry = geectl::obs::DryRun::new(true);
        let filing = SrFiling::new(
            obs.as_obs(),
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
        let obs = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "bob".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        )
        .unwrap();
        let geectl_dry = geectl::obs::DryRun::new(true);
        let filing = SrFiling::new(
            obs.as_obs(),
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
            surface_filing_warnings(&filing.validator_findings(), &payload, &result),
            vec![
                "validator warning filing home:scarabeus_iv:foo -> devel:languages:python: warning: copyright-holder-removed: foo.spec: base copyright holder \"# Copyright (c) 2016 Ioda-Net S\u{00e0}rl \u{2026} Bruno Friedmann\" has no line in the new spec"
                    .to_string(),
            ]
        );
        let err: Result<Option<FiledRequest>, GeectlError> =
            Err(GeectlError::new(geectl::error::ErrorKind::NotFound, "gone"));
        assert_eq!(
            surface_filing_warnings(&filing.validator_findings(), &payload, &err),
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
        let obs = SshObsClient::with_credentials(
            &http,
            Credentials::Signature {
                username: "bob".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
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
            )
            // The delete-rdeps judge reads the target meta and
            // every repository cell on a judged arch: clear on
            // both.
            .with(
                "https://api.opensuse.org/source/home:scarabeus_iv/_meta",
                "<project name=\"home:scarabeus_iv\"><repository name=\"openSUSE_Tumbleweed\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/build/home:scarabeus_iv/openSUSE_Tumbleweed/aarch64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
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

    #[test]
    fn file_delete_request_refuses_dependent_and_unjudged_targets() {
        // A dependent on aarch64 alone refuses the package
        // delete; a whole-project delete names no package the
        // judge can clear and refuses unjudged.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/build/openSUSE:Factory/standard/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            )
            .with(
                "https://api.opensuse.org/build/openSUSE:Factory/standard/aarch64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo><package name=\"bar\"><pkgdep>foo</pkgdep></package></builddepinfo>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let dry = DryRun::new(true);
        let delete = DeletePayload::new(
            "openSUSE:Factory",
            geectl::obs::DeleteTarget::Package("foo".to_string()),
            "Delete foo",
        )
        .unwrap();
        let err = gateway
            .file_delete_request(&delete, &dry)
            .expect_err("a dependent must refuse the delete");
        assert!(err.to_string().contains("bar (standard/aarch64)"), "{err}");
        assert_eq!(err.kind(), ErrorKind::ValidationFailed);
        let repository = DeletePayload::new(
            "openSUSE:Factory",
            geectl::obs::DeleteTarget::Repository("standard".to_string()),
            "Delete the repository",
        )
        .unwrap();
        let err = gateway
            .file_delete_request(&repository, &dry)
            .expect_err("an unjudged repository delete must refuse");
        assert!(err.to_string().contains("unjudged"), "{err}");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        let whole = DeletePayload::new(
            "openSUSE:Factory",
            geectl::obs::DeleteTarget::WholeProject,
            "Delete the project",
        )
        .unwrap();
        let err = gateway
            .file_delete_request(&whole, &dry)
            .expect_err("an unjudged delete must refuse");
        assert!(err.to_string().contains("unjudged"), "{err}");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn file_delete_request_unknown_rdeps_refuses_without_filing() {
        // The aarch64 cell has no canned read: evidence is
        // unavailable, not a proven dependent. The gateway
        // refuses, names the unread cell, distinguishes the
        // unavailable evidence by kind, and files nothing.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/_meta",
                "<project name=\"openSUSE:Factory\"><repository name=\"standard\"><arch>x86_64</arch><arch>aarch64</arch></repository></project>",
            )
            .with(
                "https://api.opensuse.org/build/openSUSE:Factory/standard/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                "<builddepinfo/>",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let dry = DryRun::new(true);
        let delete = DeletePayload::new(
            "openSUSE:Factory",
            geectl::obs::DeleteTarget::Package("foo".to_string()),
            "Delete foo",
        )
        .unwrap();
        let err = gateway
            .file_delete_request(&delete, &dry)
            .expect_err("unread rdeps evidence must refuse the delete");
        assert_eq!(err.kind(), ErrorKind::ServerError);
        assert!(err.to_string().contains("standard/aarch64"), "{err}");
        assert!(
            !dry.plan().iter().any(|l| l.contains("file delete request")),
            "unknown evidence added a filing to the plan: {:?}",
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
                token: "test-token".into(),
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
                token: "test-token".into(),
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
                token: "test-token".into(),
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
            http.bearer_gets().iter().any(|i| i
                == "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/_maintainership.json"),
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
                token: "test-token".into(),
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
            http.bearer_gets()
                .iter()
                .any(|i| i
                    == "https://src.opensuse.org/api/v1/repos/devel:foo/foo/raw/workflow.config"),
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
                token: "test-token".into(),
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
                .iter()
                .any(|i| i == "https://src.opensuse.org/api/v1/repos/devel:foo/foo"),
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
    #[test]
    fn duplicated_binaries_adapter_reads_through_the_gateway() {
        use super::{GeectlObsGateway, ObsGateway};
        use crate::http::FakeHttpClient;
        // The adapter past candidate_cells: results and binary
        // listings over fake HTTP. A valid cell yields its
        // installable binaries complete; a source-only cell and
        // a malformed RPM name are incomplete evidence, never a
        // silently smaller candidate set. The published search
        // preserves package attribution and reports the
        // checked leaf's completeness verdict.
        let results = "<resultlist state=\"abc\"><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>";
        let read = |binaries: &str| {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                    results,
                )
                .with(
                    "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/x86_64/foo",
                    binaries,
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            gateway
                .candidate_binaries(
                    "home:alice:branches:foo",
                    "foo",
                    crate::scope::ValidationContext::Devel,
                    None,
                )
                .unwrap()
        };
        let valid = read(
            "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"_buildenv\" size=\"10\" mtime=\"1\"/></binarylist>",
        );
        assert!(valid.complete, "{valid:?}");
        assert_eq!(valid.binaries.len(), 1, "{valid:?}");
        assert_eq!(valid.binaries[0].name, "libfoo1");
        assert_eq!(valid.binaries[0].arch, "x86_64");
        let source_only = read(
            "<binarylist><binary filename=\"foo-1.0-1.src.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
        );
        assert!(!source_only.complete, "{source_only:?}");
        assert!(source_only.binaries.is_empty(), "{source_only:?}");
        let malformed = read(
            "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/><binary filename=\"foo-1.0.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
        );
        assert!(!malformed.complete, "{malformed:?}");
        assert_eq!(malformed.binaries.len(), 1, "{malformed:?}");

        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27libfoo1%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"2\"><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\" package=\"bar\"/><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"aarch64\" package=\"foo:bootstrap\"/></collection>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let (rows, complete) = gateway
            .published_binary_sources("openSUSE:Factory", "standard", "libfoo1")
            .unwrap();
        assert!(complete, "checked leaf proves the listing complete");
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].source.as_deref(), Some("bar"));
        assert_eq!(rows[1].source.as_deref(), Some("foo:bootstrap"));

        // An advertised match count past the parsed rows is a
        // truncated listing: rows still read, completeness
        // does not — absence of a foreign source row is
        // unproven on it.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/search/published/binary/id?match=%40name%3D%27libfoo1%27%20and%20%40project%3D%27openSUSE%3AFactory%27%20and%20%40repository%3D%27standard%27",
            "<collection matches=\"3\"><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"x86_64\" package=\"bar\"/><binary name=\"libfoo1\" project=\"openSUSE:Factory\" repository=\"standard\" arch=\"aarch64\" package=\"foo:bootstrap\"/></collection>",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let (rows, complete) = gateway
            .published_binary_sources("openSUSE:Factory", "standard", "libfoo1")
            .unwrap();
        assert!(!complete, "truncated listing proves no absence");
        assert_eq!(rows.len(), 2, "{rows:?}");
    }

    /// A succeeded cell whose binary listing cannot be read
    /// incompletes the candidate set beside the readable
    /// cells' rows — a duplicate proven on those still
    /// fails instead of the whole read collapsing to
    /// Unknown — while an auth failure propagates.
    #[test]
    fn candidate_binaries_unread_cell_keeps_readable_rows() {
        use super::{CheckOutcome, ErrorKind, GeectlObsGateway, ObsGateway};
        use crate::http::FakeHttpClient;
        let results = "<resultlist state=\"abc\"><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"aarch64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>";
        let read = |aarch64_status: u16| {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                    results,
                )
                .with(
                    "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/x86_64/foo",
                    "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"10\" mtime=\"1\"/></binarylist>",
                )
                .with_status(
                    "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/aarch64/foo",
                    aarch64_status,
                    "boom",
                );
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            gateway.candidate_binaries(
                "home:alice:branches:foo",
                "foo",
                crate::scope::ValidationContext::Devel,
                None,
            )
        };
        let partial = read(500).unwrap();
        assert!(!partial.complete, "{partial:?}");
        assert_eq!(partial.binaries.len(), 1, "{partial:?}");
        assert_eq!(partial.binaries[0].name, "libfoo1");
        // The readable rows still prove a foreign duplicate.
        let outcome = crate::duplicated_binaries::duplicated_binaries_outcome(
            &["foo".to_string()],
            Some(&partial),
            &crate::duplicated_binaries::RepoListing::Partial(vec![
                crate::duplicated_binaries::PublishedBinaryRow {
                    name: "libfoo1".to_string(),
                    arch: "x86_64".to_string(),
                    source: Some("bar".to_string()),
                },
            ]),
        );
        assert!(
            matches!(outcome, CheckOutcome::Fail { .. }),
            "proven foreign producer must fail on partial evidence: {outcome:?}"
        );
        let err = read(401).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        let _ = crate::error::take_auth_rejection();
    }

    /// The daemon rpmcrab leg's RPM download: every judged
    /// cell's listed RPMs (source RPMs included) download
    /// verified against their listed sizes and digested; an
    /// unread cell or a short download returns the set
    /// incomplete naming why, and an auth failure
    /// propagates.
    #[test]
    fn candidate_rpms_downloads_the_judged_cells_verified() {
        use super::{ErrorKind, GeectlObsGateway, ObsGateway};
        use crate::http::FakeHttpClient;
        let results = "<resultlist state=\"abc\"><result project=\"home:alice:branches:foo\" repository=\"openSUSE_Factory\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>";
        let build =
            "https://api.opensuse.org/build/home:alice:branches:foo/openSUSE_Factory/x86_64/foo";
        let listing = "<binarylist><binary filename=\"foo-1.0-1.x86_64.rpm\" size=\"9\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"9\" mtime=\"1\"/><binary filename=\"rpmlint.log\" size=\"3\" mtime=\"1\"/></binarylist>";
        let read = |http: FakeHttpClient| {
            let obs = crate::test_support::test_obs_client(&http);
            let gateway = GeectlObsGateway::new(&obs);
            let dir = crate::test_support::test_tempdir().expect("tempdir");
            let rpms = gateway.candidate_rpms(
                "home:alice:branches:foo",
                "foo",
                crate::scope::ValidationContext::Devel,
                None,
                dir.path(),
            );
            (dir, rpms)
        };
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                results,
            )
            .with(build, listing)
            .with(&format!("{build}/foo-1.0-1.x86_64.rpm"), "rpm-bytes")
            .with(&format!("{build}/foo-1.0-1.src.rpm"), "src-bytes");
        let (_dir, rpms) = read(http);
        let rpms = rpms.expect("complete download");
        assert!(rpms.complete, "{rpms:?}");
        assert_eq!(rpms.files.len(), 2, "{rpms:?}");
        assert_eq!(rpms.files[0].name, "foo-1.0-1.x86_64.rpm");
        assert_eq!(rpms.files[0].size, 9);
        assert_eq!(
            std::fs::read_to_string(&rpms.files[0].path).expect("staged rpm"),
            "rpm-bytes"
        );
        assert_eq!(rpms.files[1].name, "foo-1.0-1.src.rpm");
        // A short download against the listed size: the set
        // is incomplete, never judged partial.
        let http = FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                results,
            )
            .with(build, listing)
            .with(&format!("{build}/foo-1.0-1.x86_64.rpm"), "short")
            .with(&format!("{build}/foo-1.0-1.src.rpm"), "src-bytes");
        let (_dir, rpms) = read(http);
        let rpms = rpms.expect("incomplete set reads");
        assert!(!rpms.complete, "{rpms:?}");
        assert!(
            rpms.incomplete_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("listing reported 9")),
            "{rpms:?}"
        );
        // An unread listing incompletes; an auth failure
        // propagates.
        for (status, auth) in [(500, false), (401, true)] {
            let http = FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/build/home:alice:branches:foo/_result?package=foo&multibuild=1",
                    results,
                )
                .with_status(build, status, "boom");
            let (_dir, rpms) = read(http);
            if auth {
                assert_eq!(rpms.unwrap_err().kind(), ErrorKind::AuthFailed);
                let _ = crate::error::take_auth_rejection();
            } else {
                let rpms = rpms.expect("incomplete set reads");
                assert!(!rpms.complete, "{rpms:?}");
                assert!(rpms.files.is_empty(), "{rpms:?}");
            }
        }
    }

    /// The production installcheck adapter through fake
    /// HTTP: geectl's merged-repo read (candidate results,
    /// listing, fileinfo, RPM header download, target
    /// repodata) converted by the gateway must keep the
    /// source binding and completeness the judge keys on —
    /// a source producing only a differently named binary
    /// still binds, the clean snapshot passes, and a cell
    /// that lost completeness or judged scope reads
    /// Unknown, never Pass. The byte bodies (RPM header,
    /// zstd primary) ride a wrapper over the fake: the
    /// canned-body fake serves text only.
    #[test]
    fn merged_repo_cells_adapter_binds_source_and_passes_clean() {
        use super::{BTreeMap, CheckOutcome, ErrorKind, GeectlError, GeectlObsGateway, ObsGateway};
        use crate::http::FakeHttpClient;
        use sha2::Digest as _;

        struct ByteFake {
            inner: FakeHttpClient,
            bytes: BTreeMap<String, Vec<u8>>,
        }
        impl ByteFake {
            fn serve_file(
                &self,
                url: &str,
                path: &std::path::Path,
                max_bytes: u64,
                over_cap: ErrorKind,
            ) -> Result<u64, GeectlError> {
                // One write path for the uncapped, capped and
                // mirror downloads, like the real transport:
                // over the cap refuses before the file is
                // created (the caller names the kind: capped is
                // `ContentTooLarge`, mirror is `ServerError`),
                // and the file is created exclusively instead
                // of overwritten.
                let body = self.bytes.get(url).ok_or_else(|| {
                    GeectlError::new(ErrorKind::NotFound, format!("no canned bytes for {url}"))
                })?;
                if body.len() as u64 > max_bytes {
                    return Err(GeectlError::new(
                        over_cap,
                        format!("response body exceeds the {max_bytes}-byte cap"),
                    ));
                }
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(path)
                    .map_err(|e| {
                        // Existing destination is
                        // `AlreadyExists`, like the real
                        // transport and the shared fake path.
                        let kind = if e.kind() == std::io::ErrorKind::AlreadyExists {
                            ErrorKind::AlreadyExists
                        } else {
                            ErrorKind::InternalError
                        };
                        GeectlError::new(kind, format!("cannot create {}: {e}", path.display()))
                    })?;
                use std::io::Write;
                file.write_all(body).map_err(|e| {
                    GeectlError::new(
                        ErrorKind::InternalError,
                        format!("cannot write {}: {e}", path.display()),
                    )
                })?;
                Ok(body.len() as u64)
            }
        }
        impl geectl::http::HttpClient for ByteFake {
            fn get(&self, url: &str) -> Result<String, GeectlError> {
                self.inner.get(url)
            }
            fn get_with(
                &self,
                url: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.get_with(url, credentials)
            }
            fn get_bytes(
                &self,
                url: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<Vec<u8>, GeectlError> {
                match self.bytes.get(url) {
                    Some(body) => Ok(body.clone()),
                    None => self.inner.get_bytes(url, credentials),
                }
            }
            fn get_to_file(
                &self,
                url: &str,
                credentials: &geectl::auth::Credentials,
                path: &std::path::Path,
            ) -> Result<u64, GeectlError> {
                if self.bytes.contains_key(url) {
                    self.serve_file(url, path, u64::MAX, ErrorKind::ContentTooLarge)
                } else {
                    self.inner.get_to_file(url, credentials, path)
                }
            }
            fn get_to_file_capped(
                &self,
                url: &str,
                _credentials: &geectl::auth::Credentials,
                path: &std::path::Path,
                max_bytes: u64,
            ) -> Result<u64, GeectlError> {
                self.serve_file(url, path, max_bytes, ErrorKind::ContentTooLarge)
            }
            fn get_to_file_mirror(
                &self,
                url: &str,
                _credentials: &geectl::auth::Credentials,
                path: &std::path::Path,
                max_bytes: u64,
            ) -> Result<u64, GeectlError> {
                self.serve_file(url, path, max_bytes, ErrorKind::ServerError)
            }
            fn post(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.post(url, body, credentials)
            }
            fn post_json(&self, url: &str, body: &str) -> Result<String, GeectlError> {
                self.inner.post_json(url, body)
            }
            fn post_json_with(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.post_json_with(url, body, credentials)
            }
            fn put_json_with(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.put_json_with(url, body, credentials)
            }
            fn patch_json_with(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.patch_json_with(url, body, credentials)
            }
            fn post_text(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.post_text(url, body, credentials)
            }
            fn put(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.put(url, body, credentials)
            }
            fn put_file(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.put_file(url, body, credentials)
            }
            fn delete(
                &self,
                url: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.delete(url, credentials)
            }
            fn delete_json_with(
                &self,
                url: &str,
                body: &str,
                credentials: &geectl::auth::Credentials,
            ) -> Result<String, GeectlError> {
                self.inner.delete_json_with(url, body, credentials)
            }
        }

        // A minimal RPM: lead, empty signature header, main
        // header with identity, provides and file tags. The
        // candidate (1.0, two files) and the co-owning target
        // row (0.9, the one repodata file) share the shape:
        // geectl 0.5.6 fills co-owner file identity from the
        // target RPM header, so the target row's bytes ride
        // the fake too and its pkgid must verify.
        fn libfoo_rpm(version: &str, basenames: &[&str]) -> Vec<u8> {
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
            put_array(&mut store, &mut entries, 1117, basenames);
            put_array(&mut store, &mut entries, 1118, &["/usr/lib64/"]);
            // DIRINDEXES (int32), FILEMODES (int16), FILEFLAGS (int32).
            while !store.len().is_multiple_of(4) {
                store.push(0);
            }
            let count = basenames.len() as u32;
            let offset = store.len() as u32;
            for _ in basenames {
                store.extend_from_slice(&0i32.to_be_bytes());
            }
            entries.push((1116, 4, offset, count));
            let offset = store.len() as u32;
            for at in 0..basenames.len() {
                let mode: u16 = if at == 0 { 0o100644 } else { 0o040755 };
                store.extend_from_slice(&(mode as i16).to_be_bytes());
            }
            entries.push((1030, 3, offset, count));
            while !store.len().is_multiple_of(4) {
                store.push(0);
            }
            let offset = store.len() as u32;
            for _ in basenames {
                store.extend_from_slice(&0i32.to_be_bytes());
            }
            entries.push((1037, 4, offset, count));
            let blank = vec![""; basenames.len()];
            let root = vec!["root"; basenames.len()];
            let mut digests = vec![""; basenames.len()];
            digests[0] = "aaa111";
            put_array(&mut store, &mut entries, 1036, &blank);
            put_array(&mut store, &mut entries, 1039, &root);
            put_array(&mut store, &mut entries, 1040, &root);
            put_array(&mut store, &mut entries, 1035, &digests);
            let write_header =
                |out: &mut Vec<u8>, entries: &[(u32, u32, u32, u32)], store: &[u8]| {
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

        let target_rpm = libfoo_rpm("0.9", &["libfoo.so.1"]);
        let target_pkgid = sha2::Sha256::digest(&target_rpm)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let primary = format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                "<metadata xmlns=\"http://linux.duke.edu/metadata/common\" xmlns:rpm=\"http://linux.duke.edu/metadata/rpm\" packages=\"3\">",
                "<package type=\"rpm\"><name>libfoo1</name><arch>x86_64</arch>",
                "<version epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
                "<checksum type=\"sha256\" pkgid=\"YES\">{}</checksum>",
                "<location href=\"x86_64/libfoo1-0.9-1.x86_64.rpm\"/>",
                "<format><rpm:provides><rpm:entry name=\"libfoo1\" flags=\"EQ\" epoch=\"0\" ver=\"0.9\" rel=\"1\"/><rpm:entry name=\"libfoo.so.1()(64bit)\"/></rpm:provides>",
                "<file>/usr/lib64/libfoo.so.1</file></format></package>",
                "<package type=\"rpm\"><name>glibc</name><arch>x86_64</arch>",
                "<version epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
                "<checksum type=\"sha256\" pkgid=\"YES\">bbb</checksum>",
                "<location href=\"x86_64/glibc-2.40-1.x86_64.rpm\"/>",
                "<format><rpm:provides><rpm:entry name=\"glibc\" flags=\"EQ\" epoch=\"0\" ver=\"2.40\" rel=\"1\"/><rpm:entry name=\"libc.so.6()(64bit)\"/></rpm:provides></format></package>",
                "<package type=\"rpm\"><name>bar</name><arch>x86_64</arch>",
                "<version epoch=\"0\" ver=\"3.0\" rel=\"1\"/>",
                "<checksum type=\"sha256\" pkgid=\"YES\">ccc</checksum>",
                "<location href=\"x86_64/bar-3.0-1.x86_64.rpm\"/>",
                "<format><rpm:provides><rpm:entry name=\"bar\" flags=\"EQ\" epoch=\"0\" ver=\"3.0\" rel=\"1\"/></rpm:provides>",
                "<rpm:requires><rpm:entry name=\"libfoo.so.1()(64bit)\"/></rpm:requires></format></package>",
                "</metadata>"
            ),
            target_pkgid
        );
        let filelists = format!(
            concat!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
                "<filelists xmlns=\"http://linux.duke.edu/metadata/filelists\" packages=\"3\">",
                "<package pkgid=\"{}\" name=\"libfoo1\" arch=\"x86_64\"><version epoch=\"0\" ver=\"0.9\" rel=\"1\"/>",
                "<file>/usr/lib64/libfoo.so.1</file></package>",
                "<package pkgid=\"bbb\" name=\"glibc\" arch=\"x86_64\"><version epoch=\"0\" ver=\"2.40\" rel=\"1\"/>",
                "<file>/usr/lib64/libc.so.6</file></package>",
                "<package pkgid=\"ccc\" name=\"bar\" arch=\"x86_64\"><version epoch=\"0\" ver=\"3.0\" rel=\"1\"/>",
                "<file>/usr/bin/bar</file></package>",
                "</filelists>"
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
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><repomd xmlns=\"http://linux.duke.edu/metadata/repo\"><revision>1700000000</revision><data type=\"primary\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-primary.xml.zst\"/><size>{}</size></data><data type=\"filelists\"><checksum type=\"sha512\">{}</checksum><location href=\"repodata/abc-filelists.xml\"/><size>{}</size></data></repomd>",
            sha512(&primary_zst),
            primary_zst.len(),
            sha512(filelists.as_bytes()),
            filelists.len()
        );
        let base = "https://download.example.com/tumbleweed/repo/oss";
        let http = ByteFake {
            inner: FakeHttpClient::new()
                .with(
                    "https://api.opensuse.org/build/home:alice/_result?package=foo&multibuild=1&locallink=1",
                    "<resultlist state=\"abc\"><result project=\"home:alice\" repository=\"standard\" arch=\"x86_64\" code=\"published\" state=\"published\"><status package=\"foo\" code=\"succeeded\"/></result></resultlist>",
                )
                .with(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/foo",
                    "<binarylist><binary filename=\"libfoo1-1.0-1.x86_64.rpm\" size=\"1000\" mtime=\"1\"/><binary filename=\"foo-1.0-1.src.rpm\" size=\"100\" mtime=\"1\"/></binarylist>",
                )
                .with(
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/foo/libfoo1-1.0-1.x86_64.rpm?view=fileinfo&withfilelist=1",
                    "<fileinfo filename=\"libfoo1-1.0-1.x86_64.rpm\"><name>libfoo1</name><version>1.0</version><release>1</release><arch>x86_64</arch><provides>libfoo1 = 1.0-1</provides><provides>libfoo.so.1()(64bit)</provides><requires>libc.so.6()(64bit)</requires><filelist>/usr/lib64/libfoo.so.1</filelist><filelist>/usr/lib64/libfoo</filelist></fileinfo>",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Tumbleweed/_meta",
                    "<project name=\"openSUSE:Tumbleweed\"><repository name=\"standard\"><path project=\"openSUSE:Tumbleweed\" repository=\"dod\"/><arch>x86_64</arch></repository><repository name=\"dod\"><download arch=\"x86_64\" url=\"https://download.example.com/tumbleweed/repo/oss\" repotype=\"rpmmd\"/><arch>x86_64</arch></repository></project>",
                ),
            bytes: BTreeMap::from([
                (
                    "https://api.opensuse.org/build/home:alice/standard/x86_64/foo/libfoo1-1.0-1.x86_64.rpm"
                        .to_string(),
                    libfoo_rpm("1.0", &["libfoo.so.1", "libfoo"]),
                ),
                (
                    format!("{base}/x86_64/libfoo1-0.9-1.x86_64.rpm"),
                    target_rpm,
                ),
                (format!("{base}/repodata/repomd.xml"), repomd.into_bytes()),
                (format!("{base}/repodata/abc-primary.xml.zst"), primary_zst),
                (
                    format!("{base}/repodata/abc-filelists.xml"),
                    filelists.as_bytes().to_vec(),
                ),
            ]),
        };
        let obs = crate::test_support::test_obs_client(&http);
        let gateway = GeectlObsGateway::new(&obs);
        let cells = gateway
            .merged_repo_cells("home:alice", "foo", "openSUSE:Tumbleweed")
            .unwrap();
        assert_eq!(cells.len(), 1, "{cells:?}");
        let cell = &cells[0];
        // Source binding is the queried source, not a binary
        // name: foo produces only libfoo1 here.
        assert_eq!(cell.project, "openSUSE:Tumbleweed");
        assert_eq!(cell.source_package, "foo");
        assert_eq!(cell.repository, "standard");
        assert_eq!(cell.arch, "x86_64");
        assert!(cell.complete, "completeness carried whole: {cell:?}");
        assert!(cell.judged, "judged scope carried whole: {cell:?}");
        assert_eq!(cell.candidate.len(), 1, "{cell:?}");
        assert_eq!(cell.candidate[0].name, "libfoo1");
        assert_eq!(cell.candidate[0].evr, "1.0-1");
        let file = &cell.candidate[0].files[0];
        assert_eq!(file.path, "/usr/lib64/libfoo.so.1");
        assert!(!file.is_dir && !file.ghost, "{file:?}");
        assert_eq!(file.digest.as_deref(), Some("aaa111"));
        assert_eq!(file.mode.as_deref(), Some("100644"));
        assert_eq!(file.owner.as_deref(), Some("root"));
        assert_eq!(cell.target.len(), 3, "{cell:?}");
        // The co-owning target row carries the per-file
        // identity geectl read from its RPM header, not the
        // repodata-only row: same digest, mode and owner as
        // the candidate file it co-owns.
        let target = cell
            .target
            .iter()
            .find(|binary| binary.name == "libfoo1")
            .expect("target libfoo1 row");
        assert_eq!(target.files.len(), 1, "{target:?}");
        assert_eq!(target.files[0].path, "/usr/lib64/libfoo.so.1");
        assert_eq!(target.files[0].digest.as_deref(), Some("aaa111"));
        assert_eq!(target.files[0].mode.as_deref(), Some("100644"));
        assert_eq!(target.files[0].owner.as_deref(), Some("root"));
        let identity = cell.target_identity.as_ref().expect("identity carried");
        assert_eq!(identity.project, "openSUSE:Tumbleweed");
        assert_eq!(identity.repository, "standard");
        assert_eq!(identity.arch, "x86_64");
        assert_eq!(identity.sources.len(), 1, "{identity:?}");
        assert_eq!(
            identity.sources[0].url,
            "https://download.example.com/tumbleweed/repo/oss"
        );
        assert_eq!(
            identity.sources[0].repomd_revision.as_deref(),
            Some("1700000000")
        );
        assert_eq!(identity.sources[0].primary_checksum.algorithm, "sha512");
        assert_eq!(identity.sources[0].filelists_checksum.algorithm, "sha512");
        assert!(!identity.sources[0].primary_checksum.value.is_empty());
        assert!(crate::installcheck::snapshot_bound(
            &cells,
            "openSUSE:Tumbleweed",
            "foo"
        ));
        assert_eq!(
            crate::installcheck::installcheck_outcome(Some(&cells)),
            CheckOutcome::Pass
        );
        // Lost completeness or judged scope must fail: the
        // same converted cell, either flag dropped, reads
        // Unknown and unbound, never the clean Pass above.
        let mut incomplete = cells.clone();
        incomplete[0].complete = false;
        assert!(matches!(
            crate::installcheck::installcheck_outcome(Some(&incomplete)),
            CheckOutcome::Unknown { .. }
        ));
        let mut unjudged = cells.clone();
        unjudged[0].judged = false;
        assert!(!crate::installcheck::snapshot_bound(
            &unjudged,
            "openSUSE:Tumbleweed",
            "foo"
        ));
        assert!(matches!(
            crate::installcheck::installcheck_outcome(Some(&unjudged)),
            CheckOutcome::Unknown { .. }
        ));
    }

    #[test]
    fn candidate_cells_judge_only_the_build_legs_scope() {
        use super::{BuildResults, candidate_cells};
        use crate::scope::ValidationContext;
        fn cell(
            repo: &str,
            arch: &str,
            code: &str,
            pkg: &str,
            status: &str,
            dirty: bool,
        ) -> geectl::obs::BuildResult {
            geectl::obs::BuildResult {
                project: "home:u:branches:foo".to_string(),
                repository: repo.to_string(),
                arch: arch.to_string(),
                code: code.to_string(),
                state: code.to_string(),
                dirty,
                details: None,
                statuses: vec![geectl::obs::PackageBuildStatus {
                    package: pkg.to_string(),
                    code: status.to_string(),
                    details: None,
                }],
            }
        }
        let results = BuildResults {
            state: None,
            results: vec![
                // Judged devel cell, succeeded: read.
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                // Out-of-scope repository failed: neither read
                // nor incomplete.
                cell(
                    "openSUSE_Leap_15.6",
                    "x86_64",
                    "published",
                    "foo",
                    "failed",
                    false,
                ),
                // Judged flavor locked: incomplete, not read.
                cell(
                    "openSUSE_Factory",
                    "aarch64",
                    "published",
                    "foo:bootstrap",
                    "locked",
                    false,
                ),
            ],
        };
        let (cells, complete) = candidate_cells(
            &results,
            "home:u:branches:foo",
            "foo",
            ValidationContext::Devel,
            None,
        );
        assert_eq!(cells.len(), 1, "{cells:?}");
        assert!(!complete);
        // Without the locked flavor the same matrix is complete.
        let results = BuildResults {
            state: None,
            results: results.results[..2].to_vec(),
        };
        let (cells, complete) = candidate_cells(
            &results,
            "home:u:branches:foo",
            "foo",
            ValidationContext::Devel,
            None,
        );
        assert_eq!(cells.len(), 1);
        assert!(complete);
        // Maintenance judges the specified repository only: a
        // failed cell elsewhere does not incomplete the set, a
        // dirty succeeded cell in it does.
        let results = BuildResults {
            state: None,
            results: vec![
                cell(
                    "openSUSE_Leap_15.6_Update",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell("standard", "x86_64", "published", "foo", "failed", false),
            ],
        };
        let (cells, complete) = candidate_cells(
            &results,
            "home:u:branches:foo",
            "foo",
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_15.6_Update"),
        );
        assert_eq!(cells.len(), 1);
        assert!(complete);
        let results = BuildResults {
            state: None,
            results: vec![cell(
                "openSUSE_Leap_15.6_Update",
                "x86_64",
                "published",
                "foo",
                "succeeded",
                true,
            )],
        };
        let (cells, complete) = candidate_cells(
            &results,
            "home:u:branches:foo",
            "foo",
            ValidationContext::Maintenance,
            Some("openSUSE_Leap_15.6_Update"),
        );
        assert!(cells.is_empty());
        assert!(!complete);
        // Absent status, dirty excluded, and conflicting
        // duplicate statuses are incomplete evidence beside a
        // succeeded judged cell.
        for results in [
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "aarch64",
                    "published",
                    "other",
                    "succeeded",
                    false,
                ),
            ],
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "aarch64",
                    "published",
                    "foo",
                    "excluded",
                    true,
                ),
            ],
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "excluded",
                    false,
                ),
            ],
            // Unsettled-repository excluded is stale evidence.
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "aarch64",
                    "blocked",
                    "foo",
                    "excluded",
                    false,
                ),
            ],
            // Same status, differing dirty flag: conflicting
            // duplicate evidence, never first-wins.
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    true,
                ),
            ],
            // Same status and dirty flag, differing repository
            // code: conflicting duplicate evidence.
            vec![
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "published",
                    "foo",
                    "succeeded",
                    false,
                ),
                cell(
                    "openSUSE_Factory",
                    "x86_64",
                    "blocked",
                    "foo",
                    "succeeded",
                    false,
                ),
            ],
        ] {
            let results = BuildResults {
                state: None,
                results,
            };
            let (_cells, complete) = candidate_cells(
                &results,
                "home:u:branches:foo",
                "foo",
                ValidationContext::Devel,
                None,
            );
            assert!(!complete, "{results:?}");
        }
        // A skipped repository row (disabled, broken or
        // excluded repository state) beside a succeeded row
        // of the same repository/arch/package conflicts in
        // either order: the succeeded cell is not trusted
        // and the set is incomplete. Alone on another arch
        // it vanishes and the succeeded cell stands complete.
        for skipped_code in ["disabled", "broken", "excluded"] {
            for results in [
                vec![
                    cell(
                        "openSUSE_Factory",
                        "x86_64",
                        "published",
                        "foo",
                        "succeeded",
                        false,
                    ),
                    cell(
                        "openSUSE_Factory",
                        "x86_64",
                        skipped_code,
                        "foo",
                        "succeeded",
                        false,
                    ),
                ],
                vec![
                    cell(
                        "openSUSE_Factory",
                        "x86_64",
                        skipped_code,
                        "foo",
                        "excluded",
                        false,
                    ),
                    cell(
                        "openSUSE_Factory",
                        "x86_64",
                        "published",
                        "foo",
                        "succeeded",
                        false,
                    ),
                ],
            ] {
                let results = BuildResults {
                    state: None,
                    results,
                };
                let (cells, complete) = candidate_cells(
                    &results,
                    "home:u:branches:foo",
                    "foo",
                    ValidationContext::Devel,
                    None,
                );
                assert!(!complete, "{skipped_code}: {results:?}");
                assert!(cells.is_empty(), "{skipped_code}: {cells:?}");
            }
            let results = BuildResults {
                state: None,
                results: vec![
                    cell(
                        "openSUSE_Factory",
                        "x86_64",
                        "published",
                        "foo",
                        "succeeded",
                        false,
                    ),
                    cell(
                        "openSUSE_Factory",
                        "aarch64",
                        skipped_code,
                        "foo",
                        "excluded",
                        false,
                    ),
                ],
            };
            let (cells, complete) = candidate_cells(
                &results,
                "home:u:branches:foo",
                "foo",
                ValidationContext::Devel,
                None,
            );
            assert!(complete, "{skipped_code} alone vanishes: {results:?}");
            assert_eq!(cells.len(), 1);
        }
    }
}
