use super::*;

/// The forge operations the worker needs, as typed methods. The filing
/// methods take freshcrab's [`DryRun`]: in dry-run they record the
/// would-do plan (via geectl's own dry-run guard) and file nothing;
/// in live mode they file and return the filed submission. Maintenance
/// filing has two arms, named by the caller's target and filed
/// through geectl's unified maintenance submission: a Leap 16
/// Gitea pull request, and an SLE 12/15 OBS incident behind the
/// fail-closed proof chain (filing escalates while the SLE
/// maintenance target is unproven; see `docs/leap-and-cve.md`).
/// There is no fallback between the forges: a target shape that
/// names neither arm is refused, never filed through the other.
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
    pub(crate) outcome: FilingErrorOutcome,
}

#[derive(Debug, Clone)]
pub(crate) enum FilingErrorOutcome {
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
pub(crate) fn guarded_filing<T>(
    call: impl FnOnce() -> Result<T, FilingError>,
) -> Result<T, FilingError> {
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
    pub(crate) url: String,
    pub(crate) limit: usize,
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
    /// The expanded listing's files by name with their
    /// source md5s, `Some` only when an expanded read was
    /// binding-validated and the pin over it proved (the
    /// bracketed capture in `list_source_tree`): the tree
    /// the filing actually submits for a linked or serviced
    /// package, whose plain listing names `_link`/`_service`
    /// plus local overrides only. `None` when no expanded
    /// identity is proved — an unproven expansion, or a
    /// package that does not float, whose plain listing is
    /// already the whole tree — so a consumer judging the
    /// expanded names falls back to the plain listing and a
    /// linked plain listing beside `None` stays unjudged,
    /// never judged partial.
    pub expanded_files: Option<BTreeMap<String, String>>,
    /// True when the package is linked or serviced: its
    /// expanded identity floats with the link target or the
    /// service result, so only a binding naming the expanded
    /// digest itself freezes the reviewed expansion. A
    /// numeric revision or the unexpanded digest names the
    /// plain revision, whose expansion is recomputed
    /// whenever it is read.
    pub expansion_floats: bool,
}

/// One proven expanded identity: the expanded source md5
/// and, for a floating package, the binding-validated
/// expanded listing's entries.
type ExpandedIdentity = (String, Option<BTreeMap<String, String>>);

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
    /// incomplete naming why, and the leg reads UNJUDGED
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
    /// submission: per mapped cell
    /// ([`crate::installcheck::RepoCellMapping`]: the
    /// candidate repository/arch built in
    /// `candidate_project`, and the target project and
    /// repository it lands in — branch repository names
    /// differ from target names, so each cell states
    /// both), the candidate binaries and the target
    /// repository binaries they land among, with
    /// provides/requires/conflicts/obsoletes and owned
    /// files ([`crate::installcheck::RepoCell`]), read
    /// through geectl's mapped merged-repo leaf:
    /// candidate succeeded cells only, the target side
    /// the whole published repository, checksum-verified.
    /// A cell that cannot be fully read is an error,
    /// never a partial cell; no succeeded candidate cell
    /// is an empty list, which the judge reads Unknown.
    /// A failed read is an error; the caller fails
    /// closed the same way.
    fn merged_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
    ) -> Result<Vec<crate::installcheck::RepoCell>, GeectlError>;
    /// The candidate-only installcheck snapshot for one
    /// submission: per mapped cell, the candidate
    /// binaries and the target snapshot identity, read
    /// through geectl's mapped candidate-only leaf
    /// without reading target repodata. The returned
    /// cells carry an empty target: they judge only
    /// against a cached snapshot index naming that
    /// identity
    /// ([`crate::installcheck::installcheck_outcome_if_cached`]),
    /// and a cache miss falls back to `merged_repo_cells`,
    /// which reads the target whole. No succeeded candidate
    /// cell is an empty list; a failed read is an error.
    fn candidate_repo_cells(
        &self,
        candidate_project: &str,
        package: &str,
        mappings: &[crate::installcheck::RepoCellMapping],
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
    /// maintenance submission: an SLE OBS incident for a
    /// `MaintenanceTarget::Obs` target (built only from a proven
    /// maintenance target; see `docs/leap-and-cve.md`), a Gitea
    /// pull request for a `MaintenanceTarget::Gitea` target.
    /// Returns the filed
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
    /// for an SLE incident plan goes through here, never through
    /// geectl's `SshObsClient` directly; no Leap plan branches
    /// this way.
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
    /// they refuse UNJUDGED (`InvalidInput`) rather than file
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
    pub(crate) obs: &'a SshObsClient<'a>,
    pub(crate) display_client: std::sync::OnceLock<Option<geectl::http::UreqClient>>,
    pub(crate) gitea: Option<&'a GiteaClient<'a>>,
    /// One gateway view per scannable instance, keyed by instance
    /// alias: each view files and reads through that instance's
    /// own client. Empty on a gateway built for a single client,
    /// which routes every call through itself.
    pub(crate) by_instance: BTreeMap<String, GeectlObsGateway<'a>>,
    /// The alias an empty instance label resolves to: entries
    /// written before the queue carried an instance tag have no
    /// label and file through the default instance's client.
    /// None when the pipeline could not determine a filing
    /// instance; an unlabeled entry then files through the
    /// gateway's own (default) client, which is the default
    /// instance's client by construction.
    pub(crate) default_alias: Option<String>,
    /// Whether `default_alias` is literally configured in
    /// geectl's `[instances]` table, as opposed to the
    /// synthesized `default` for the effective URL. Carried
    /// into every root resolution of the default instance so
    /// credential selection never reads `..._DEFAULT`
    /// variables for a synthesized alias.
    pub(crate) default_alias_configured: bool,
    /// The instance this gateway resolves to, when it IS a
    /// per-instance view: the alias and default-ness
    /// [`from_instance_clients`] stamped at construction. None
    /// on the root gateway, which resolves labels through
    /// `by_instance` instead. A view answers
    /// [`resolve_instance`] from this field: it holds no alias
    /// map of its own, so without it the view could not say
    /// which instance it is.
    pub(crate) resolved: Option<ResolvedInstance>,
    /// The OBS API URL the gateway's own (default) client was
    /// built for, pinned by the pipeline at construction: the
    /// URL the filing client actually talks to. None when no
    /// URL was ever pinned; a resolution from such a gateway
    /// reports an empty URL rather than one it did not verify.
    pub(crate) obs_url: Option<String>,
    /// The operator's recorded intentional-downgrade
    /// decisions: a filing whose exact package, target, and
    /// EVR pair one names earns a waiver scoped to that
    /// downgrade's own validator findings (see
    /// `downgrade_waiver`), so the filing-time validator
    /// does not refuse what the gate already allowed on
    /// the recorded decision — and no other
    /// finding is waived with it. Empty waives nothing.
    pub(crate) downgrade_overrides: Vec<DowngradeOverride>,
}

/// The downgrade-waiver wiring over any gateway: read the
/// source specs at the payload's pinned revision (listing
/// and content) and the target specs current, then judge
/// the pure decision. `Some(specs)` names every authorized
/// version-lower spec, the exact findings the waiver may
/// cover; any read failure, or a pinned revision that does
/// not parse, waives nothing.
pub(crate) fn downgrade_waiver_for(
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
pub(crate) fn evr_version(evr: &str) -> &str {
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
pub(crate) fn authorized_downgrade_finding(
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
pub(crate) fn refusal_is_only_authorized_downgrade(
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
pub(crate) fn unwaived_forced_findings<'f>(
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
pub(crate) fn primary_unwaived<'f>(
    unwaived: &[&'f geectl::validators::Finding],
) -> &'f geectl::validators::Finding {
    unwaived
        .iter()
        .find(|finding| finding.severity == geectl::validators::Severity::Error)
        .unwrap_or(&unwaived[0])
}

pub(crate) fn unwaived_reason(unwaived: &[&geectl::validators::Finding]) -> String {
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
        | ErrorKind::PackageMetaChanged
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
pub(crate) fn ambiguous_filing_error(error: &GeectlError) -> bool {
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
pub(crate) fn is_validator_refusal(error: &GeectlError) -> bool {
    matches!(
        error.kind(),
        ErrorKind::InvalidInput | ErrorKind::ValidationFailed
    )
}

/// The refusal rule a failed filing carries: the first
/// error finding's rule, but only for an actual validator
/// refusal (see `is_validator_refusal`).
pub(crate) fn filing_refusal_rule_for(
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
pub(crate) fn forced_unwaived_error(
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
    pub(crate) fn downgrade_waiver(
        &self,
        payload: &SrPayload,
    ) -> Option<Vec<crate::downgrade_policy::DowngradeSpec>> {
        downgrade_waiver_for(self, &self.downgrade_overrides, payload, true)
    }

    /// The same waiver recomputed without announcing it:
    /// the bracket re-check inside one filing must not print
    /// the recorded-decision line a second time.
    pub(crate) fn downgrade_waiver_quiet(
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
    pub(crate) fn file_with_scoped_downgrade_waiver(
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
    pub(crate) fn default_resolved(&self, url: String) -> ResolvedInstance {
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
    pub(crate) fn root_url(&self) -> String {
        self.obs_url.clone().unwrap_or_default()
    }

    /// One directory listing through geectl: the current files
    /// (`rev` None) or the files at a revision. A file the listing
    /// carries no md5 for reads `"-"`, like the gate stamp's
    /// missing-file mark.
    pub(crate) fn list_source_files(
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

    pub(crate) fn list_source_tree(
        &self,
        project: &str,
        package: &str,
        rev: Option<&RevisionSpec>,
    ) -> Result<SourceTree, GeectlError> {
        let mut listing = self.obs.list_files(project, package, rev, false)?;
        let expansion_floats = listing_expansion_floats(&listing);
        let mut identity = self.expanded_identity(project, package, &listing)?;
        if expansion_floats && identity.is_some() {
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
                self.expanded_identity(project, package, &reread)?
            } else {
                None
            };
            identity = match (identity, again) {
                (Some((first, first_files)), Some((second, second_files)))
                    if first.eq_ignore_ascii_case(&second) =>
                {
                    // The expanded entries ride the pin only
                    // when both bracket reads name the same
                    // expanded tree: entries that move under
                    // one identity are no proven listing,
                    // whatever the pin says.
                    let expanded_files = if first_files == second_files {
                        first_files
                    } else {
                        None
                    };
                    Some((first, expanded_files))
                }
                _ => None,
            };
            listing = reread;
        }
        let (srcmd5, expanded_files) = match identity {
            Some((srcmd5, expanded_files)) => (Some(srcmd5), expanded_files),
            None => (None, None),
        };
        Ok(SourceTree {
            srcmd5,
            expanded_files,
            expansion_floats,
            files: listing
                .entries
                .into_iter()
                .map(|file| (file.name, file.md5.unwrap_or_else(|| "-".to_string())))
                .collect(),
        })
    }

    /// The expanded identity of a plain listing — its
    /// expanded source md5 and, for a floating package, the
    /// binding-validated expanded listing's entries — or
    /// `None` when it cannot be proved. A package that does
    /// not float carries no expanded entries: its plain
    /// listing is the whole tree. The plain listing's `srcmd5`
    /// is the unexpanded revision: for a package with no link
    /// and no service that is also the expanded identity. A
    /// linked or serviced package reads its expanded identity
    /// from the expanded listing pinned at the unexpanded
    /// revision, so the expansion judged is that revision's —
    /// a link target move or service rerun since the gate
    /// stamped moves the expanded md5 even though the plain
    /// listing (and the gate tree key over it) stands still.
    /// A broken link or an unsettled service proves nothing.
    pub(crate) fn expanded_identity(
        &self,
        project: &str,
        package: &str,
        listing: &geectl::obs::DirectoryListing,
    ) -> Result<Option<ExpandedIdentity>, GeectlError> {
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
            return Ok(Some((plain.to_string(), None)));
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
        let Some(expanded_srcmd5) = expanded
            .srcmd5
            .as_deref()
            .filter(|srcmd5| is_srcmd5_digest(srcmd5))
        else {
            return Ok(None);
        };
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
        if expanded_identities
            .into_iter()
            .flatten()
            .any(|xsrcmd5| !expanded_srcmd5.eq_ignore_ascii_case(xsrcmd5))
        {
            return Ok(None);
        }
        let expanded_files = expanded
            .entries
            .iter()
            .map(|file| {
                (
                    file.name.clone(),
                    file.md5.clone().unwrap_or_else(|| "-".to_string()),
                )
            })
            .collect();
        Ok(Some((expanded_srcmd5.to_string(), Some(expanded_files))))
    }
}
