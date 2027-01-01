//! Instance enumeration: the OBS and Gitea instances a run
//! scans, resolved from the geectl config with their
//! credentials and unscannable reasons, freshcrab's own-filing
//! identities, and the `PullRequestSource` trait the per-arm
//! clients implement. The parent module owns the stages that
//! run over the enumerated arms; tests stay in the parent.

use crate::ident::identity_equal;
use crate::queue::QueueEntry;
use crate::sources::ForgeKind;
use geectl::auth::{Credentials, EnvGiteaAuth, EnvObsAuth, ResolvedCredential, same_api_url};
use geectl::config as geectl_config;
use geectl::error::{ErrorKind, GeectlError};
use geectl::gitea::GiteaUser;
use geectl::maintainership::Maintainership;
use geectl::obs::{BuildResults, DirectoryListing, ExpandedLink, NamedRole, OBS_API_BASE, Request};
use geectl::pull_request::{
    PullRequest, PullRequestActionDiff, PullRequestRef, PullRequestSearch, PullRequestSummary,
    ReviewComment, ReviewOpinion,
};
use std::collections::HashMap;

/// One of freshcrab's own filings, from a queue entry's `sr_id`,
/// keyed by the instance it was filed to. An OBS id is never an
/// identity on its own — the same number on another OBS instance
/// is another request entirely — and a Gitea number is never an
/// identity without its repo, so discovery only treats a request
/// as freshcrab's own when its identity AND its instance match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnFiling {
    /// An OBS submit request: the filing instance URL and the id.
    Obs { filing_url: String, id: u64 },
    /// A Gitea pull request: the instance URL and the repo/number.
    Gitea {
        instance_url: String,
        owner: String,
        repo: String,
        number: u64,
    },
}

impl OwnFiling {
    /// Whether this own filing is `reference` on the instance at
    /// `instance_url`: the OBS arm compares id and instance, the
    /// Gitea arm compares owner/repo/number and instance.
    pub fn matches(&self, reference: &PullRequestRef, instance_url: &str) -> bool {
        match self {
            OwnFiling::Obs { filing_url, id } => match reference {
                PullRequestRef::Obs(ref_id) => {
                    *id == *ref_id && same_api_url(filing_url, instance_url).unwrap_or(false)
                }
                PullRequestRef::Gitea { .. } => false,
            },
            OwnFiling::Gitea {
                instance_url: filing_instance_url,
                owner,
                repo,
                number,
            } => match reference {
                PullRequestRef::Gitea {
                    owner: ref_owner,
                    repo: ref_repo,
                    number: ref_number,
                } => {
                    // Gitea owner/repo identity folds case, the
                    // same fold discovery keys `seen` on: a
                    // filing stored under one case is the same
                    // pull request the server lists under
                    // another.
                    identity_equal(ForgeKind::Gitea, owner, ref_owner)
                        && identity_equal(ForgeKind::Gitea, repo, ref_repo)
                        && number == ref_number
                        && same_api_url(filing_instance_url, instance_url).unwrap_or(false)
                }
                PullRequestRef::Obs(_) => false,
            },
        }
    }
}

/// The filings freshcrab filed, from the update queue entries
/// (their `sr_id`), each keyed by the instance it was filed to.
/// `filing_url` is the effective OBS URL (the pipeline files to
/// one OBS); `instance_urls` maps every configured instance alias
/// to its OBS URL (see `effective_obs_url_and_instances`);
/// `gitea_url` is the maintenance Gitea instance URL ("" when no
/// Gitea client is configured — the Gitea arm then stays
/// unavailable, and an own Gitea filing keyed to "" matches
/// nothing, as an own OBS filing keyed to an unknown URL would).
/// A numeric SR (bare or `obs:<id>`) is keyed to the entry's own
/// instance URL when tagged, to `filing_url` when unlabeled; a
/// tagged entry whose instance has no known URL emits no OBS
/// filing at all — keying it to another instance would bind its
/// cooldown and dedup there. The Gitea arm keys every filing to
/// the single Gitea instance, as before, whatever the entry's OBS
/// instance: a Gitea filing never drops on an unknown OBS alias.
/// An `sr_id` is parsed as
/// a bare OBS number (the form the worker stores, and the form
/// the base stored), or as geectl's backend-neutral handle
/// (`obs:<id>`, `gitea:<owner>/<repo>#<n>`, parsed by geectl's
/// own `PullRequestRef` parser); anything else is ignored.
pub fn own_filings(
    entries: &[QueueEntry],
    filing_url: &str,
    instance_urls: &HashMap<String, String>,
    gitea_url: &str,
) -> Vec<OwnFiling> {
    // The OBS URL a numeric filing on an entry was filed to,
    // resolved lazily and only for OBS filings: a Gitea filing
    // keys to the single Gitea instance whatever the entry's OBS
    // instance, so it never drops on an unknown OBS alias.
    let obs_filing_url = |entry: &QueueEntry| -> Option<String> {
        if entry.instance.is_empty() {
            Some(filing_url.to_string())
        } else {
            instance_urls.get(&entry.instance).cloned()
        }
    };
    entries
        .iter()
        .filter_map(|e| e.sr_id.as_deref().map(|sr_id| (e, sr_id)))
        .filter_map(|(entry, s)| {
            if let Ok(id) = s.parse::<u64>() {
                Some(OwnFiling::Obs {
                    filing_url: obs_filing_url(entry)?,
                    id,
                })
            } else {
                match s.parse::<PullRequestRef>() {
                    Ok(PullRequestRef::Obs(id)) => Some(OwnFiling::Obs {
                        filing_url: obs_filing_url(entry)?,
                        id,
                    }),
                    Ok(PullRequestRef::Gitea {
                        owner,
                        repo,
                        number,
                    }) => Some(OwnFiling::Gitea {
                        instance_url: gitea_url.to_string(),
                        owner,
                        repo,
                        number,
                    }),
                    Err(_) => None,
                }
            }
        })
        .collect()
}

/// The filing URL plus the instance-URL map, from one config
/// load: the map holds every configured `[instances]` alias with
/// its URL, and `default` maps to the filing URL when no
/// configured alias claims it — mirroring
/// `enumerate_instances_with`, where configured aliases come
/// first so a named alias wins the dedup. One load for both, so
/// the URL and the map can never disagree across two reads (the
/// pipeline enumerates instances once per run for the same
/// reason). Used to key freshcrab's own filings by the instance
/// they were filed to (see `own_filings`).
pub fn effective_obs_url_and_instances() -> Result<(String, HashMap<String, String>), GeectlError> {
    let file_config = geectl_config::load_config()?;
    let effective = geectl_config::effective_config(&file_config)?;
    let filing_url = effective
        .config
        .obs_url
        .as_deref()
        .unwrap_or(OBS_API_BASE)
        .to_string();
    let mut instances: HashMap<String, String> = HashMap::new();
    for (alias, url) in &file_config.instances {
        instances.insert(alias.clone(), url.clone());
    }
    instances
        .entry("default".to_string())
        .or_insert_with(|| filing_url.clone());
    Ok((filing_url, instances))
}

/// One scannable instance: a geectl config instance (alias + URL)
/// with the credentials that resolved for it, per backend. An
/// instance is scannable on a backend when credentials resolve for
/// it there; the backends are independent — one instance can be an
/// OBS instance, a Gitea instance, or (when both credential sets
/// resolve) both, and each arm fails closed on its own when it hits
/// the wrong service. A backend whose credential set is
/// misconfigured carries its error here so the skipped arm is
/// named in the report, never silently dropped.
#[derive(Debug, Clone)]
pub struct Instance {
    /// The geectl config alias, or `default` for the effective
    /// `obs_url` / `gitea_url`.
    pub alias: String,
    /// True when the alias is literally configured in geectl's
    /// `[instances]` table, as opposed to the synthesized `default`
    /// for the effective `obs_url` / `gitea_url`. A configured alias
    /// spelled `default` reads its `..._DEFAULT` variables in
    /// geectl, so the credential reference names them; a
    /// synthesized default never does.
    pub alias_configured: bool,
    /// The API base (OBS) or host (Gitea).
    pub url: String,
    pub obs_credentials: Option<Credentials>,
    pub gitea_credentials: Option<Credentials>,
    /// The descriptor of `obs_credentials`, from the same
    /// resolution: effective scope, winning form, and source
    /// variables, no secret. `Some` exactly when
    /// `obs_credentials` is.
    pub obs_descriptor: Option<ResolvedCredential>,
    /// The descriptor of `gitea_credentials`, likewise.
    pub gitea_descriptor: Option<ResolvedCredential>,
    /// The Gitea credentials that may be presented to the
    /// Factory devel-packages index on src.opensuse.org, when
    /// enumeration can prove the token belongs there: the
    /// dual-host account (this instance is the production OBS
    /// host and the configured Gitea default is
    /// src.opensuse.org, so the alias token pairs with that
    /// host). None otherwise — a token resolved for another
    /// Gitea host is never forwarded to the index, and the
    /// index read then resolves strictly at consult time in
    /// geectl. Decided once at enumeration, where the
    /// configured Gitea default is known; client construction
    /// only injects what is recorded here.
    pub devel_gitea_credentials: Option<Credentials>,
    /// A real credential misconfiguration for the OBS arm (a
    /// half-configured pair, both credential types set, an
    /// unreadable file). None when the arm has no credentials, or
    /// when the resolver refused only because the default
    /// instance's credentials are never forwarded here.
    pub obs_error: Option<String>,
    /// The same, for the Gitea arm.
    pub gitea_error: Option<String>,
}

/// One instance that could not be scanned, with the identity
/// a consumer ties it to a configured leg by: the alias, the
/// URL, and — for a synthesized default — the forge it is the
/// default for. A configured alias carries no forge: it is
/// unscannable on both arms. Identity travels as fields, never
/// parsed back out of the reason text: the two synthesized
/// defaults share the alias `default`, and a configured alias
/// (`prod` at `https://api.example`) is not the host label a
/// leg names (`obs:api.example`), so alias-only or reason-text
/// matching both misses one shape and cross-explains another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnscannableInstance {
    pub alias: String,
    pub url: String,
    pub forge: Option<ForgeKind>,
    pub reason: String,
}

impl UnscannableInstance {
    pub fn new(
        alias: impl Into<String>,
        url: impl Into<String>,
        forge: Option<ForgeKind>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            alias: alias.into(),
            url: url.into(),
            forge,
            reason: reason.into(),
        }
    }

    /// True for a synthesized OBS/Gitea default rather than
    /// a configured alias: only the synthesized defaults
    /// carry a forge. A surface that banners unwatched
    /// configured instances skips these, so a single-forge
    /// install never banners the forge nobody configured.
    pub fn is_synthesized_default(&self) -> bool {
        self.forge.is_some()
    }
}

/// The outcome of enumerating instances: the scannable ones plus
/// the ones that could not be scanned, each with its reason. An
/// unscannable instance is skipped, never silently dropped: it is
/// named in the discovery report.
#[derive(Debug, Default, Clone)]
pub struct InstanceScan {
    pub instances: Vec<Instance>,
    /// Each instance with no usable credentials on either
    /// backend, or a misconfigured credential set, with its
    /// identity (see `UnscannableInstance`). The synthesized
    /// OBS and Gitea defaults share the alias `default`, so
    /// their reasons are qualified by forge and URL (`OBS
    /// default (<url>): ...` / `Gitea default (<url>): ...`):
    /// a warning or status line naming the reason says which
    /// forge is unscannable. The alias itself stays `default`
    /// — records and lookups key on it. A configured alias is
    /// already unambiguous and its reason stays unqualified.
    pub unscannable: Vec<UnscannableInstance>,
}

/// The labels one instance answers to for `forge`: the URL
/// host, the geectl alias, and the forge name for the default
/// instance. One derivation: the daemon's client registry and
/// the watch-health leg check both read it, so a configured
/// leg the registry registers inert is the same leg health
/// names.
pub fn client_labels(instance: &Instance, forge: &str) -> Vec<String> {
    let labels = vec![
        crate::url::url_host(&instance.url).to_string(),
        instance.alias.clone(),
    ];
    let mut labels = if instance.alias == "default" {
        labels.into_iter().chain([forge.to_string()]).collect()
    } else {
        labels
    };
    let mut seen = std::collections::HashSet::new();
    labels.retain(|label| seen.insert(label.clone()));
    labels
}

/// One built arm client: the OBS or Gitea client the daemon
/// polls with.
pub enum ArmClient<'a> {
    Obs(crate::credential_policy::SshObsClient<'a>),
    Gitea(geectl::gitea::GiteaClient<'a>),
}

/// Why one arm's client did not build, as a typed outcome:
/// callers distinguish missing credentials, an unavailable
/// health-check HTTP client, and a construction refusal by
/// variant, never by matching the message text — a wording
/// change cannot change watch health or arm handling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArmBuildError {
    /// The instance carries no credentials for the arm.
    MissingCredentials,
    /// The throwaway HTTP client a health check builds over
    /// could not construct; it judges nothing about the leg,
    /// because the daemon polls with its own client.
    HttpUnavailable(String),
    /// Credentials were present but client construction
    /// refused (base URL, credential form, devel attach).
    Construction(String),
    /// The forge has no geectl arm client.
    UnsupportedForge(ForgeKind),
}

impl std::fmt::Display for ArmBuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ArmBuildError::MissingCredentials => write!(f, "no credentials"),
            ArmBuildError::HttpUnavailable(error) => {
                write!(f, "health-check HTTP client unavailable: {error}")
            }
            ArmBuildError::Construction(error) => write!(f, "{error}"),
            ArmBuildError::UnsupportedForge(forge) => {
                write!(f, "not a geectl forge: {}", forge.as_str())
            }
        }
    }
}

impl std::error::Error for ArmBuildError {}

/// Build one arm's client exactly as the daemon polls with
/// it: credentials, base-URL and credential-form validation,
/// and the devel Gitea credential attach on the OBS arm.
/// One builder for every instance-arm construction — the
/// daemon poll, discovery and signal refresh, the canary and
/// status client sets, follow-up writes, and the watch-health
/// check all read it, so a construction step added here
/// cannot drift between polling and health. Construction
/// presents nothing.
pub fn build_arm_client<'a>(
    instance: &Instance,
    forge: ForgeKind,
    http: &'a dyn geectl::http::HttpClient,
) -> Result<ArmClient<'a>, ArmBuildError> {
    match forge {
        ForgeKind::Obs => {
            let Some(creds) = &instance.obs_credentials else {
                return Err(ArmBuildError::MissingCredentials);
            };
            crate::credential_policy::SshObsClient::with_base_and_credentials(
                http,
                &instance.url,
                creds.clone(),
            )
            .and_then(|obs| {
                crate::obs_gateway::with_devel_gitea_credentials(
                    obs,
                    instance.devel_gitea_credentials.as_ref(),
                )
            })
            .map(ArmClient::Obs)
            .map_err(|error| ArmBuildError::Construction(error.to_string()))
        }
        ForgeKind::Gitea => {
            let Some(creds) = &instance.gitea_credentials else {
                return Err(ArmBuildError::MissingCredentials);
            };
            geectl::gitea::GiteaClient::with_base(http, &instance.url, creds.clone())
                .map(ArmClient::Gitea)
                .map_err(|error| ArmBuildError::Construction(error.to_string()))
        }
        other => Err(ArmBuildError::UnsupportedForge(other)),
    }
}

/// Whether one arm of `instance` builds, for watch health:
/// the shared builder over a throwaway HTTP client, dropped
/// unpresented. A health-check HTTP client that itself
/// cannot construct proves nothing about the leg — the
/// daemon polls with its own — so that failure is the typed
/// `HttpUnavailable` outcome and health treats the leg as
/// unjudged.
pub fn arm_buildable(instance: &Instance, forge: ForgeKind) -> Result<(), ArmBuildError> {
    let http = geectl::http::UreqClient::new(geectl::http::Timeout::default())
        .map_err(|error| ArmBuildError::HttpUnavailable(error.to_string()))?;
    build_arm_client(instance, forge, &http).map(|_| ())
}

/// Enumerate the configured instances from the geectl config file
/// (`[instances]` plus the effective `obs_url` / `gitea_url`).
/// A missing config file is an empty config: only the two defaults.
pub fn enumerate_instances() -> Result<InstanceScan, GeectlError> {
    let file_config = geectl_config::load_config()?;
    let effective = geectl_config::effective_config(&file_config)?;
    let obs_default = effective.config.obs_url.as_deref().unwrap_or(OBS_API_BASE);
    let gitea_default = effective
        .config
        .gitea_url
        .as_deref()
        .unwrap_or(geectl_config::DEFAULT_GITEA_URL);
    Ok(enumerate_instances_with(
        &file_config,
        obs_default,
        gitea_default,
        &|url| {
            EnvObsAuth::credentials_and_descriptor_for_url_optional(
                url,
                obs_default,
                &file_config.instances,
            )
        },
        // `EnvGiteaAuth` has no paired optional form: the
        // strict paired resolution, with `MissingCredentials`
        // (nothing configured) read as absent and every other
        // refusal — never-forwarded, half-configured — kept.
        &|url| match EnvGiteaAuth::credentials_and_descriptor_for_url(
            url,
            gitea_default,
            &file_config.instances,
        ) {
            Ok(pair) => Ok(Some(pair)),
            Err(e) if e.kind() == ErrorKind::MissingCredentials => Ok(None),
            Err(e) => Err(e),
        },
    ))
}

/// True when a credential error is a real misconfiguration worth
/// surfacing. Geectl refuses to forward the default instance's
/// credentials to another URL (`CredentialsNotForwarded`) — that
/// is expected safety behaviour for the other backend on every
/// URL, not a misconfiguration, so it stays silent. Any other
/// credential error (a half-configured pair, both credential
/// types set, an unreadable token file) names something to fix.
fn is_credential_misconfiguration(err: &GeectlError) -> bool {
    err.kind() != ErrorKind::CredentialsNotForwarded
}

/// One backend's paired credential resolution for a URL:
/// credentials with their descriptor, `None` when nothing is
/// configured for it.
pub type PairedResolver<'a> =
    &'a dyn Fn(&str) -> Result<Option<(Credentials, ResolvedCredential)>, GeectlError>;

/// Qualify an unscannable reason for a synthesized default
/// instance: `OBS default (<url>): <reason>` or `Gitea default
/// (<url>): <reason>`. The two synthesized defaults share the
/// alias `default`, so the reason is the part of a warning or
/// status line that can say which forge is unscannable; the
/// alias stays `default` because records and lookups key on it.
/// A configured instance (`synthesized_forge` is `None`) keeps
/// its reason unqualified: its alias already names it.
fn qualify_unscannable_reason(
    synthesized_forge: Option<ForgeKind>,
    url: &str,
    reason: String,
) -> String {
    match synthesized_forge {
        Some(ForgeKind::Obs) => format!("OBS default ({url}): {reason}"),
        Some(ForgeKind::Gitea) => format!("Gitea default ({url}): {reason}"),
        _ => reason,
    }
}

/// Enumerate instances with injectable credential resolvers, so
/// tests control the environment without touching process env vars.
/// `resolve_obs` / `resolve_gitea` resolve a credential and its
/// descriptor for a URL the way
/// `EnvObsAuth::credentials_and_descriptor_for_url_optional` /
/// `EnvGiteaAuth::credentials_and_descriptor_for_url`
/// do: `Ok(None)` when nothing is configured, `Ok(Some(..))`
/// with the credential and its descriptor when the instance is
/// scannable on that backend, `Err` when the credential set is
/// misconfigured.
pub fn enumerate_instances_with(
    file_config: &geectl_config::Config,
    obs_default: &str,
    gitea_default: &str,
    resolve_obs: PairedResolver<'_>,
    resolve_gitea: PairedResolver<'_>,
) -> InstanceScan {
    // Candidates: every named alias, then the two effective
    // defaults. Aliases come first so a named alias wins the
    // dedup when its URL is also a default. The flag is whether
    // the alias is literally configured in `[instances]`: a
    // configured `default` reads its `..._DEFAULT` variables in
    // geectl, while the synthesized defaults never do. The forge
    // names which default a synthesized candidate is, so an
    // unscannable reason can be qualified by it and the entry
    // carries the forge identity;
    // a configured candidate carries none.
    let mut candidates: Vec<(String, String, bool, Option<ForgeKind>)> = file_config
        .instances
        .iter()
        .map(|(alias, url)| (alias.clone(), url.clone(), true, None))
        .collect();
    candidates.push((
        "default".to_string(),
        obs_default.to_string(),
        false,
        Some(ForgeKind::Obs),
    ));
    candidates.push((
        "default".to_string(),
        gitea_default.to_string(),
        false,
        Some(ForgeKind::Gitea),
    ));
    // Dedup by URL: one URL is one instance, whatever alias names
    // it. A URL that cannot be compared is kept as its own entry;
    // the client construction fails closed on it later.
    let mut unique: Vec<(String, String, bool, Option<ForgeKind>)> = Vec::new();
    for (alias, url, alias_configured, synthesized_forge) in candidates {
        let duplicate = unique
            .iter()
            .any(|(_, kept, _, _)| same_api_url(&url, kept).unwrap_or(false));
        if !duplicate {
            unique.push((alias, url, alias_configured, synthesized_forge));
        }
    }
    let mut scan = InstanceScan::default();
    for (alias, url, alias_configured, synthesized_forge) in unique {
        // An alias containing "::" is unusable: the submission
        // baseline keys join instance and reference with "::", so
        // such an alias would misparse in `baseline_instance` /
        // `baseline_display` and attribute entries to the wrong
        // instance. The instance is unscannable, never silently
        // miskeyed.
        if alias.contains("::") {
            scan.unscannable.push(UnscannableInstance::new(
                alias,
                url.clone(),
                synthesized_forge,
                qualify_unscannable_reason(
                    synthesized_forge,
                    &url,
                    "instance alias contains '::', which the submission-baseline key separator reserves"
                        .to_string(),
                ),
            ));
            continue;
        }
        let mut reasons: Vec<String> = Vec::new();
        let mut obs_error: Option<String> = None;
        let mut obs_descriptor: Option<ResolvedCredential> = None;
        let obs_credentials = match resolve_obs(&url) {
            Ok(None) => None,
            Ok(Some((creds, descriptor))) => {
                // SSH-only policy: a resolved Basic pair or
                // Bearer key is dropped here, never presented
                // and never forwarded to a worker; the refusal
                // is named like any other misconfiguration.
                match crate::credential_policy::obs_descriptor_refusal(&descriptor)
                    .or_else(|| crate::credential_policy::obs_credential_refusal(&creds))
                {
                    Some(refusal) => {
                        reasons.push(format!("OBS credentials unusable: {refusal}"));
                        obs_error = Some(refusal);
                        None
                    }
                    None => {
                        obs_descriptor = Some(descriptor);
                        Some(creds)
                    }
                }
            }
            Err(e) => {
                let message = e.to_string();
                // A never-forwarded refusal is expected safety
                // behaviour, not a reason the instance is
                // unscannable: it stays out of the reasons so the
                // fallback "no credentials configured" message is
                // used instead.
                if is_credential_misconfiguration(&e) {
                    reasons.push(format!("OBS credentials unusable: {message}"));
                    obs_error = Some(message);
                }
                None
            }
        };
        let mut gitea_error: Option<String> = None;
        let mut gitea_descriptor: Option<ResolvedCredential> = None;
        let gitea_credentials = match resolve_gitea(&url) {
            Ok(None) => None,
            Ok(Some((creds, descriptor))) => {
                gitea_descriptor = Some(descriptor);
                Some(creds)
            }
            Err(e) => {
                let message = e.to_string();
                if is_credential_misconfiguration(&e) {
                    reasons.push(format!("Gitea token unusable: {message}"));
                    gitea_error = Some(message);
                }
                None
            }
        };
        // The devel-packages index token: recorded only for
        // the dual-host account — this instance is the
        // production OBS host and the configured Gitea default
        // is src.opensuse.org, so the alias token pairs with
        // the index host (the pairing geectl's consult-time
        // resolution uses). Any other shape leaves it None: a
        // token resolved for another Gitea host is never
        // forwarded to src.opensuse.org, and a foreign OBS
        // instance never fetches the index at all.
        let devel_gitea_credentials = match &gitea_credentials {
            Some(Credentials::Bearer { .. })
                if same_api_url(&url, OBS_API_BASE).unwrap_or(false)
                    && same_api_url(gitea_default, geectl_config::DEFAULT_GITEA_URL)
                        .unwrap_or(false) =>
            {
                gitea_credentials.clone()
            }
            _ => None,
        };
        if obs_credentials.is_none() && gitea_credentials.is_none() {
            if reasons.is_empty() {
                reasons.push(
                    "no OBS credentials and no Gitea token configured for this instance"
                        .to_string(),
                );
            }
            scan.unscannable.push(UnscannableInstance::new(
                alias,
                url.clone(),
                synthesized_forge,
                qualify_unscannable_reason(synthesized_forge, &url, reasons.join("; ")),
            ));
        } else {
            scan.instances.push(Instance {
                alias,
                url,
                alias_configured,
                obs_credentials,
                gitea_credentials,
                obs_descriptor,
                gitea_descriptor,
                devel_gitea_credentials,
                obs_error,
                gitea_error,
            });
        }
    }
    // An alias naming two different URLs for one backend is
    // ambiguous: the filing alias is picked by URL while the
    // client maps are keyed by alias, so untagged work could
    // resolve to the wrong server and credentials. Both
    // colliding entries are unscannable — keeping either
    // would silently file to the other URL. The two
    // synthesized defaults share the alias `default` by
    // design, but they carry different backends'
    // credentials, so an alias collides only when two URLs
    // carry the same backend's credentials.
    // (alias, backend) -> the colliding URLs for that
    // backend; an entry is unscannable only for a backend
    // it carries that collides under its alias.
    let mut ambiguous: Vec<((String, ForgeKind), Vec<String>)> = Vec::new();
    for backend in [ForgeKind::Obs, ForgeKind::Gitea] {
        let mut by_alias: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for instance in &scan.instances {
            let carries = match backend {
                ForgeKind::Obs => instance.obs_credentials.is_some(),
                ForgeKind::Gitea => instance.gitea_credentials.is_some(),
                _ => false,
            };
            if carries {
                let urls = by_alias.entry(instance.alias.clone()).or_default();
                if !urls.contains(&instance.url) {
                    urls.push(instance.url.clone());
                }
            }
        }
        for (alias, urls) in by_alias {
            if urls.len() > 1 {
                ambiguous.push(((alias, backend), urls));
            }
        }
    }
    if !ambiguous.is_empty() {
        let mut kept: Vec<Instance> = Vec::with_capacity(scan.instances.len());
        for instance in scan.instances.drain(..) {
            let colliding = [ForgeKind::Obs, ForgeKind::Gitea]
                .into_iter()
                .find_map(|backend| {
                    let carries = match backend {
                        ForgeKind::Obs => instance.obs_credentials.is_some(),
                        ForgeKind::Gitea => instance.gitea_credentials.is_some(),
                        _ => false,
                    };
                    carries.then(|| {
                        ambiguous
                            .iter()
                            .find(|((alias, kind), _)| alias == &instance.alias && *kind == backend)
                            .map(|(_, urls)| urls)
                    })?
                });
            match colliding {
                Some(urls) => {
                    let synthesized_forge = if instance.alias_configured {
                        None
                    } else if same_api_url(&instance.url, obs_default).unwrap_or(false) {
                        Some(ForgeKind::Obs)
                    } else if same_api_url(&instance.url, gitea_default).unwrap_or(false) {
                        Some(ForgeKind::Gitea)
                    } else {
                        None
                    };
                    scan.unscannable.push(UnscannableInstance::new(
                        instance.alias.clone(),
                        instance.url.clone(),
                        synthesized_forge,
                        qualify_unscannable_reason(
                            synthesized_forge,
                            &instance.url,
                            format!(
                                "instance alias {:?} names two different URLs for one backend ({}): resolve the alias to one URL",
                                instance.alias,
                                urls.join(", ")
                            ),
                        ),
                    ));
                }
                _ => kept.push(instance),
            }
        }
        scan.instances = kept;
    }
    scan
}

/// The pull-request reads discovery and the signal readers need, as
/// a trait so tests inject a fake. Production passes
/// `SshPullRequestClient`, whose every method runs under the auth
/// guard: refused without presenting once a rejection is noted
/// this cycle, and an `AuthFailed` answer noted at the site —
/// so a refresh snapshot or an acting sequence stops presenting
/// mid-record, not only at the record head.
pub trait PullRequestSource {
    /// The open pull requests the search lists, through geectl's
    /// `PullRequestClient::search`. A search that skipped any item
    /// on a failed read-back is an error, never a partial list: a
    /// skipped read-back proves nothing about closure, so a poll
    /// over a partial answer must not retire an absent item.
    fn search(&self, query: &PullRequestSearch) -> Result<Vec<PullRequestSummary>, GeectlError>;
    /// Search with a reviewer-group filter on top of `query`, through
    /// geectl's `PullRequestClient::search_with_reviewer_groups`.
    /// OBS only: the Gitea arm has no group filter. An empty group
    /// list is the plain `search`. The same fail-closed rule as
    /// `search`: a skipped read-back errors the search.
    fn search_with_reviewer_groups(
        &self,
        query: &PullRequestSearch,
        reviewer_groups: &[String],
    ) -> Result<Vec<PullRequestSummary>, GeectlError>;
    fn show(&self, reference: &PullRequestRef) -> Result<PullRequest, GeectlError>;
    /// The unified diff of the pull request (plain text, not XML).
    fn diff(&self, reference: &PullRequestRef) -> Result<String, GeectlError>;
    /// The build-results matrix for `package` in `project`
    /// (all repositories and architectures). The caller filters to
    /// the repositories and architectures the signal needs.
    fn build_results(&self, project: &str, package: &str) -> Result<BuildResults, GeectlError>;
    /// The maintainers of `package` in `project`, as `(name, role)`
    /// pairs (persons and groups flattened).
    fn maintainers(&self, project: &str, package: &str) -> Result<Vec<NamedRole>, GeectlError>;
    /// The maintainers of `project` itself, as `(name, role)`
    /// pairs (persons and groups flattened), through geectl's
    /// `SshObsClient::project_maintainers` — the project owners
    /// filtered to role `maintainer`. No package entry is in
    /// the list, so a name here maintains the project or an
    /// ancestor project.
    fn project_maintainers(&self, project: &str) -> Result<Vec<NamedRole>, GeectlError>;
    /// The maintainers recorded in the target repo's
    /// `_maintainership.json`, through geectl's
    /// `GiteaClient::maintainership` — the Gitea arm's grace-tier
    /// read: the project maintainers and the per-package
    /// maintainers the file records. A repo without the file is
    /// `NotFound`, never an empty maintainership.
    fn maintainership(&self, owner: &str, repo: &str) -> Result<Maintainership, GeectlError> {
        let _ = (owner, repo);
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "maintainership needs the Gitea arm: this client has no Gitea backend",
        ))
    }
    /// Post a comment on the pull request, through
    /// geectl's `PullRequestClient::comment`. Returns the created
    /// comment, or `None` in dry-run.
    fn comment(
        &self,
        reference: &PullRequestRef,
        body: &str,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewComment>, GeectlError>;
    /// List the comments on the pull request, oldest first,
    /// through geectl's `PullRequestClient::comments`.
    fn comments(&self, reference: &PullRequestRef) -> Result<Vec<ReviewComment>, GeectlError>;
    /// Request changes on the pull request, through
    /// geectl's `PullRequestClient::request_changes`. This is a
    /// review-level act: on OBS it declines the review asked of
    /// the acting user, never the request itself — declining the
    /// request is the PR-level act and stays human-only. `message`
    /// is the review text; `commit` pins the review to that head
    /// on a Gitea ref (refused on OBS) and is re-checked against
    /// the live head inside geectl. Returns the recorded review
    /// opinion, or `None` in dry-run.
    fn request_changes(
        &self,
        reference: &PullRequestRef,
        message: Option<&str>,
        commit: Option<&str>,
        dry_run: &geectl::obs::DryRun,
    ) -> Result<Option<ReviewOpinion>, GeectlError>;
    /// The raw OBS submit request for an OBS id, through geectl's
    /// `SshObsClient::show_request` — the full action list, not the
    /// unified first-action view. The signal readers fail closed
    /// on a request with anything but exactly one supported
    /// submit action (see `read_signals`).
    fn obs_request(&self, id: u64) -> Result<Request, GeectlError>;
    /// The typed per-action diffs of an OBS request, through
    /// geectl's `PullRequestClient::action_diffs`: one entry
    /// per action in server order, each carrying its exact
    /// target revision and per-file diff. OBS only — a Gitea
    /// pull request is single-action and geectl refuses it.
    /// The default refuses: a source with no per-action read
    /// must fail closed, never fabricate bindings.
    fn action_diffs(
        &self,
        reference: &PullRequestRef,
    ) -> Result<Vec<PullRequestActionDiff>, GeectlError> {
        let _ = reference;
        Err(GeectlError::new(
            ErrorKind::InvalidInput,
            "per-action diffs need the OBS arm: this source has no per-action read",
        ))
    }
    /// The files of `package` in `project` at revision `rev`
    /// (`None` reads the latest), through geectl's
    /// `SshObsClient::list_files`: the listing's srcmd5 and each
    /// file's md5, in server order. The listing is unexpanded: a
    /// package that is a link carries its linkinfo, so the caller
    /// never mistakes the unexpanded files for the expanded ones
    /// the stamp key covers. A package that does not exist is an
    /// error — the caller reads `NotFound` off it when a missing
    /// target is an expected answer.
    fn list_files(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<DirectoryListing, GeectlError>;
    /// One source file's content, at a revision when given
    /// (`None` reads the current files), bounded to
    /// `max_bytes` encoded bytes through geectl's
    /// `SshObsClient::cat_capped`: the read the validator signal
    /// builds its effective packages through —
    /// `.spec`/`.changes` contents ride the registry run, every
    /// other file is present by name only. A file over the cap
    /// refuses with `ContentTooLarge` before its whole text is
    /// read; a `.changes` file transcodes legacy encodings to
    /// UTF-8, and every other file must be valid UTF-8. The
    /// revision pins the read the way `list_files` pins the
    /// listing: a 32-hex srcmd5 reads the revision carrying
    /// that hash, a number reads that revision. A file that
    /// does not exist is an error, never empty.
    fn source_file_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        max_bytes: usize,
    ) -> Result<String, GeectlError>;
    /// One source file's raw bytes, bounded to `max_bytes`
    /// through geectl's `SshObsClient::cat_bytes_capped`: the
    /// byte-judged evidence read (patches, zips, signatures,
    /// keyrings) for the registry's `ByteContentValidator`,
    /// where the text read would refuse or mangle binary
    /// content. Over the cap refuses with `ContentTooLarge`.
    fn source_file_bytes_capped(
        &self,
        project: &str,
        package: &str,
        file: &str,
        rev: Option<&str>,
        max_bytes: usize,
    ) -> Result<Vec<u8>, GeectlError>;
    /// The expanded file set of `package` in `project` at
    /// revision `rev` (`None` reads the latest), through geectl's
    /// `SshObsClient::expand_link`: the link target resolved, the
    /// branch base merged, with the per-level listings the merge
    /// walked, so a caller that needs a file's effective content
    /// reads it from the level that provides it instead of
    /// listing the chain a second time. A package that is not a
    /// link answers with its own files as the single level.
    fn expand_link(
        &self,
        project: &str,
        package: &str,
        rev: Option<&str>,
    ) -> Result<ExpandedLink, GeectlError>;
    /// The Gitea token owner, through geectl's
    /// `GiteaClient::whoami` — the acting identity for the Gitea
    /// arm. The OBS arm has no such read: its acting identity is
    /// the Signature username of the instance's OBS credentials
    /// (OBS authentication is SSH-only).
    fn whoami(&self) -> Result<GiteaUser, GeectlError>;
    /// Whether `login` is a member of Gitea team `team_id`,
    /// through geectl's `GiteaClient::team_member_get`. A
    /// non-member answers `Ok(false)` (geectl reads the 404 as
    /// `NotFound`); any other failure is an error and the caller
    /// fails closed.
    fn is_team_member(&self, team_id: i64, login: &str) -> Result<bool, GeectlError>;
    /// The member logins of OBS group `group`, through geectl's
    /// `SshObsClient::group_members`. The caller checks whether the
    /// acting login is in the list; a failed read is an error
    /// and the caller fails closed.
    fn group_members(&self, group: &str) -> Result<Vec<String>, GeectlError>;
    /// The OBS group names, through geectl's `ObsClient::group_list`.
    /// The caller tells group grants apart from person grants in a
    /// flattened maintainer list; a failed read is an error and the
    /// caller fails closed.
    fn group_list(&self) -> Result<Vec<String>, GeectlError>;
}
