use super::*;

/// Error from checking one package.
///
/// The Leap refusals are distinct variants from [`HttpError`]:
/// an unmaintained target or a malformed listed CVE fails as a
/// config error, before any network I/O.
#[derive(Debug)]
pub enum WatchError {
    /// An HTTP request failed (collector or upstream read).
    Http(HttpError),
    /// A geectl OBS read failed (the spec, changelog, or package list).
    Obs(GeectlError),
    /// The Leap release is not maintained: the check is refused
    /// before any network I/O, before any validator runs.
    LeapNotMaintained,
    /// A listed Leap CVE does not parse: the check refuses
    /// rather than queueing a security entry naming no CVE.
    /// The id is not carried: it may be embargoed detail, and
    /// the error reaches logs.
    InvalidLeapCve,
    /// The component projects the maintained set records for
    /// one git-maintained Leap package ship different
    /// versions: which copy the release ships is unjudgeable,
    /// so the check refuses instead of queueing against a
    /// guessed shipped version. Neither the package nor the
    /// versions are carried: the package may carry an
    /// embargoed listing, and the error reaches logs.
    LeapComponentVersionMismatch,
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WatchError::Http(e) => write!(f, "{e}"),
            WatchError::Obs(e) => write!(f, "{e}"),
            WatchError::LeapNotMaintained => write!(
                f,
                "Leap target is not a maintained release (see docs/leap-and-cve.md)"
            ),
            WatchError::InvalidLeapCve => {
                write!(f, "invalid leap_cves CVE id (redacted)")
            }
            WatchError::LeapComponentVersionMismatch => {
                write!(
                    f,
                    "the maintained Leap component projects ship different versions; the shipped copy is unjudgeable (redacted)"
                )
            }
        }
    }
}

impl std::error::Error for WatchError {}

impl From<GeectlError> for WatchError {
    fn from(e: GeectlError) -> Self {
        WatchError::Obs(e)
    }
}

/// A package that is behind its upstream release and needs an update.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QueueEntry {
    pub package: String,
    pub factory_version: String,
    pub upstream_version: String,
    /// The collector that confirmed the upstream version.
    pub source: String,
    pub status: String,
    /// The distribution this update is for.
    pub target: Target,
    /// Routine version bump or security (CVE-driven) update.
    pub kind: UpdateKind,
    /// The unfixed public CVE ids a security entry carries
    /// (Leap entries; empty for routine Factory entries and
    /// for embargoed entries, which carry no embargoed detail).
    pub cves: Vec<String>,
    /// True for an embargoed Leap security entry: queued held,
    /// never dispatched or filed until the operator removes
    /// the embargo marking after disclosure.
    pub embargoed: bool,
}

impl QueueEntry {
    pub fn new(package: &str, factory_version: &str, upstream_version: &str, source: &str) -> Self {
        QueueEntry {
            package: package.to_string(),
            factory_version: factory_version.to_string(),
            upstream_version: upstream_version.to_string(),
            source: source.to_string(),
            status: "pending".to_string(),
            target: Target::Factory,
            kind: UpdateKind::Routine,
            cves: Vec::new(),
            embargoed: false,
        }
    }
}

/// Which override applied to a package: the value the feed
/// reports for a note (see `WatcherNote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OverrideKind {
    Skip,
    Pin,
    Track,
    Lockstep,
    /// The `Source0` registry's answer overrode the fallback: it
    /// answered present-but-no-stable, so a newer candidate from
    /// another source was not queued. The authority's answer, not
    /// an operator-set override — named so the suppression is
    /// visible.
    Registry,
    /// The Leap policy suppressed the entry: no CVE is listed
    /// for the package, or the Leap changelog already names
    /// every listed CVE (the backport landed).
    Leap,
    /// The git-snapshot probe suppressed the entry: the
    /// packaged snapshot is current, too young to refresh,
    /// pinned, or shaped so no snapshot candidate can be
    /// judged. Named so the suppression is visible.
    #[serde(rename = "git-snapshot")]
    GitSnapshot,
}

impl fmt::Display for OverrideKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            OverrideKind::Skip => "skip",
            OverrideKind::Pin => "pin",
            OverrideKind::Track => "track",
            OverrideKind::Lockstep => "lockstep",
            OverrideKind::Registry => "registry",
            OverrideKind::Leap => "leap",
            OverrideKind::GitSnapshot => "git-snapshot",
        };
        write!(f, "{name}")
    }
}

/// A refusal of a package's public Leap work that an
/// embargoed listing still checks through, so the embargoed
/// hold lands: the maintained-bound refusal (unmaintained,
/// unjudgeable, or excluded) or the operator `skip`
/// override. The public listings — operator and discovered
/// — are suppressed under the refusal; only the embargoed
/// part is judged. The note carries the refusal's kind and
/// reason; the dry-run line is redacted, naming no package
/// carrying an undisclosed CVE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PublicRefusal {
    pub(crate) kind: OverrideKind,
    pub(crate) reason: String,
    pub(crate) dry_note: &'static str,
}

impl PublicRefusal {
    pub(crate) fn maintained(reason: String) -> Self {
        Self {
            kind: OverrideKind::Leap,
            reason,
            dry_note: "would-skip: public Leap work suppressed under the maintained bound (redacted)",
        }
    }

    pub(crate) fn skip(reason: String) -> Self {
        Self {
            kind: OverrideKind::Skip,
            reason,
            dry_note: "would-skip: public Leap work suppressed under the operator skip (redacted)",
        }
    }

    /// The coverage note for this refusal of `package`'s
    /// public work.
    pub(crate) fn note(&self, package: &str) -> WatcherNote {
        WatcherNote {
            package: package.to_string(),
            override_applied: self.kind,
            reason: self.reason.clone(),
        }
    }
}

/// One override application: the package, which override applied,
/// and why. The sweep collects these on its coverage and the
/// report-only feed carries them, so an override never silently
/// drops a package — a skipped package, a pinned candidate, a
/// rejected tag stream, a missing lockstep partner, and a registry
/// answer that vetoed the fallback all show up with their reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WatcherNote {
    pub package: String,
    pub override_applied: OverrideKind,
    pub reason: String,
}

/// The outcome of checking one package: the queue
/// entry, if the package needs an update, plus the per-source
/// read outcomes — so the sweep's coverage names lost sources and
/// undetermined packages even when no entry is produced (a
/// package no source determined never silently exits 0).
/// `probed` is true when the collectors ran for the package: a
/// spec with no Version field returns early with no outcomes and
/// `probed` false, so the sweep can tell "not probed" from
/// "probed but no collector answered" instead of inferring it
/// from an empty outcomes list.
/// `authoritative_lost` is true when the `Source0` registry that
/// decides the package did not answer: the package is undetermined
/// even when another collector answered, because a forge tag is not
/// a release this package can consume.
/// `authoritative_no_stable` is true when that registry answered
/// present-but-no-stable: the package is determined even when no
/// collector returned a version, because the authority said there
/// is no stable release to download — there is nothing to queue
/// and nothing unknown.
#[derive(Debug)]
pub struct PackageCheck {
    pub entry: Option<QueueEntry>,
    pub outcomes: Vec<CollectorOutcome>,
    pub probed: bool,
    /// The upstream confirm error, when a candidate's confirm
    /// step errored: present even when an older candidate
    /// confirmed and queued, and the sweep records the failure
    /// in coverage instead of reading Complete.
    pub confirm_error: Option<String>,
    /// True when the confirm/date error was a typed auth
    /// rejection (a credential was presented and refused):
    /// the sweep notes it typed, never by re-reading the
    /// error text — an unauthenticated 401 is a plain
    /// failure whose text must not trip the auth breaker.
    pub confirm_auth_rejected: bool,
    /// The override notes for this package: a note per override
    /// application that suppressed an entry (a pin, a track
    /// rejection). Empty when nothing was suppressed.
    pub notes: Vec<WatcherNote>,
    /// Suppression notes held back because an entry queues: the
    /// track passed over a newer candidate, but the entry means
    /// the outcome was not suppressed. The sweep emits them only
    /// when a later filter (lockstep) drops the entry, so the
    /// final nothing-queues state still names what was passed
    /// over. Empty on every no-entry return, where `notes`
    /// already carries them.
    pub held_notes: Vec<WatcherNote>,
    pub authoritative_lost: bool,
    pub authoritative_no_stable: bool,
    /// True when an embargoed listing's state went unread
    /// (the Leap spec carries no Version field, so the
    /// check returned before the changelog read): the held
    /// entry still queues, and the sweep records the
    /// package failed — coverage Partial, as the check
    /// error arm records it — never a Complete sweep over
    /// unread embargo state.
    pub unread_embargo: bool,
    /// CSAF corroboration evidence for the listed public
    /// CVEs this Leap check judged unfixed (empty for
    /// Factory, for a landed backport, under a custom
    /// policy, and for an embargoed hold, which fetches
    /// nothing public). Evidence beside the changelog rule,
    /// never a queueing input: the operator listing queues
    /// corroborated or not.
    pub csaf: Vec<CsafCorroboration>,
}

/// The updater-discovery coverage of one watcher sweep:
/// the per-package per-source states for the daemon core to
/// apply to the store, the deduped loud warnings, and the sweep
/// verdict. `checked` counts packages actually probed: a package
/// whose check errored before probing (Leap refusal, Factory spec
/// 404) is skipped, not counted as covered or undetermined.
/// `failed` names those errored packages. A package whose spec
/// carries no Version field runs no collector — skipped, not
/// failed, and not counted as checked — unless an embargoed
/// listing's state went unread on that return, which records
/// failed like a check error (see `unread_embargo`). The verdict folds `failed` into
/// `undetermined` (a failed package was determined by no source)
/// and reads Complete when nothing was checked and nothing failed.
/// Complete is the verdict only: a sweep that checked nothing
/// still banners as watching nothing through the coverage
/// health (`checked` is zero), so an empty sweep never reads
/// as a healthy watch (see `check_packages`).
#[derive(Debug, Clone)]
pub struct WatchCoverage {
    pub checked: usize,
    /// Packages in the effective sweep scope, before
    /// probing: the resolved list plus, on the maintained
    /// bound, the listed and discovered Leap packages
    /// augmented into the sweep. Zero is an empty effective
    /// scope, distinct from packages skipped while probing.
    pub scope_packages: usize,
    pub packages: Vec<PackageCoverage>,
    pub warnings: Vec<String>,
    /// Packages whose check errored before probing: skipped, not
    /// covered. Named here so a sweep that checked nothing still
    /// says what failed instead of reporting a clean sweep.
    pub failed: Vec<String>,
    pub verdict: CoverageVerdict,
    /// The override notes for the sweep, in package order: every
    /// override application that suppressed an entry. The feed
    /// carries these, so an override never silently drops a
    /// package; a skipped package is not counted in `checked`,
    /// so its note is the only trace of it in the sweep.
    pub notes: Vec<WatcherNote>,
    /// CSAF corroboration evidence for every listed public
    /// Leap CVE the sweep judged unfixed, in sweep order.
    /// Evidence for the testing-mode operator, never a
    /// queueing input and never an embargoed id.
    pub csaf: Vec<CsafCorroboration>,
    /// The maintained Leap scope per Leap target (testing
    /// mode, or a maintained-bound sweep; empty otherwise):
    /// the maintained package set read through geectl's
    /// `maintained_packages` leaf, judged against the sweep
    /// and the listed CVEs. The set scopes CSAF discovery
    /// admission on every bound and bounds the Leap sweep
    /// itself on the maintained bound (see
    /// [`LeapScopeBound`]).
    pub maintained_scope: Vec<LeapMaintainedScope>,
    /// The bounded CSAF discovery report for this sweep
    /// (testing mode with a Leap 16.x target and discovery
    /// state wired; `None` otherwise): hits admitted inside
    /// the maintained set and the scope bound, scan
    /// completeness, and the watermark/cache progress. An
    /// incomplete scan is reported here, never read as no
    /// discovered CVEs.
    pub csaf_discovery: Option<CsafDiscoveryReport>,
}

/// The maintained Leap scope for one Leap target: the
/// maintained package set of the release, read through
/// geectl's `maintained_packages` leaf (the composition the
/// Leap project's meta records, component by component),
/// judged against the sweep list and the listed CVEs. The
/// set is the maintained-only scope: CSAF discovery admits
/// only inside it on every bound, and on the maintained
/// bound ([`LeapScopeBound::Maintained`]) it bounds the
/// Leap sweep itself — a listed public package outside the
/// set is not checked, and a discovered or listed package
/// inside it is checked even when the resolved sweep list
/// does not name it. An explicit package list stays a
/// narrowing override: on that bound the operator list
/// stands and the set only scopes discovery. A release
/// with no proven maintained set (not git-maintained:
/// 15.6 and older are end-of-life and refused, with no
/// OBS incident route) and an unread or empty set are
/// `error`: the derivation is unjudgeable, discovery
/// admits nothing for the release, and on the maintained
/// bound public Leap work is skipped fail-closed — the
/// public part of a
/// package carrying an embargoed listing beside it
/// included; only the embargoed hold lands (unless a
/// noted auth rejection breaks the sweep first, in which
/// case it lands on the next clean cycle). Embargoed
/// packages are counted, never named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeapMaintainedScope {
    pub target: Target,
    pub sweep_packages: usize,
    /// Unique maintained package names, `None` when the set
    /// could not be read.
    pub maintained_packages: Option<usize>,
    /// Component projects the set was read from.
    pub components: usize,
    pub sweep_in_maintained: usize,
    pub sweep_not_maintained: Vec<String>,
    pub sweep_not_maintained_redacted: usize,
    pub leap_cve_packages: usize,
    pub leap_cve_packages_in_maintained: usize,
    pub error: Option<String>,
}

impl LeapMaintainedScope {
    /// The one-line maintained-scope report for the
    /// discovery log.
    pub fn log_line(&self) -> String {
        match &self.error {
            Some(error) => format!(
                "leap maintained scope {}: derivation unjudgeable ({error}); discovery admits nothing for this release",
                self.target
            ),
            None => {
                let mut line = format!(
                    "leap maintained scope {}: {} maintained package(s) in {} component(s); {} of {} sweep package(s) maintained, {} of {} leap_cves package(s) maintained",
                    self.target,
                    self.maintained_packages.unwrap_or_default(),
                    self.components,
                    self.sweep_in_maintained,
                    self.sweep_packages,
                    self.leap_cve_packages_in_maintained,
                    self.leap_cve_packages,
                );
                if !self.sweep_not_maintained.is_empty() {
                    // Capped naming: on the maintained bound
                    // the sweep is the resolved Factory
                    // scope, so the full not-maintained list
                    // would run to hundreds of names per
                    // Leap target in one log line. The count
                    // plus the first five names carry it.
                    let named = self.sweep_not_maintained.len().min(5);
                    line.push_str(&format!(
                        "; {} sweep package(s) not maintained for this release: {}",
                        self.sweep_not_maintained.len(),
                        self.sweep_not_maintained[..named].join(", ")
                    ));
                    if self.sweep_not_maintained.len() > named {
                        line.push_str(&format!(
                            ", and {} more",
                            self.sweep_not_maintained.len() - named
                        ));
                    }
                }
                if self.sweep_not_maintained_redacted > 0 {
                    line.push_str(&format!(
                        "; {} embargoed package(s) not maintained for this release (redacted)",
                        self.sweep_not_maintained_redacted
                    ));
                }
                line
            }
        }
    }
}

/// What bounds the Leap sweep beside the maintained set.
///
/// The maintained set scopes CSAF discovery admission on
/// every bound. The bound decides the rest:
///
/// - `SweepList` (the default for a directly built
///   watcher): the sweep list the caller resolved bounds
///   discovery admission and the Leap checks, as before
///   the maintained read existed.
/// - `Explicit`: the operator's `packages:` list is the
///   narrowing override — discovery admits only inside it
///   and the sweep, listed Leap work stands on the
///   operator list even when the maintained read fails.
/// - `Maintained`: no explicit list; the maintained set
///   bounds the Leap sweep. Listed and discovered packages
///   inside the set are checked even when the resolved
///   sweep list does not name them, listed public
///   packages outside the set are not checked, and an
///   unread set skips public Leap work fail-closed. `exclusions` still win over
///   discovery and listed public work, the public part of
///   a package carrying an embargoed listing beside it
///   included; only the embargoed hold lands (unless a
///   noted auth rejection breaks the sweep first, in which
///   case it lands on the next clean cycle).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LeapScopeBound {
    #[default]
    SweepList,
    Explicit(Vec<String>),
    Maintained {
        exclusions: Vec<String>,
    },
}

/// The Leap scope bound for a configured package list: a
/// non-empty `packages:` list is the narrowing override,
/// an empty one leaves the maintained set bounding the
/// Leap sweep with the config exclusions still winning.
/// Production wiring (daemon, one-shot) shares this one
/// derivation so the two paths cannot drift.
pub fn leap_scope_bound(packages: &[String], exclusions: &[String]) -> LeapScopeBound {
    if packages.is_empty() {
        LeapScopeBound::Maintained {
            exclusions: exclusions.to_vec(),
        }
    } else {
        LeapScopeBound::Explicit(packages.to_vec())
    }
}

impl WatchCoverage {
    /// The sweep as bounded operator health for the published
    /// state: verdict, evidence lists, and warnings capped so
    /// the banner and the state DTO stay small whatever the
    /// sweep hit.
    pub fn health(&self, at: u64) -> crate::api_dto::CoverageHealthDto {
        let (verdict, lost, undetermined, deliberate_skips) = match &self.verdict {
            CoverageVerdict::Complete => ("complete", Vec::new(), Vec::new(), Vec::new()),
            CoverageVerdict::CompleteExceptDeliberate(skips) => (
                "complete-except-deliberate",
                Vec::new(),
                Vec::new(),
                skips.clone(),
            ),
            CoverageVerdict::Partial { lost, undetermined } => {
                ("partial", lost.clone(), undetermined.clone(), Vec::new())
            }
        };
        crate::api_dto::CoverageHealthDto {
            verdict: verdict.to_string(),
            checked: self.checked,
            scope_packages: Some(self.scope_packages),
            lost,
            undetermined,
            failed: self.failed.clone(),
            deliberate_skips,
            warnings: self.warnings.clone(),
            at,
        }
        .bounded()
    }
}

impl WatchCoverage {
    /// Merge failed git-maintainership reads into the coverage:
    /// one collapsed warning for the whole class (count and
    /// project examples, never one line per project), the
    /// git-maintainership source named lost, and the verdict
    /// degraded to Partial with the
    /// failed packages undetermined. A package the OBS leg also
    /// maintains was checked anyway, so only failures for
    /// packages the sweep never checked land in undetermined —
    /// the scope cannot say whether `login` maintains them, and
    /// no source determined them. A leg-level failure names no
    /// packages: the undetermined set is unknown, not empty, so
    /// nothing is added for it. A verdict already Partial keeps
    /// its lost sources and undetermined packages, with the git
    /// leg merged in. No failures is a no-op: the scope resolved
    /// cleanly and the verdict stands.
    pub fn merge_git_scope_failures(&mut self, failures: &[crate::hygiene::GitScopeFailure]) {
        if failures.is_empty() {
            return;
        }
        if failures.len() == 1 {
            self.warnings.push(format!(
                "WARNING: {}",
                crate::hygiene::git_scope_failure_line(&failures[0])
            ));
        } else {
            let projects: Vec<String> = failures
                .iter()
                .map(|failure| crate::notify::strip_newlines(&failure.project))
                .collect();
            let mut errors: Vec<&str> = Vec::new();
            for failure in failures {
                if !errors.contains(&failure.error.as_str()) {
                    errors.push(failure.error.as_str());
                }
            }
            let distinct_projects = {
                let mut seen: Vec<&str> = Vec::new();
                for project in &projects {
                    if !seen.contains(&project.as_str()) {
                        seen.push(project.as_str());
                    }
                }
                seen.len()
            };
            let other = if errors.len() > 1 {
                format!(" (+{} other error(s))", errors.len() - 1)
            } else {
                String::new()
            };
            self.warnings.push(format!(
                "WARNING: maintainer scope: git maintainership read failed for \
                 {distinct_projects} project(s): {}: {}{other}",
                crate::discovery::warning_examples(&projects, 5),
                crate::notify::strip_newlines(errors[0])
            ));
        }
        let checked: std::collections::HashSet<&str> =
            self.packages.iter().map(|p| p.package.as_str()).collect();
        let mut undetermined: Vec<String> = match &self.verdict {
            CoverageVerdict::Partial { undetermined, .. } => undetermined.clone(),
            _ => Vec::new(),
        };
        for failure in failures {
            for package in &failure.packages {
                if !checked.contains(package.as_str()) && !undetermined.iter().any(|p| p == package)
                {
                    undetermined.push(package.clone());
                }
            }
        }
        let mut lost: Vec<String> = match &self.verdict {
            CoverageVerdict::Partial { lost, .. } => lost.clone(),
            _ => Vec::new(),
        };
        if !lost.iter().any(|s| s == "git-maintainership") {
            lost.push("git-maintainership".to_string());
        }
        self.verdict = CoverageVerdict::Partial { lost, undetermined };
    }
}

/// The Repology state dir for a queue path: beside the queue
/// file, so the daily limiter count and dump cache survive
/// restarts. A bare queue file name (`queue.json`) has parent
/// `""`, so the state dir is the working directory — beside
/// the queue file. Only a path with no parent at all keeps
/// the in-memory limiter and a disabled dump fallback. One
/// derivation for the one-shot and daemon watchers, so the
/// two can never drift on the bare-path case.
pub fn repology_state_dir(queue_path: &str) -> Option<std::path::PathBuf> {
    std::path::Path::new(queue_path)
        .parent()
        .map(|dir| dir.to_path_buf())
}

/// The CSAF discovery state path for a queue path: beside
/// the queue file, in the store's namespace (`shadow` adds
/// the `.dry-run` suffix), so the watermark/cache survive
/// restarts and a dry-run sweep never advances the live
/// watermark. One derivation for the one-shot and daemon
/// watchers.
pub fn csaf_discovery_state_path(queue_path: &str, shadow: bool) -> std::path::PathBuf {
    let live = std::path::PathBuf::from(format!("{queue_path}.csaf-discovery.json"));
    if shadow {
        crate::dry_run::shadow_path(&live)
    } else {
        live
    }
}

/// Where the upstream confirm checkers get forge tokens.
/// The unauthenticated GitHub quota (60/hour per IP) cannot
/// confirm a sweep — which packages fail then depends on
/// quota timing, so coverage differs run to run — while the
/// operator's configured token reads at 5000/hour. `Env`
/// resolves the same per-host variables the forge poll uses
/// (`GITHUB_TOKEN`, `GITLAB_TOKEN_<HOST>`, ...), read at
/// checker-build time so a rotated token lands next cycle;
/// `Explicit` pins tokens in tests; `None` reads
/// unauthenticated.
// No `Debug`: the explicit form holds token values, and a
// derived debug print would carry them into a log.
#[derive(Clone, Default)]
pub(crate) enum ForgeTokens {
    #[default]
    None,
    Env,
    Explicit {
        github: Option<String>,
        gitlab: std::collections::HashMap<String, String>,
    },
}

impl ForgeTokens {
    pub(crate) fn github(&self) -> Option<String> {
        match self {
            ForgeTokens::None => None,
            ForgeTokens::Env => crate::sources::env_token(crate::sources::github::TOKEN_ENV),
            ForgeTokens::Explicit { github, .. } => github.clone(),
        }
    }

    pub(crate) fn gitlab(&self, host: &str) -> Option<String> {
        match self {
            ForgeTokens::None => None,
            ForgeTokens::Env => crate::sources::env_token(&crate::sources::token_var_for_host(
                crate::sources::gitlab::TOKEN_ENV,
                crate::sources::gitlab::DEFAULT_HOST,
                host,
            )),
            ForgeTokens::Explicit { gitlab, .. } => gitlab.get(host).cloned(),
        }
    }
}

/// The watcher. It holds the HTTP client (collectors are built per
/// package, because PyPI needs the mapped PyPI name), the Factory client,
/// an optional upstream checker for direct confirmation, and the dry-run
/// mode (in dry-run it records what it WOULD queue in the shadow).
///
/// The targets default to Factory alone; `with_targets`
/// selects the distributions swept together (Factory beside
/// Leap, two Leap releases) and `with_leap_cves` supplies
/// the listed CVEs every Leap target checks.
/// The update policy defaults per target (Factory version
/// comparison, Leap backport-aware); `with_policy` replaces it.
pub struct Watcher<'a> {
    pub(crate) http: &'a dyn HttpClient,
    pub(crate) repology: RepologyCollector<'a>,
    pub(crate) factory: FactoryClient<'a>,
    pub(crate) upstream: Option<Box<dyn UpstreamChecker + 'a>>,
    pub(crate) dry_run: &'a DryRun,
    pub(crate) targets: Vec<Target>,
    pub(crate) policy: Option<Box<dyn UpdatePolicy + 'a>>,
    pub(crate) leap_cves: Vec<LeapCve>,
    pub(crate) forge_tokens: ForgeTokens,
    pub(crate) testing_mode: bool,
    pub(crate) csaf_discovery: Option<CsafDiscoveryWiring>,
    pub(crate) leap_scope_bound: LeapScopeBound,
    pub(crate) leap_gitea: Option<geectl::gitea::GiteaClient<'a>>,
    pub(crate) git_snapshot_min_age_days: u32,
}

/// Discovered CSAF listings admitted for one sweep, per
/// Leap target.
pub(crate) type DiscoveredListings = Vec<(Target, Vec<LeapCve>)>;

/// The maintained package set per Leap target for one
/// sweep: each maintained package with the component
/// projects the set records it in (the Leap project
/// itself, its Backports and SLFO components — most
/// packages live in a component, not in the Leap
/// project), or why the set is unjudgeable for that
/// release.
pub(crate) type MaintainedSets = Vec<(
    Target,
    Result<std::collections::BTreeMap<String, Vec<String>>, String>,
)>;

/// Where CSAF discovery persists its watermark/cache, and
/// the store namespace that path belongs to. The namespace
/// is fixed at startup like the Repology state: a reload
/// flipping the dry-run gate away from the store namespace
/// must not write either fork's discovery state.
#[derive(Clone)]
pub(crate) struct CsafDiscoveryWiring {
    pub(crate) path: std::path::PathBuf,
    pub(crate) namespace_shadow: bool,
}

impl<'a> Watcher<'a> {
    pub fn new(
        http: &'a dyn HttpClient,
        factory: FactoryClient<'a>,
        upstream: Option<Box<dyn UpstreamChecker + 'a>>,
        dry_run: &'a DryRun,
    ) -> Self {
        Watcher {
            http,
            repology: RepologyCollector::new(http),
            factory,
            upstream,
            dry_run,
            targets: vec![Target::Factory],
            policy: None,
            leap_cves: Vec::new(),
            forge_tokens: ForgeTokens::None,
            testing_mode: false,
            csaf_discovery: None,
            leap_scope_bound: LeapScopeBound::SweepList,
            leap_gitea: None,
            git_snapshot_min_age_days: crate::config::DEFAULT_GIT_SNAPSHOT_MIN_AGE_DAYS,
        }
    }

    /// Confirm upstream releases with the operator's forge
    /// tokens from the environment (see [`ForgeTokens`]):
    /// production wiring, in the one-shot and daemon watchers.
    pub fn with_forge_tokens_from_env(mut self) -> Self {
        self.forge_tokens = ForgeTokens::Env;
        self
    }

    /// Confirm with pinned forge tokens (tests).
    pub fn with_forge_tokens(
        mut self,
        github: Option<String>,
        gitlab: std::collections::HashMap<String, String>,
    ) -> Self {
        self.forge_tokens = ForgeTokens::Explicit { github, gitlab };
        self
    }

    /// Set the single distribution target (Factory by
    /// default). A maintained Leap target produces security
    /// entries for the listed CVEs; an unmaintained release
    /// is refused at check time.
    pub fn with_target(mut self, target: Target) -> Self {
        self.targets = vec![target];
        self
    }

    /// Set the distribution targets swept together: each
    /// package is checked once per target, and entries are
    /// keyed by (target, package, instance), so a Factory
    /// routine entry and a Leap security entry for one
    /// package coexist. An empty list falls back to Factory
    /// alone rather than sweeping nothing silently; the
    /// config loader refuses an empty list before this.
    pub fn with_targets(mut self, targets: Vec<Target>) -> Self {
        self.targets = if targets.is_empty() {
            vec![Target::Factory]
        } else {
            targets
        };
        self
    }

    /// Supply the listed Leap CVEs (the config `leap_cves:`):
    /// the Leap watcher checks each named package's Leap
    /// changelog for its CVEs. A package with no listed CVE
    /// is not Leap work and is not probed.
    pub fn with_leap_cves(mut self, leap_cves: Vec<LeapCve>) -> Self {
        self.leap_cves = leap_cves;
        self
    }

    /// Run the sweep in testing mode: the maintained Leap
    /// scope is read per Leap target (see
    /// [`LeapMaintainedScope`]) and CSAF discovery may run.
    /// A Leap target runs in testing mode only
    /// (`Config::validate_targets`), so production wiring
    /// passes the resolved testing mode here; without it no
    /// maintained read is spent on the sweep-list or
    /// explicit bounds.
    pub fn with_testing_mode(mut self, testing_mode: bool) -> Self {
        self.testing_mode = testing_mode;
        self
    }

    /// Set what bounds the Leap sweep beside the maintained
    /// set (see [`LeapScopeBound`]): production wiring
    /// passes the explicit `packages:` list as the narrowing
    /// override, or the maintained bound with the config
    /// exclusions when no explicit list is configured.
    pub fn with_leap_scope_bound(mut self, bound: LeapScopeBound) -> Self {
        self.leap_scope_bound = bound;
        self
    }

    /// Wire the Gitea client the maintained-Leap-set read
    /// reads component repo trees through (geectl's
    /// `maintained_packages` leaf needs both arms).
    /// Production wiring selects the maintenance Gitea
    /// instance; without a client the maintained set is
    /// unavailable and every bound fails closed on it —
    /// discovery admits nothing, and on the maintained
    /// bound public Leap work is skipped.
    pub fn with_leap_gitea_client(mut self, gitea: Option<geectl::gitea::GiteaClient<'a>>) -> Self {
        self.leap_gitea = gitea;
        self
    }

    /// Set the git snapshot minimum age (the config
    /// `git_snapshot_min_age_days:`): production wiring
    /// passes the configured value; the default is
    /// `DEFAULT_GIT_SNAPSHOT_MIN_AGE_DAYS`.
    pub fn with_git_snapshot_min_age_days(mut self, days: u32) -> Self {
        self.git_snapshot_min_age_days = days;
        self
    }

    /// Wire CSAF discovery state (the watermark/cache file
    /// beside the queue, in the store namespace): production
    /// wiring in the one-shot and daemon watchers. Without
    /// it no discovery scan is spent; with it, a testing-mode
    /// sweep carrying a Leap 16.x target runs one bounded
    /// scan before the package checks and admits exact
    /// `known_affected` hits inside the maintained set and
    /// the scope bound as discovered listings for that
    /// target (the Leap changelog still decides queueing).
    /// A gate that no longer matches the namespace refuses
    /// the scan loud instead of writing the wrong fork's
    /// state.
    pub fn with_csaf_discovery_state(
        mut self,
        path: std::path::PathBuf,
        namespace_shadow: bool,
    ) -> Self {
        self.csaf_discovery = Some(CsafDiscoveryWiring {
            path,
            namespace_shadow,
        });
        self
    }

    /// Run the bounded CSAF discovery scan for this sweep
    /// and judge admission: a hit admits only for a package
    /// in the maintained set of its Leap release, inside
    /// the scope bound (the sweep list, the explicit
    /// narrowing list, or — on the maintained bound — the
    /// maintained set itself minus the exclusions), whose
    /// package carries no embargoed listing (counted
    /// redacted, never named) and which the operator did
    /// not already list publicly. An unread maintained set
    /// admits nothing for its release: discovery never
    /// widens on an unjudgeable scope. Returns the report
    /// (hits replaced by the admitted hits) and the
    /// discovered listings per target. `None` when
    /// discovery does not run this sweep: outside testing
    /// mode, no Leap 16.x target swept, no state wired, an
    /// empty sweep off the maintained bound, or a noted
    /// auth rejection.
    pub(crate) fn run_csaf_discovery(
        &self,
        packages: &[&str],
        maintained: &MaintainedSets,
    ) -> Option<(CsafDiscoveryReport, DiscoveredListings)> {
        let wiring = self.csaf_discovery.as_ref()?;
        let leap_versions: Vec<&str> = self
            .targets
            .iter()
            .filter(|target| target.is_implemented())
            .filter_map(|target| target.leap_version())
            .filter(|version| matches!(*version, "16.0" | "16.1"))
            .collect();
        if !self.testing_mode
            || (packages.is_empty()
                && !matches!(self.leap_scope_bound, LeapScopeBound::Maintained { .. }))
            || leap_versions.is_empty()
            || crate::error::auth_rejection_noted()
        {
            return None;
        }
        if !self.dry_run.matches_shadow(wiring.namespace_shadow) {
            let report = CsafDiscoveryReport {
                hits: Vec::new(),
                scanned: 0,
                fetched: 0,
                cache_hits: 0,
                unjudgeable: 0,
                redacted: 0,
                complete: false,
                budget_exhausted: false,
                watermark_before: None,
                watermark_after: None,
                error: Some(
                    "CSAF discovery refused: the dry-run gate no longer matches the store namespace; no state read or written until the restart that opens the matching namespace"
                        .to_string(),
                ),
            };
            return Some((report, Vec::new()));
        }
        let embargoed_cves: std::collections::BTreeSet<String> = self
            .leap_cves
            .iter()
            .filter(|entry| entry.embargoed)
            .map(|entry| entry.cve.clone())
            .collect();
        let mut report = csaf_discover(self.http, &wiring.path, &embargoed_cves);
        let sweep: std::collections::BTreeSet<&str> = packages.iter().copied().collect();
        let mut admitted = Vec::new();
        let mut discovered: DiscoveredListings = Vec::new();
        for hit in std::mem::take(&mut report.hits) {
            if !leap_versions.contains(&hit.leap_version.as_str())
                || !self.discovery_admits(&hit.package, &hit.leap_version, &sweep, maintained)
            {
                continue;
            }
            if self.embargoed_listing(&hit.package) {
                // Counted, never named: which package
                // carries an undisclosed CVE is embargoed
                // detail, and a public hit for it admits
                // nothing while the hold stands.
                report.redacted += 1;
                continue;
            }
            if self.leap_cves.iter().any(|entry| {
                entry.package == hit.package && entry.cve == hit.cve && !entry.embargoed
            }) {
                continue;
            }
            let target = Target::Leap {
                version: hit.leap_version.clone(),
            };
            match discovered.iter_mut().find(|(known, _)| *known == target) {
                Some((_, listings)) => listings.push(LeapCve {
                    package: hit.package.clone(),
                    cve: hit.cve.clone(),
                    embargoed: false,
                }),
                None => discovered.push((
                    target,
                    vec![LeapCve {
                        package: hit.package.clone(),
                        cve: hit.cve.clone(),
                        embargoed: false,
                    }],
                )),
            }
            admitted.push(hit);
        }
        report.hits = admitted;
        Some((report, discovered))
    }

    /// Whether a CSAF discovery hit for `package` on Leap
    /// `version` is inside the maintained set and the scope
    /// bound. The maintained set is required on every
    /// bound: an unread set, or a package outside it,
    /// admits nothing.
    pub(crate) fn discovery_admits(
        &self,
        package: &str,
        version: &str,
        sweep: &std::collections::BTreeSet<&str>,
        maintained: &MaintainedSets,
    ) -> bool {
        let Some(set) = maintained
            .iter()
            .find(|(target, _)| target.leap_version() == Some(version))
            .and_then(|(_, set)| set.as_ref().ok())
        else {
            return false;
        };
        if !set.contains_key(package) {
            return false;
        }
        match &self.leap_scope_bound {
            LeapScopeBound::SweepList => sweep.contains(package),
            LeapScopeBound::Explicit(list) => {
                sweep.contains(package) && list.iter().any(|name| name == package)
            }
            LeapScopeBound::Maintained { exclusions } => {
                !exclusions.iter().any(|name| name == package)
            }
        }
    }

    /// Read the maintained set for one Leap target and judge
    /// the sweep and listed packages against it. A release
    /// with no proven maintained set (not git-maintained:
    /// 15.6 and older are end-of-life and refused, never
    /// routed to an OBS incident) records the derivation
    /// unjudgeable without spending a read geectl would
    /// refuse; a git-maintained
    /// release reads through the leaf, and no Gitea client,
    /// an unread composition, or an empty set is likewise
    /// unjudgeable, never a partial scope.
    pub(crate) fn derive_maintained_scope(
        &self,
        target: &Target,
        packages: &[&str],
    ) -> (
        LeapMaintainedScope,
        Result<std::collections::BTreeMap<String, Vec<String>>, String>,
    ) {
        let sweep: std::collections::BTreeSet<&str> = packages.iter().copied().collect();
        let leap_cve_packages: std::collections::BTreeSet<&str> = self
            .leap_cves
            .iter()
            .map(|entry| entry.package.as_str())
            .collect();
        let mut scope = LeapMaintainedScope {
            target: target.clone(),
            sweep_packages: sweep.len(),
            maintained_packages: None,
            components: 0,
            sweep_in_maintained: 0,
            sweep_not_maintained: Vec::new(),
            sweep_not_maintained_redacted: 0,
            leap_cve_packages: leap_cve_packages.len(),
            leap_cve_packages_in_maintained: 0,
            error: None,
        };
        let version = target.leap_version().unwrap_or_default();
        let read = if !target.is_git_maintained() {
            Err(format!(
                "no maintained set is proven for Leap {version} (not a git-maintained release; no Leap release routes to an OBS incident); the explicit package list bounds the sweep"
            ))
        } else if let Some(gitea) = &self.leap_gitea {
            match self.factory.maintained_leap_packages(gitea, version) {
                Ok(set) if !set.packages.is_empty() => Ok(set),
                Ok(_) => Err(format!("maintained set for Leap {version} is empty")),
                Err(error) => Err(format!(
                    "cannot read the maintained set for Leap {version}: {error}"
                )),
            }
        } else {
            Err(
                "no Gitea client is configured, so the maintained Leap set cannot be read"
                    .to_string(),
            )
        };
        let set = match read {
            Ok(set) => set,
            Err(error) => {
                scope.error = Some(error.clone());
                return (scope, Err(error));
            }
        };
        scope.components = set.components.len();
        // Keep the component project of every row: the
        // Leap check reads the spec and changelog from the
        // component the package lives in, and a package
        // recorded in several components is judged against
        // every one of them. Projects sort and dedupe, so
        // the read order is deterministic.
        let mut maintained: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for row in set.packages {
            let projects = maintained.entry(row.package).or_default();
            if !projects.contains(&row.project) {
                projects.push(row.project);
            }
        }
        for projects in maintained.values_mut() {
            projects.sort();
        }
        scope.maintained_packages = Some(maintained.len());
        for package in &sweep {
            if maintained.contains_key(*package) {
                scope.sweep_in_maintained += 1;
            } else if self.embargoed_listing(package) {
                // Counted, never named: which package carries
                // an undisclosed CVE is embargoed detail.
                scope.sweep_not_maintained_redacted += 1;
            } else {
                scope.sweep_not_maintained.push((*package).to_string());
            }
        }
        scope.leap_cve_packages_in_maintained = leap_cve_packages
            .iter()
            .filter(|package| maintained.contains_key(**package))
            .count();
        (scope, Ok(maintained))
    }

    /// True when the operator marked a CVE for this package
    /// embargoed: the package holds whole until disclosure,
    /// whatever admission path a sweep takes.
    pub(crate) fn embargoed_listing(&self, package: &str) -> bool {
        self.leap_cves
            .iter()
            .any(|entry| entry.package == package && entry.embargoed)
    }

    /// Replace the per-target update policy (tests).
    pub fn with_policy(mut self, policy: Box<dyn UpdatePolicy + 'a>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Point the Repology limiter and dump fallback at a state dir
    /// (beside the queue file): the daily count and the dump cache
    /// live there, so both survive restarts. Without it the
    /// limiter counts in memory only and the dump fallback is
    /// disabled. `namespace_shadow` is the store fork fixed at
    /// startup: the daemon rebuilds the watcher each cycle
    /// after a reload may have flipped the gate, and a gate
    /// that no longer matches the namespace must write
    /// neither fork — a live daemon flipped to dry reads
    /// Repology state read-only until the restart that opens
    /// the shadow namespace, never seeding shadow state from
    /// the live process.
    pub fn with_repology_state_dir(
        mut self,
        dir: std::path::PathBuf,
        namespace_shadow: bool,
    ) -> Self {
        if !self.dry_run.matches_shadow(namespace_shadow) {
            self.repology.with_read_only_state_dir(dir);
        } else if namespace_shadow {
            self.repology.with_shadow_state_dir(dir);
        } else {
            self.repology.with_state_dir(dir);
        }
        self
    }

    /// The daemon-cycle shape of `with_repology_state_dir`:
    /// the dump handle is shared across cycles and with the
    /// background prefetch thread, so a prefetched dump
    /// answers from the warmed map and no cycle rescans or
    /// downloads it. Lookups stay deferred.
    pub fn with_repology_shared_dump(
        mut self,
        dir: std::path::PathBuf,
        namespace_shadow: bool,
        shared: &crate::collectors::repology_dump::RepologyDump<'a>,
    ) -> Self {
        self.repology = RepologyCollector::with_state_dir_and_shared_dump(
            self.http,
            dir,
            namespace_shadow,
            self.dry_run.matches_shadow(namespace_shadow),
            shared,
        );
        self
    }

    /// Opt in to downloading the Repology dump inside a
    /// lookup: the operator-invoked one-shot check only,
    /// never a daemon poll cycle.
    pub fn allow_inline_repology_download(mut self) -> Self {
        self.repology.allow_inline_download();
        self
    }

    /// The Repology dump download policy this watcher's
    /// lookups run under: deferred for daemon cycles,
    /// inline only for the operator-invoked one-shot check.
    pub fn repology_download_policy(&self) -> crate::collectors::repology_dump::DumpDownloadPolicy {
        self.repology.dump_download_policy()
    }

    /// Check one package. Returns a QueueEntry, or None when it is up to
    /// date, unconfirmed, or when a version is unavailable. In dry-run,
    /// prints what it WOULD queue and returns the entry (the caller
    /// decides whether to persist it; the queue also consults dry-run).
    ///
    /// Per-package overrides do not apply here: the single-package
    /// check has no sweep to read them from and no lockstep partner
    /// to compare against. The sweep (`check_packages`) applies them.
    pub fn check_package(&self, package: &str) -> Result<PackageCheck, WatchError> {
        let target = self.targets.first().cloned().unwrap_or_default();
        // A git-maintained Leap package lives in its
        // component project, not the Leap project: where
        // the sweep would read the maintained set (testing
        // mode, or the maintained bound), the single check
        // spends the same read, so it reads the component
        // the sweep would. Without the read (neither mode,
        // no Gitea client, an unjudgeable set) the check
        // reads the Leap project itself, as the sweep does
        // on an unjudgeable set.
        let component_projects: Vec<String> = if (self.testing_mode
            || matches!(self.leap_scope_bound, LeapScopeBound::Maintained { .. }))
            && target.is_git_maintained()
            && !crate::error::auth_rejection_noted()
        {
            match self.derive_maintained_scope(&target, &[package]).1 {
                Ok(set) => set.get(package).cloned().unwrap_or_default(),
                Err(_) => Vec::new(),
            }
        } else {
            Vec::new()
        };
        let check = self.check_in_sweep(
            &target,
            package,
            &DistrowatchSweep::default(),
            None,
            &CredentialSettle::new(),
            &[],
            None,
            &component_projects,
        )?;
        // The single-package check has no sweep filter after it, so
        // the queue decision is final here: report it now. The sweep
        // reports its decisions only after lockstep (see
        // `check_packages`), so a dropped entry never prints a
        // "would queue" it does not keep.
        if let Some(entry) = &check.entry {
            self.dry_run.note(&would_queue_note(entry));
        }
        Ok(check)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn check_in_sweep(
        &self,
        target: &Target,
        package: &str,
        sweep: &DistrowatchSweep,
        package_override: Option<&PackageOverride>,
        settle: &CredentialSettle,
        discovered: &[LeapCve],
        // The refusal of this package's public Leap work
        // (the maintained bound, or the operator skip), when
        // the sweep gate refused it but an embargoed listing
        // still checks so its hold lands: the public
        // listings (operator and discovered) are suppressed
        // under the refusal, and the reason rides a note.
        // `None` on every other path — a refused package
        // with no embargoed listing never reaches the check
        // at all.
        public_refusal: Option<&PublicRefusal>,
        // The component projects the maintained set records
        // this package in for a git-maintained Leap target:
        // the spec and changelog read there, not in the
        // Leap project most maintained packages do not
        // exist in. Empty on every other path (Factory, an
        // unjudgeable set): the target's own project is read,
        // as before.
        component_projects: &[String],
    ) -> Result<PackageCheck, WatchError> {
        // An unmaintained Leap release fails loudly before any
        // network I/O, so no rate-limited collector requests are
        // burned (and no package names disclosed) for a refused
        // target. A maintained Leap target checks only packages
        // with a listed CVE: routine bumps are not Leap
        // maintenance, so an unlisted package is not probed and
        // the suppression notes instead of passing silently.
        let project = target.obs_project();
        let read_projects: Vec<String> =
            if target.is_git_maintained() && !component_projects.is_empty() {
                component_projects.to_vec()
            } else {
                vec![project.clone()]
            };
        let shipped_label = match target {
            Target::Factory => "Factory".to_string(),
            Target::Leap { version } => format!("Leap {version}"),
        };
        // An embargoed listing holds the package on every
        // target: a Factory routine bump for the same package
        // could carry the embargoed fix or its changelog text
        // to a public surface, so the Factory check queues
        // nothing while the marking stands. The Leap check
        // queues the held entry; removing the marking after
        // disclosure releases both.
        if !target.is_leap()
            && self
                .leap_cves
                .iter()
                .any(|entry| entry.package == package && entry.embargoed)
        {
            let note = WatcherNote {
                package: package.to_string(),
                override_applied: OverrideKind::Leap,
                reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
            };
            // Redacted: the dry-run log names no package
            // carrying an undisclosed CVE.
            self.dry_run.note(&format!(
                "would-skip: {}",
                crate::queue::EMBARGO_HOLD_REASON
            ));
            return Ok(PackageCheck {
                entry: None,
                outcomes: Vec::new(),
                probed: false,
                confirm_error: None,
                confirm_auth_rejected: false,
                notes: vec![note],
                held_notes: Vec::new(),
                authoritative_lost: false,
                authoritative_no_stable: false,
                unread_embargo: false,
                csaf: Vec::new(),
            });
        }
        let mut listed_cves: Vec<CveId> = Vec::new();
        let mut listed_embargoed_cves: Vec<CveId> = Vec::new();
        if target.is_leap() {
            if !target.is_implemented() {
                return Err(WatchError::LeapNotMaintained);
            }
            for entry in self.leap_cves.iter().filter(|e| e.package == package) {
                let cve = CveId::parse(&entry.cve).map_err(|_| WatchError::InvalidLeapCve)?;
                if entry.embargoed {
                    listed_embargoed_cves.push(cve);
                } else if public_refusal.is_none() {
                    listed_cves.push(cve);
                }
            }
            // CSAF-discovered listings for this target join
            // the operator list for this check: public,
            // exact `known_affected` hits for an explicit
            // sweep package, judged by the same changelog
            // rule. Admission already excluded embargoed
            // packages and operator-listed duplicates.
            if public_refusal.is_none() {
                for entry in discovered.iter().filter(|e| e.package == package) {
                    let cve = CveId::parse(&entry.cve).map_err(|_| WatchError::InvalidLeapCve)?;
                    if !listed_cves.contains(&cve) {
                        listed_cves.push(cve);
                    }
                }
            }
            if listed_cves.is_empty() && listed_embargoed_cves.is_empty() {
                let note = WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Leap,
                    reason: format!(
                        "no leap_cves entry for {package}; not checked for {shipped_label} security updates"
                    ),
                };
                self.dry_run
                    .note(&format!("would-skip {package}: {}", note.reason));
                return Ok(PackageCheck {
                    entry: None,
                    outcomes: Vec::new(),
                    probed: false,
                    confirm_error: None,
                    confirm_auth_rejected: false,
                    notes: vec![note],
                    held_notes: Vec::new(),
                    authoritative_lost: false,
                    authoritative_no_stable: false,
                    unread_embargo: false,
                    csaf: Vec::new(),
                });
            }
        }

        // Fetch the spec once per read project: the shipped
        // version and the upstream resolution (`URL:` /
        // `Source0:`) both read it. A git-maintained Leap
        // package recorded in several components must ship
        // one version across them — differing versions
        // leave which copy the release ships unjudgeable,
        // so the check refuses rather than queueing
        // against a guessed shipped version. When a spec
        // is unavailable (404), the collector calls below
        // are wasted work.
        let mut specs: Vec<String> = Vec::new();
        let mut shipped_version: Option<Option<String>> = None;
        for read_project in &read_projects {
            let component_spec = self.factory.get_spec_from(read_project, package)?;
            let version = parse_spec_version(&component_spec);
            match &shipped_version {
                None => shipped_version = Some(version),
                Some(known) if *known != version => {
                    return Err(WatchError::LeapComponentVersionMismatch);
                }
                Some(_) => {}
            }
            specs.push(component_spec);
        }
        let factory_version = match shipped_version.flatten() {
            Some(version) => version,
            None => {
                // A public refusal standing over this package
                // still notes here: the early return must not
                // drop the reason its public work was
                // suppressed. Dry-run redacted, as everywhere
                // the refusal notes.
                let mut notes: Vec<WatcherNote> = public_refusal
                    .map(|refusal| {
                        self.dry_run.note(refusal.dry_note);
                        refusal.note(package)
                    })
                    .into_iter()
                    .collect();
                // An embargoed listing fails closed here too:
                // the return runs before the changelog read,
                // so the embargoed state is unread and the
                // held entry still lands — empty versions and
                // no CVE ids, as the sweep error arm queues
                // it — beside its hold note. A refusal never
                // suppresses the hold, and a versionless spec
                // never drops it.
                let entry = if listed_embargoed_cves.is_empty() {
                    None
                } else {
                    notes.push(WatcherNote {
                        package: package.to_string(),
                        override_applied: OverrideKind::Leap,
                        reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
                    });
                    let mut entry = QueueEntry::new(package, "", "", "leap-cves");
                    entry.target = target.clone();
                    entry.kind = UpdateKind::Security;
                    entry.embargoed = true;
                    Some(entry)
                };
                return Ok(PackageCheck {
                    entry,
                    outcomes: Vec::new(),
                    probed: false,
                    confirm_error: None,
                    confirm_auth_rejected: false,
                    notes,
                    held_notes: Vec::new(),
                    authoritative_lost: false,
                    authoritative_no_stable: false,
                    unread_embargo: !listed_embargoed_cves.is_empty(),
                    csaf: Vec::new(),
                });
            }
        };

        // The Leap changelog decides the backport question: a
        // listed CVE it names is fixed on this release. The
        // read fails closed — an unread changelog queues
        // nothing, never a security entry on unknown state.
        // The per-target policy is built here, per package;
        // a policy set through `with_policy` replaces it.
        let leap_policy = if target.is_leap() {
            // Every component changelog decides: a CVE one
            // component names and another does not is
            // unfixed in the other component's copy.
            let mut changelogs = Vec::new();
            for read_project in &read_projects {
                changelogs.push(self.factory.get_changes_from(read_project, package)?);
            }
            Some(LeapPolicy::from_changelogs(
                listed_cves,
                listed_embargoed_cves,
                &changelogs,
            ))
        } else {
            None
        };
        // The refusal note for the suppressed public part,
        // when one stands. The dry-run line is redacted:
        // the package carries an embargoed listing, so no
        // log surface names it.
        let refusal_note = public_refusal.map(|refusal| {
            self.dry_run.note(refusal.dry_note);
            refusal.note(package)
        });
        // An embargoed CVE the changelog does not name holds
        // the package's whole Leap work, public CVEs included:
        // it is not disclosed, every filing surface (OBS
        // incident, Gitea pull request, `.changes` naming the
        // CVE) is public, and no private surface is proven —
        // so the entry queues held and files nothing, before
        // any collector probes a public source for it. The
        // entry carries no CVE id: embargoed detail stays in
        // the operator config, never on a queue, log, or
        // notification surface. Removing the marking after
        // disclosure (a restart: the reload boundary holds
        // `leap_cves`) lets the public path queue it.
        if let Some(leap_policy) = &leap_policy
            && leap_policy.embargoed_unfixed()
        {
            let mut entry =
                QueueEntry::new(package, &factory_version, &factory_version, "leap-cves");
            entry.target = target.clone();
            entry.kind = UpdateKind::Security;
            entry.embargoed = true;
            let note = WatcherNote {
                package: package.to_string(),
                override_applied: OverrideKind::Leap,
                reason: crate::queue::EMBARGO_HOLD_REASON.to_string(),
            };
            self.dry_run.note(&would_queue_note(&entry));
            let mut notes = vec![note];
            notes.extend(refusal_note);
            return Ok(PackageCheck {
                entry: Some(entry),
                outcomes: Vec::new(),
                probed: false,
                confirm_error: None,
                confirm_auth_rejected: false,
                notes,
                held_notes: Vec::new(),
                authoritative_lost: false,
                authoritative_no_stable: false,
                unread_embargo: false,
                csaf: Vec::new(),
            });
        }
        // Under a public refusal with the embargoed CVE
        // already named in the changelog, no hold fires and
        // the public part stays suppressed: nothing queues
        // and no collector probes a public source for the
        // refused package.
        if let Some(note) = refusal_note {
            return Ok(PackageCheck {
                entry: None,
                outcomes: Vec::new(),
                probed: false,
                confirm_error: None,
                confirm_auth_rejected: false,
                notes: vec![note],
                held_notes: Vec::new(),
                authoritative_lost: false,
                authoritative_no_stable: false,
                unread_embargo: false,
                csaf: Vec::new(),
            });
        }
        // CSAF corroboration for the unfixed public CVEs:
        // evidence beside the changelog rule, fetched per
        // listed public CVE from the CVE-keyed SUSE CSAF/VEX
        // tree. It runs only here — after the embargoed hold
        // above, so an embargoed package fetches nothing
        // public and no embargoed id reaches the tree — and
        // only under the built-in Leap policy. The verdict
        // never queues or suppresses: the operator listing
        // and the changelog decide, corroborated or not.
        // Discovery admission stays inside the maintained
        // set of a swept release.
        let csaf_corroborations: Vec<CsafCorroboration> = if self.policy.is_none() {
            match (&leap_policy, target.leap_version()) {
                (Some(leap_policy), Some(version)) => leap_policy
                    .unfixed()
                    .iter()
                    .map(|cve| CsafCorroboration {
                        package: package.to_string(),
                        leap_version: version.to_string(),
                        cve: cve.as_str().to_string(),
                        verdict: csaf_corroborate(self.http, version, package, cve),
                    })
                    .collect(),
                _ => Vec::new(),
            }
        } else {
            Vec::new()
        };
        // The Leap-only entry: a listed public CVE absent from
        // the changelog is Leap work at the shipped version
        // even when no newer upstream exists and Factory has
        // no entry for it (the fix is a backport, or an SLE /
        // Leap-only fix Factory does not know yet). It queues
        // wherever the candidate path below would queue
        // nothing; a confirmed newer candidate still queues
        // the candidate entry instead, unchanged. A custom
        // policy replaces the Leap decision whole, this entry
        // included.
        let leap_only_entry: Option<QueueEntry> = if self.policy.is_none() {
            leap_policy.as_ref().and_then(|leap_policy| {
                if leap_policy.unfixed().is_empty() {
                    None
                } else {
                    let mut entry =
                        QueueEntry::new(package, &factory_version, &factory_version, "leap-cves");
                    entry.target = target.clone();
                    entry.kind = UpdateKind::Security;
                    entry.cves = leap_policy
                        .unfixed()
                        .iter()
                        .map(|cve| cve.as_str().to_string())
                        .collect();
                    Some(entry)
                }
            })
        } else {
            None
        };
        let factory_policy = FactoryPolicy;
        let policy: &dyn UpdatePolicy = match (&self.policy, &leap_policy) {
            (Some(policy), _) => policy.as_ref(),
            (None, Some(leap_policy)) => leap_policy,
            (None, None) => &factory_policy,
        };

        // The authoritative upstream for this package, from the spec.
        // A pinned-snapshot package whose spec resolves to nothing
        // falls back to the `_service` obs_scm URL. A missing
        // `_service` (404) just means no fallback; any other
        // lookup failure fails the check — the forge date veto it
        // would have wired is unknown, so the package must report
        // as partial coverage, never silently queue without it.
        // Only a pinned snapshot triggers the fetch: its `Source0:`
        // is a bare local filename (the service-generated tarball),
        // so an ordinary package with a homepage `URL:` and a
        // remote tarball `Source0:` never pays an authenticated
        // OBS `_service` read per sweep for a file that is almost
        // always a 404.
        // Upstream resolution reads every component spec:
        // the first that resolves wins, so a component
        // whose spec names no upstream does not hide the
        // upstream another component declares. The parsed
        // sources stay aligned with `read_projects` (one
        // spec was read per project, in order), so local
        // `Source0:` eligibility is retained per component
        // for the `_service` fallback below: a first
        // component with no `Source0:` must not hide a
        // later component's local snapshot.
        let component_sources: Vec<_> = specs
            .iter()
            .map(|component_spec| parse_spec_sources(component_spec))
            .collect();
        let mut resolution = resolve_upstream(None, None);
        for sources in &component_sources {
            let component_resolution =
                resolve_upstream(sources.url.as_deref(), sources.source0.as_deref());
            if component_resolution.registry.is_some() || component_resolution.forge.is_some() {
                resolution = component_resolution;
                break;
            }
        }
        // The `_service` read serves two judges: the forge
        // fallback above, when the spec resolves to nothing,
        // and — on Factory — the git-snapshot probe, which
        // runs whenever a component carries a local
        // `Source0:`, whether or not the spec already named
        // a forge: a snapshot package's `URL:` naming its
        // forge must not hide the manual service that
        // generates its tarball. A missing `_service` (404)
        // means neither judge has a service; any other
        // lookup failure fails the check — the snapshot
        // judgement (and the date veto the fallback wires)
        // is unknown, so the package reports partial
        // coverage, never silently queues without it. A
        // component without a local `Source0:` never pays
        // the read, and neither does a resolved package
        // whose shipped version is not snapshot-shaped:
        // the probe could only reject it, so an ordinary
        // local-tarball package keeps its pre-snapshot
        // read surface and a broken `_service` cannot fail
        // its check.
        let factory_target = matches!(target, Target::Factory);
        let mut service_texts: Vec<String> = Vec::new();
        if resolution.registry.is_none() && resolution.forge.is_none()
            || factory_target
                && crate::collectors::git_snapshot::shipped_is_snapshot_shaped(&factory_version)
        {
            for (read_project, sources) in read_projects.iter().zip(&component_sources) {
                if !sources.source0.as_deref().is_some_and(is_local_source0) {
                    continue;
                }
                match self.factory.get_service_from(read_project, package) {
                    Ok(service) => {
                        if resolution.registry.is_none()
                            && resolution.forge.is_none()
                            && let Some(scm_url) =
                                crate::collectors::source0::service_scm_url(&service)
                        {
                            resolution = resolve_upstream(Some(&scm_url), None);
                            if !factory_target {
                                break;
                            }
                        }
                        service_texts.push(service);
                    }
                    Err(e) if e.kind() == geectl::error::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        // The git-snapshot probe (Factory only): differing
        // `_service` definitions across components leave
        // which snapshot ships unjudgeable, so they reject
        // like any other unjudgeable shape.
        let snapshot_probe = if factory_target && !service_texts.is_empty() {
            if service_texts.iter().any(|text| text != &service_texts[0]) {
                crate::collectors::git_snapshot::GitSnapshotProbe {
                    candidate: None,
                    outcome: Some(CollectorOutcome {
                        name: GIT_SNAPSHOT_COLLECTOR,
                        read: CollectorRead::NotFound,
                    }),
                    note: Some(
                        "git-snapshot: component _service definitions differ; not judged"
                            .to_string(),
                    ),
                }
            } else {
                probe_git_snapshot(
                    self.http,
                    &service_texts[0],
                    &factory_version,
                    self.git_snapshot_min_age_days,
                    self.forge_tokens.github(),
                    &|host| self.forge_tokens.gitlab(host),
                    settle,
                )
            }
        } else {
            crate::collectors::git_snapshot::GitSnapshotProbe {
                candidate: None,
                outcome: None,
                note: None,
            }
        };
        let snapshot_lost = snapshot_probe
            .outcome
            .as_ref()
            .is_some_and(|outcome| matches!(outcome.read, CollectorRead::Lost(_)));
        let snapshot_note = snapshot_probe.note.map(|reason| WatcherNote {
            package: package.to_string(),
            override_applied: OverrideKind::GitSnapshot,
            reason,
        });
        let registry = resolution.registry.clone();
        let track = package_override.and_then(|entry| entry.track.as_ref());
        // The track's forge builds a per-package upstream checker:
        // the attached checker is the generic one, the track names
        // the repo to confirm against, so the track wins. The
        // checker borrows the watcher's HTTP client, so it lives
        // only for this check.
        let forge_checker = track.and_then(|track| track.repo.as_ref()).map(|repo| {
            GithubReleasesChecker::new(self.http, repo)
                .with_token(self.forge_tokens.github())
                .with_credential_settle(settle.clone())
        });
        // The upstream checker for the resolved forge (GitHub, GitLab):
        // the production watcher wires it per package, so the date
        // veto runs here and not only in tests. A watcher-level
        // checker (injected by tests) is the fallback when the spec
        // names no forge.
        let resolved_checker: Option<Box<dyn UpstreamChecker + 'a>> = match &resolution.forge {
            Some(Forge::GitHub { owner, repo }) => Some(Box::new(
                GithubReleasesChecker::new(self.http, &format!("{owner}/{repo}"))
                    .with_token(self.forge_tokens.github())
                    .with_credential_settle(settle.clone()),
            )),
            Some(Forge::GitLab { host, project }) => Some(Box::new(
                GitlabTagsChecker::new(self.http, host, project)
                    .with_token(self.forge_tokens.gitlab(host))
                    .with_credential_settle(settle.clone()),
            )),
            _ => None,
        };
        // Checker precedence: the track's forge is the explicit
        // operator override, the spec-resolved forge is the
        // package's declared upstream, and the watcher-injected
        // checker is the generic fallback.
        let upstream_ref: Option<&dyn UpstreamChecker> =
            match (&forge_checker, &resolved_checker, &self.upstream) {
                (Some(checker), _, _) => Some(checker),
                (None, Some(checker), _) => Some(checker.as_ref()),
                (None, None, Some(checker)) => Some(checker.as_ref()),
                (None, None, None) => None,
            };
        // The track's tag selector, when it names one: only the
        // checker path confirms a tracked package (see
        // `confirmed_candidate`) — a registry-decided candidate is
        // not gated by it: the registry's latest stable is the
        // consumable release by definition, so no tag stream
        // applies.
        let tag_filter = track.and_then(tag_filter_for);
        // A note is a would-skip line in dry-run too: the plan names
        // what the override suppressed, like the date veto below.
        // Live mode records nothing here; the note rides the feed
        // instead.
        let dry_note = |note: &WatcherNote| {
            self.dry_run
                .note(&format!("would-skip {package}: {}", note.reason));
        };
        // A candidate-path suppression (lost registry, no stable
        // release, unconfirmed, date veto, pin, no newer
        // candidate) queues the Leap-only entry instead when one
        // stands: the listed public CVE is the work, and none of
        // those public-source verdicts unlists it. The
        // suppression notes then ride held, like the candidate
        // entry's, and print only if a later filter drops the
        // entry; with no Leap-only entry they print and ride
        // `notes` exactly as before.
        let fallback = |notes: Vec<WatcherNote>| match &leap_only_entry {
            Some(entry) => (Some(entry.clone()), Vec::new(), notes),
            None => {
                for note in &notes {
                    dry_note(note);
                }
                (None, notes, Vec::new())
            }
        };

        // The registry collector that runs: a track naming pypi,
        // npm or crates.io, else the spec's `Source0:` registry —
        // a `_service` tar_scm package has a local
        // `Source0:` naming no registry, so without the track no
        // collector originates its candidate and the forge checker
        // has nothing to confirm. The track registry is queried
        // by package name; it selects the candidate below, it
        // does not become the deciding registry (confirmation
        // still needs corroboration or the forge checker).
        let track_registry = match track.and_then(|track| track.registry.as_deref()) {
            Some("crates") => Some(Forge::Crates {
                name: package.to_string(),
            }),
            Some("npm") => Some(Forge::Npm {
                name: package.to_string(),
            }),
            Some("pypi") => Some(Forge::Pypi {
                name: crate::collectors::pypi_name(package).unwrap_or_else(|| package.to_string()),
            }),
            _ => None,
        };
        // A track naming a different registry than `Source0:`
        // routes around it: the tracked collector must run, or
        // the partition below keeps an always-empty set and the
        // track is a silent no-op. Same registry: the `Source0:`
        // name wins over the package-name guess.
        let collect_registry = match (&registry, &track_registry) {
            (Some(source0), Some(tracked)) if source0.kind_name() != tracked.kind_name() => {
                Some(tracked.clone())
            }
            _ => registry.clone().or(track_registry),
        };
        let (mut candidates, mut outcomes) = match self.http.for_parallel_gets() {
            Some(http) => collect_parallel(
                http,
                &self.repology,
                package,
                sweep,
                collect_registry.as_ref(),
            ),
            None => {
                let collectors = collectors_with_distrowatch(
                    self.http,
                    package,
                    DistrowatchCollector::for_sweep(self.http, sweep),
                    &self.repology,
                    collect_registry.as_ref(),
                );
                crate::collectors::collect_outcomes(package, &collectors)
            }
        };
        // The snapshot candidate joins the collectors'
        // candidates, so the track partition below selects
        // or drops it like any other collector's; its
        // outcome joins theirs, so a lost HEAD read names
        // the source in coverage.
        if let Some(candidate) = snapshot_probe.candidate {
            candidates.push(candidate);
        }
        if let Some(outcome) = snapshot_probe.outcome {
            outcomes.push(outcome);
        }
        // A registry track selects the candidate: only that
        // collector's candidate may queue. The other collectors
        // still corroborate it — a same-version agreement confirms
        // the tracked candidate (see `confirmed_candidate`), so a
        // single-source registry track is not unconfirmable. The
        // dropped candidates never queue: the tracked candidate
        // stays primary, and with no tracked candidate nothing
        // confirms. A dropped candidate newer than Factory is noted
        // below — never silently dropped — but only when nothing
        // queues: an entry means the track did not suppress the
        // outcome.
        let mut dropped: Vec<Candidate> = Vec::new();
        if let Some(registry) = track.and_then(|track| track.registry.as_ref()) {
            let (kept, cut): (Vec<Candidate>, Vec<Candidate>) = candidates
                .into_iter()
                .partition(|candidate| candidate.collector == registry);
            candidates = kept;
            dropped = cut;
        }
        // A dropped candidate that agrees with a tracked version
        // corroborated it — it was not ignored, so it is never the
        // note. Only a dropped candidate the track actually passed
        // over is named, and the note names the newest one: the
        // first in priority order may be stale beside a newer
        // candidate the track also passed over.
        let corroborated = |version: &str| {
            candidates.iter().any(|tracked| {
                versions_equal(
                    strip_version_prefix(&tracked.version),
                    strip_version_prefix(version),
                )
            })
        };
        let registry_note = newest_candidate(dropped.iter().filter(|candidate| {
            policy
                .needs_update(&factory_version, &candidate.version)
                && !corroborated(&candidate.version)
        }))
            .map(|candidate| {
                let registry = track
                    .and_then(|track| track.registry.as_ref())
                    .map(String::as_str)
                    .unwrap_or_default();
                WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Track,
                    reason: format!(
                        "track registry {registry} ignored candidate {} from {} (newer than {shipped_label} {factory_version})",
                        candidate.version, candidate.collector
                    ),
                }
            });
        // The deciding registry is the `Source0` registry alone:
        // its candidate is the confirmed one (no second source
        // needed), and a lost deciding registry leaves the package
        // undetermined — a forge tag ahead of it is not a release
        // this package can consume, so there is no fallback to the
        // other collectors' candidates. A 404 from the registry is
        // an answer ("no such package there"), not a loss: the
        // normal confirmation flow runs then. Present-but-no-stable
        // is the third case: the registry answered that the package
        // exists with no stable release, so the fallback is vetoed
        // like a loss below — a newer version elsewhere is not a
        // release this package can consume. A track registry
        // never decides: it only selects which candidates may
        // queue (above), and confirmation still needs
        // corroboration or the checker — a tracked candidate with
        // disagreeing collectors confirms nothing. The deciding
        // candidate is searched in the kept candidates, so a track
        // that partitions it away never lets it decide. Its loss
        // does not decide either: when the track selects a
        // different registry, the operator routed around the
        // deciding registry, so its silence leaves nothing
        // undetermined — the tracked collector determines the
        // package, subject to the normal confirmation below.
        // The snapshot candidate decides like the registry
        // candidate: HEAD read directly from the forge the
        // `_service` names is the consumable next snapshot,
        // so no corroboration or date veto applies. It is
        // searched in the kept candidates, so a registry
        // track that partitions it away never lets it
        // decide, and a tag track leaves it to the checker
        // path, which a snapshot version cannot confirm on.
        let snapshot_candidate: Option<Candidate> = if tag_filter.is_none() {
            candidates
                .iter()
                .find(|candidate| candidate.collector == GIT_SNAPSHOT_COLLECTOR)
                .cloned()
        } else {
            None
        };
        // A lost HEAD read leaves the snapshot authority
        // undetermined, like a lost deciding registry: a
        // newer tag candidate is not a snapshot this
        // package can consume, so nothing queues on the
        // fallback. A registry or tag track routes around
        // the snapshot authority and is not blocked by it.
        if snapshot_lost
            && snapshot_candidate.is_none()
            && tag_filter.is_none()
            && track.and_then(|track| track.registry.as_ref()).is_none()
        {
            let notes: Vec<WatcherNote> = registry_note
                .into_iter()
                .chain(snapshot_note.clone())
                .collect();
            let (entry, notes, held_notes) = fallback(notes);
            return Ok(PackageCheck {
                entry,
                outcomes,
                probed: true,
                confirm_error: None,
                confirm_auth_rejected: false,
                notes,
                held_notes,
                authoritative_lost: true,
                authoritative_no_stable: false,
                unread_embargo: false,
                csaf: csaf_corroborations.clone(),
            });
        }
        let deciding_registry: Option<&str> = registry.as_ref().map(|forge| forge.kind_name());
        let mut registry_candidate: Option<Candidate> = None;
        if let Some(registry_name) = deciding_registry {
            // The loss veto respects the track partition too: when
            // the track selects a different registry, the operator
            // routed around the deciding registry. When there is
            // no track registry, or it names the deciding registry
            // itself, the loss still vetoes: the authority the
            // package depends on did not answer.
            let routed_around = track
                .and_then(|track| track.registry.as_ref())
                .is_some_and(|track_registry| track_registry.as_str() != registry_name);
            if !routed_around
                && snapshot_candidate.is_none()
                && outcomes.iter().any(|outcome| {
                    outcome.name == registry_name && matches!(outcome.read, CollectorRead::Lost(_))
                })
            {
                let notes: Vec<WatcherNote> = registry_note
                    .into_iter()
                    .chain(snapshot_note.clone())
                    .collect();
                let (entry, notes, held_notes) = fallback(notes);
                return Ok(PackageCheck {
                    entry,
                    outcomes,
                    probed: true,
                    confirm_error: None,
                    confirm_auth_rejected: false,
                    notes,
                    held_notes,
                    authoritative_lost: true,
                    authoritative_no_stable: false,
                    unread_embargo: false,
                    csaf: csaf_corroborations.clone(),
                });
            }
            // Present-but-no-stable vetoes like a loss, for the same
            // reason: the authority the package depends on answered,
            // and its answer is that there is no stable release to
            // download. A 404 is different — "no such package there"
            // lets the normal confirmation flow run — but a package
            // the registry knows with only prereleases (or only
            // yanked releases) has nothing consumable, so a newer
            // multi-source Repology version must not queue in its
            // place. The veto respects the track partition like the
            // loss veto: when the track selects a different registry,
            // the operator routed around the deciding registry. The
            // package is determined, not lost: the authority
            // answered, so `authoritative_lost` stays false and
            // `authoritative_no_stable` marks it determined even
            // when no other source returned a version. The
            // suppression is named, never silent: when a candidate
            // newer than the shipped version would otherwise have queued, the
            // note says which one the registry's answer blocked.
            if !routed_around
                && snapshot_candidate.is_none()
                && outcomes.iter().any(|outcome| {
                    outcome.name == registry_name && matches!(outcome.read, CollectorRead::NoStable)
                })
            {
                let mut notes: Vec<WatcherNote> = registry_note
                    .into_iter()
                    .chain(snapshot_note.clone())
                    .collect();
                if let Some(primary) =
                    newest_candidate(candidates.iter().filter(|candidate| {
                        policy.needs_update(&factory_version, &candidate.version)
                    }))
                {
                    notes.push(WatcherNote {
                        package: package.to_string(),
                        override_applied: OverrideKind::Registry,
                        reason: format!(
                            "Source0 registry {registry_name} has no stable release; ignoring candidate {} from {} (newer than {shipped_label} {factory_version})",
                            primary.version, primary.collector
                        ),
                    });
                }
                let (entry, notes, held_notes) = fallback(notes);
                return Ok(PackageCheck {
                    entry,
                    outcomes,
                    probed: true,
                    confirm_error: None,
                    confirm_auth_rejected: false,
                    notes,
                    held_notes,
                    authoritative_lost: false,
                    authoritative_no_stable: true,
                    unread_embargo: false,
                    csaf: csaf_corroborations.clone(),
                });
            }
            registry_candidate = candidates
                .iter()
                .find(|candidate| candidate.collector == registry_name)
                .cloned();
        }
        // An upstream confirm error with nothing confirming fails
        // the confirmation: the candidate stays unconfirmed (never
        // queued on a garbage upstream response), and the failure
        // is logged. When an older candidate confirms after the
        // error, the error still rides back in `confirm_error`:
        // the fallback queues, but the possibly-missed newer
        // release stays visible in coverage.
        // The confirmation input is the kept candidates as the only
        // ones that may queue, plus the dropped ones as
        // corroboration only: they can agree with a kept version,
        // never queue in its place — not even when two dropped
        // collectors agree on a newer version among themselves.
        // With no kept candidate nothing is eligible, so nothing
        // confirms. Without a track the dropped list is empty, so
        // every candidate is eligible and corroborates the rest.
        let corroborators: Vec<Candidate> = candidates
            .iter()
            .cloned()
            .chain(dropped.iter().cloned())
            .collect();
        // A real release newer than the snapshot candidate
        // must not be masked by queueing another snapshot:
        // when another collector's candidate is newer than
        // both the shipped version and the snapshot, the
        // snapshot stands down (noted, never silent) and
        // the normal registry/confirmation flow decides.
        let (snapshot_candidate, authority_note) = match &snapshot_candidate {
            Some(snapshot) => {
                let newer = newest_candidate(candidates.iter().filter(|candidate| {
                    candidate.collector != GIT_SNAPSHOT_COLLECTOR
                        && policy.needs_update(&factory_version, &candidate.version)
                        && compare_versions(&candidate.version, &snapshot.version)
                            == std::cmp::Ordering::Greater
                }));
                match newer {
                    Some(newer) => (
                        None,
                        Some(WatcherNote {
                            package: package.to_string(),
                            override_applied: OverrideKind::GitSnapshot,
                            reason: format!(
                                "git-snapshot: snapshot {} suppressed by newer candidate {} from {}; not queued",
                                snapshot.version, newer.version, newer.collector
                            ),
                        }),
                    ),
                    None => (snapshot_candidate, None),
                }
            }
            None => (snapshot_candidate, None),
        };
        let authority_candidate = snapshot_candidate.or(registry_candidate);
        let authority_decided = authority_candidate.is_some();
        let (candidate, mut confirm_error, mut confirm_auth_rejected, tag_note) = if let Some(
            candidate,
        ) =
            authority_candidate
        {
            (candidate, None, false, None)
        } else {
            let confirmation = confirmed_candidate_with_corroboration(
                &candidates,
                &corroborators,
                upstream_ref,
                package,
                tag_filter.as_ref(),
            );
            let confirm_auth_rejected = confirmation
                .deferred_error
                .as_ref()
                .is_some_and(|error| error.is_auth_rejected());
            let confirm_error = confirmation.deferred_error.map(|error| {
                match &confirmation.candidate {
                    Some(candidate) => eprintln!(
                        "warning: upstream confirm failed for {package}: {error}; falling back to confirmed {}",
                        candidate.version
                    ),
                    None => eprintln!(
                        "warning: upstream confirm failed for {package}: {error}; treating as unconfirmed"
                    ),
                }
                error.to_string()
            });
            // The suppression note for the newest candidate the
            // tag stream proved absent, when it is newer than
            // Factory. It rides every no-entry return below —
            // including a confirmed fallback that needs no update
            // or is vetoed by date/pin — so a Some confirmation
            // never silently drops the passed-over candidate. A
            // candidate whose check errored is not in
            // `tag_rejected`: absence is unknown, and the confirm
            // error surfaces instead.
            let tag_note = match (&confirmation.tag_rejected, &tag_filter) {
                (Some(rejected), Some(filter))
                    if policy.needs_update(&factory_version, &rejected.version) =>
                {
                    Some(tag_rejection_note(package, &rejected.version, filter, true))
                }
                _ => None,
            };
            match confirmation.candidate {
                Some(candidate) => (candidate, confirm_error, confirm_auth_rejected, tag_note),
                None => {
                    let mut notes = Vec::new();
                    if let Some(note) = tag_note {
                        notes.push(note);
                    } else if confirm_error.is_none()
                        && upstream_ref.is_none()
                        && let Some(filter) = &tag_filter
                    {
                        // No checker to ask: the newest candidate
                        // is newer than Factory, so the unverifiable
                        // track suppressed an entry worth naming.
                        if let Some(primary) =
                            newest_candidate(candidates.iter().filter(|candidate| {
                                policy.needs_update(&factory_version, &candidate.version)
                            }))
                        {
                            notes.push(tag_rejection_note(
                                package,
                                &primary.version,
                                filter,
                                false,
                            ));
                        }
                    }
                    if let Some(note) = registry_note {
                        notes.push(note);
                    }
                    if let Some(note) = snapshot_note.clone() {
                        notes.push(note);
                    }
                    let (entry, notes, held_notes) = fallback(notes);
                    return Ok(PackageCheck {
                        entry,
                        outcomes,
                        probed: true,
                        confirm_error,
                        confirm_auth_rejected,
                        notes,
                        held_notes,
                        authoritative_lost: false,
                        authoritative_no_stable: false,
                        unread_embargo: false,
                        csaf: csaf_corroborations.clone(),
                    });
                }
            }
        };
        // Normalized once here too: the authority-decided
        // path bypasses `confirmed_candidate`.
        let upstream_version = strip_version_prefix(&candidate.version).to_string();

        if policy.needs_update(&factory_version, &upstream_version) {
            // Date confirmation: a higher version string can
            // be an older release — upstream renumbering (the skill's
            // flowgrind case: packaged 0.8.2 from 2021, tags 0.11/0.12
            // from 2009). When the upstream checker can date both
            // versions and the candidate is not newer by date, it is not
            // an update. Either date unknown (or the date fetch failing)
            // keeps the string verdict: the date check vetoes only on
            // positive evidence. An authority-decided candidate skips
            // the veto: the registry's latest stable (or the
            // snapshot HEAD) is the consumable release by
            // definition.
            if !authority_decided && let Some(checker) = upstream_ref {
                // A tag-tracked package dates its versions on the
                // tracked stream: the untagged lookup strips only
                // a leading `v`, so it never finds a prefixed tag
                // like `rust-v2.0` and the veto silently never
                // fired for those packages.
                let dated = match &tag_filter {
                    Some(filter) => checker.newer_by_date_tagged(
                        package,
                        &upstream_version,
                        &factory_version,
                        filter,
                    ),
                    None => checker.newer_by_date(package, &upstream_version, &factory_version),
                };
                match dated {
                    Ok(Some(false)) => {
                        if leap_only_entry.is_none() {
                            self.dry_run.note(&format!(
                                "would-skip {package}: {upstream_version} is older by release date than {factory_version}"
                            ));
                        }
                        let notes: Vec<WatcherNote> = tag_note
                            .into_iter()
                            .chain(registry_note)
                            .chain(snapshot_note.clone())
                            .chain(authority_note.clone())
                            .collect();
                        let (entry, notes, held_notes) = fallback(notes);
                        return Ok(PackageCheck {
                            entry,
                            outcomes,
                            probed: true,
                            confirm_error: confirm_error.clone(),
                            confirm_auth_rejected,
                            notes,
                            held_notes,
                            authoritative_lost: false,
                            authoritative_no_stable: false,
                            unread_embargo: false,
                            csaf: csaf_corroborations.clone(),
                        });
                    }
                    Ok(Some(true)) | Ok(None) => {}
                    Err(e) => {
                        // Surface like a confirm error: the
                        // string verdict stands, but coverage
                        // reads Partial and a credential answer
                        // trips the sweep auth note — a logged
                        // line alone hid both.
                        eprintln!(
                            "warning: date check failed for {package}: {e}; keeping the string verdict"
                        );
                        confirm_auth_rejected |= e.is_auth_rejected();
                        confirm_error = Some(match confirm_error {
                            Some(existing) => format!("{existing}; date check failed: {e}"),
                            None => format!("date check failed: {e}"),
                        });
                    }
                }
            }
            // A pin caps the version that may queue: a candidate
            // newer than the pin yields a note, not a candidate
            // entry (a Leap-only backport at the shipped version
            // takes no upstream version and still queues). A
            // candidate at or below the pin queues normally.
            // The pin is an operator spelling of the upstream
            // version, so it normalizes like the candidate:
            // `v2.0` caps at 2.0, and the plain candidate at
            // the pin does not read as newer than it.
            if let Some(pin) = package_override.and_then(|entry| entry.pin.as_ref())
                && compare_versions(&upstream_version, strip_version_prefix(pin))
                    == Ordering::Greater
            {
                let note = WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Pin,
                    reason: format!("pinned at {pin}; candidate {upstream_version} not queued"),
                };
                // The registry note rides the feed in `notes`
                // below; it prints here too, so the dry-run plan
                // names both suppressions — a pin that ate the
                // tracked candidate must not hide that the track
                // also passed over a newer candidate. The tag
                // note rides the same way. The pin line prints
                // first, as before; with a Leap-only entry
                // queueing, all three ride held instead.
                let mut notes: Vec<WatcherNote> = tag_note
                    .into_iter()
                    .chain(registry_note)
                    .chain(snapshot_note.clone())
                    .chain(authority_note.clone())
                    .collect();
                let (entry, mut notes, held_notes) = if leap_only_entry.is_none() {
                    dry_note(&note);
                    fallback(notes)
                } else {
                    notes.push(note.clone());
                    fallback(notes)
                };
                if entry.is_none() {
                    notes.push(note);
                }
                return Ok(PackageCheck {
                    entry,
                    outcomes,
                    probed: true,
                    confirm_error: confirm_error.clone(),
                    confirm_auth_rejected,
                    notes,
                    held_notes,
                    authoritative_lost: false,
                    authoritative_no_stable: false,
                    unread_embargo: false,
                    csaf: csaf_corroborations.clone(),
                });
            }
            let mut entry = QueueEntry::new(
                package,
                &factory_version,
                &upstream_version,
                candidate.collector,
            );
            entry.target = target.clone();
            if self.policy.is_none()
                && let Some(leap_policy) = &leap_policy
            {
                entry.kind = UpdateKind::Security;
                entry.cves = leap_policy
                    .unfixed()
                    .iter()
                    .map(|cve| cve.as_str().to_string())
                    .collect();
            }
            // No dry-run note here: the sweep reports queue
            // decisions only after its filters have run (see
            // `check_packages`), and the single-package check
            // reports its own decision (see `check_package`).
            // Printing "would queue" here would lie whenever
            // lockstep then drops the entry. The tag/registry
            // suppression notes are held, not dropped: the sweep
            // emits them if lockstep removes this entry.
            Ok(PackageCheck {
                entry: Some(entry),
                outcomes,
                probed: true,
                confirm_error,
                confirm_auth_rejected,
                notes: authority_note.clone().into_iter().collect(),
                held_notes: tag_note
                    .into_iter()
                    .chain(registry_note)
                    .chain(snapshot_note.clone())
                    .chain(authority_note.clone())
                    .collect(),
                authoritative_lost: false,
                authoritative_no_stable: false,
                unread_embargo: false,
                csaf: csaf_corroborations.clone(),
            })
        } else {
            // The confirmed fallback needs no update: the tag
            // suppression above it is still named, never dropped
            // with the no-entry return. A Leap candidate the
            // changelog already covers notes the landed
            // backport the same way.
            let mut notes: Vec<WatcherNote> = tag_note
                .into_iter()
                .chain(registry_note)
                .chain(snapshot_note.clone())
                .chain(authority_note.clone())
                .chain(authority_note.clone())
                .collect();
            // The backport note is the built-in Leap policy's
            // reason: a custom policy that declines reports
            // through its own decision, never this note.
            if self.policy.is_none()
                && let Some(leap_policy) = &leap_policy
                && leap_policy.unfixed().is_empty()
            {
                notes.push(WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Leap,
                    reason: format!(
                        "{shipped_label} changelog already names every listed public CVE; the backport landed"
                    ),
                });
            }
            let (entry, notes, held_notes) = fallback(notes);
            Ok(PackageCheck {
                entry,
                outcomes,
                probed: true,
                confirm_error,
                confirm_auth_rejected,
                notes,
                held_notes,
                authoritative_lost: false,
                authoritative_no_stable: false,
                unread_embargo: false,
                csaf: csaf_corroborations.clone(),
            })
        }
    }

    /// Check a list of packages. Returns the queue entries found
    /// plus the sweep's coverage: per-package per-source states, the
    /// deduped lost-source warnings, and the verdict. A package whose
    /// check fails (e.g. the Factory spec 404s) is logged and skipped;
    /// one bad package leaves the run going.
    ///
    /// `overrides` are the config's per-package watcher overrides
    /// (see `PackageOverride`): a skipped package is never probed
    /// and yields a note, never an entry — except that a skip
    /// never suppresses an embargoed listing: the embargoed
    /// hold still lands, with the public part suppressed under
    /// the skip; a pinned or tracked
    /// package notes instead of queueing; a lockstep entry survives
    /// only when its partner also has a surviving entry in this sweep.
    /// In dry-run the sweep's queue decisions print only after the
    /// lockstep filter has run, so a dropped entry never prints a
    /// "would queue" — each suppression prints its skip reason.
    /// The notes ride the coverage into the report-only feed, so an
    /// override never silently drops a package. Overrides are read
    /// on every sweep, so editing the config takes effect with no
    /// restart — the daemon's reloaded config flows here each cycle.
    pub fn check_packages(
        &self,
        packages: &[&str],
        overrides: &[PackageOverride],
    ) -> (Vec<QueueEntry>, WatchCoverage) {
        let (entries, coverage, _) = self.check_packages_with_auth(packages, overrides);
        (entries, coverage)
    }

    pub(crate) fn check_packages_with_auth<'p>(
        &self,
        packages: &[&'p str],
        overrides: &[PackageOverride],
    ) -> (Vec<QueueEntry>, WatchCoverage, Option<&'p str>) {
        let mut rejected = None;
        let mut entries = Vec::new();
        let mut notes: Vec<WatcherNote> = Vec::new();
        let mut held_notes: Vec<((Target, String), Vec<WatcherNote>)> = Vec::new();
        let mut checked = 0usize;
        let mut failed: Vec<String> = Vec::new();
        let mut covered = Vec::new();
        let mut lost_sources: Vec<String> = Vec::new();
        let mut undetermined: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        let mut csaf: Vec<CsafCorroboration> = Vec::new();
        // Lost rows group by (source, reason) during the
        // sweep; the warning lines collapse by source after
        // it, once every affected package is known.
        let mut lost_warnings: Vec<(String, String, Vec<String>)> = Vec::new();
        // Upstream-confirm failures collapse to one warning
        // after the sweep, like lost sources: a forge outage
        // confirming nothing is one banner line with package
        // examples, not one line per package.
        let mut confirm_warnings: Vec<(String, String)> = Vec::new();
        let sweep = DistrowatchSweep::default();
        // One credential settle for the whole sweep: a
        // 401/429 forge answer is presented once, not once
        // per package, and a 403 settles only its
        // repository. Fresh per sweep, so a rotated token
        // or reset quota lands next cycle.
        let settle = CredentialSettle::new();
        // The maintained Leap scope, once per Leap target
        // before the sweep: testing mode (discovery
        // admission is scoped by it) or the maintained bound
        // (the set bounds the Leap sweep itself). A noted
        // auth rejection spends no read.
        let maintained_bound = matches!(self.leap_scope_bound, LeapScopeBound::Maintained { .. });
        let (maintained_scope, maintained): (Vec<LeapMaintainedScope>, MaintainedSets) =
            if (self.testing_mode || maintained_bound) && !crate::error::auth_rejection_noted() {
                self.targets
                    .iter()
                    .filter(|target| target.is_leap() && target.is_implemented())
                    .map(|target| {
                        let (scope, set) = self.derive_maintained_scope(target, packages);
                        (scope, (target.clone(), set))
                    })
                    .unzip()
            } else {
                (Vec::new(), Vec::new())
            };
        // One bounded CSAF discovery scan per sweep (testing
        // mode, Leap 16.x target, state wired): admitted
        // hits join the operator list per target below.
        let (csaf_discovery, discovered) = match self.run_csaf_discovery(packages, &maintained) {
            Some((report, discovered)) => (Some(report), discovered),
            None => (None, Vec::new()),
        };
        // The effective sweep: the resolved packages on every
        // target, plus — on the maintained bound only — the
        // listed and discovered Leap packages the resolved
        // list does not name, on their Leap targets only, so
        // the maintained scope never widens the Factory
        // sweep. An embargoed listed package augments the
        // same way: its hold lands even when no derived
        // scope names it.
        let mut effective: Vec<(std::borrow::Cow<'p, str>, Option<Vec<Target>>)> = packages
            .iter()
            .map(|package| (std::borrow::Cow::Borrowed(*package), None))
            .collect();
        if maintained_bound {
            let in_sweep: std::collections::BTreeSet<&str> = packages.iter().copied().collect();
            let leap_targets: Vec<Target> = self
                .targets
                .iter()
                .filter(|target| target.is_leap())
                .cloned()
                .collect();
            let mut augmented: Vec<(String, Vec<Target>)> = Vec::new();
            let mut augment = |package: &str, targets: &[Target]| {
                if in_sweep.contains(package) {
                    return;
                }
                match augmented.iter_mut().find(|(name, _)| name == package) {
                    Some((_, known)) => {
                        for target in targets {
                            if !known.contains(target) {
                                known.push(target.clone());
                            }
                        }
                    }
                    None => augmented.push((package.to_string(), targets.to_vec())),
                }
            };
            for entry in &self.leap_cves {
                augment(&entry.package, &leap_targets);
            }
            for (target, listings) in &discovered {
                for entry in listings {
                    augment(&entry.package, std::slice::from_ref(target));
                }
            }
            effective.extend(
                augmented
                    .into_iter()
                    .map(|(package, targets)| (std::borrow::Cow::Owned(package), Some(targets))),
            );
        }
        for (package_cow, only_targets) in &effective {
            let package: &str = package_cow;
            // A noted auth rejection stops the sweep: every
            // remaining package would present the same
            // rejected credential to Factory.
            if crate::error::auth_rejection_noted() {
                break;
            }
            // A skip never probes the package: no Factory read, no
            // collector calls — and the note carries the reason, so
            // the skip is visible in the feed, never a silent drop.
            // A skipped package is not counted in `checked`, and it
            // is not failed or undetermined either: the sweep did
            // not fail to check it, it was told not to.
            // A skip never suppresses an embargoed listing:
            // the held entry must land (and the Factory check
            // must hold) while the marking stands, skip or not.
            // The embargoed check does not carry the package's
            // public part past the skip either: the skip rides
            // into the Leap check as its public refusal below,
            // suppressing the public listings there.
            let skip_reason: Option<String> =
                override_for(overrides, package).and_then(|entry| entry.skip.clone());
            if let Some(reason) = &skip_reason
                && !self.embargoed_listing(package)
            {
                let note = WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Skip,
                    reason: reason.clone(),
                };
                self.dry_run
                    .note(&format!("would-skip {package}: {reason}"));
                notes.push(note);
                continue;
            }
            let targets: Vec<&Target> = match only_targets {
                Some(only) => only.iter().collect(),
                None => self.targets.iter().collect(),
            };
            // A skipped embargoed package with no Leap target
            // in this sweep has no Leap check to carry the
            // skip note: it rides here instead, redacted —
            // the dry-run plan names no embargoed package.
            if let Some(reason) = &skip_reason
                && !targets.iter().any(|target| target.is_leap())
            {
                self.dry_run
                    .note("would-skip: public work suppressed under the operator skip (redacted)");
                notes.push(WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Skip,
                    reason: reason.clone(),
                });
            }
            for target in targets {
                let target_discovered: &[LeapCve] = discovered
                    .iter()
                    .find(|(known, _)| known == target)
                    .map(|(_, listings)| listings.as_slice())
                    .unwrap_or(&[]);
                // The maintained bound bounds the Leap sweep:
                // a listed or discovered public package
                // outside the maintained set — or under an
                // unjudgeable set — is not checked, and the
                // note says so. An embargoed listing still
                // checks so its hold lands whatever the set
                // says, but it does not carry the package's
                // public part past the refusal: the refusal
                // rides into the check and suppresses the
                // public listings there. An unlisted package
                // is not Leap work either way and skips
                // silently here instead of noting per sweep
                // package.
                // The operator skip is the public refusal on
                // a Leap target (the embargoed listing is
                // what let the package reach the check at
                // all); it wins over a maintained-bound
                // refusal below, as skip wins over every
                // other override field.
                let mut public_refusal: Option<PublicRefusal> = if target.is_leap() {
                    skip_reason.clone().map(PublicRefusal::skip)
                } else {
                    None
                };
                if maintained_bound && target.is_leap() {
                    let listed = self
                        .leap_cves
                        .iter()
                        .any(|entry| entry.package == package && !entry.embargoed)
                        || target_discovered
                            .iter()
                            .any(|entry| entry.package == package);
                    let exclusions = match &self.leap_scope_bound {
                        LeapScopeBound::Maintained { exclusions } => exclusions,
                        _ => unreachable!("maintained_bound checked"),
                    };
                    let version = target.leap_version().unwrap_or_default();
                    let refusal = if exclusions.iter().any(|name| name == package) {
                        Some(format!(
                            "{package} is excluded; not checked for Leap {version} security updates"
                        ))
                    } else {
                        match maintained
                            .iter()
                            .find(|(known, _)| known == target)
                            .map(|(_, set)| set)
                        {
                            Some(Ok(set)) if set.contains_key(package) => None,
                            Some(Ok(_)) => Some(format!(
                                "{package} is not maintained for Leap {version}; not checked for Leap {version} security updates"
                            )),
                            _ => Some(format!(
                                "the maintained Leap {version} scope is unjudgeable; {package} not checked for Leap {version} security updates"
                            )),
                        }
                    };
                    if let Some(reason) = refusal {
                        if self.embargoed_listing(package) {
                            if public_refusal.is_none() {
                                public_refusal = Some(PublicRefusal::maintained(reason));
                            }
                        } else {
                            if listed {
                                self.dry_run
                                    .note(&format!("would-skip {package}: {reason}"));
                                notes.push(WatcherNote {
                                    package: package.to_string(),
                                    override_applied: OverrideKind::Leap,
                                    reason,
                                });
                            }
                            continue;
                        }
                    }
                }
                let component_projects: &[String] = maintained
                    .iter()
                    .find(|(known, _)| known == target)
                    .and_then(|(_, set)| set.as_ref().ok())
                    .and_then(|set| set.get(package))
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                match self.check_in_sweep(
                    target,
                    package,
                    &sweep,
                    override_for(overrides, package),
                    &settle,
                    target_discovered,
                    public_refusal.as_ref(),
                    component_projects,
                ) {
                    Ok(check) => {
                        if let Some(entry) = check.entry {
                            entries.push(entry);
                        }
                        notes.extend(check.notes);
                        csaf.extend(check.csaf);
                        if !check.held_notes.is_empty() {
                            held_notes
                                .push(((target.clone(), package.to_string()), check.held_notes));
                        }
                        if check.unread_embargo {
                            // Unread embargo state (versionless
                            // Leap spec): the held entry queued
                            // above, and the package records
                            // failed like the check error arm —
                            // coverage Partial, never Complete
                            // over state nobody read.
                            failed.push(package.to_string());
                        }
                        if !check.probed {
                            // Not probed: the spec carries no Version
                            // field, so no collector ran for this
                            // package. Skipped, not covered — and not
                            // failed either, never conflated with
                            // a check that errored. (A missing spec
                            // 404s and takes the Err arm below, never
                            // this branch.) The date veto returns after
                            // probing, so a vetoed package counts as
                            // checked.
                            continue;
                        }
                        checked += 1;
                        // An upstream confirm that errored is a coverage
                        // failure, not a clean unconfirmed read: the
                        // candidate could not be confirmed, so the sweep
                        // reports Partial with the failure named — a run
                        // where single-source candidates cannot confirm
                        // never reads Complete with zero entries.
                        let confirm_failed = check.confirm_error.is_some();
                        if let Some(error) = &check.confirm_error {
                            if check.confirm_auth_rejected {
                                crate::error::note_auth_rejection(error.clone());
                            }
                            confirm_warnings.push((package.to_string(), error.clone()));
                        }
                        let mut sources = Vec::new();
                        let mut lost = Vec::new();
                        let mut determined = false;
                        for outcome in &check.outcomes {
                            match &outcome.read {
                                CollectorRead::Ok => {
                                    sources.push((outcome.name.to_string(), SourceState::Ok));
                                    determined = true;
                                }
                                // A 404 is a fact about the source, not a
                                // loss — and not a version: it records Ok
                                // without determining the package.
                                CollectorRead::NotFound => {
                                    sources.push((outcome.name.to_string(), SourceState::Ok));
                                }
                                // Present but no stable release: the source
                                // answered, so it records Ok — and not a
                                // version, so it does not determine the
                                // package, like NotFound.
                                CollectorRead::NoStable => {
                                    sources.push((outcome.name.to_string(), SourceState::Ok));
                                }
                                CollectorRead::Lost(error) => {
                                    if error.is_auth_rejected() {
                                        crate::error::note_auth_rejection(error.to_string());
                                    }
                                    sources.push((outcome.name.to_string(), SourceState::Lost));
                                    lost.push(outcome.name.to_string());
                                    if !lost_sources.iter().any(|name| name == outcome.name) {
                                        lost_sources.push(outcome.name.to_string());
                                    }
                                    match lost_warnings.iter_mut().find(|(name, reason, _)| {
                                        name == outcome.name && reason == &error.to_string()
                                    }) {
                                        Some((_, _, packages)) => {
                                            packages.push(package.to_string());
                                        }
                                        None => lost_warnings.push((
                                            outcome.name.to_string(),
                                            error.to_string(),
                                            vec![package.to_string()],
                                        )),
                                    }
                                }
                            }
                        }
                        // A lost authoritative registry leaves the package
                        // undetermined even when another collector answered:
                        // the registry's version is the only consumable one.
                        // A registry that answered present-but-no-stable
                        // determines the package the other way: the
                        // authority said there is no stable release, so
                        // there is nothing to queue and nothing unknown —
                        // even when no other source returned a version.
                        if (!determined && !check.authoritative_no_stable)
                            || confirm_failed
                            || check.authoritative_lost
                        {
                            undetermined.push(package.to_string());
                        }
                        covered.push(PackageCoverage {
                            target: target.clone(),
                            package: package.to_string(),
                            sources,
                            lost,
                        });
                    }
                    Err(e) => {
                        // Typed only: an OBS auth failure notes
                        // here (the guarded read already noted
                        // it; first note wins), a typed HTTP
                        // auth rejection notes, and no other
                        // error text is re-classified — a plain
                        // failure carrying a 401 status string
                        // presented no credential.
                        match &e {
                            WatchError::Obs(error) => {
                                crate::error::note_geectl_auth_rejection(error);
                            }
                            WatchError::Http(error) if error.is_auth_rejected() => {
                                crate::error::note_auth_rejection(error.to_string());
                            }
                            WatchError::Http(_)
                            | WatchError::LeapNotMaintained
                            | WatchError::InvalidLeapCve
                            | WatchError::LeapComponentVersionMismatch => {}
                        }
                        // A public refusal standing over this
                        // package notes even when the Leap
                        // check errored before its note was
                        // built (spec/changelog read, unmaintained
                        // target, invalid CVE): the suppression
                        // is noted with its reason on the error
                        // path too, dry-run redacted.
                        if let Some(refusal) = &public_refusal {
                            self.dry_run.note(refusal.dry_note);
                            notes.push(refusal.note(package));
                        }
                        if self.embargoed_listing(package) {
                            // Fail closed on unread embargo
                            // state: the held entry lands even
                            // when the Leap check errored, and
                            // the warning names no package.
                            eprintln!(
                                "warning: embargoed check failed (redacted); held entry queued"
                            );
                            if target.is_leap() {
                                let mut entry = QueueEntry::new(package, "", "", "leap-cves");
                                entry.target = target.clone();
                                entry.kind = UpdateKind::Security;
                                entry.embargoed = true;
                                entries.push(entry);
                            }
                        } else {
                            eprintln!("warning: check failed for {package}: {e}; skipping");
                        }
                        failed.push(package.to_string());
                    }
                }
                if crate::error::auth_rejection_noted() {
                    if let std::borrow::Cow::Borrowed(sweep_package) = package_cow {
                        rejected = Some(*sweep_package);
                    }
                    break;
                }
            }
        }
        // A sweep that checked nothing and failed nothing has
        // nothing to report: an empty package list, or specs with
        // no Version field throughout, reads Complete — never a
        // Partial naming nobody. A failed package was determined
        // by no source, so it folds into undetermined whether or
        // not other packages checked: a Factory 404 hiding behind
        // a clean verdict is the silent-complete the gate must
        // never see.
        if confirm_warnings.len() == 1 {
            let (package, error) = &confirm_warnings[0];
            warnings.push(format!(
                "WARNING: upstream confirm failed for {package}: {error}"
            ));
        } else if !confirm_warnings.is_empty() {
            let packages: Vec<String> = confirm_warnings
                .iter()
                .map(|(package, _)| package.clone())
                .collect();
            let mut errors: Vec<&str> = Vec::new();
            for (_, error) in &confirm_warnings {
                if !errors.contains(&error.as_str()) {
                    errors.push(error.as_str());
                }
            }
            let distinct_packages = {
                let mut seen: Vec<&str> = Vec::new();
                for package in &packages {
                    if !seen.contains(&package.as_str()) {
                        seen.push(package.as_str());
                    }
                }
                seen.len()
            };
            let other = if errors.len() > 1 {
                format!(" (+{} other error(s))", errors.len() - 1)
            } else {
                String::new()
            };
            warnings.push(format!(
                "WARNING: upstream confirm failed for {distinct_packages} package(s): \
                 {}: {}{other}",
                crate::discovery::warning_examples(&packages, 5),
                errors[0]
            ));
        }
        warnings.extend(crate::discovery::lost_source_warnings(&lost_warnings));
        // Lockstep: an entry survives only when its partner also
        // has an entry in this sweep. Iterate to a fixed point, so a
        // chain (A with B, B with C, C with no surviving entry) drops B
        // first and then A — one pass would keep A on B's pre-drop
        // entry. A dropped entry notes the missing partner; the
        // package was checked, so its coverage is untouched.
        // Held notes emitted by a drop are tracked apart: they
        // were never dry-printed at check time, so the plan below
        // prints them with the lockstep skip.
        let mut emitted_held: Vec<WatcherNote> = Vec::new();
        loop {
            let have: std::collections::HashSet<(Target, String)> = entries
                .iter()
                .map(|entry| (entry.target.clone(), entry.package.clone()))
                .collect();
            let mut dropped = false;
            let mut dropped_packages: Vec<(Target, String)> = Vec::new();
            entries.retain(|entry| {
                // An embargoed held entry never drops for a
                // missing lockstep partner: the hold stands
                // until disclosure, partner or not.
                if entry.embargoed {
                    return true;
                }
                let Some(partner) = override_for(overrides, &entry.package)
                    .and_then(|entry| entry.lockstep_with.as_ref())
                else {
                    return true;
                };
                if have.contains(&(entry.target.clone(), partner.clone())) {
                    return true;
                }
                notes.push(WatcherNote {
                    package: entry.package.clone(),
                    override_applied: OverrideKind::Lockstep,
                    reason: format!(
                        "lockstep partner {partner} has no surviving entry in this sweep"
                    ),
                });
                dropped = true;
                dropped_packages.push((entry.target.clone(), entry.package.clone()));
                false
            });
            // A dropped entry held its suppression notes back
            // because it queued; with the entry gone, nothing
            // queues, so they are emitted now.
            for package in &dropped_packages {
                if let Some((_, held)) = held_notes.iter().find(|(name, _)| name == package) {
                    notes.extend(held.iter().cloned());
                    emitted_held.extend(held.iter().cloned());
                }
            }
            if !dropped {
                break;
            }
        }
        // Lockstep notes append after the per-package notes, so sort
        // back to package order before the coverage leaves: the
        // feed reports notes in package order. Stable, so a
        // package with two notes keeps their order.
        notes.sort_by(|a, b| a.package.cmp(&b.package));
        // A note carries no target, so the identical note
        // one suppression emits per target (the operator
        // skip over several Leap releases, the embargo
        // hold) duplicates in the coverage and the feed it
        // rides: keep the first, drop exact repeats. A
        // refusal whose reason names its release (the
        // maintained bound) stays per target, as it should.
        let mut seen_notes: std::collections::HashSet<(String, OverrideKind, String)> =
            std::collections::HashSet::new();
        notes.retain(|note| {
            seen_notes.insert((
                note.package.clone(),
                note.override_applied,
                note.reason.clone(),
            ))
        });
        // The dry-run plan reports sweep queue decisions only now,
        // once every filter has run: a "would queue" printed when
        // the candidate was found lies when lockstep then drops the
        // entry (A requires B, B has no surviving entry — the sweep
        // removes A but the dry run still said it would queue A).
        // Each surviving entry prints its queue decision; each
        // suppression prints its skip reason, in the same package
        // order as the notes above.
        let mut decisions: Vec<(&str, String)> = entries
            .iter()
            .map(|entry| (entry.package.as_str(), would_queue_note(entry)))
            .collect();
        decisions.extend(
            notes
                .iter()
                .filter(|note| note.override_applied == OverrideKind::Lockstep)
                .chain(emitted_held.iter())
                .map(|note| {
                    (
                        note.package.as_str(),
                        format!("would-skip {}: {}", note.package, note.reason),
                    )
                }),
        );
        decisions.sort_by_key(|(a, _)| *a);
        for (_, decision) in &decisions {
            self.dry_run.note(decision);
        }
        undetermined.extend(failed.iter().cloned());
        let verdict = if lost_sources.is_empty() && undetermined.is_empty() {
            CoverageVerdict::Complete
        } else {
            CoverageVerdict::Partial {
                lost: lost_sources,
                undetermined,
            }
        };
        (
            entries,
            WatchCoverage {
                checked,
                scope_packages: effective.len(),
                packages: covered,
                warnings,
                failed,
                verdict,
                notes,
                csaf,
                maintained_scope,
                csaf_discovery,
            },
            rejected,
        )
    }
}

/// The dry-run line for a queue decision: package, versions,
/// source, and the kind suffix. One formatter for both reporters
/// — the single-package check and the sweep, which reports its
/// decisions only after its filters have run.
pub(crate) fn would_queue_note(entry: &QueueEntry) -> String {
    // An embargoed entry's dry-run line names no package,
    // version, or CVE: the log is not an operator-only surface
    // by construction, and embargoed detail must not reach it.
    if entry.embargoed {
        return format!(
            "would queue: embargoed security update held until disclosure ({})",
            entry.target
        );
    }
    let kind_suffix = match entry.kind {
        UpdateKind::Security => " (security)",
        UpdateKind::Hotfix => " (hotfix)",
        UpdateKind::Routine => "",
    };
    let target_suffix = match &entry.target {
        Target::Factory => String::new(),
        Target::Leap { .. } => format!(" ({})", entry.target),
    };
    format!(
        "would queue: {} {} -> {} (source: {}){}{}",
        entry.package,
        entry.factory_version,
        entry.upstream_version,
        entry.source,
        kind_suffix,
        target_suffix
    )
}

/// The override for `package`, if `overrides` names one. One
/// override per package, so the first match is the only match.
pub(crate) fn override_for<'a>(
    overrides: &'a [PackageOverride],
    package: &str,
) -> Option<&'a PackageOverride> {
    overrides.iter().find(|entry| entry.package == package)
}

/// The tag selector a track names, if it names one. A regex that
/// fails to compile is unreachable — config load compiles it —
/// and degrades to a filter matching nothing, never to no filter
/// (no filter would let the candidate confirm on the collector
/// shortcuts).
pub(crate) fn tag_filter_for(track: &Track) -> Option<TagFilter> {
    if let Some(prefix) = &track.tag_prefix {
        Some(TagFilter::Prefix(prefix.clone()))
    } else if let Some(pattern) = &track.tag_regex {
        let regex = regex::Regex::new(pattern).unwrap_or_else(|_| regex::Regex::new("$^").unwrap());
        Some(TagFilter::Regex(regex))
    } else {
        None
    }
}

/// The note for a candidate the tag track rejected: the stream had
/// no tag for the version, or there was no checker to ask.
pub(crate) fn tag_rejection_note(
    package: &str,
    version: &str,
    filter: &TagFilter,
    has_checker: bool,
) -> WatcherNote {
    let reason = if has_checker {
        match filter {
            TagFilter::Prefix(prefix) => {
                format!("no release for {version} on the {prefix} tag stream")
            }
            TagFilter::Regex(pattern) => {
                format!("no release for {version} matching the {pattern} tag stream")
            }
        }
    } else {
        match filter {
            TagFilter::Prefix(prefix) => format!(
                "track tag_prefix {prefix} cannot be verified: no upstream checker is configured"
            ),
            TagFilter::Regex(pattern) => format!(
                "track tag_regex {pattern} cannot be verified: no upstream checker is configured"
            ),
        }
    };
    WatcherNote {
        package: package.to_string(),
        override_applied: OverrideKind::Track,
        reason,
    }
}

/// The newest candidate by `compare_versions`, stable-shaped
/// candidates first (a prerelease-shaped candidate never
/// outranks a stable one, as in `confirmed_candidate`),
/// priority order breaking ties. Notes name this candidate,
/// never merely the first in priority order: a stale primary
/// beside a newer candidate is not the suppression worth
/// reporting.
pub(crate) fn newest_candidate<'a>(
    candidates: impl IntoIterator<Item = &'a Candidate>,
) -> Option<&'a Candidate> {
    let mut newest: Option<&Candidate> = None;
    for candidate in candidates {
        if newest.is_none_or(|current| {
            match (
                crate::collectors::is_prerelease_shaped_version(&candidate.version),
                crate::collectors::is_prerelease_shaped_version(&current.version),
            ) {
                (false, true) => true,
                (true, false) => false,
                _ => {
                    compare_versions(
                        strip_version_prefix(&candidate.version),
                        strip_version_prefix(&current.version),
                    ) == Ordering::Greater
                }
            }
        }) {
            newest = Some(candidate);
        }
    }
    newest
}

/// Join one collector worker: a spawn failure runs the probe
/// inline (the caller passes it as `fallback`), and a worker
/// panic on a garbage answer reads as that collector lost —
/// the sweep degrades to Partial, the daemon does not die
/// on one source's parse.
pub(crate) fn join_probe<'scope>(
    name: &'static str,
    worker: Option<std::thread::ScopedJoinHandle<'scope, Probe>>,
    fallback: impl FnOnce() -> Probe,
) -> Probe {
    match worker {
        None => fallback(),
        Some(worker) => worker.join().unwrap_or_else(|_| {
            (
                name,
                Err(HttpError::Other(format!(
                    "invalid {name} response: collector panicked"
                ))),
            )
        }),
    }
}

pub(crate) type Probe = (&'static str, Result<VersionOutcome, HttpError>);

// At most three workers plus the caller. Repology is probed on the
// caller thread through the shared limiter, and the workers join in
// priority order, never finish order.
pub(crate) fn collect_parallel(
    http: &(dyn HttpClient + Sync),
    repology: &RepologyCollector<'_>,
    package: &str,
    sweep: &DistrowatchSweep,
    registry: Option<&Forge>,
) -> (Vec<Candidate>, Vec<CollectorOutcome>) {
    // A code forge is never a registry: treat it as no registry, the
    // same as the sequential path does — the prefix PyPI collector
    // runs instead. The filter also keeps the forge arms below from
    // ever firing; they read as a miss, never a panic.
    let registry = registry.filter(|forge| forge.is_registry());
    let pypi = if registry.is_some() {
        // The Source0 registry occupies the PyPI slot: its name comes
        // from the URL, not the package-name prefix guess.
        None
    } else {
        pypi_name(package)
    };
    std::thread::scope(|scope| {
        // A thread limit should cost parallelism, not a lost provider or a panic.
        let anitya = || probe(&AnityaCollector::new(http), package);
        let anitya_worker = std::thread::Builder::new().spawn_scoped(scope, anitya).ok();
        let registry_name = registry.map(|forge| forge.kind_name()).unwrap_or("");
        let registry = registry.map(|forge| {
            // The closure captures only Copy values (the HTTP client,
            // the forge reference, the registry name), so the spawn
            // can copy it and the fallback keeps one too — the same
            // shape as the PyPI probe below.
            let name = forge.registry_name().unwrap_or("");
            let lookup = move || match forge {
                Forge::Pypi { .. } => probe(&PypiCollector::new(http), name),
                Forge::Npm { .. } => probe(&NpmCollector::new(http), name),
                Forge::Crates { .. } => probe(&CratesCollector::new(http), name),
                // Filtered out above; if one ever reaches here, read
                // as a miss under the forge's own name, never panic
                // inside the worker thread.
                Forge::GitHub { .. } | Forge::GitLab { .. } => {
                    (forge.kind_name(), Ok(VersionOutcome::NotFound))
                }
            };
            (
                lookup,
                std::thread::Builder::new().spawn_scoped(scope, lookup).ok(),
            )
        });
        let pypi = pypi.as_deref().map(|name| {
            let lookup = move || probe(&PypiCollector::new(http), name);
            (
                lookup,
                std::thread::Builder::new().spawn_scoped(scope, lookup).ok(),
            )
        });
        let lookup = || probe(&DistrowatchCollector::for_sweep(http, sweep), package);
        let table = if sweep.is_cached() {
            None
        } else {
            std::thread::Builder::new().spawn_scoped(scope, lookup).ok()
        };

        let primary = probe(repology, package);
        let anitya = join_probe("anitya", anitya_worker, anitya);
        let registry = registry.map(|(lookup, worker)| {
            let name = registry_name;
            join_probe(name, worker, lookup)
        });
        let pypi = pypi.map(|(lookup, worker)| join_probe("pypi", worker, lookup));
        let table = join_probe("distrowatch", table, lookup);
        summarize(
            [Some(primary), Some(anitya), registry, pypi, Some(table)]
                .into_iter()
                .flatten(),
        )
    })
}

pub(crate) fn collectors_with_distrowatch<'a>(
    http: &'a dyn HttpClient,
    package: &str,
    distrowatch: DistrowatchCollector<'a>,
    repology: &RepologyCollector<'a>,
    registry: Option<&Forge>,
) -> Vec<Box<dyn Collector + 'a>> {
    // The per-package Repology collector shares the template's
    // limiter and dump cache: a fresh collector per package would
    // pace around the limiter and scan the dump once per package.
    let (limiter, dump) = repology.shared();
    let mut collectors: Vec<Box<dyn Collector + 'a>> = vec![
        Box::new(RepologyCollector::with_shared(http, limiter, dump)),
        Box::new(AnityaCollector::new(http)),
    ];
    // The `Source0` registry occupies the PyPI slot: its collector
    // queries by the registry name from the URL, and the
    // package-name-prefix PyPI collector does not run alongside it —
    // the URL name is the authority, not the prefix guess.
    match registry {
        Some(Forge::Pypi { name }) => collectors.push(Box::new(PypiByName {
            http,
            pypi_name: name.clone(),
        })),
        Some(Forge::Npm { name }) => collectors.push(Box::new(NpmByName {
            http,
            npm_name: name.clone(),
        })),
        Some(Forge::Crates { name }) => collectors.push(Box::new(CratesByName {
            http,
            crates_name: name.clone(),
        })),
        Some(Forge::GitHub { .. } | Forge::GitLab { .. }) | None => {
            if let Some(pypi) = pypi_name(package) {
                collectors.push(Box::new(PypiByName {
                    http,
                    pypi_name: pypi,
                }));
            }
        }
    }
    collectors.push(Box::new(distrowatch));
    collectors
}

/// A PyPI collector bound to a fixed PyPI name (the OBS name differs).
pub(crate) struct PypiByName<'a> {
    pub(crate) http: &'a dyn HttpClient,
    pub(crate) pypi_name: String,
}

impl<'a> Collector for PypiByName<'a> {
    fn name(&self) -> &'static str {
        "pypi"
    }

    fn latest_version(&self, _package: &str) -> Result<VersionOutcome, HttpError> {
        let inner = PypiCollector::new(self.http);
        inner.latest_version(&self.pypi_name)
    }
}

/// An npm collector bound to a fixed npm name (the OBS name differs).
pub(crate) struct NpmByName<'a> {
    pub(crate) http: &'a dyn HttpClient,
    pub(crate) npm_name: String,
}

impl<'a> Collector for NpmByName<'a> {
    fn name(&self) -> &'static str {
        "npm"
    }

    fn latest_version(&self, _package: &str) -> Result<VersionOutcome, HttpError> {
        let inner = NpmCollector::new(self.http);
        inner.latest_version(&self.npm_name)
    }
}

/// A crates.io collector bound to a fixed crate name (the OBS name differs).
pub(crate) struct CratesByName<'a> {
    pub(crate) http: &'a dyn HttpClient,
    pub(crate) crates_name: String,
}

impl<'a> Collector for CratesByName<'a> {
    fn name(&self) -> &'static str {
        "crates"
    }

    fn latest_version(&self, _package: &str) -> Result<VersionOutcome, HttpError> {
        let inner = CratesCollector::new(self.http);
        inner.latest_version(&self.crates_name)
    }
}
