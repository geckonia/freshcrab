//! Watcher: find packages that are behind their upstream release,
//! on Factory or on a maintained Leap release.
//!
//! For each package in scope, the watcher queries the collectors in
//! priority order (Repology, Anitya, PyPI for Python packages, npm and
//! crates.io where `Source0` needs them, Distrowatch), confirms the
//! candidate version (see `crate::collectors::confirmed_candidate`),
//! compares it against the shipped version with proper RPM version
//! comparison, and emits a queue entry when the target policy needs
//! an update: Factory on a newer upstream, Leap on a listed public
//! CVE the Leap changelog does not name yet (the backport has not
//! landed) — with a newer upstream when one exists, and at the
//! shipped version when none does: a Leap-only CVE needs no Factory
//! presence and no public CVE source. A listed embargoed CVE the
//! changelog does not name queues held, before any collector runs,
//! and files nothing until disclosure. Report-only by default: it
//! queues and reports, and files nothing.
//!
//! The authoritative upstream comes from the spec itself
//! (`URL:` / `Source0:`, the `_service` obs_scm URL as fallback —
//! see `crate::collectors::source0`): when `Source0` is served by a
//! package registry (PyPI, npm, crates.io), that registry's latest
//! stable decides — a forge tag ahead of it is not a consumable
//! release, and a lost registry leaves the package undetermined with
//! no fallback. When the spec names a code forge (GitHub, GitLab),
//! the watcher wires the matching upstream checker for the package,
//! so the release-date veto runs in production, not just in tests.
//!
//! In dry-run mode the watcher still polls the collectors (reads
//! run ungated) and prints exactly what it WOULD queue — package,
//! Factory version, newest upstream version, collector source.
//! The watcher itself writes no queue state; the caller records
//! the decision in the shadow preview.

use crate::collectors::anitya::AnityaCollector;
use crate::collectors::crates::CratesCollector;
use crate::collectors::distrowatch::{DistrowatchCollector, DistrowatchSweep};
use crate::collectors::npm::NpmCollector;
use crate::collectors::pypi::PypiCollector;
use crate::collectors::repology::RepologyCollector;
use crate::collectors::source0::{Forge, is_local_source0, parse_spec_sources, resolve_upstream};
use crate::collectors::suse_cve::{
    CsafCorroboration, CsafDiscoveryReport, corroborate as csaf_corroborate,
    discover as csaf_discover,
};
use crate::collectors::upstream::{
    CredentialSettle, GithubReleasesChecker, GitlabTagsChecker, TagFilter, UpstreamChecker,
};
use crate::collectors::{
    Candidate, Collector, CollectorOutcome, CollectorRead, VersionOutcome,
    confirmed_candidate_with_corroboration, probe, pypi_name, summarize,
};
use crate::config::{LeapCve, PackageOverride, Track};
use crate::cve::CveId;
use crate::discovery::{CoverageVerdict, PackageCoverage};
use crate::dry_run::DryRun;
use crate::factory::{FactoryClient, parse_spec_version};
use crate::http::{HttpClient, HttpError};
use crate::queue::{SourceState, UpdateKind};
use crate::target::{FactoryPolicy, LeapPolicy, Target, UpdatePolicy};
use crate::version::{compare_versions, strip_version_prefix, versions_equal};
use geectl::error::GeectlError;
use serde::Serialize;
use std::cmp::Ordering;
use std::fmt;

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
struct PublicRefusal {
    kind: OverrideKind,
    reason: String,
    dry_note: &'static str,
}

impl PublicRefusal {
    fn maintained(reason: String) -> Self {
        Self {
            kind: OverrideKind::Leap,
            reason,
            dry_note: "would-skip: public Leap work suppressed under the maintained bound (redacted)",
        }
    }

    fn skip(reason: String) -> Self {
        Self {
            kind: OverrideKind::Skip,
            reason,
            dry_note: "would-skip: public Leap work suppressed under the operator skip (redacted)",
        }
    }

    /// The coverage note for this refusal of `package`'s
    /// public work.
    fn note(&self, package: &str) -> WatcherNote {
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
/// and reads Complete when nothing was checked and nothing failed:
/// an empty sweep — or one where every package was simply not
/// probed — has nothing to report (see `check_packages`).
#[derive(Debug, Clone)]
pub struct WatchCoverage {
    pub checked: usize,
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
/// with no proven maintained set (15.6, an OBS-incident
/// release) and an unread or empty set are `error`: the
/// derivation is unjudgeable, discovery admits nothing for
/// the release, and on the maintained bound public Leap
/// work is skipped fail-closed — the public part of a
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
///   sweep list (the Factory maintainer scope) does not
///   name them, listed public packages outside the set
///   are not checked, and an unread set skips public Leap
///   work fail-closed. `exclusions` still win over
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
    /// one warning per failure, the git-maintainership source
    /// named lost, and the verdict degraded to Partial with the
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
        for failure in failures {
            self.warnings.push(format!(
                "WARNING: {}",
                crate::hygiene::git_scope_failure_line(failure)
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
enum ForgeTokens {
    #[default]
    None,
    Env,
    Explicit {
        github: Option<String>,
        gitlab: std::collections::HashMap<String, String>,
    },
}

impl ForgeTokens {
    fn github(&self) -> Option<String> {
        match self {
            ForgeTokens::None => None,
            ForgeTokens::Env => crate::sources::env_token(crate::sources::github::TOKEN_ENV),
            ForgeTokens::Explicit { github, .. } => github.clone(),
        }
    }

    fn gitlab(&self, host: &str) -> Option<String> {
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
    http: &'a dyn HttpClient,
    repology: RepologyCollector<'a>,
    factory: FactoryClient<'a>,
    upstream: Option<Box<dyn UpstreamChecker + 'a>>,
    dry_run: &'a DryRun,
    targets: Vec<Target>,
    policy: Option<Box<dyn UpdatePolicy + 'a>>,
    leap_cves: Vec<LeapCve>,
    forge_tokens: ForgeTokens,
    testing_mode: bool,
    csaf_discovery: Option<CsafDiscoveryWiring>,
    leap_scope_bound: LeapScopeBound,
    leap_gitea: Option<geectl::gitea::GiteaClient<'a>>,
}

/// Discovered CSAF listings admitted for one sweep, per
/// Leap target.
type DiscoveredListings = Vec<(Target, Vec<LeapCve>)>;

/// The maintained package set per Leap target for one
/// sweep: each maintained package with the component
/// projects the set records it in (the Leap project
/// itself, its Backports and SLFO components — most
/// packages live in a component, not in the Leap
/// project), or why the set is unjudgeable for that
/// release.
type MaintainedSets = Vec<(
    Target,
    Result<std::collections::BTreeMap<String, Vec<String>>, String>,
)>;

/// Where CSAF discovery persists its watermark/cache, and
/// the store namespace that path belongs to. The namespace
/// is fixed at startup like the Repology state: a reload
/// flipping the dry-run gate away from the store namespace
/// must not write either fork's discovery state.
#[derive(Clone)]
struct CsafDiscoveryWiring {
    path: std::path::PathBuf,
    namespace_shadow: bool,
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
    fn run_csaf_discovery(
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
    fn discovery_admits(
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
    /// 15.6) records the derivation unjudgeable without
    /// spending a read geectl would refuse; a git-maintained
    /// release reads through the leaf, and no Gitea client,
    /// an unread composition, or an empty set is likewise
    /// unjudgeable, never a partial scope.
    fn derive_maintained_scope(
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
                "no maintained set is proven for Leap {version} (an OBS-incident release); the explicit package list bounds the sweep"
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
    fn embargoed_listing(&self, package: &str) -> bool {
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
    fn check_in_sweep(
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
        // OBS-incident Leap release, an unjudgeable set):
        // the target's own project is read, as before.
        component_projects: &[String],
    ) -> Result<PackageCheck, WatchError> {
        // An unmaintained Leap release fails loudly before any
        // network I/O, so no rate-limited collector requests are
        // burned (and no package names disclosed) for a refused
        // target. A maintained Leap target checks only packages
        // with a listed CVE: routine bumps are not Leap
        // maintenance, so an unlisted package is not probed and
        // the suppression notes instead of passing silently.
        // The Factory target reads the Factory-role project:
        // `openSUSE:Factory`, or the bounded home-lab
        // `factory_project` the factory client carries.
        let project = match target {
            Target::Factory => self.factory.project().to_string(),
            Target::Leap { .. } => target.obs_project(),
        };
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
        // and the changelog decide, corroborated or not, and
        // a Leap release with no proven CSAF product mapping
        // fetches nothing. Leap 15.6 corroborates (its CSAF
        // product mapping is proven); discovery admission
        // stays 16.x inside the maintained set.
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
        if resolution.registry.is_none() && resolution.forge.is_none() {
            // The `_service` fallback tries the service of
            // each component whose own spec carries the
            // local snapshot, in read order: a missing file
            // (or no obs_scm URL) in one eligible component
            // does not hide the service another eligible
            // component carries, and a component without a
            // local `Source0:` never pays the read.
            for (read_project, sources) in read_projects.iter().zip(&component_sources) {
                if !sources.source0.as_deref().is_some_and(is_local_source0) {
                    continue;
                }
                match self.factory.get_service_from(read_project, package) {
                    Ok(service) => {
                        if let Some(scm_url) = crate::collectors::source0::service_scm_url(&service)
                        {
                            resolution = resolve_upstream(Some(&scm_url), None);
                            break;
                        }
                    }
                    Err(e) if e.kind() == geectl::error::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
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
        let (candidates, outcomes) = match self.http.for_parallel_gets() {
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
        let mut candidates = candidates;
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
                && outcomes.iter().any(|outcome| {
                    outcome.name == registry_name && matches!(outcome.read, CollectorRead::Lost(_))
                })
            {
                let notes: Vec<WatcherNote> = registry_note.into_iter().collect();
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
                && outcomes.iter().any(|outcome| {
                    outcome.name == registry_name && matches!(outcome.read, CollectorRead::NoStable)
                })
            {
                let mut notes: Vec<WatcherNote> = registry_note.into_iter().collect();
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
        let registry_decided = registry_candidate.is_some();
        let (candidate, mut confirm_error, mut confirm_auth_rejected, tag_note) = if let Some(
            candidate,
        ) =
            registry_candidate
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
        // Normalized once here too: the registry-decided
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
            // positive evidence. A registry-decided candidate skips
            // the veto: the registry's latest stable is the consumable
            // release by definition.
            if !registry_decided && let Some(checker) = upstream_ref {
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
                        let notes: Vec<WatcherNote> =
                            tag_note.into_iter().chain(registry_note).collect();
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
                let mut notes: Vec<WatcherNote> =
                    tag_note.into_iter().chain(registry_note).collect();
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
                notes: Vec::new(),
                held_notes: tag_note.into_iter().chain(registry_note).collect(),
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
            let mut notes: Vec<WatcherNote> = tag_note.into_iter().chain(registry_note).collect();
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
        // One warning per lost source, naming every package it was
        // lost for (up to five, then a count): deduping on first
        // sight named only the first package, so a source down for
        // twenty packages read as down for one. Built after the
        // sweep, once every affected package is known.
        let mut lost_warnings: Vec<(String, String, Vec<String>)> = Vec::new();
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
                            warnings.push(format!(
                                "WARNING: upstream confirm failed for {package}: {error}"
                            ));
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
        for (name, error, packages) in &lost_warnings {
            let mut named = packages
                .iter()
                .take(5)
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            if packages.len() > 5 {
                named.push_str(&format!(" (+{} more)", packages.len() - 5));
            }
            warnings.push(format!("WARNING: source {name} lost for {named}: {error}"));
        }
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
fn would_queue_note(entry: &QueueEntry) -> String {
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
fn override_for<'a>(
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
fn tag_filter_for(track: &Track) -> Option<TagFilter> {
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
fn tag_rejection_note(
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
fn newest_candidate<'a>(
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
fn join_probe<'scope>(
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

type Probe = (&'static str, Result<VersionOutcome, HttpError>);

// At most three workers plus the caller. Repology is probed on the
// caller thread through the shared limiter, and the workers join in
// priority order, never finish order.
fn collect_parallel(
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

fn collectors_with_distrowatch<'a>(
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
struct PypiByName<'a> {
    http: &'a dyn HttpClient,
    pypi_name: String,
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
struct NpmByName<'a> {
    http: &'a dyn HttpClient,
    npm_name: String,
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
struct CratesByName<'a> {
    http: &'a dyn HttpClient,
    crates_name: String,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;

    fn watcher_with_http(
        http: &'static FakeHttpClient,
        dry_run: &'static DryRun,
    ) -> Watcher<'static> {
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        Watcher::new(http, FactoryClient::new(obs), None, dry_run)
    }

    /// An HTTP client whose GETs block until the test replies:
    /// the parallel-read tests withhold every reply until all
    /// eligible GETs are in flight, proving the reads really
    /// run concurrently.
    struct ControlledHttp(std::sync::mpsc::Sender<(String, std::sync::mpsc::SyncSender<String>)>);

    impl HttpClient for ControlledHttp {
        fn for_parallel_gets(&self) -> Option<&(dyn HttpClient + Sync)> {
            Some(self)
        }

        fn get(&self, url: &str) -> Result<String, HttpError> {
            let (send, receive) = std::sync::mpsc::sync_channel(0);
            self.0.send((url.into(), send)).unwrap();
            Ok(receive.recv().unwrap())
        }

        fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
            unreachable!()
        }
    }

    fn controlled_http() -> (
        ControlledHttp,
        std::sync::mpsc::Receiver<(String, std::sync::mpsc::SyncSender<String>)>,
    ) {
        let (send, requests) = std::sync::mpsc::channel();
        (ControlledHttp(send), requests)
    }

    /// Source names of the first package's coverage, in
    /// collector order.
    fn source_names(coverage: &WatchCoverage) -> Vec<&str> {
        coverage.packages[0]
            .sources
            .iter()
            .map(|(name, _)| name.as_str())
            .collect()
    }

    /// One package through the parallel collectors with its
    /// Source0 registry answering `registry_body` at
    /// `registry_url`: Repology reports a multi-source 3.0,
    /// Anitya nothing, Distrowatch nothing for this package.
    /// All four reads are withheld until every one is in
    /// flight, so the registry probe runs in
    /// `collect_parallel`, occupying the PyPI slot.
    fn parallel_source0_check(
        package: &str,
        spec: &str,
        registry_url: &str,
        registry_body: &str,
    ) -> (Vec<QueueEntry>, WatchCoverage) {
        let (http, requests) = controlled_http();
        let specs = FakeHttpClient::new().with(
            &crate::test_support::obs_file_url(
                geectl::obs::OBS_API_BASE,
                "openSUSE:Factory",
                package,
                &format!("{package}.spec"),
            ),
            spec,
        );
        let obs = crate::test_support::test_obs_client(&specs);
        let mut watcher = Watcher::new(&http, FactoryClient::new(&obs), None, live());
        watcher.repology = RepologyCollector::with_interval(&http, std::time::Duration::ZERO);
        std::thread::scope(|scope| {
            scope.spawn(move || {
                let mut pending = (0..4)
                    .map(|_| {
                        requests
                            .recv_timeout(std::time::Duration::from_secs(30))
                            .unwrap()
                    })
                    .collect::<Vec<_>>();
                pending.sort_by_key(|(url, _)| url.contains("repology.org"));
                for (url, reply) in pending {
                    let body = if url.contains("repology.org") {
                        r#"[{"repo":"a","version":"3.0","status":"newest"},{"repo":"b","version":"3.0","status":"newest"}]"#
                    } else if url.contains("release-monitoring.org") {
                        r#"{"items":[]}"#
                    } else if url == registry_url {
                        registry_body
                    } else {
                        assert!(url.contains("distrowatch.com"));
                        "<table><tr><td>bar</td><td>1.0</td></tr></table>"
                    };
                    reply.send(body.into()).unwrap();
                }
            });
            watcher.check_packages(&[package], &[])
        })
    }

    /// Canned collector responses for one Source0 package:
    /// Repology reports a multi-source `repology_version`,
    /// Anitya nothing, the Distrowatch table names only
    /// `bar`, and the Factory spec is `spec`. Each test adds
    /// its registry (and any forge) routes on top: those are
    /// the variable under test and stay at the call site.
    fn source0_http(package: &str, repology_version: &str, spec: &str) -> FakeHttpClient {
        FakeHttpClient::new()
            .with(
                &format!(
                    "https://repology.org/api/v1/project/{}",
                    crate::collectors::encode_path(package)
                ),
                &format!(
                    "[{{\"repo\": \"fedora_41\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}, {{\"repo\": \"debian_12\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}]"
                ),
            )
            .with(
                &format!(
                    "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                    crate::collectors::encode_query(package)
                ),
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    package,
                    &format!("{package}.spec"),
                ),
                spec,
            )
    }

    use crate::test_support::live_static as live;

    use crate::test_support::dry_static as dry;

    #[test]
    fn repology_state_dir_bare_queue_path_is_cwd() {
        // Parity between the one-shot and daemon watchers: a
        // bare `queue.json` keeps its Repology state beside it
        // (the working directory), never in-memory only.
        assert_eq!(
            repology_state_dir("queue.json"),
            Some(std::path::PathBuf::from(""))
        );
        assert_eq!(
            repology_state_dir("state/queue.json"),
            Some(std::path::PathBuf::from("state"))
        );
        assert_eq!(repology_state_dir("/"), None);
    }

    #[test]
    fn repology_state_dir_mismatch_writes_neither_namespace() {
        // Live daemon flipped to dry by reload: the watcher is
        // rebuilt each cycle with the dry gate over the live
        // namespace. Repology state must stay read-only — no
        // shadow dir seeded, no live counter written — until
        // a restart opens the shadow namespace.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http: &'static FakeHttpClient = Box::leak(Box::new(FakeHttpClient::new()));
        let watcher =
            watcher_with_http(http, dry()).with_repology_state_dir(dir.path().to_path_buf(), false);
        drop(watcher);
        assert!(
            !dir.path().join("repology.dry-run").exists(),
            "mismatch must not seed shadow Repology state"
        );
        assert!(
            !dir.path().join("repology-limiter.json").exists(),
            "mismatch must not write the live counter"
        );
        // Matching shadow namespace seeds the shadow dir.
        let watcher =
            watcher_with_http(http, dry()).with_repology_state_dir(dir.path().to_path_buf(), true);
        drop(watcher);
        assert!(dir.path().join("repology.dry-run").is_dir());
    }

    #[test]
    fn repology_shared_dump_mismatch_and_match() {
        // The daemon-cycle watcher shape: the shared dump
        // handle is warmed by the background prefetch and
        // cycle lookups stay deferred. A gate/namespace
        // mismatch answers from the warmed map read-only
        // and seeds no shadow state; matching shadow seeds
        // the shadow dir; the one-shot opt-in is the only
        // inline shape.
        use crate::collectors::repology::dump_for_state_dir;
        use crate::collectors::repology_dump::{
            DUMP_BASE_URL, DUMP_LATEST_FILE, DumpDownloadPolicy,
        };
        let sql = "COPY repology.packages (repo, family, subrepo, name, effname, version, origversion, versionclass, maintainers, category, comment, homepage, licenses, downloads, flags, shadow, verfixed, flavors, extrafields) FROM stdin;\ndebian\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\nfedora\ttmux\t\\N\ttmux\ttmux\t3.8a\t3.8a\t1\t{}\t\\N\t\\N\t\\N\t{}\t{}\t0\tf\tf\t{}\t{}\n\\.\n";
        let body = zstd::stream::encode_all(sql.as_bytes(), 3).unwrap();
        let dump_url = format!("{DUMP_BASE_URL}/{DUMP_LATEST_FILE}");
        let api_url = "https://repology.org/api/v1/project/tmux";
        // Mismatch: dry gate over the live namespace.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http: &'static FakeHttpClient = Box::leak(Box::new(
            FakeHttpClient::new()
                .with_status(api_url, 403, "forbidden")
                .with_bytes(&dump_url, 200, body.clone()),
        ));
        let shared = dump_for_state_dir(http, dir.path().to_path_buf(), false);
        shared.prefetch().unwrap();
        let watcher = watcher_with_http(http, dry()).with_repology_shared_dump(
            dir.path().to_path_buf(),
            false,
            &shared,
        );
        assert_eq!(
            watcher.repology_download_policy(),
            DumpDownloadPolicy::Deferred
        );
        assert_eq!(
            watcher
                .repology
                .latest_version("tmux")
                .unwrap()
                .candidate()
                .unwrap()
                .version,
            "3.8a"
        );
        assert!(
            !dir.path().join("repology.dry-run").exists(),
            "mismatch must not seed shadow Repology state"
        );
        // Matching shadow namespace seeds the shadow dir
        // and answers from the warmed shadow map.
        let dir = crate::test_support::test_tempdir().unwrap();
        let http: &'static FakeHttpClient = Box::leak(Box::new(
            FakeHttpClient::new()
                .with_status(api_url, 403, "forbidden")
                .with_bytes(&dump_url, 200, body.clone()),
        ));
        let shared = dump_for_state_dir(http, dir.path().to_path_buf(), true);
        shared.prefetch().unwrap();
        let watcher = watcher_with_http(http, dry()).with_repology_shared_dump(
            dir.path().to_path_buf(),
            true,
            &shared,
        );
        assert_eq!(
            watcher.repology_download_policy(),
            DumpDownloadPolicy::Deferred
        );
        assert!(dir.path().join("repology.dry-run").is_dir());
        assert_eq!(
            watcher
                .repology
                .latest_version("tmux")
                .unwrap()
                .candidate()
                .unwrap()
                .version,
            "3.8a"
        );
        // The one-shot opt-in flips only this watcher to
        // inline; a fresh daemon-shape watcher stays
        // deferred.
        let watcher = watcher_with_http(http, live()).allow_inline_repology_download();
        assert_eq!(
            watcher.repology_download_policy(),
            DumpDownloadPolicy::Inline
        );
    }

    #[test]
    fn parallel_reads_are_package_bounded_and_keep_priority() {
        use std::time::Duration;
        let (http, requests) = controlled_http();
        let mut specs = FakeHttpClient::new();
        for name in ["python-foo", "bar"] {
            specs = specs.with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    name,
                    &format!("{name}.spec"),
                ),
                "Version: 1\n",
            );
        }
        let obs = crate::test_support::test_obs_client(&specs);
        let mut watcher = Watcher::new(&http, FactoryClient::new(&obs), None, live());
        watcher.repology = RepologyCollector::with_interval(&http, Duration::ZERO);
        let (entries, coverage) = std::thread::scope(|scope| {
            scope.spawn(move || {
                // Withhold all replies until every eligible GET is in flight.
                // The timeout only breaks deadlock on a serial regression.
                for (name, count) in [("python-foo", 4), ("bar", 2)] {
                    let mut pending = (0..count)
                        .map(|_| requests.recv_timeout(Duration::from_secs(30)).unwrap())
                        .collect::<Vec<_>>();
                    pending.sort_by_key(|(url, _)| url.contains("repology.org"));
                    for (url, reply) in pending {
                        let body = if url.contains("repology.org") {
                            assert!(url.ends_with(name));
                            r#"[{"repo":"a","version":"2","status":"newest"},{"repo":"b","version":"2","status":"newest"}]"#
                        } else if url.contains("release-monitoring.org") {
                            assert!(url.contains(&format!("?name={name}&items_per_page=250")));
                            &format!(r#"{{"items":[{{"name":"{name}","stable_versions":["3"]}}]}}"#)
                        } else if url == "https://pypi.org/pypi/foo/json" {
                            assert_eq!(name, "python-foo");
                            r#"{"info":{"name":"foo","version":"3"}}"#
                        } else {
                            assert!(url.contains("distrowatch.com"));
                            assert_eq!(name, "python-foo");
                            "<table><tr><td>bar</td><td>2</td></tr></table>"
                        };
                        reply.send(body.into()).unwrap();
                    }
                }
            });
            watcher.check_packages(&["python-foo", "bar"], &[])
        });
        assert_eq!(entries.len(), 2);
        // python-foo: Anitya and PyPI agree on the newer 3, which
        // confirms ahead of Repology's older multi-source 2. bar:
        // Anitya's lone 3 does not confirm, so Repology's 2 queues.
        assert_eq!(entries[0].source, "anitya");
        assert_eq!(entries[0].upstream_version, "3");
        assert_eq!(entries[1].source, "repology");
        assert_eq!(entries[1].upstream_version, "2");
        assert!(coverage.warnings.is_empty());
        let sources = |i: usize| {
            coverage.packages[i]
                .sources
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(sources(0), ["repology", "anitya", "pypi", "distrowatch"]);
        assert_eq!(sources(1), ["repology", "anitya", "distrowatch"]);
    }

    #[test]
    fn parallel_reads_cover_source0_registry() {
        // The production path: the real client returns `Some` from
        // `for_parallel_gets`, so the registry probe must work in
        // `collect_parallel` too — the registry occupying the PyPI
        // slot, queried by the URL name, deciding the candidate.
        let (entries, coverage) = parallel_source0_check(
            "python3-requests",
            "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n",
            "https://pypi.org/pypi/requests/json",
            r#"{"info":{"name":"requests","version":"2.0"}}"#,
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert_eq!(entries[0].source, "pypi");
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        assert_eq!(
            source_names(&coverage),
            ["repology", "anitya", "pypi", "distrowatch"]
        );
    }

    #[test]
    fn parallel_reads_cover_source0_npm_registry() {
        // Same production path as the PyPI arm, through npm: the
        // Source0 registry occupies the PyPI slot, queried by the
        // URL name, deciding the candidate — a swapped npm arm
        // (probing PyPI for an npm name) must fail here, not
        // silently fall back to forge tags in production.
        let (entries, coverage) = parallel_source0_check(
            "nodejs-foo",
            "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n",
            "https://registry.npmjs.org/foo",
            r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0.0");
        assert_eq!(entries[0].source, "npm");
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        assert_eq!(
            source_names(&coverage),
            ["repology", "anitya", "npm", "distrowatch"]
        );
    }

    #[test]
    fn prerelease_only_npm_registry_vetoes_repology_candidate() {
        // A successful npm response containing only prereleases
        // returns Ok(None),
        // exactly like HTTP 404 - both become NotFound and fall
        // through to confirmed_candidate, so a newer multi-source
        // Repology version queues even though Source0 has no stable
        // release to download. The deciding registry answering
        // present-but-no-stable must veto the fallback.
        let (entries, coverage) = parallel_source0_check(
            "nodejs-foo",
            "Name: nodejs-foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n",
            "https://registry.npmjs.org/foo",
            r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {"3.0.0-beta.1": {}}, "time": {"3.0.0-beta.1": "2024-06-01T00:00:00Z"}}"#,
        );
        assert!(
            entries.is_empty(),
            "prerelease-only npm registry must veto the Repology candidate, got: {entries:?}"
        );
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        // The suppression is named, never silent: the Registry note
        // says which candidate the registry's answer blocked.
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Registry);
        assert_eq!(coverage.notes[0].package, "nodejs-foo");
        assert!(
            coverage.notes[0].reason.contains("npm") && coverage.notes[0].reason.contains("3.0"),
            "unexpected note reason: {}",
            coverage.notes[0].reason
        );
        assert_eq!(
            source_names(&coverage),
            ["repology", "anitya", "npm", "distrowatch"]
        );
    }

    #[test]
    fn npm_404_still_falls_back_to_repology_candidate() {
        // The real 404 keeps its meaning: the registry says "no
        // such package there", so the normal confirmation flow runs
        // and a newer multi-source Repology version queues. Only
        // present-but-no-stable vetoes.
        let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
            .with_status("https://registry.npmjs.org/foo", 404, "not found");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "3.0");
        assert_eq!(entry.source, "repology");
    }

    #[test]
    fn nostable_veto_without_other_ok_is_complete_not_partial() {
        // The NoStable veto determines the package even when no
        // other source returns a version: the authority answered
        // that there is no stable release, so there is nothing to
        // queue and nothing unknown — the sweep reads Complete,
        // never Partial with the package undetermined.
        let http = FakeHttpClient::new()
            .with_status(
                "https://repology.org/api/v1/project/nodejs-foo",
                404,
                "not found",
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=nodejs-foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://registry.npmjs.org/foo",
                r#"{"name": "foo", "dist-tags": {"latest": "3.0.0-beta.1"}, "versions": {"3.0.0-beta.1": {}}, "time": {"3.0.0-beta.1": "2024-06-01T00:00:00Z"}}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/nodejs-foo/nodejs-foo.spec",
                "Name: nodejs-foo\nVersion: 1.0\nURL: https://example.com/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["nodejs-foo"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn prerelease_only_pypi_registry_vetoes_repology_candidate() {
        // Sibling of the npm finding, through PyPI: a prerelease-only
        // release set is present-but-no-stable, so the deciding
        // registry vetoes the newer multi-source Repology candidate.
        let (entries, coverage) = parallel_source0_check(
            "python3-requests",
            "Name: python3-requests\nVersion: 1.9\nURL: https://example.com/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n",
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0rc1"}, "releases": {"2.0rc1": [{"upload_time_iso_8601": "2024-06-01T00:00:00Z"}]}}"#,
        );
        assert!(
            entries.is_empty(),
            "prerelease-only PyPI registry must veto the Repology candidate, got: {entries:?}"
        );
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Registry);
        assert!(
            coverage.notes[0].reason.contains("pypi") && coverage.notes[0].reason.contains("3.0"),
            "unexpected note reason: {}",
            coverage.notes[0].reason
        );
        assert_eq!(
            source_names(&coverage),
            ["repology", "anitya", "pypi", "distrowatch"]
        );
    }

    #[test]
    fn prerelease_only_crates_registry_vetoes_repology_candidate() {
        // Sibling of the npm finding, through crates.io: a
        // prerelease-only crate is present-but-no-stable, so the
        // deciding registry vetoes the newer multi-source Repology
        // candidate.
        let (entries, coverage) = parallel_source0_check(
            "foo",
            "Name: foo\nVersion: 1.0.0\nURL: https://example.com/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n",
            "https://index.crates.io/3/f/foo",
            r#"{"name":"foo","vers":"3.0.0-beta.1","yanked":false,"pubtime":"2024-06-01T00:00:00Z"}"#,
        );
        assert!(
            entries.is_empty(),
            "prerelease-only crates.io registry must veto the Repology candidate, got: {entries:?}"
        );
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Registry);
        assert!(
            coverage.notes[0].reason.contains("crates") && coverage.notes[0].reason.contains("3.0"),
            "unexpected note reason: {}",
            coverage.notes[0].reason
        );
        assert_eq!(
            source_names(&coverage),
            ["repology", "anitya", "crates", "distrowatch"]
        );
    }

    #[test]
    fn parallel_reads_cover_source0_crates_registry() {
        // Same production path as the PyPI arm, through crates.io:
        // the Source0 registry occupies the PyPI slot, queried by
        // the URL name, deciding the candidate.
        let (entries, coverage) = parallel_source0_check(
            "foo",
            "Name: foo\nVersion: 1.0.0\nURL: https://github.com/owner/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n",
            "https://index.crates.io/3/f/foo",
            "{\"name\":\"foo\",\"vers\":\"1.0.0\",\"yanked\":false,\"pubtime\":\"2022-01-01T00:00:00Z\"}\n{\"name\":\"foo\",\"vers\":\"2.0.0\",\"yanked\":false,\"pubtime\":\"2024-01-15T10:30:00Z\"}",
        );
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0.0");
        assert_eq!(entries[0].source, "crates");
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.warnings.is_empty());
        assert_eq!(
            source_names(&coverage),
            ["repology", "anitya", "crates", "distrowatch"]
        );
    }

    #[test]
    fn parallel_forge_registry_reads_as_miss_not_panic() {
        // A code forge passed as the registry (a caller mistake, not
        // a real resolution) must degrade to a miss: the sweep keeps
        // going, and the prefix PyPI collector runs instead.
        use std::time::Duration;
        let http = FakeHttpClient::new();
        let repology = RepologyCollector::with_interval(&http, Duration::ZERO);
        let sweep = DistrowatchSweep::default();
        let forge = Forge::GitHub {
            owner: "owner".to_string(),
            repo: "foo".to_string(),
        };
        let (candidates, outcomes) =
            collect_parallel(&http, &repology, "python-foo", &sweep, Some(&forge));
        assert!(candidates.is_empty());
        // The forge is filtered out before spawning: no registry
        // outcome at all, and the prefix PyPI collector runs
        // instead, as in the sequential path.
        let names = outcomes
            .iter()
            .map(|outcome| outcome.name)
            .collect::<Vec<_>>();
        assert_eq!(names, ["repology", "anitya", "pypi", "distrowatch"]);
    }

    #[test]
    fn parallel_collector_panic_degrades_to_lost() {
        // A collector worker panicking on a garbage answer is
        // a lost source, not a dead daemon: the other
        // collectors still answer and the outcome reads Lost.
        struct Panicking;
        impl HttpClient for Panicking {
            fn get(&self, url: &str) -> Result<String, HttpError> {
                if url.contains("release-monitoring.org") {
                    panic!("garbage answer");
                }
                Err(HttpError::Other("down".to_string()))
            }
            fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
                unreachable!()
            }
        }
        let http = Panicking;
        let repology = RepologyCollector::with_interval(&http, std::time::Duration::ZERO);
        let sweep = DistrowatchSweep::default();
        let (candidates, outcomes) = collect_parallel(&http, &repology, "foo", &sweep, None);
        assert!(candidates.is_empty());
        let anitya = outcomes
            .iter()
            .find(|outcome| outcome.name == "anitya")
            .expect("anitya outcome");
        assert!(
            matches!(anitya.read, crate::collectors::CollectorRead::Lost(_)),
            "anitya read as {:?}, not Lost",
            anitya.read
        );
    }

    #[test]
    fn join_probe_panicking_worker_reads_lost() {
        // The join arm itself, past `probe`'s own catch: a
        // worker panicking outside the probe still degrades
        // to that collector lost, under its own name.
        let (name, result) = std::thread::scope(|scope| {
            let worker = std::thread::Builder::new()
                .spawn_scoped(scope, || -> Probe { panic!("outside the probe") })
                .ok();
            join_probe("npm", worker, || ("npm", Ok(VersionOutcome::NotFound)))
        });
        assert_eq!(name, "npm");
        assert!(matches!(result, Err(HttpError::Other(_))));
    }

    #[test]
    fn check_package_behind_is_queued() {
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.package, "foo");
        assert_eq!(entry.factory_version, "1.9");
        assert_eq!(entry.upstream_version, "2.0");
    }

    #[test]
    fn check_package_missing_spec_is_obs_not_found() {
        let http = FakeHttpClient::new().with_status(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            404,
            "not found",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let err = watcher.check_package("foo").unwrap_err();
        assert!(matches!(
            err,
            WatchError::Obs(ref e) if e.kind() == geectl::error::ErrorKind::NotFound
        ));
    }

    #[test]
    fn check_package_plus_name_is_queued() {
        // A `+` in the package name exercises the URL-encoding seam:
        // the collectors keep `+` raw (repology path) or encode it as
        // a query value (Anitya), while geectl percent-encodes it in
        // the spec path segment.
        let http = source0_http("libdbus-c++", "2.0", "Name: libdbus-c++\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("libdbus-c++").unwrap().entry.unwrap();
        assert_eq!(entry.package, "libdbus-c++");
        assert_eq!(entry.factory_version, "1.9");
        assert_eq!(entry.upstream_version, "2.0");
    }

    #[test]
    fn check_package_up_to_date_is_not_queued() {
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 2.0\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn check_package_distrowatch_only_is_not_queued() {
        // Distrowatch alone (not multi-source, no second collector, no
        // upstream check) stays unconfirmed.
        let http = FakeHttpClient::new()
            .with("https://repology.org/api/v1/project/foo", "[]")
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>foo</td><td>2.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn check_package_tilde_prerelease_is_not_newer() {
        let http = source0_http("foo", "1.0~rc1", "Name: foo\nVersion: 1.0\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn dry_run_prints_would_queue_plan_with_source() {
        // In dry-run the watcher still polls the collectors and prints
        // exactly what it WOULD queue (package, versions, source).
        let dry_run = dry();
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, dry_run);
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.source, "repology");
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would queue: foo 1.9 -> 2.0 (source: repology)"]
        );
    }

    #[test]
    fn live_mode_records_no_plan() {
        let dry_run = live();
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, dry_run);
        assert!(watcher.check_package("foo").unwrap().entry.is_some());
        assert!(dry_run.plan().is_empty());
    }

    #[test]
    fn check_package_entry_carries_factory_target_and_routine_kind() {
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.target, Target::Factory);
        assert_eq!(entry.kind, UpdateKind::Routine);
    }

    /// A policy that always says an update is needed.
    struct AlwaysUpdate;

    impl UpdatePolicy for AlwaysUpdate {
        fn needs_update(&self, _current: &str, _candidate: &str) -> bool {
            true
        }
    }

    /// A policy that reports no update needed.
    struct NeverUpdate;

    impl UpdatePolicy for NeverUpdate {
        fn needs_update(&self, _current: &str, _candidate: &str) -> bool {
            false
        }
    }

    fn watcher_with_policy(
        http: &'static FakeHttpClient,
        dry_run: &'static DryRun,
        policy: Box<dyn UpdatePolicy + 'static>,
    ) -> Watcher<'static> {
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        Watcher::new(http, FactoryClient::new(obs), None, dry_run).with_policy(policy)
    }

    #[test]
    fn custom_policy_is_honoured() {
        // An up-to-date package is queued when the policy says so, and
        // a behind package stays out of the queue when the policy says otherwise:
        // the version comparison is behind the policy hook.
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 2.0\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_policy(http, live(), Box::new(AlwaysUpdate));
        assert!(watcher.check_package("foo").unwrap().entry.is_some());
        let watcher = watcher_with_policy(http, live(), Box::new(NeverUpdate));
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn leap_target_produces_security_entry_for_unfixed_cve() {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }]);
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(
            entry.target,
            Target::Leap {
                version: "16.0".to_string()
            }
        );
        assert_eq!(entry.kind, UpdateKind::Security);
        assert_eq!(entry.factory_version, "1.9");
        assert_eq!(entry.upstream_version, "2.0");
        assert_eq!(entry.cves, vec!["CVE-2026-12345".to_string()]);
    }

    #[test]
    fn multi_target_sweep_checks_each_target() {
        // Factory beside two Leap releases: one sweep checks
        // the package once per target and produces the routine
        // Factory entry plus a security entry per Leap release.
        let http = leap_http(Some("- Update to 1.9.\n"))
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.spec",
                "Name: foo\nVersion: 1.8\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.changes",
                "- Update to 1.8.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let leap16 = Target::Leap {
            version: "16.0".to_string(),
        };
        let leap156 = Target::Leap {
            version: "15.6".to_string(),
        };
        let watcher = watcher_with_http(http, live())
            .with_targets(vec![Target::Factory, leap16.clone(), leap156.clone()])
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }]);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 3, "{entries:?}");
        let by_target = |target: &Target| {
            entries
                .iter()
                .find(|entry| &entry.target == target)
                .unwrap_or_else(|| panic!("no entry for {target}: {entries:?}"))
        };
        assert_eq!(by_target(&Target::Factory).kind, UpdateKind::Routine);
        assert!(by_target(&Target::Factory).cves.is_empty());
        for target in [&leap16, &leap156] {
            assert_eq!(by_target(target).kind, UpdateKind::Security);
            assert_eq!(by_target(target).cves, vec!["CVE-2026-12345".to_string()]);
        }
        assert_eq!(coverage.checked, 3);
        let covered: Vec<&Target> = coverage.packages.iter().map(|p| &p.target).collect();
        assert_eq!(covered, vec![&Target::Factory, &leap16, &leap156]);
    }

    #[test]
    fn leap_target_not_maintained_fails_loudly() {
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live()).with_target(Target::Leap {
            version: "15.5".to_string(),
        });
        let err = watcher.check_package("foo").unwrap_err();
        assert!(matches!(err, WatchError::LeapNotMaintained));
    }

    fn leap_http(changes: Option<&str>) -> FakeHttpClient {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            );
        match changes {
            Some(changes) => http.with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                changes,
            ),
            None => http.with_status(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                404,
                "not found",
            ),
        }
    }

    fn leap_watcher(http: &'static FakeHttpClient) -> Watcher<'static> {
        watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }])
    }

    #[test]
    fn leap_only_cve_queues_without_newer_upstream() {
        // A Leap-only CVE: no newer upstream release exists (the
        // collectors agree the shipped version is current), and
        // Factory has no entry for it. The operator-listed CVE
        // absent from the Leap changelog is the work: a security
        // entry at the shipped version, for a backport.
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "1.9", "status": "newest"}, {"repo": "debian_12", "version": "1.9", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let entry = leap_watcher(http)
            .check_package("foo")
            .unwrap()
            .entry
            .unwrap();
        assert_eq!(entry.kind, UpdateKind::Security);
        assert_eq!(entry.factory_version, "1.9");
        assert_eq!(entry.upstream_version, "1.9");
        assert_eq!(entry.source, "leap-cves");
        assert_eq!(entry.cves, vec!["CVE-2026-12345".to_string()]);
        assert!(!entry.embargoed);
    }

    /// A live-shaped CSAF document corroborating foo on
    /// Leap 16.0 for CVE-2026-12345.
    fn csaf_document() -> &'static str {
        r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"},
  "product_tree": {"relationships": [
    {"category": "default_component_of",
     "full_product_name": {"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"},
     "product_reference": "foo",
     "relates_to_product_reference": "openSUSE Leap 16.0"}]},
  "vulnerabilities": [{"cve": "CVE-2026-12345",
    "product_status": {"known_affected": ["openSUSE Leap 16.0:foo"]}}]}"#
    }

    #[test]
    fn leap_public_cve_csaf_corroboration_rides_the_check() {
        // The listed public CVE absent from the changelog is
        // corroborated per-CVE against CSAF: exact Leap 16.0
        // product/package known_affected rides the check as
        // evidence beside the queued entry.
        let http = leap_http(Some("- Update to 1.9.\n")).with(
            "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
            csaf_document(),
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let check = leap_watcher(http).check_package("foo").unwrap();
        assert!(check.entry.is_some());
        assert_eq!(check.csaf.len(), 1, "{:?}", check.csaf);
        assert_eq!(check.csaf[0].package, "foo");
        assert_eq!(check.csaf[0].leap_version, "16.0");
        assert_eq!(check.csaf[0].cve, "CVE-2026-12345");
        assert_eq!(
            check.csaf[0].verdict,
            crate::collectors::suse_cve::CsafVerdict::Corroborated(
                crate::collectors::suse_cve::CsafStatus::KnownAffected
            )
        );
    }

    #[test]
    fn leap_156_public_cve_csaf_corroboration_rides_the_check() {
        // Leap 15.6 corroboration: the CSAF tree names the
        // exact openSUSE Leap 15.6 product/package, so a
        // listed public CVE absent from the 15.6 changelog
        // carries the corroborated verdict as evidence
        // beside the queued entry. Discovery admission is
        // unchanged (no proven 15.6 maintained set).
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.changes",
                "- Update to 1.9.\n",
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-12345.json",
                r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"},
  "product_tree": {"relationships": [
    {"category": "default_component_of",
     "full_product_name": {"name": "foo as component of openSUSE Leap 15.6", "product_id": "openSUSE Leap 15.6:foo"},
     "product_reference": "foo",
     "relates_to_product_reference": "openSUSE Leap 15.6"}]},
  "vulnerabilities": [{"cve": "CVE-2026-12345",
    "product_status": {"known_affected": ["openSUSE Leap 15.6:foo"]}}]}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let check = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "15.6".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }])
            .check_package("foo")
            .unwrap();
        assert!(check.entry.is_some());
        assert_eq!(check.csaf.len(), 1, "{:?}", check.csaf);
        assert_eq!(check.csaf[0].leap_version, "15.6");
        assert_eq!(
            check.csaf[0].verdict,
            crate::collectors::suse_cve::CsafVerdict::Corroborated(
                crate::collectors::suse_cve::CsafStatus::KnownAffected
            )
        );
    }

    #[test]
    fn leap_public_cve_uncorroborated_still_queues() {
        // No CSAF document for the listed CVE: uncorroborated
        // evidence, and the operator listing still queues —
        // corroboration never suppresses Leap work.
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let check = leap_watcher(http).check_package("foo").unwrap();
        assert!(check.entry.is_some());
        assert_eq!(check.csaf.len(), 1, "{:?}", check.csaf);
        assert!(
            matches!(
                &check.csaf[0].verdict,
                crate::collectors::suse_cve::CsafVerdict::Uncorroborated(_)
            ),
            "{:?}",
            check.csaf
        );
    }

    /// The maintained-set fixture for Leap 16.0, in the
    /// live shape in miniature: the Leap project meta names
    /// its scmsync repo and one Backports component in the
    /// `standard` paths, each component repo tree holds one
    /// submodule entry per maintained package.
    fn with_maintained_set(
        http: FakeHttpClient,
        leap_packages: &[&str],
        component_packages: &[&str],
    ) -> FakeHttpClient {
        const HEAD: &str = "4681fa1363c6d1a2218eab370c698ad4532efb14455e149f48d7882f95dc4c68";
        let tree = |packages: &[&str]| {
            let entries: Vec<String> = packages
                .iter()
                .map(|package| {
                    format!(
                        r#"{{"path": "{package}", "mode": "160000", "type": "commit", "size": 0, "sha": "{HEAD}"}}"#
                    )
                })
                .collect();
            format!(
                r#"{{"sha": "{HEAD}", "tree": [{}], "truncated": false, "total_count": {}}}"#,
                entries.join(","),
                entries.len()
            )
        };
        let branch = |name: &str| {
            format!(
                r#"{{"name": "{name}", "commit": {{"id": "{HEAD}", "message": "head"}}, "protected": true}}"#
            )
        };
        http.with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/_meta",
            "<project name=\"openSUSE:Leap:16.0\">\
             <scmsync>https://src.opensuse.org/openSUSE/Leap#leap-16.0</scmsync>\
             <repository name=\"standard\"><arch>x86_64</arch>\
             <path project=\"openSUSE:Backports:SLE-16.0\" repository=\"standard\"/>\
             </repository></project>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/_meta",
            "<project name=\"openSUSE:Backports:SLE-16.0\">\
             <scmsync>https://src.opensuse.org/products/PackageHub#leap-16.0</scmsync>\
             </project>",
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/openSUSE/Leap/branches/leap-16.0",
            &branch("leap-16.0"),
        )
        .with(
            "https://src.opensuse.org/api/v1/repos/products/PackageHub/branches/leap-16.0",
            &branch("leap-16.0"),
        )
        .with(
            &format!("https://src.opensuse.org/api/v1/repos/openSUSE/Leap/git/trees/{HEAD}"),
            &tree(leap_packages),
        )
        .with(
            &format!("https://src.opensuse.org/api/v1/repos/products/PackageHub/git/trees/{HEAD}"),
            &tree(component_packages),
        )
    }

    /// The Gitea client the maintained-set read reads trees
    /// through, over the same fake HTTP layer.
    fn leap_gitea(http: &'static FakeHttpClient) -> geectl::gitea::GiteaClient<'static> {
        geectl::gitea::GiteaClient::new(
            http,
            geectl::auth::Credentials::Bearer {
                token: "test-token".to_string().into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn leap_maintained_scope_testing_only_and_sweep_bounds() {
        // Testing mode: the maintained set is read through
        // the leaf and judged against the sweep. The
        // maintained package outside the sweep (extra) is
        // never checked on the sweep-list bound; the sweep
        // package outside the set (missing) is named.
        let http = with_maintained_set(
            leap_http(Some("- Update to 1.9.\n")),
            &["foo"],
            &["bar", "extra"],
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo", "missing"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].package, "foo");
        assert!(
            http.authed_gets().iter().all(|url| !url.contains("extra/")),
            "{:?}",
            http.authed_gets()
        );
        assert_eq!(
            coverage.maintained_scope.len(),
            1,
            "{:?}",
            coverage.maintained_scope
        );
        let scope = &coverage.maintained_scope[0];
        assert_eq!(scope.maintained_packages, Some(3));
        assert_eq!(scope.components, 2);
        assert_eq!(scope.sweep_packages, 2);
        assert_eq!(scope.sweep_in_maintained, 1);
        assert_eq!(scope.sweep_not_maintained, vec!["missing".to_string()]);
        assert_eq!(scope.leap_cve_packages, 1);
        assert_eq!(scope.leap_cve_packages_in_maintained, 1);
        assert_eq!(scope.error, None);
        // The CSAF evidence rides the coverage too.
        assert_eq!(coverage.csaf.len(), 1, "{:?}", coverage.csaf);
    }

    #[test]
    fn leap_component_package_reads_component_project() {
        // A maintained package recorded only in the
        // Backports component does not exist in the Leap
        // project: the spec and changelog read from the
        // component, and the unfixed listed CVE queues.
        // The Leap-project spec read never happens.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                404,
                "not found",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.changes",
                404,
                "not found",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].factory_version, "1.9");
        assert_eq!(entries[0].cves, vec!["CVE-2026-12345".to_string()]);
        assert!(
            http.authed_gets()
                .iter()
                .all(|url| !url.contains("openSUSE:Leap:16.0/foo/")),
            "{:?}",
            http.authed_gets()
        );
        assert_eq!(coverage.maintained_scope[0].error, None);
    }

    #[test]
    fn leap_multi_component_changelog_must_name_cve_everywhere() {
        // Recorded in both components: one changelog naming
        // the CVE leaves the other component's copy
        // unfixed, so the entry queues; both naming it is
        // the landed backport and queues nothing.
        let build = |leap_changes: &str, component_changes: &str| {
            let http = with_maintained_set(leap_http(Some(leap_changes)), &["foo"], &["foo"])
                .with(
                    "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                    "Name: foo\nVersion: 1.9\n",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                    component_changes,
                );
            let http: &'static FakeHttpClient = Box::leak(Box::new(http));
            leap_watcher(http)
                .with_testing_mode(true)
                .with_leap_gitea_client(Some(leap_gitea(http)))
        };
        let (entries, _) =
            build("- Fix CVE-2026-12345.\n", "- Update to 1.9.\n").check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        let (entries, coverage) = build("- Fix CVE-2026-12345.\n", "- Fix CVE-2026-12345.\n")
            .check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.reason.contains("backport landed")),
            "{:?}",
            coverage.notes
        );
    }

    #[test]
    fn leap_second_component_local_snapshot_reads_its_service() {
        // Only the second component (the Leap project,
        // after Backports in the sorted read order) carries
        // a local snapshot: its spec names no upstream, so
        // the `_service` obs_scm URL in that same component
        // is the fallback and wires the forge date veto.
        // The first component has no `Source0:` at all, so
        // its `_service` is never read — eligibility is
        // per component, and the service tried is the
        // eligible component's own.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nSource0: foo-1.9.tar.gz\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/_service",
                "<services><service name=\"obs_scm\"><param name=\"url\">https://github.com/owner/foo.git</param></service></services>",
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        // The date veto on the service-resolved forge
        // suppresses the 2.0 candidate, so the Leap-only
        // entry queues at the shipped version instead.
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].upstream_version, "1.9", "{entries:?}");
        assert_eq!(entries[0].cves, vec!["CVE-2026-12345".to_string()]);
        assert!(coverage.failed.is_empty(), "{coverage:?}");
        let gets = http.authed_gets();
        assert!(
            gets.iter()
                .any(|url| url == "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/_service"),
            "{gets:?}"
        );
        assert!(
            gets.iter()
                .all(|url| !url.contains("Backports:SLE-16.0/foo/_service")),
            "{gets:?}"
        );
    }

    #[test]
    fn leap_component_version_mismatch_fails_closed() {
        // Components shipping different versions leave the
        // shipped copy unjudgeable: no entry, the package
        // records failed, and the warning carries neither
        // the package's versions nor a guessed verdict.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.8\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                "- Update to 1.8.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
    }

    #[test]
    fn leap_component_single_check_reads_component_project() {
        // The single-package check in testing mode spends
        // the maintained read and reads the component, like
        // the sweep: a Backports-only package queues
        // instead of 404ing in the Leap project.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            )
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                404,
                "not found",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let check = watcher.check_package("foo").unwrap();
        assert!(check.entry.is_some(), "{check:?}");
    }

    #[test]
    fn leap_component_versionless_in_one_component_refuses() {
        // One component's spec carries no parseable
        // version, the other's does: which copy ships is
        // unjudgeable, so the check refuses fail-closed
        // instead of trusting the parseable copy.
        let http = with_maintained_set(leap_http(Some("- Update.\n")), &["foo"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
                "Name: foo\nVersion: %{version}\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                "- Update to 1.9.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
    }

    #[test]
    fn leap_embargoed_component_mismatch_still_holds() {
        // An embargoed listing under a component version
        // mismatch: the held entry lands with no CVE id,
        // exactly as on any unread embargo state.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["foo"])
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.spec",
                "Name: foo\nVersion: 1.8\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Backports:SLE-16.0/foo/foo.changes",
                "- Update to 1.8.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher_embargoed(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty(), "{:?}", entries[0].cves);
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
    }

    #[test]
    fn leap_maintained_scope_absent_outside_testing() {
        // Without testing mode (and off the maintained
        // bound) no maintained read is spent.
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let (_entries, coverage) = leap_watcher(http).check_packages(&["foo"], &[]);
        assert!(coverage.maintained_scope.is_empty());
        assert!(
            http.authed_gets()
                .iter()
                .all(|url| !url.ends_with("/_meta")),
            "{:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn leap_maintained_scope_empty_sweep_and_unmaintained_release() {
        // An empty sweep still reads the maintained set in
        // testing mode: the maintained bound augments from
        // it. An unmaintained release spends no read.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["bar"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (_entries, coverage) = watcher.check_packages(&[], &[]);
        assert_eq!(coverage.maintained_scope.len(), 1);
        assert_eq!(coverage.maintained_scope[0].maintained_packages, Some(2));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "15.5".to_string(),
            })
            .with_testing_mode(true);
        let (_entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(coverage.maintained_scope.is_empty());
    }

    #[test]
    fn leap_maintained_scope_unavailable_fails_closed() {
        // No Gitea client: the maintained set is unavailable,
        // the derivation is unjudgeable, and on the
        // sweep-list bound the operator list stands — the
        // entry queues, nothing widens.
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let watcher = leap_watcher(http).with_testing_mode(true);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(coverage.maintained_scope.len(), 1);
        assert!(coverage.maintained_scope[0].error.is_some());
        assert_eq!(coverage.maintained_scope[0].maintained_packages, None);
    }

    #[test]
    fn leap_maintained_scope_156_unjudgeable_explicit_stands() {
        // Leap 15.6 has no proven maintained set: the scope
        // records that without spending a leaf read, and the
        // explicit operator list still queues its work.
        let http = leap_http(Some("- Update to 1.9.\n"))
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.spec",
                "Name: foo\nVersion: 1.8\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.changes",
                "- Update to 1.8.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "15.6".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }])
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(coverage.maintained_scope.len(), 1);
        let error = coverage.maintained_scope[0].error.as_deref().unwrap();
        assert!(error.contains("15.6"), "{error}");
        assert!(
            http.authed_gets()
                .iter()
                .all(|url| !url.ends_with("/_meta")),
            "{:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn leap_maintained_scope_embargoed_absent_is_redacted() {
        // An embargoed package absent from the maintained
        // set is counted, never named, in the scope report,
        // and its hold still lands.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["baz"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher_embargoed(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        let scope = &coverage.maintained_scope[0];
        assert!(scope.sweep_not_maintained.is_empty(), "{scope:?}");
        assert_eq!(scope.sweep_not_maintained_redacted, 1);
        assert!(!scope.log_line().contains("foo"), "{}", scope.log_line());
        // The embargoed hold fetched no CSAF document.
        assert!(coverage.csaf.is_empty());
        assert!(
            http.gets().iter().all(|url| !url.contains("ftp.suse.com")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn leap_maintained_bound_augments_listed_package() {
        // On the maintained bound a listed package inside
        // the maintained set is checked even when the
        // resolved sweep list does not name it — on its Leap
        // target only, never widening the Factory sweep.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["foo"], &["bar"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_targets(vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string(),
                },
            ])
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            }])
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, _coverage) = watcher.check_packages(&[], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].package, "foo");
        assert_eq!(
            entries[0].target,
            Target::Leap {
                version: "16.0".to_string()
            }
        );
        assert!(
            http.authed_gets()
                .iter()
                .all(|url| !url.contains("openSUSE:Factory/foo")),
            "{:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn leap_maintained_bound_skips_unmaintained_listed_package() {
        // A listed public package outside the maintained set
        // is not checked on the maintained bound, and the
        // note says so; no Leap spec is fetched for it.
        let http = with_maintained_set(leap_http(Some("- Update to 1.9.\n")), &["bar"], &["baz"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = leap_watcher(http)
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.reason.contains("not maintained for Leap 16.0")),
            "{:?}",
            coverage.notes
        );
        assert!(
            http.authed_gets()
                .iter()
                .all(|url| !url.contains("openSUSE:Leap:16.0/foo")),
            "{:?}",
            http.authed_gets()
        );
    }

    #[test]
    fn leap_maintained_bound_unavailable_skips_public_holds_embargoed() {
        // Leaf unavailable on the maintained bound: public
        // Leap work is skipped fail-closed with a note, and
        // the embargoed hold still lands with no public
        // fetch.
        let http = leap_http(Some("- Update to 1.9.\n"))
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/baz/baz.spec",
                "Name: baz\nVersion: 1.0\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:16.0/baz/baz.changes",
                "- Update to 1.0.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "baz".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ])
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
        let (entries, coverage) = watcher.check_packages(&[], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].package, "baz");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty());
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.reason.contains("unjudgeable")),
            "{:?}",
            coverage.notes
        );
        assert!(
            http.gets().iter().all(|url| !url.contains("ftp.suse.com")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn leap_maintained_bound_public_embargoed_same_package_refusal_suppresses_public() {
        // A package carrying both a public and an embargoed
        // listing does not bypass the maintained-bound
        // refusal through the embargoed listing: when the
        // embargoed CVE is already named in the changelog
        // (no hold fires) and the package is unmaintained,
        // unjudgeable, or excluded, the public part is
        // suppressed under the refusal — no public entry,
        // no CSAF fetch, no collector probe.
        let listings = || {
            vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ]
        };
        let changes = Some("- Fix CVE-2026-99999.\n");
        // Unmaintained: the maintained set names other
        // packages only.
        let http = with_maintained_set(leap_http(changes), &["bar"], &["baz"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(listings())
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.reason.contains("not maintained for Leap 16.0")),
            "{:?}",
            coverage.notes
        );
        assert!(
            http.gets()
                .iter()
                .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
            "{:?}",
            http.gets()
        );
        // Unjudgeable: no Gitea client, no maintained set.
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(changes)));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(listings())
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.reason.contains("unjudgeable")),
            "{:?}",
            coverage.notes
        );
        assert!(
            http.gets()
                .iter()
                .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
            "{:?}",
            http.gets()
        );
        // Excluded: maintained, but the exclusion wins over
        // the public part; the fixed embargoed part queues
        // nothing either.
        let http = with_maintained_set(leap_http(changes), &["foo"], &["bar"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(listings())
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained {
                exclusions: vec!["foo".to_string()],
            })
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.reason.contains("is excluded")),
            "{:?}",
            coverage.notes
        );
    }

    #[test]
    fn leap_maintained_bound_public_embargoed_same_package_hold_still_lands() {
        // The same package shape with the embargoed CVE
        // absent from the changelog under an unjudgeable
        // maintained set: the hold still lands whole, the
        // public part queues nothing beside it, and no
        // public source is fetched.
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ])
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
        let (entries, _coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].package, "foo");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty());
        assert!(
            http.gets()
                .iter()
                .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn skip_public_embargoed_same_package_suppresses_public() {
        // A package carrying both a public and an embargoed
        // listing does not bypass the operator skip through
        // the embargoed listing: when the embargoed CVE is
        // already named in the changelog (no hold fires) the
        // public part is suppressed under the skip — no
        // public entry on either target, no CSAF fetch, no
        // collector probe, and the dry-run plan names no
        // embargoed package.
        let dry_run = dry();
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Fix CVE-2026-99999.\n"))));
        let watcher = watcher_with_http(http, dry_run)
            .with_targets(vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string(),
                },
            ])
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ]);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage.notes.iter().any(|note| {
                note.override_applied == OverrideKind::Skip
                    && note.reason == "deliberately pinned upstream"
            }),
            "{:?}",
            coverage.notes
        );
        assert!(coverage.csaf.is_empty(), "{:?}", coverage.csaf);
        assert!(
            http.gets()
                .iter()
                .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
            "{:?}",
            http.gets()
        );
        assert!(
            dry_run.plan().iter().all(|line| !line.contains("foo")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn skip_embargoed_same_package_hold_still_lands() {
        // The same package shape with the embargoed CVE
        // absent from the changelog: the skip does not
        // suppress the embargoed hold, the public part
        // queues nothing beside it, no public source is
        // fetched, and the dry-run plan stays redacted.
        let dry_run = dry();
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let watcher = watcher_with_http(http, dry_run)
            .with_targets(vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string(),
                },
            ])
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ]);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].package, "foo");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty());
        assert!(
            coverage.notes.iter().any(|note| {
                note.override_applied == OverrideKind::Skip
                    && note.reason == "deliberately pinned upstream"
            }),
            "{:?}",
            coverage.notes
        );
        assert!(coverage.csaf.is_empty(), "{:?}", coverage.csaf);
        assert!(
            http.gets()
                .iter()
                .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
            "{:?}",
            http.gets()
        );
        assert!(
            dry_run.plan().iter().all(|line| !line.contains("foo")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn skip_embargoed_factory_only_still_notes_skip_redacted() {
        // No Leap target in the sweep: the Factory check
        // holds, nothing queues or probes, and the skip
        // note still rides the coverage with a redacted
        // dry-run line.
        let dry_run = dry();
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Fix CVE-2026-99999.\n"))));
        let watcher = watcher_with_http(http, dry_run).with_leap_cves(vec![
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: false,
            },
            crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            },
        ]);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage.notes.iter().any(|note| {
                note.override_applied == OverrideKind::Skip
                    && note.reason == "deliberately pinned upstream"
            }),
            "{:?}",
            coverage.notes
        );
        assert!(http.gets().is_empty(), "{:?}", http.gets());
        assert!(
            dry_run.plan().iter().all(|line| !line.contains("foo")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn skip_wins_over_maintained_bound_refusal_for_embargoed_package() {
        // Skip and an unmaintained refusal both stand: the
        // public part is suppressed under the skip (skip
        // wins over every other field), so the note is the
        // skip, not the maintained-bound refusal.
        let http = with_maintained_set(
            leap_http(Some("- Fix CVE-2026-99999.\n")),
            &["bar"],
            &["baz"],
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ])
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] })
            .with_leap_gitea_client(Some(leap_gitea(http)));
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty(), "{entries:?}");
        assert!(
            coverage.notes.iter().any(|note| {
                note.override_applied == OverrideKind::Skip
                    && note.reason == "deliberately pinned upstream"
            }),
            "{:?}",
            coverage.notes
        );
        assert!(
            coverage
                .notes
                .iter()
                .all(|note| !note.reason.contains("not maintained")),
            "{:?}",
            coverage.notes
        );
        assert!(
            http.gets()
                .iter()
                .all(|url| !url.contains("ftp.suse.com") && !url.contains("repology.org")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn skip_embargoed_leap_check_error_still_notes_skip_redacted() {
        // The Leap changelog read fails before the refusal
        // note is built: the embargoed held entry still
        // lands from the sweep's error arm, and the skip
        // note rides with it — the public suppression is
        // noted with the skip reason even on the error path,
        // dry-run redacted.
        let dry_run = dry();
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(None)));
        let watcher = watcher_with_http(http, dry_run)
            .with_targets(vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string(),
                },
            ])
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ]);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty());
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.override_applied == OverrideKind::Skip
                    && note.reason == "deliberately pinned upstream")
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("operator skip (redacted)")),
            "{:?}",
            dry_run.plan()
        );
        assert!(
            dry_run.plan().iter().all(|line| !line.contains("foo")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn maintained_bound_embargoed_leap_check_error_still_notes_refusal() {
        // The maintained-bound sibling of the same hole: an
        // unjudgeable maintained set refuses the public
        // part, the Leap changelog read then fails, and the
        // refusal note still rides the held entry the error
        // arm queues, dry-run redacted.
        let dry_run = dry();
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(None)));
        let watcher = watcher_with_http(http, dry_run)
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ])
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty());
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.reason.contains("unjudgeable"))
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("maintained bound (redacted)")),
            "{:?}",
            dry_run.plan()
        );
        assert!(
            dry_run.plan().iter().all(|line| !line.contains("foo")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn skip_embargoed_versionless_leap_spec_still_queues_held() {
        // The Leap spec carries no Version field, so the
        // check returns before the changelog read: the
        // embargoed state is unread, and the held entry
        // still lands (empty versions, no CVE ids, as the
        // sweep error arm queues it) beside the skip note,
        // dry-run redacted. The Factory target holds.
        let dry_run = dry();
        let http = leap_http(Some("- Fix CVE-2026-99999.\n")).with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nRelease: 1\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, dry_run)
            .with_targets(vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string(),
                },
            ])
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ]);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(
            entries[0].target,
            Target::Leap {
                version: "16.0".to_string()
            }
        );
        assert!(entries[0].embargoed);
        assert_eq!(entries[0].factory_version, "");
        assert_eq!(entries[0].upstream_version, "");
        assert!(entries[0].cves.is_empty());
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
        assert!(
            matches!(coverage.verdict, CoverageVerdict::Partial { .. }),
            "{:?}",
            coverage.verdict
        );
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.override_applied == OverrideKind::Skip
                    && note.reason == "deliberately pinned upstream")
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.reason == crate::queue::EMBARGO_HOLD_REASON)
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        // No public source and no changelog read: the
        // versionless return precedes both.
        assert!(
            http.gets().iter().all(|url| !url.contains("ftp.suse.com")
                && !url.contains("repology.org")
                && !url.ends_with(".changes")),
            "{:?}",
            http.gets()
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("operator skip (redacted)")),
            "{:?}",
            dry_run.plan()
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("would queue: embargoed security update held")),
            "{:?}",
            dry_run.plan()
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .all(|line| !line.contains("foo") && !line.contains("99999")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn maintained_bound_embargoed_versionless_leap_spec_still_queues_held() {
        // The maintained-bound sibling: an unjudgeable
        // maintained set refuses the public part, the Leap
        // spec then carries no Version field, and the held
        // entry still lands beside the refusal note,
        // dry-run redacted.
        let dry_run = dry();
        let http = leap_http(Some("- Fix CVE-2026-99999.\n")).with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nRelease: 1\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, dry_run)
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ])
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained { exclusions: vec![] });
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert_eq!(entries[0].factory_version, "");
        assert_eq!(entries[0].upstream_version, "");
        assert!(entries[0].cves.is_empty());
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
        assert!(
            matches!(coverage.verdict, CoverageVerdict::Partial { .. }),
            "{:?}",
            coverage.verdict
        );
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.reason.contains("unjudgeable"))
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.reason == crate::queue::EMBARGO_HOLD_REASON)
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .any(|line| line.contains("maintained bound (redacted)")),
            "{:?}",
            dry_run.plan()
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .all(|line| !line.contains("foo") && !line.contains("99999")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn embargoed_versionless_leap_spec_still_queues_held() {
        // No refusal standing: a plain embargoed listing
        // whose Leap spec carries no Version field still
        // queues the held entry — unread embargo state
        // fails closed, never a silent Complete sweep with
        // no hold.
        let dry_run = dry();
        let http = leap_http(Some("- Fix CVE-2026-99999.\n")).with(
            "https://api.opensuse.org/source/openSUSE:Leap:16.0/foo/foo.spec",
            "Name: foo\nRelease: 1\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, dry_run)
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-99999".to_string(),
                embargoed: true,
            }]);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert_eq!(entries[0].factory_version, "");
        assert_eq!(entries[0].upstream_version, "");
        assert!(entries[0].cves.is_empty());
        assert_eq!(coverage.failed, vec!["foo".to_string()]);
        assert!(
            matches!(coverage.verdict, CoverageVerdict::Partial { .. }),
            "{:?}",
            coverage.verdict
        );
        assert_eq!(
            coverage
                .notes
                .iter()
                .filter(|note| note.reason == crate::queue::EMBARGO_HOLD_REASON)
                .count(),
            1,
            "{:?}",
            coverage.notes
        );
        assert!(
            dry_run
                .plan()
                .iter()
                .all(|line| !line.contains("foo") && !line.contains("99999")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn skip_embargoed_note_deduped_across_leap_targets() {
        // Two Leap targets refuse the same public part under
        // the same skip: the note carries no target, so the
        // coverage (and the feed it rides) carries it once,
        // not once per target.
        let dry_run = dry();
        let http = leap_http(Some("- Fix CVE-2026-99999.\n"))
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.spec",
                "Name: foo\nVersion: 1.8\n",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Leap:15.6/foo/foo.changes",
                "- Fix CVE-2026-99999.\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, dry_run)
            .with_targets(vec![
                Target::Leap {
                    version: "16.0".to_string(),
                },
                Target::Leap {
                    version: "15.6".to_string(),
                },
            ])
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: true,
                },
            ]);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty(), "{entries:?}");
        assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Skip);
        assert_eq!(coverage.notes[0].reason, "deliberately pinned upstream");
        assert!(
            dry_run.plan().iter().all(|line| !line.contains("foo")),
            "{:?}",
            dry_run.plan()
        );
    }

    #[test]
    fn leap_maintained_scope_log_line_caps_not_maintained_names() {
        // The sweep on the maintained bound is the resolved
        // Factory scope, so the not-maintained naming in the
        // discovery log line is capped: the count plus the
        // first five names, never the whole list.
        let scope = LeapMaintainedScope {
            target: Target::Leap {
                version: "16.0".to_string(),
            },
            sweep_packages: 8,
            maintained_packages: Some(2),
            components: 2,
            sweep_in_maintained: 0,
            sweep_not_maintained: (0..8).map(|index| format!("pkg{index}")).collect(),
            sweep_not_maintained_redacted: 0,
            leap_cve_packages: 0,
            leap_cve_packages_in_maintained: 0,
            error: None,
        };
        let line = scope.log_line();
        assert!(
            line.contains(
                "8 sweep package(s) not maintained for this release: \
                 pkg0, pkg1, pkg2, pkg3, pkg4, and 3 more"
            ),
            "{line}"
        );
        assert!(!line.contains("pkg5"), "{line}");
    }

    fn csaf_discovery_http() -> FakeHttpClient {
        leap_http(Some("- Update to 1.9.\n"))
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/changes.csv",
                "\"2026/cve-2026-22222.json\",\"2026-12-27T00:43:33Z\"\n\"2026/cve-2026-33333.json\",\"2026-12-26T00:43:33Z\"\n",
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-22222.json",
                r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"}, "product_tree": {"relationships": [{"category": "default_component_of", "full_product_name": {"name": "foo as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:foo"}, "product_reference": "foo", "relates_to_product_reference": "openSUSE Leap 16.0"}]}, "vulnerabilities": [{"cve": "CVE-2026-22222", "product_status": {"known_affected": ["openSUSE Leap 16.0:foo"]}}]}"#,
            )
            .with(
                "https://ftp.suse.com/pub/projects/security/csaf-vex/2026/cve-2026-33333.json",
                r#"{"document": {"category": "csaf_vex", "csaf_version": "2.0"}, "product_tree": {"relationships": [{"category": "default_component_of", "full_product_name": {"name": "bar as component of openSUSE Leap 16.0", "product_id": "openSUSE Leap 16.0:bar"}, "product_reference": "bar", "relates_to_product_reference": "openSUSE Leap 16.0"}]}, "vulnerabilities": [{"cve": "CVE-2026-33333", "product_status": {"known_affected": ["openSUSE Leap 16.0:bar"]}}]}"#,
            )
    }

    #[test]
    fn leap_csaf_discovery_admits_explicit_package_hit() {
        // A discovered exact known_affected hit for a
        // maintained sweep package joins the operator list:
        // the changelog does not name it, so the security
        // entry carries it. A maintained hit outside the
        // sweep list (bar) admits nothing on the sweep-list
        // bound and widens nothing.
        let http = with_maintained_set(csaf_discovery_http(), &["foo"], &["bar"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)))
            .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].cves, vec!["CVE-2026-22222".to_string()]);
        let discovery = coverage.csaf_discovery.expect("discovery report");
        assert_eq!(discovery.hits.len(), 1, "{discovery:?}");
        assert_eq!(discovery.hits[0].package, "foo");
        assert!(discovery.complete, "{discovery:?}");
    }

    #[test]
    fn leap_csaf_discovery_absent_outside_testing() {
        // Without testing mode no discovery scan is spent,
        // even with state wired.
        let http: &'static FakeHttpClient = Box::leak(Box::new(csaf_discovery_http()));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher =
            leap_watcher(http).with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        let (_entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(coverage.csaf_discovery.is_none());
        assert!(
            http.gets().iter().all(|url| !url.contains("changes.csv")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn leap_csaf_discovery_embargoed_package_suppressed() {
        // A public hit for an embargoed package admits
        // nothing and is counted redacted, never named; the
        // held entry stands.
        let http = with_maintained_set(csaf_discovery_http(), &["foo"], &["bar"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher = leap_watcher_embargoed(http)
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)))
            .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert!(entries[0].cves.is_empty());
        let discovery = coverage.csaf_discovery.expect("discovery report");
        assert!(discovery.hits.is_empty(), "{discovery:?}");
        assert!(discovery.redacted >= 1, "{discovery:?}");
        assert!(
            !discovery.log_line().contains("foo"),
            "{}",
            discovery.log_line()
        );
    }

    #[test]
    fn leap_csaf_discovery_outside_maintained_set_admits_nothing() {
        // A hit for a sweep package outside the maintained
        // set admits nothing: discovery is scoped to the
        // maintained set on every bound.
        let http = with_maintained_set(csaf_discovery_http(), &["bar"], &["baz"]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_testing_mode(true)
            .with_leap_gitea_client(Some(leap_gitea(http)))
            .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        let discovery = coverage.csaf_discovery.expect("discovery report");
        assert!(discovery.hits.is_empty(), "{discovery:?}");
    }

    #[test]
    fn leap_csaf_discovery_leaf_unavailable_admits_nothing() {
        // No Gitea client, no maintained set: discovery
        // admits nothing rather than widening on an
        // unjudgeable scope.
        let http: &'static FakeHttpClient = Box::leak(Box::new(csaf_discovery_http()));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_testing_mode(true)
            .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty(), "{entries:?}");
        let discovery = coverage.csaf_discovery.expect("discovery report");
        assert!(discovery.hits.is_empty(), "{discovery:?}");
        assert_eq!(coverage.maintained_scope.len(), 1);
        assert!(coverage.maintained_scope[0].error.is_some());
    }

    #[test]
    fn leap_csaf_discovery_maintained_bound_augments() {
        // On the maintained bound a discovered hit inside
        // the maintained set is checked even when the sweep
        // list is empty; an excluded maintained package
        // admits nothing.
        let http = with_maintained_set(
            csaf_discovery_http()
                .with(
                    "https://repology.org/api/v1/project/bar",
                    r#"[{"repo": "fedora_41", "version": "1.0", "status": "newest"}]"#,
                )
                .with(
                    "https://release-monitoring.org/api/v2/projects/?name=bar&items_per_page=250",
                    r#"{"items": []}"#,
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0/bar/bar.spec",
                    "Name: bar\nVersion: 1.0\n",
                )
                .with(
                    "https://api.opensuse.org/source/openSUSE:Leap:16.0/bar/bar.changes",
                    "- Update to 1.0.\n",
                ),
            &["foo"],
            &["bar"],
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dir = crate::test_support::test_tempdir().unwrap();
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_testing_mode(true)
            .with_leap_scope_bound(LeapScopeBound::Maintained {
                exclusions: vec!["bar".to_string()],
            })
            .with_leap_gitea_client(Some(leap_gitea(http)))
            .with_csaf_discovery_state(dir.path().join("csaf.json"), false);
        let (entries, coverage) = watcher.check_packages(&[], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].package, "foo");
        assert_eq!(entries[0].cves, vec!["CVE-2026-22222".to_string()]);
        let discovery = coverage.csaf_discovery.expect("discovery report");
        assert_eq!(discovery.hits.len(), 1, "{discovery:?}");
        assert_eq!(discovery.hits[0].package, "foo");
    }

    fn leap_watcher_embargoed(http: &'static FakeHttpClient) -> Watcher<'static> {
        watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: true,
            }])
    }

    #[test]
    fn leap_embargoed_cve_queues_held_without_public_probe() {
        // An embargoed CVE absent from the changelog queues a
        // held entry at the shipped version, carrying no CVE
        // id, before any collector probes a public source: the
        // only reads are the Leap spec and changelog.
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let check = leap_watcher_embargoed(http).check_package("foo").unwrap();
        let entry = check.entry.unwrap();
        assert!(entry.embargoed);
        assert_eq!(entry.kind, UpdateKind::Security);
        assert_eq!(entry.factory_version, "1.9");
        assert_eq!(entry.upstream_version, "1.9");
        assert!(entry.cves.is_empty(), "{:?}", entry.cves);
        assert!(!check.probed);
        assert!(http.gets().is_empty(), "{:?}", http.gets());
        assert!(
            http.authed_gets()
                .iter()
                .all(|url| url.contains("api.opensuse.org")),
            "{:?}",
            http.authed_gets()
        );
        assert!(
            check
                .notes
                .iter()
                .all(|note| !note.reason.contains("CVE-2026-12345")),
            "{:?}",
            check.notes
        );
        assert!(!would_queue_note(&entry).contains("foo"));
        assert!(!would_queue_note(&entry).contains("CVE-2026-12345"));
    }

    #[test]
    fn leap_embargoed_cve_holds_public_cve_too() {
        // A public CVE beside an embargoed one does not file
        // around the embargo: the package holds whole, and the
        // held entry names neither CVE.
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: true,
                },
            ]);
        let check = watcher.check_package("foo").unwrap();
        let entry = check.entry.unwrap();
        assert!(entry.embargoed);
        assert!(entry.cves.is_empty(), "{:?}", entry.cves);
        // Zero CSAF fetch while the embargo holds, public
        // CVE beside it or not: neither id reaches the tree.
        assert!(check.csaf.is_empty());
        assert!(
            http.gets().iter().all(|url| !url.contains("ftp.suse.com")
                && !url.contains("12345")
                && !url.contains("99999")),
            "{:?}",
            http.gets()
        );
    }

    #[test]
    fn leap_embargoed_cve_named_in_changelog_does_not_hold() {
        // The changelog naming the CVE is disclosure in the
        // package record: the public path proceeds and the
        // entry carries only the public CVE.
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some(
            "- Backport the fix for CVE-2026-12345.\n",
        ))));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-99999".to_string(),
                    embargoed: false,
                },
                crate::config::LeapCve {
                    package: "foo".to_string(),
                    cve: "CVE-2026-12345".to_string(),
                    embargoed: true,
                },
            ]);
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert!(!entry.embargoed);
        assert_eq!(entry.cves, vec!["CVE-2026-99999".to_string()]);
        assert_eq!(entry.upstream_version, "2.0");
    }

    #[test]
    fn leap_embargoed_cve_holds_factory_target_too() {
        // Factory beside Leap: the embargoed package queues
        // only the held Leap entry, never a Factory entry.
        let http = leap_http(Some("- Update to 1.9.\n")).with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nVersion: 1.9\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_targets(vec![
                Target::Factory,
                Target::Leap {
                    version: "16.0".to_string(),
                },
            ])
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "CVE-2026-12345".to_string(),
                embargoed: true,
            }]);
        let (entries, _coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0].embargoed);
        assert_eq!(
            entries[0].target,
            Target::Leap {
                version: "16.0".to_string()
            }
        );
    }

    #[test]
    fn leap_changelog_naming_the_cve_queues_nothing() {
        // The backport landed: a newer upstream alone is not
        // Leap work, and the suppression notes.
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some(
            "- Backport the fix for CVE-2026-12345.\n",
        ))));
        let check = leap_watcher(http).check_package("foo").unwrap();
        assert!(check.entry.is_none());
        assert!(check.probed);
        assert!(
            check
                .notes
                .iter()
                .any(|note| note.override_applied == OverrideKind::Leap
                    && note.reason.contains("backport landed")),
            "{:?}",
            check.notes
        );
    }

    #[test]
    fn leap_custom_policy_decline_emits_no_backport_note() {
        // A custom policy replaces the Leap decision: its
        // decline must not carry the built-in backport note,
        // even when the changelog names every listed CVE.
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(Some(
            "- Backport the fix for CVE-2026-12345.\n",
        ))));
        let watcher = leap_watcher(http).with_policy(Box::new(NeverUpdate));
        let check = watcher.check_package("foo").unwrap();
        assert!(check.entry.is_none());
        assert!(
            check
                .notes
                .iter()
                .all(|note| note.override_applied != OverrideKind::Leap),
            "{:?}",
            check.notes
        );
    }

    #[test]
    fn leap_package_without_listed_cve_is_not_probed() {
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let watcher = watcher_with_http(http, live()).with_target(Target::Leap {
            version: "16.0".to_string(),
        });
        let check = watcher.check_package("foo").unwrap();
        assert!(check.entry.is_none());
        assert!(!check.probed);
        assert_eq!(check.notes.len(), 1);
        assert_eq!(check.notes[0].override_applied, OverrideKind::Leap);
        assert!(http.gets().is_empty(), "{:?}", http.gets());
    }

    #[test]
    fn leap_unread_changelog_fails_closed() {
        let http: &'static FakeHttpClient = Box::leak(Box::new(leap_http(None)));
        let err = leap_watcher(http).check_package("foo").unwrap_err();
        assert!(matches!(
            err,
            WatchError::Obs(ref e) if e.kind() == geectl::error::ErrorKind::NotFound
        ));
    }

    #[test]
    fn leap_invalid_listed_cve_fails_loudly() {
        let http: &'static FakeHttpClient =
            Box::leak(Box::new(leap_http(Some("- Update to 1.9.\n"))));
        let watcher = watcher_with_http(http, live())
            .with_target(Target::Leap {
                version: "16.0".to_string(),
            })
            .with_leap_cves(vec![crate::config::LeapCve {
                package: "foo".to_string(),
                cve: "not-a-cve".to_string(),
                embargoed: false,
            }]);
        let err = watcher.check_package("foo").unwrap_err();
        assert!(matches!(err, WatchError::InvalidLeapCve));
    }

    #[test]
    fn single_anitya_only_is_not_queued() {
        // A single non-multi-source collector (Anitya alone) confirms only
        // with a second collector agreeing or an upstream check.
        let http = FakeHttpClient::new()
            .with("https://repology.org/api/v1/project/foo", "[]")
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}]}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn check_packages_skips_failed_package_and_continues() {
        // One bad package (its Factory spec is unavailable) is logged
        // and skipped; the good package behind it is still checked.
        // "bad" has no canned spec URL, so its check errors; "good"
        // has every URL canned.
        let http = source0_http("good", "2.0", "Name: good\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["bad", "good"], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].package, "good");
        // "bad" errored before probing, so only "good" counts as
        // checked — but the failed package still folds into the
        // verdict's undetermined: no source determined it, so the
        // sweep reads Partial naming it instead of a clean Complete
        // that would hide the Factory 404.
        assert_eq!(coverage.checked, 1);
        assert_eq!(coverage.packages.len(), 1);
        assert_eq!(coverage.packages[0].package, "good");
        assert_eq!(coverage.failed, vec!["bad".to_string()]);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec![],
                undetermined: vec!["bad".to_string()],
            }
        );
    }

    #[test]
    fn distrowatch_retries_losses_and_refreshes_between_sweeps() {
        use crate::collectors::distrowatch::DISTROWATCH_URL;
        use std::cell::Cell;

        struct Pages(Cell<usize>);
        impl HttpClient for Pages {
            fn get(&self, url: &str) -> Result<String, HttpError> {
                if url.starts_with("https://repology.org/") {
                    return Ok(r#"[{"repo":"fedora_41","version":"2","status":"newest"}]"#.into());
                }
                if url.starts_with("https://release-monitoring.org/") {
                    return Ok(r#"{"items":[]}"#.into());
                }
                assert_eq!(url, DISTROWATCH_URL);
                let call = self.0.get() + 1;
                self.0.set(call);
                match call {
                    1 => Err(HttpError::Other("offline".into())),
                    2 => Ok("<table><tr><td>b</td><td>2</td></tr>".into()),
                    3 => Ok("<table><tr><td>c</td><td>2</td></tr></table>".into()),
                    _ => Ok("<table><tr><td>d</td><td>2</td></tr></table>".into()),
                }
            }

            fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
                unreachable!()
            }
        }

        let mut specs = FakeHttpClient::new();
        for name in ["a", "b", "c", "d"] {
            specs = specs.with(
                &crate::test_support::obs_file_url(
                    geectl::obs::OBS_API_BASE,
                    "openSUSE:Factory",
                    name,
                    &format!("{name}.spec"),
                ),
                "Version: 1\n",
            );
        }
        let obs = crate::test_support::test_obs_client(&specs);
        let pages = Pages(Cell::new(0));
        let watcher = Watcher::new(&pages, FactoryClient::new(&obs), None, live());
        let (entries, coverage) = watcher.check_packages(&["a", "b", "c", "d"], &[]);
        assert_eq!(pages.0.get(), 3);
        assert_eq!(coverage.packages[0].lost, ["distrowatch"]);
        assert_eq!(coverage.packages[1].lost, ["distrowatch"]);
        assert!(coverage.packages[2..].iter().all(|p| p.lost.is_empty()));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].package, "c");

        let (entries, coverage) = watcher.check_packages(&["c", "d"], &[]);
        assert_eq!(pages.0.get(), 4);
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].package, "d");
        watcher.check_package("d").unwrap();
        assert_eq!(pages.0.get(), 5);
    }

    #[test]
    fn spec_without_version_is_not_probed() {
        // A spec with no Version field: the Factory read gives no
        // version, so no collector runs — the check is explicitly
        // not probed (and the sweep skips it, never counts it as
        // checked). A missing spec is different: it 404s and takes
        // the Err arm, never this branch.
        let http = FakeHttpClient::new().with(
            "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
            "Name: foo\nRelease: 1\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let check = watcher.check_package("foo").unwrap();
        assert!(check.entry.is_none());
        assert!(!check.probed);
        assert!(check.outcomes.is_empty());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(http.gets().iter().all(|url| !url.contains("distrowatch")));
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 0);
        assert!(coverage.failed.is_empty());
        // Not probed, not failed: the sweep reads Complete —
        // there is nothing to report, never an empty Partial.
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    }

    #[test]
    fn empty_sweep_reads_complete() {
        // Nothing to check, nothing failed, nothing lost: the
        // verdict is Complete, never a Partial naming nobody.
        let http = FakeHttpClient::new();
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&[], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 0);
        assert!(coverage.failed.is_empty());
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    }

    fn coverage_with(verdict: CoverageVerdict) -> WatchCoverage {
        WatchCoverage {
            checked: 0,
            packages: vec![],
            warnings: vec![],
            failed: vec![],
            verdict,
            notes: vec![],
            csaf: vec![],
            maintained_scope: vec![],
            csaf_discovery: None,
        }
    }

    fn git_failure(project: &str, packages: &[&str]) -> crate::hygiene::GitScopeFailure {
        crate::hygiene::GitScopeFailure {
            project: project.to_string(),
            packages: packages.iter().map(|p| p.to_string()).collect(),
            error: "boom".to_string(),
        }
    }

    #[test]
    fn merge_git_scope_failures_degrades_complete_to_partial() {
        // A clean sweep with a failed git read is Partial, not
        // Complete: the git-maintainership source is lost and
        // the unread package is undetermined, with one warning
        // naming the failure.
        let mut coverage = coverage_with(CoverageVerdict::Complete);
        coverage.merge_git_scope_failures(&[git_failure("devel:bar", &["bar"])]);
        assert_eq!(coverage.warnings.len(), 1);
        assert!(
            coverage.warnings[0].contains("devel:bar"),
            "warning names no project: {}",
            coverage.warnings[0]
        );
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["git-maintainership".to_string()],
                undetermined: vec!["bar".to_string()],
            }
        );
    }

    #[test]
    fn merge_git_scope_failures_skips_packages_the_sweep_checked() {
        // A package the OBS leg also maintains was checked
        // anyway: the git failure does not make it undetermined
        // — its coverage is already recorded. Only the unchecked
        // package lands in undetermined.
        let mut coverage = coverage_with(CoverageVerdict::Complete);
        coverage.packages.push(crate::discovery::PackageCoverage {
            target: crate::target::Target::Factory,
            package: "foo".to_string(),
            sources: vec![],
            lost: vec![],
        });
        coverage.merge_git_scope_failures(&[git_failure("devel:bar", &["foo", "bar"])]);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["git-maintainership".to_string()],
                undetermined: vec!["bar".to_string()],
            }
        );
    }

    #[test]
    fn merge_git_scope_failures_merges_into_an_existing_partial() {
        // An already-Partial verdict keeps its lost sources and
        // undetermined packages, with the git leg merged in —
        // and a leg-level failure (no packages) degrades the
        // verdict without naming undetermined packages.
        let mut coverage = coverage_with(CoverageVerdict::Partial {
            lost: vec!["repology".to_string()],
            undetermined: vec!["qux".to_string()],
        });
        coverage.merge_git_scope_failures(&[git_failure("devel:bar", &["bar"])]);
        coverage.merge_git_scope_failures(&[git_failure("no Gitea client", &[])]);
        assert_eq!(coverage.warnings.len(), 2);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["repology".to_string(), "git-maintainership".to_string(),],
                undetermined: vec!["qux".to_string(), "bar".to_string()],
            }
        );
    }

    #[test]
    fn merge_git_scope_failures_is_a_noop_without_failures() {
        // A clean git leg changes nothing: the verdict stands
        // and no warning appears.
        let mut coverage = coverage_with(CoverageVerdict::Complete);
        coverage.merge_git_scope_failures(&[]);
        assert!(coverage.warnings.is_empty());
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    }

    struct FailingUpstream;

    impl crate::collectors::upstream::UpstreamChecker for FailingUpstream {
        fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
            Err(HttpError::Other("garbage upstream body".to_string()))
        }
    }

    #[test]
    fn upstream_confirm_error_is_partial_coverage_not_complete() {
        // A single-source candidate whose upstream confirm errors
        // is not a clean unconfirmed read: the sweep reports
        // Partial with the failure named, never Complete with zero
        // entries.
        let http = FakeHttpClient::new()
            .with("https://repology.org/api/v1/project/foo", r#"[]"#)
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}]}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let watcher = Watcher::new(
            http,
            FactoryClient::new(obs),
            Some(Box::new(FailingUpstream)),
            live(),
        );
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 1);
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
        assert!(
            coverage
                .warnings
                .iter()
                .any(|w| w.contains("upstream confirm failed for foo"))
        );
    }

    #[test]
    fn confirm_error_on_newer_stays_visible_when_older_queues() {
        // The lone Anitya 2.1 reaches the upstream check and
        // errors; the older multi-source Repology 2.0 still
        // queues, but the error is not dropped with the fallback:
        // coverage stays Partial and names the failure, so a
        // possibly-missed newer release never reads Complete.
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": [{"name": "foo", "stable_versions": ["2.1"]}]}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let watcher = Watcher::new(
            http,
            FactoryClient::new(obs),
            Some(Box::new(FailingUpstream)),
            live(),
        );
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
        assert!(
            coverage
                .warnings
                .iter()
                .any(|w| w.contains("upstream confirm failed for foo")),
            "{:?}",
            coverage.warnings
        );
    }

    #[test]
    fn probed_package_counts_as_checked() {
        // The positive side of the flag: a package whose collectors
        // ran is probed even when no candidate confirms.
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let check = watcher.check_package("foo").unwrap();
        assert!(check.probed);
        assert!(!check.outcomes.is_empty());
    }

    #[test]
    fn all_error_sweep_reads_partial_not_complete() {
        // Every package errors before probing (no canned spec
        // URL): the sweep checked nothing, so it never reads
        // Complete — and the failed package is named, not just
        // logged.
        let http = FakeHttpClient::new();
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["bad"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 0);
        assert_eq!(coverage.failed, vec!["bad".to_string()]);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec![],
                undetermined: vec!["bad".to_string()],
            }
        );
    }

    #[test]
    fn lost_source_reads_partial_not_silent() {
        // A lost source read: Anitya fails (no canned
        // response — the retry-then-swallow path in the skill), but
        // Repology determines the package, so the entry is still
        // queued — and the sweep reads Partial with the lost source
        // named, never a clean Complete.
        let http = FakeHttpClient::new()
        .with(
            "https://repology.org/api/v1/project/good",
            r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
        )
        .with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        )
        .with(
            "https://api.opensuse.org/source/openSUSE:Factory/good/good.spec",
            "Name: good\nVersion: 1.9\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["good"], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(coverage.checked, 1);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["anitya".to_string()],
                undetermined: vec![],
            }
        );
        assert_eq!(coverage.packages[0].lost, vec!["anitya".to_string()]);
        assert_eq!(coverage.warnings.len(), 1);
        assert!(coverage.warnings[0].contains("anitya"));
    }

    #[test]
    fn spec_resolved_github_confirm_presents_the_configured_token() {
        // The production checker is built per package from the
        // spec's forge: it must carry the watcher's forge
        // token, or the confirm reads unauthenticated at
        // 60/hour and a sweep confirm-fails on quota timing.
        // The fake serves the releases list only to the
        // fixture token, so an unauthenticated read cannot
        // confirm the lone Anitya candidate.
        let http = sweep_http(&[("foo", "1.9", "1.9")])
            .with("https://repology.org/api/v1/project/foo", "[]")
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": [{"name": "foo", "stable_versions": ["2.0"]}], "total_items": 1}"#,
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
            )
            .with_bearer(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                "tok-fixture",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
        let check = watcher.check_package("foo").unwrap();
        let entry = check.entry.expect("token-confirmed candidate queues");
        assert_eq!(entry.upstream_version, "2.0");
        assert_eq!(http.bearer_gets().len(), 1);
    }

    #[test]
    fn forbidden_is_repository_local_in_the_sweep() {
        // Two packages, same forge token: foo's repository
        // answers 403, bar's is accessible. The denial is
        // foo's alone — bar still confirms and queues,
        // while foo reads undetermined.
        let mut http = sweep_http(&[("foo", "1.9", "1.9"), ("bar", "1.9", "1.9")]);
        for package in ["foo", "bar"] {
            http = http
                .with(
                    &format!(
                        "https://repology.org/api/v1/project/{}",
                        crate::collectors::encode_path(package)
                    ),
                    "[]",
                )
                .with(
                    &format!(
                        "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                        crate::collectors::encode_query(package)
                    ),
                    &format!(
                        r#"{{"items": [{{"name": "{package}", "stable_versions": ["2.0"]}}], "total_items": 1}}"#
                    ),
                )
                .with(
                    &crate::test_support::obs_file_url(
                        geectl::obs::OBS_API_BASE,
                        "openSUSE:Factory",
                        package,
                        &format!("{package}.spec"),
                    ),
                    &format!(
                        "Name: {package}\nVersion: 1.9\nURL: https://github.com/owner/{package}\nSource0: %{{name}}-%{{version}}.tar.zst\n"
                    ),
                );
        }
        let http = http
            .with_status(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                403,
                "forbidden",
            )
            .with(
                "https://api.github.com/repos/owner/bar/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
        assert_eq!(entries.len(), 1, "accessible bar must queue: {entries:?}");
        assert_eq!(entries[0].package, "bar");
        assert_eq!(http.bearer_gets().len(), 2, "{:?}", http.bearer_gets());
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    }

    #[test]
    fn unauthenticated_401_confirm_does_not_stop_the_sweep() {
        // No forge token: foo's public confirm read answers
        // 401 (a proxy refusal, no credential presented).
        // That is a plain failure, never an auth rejection:
        // bar still confirms and queues and no auth note
        // trips the sweep breaker.
        let mut http = sweep_http(&[("foo", "1.9", "1.9"), ("bar", "1.9", "1.9")]);
        for package in ["foo", "bar"] {
            http = http
                .with(
                    &format!(
                        "https://repology.org/api/v1/project/{}",
                        crate::collectors::encode_path(package)
                    ),
                    "[]",
                )
                .with(
                    &format!(
                        "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                        crate::collectors::encode_query(package)
                    ),
                    &format!(
                        r#"{{"items": [{{"name": "{package}", "stable_versions": ["2.0"]}}], "total_items": 1}}"#
                    ),
                )
                .with(
                    &crate::test_support::obs_file_url(
                        geectl::obs::OBS_API_BASE,
                        "openSUSE:Factory",
                        package,
                        &format!("{package}.spec"),
                    ),
                    &format!(
                        "Name: {package}\nVersion: 1.9\nURL: https://github.com/owner/{package}\nSource0: %{{name}}-%{{version}}.tar.zst\n"
                    ),
                );
        }
        let http = http
            .with_status(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                401,
                "unauthorized",
            )
            .with(
                "https://api.github.com/repos/owner/bar/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let _ = crate::error::take_auth_rejection();
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
        assert_eq!(entries.len(), 1, "accessible bar must queue: {entries:?}");
        assert_eq!(entries[0].package, "bar");
        assert_eq!(http.bearer_gets().len(), 0, "{:?}", http.bearer_gets());
        assert_eq!(crate::error::take_auth_rejection(), None);
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    }

    #[test]
    fn unauthenticated_401_date_veto_does_not_trip_the_auth_note() {
        // Multi-source candidate confirms without the forge;
        // the date veto asks unauthenticated and gets 401.
        // No credential was presented: the string verdict
        // stands, coverage reads Partial, and no auth note
        // trips the breaker.
        let http = sweep_http(&[("foo", "1.9", "2.0")])
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
            )
            .with_status(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                401,
                "unauthorized",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let _ = crate::error::take_auth_rejection();
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "string verdict stands: {entries:?}");
        assert_eq!(crate::error::take_auth_rejection(), None);
        assert!(
            coverage
                .warnings
                .iter()
                .any(|warning| warning.contains("date check failed")),
            "{:?}",
            coverage.warnings
        );
    }

    #[test]
    fn unauthenticated_401_collector_lost_does_not_stop_the_sweep() {
        // A public collector read answers 401 for foo: the
        // source is lost for foo, bar still queues, and no
        // auth note trips for a credential never presented.
        let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]).with_status(
            "https://repology.org/api/v1/project/foo",
            401,
            "unauthorized",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let _ = crate::error::take_auth_rejection();
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
        assert_eq!(coverage.checked, 2, "{coverage:?}");
        assert!(
            entries.iter().any(|entry| entry.package == "bar"),
            "bar must queue: {entries:?}"
        );
        assert_eq!(crate::error::take_auth_rejection(), None);
    }

    #[test]
    fn credentialed_401_confirm_still_stops_the_sweep() {
        // With a forge token, foo's 401 is a typed auth
        // rejection: the sweep notes it and stops before
        // presenting the rejected credential for bar.
        let mut http = sweep_http(&[("foo", "1.9", "1.9"), ("bar", "1.9", "1.9")]);
        for package in ["foo", "bar"] {
            http = http
                .with(
                    &format!(
                        "https://repology.org/api/v1/project/{}",
                        crate::collectors::encode_path(package)
                    ),
                    "[]",
                )
                .with(
                    &format!(
                        "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                        crate::collectors::encode_query(package)
                    ),
                    &format!(
                        r#"{{"items": [{{"name": "{package}", "stable_versions": ["2.0"]}}], "total_items": 1}}"#
                    ),
                )
                .with(
                    &crate::test_support::obs_file_url(
                        geectl::obs::OBS_API_BASE,
                        "openSUSE:Factory",
                        package,
                        &format!("{package}.spec"),
                    ),
                    &format!(
                        "Name: {package}\nVersion: 1.9\nURL: https://github.com/owner/{package}\nSource0: %{{name}}-%{{version}}.tar.zst\n"
                    ),
                );
        }
        let http = http
            .with_status(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                401,
                "unauthorized",
            )
            .with(
                "https://api.github.com/repos/owner/bar/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let _ = crate::error::take_auth_rejection();
        let watcher = watcher_with_http(http, live())
            .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &[]);
        assert!(entries.is_empty(), "sweep must stop: {entries:?}");
        assert_eq!(http.bearer_gets().len(), 1, "{:?}", http.bearer_gets());
        assert!(crate::error::take_auth_rejection().is_some());
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
    }

    #[test]
    fn date_veto_credential_error_surfaces_as_confirm_error() {
        // Multi-source candidate confirms without the forge;
        // the date veto then asks and gets 403. The string
        // verdict stands (entry queues) but the error rides
        // confirm_error, so coverage reads Partial instead
        // of a logged line hiding it.
        let http = sweep_http(&[("foo", "1.9", "2.0")])
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
            )
            .with_status(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                403,
                "forbidden",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live())
            .with_forge_tokens(Some("tok-fixture".to_string()), Default::default());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1, "string verdict stands");
        assert!(
            matches!(&coverage.verdict, CoverageVerdict::Partial { undetermined, .. } if undetermined == &vec!["foo".to_string()])
        );
        assert!(
            coverage
                .warnings
                .iter()
                .any(|warning| warning.contains("date check failed")),
            "{:?}",
            coverage.warnings
        );
    }

    fn watcher_with_upstream(
        http: &'static FakeHttpClient,
        dry_run: &'static DryRun,
        repo: &'static str,
    ) -> Watcher<'static> {
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let checker = crate::collectors::upstream::GithubReleasesChecker::new(http, repo);
        Watcher::new(
            http,
            FactoryClient::new(obs),
            Some(Box::new(checker)),
            dry_run,
        )
    }

    #[test]
    fn check_package_older_by_date_is_not_queued() {
        // flowgrind: 0.12 sorts higher than 0.8.2 but dates to 2009
        // while 0.8.2 dates to 2021 — a higher string that is an older
        // release does not read as newer.
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\n")
            .with(
                "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
                r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/flowgrind");
        assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
    }

    #[test]
    fn date_veto_is_noted_in_dry_run() {
        let dry_run = dry();
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\n")
            .with(
                "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
                r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, dry_run, "owner/flowgrind");
        assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would-skip flowgrind: 0.12 is older by release date than 0.8.2"]
        );
    }

    #[test]
    fn tag_tracked_package_older_by_date_is_not_queued() {
        // The tag-tracked twin of the flowgrind veto: 2.0 sorts
        // higher than 1.9 but the `rust-v2.0` release dates to
        // 2009 while `rust-v1.9` dates to 2021, so the candidate
        // is not an update. The confirm passes (the tag is on the
        // tracked stream); only the date veto blocks it.
        let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
        );
        let (entries, _) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        // The same candidate with newer dates queues: the veto,
        // not the confirm, is what blocked it above.
        let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rust-v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, _) = watcher.check_packages(&["rust"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
    }

    #[test]
    fn check_package_newer_by_date_is_queued() {
        // 2.0 sorts higher than 1.9 AND dates later — queued.
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n")
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/foo");
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0");
    }

    #[test]
    fn check_package_equal_date_is_not_queued() {
        // Strictly newer by date: the candidate sorts higher than 1.9
        // but both releases share one date, so it is not an update.
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n")
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/foo");
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn check_package_unknown_date_keeps_string_verdict() {
        // The candidate has a dated release but the current version has
        // none: no date evidence, so the string verdict stands.
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n")
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/foo");
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0");
    }

    #[test]
    fn check_package_date_check_error_keeps_string_verdict() {
        // No canned releases URL: the date fetch errors, the string
        // verdict stands.
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\n");
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/foo");
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0");
    }

    /// Canned collector responses for a sweep: each package gets a
    /// multi-source Repology candidate at `repology_version`, an
    /// empty Anitya list, and a spec at `factory_version`. The
    /// Distrowatch table names only `bar`, so it answers for
    /// nothing here unless a package is `bar`.
    fn sweep_http(packages: &[(&str, &str, &str)]) -> FakeHttpClient {
        let mut http = FakeHttpClient::new().with(
            "https://distrowatch.com/table.php?distribution=opensuse",
            "<table><tr><td>bar</td><td>1.0</td></tr></table>",
        );
        for (package, factory_version, repology_version) in packages {
            let repology = format!(
                "[{{\"repo\": \"fedora_41\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}, {{\"repo\": \"debian_12\", \"version\": \"{repology_version}\", \"status\": \"newest\"}}]"
            );
            http = http
                .with(
                    &format!(
                        "https://repology.org/api/v1/project/{}",
                        crate::collectors::encode_path(package)
                    ),
                    &repology,
                )
                .with(
                    &format!(
                        "https://release-monitoring.org/api/v2/projects/?name={}&items_per_page=250",
                        crate::collectors::encode_query(package)
                    ),
                    r#"{"items": []}"#,
                )
                .with(
                    &crate::test_support::obs_file_url(
                        geectl::obs::OBS_API_BASE,
                        "openSUSE:Factory",
                        package,
                        &format!("{package}.spec"),
                    ),
                    &format!("Name: {package}\nVersion: {factory_version}\n"),
                );
        }
        http
    }

    fn overrides_for(text: &str) -> Vec<PackageOverride> {
        crate::config::load_config_text(text)
            .unwrap()
            .package_overrides
    }

    #[test]
    fn sibling_prefix_tag_is_never_a_candidate() {
        // The `rust` package tracks the `rust-v*` stream of a monorepo
        // whose sibling stream is `rusty-v8-*`: Repology reports 2.0
        // (multi-source, so it would confirm on its own), the releases
        // list has the sibling tag for 2.0 but no `rust-v2.0` tag.
        let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
        );
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].package, "rust");
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("rust-v"),
            "note names the stream: {}",
            coverage.notes[0].reason
        );
        // The tracked stream does have 2.0: the same candidate queues.
        let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v2.0", "draft": false, "prerelease": false}]"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn tag_suppression_stays_visible_when_fallback_needs_no_update() {
        // Repology reports 2.0, which the tracked stream does not
        // carry; Anitya reports the tracked 1.9, already packaged.
        // Confirmation returns the 1.9 fallback, so nothing queues
        // — the passed-over 2.0 must still be named, not dropped
        // with the no-update return.
        let http = sweep_http(&[("rust", "1.9", "2.0")])
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=rust&items_per_page=250",
                r#"{"items": [{"name": "rust", "stable_versions": ["1.9"]}], "total_items": 1}"#,
            )
            .with(
                "https://api.github.com/repos/owner/rust/releases?per_page=100",
                r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
        );
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("2.0") && coverage.notes[0].reason.contains("rust-v"),
            "note names the suppressed candidate and stream: {}",
            coverage.notes[0].reason
        );
    }

    #[test]
    fn tag_suppression_survives_a_lockstep_drop() {
        // The tracked fallback 1.9 queues over Factory 1.8, then
        // lockstep drops the entry (partner bar has none): nothing
        // queues in the end, so the passed-over 2.0 is named
        // alongside the lockstep note, not lost with the entry.
        let http = sweep_http(&[("rust", "1.8", "2.0"), ("bar", "2.0", "2.0")])
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=rust&items_per_page=250",
                r#"{"items": [{"name": "rust", "stable_versions": ["1.9"]}], "total_items": 1}"#,
            )
            .with(
                "https://api.github.com/repos/owner/rust/releases?per_page=100",
                r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}, {"tag_name": "rust-v1.9", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let overrides = overrides_for(
            "package_overrides:\n  rust:\n    lockstep_with: bar\n    track:\n      forge: github\n      repo: owner/rust\n      tag_prefix: rust-v\n",
        );
        let (entries, coverage) = watcher.check_packages(&["rust", "bar"], &overrides);
        assert!(entries.is_empty());
        assert!(
            coverage.notes.iter().any(|note| {
                note.package == "rust" && note.override_applied == OverrideKind::Lockstep
            }),
            "{:?}",
            coverage.notes
        );
        assert!(
            coverage.notes.iter().any(|note| {
                note.package == "rust"
                    && note.override_applied == OverrideKind::Track
                    && note.reason.contains("2.0")
            }),
            "tag suppression named after the drop: {:?}",
            coverage.notes
        );
        // Both suppressions print in the dry-run plan too.
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would-skip rust: lockstep partner bar has no surviving entry in this sweep",
                "[dry-run] would-skip rust: no release for 2.0 on the rust-v tag stream",
            ]
        );
    }

    #[test]
    fn mixed_tag_error_and_rejection_names_both() {
        // Newest candidate errors, the next is proven absent from
        // the stream, the tracked fallback is already packaged:
        // the rejection note names the proven-absent version and
        // the error surfaces in coverage — neither hides the other.
        struct MixedTaggedUpstream;
        impl crate::collectors::upstream::UpstreamChecker for MixedTaggedUpstream {
            fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
                Ok(false)
            }
            fn confirm_tagged(
                &self,
                _package: &str,
                version: &str,
                _filter: &crate::collectors::upstream::TagFilter,
            ) -> Result<bool, HttpError> {
                match version {
                    "2.1" => Err(HttpError::Other("garbage upstream body".to_string())),
                    "1.9" => Ok(true),
                    _ => Ok(false),
                }
            }
        }
        let http = sweep_http(&[("rust", "1.9", "2.1")])
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=rust&items_per_page=250",
                r#"{"items": [{"name": "rust", "stable_versions": ["2.0"]}], "total_items": 1}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>rust</td><td>1.9</td></tr></table>",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let watcher = Watcher::new(
            http,
            FactoryClient::new(obs),
            Some(Box::new(MixedTaggedUpstream)),
            live(),
        );
        let overrides =
            overrides_for("package_overrides:\n  rust:\n    track:\n      tag_prefix: rust-v\n");
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1, "{:?}", coverage.notes);
        assert!(
            coverage.notes[0].reason.contains("2.0"),
            "note names the proven-absent candidate: {}",
            coverage.notes[0].reason
        );
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
        assert!(
            coverage
                .warnings
                .iter()
                .any(|w| w.contains("upstream confirm failed for rust")),
            "{:?}",
            coverage.warnings
        );
    }

    #[test]
    fn tag_confirm_error_is_not_a_tag_rejection_note() {
        // The tag checker errors: absence from the stream is
        // unknown, so no note may claim "no release on the stream"
        // — the confirm error surfaces in coverage instead.
        struct FailingTaggedUpstream;
        impl crate::collectors::upstream::UpstreamChecker for FailingTaggedUpstream {
            fn confirm(&self, _package: &str, _version: &str) -> Result<bool, HttpError> {
                Err(HttpError::Other("garbage upstream body".to_string()))
            }
            fn confirm_tagged(
                &self,
                package: &str,
                version: &str,
                _filter: &crate::collectors::upstream::TagFilter,
            ) -> Result<bool, HttpError> {
                self.confirm(package, version)
            }
        }
        let http = sweep_http(&[("rust", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let obs = Box::leak(Box::new(crate::test_support::test_obs_client(http)));
        let watcher = Watcher::new(
            http,
            FactoryClient::new(obs),
            Some(Box::new(FailingTaggedUpstream)),
            live(),
        );
        let overrides =
            overrides_for("package_overrides:\n  rust:\n    track:\n      tag_prefix: rust-v\n");
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        assert!(coverage.notes.is_empty(), "{:?}", coverage.notes);
        assert!(matches!(coverage.verdict, CoverageVerdict::Partial { .. }));
        assert!(
            coverage
                .warnings
                .iter()
                .any(|w| w.contains("upstream confirm failed for rust")),
            "{:?}",
            coverage.warnings
        );
    }

    #[test]
    fn tag_track_without_a_checker_notes_instead_of_queueing() {
        // A tag prefix with no forge/repo and no attached checker
        // cannot be verified: the candidate never queues, and the
        // note says so instead of silently dropping the package.
        let http = sweep_http(&[("rust", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  rust:\n    track:\n      tag_prefix: rust-v\n");
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("cannot be verified"),
            "note names the missing checker: {}",
            coverage.notes[0].reason
        );
    }

    #[test]
    fn tag_regex_track_filters_the_stream() {
        let http = sweep_http(&[("rust", "1.9", "2.0")]).with(
            "https://api.github.com/repos/owner/rust/releases?per_page=100",
            r#"[{"tag_name": "rusty-v8-2.0", "draft": false, "prerelease": false}]"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  rust:\n    track:\n      forge: github\n      repo: owner/rust\n      tag_regex: ^rust-v\n",
        );
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
    }

    #[test]
    fn registry_track_ignores_other_collectors() {
        // Only PyPI counts for this package, and PyPI has no
        // candidate for a non-Python name — Repology's 2.0 is noted,
        // never queued.
        let http = sweep_http(&[("foo", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    track:\n      registry: pypi\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("repology")
                && coverage.notes[0].reason.contains("2.0"),
            "note names the ignored candidate: {}",
            coverage.notes[0].reason
        );
        // Tracking repology queues the same candidate.
        let http = sweep_http(&[("foo", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    track:\n      registry: repology\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn crates_track_originates_candidate_for_service_tarball_package() {
        // A `_service` tar_scm Rust package: local `Source0:`
        // naming no registry, GitHub `URL:`, no Anitya project,
        // Repology empty. Without a track no collector originates
        // a candidate and the GitHub checker has nothing to
        // confirm; `track: {registry: crates}` runs the crates.io
        // collector by package name and the checker confirms it.
        let make_http = || {
            sweep_http(&[("geectl", "0.4.4", "0.4.4")])
            .with("https://repology.org/api/v1/project/geectl", "[]")
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/geectl/geectl.spec",
                "Name: geectl\nVersion: 0.4.4\nURL: https://github.com/geckonia/geectl\nSource0: %{name}-%{version}.tar.zst\n",
            )
            .with(
                "https://index.crates.io/ge/ec/geectl",
                "{\"name\":\"geectl\",\"vers\":\"0.4.5\",\"yanked\":false}\n",
            )
            .with(
                "https://api.github.com/repos/geckonia/geectl/releases?per_page=100",
                r#"[{"tag_name": "v0.4.5", "draft": false, "prerelease": false}]"#,
            )
        };
        let http: &'static FakeHttpClient = Box::leak(Box::new(make_http()));
        let watcher = watcher_with_http(http, live());
        let (entries, _) = watcher.check_packages(&["geectl"], &[]);
        assert!(
            entries.is_empty(),
            "no track: nothing originates a candidate"
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(make_http()));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  geectl:\n    track:\n      registry: crates\n");
        let (entries, coverage) = watcher.check_packages(&["geectl"], &overrides);
        assert_eq!(
            entries.len(),
            1,
            "notes: {:?} verdict: {:?}",
            coverage.notes,
            coverage.verdict
        );
        assert_eq!(entries[0].upstream_version, "0.4.5");
        assert_eq!(entries[0].source, "crates");
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn npm_track_originates_candidate_and_routes_around_source0_registry() {
        // Track npm on a local-`Source0:` package originates the
        // candidate; track crates differing from a PyPI
        // `Source0:` runs the crates collector instead of
        // partitioning an always-empty set.
        let http = sweep_http(&[("foo", "1.9", "1.9")])
            .with("https://repology.org/api/v1/project/foo", "[]")
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: %{name}-%{version}.tar.zst\n",
            )
            .with(
                "https://registry.npmjs.org/foo",
                r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0.0", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    track:\n      registry: npm\n");
        let (entries, _) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, "npm");

        let http = sweep_http(&[("geectl", "0.4.4", "0.4.4")])
            .with("https://repology.org/api/v1/project/geectl", "[]")
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/geectl/geectl.spec",
                "Name: geectl\nVersion: 0.4.4\nURL: https://github.com/geckonia/geectl\nSource0: https://files.pythonhosted.org/packages/geectl-0.4.4.tar.gz\n",
            )
            .with(
                "https://index.crates.io/ge/ec/geectl",
                "{\"name\":\"geectl\",\"vers\":\"0.4.5\",\"yanked\":false}\n",
            )
            .with(
                "https://api.github.com/repos/geckonia/geectl/releases?per_page=100",
                r#"[{"tag_name": "v0.4.5", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  geectl:\n    track:\n      registry: crates\n");
        let (entries, _) = watcher.check_packages(&["geectl"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, "crates");

        // Track pypi differing from a crates `Source0:` runs the
        // PyPI collector by package name.
        let http = sweep_http(&[("foo", "1.9", "1.9")])
            .with("https://repology.org/api/v1/project/foo", "[]")
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://crates.io/api/v1/crates/foo/%{version}/download\n",
            )
            .with(
                "https://pypi.org/pypi/foo/json",
                r#"{"info": {"name": "foo", "version": "2.0"}}"#,
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    track:\n      registry: pypi\n");
        let (entries, _) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, "pypi");
    }

    #[test]
    fn registry_track_keeps_other_collectors_for_confirmation() {
        // A registry-only track must not discard every other
        // collector: a single-source PyPI candidate could never
        // confirm — PyPI has no upstream checker and nothing left
        // to agree with it. The track selects the candidate; the
        // other collectors still corroborate it.
        let http = sweep_http(&[("python3-requests", "1.9", "2.0")]).with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert_eq!(entries[0].source, "pypi");
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn registry_track_disagreeing_collectors_do_not_confirm() {
        // The disagreeing control: PyPI says 2.0, Repology says
        // 2.1 — no same-version agreement and no upstream checker,
        // so nothing queues; the dropped Repology candidate is
        // noted, never silent.
        let http = sweep_http(&[("python3-requests", "1.9", "2.1")]).with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("repology")
                && coverage.notes[0].reason.contains("2.1"),
            "note names the ignored candidate: {}",
            coverage.notes[0].reason
        );
    }

    #[test]
    fn stale_repology_does_not_suppress_agreeing_newer_secondaries() {
        // Repology is stale at 2.0 with a single `newest` repo, so
        // it does not confirm on its own; Anitya and PyPI agree on
        // the newer 2.1, which queues instead of being suppressed
        // by the primary.
        let http = sweep_http(&[("python3-requests", "1.9", "2.0")])
            .with(
                "https://repology.org/api/v1/project/python3-requests",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=python3-requests&items_per_page=250",
                r#"{"items": [{"name": "python3-requests", "stable_versions": ["2.1"]}], "total_items": 1}"#,
            )
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.1"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.1");
        assert_eq!(entries[0].source, "anitya");
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn registry_track_dropped_agreement_never_queues() {
        // The track selects PyPI: Repology and Anitya agreeing on a
        // newer 2.1 corroborate each other, never the tracked 2.0,
        // so nothing queues and the note names the passed-over
        // version.
        let http = sweep_http(&[("python3-requests", "1.9", "2.1")])
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=python3-requests&items_per_page=250",
                r#"{"items": [{"name": "python3-requests", "stable_versions": ["2.1"]}], "total_items": 1}"#,
            )
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.0"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("2.1"),
            "note names the ignored candidate: {}",
            coverage.notes[0].reason
        );
    }

    #[test]
    fn registry_track_corroborating_candidate_is_not_noted_as_ignored() {
        // The corroborating Repology candidate confirmed the
        // tracked PyPI version; the pin suppresses the entry, so
        // only the pin note appears — the registry note must not
        // claim the corroborator was ignored.
        let http = sweep_http(&[("python3-requests", "1.9", "2.0")]).with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"name": "requests", "version": "2.0"}}"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n    pin: 1.9\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
    }

    #[test]
    fn registry_note_survives_alongside_a_pin_in_dry_run() {
        // The pin suppresses the tracked PyPI candidate, but the
        // track also passed over a newer Anitya candidate: the
        // dry-run plan names both suppressions, not just the pin.
        // Repology agrees with the tracked version, so the
        // candidate confirms and reaches the pin; Anitya disagrees,
        // so it is the registry note.
        let http = sweep_http(&[("python3-requests", "1.9", "2.0")])
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.0"}}"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=python3-requests&items_per_page=250",
                r#"{"items": [{"name": "python3-requests", "version": "2.1", "stable_versions": ["2.1"], "versions": ["2.1"]}], "items_per_page": 250, "page": 1, "total_items": 1}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      registry: pypi\n    pin: 1.9\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 2);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Track);
        assert!(
            coverage.notes[0].reason.contains("anitya") && coverage.notes[0].reason.contains("2.1"),
            "note names the ignored candidate: {}",
            coverage.notes[0].reason
        );
        assert_eq!(coverage.notes[1].override_applied, OverrideKind::Pin);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would-skip python3-requests: pinned at 1.9; candidate 2.0 not queued",
                "[dry-run] would-skip python3-requests: track registry pypi ignored candidate 2.1 from anitya (newer than Factory 1.9)",
            ]
        );
    }

    #[test]
    fn pinned_package_yields_a_note_not_an_entry() {
        let http = sweep_http(&[("foo", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for("package_overrides:\n  foo:\n    pin: 1.9\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].package, "foo");
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
        assert!(
            coverage.notes[0].reason.contains("1.9") && coverage.notes[0].reason.contains("2.0"),
            "note names the pin and the candidate: {}",
            coverage.notes[0].reason
        );
        // A candidate at the pin queues normally.
        let http = sweep_http(&[("foo", "1.8", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for("package_overrides:\n  foo:\n    pin: 2.0\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert!(coverage.notes.is_empty());
        // A suffixed-major package pinned to its line: the new major
        // notes, never queues.
        let http = sweep_http(&[("ffmpeg-4", "4.6", "5.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for("package_overrides:\n  ffmpeg-4:\n    pin: 4.7.1\n");
        let (entries, coverage) = watcher.check_packages(&["ffmpeg-4"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
    }

    #[test]
    fn v_prefixed_pin_at_the_candidate_queues() {
        // A pin spelled `v2.0` caps at the 2.0 release: the
        // plain-spelled candidate at the pin queues, it does
        // not read as newer than the pin and suppress.
        let http = sweep_http(&[("foo", "1.8", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for("package_overrides:\n  foo:\n    pin: v2.0\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert!(coverage.notes.is_empty(), "{:?}", coverage.notes);
    }

    #[test]
    fn skipped_package_yields_a_note_with_its_reason() {
        let http = sweep_http(&[("foo", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: deliberately pinned upstream\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 0);
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Skip);
        assert_eq!(coverage.notes[0].reason, "deliberately pinned upstream");
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would-skip foo: deliberately pinned upstream"]
        );
        // The skip never probed the package: no collector read ran.
        assert!(http.gets().is_empty());
    }

    #[test]
    fn skip_beats_pin_for_the_same_package() {
        let http = sweep_http(&[("foo", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides =
            overrides_for("package_overrides:\n  foo:\n    skip: skip wins\n    pin: 1.9\n");
        let (entries, coverage) = watcher.check_packages(&["foo"], &overrides);
        assert!(entries.is_empty());
        // One note, the skip — never probed, so no pin note either.
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Skip);
        assert_eq!(coverage.notes[0].reason, "skip wins");
        assert!(http.gets().is_empty());
    }

    #[test]
    fn lockstep_entry_needs_its_partner_in_the_same_sweep() {
        let overrides = overrides_for(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n",
        );
        // Both have candidates: both queue.
        let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
        assert_eq!(entries.len(), 2);
        assert!(coverage.notes.is_empty());
        // Only foo has a candidate: foo notes the missing partner.
        let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "2.0", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(coverage.notes[0].package, "foo");
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Lockstep);
        assert!(
            coverage.notes[0].reason.contains("bar"),
            "note names the missing partner: {}",
            coverage.notes[0].reason
        );
        // A chain drops in order: C is up to date, so B drops, then
        // A drops on B — one pass would keep A on B's pre-drop entry.
        let overrides = overrides_for(
            "packages:\n  - a\n  - b\n  - c\npackage_overrides:\n  a:\n    lockstep_with: b\n  b:\n    lockstep_with: c\n",
        );
        let http = sweep_http(&[
            ("a", "1.9", "2.0"),
            ("b", "1.9", "2.0"),
            ("c", "2.0", "2.0"),
        ]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["a", "b", "c"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 2);
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.package == "a" && note.override_applied == OverrideKind::Lockstep)
        );
        assert!(
            coverage
                .notes
                .iter()
                .any(|note| note.package == "b" && note.override_applied == OverrideKind::Lockstep)
        );
    }

    #[test]
    fn lockstep_drop_reports_a_skip_without_a_queue_message_in_dry_run() {
        // The finding: the sweep printed "would queue" when the
        // candidate was found, before the lockstep filter dropped
        // it — the dry run said it would queue A while the sweep
        // removed A. A missing partner now yields only its skip
        // reason, never a queue message.
        let overrides = overrides_for(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n",
        );
        let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "2.0", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 1);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would-skip foo: lockstep partner bar has no surviving entry in this sweep"
            ]
        );
    }

    #[test]
    fn lockstep_transitive_drop_reports_each_skip_without_queue_messages_in_dry_run() {
        // A chain drops in order (C up to date, so B drops, then A
        // drops on B): every suppression reports its skip reason
        // and no dropped package prints a queue message.
        let overrides = overrides_for(
            "packages:\n  - a\n  - b\n  - c\npackage_overrides:\n  a:\n    lockstep_with: b\n  b:\n    lockstep_with: c\n",
        );
        let http = sweep_http(&[
            ("a", "1.9", "2.0"),
            ("b", "1.9", "2.0"),
            ("c", "2.0", "2.0"),
        ]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let (entries, coverage) = watcher.check_packages(&["a", "b", "c"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 2);
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would-skip a: lockstep partner b has no surviving entry in this sweep",
                "[dry-run] would-skip b: lockstep partner c has no surviving entry in this sweep",
            ]
        );
    }

    #[test]
    fn lockstep_survivors_still_report_queue_decisions_in_dry_run() {
        // Both partners have candidates: both survive lockstep and
        // both queue decisions print, with no skip reason.
        let overrides = overrides_for(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n",
        );
        let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
        assert_eq!(entries.len(), 2);
        assert!(coverage.notes.is_empty());
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would queue: bar 1.9 -> 2.0 (source: repology)",
                "[dry-run] would queue: foo 1.9 -> 2.0 (source: repology)",
            ]
        );
    }

    #[test]
    fn lockstep_partner_suppressed_by_a_pin_has_no_surviving_entry() {
        // The partner DID have a candidate — the pin ate it — so
        // the lockstep note must not claim it had none: it has no
        // surviving entry. Both suppressions show in the dry run.
        let overrides = overrides_for(
            "packages:\n  - foo\n  - bar\npackage_overrides:\n  foo:\n    lockstep_with: bar\n  bar:\n    pin: 1.9\n",
        );
        let http = sweep_http(&[("foo", "1.9", "2.0"), ("bar", "1.9", "2.0")]);
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let dry_run = dry();
        let watcher = watcher_with_http(http, dry_run);
        let (entries, coverage) = watcher.check_packages(&["foo", "bar"], &overrides);
        assert!(entries.is_empty());
        assert_eq!(coverage.notes.len(), 2);
        assert_eq!(coverage.notes[0].package, "bar");
        assert_eq!(coverage.notes[0].override_applied, OverrideKind::Pin);
        assert_eq!(coverage.notes[1].package, "foo");
        assert_eq!(coverage.notes[1].override_applied, OverrideKind::Lockstep);
        assert!(
            coverage.notes[1].reason.contains("no surviving entry"),
            "note describes the missing entry, not a missing candidate: {}",
            coverage.notes[1].reason
        );
        assert_eq!(
            dry_run.plan(),
            vec![
                "[dry-run] would-skip bar: pinned at 1.9; candidate 2.0 not queued",
                "[dry-run] would-skip foo: lockstep partner bar has no surviving entry in this sweep",
            ]
        );
    }

    #[test]
    fn source0_pypi_behind_newer_github_tag_yields_pypi_version() {
        // The issue's first fixture: PyPI serves Source0 while a
        // GitHub tag (via Repology) is newer — the PyPI version
        // decides, the tag is not a consumable release. The GitHub
        // releases URL is deliberately NOT canned: the forge checker
        // is never consulted for a registry-decided candidate.
        let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.0"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        // No injected checker: this is the production shape
        // (`Watcher::new(..., None, ...)` in main.rs).
        let watcher = watcher_with_http(http, live());
        let entry = watcher
            .check_package("python3-requests")
            .unwrap()
            .entry
            .unwrap();
        assert_eq!(entry.upstream_version, "2.0");
        assert_eq!(entry.source, "pypi");
    }

    #[test]
    fn tag_filter_does_not_gate_registry_decided_candidate() {
        // Registry authority over the tag track: the spec's
        // Source0 registry decides, and a track tag filter never
        // gates its candidate — the registry's latest stable is
        // the consumable release by definition, so no tag stream
        // applies. The `rust-v` prefix would reject `2.0` if it
        // were applied; the entry still queues, with no
        // tag-rejection note, and the track forge is never
        // consulted (its releases URL is not canned).
        let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.0"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      forge: github\n      repo: owner/requests\n      tag_prefix: rust-v\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert_eq!(entries[0].source, "pypi");
        assert!(coverage.notes.is_empty());
        assert!(
            !http
                .gets()
                .iter()
                .any(|u| u.contains("api.github.com/repos/owner/requests/releases"))
        );
    }

    #[test]
    fn production_wired_watcher_skips_older_by_date_tag() {
        // The issue's second fixture: a newer-by-string but
        // older-by-date tag is skipped by a watcher built the way
        // production builds it (no injected checker) — the forge is
        // resolved from the spec itself.
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://github.com/owner/flowgrind\nSource0: https://github.com/owner/flowgrind/archive/refs/tags/v%{version}.tar.gz\n")
            .with(
                "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
                r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
    }

    #[test]
    fn production_wired_gitlab_watcher_skips_older_by_date_tag() {
        // The GitLab twin of the GitHub skip fixture: the tags
        // checker is wired from the spec's URL:, and the older-by-
        // date tag is skipped in a production-wired watcher.
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://gitlab.com/owner/flowgrind\n")
            .with(
                "https://gitlab.com/api/v4/projects/owner%2Fflowgrind/repository/tags?per_page=100",
                r#"[{"name": "v0.12", "commit": {"committed_date": "2009-01-15T00:00:00Z"}}, {"name": "v0.8.2", "commit": {"committed_date": "2021-06-01T00:00:00Z"}}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
    }

    #[test]
    fn lost_source0_registry_is_partial_with_package_undetermined() {
        // The issue's third fixture: the Source0 registry does not
        // answer (no canned PyPI response — a transport failure, so
        // the read is Lost), while Repology answers 2.0. The package
        // is undetermined anyway: a forge tag is not a release this
        // package can consume, so there is no fallback.
        let http = source0_http(
            "foo",
            "2.0",
            "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n",
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 1);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["pypi".to_string()],
                undetermined: vec!["foo".to_string()],
            }
        );
        assert_eq!(coverage.packages[0].lost, vec!["pypi".to_string()]);
        assert!(
            coverage
                .warnings
                .iter()
                .any(|w| w.contains("pypi") && w.contains("foo"))
        );
    }

    #[test]
    fn malformed_source0_npm_is_partial_with_package_undetermined() {
        // A 200-with-`{}` from the Source0 registry is a failed
        // read, not a miss: Repology answers a newer 3.0, but the
        // package stays undetermined instead of falling back to it.
        let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
            .with("https://registry.npmjs.org/foo", "{}")
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.0", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["nodejs-foo"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 1);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["npm".to_string()],
                undetermined: vec!["nodejs-foo".to_string()],
            }
        );
        assert_eq!(coverage.packages[0].lost, vec!["npm".to_string()]);
    }

    #[test]
    fn malformed_source0_crates_is_partial_with_package_undetermined() {
        // Same, through crates.io: a sparse-index body that is
        // not an index entry is structurally incomplete, so the
        // newer Repology 3.0 must not win by fallback.
        let http = source0_http("foo", "3.0", "Name: foo\nVersion: 1.0.0\nURL: https://github.com/owner/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n")
            .with(
                "https://index.crates.io/3/f/foo",
                r#"{"crate": {"name": "foo", "max_stable_version": "2.0.0"}, "versions": null}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 1);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["crates".to_string()],
                undetermined: vec!["foo".to_string()],
            }
        );
        assert_eq!(coverage.packages[0].lost, vec!["crates".to_string()]);
    }

    #[test]
    fn malformed_source0_pypi_is_partial_with_package_undetermined() {
        // Same, through PyPI: a response naming a pre-release
        // version but listing no releases is structurally
        // incomplete, so the newer Repology 3.0 must not win by
        // fallback.
        let http = source0_http("foo", "3.0", "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n")
            .with(
                "https://pypi.org/pypi/foo/json",
                r#"{"info": {"name": "foo", "version": "2.0rc1"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 1);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["pypi".to_string()],
                undetermined: vec!["foo".to_string()],
            }
        );
        assert_eq!(coverage.packages[0].lost, vec!["pypi".to_string()]);
    }

    #[test]
    fn source0_registry_404_falls_back_to_other_collectors() {
        // A 404 from the registry is an answer ("no such package
        // there"), not a loss: the normal confirmation flow runs.
        let http = source0_http("foo", "2.0", "Name: foo\nVersion: 1.9\nURL: https://github.com/owner/foo\nSource0: https://files.pythonhosted.org/packages/source/f/foo/foo-1.9.tar.gz\n")
            .with_status("https://pypi.org/pypi/foo/json", 404, "not found")
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["foo"], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert_eq!(entries[0].source, "repology");
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
    }

    #[test]
    fn source0_npm_behind_newer_tag_yields_npm_version() {
        let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
            .with(
                "https://registry.npmjs.org/foo",
                r#"{"name": "foo", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.0", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0.0");
        assert_eq!(entry.source, "npm");
    }

    #[test]
    fn source0_npm_encoded_scope_behind_newer_tag_yields_npm_version() {
        // The scoped Source0 arrives percent-encoded
        // (`@scope%2Fpkg`): the registry lookup and the candidate
        // must be the same `@scope/pkg` the literal form yields.
        let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/@scope%2Fpkg/-/pkg-1.0.0.tgz\n")
            .with(
                "https://registry.npmjs.org/@scope%2Fpkg",
                r#"{"name": "@scope/pkg", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0.0");
        assert_eq!(entry.source, "npm");
    }

    #[test]
    fn source0_npm_literal_scope_behind_newer_tag_yields_npm_version() {
        // The literal form of the same scoped Source0 must reach
        // the same registry lookup and candidate as the encoded
        // form above.
        let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/@scope/pkg/-/pkg-1.0.0.tgz\n")
            .with(
                "https://registry.npmjs.org/@scope%2Fpkg",
                r#"{"name": "@scope/pkg", "dist-tags": {"latest": "2.0.0"}, "versions": {"2.0.0": {}}, "time": {"2.0.0": "2024-01-15T10:30:00Z"}}"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("nodejs-foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0.0");
        assert_eq!(entry.source, "npm");
    }

    #[test]
    fn source0_crates_behind_newer_tag_yields_crates_version() {
        let http = source0_http("foo", "3.0", "Name: foo\nVersion: 1.0.0\nURL: https://github.com/owner/foo\nSource0: https://static.crates.io/crates/foo/foo-1.0.0.crate\n")
            .with(
                "https://index.crates.io/3/f/foo",
                "{\"name\":\"foo\",\"vers\":\"1.0.0\",\"yanked\":false,\"pubtime\":\"2022-01-01T00:00:00Z\"}\n{\"name\":\"foo\",\"vers\":\"2.0.0\",\"yanked\":false,\"pubtime\":\"2024-01-15T10:30:00Z\"}",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0.0");
        assert_eq!(entry.source, "crates");
    }

    #[test]
    fn service_fallback_wires_forge_checker() {
        // A pinned-snapshot package: homepage URL:, bare local
        // Source0: — the real upstream is the `_service` obs_scm
        // URL, and the date veto runs on the forge it names.
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://flowgrind.example.com\nSource0: flowgrind-0.8.2.tar.gz\n")
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/_service",
                "<services><service name=\"obs_scm\"><param name=\"url\">https://github.com/owner/flowgrind.git</param></service></services>",
            )
            .with(
                "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
                r#"[{"tag_name": "v0.12", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
    }

    #[test]
    fn service_fallback_missing_service_proceeds_normally() {
        // A missing `_service` (a 404) just means no fallback: the
        // package proceeds through normal confirmation instead of
        // failing the check. A failed lookup is a different arm —
        // see the sibling test below — so the fixture cans a
        // genuine 404, not an uncanned URL: the fake maps an
        // uncanned URL to a transport error, which must fail.
        // Here the multi-source Repology 0.12 confirms on its own
        // and, with no forge checker wired, no date veto runs, so
        // the entry queues.
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://flowgrind.example.com\nSource0: flowgrind-0.8.2.tar.gz\n")
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/_service",
                404,
                "",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["flowgrind"], &[]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "0.12");
        assert_eq!(entries[0].source, "repology");
        assert_eq!(coverage.checked, 1);
        assert!(coverage.failed.is_empty());
        assert_eq!(coverage.verdict, CoverageVerdict::Complete);
        assert!(coverage.packages[0].lost.is_empty());
    }

    #[test]
    fn service_fallback_failed_lookup_is_partial_with_package_undetermined() {
        // A failed `_service` lookup (here a 500) is not absence:
        // the forge date veto it would have wired is unknown, so
        // the check fails and the package reports as partial
        // coverage instead of silently queueing without the veto.
        let http = source0_http("flowgrind", "0.12", "Name: flowgrind\nVersion: 0.8.2\nURL: https://flowgrind.example.com\nSource0: flowgrind-0.8.2.tar.gz\n")
            .with_status(
                "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/_service",
                500,
                "",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["flowgrind"], &[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 0);
        assert_eq!(coverage.failed, vec!["flowgrind".to_string()]);
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec![],
                undetermined: vec!["flowgrind".to_string()],
            }
        );
    }

    #[test]
    fn track_forge_beats_spec_resolved_forge() {
        // Checker precedence, track arm: the spec URL: names
        // GitHub ownerB/foo, but the track names ownerA/foo —
        // only A's releases are consulted for confirm and the
        // date veto. B's releases date 2.0 older than 1.9, so
        // consulting B would veto the entry instead of queueing
        // it; and the single-source Repology candidate needs the
        // checker to confirm at all.
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/ownerB/foo\n",
            )
            .with(
                "https://api.github.com/repos/ownerA/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            )
            .with(
                "https://api.github.com/repos/ownerB/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  foo:\n    track:\n      forge: github\n      repo: ownerA/foo\n",
        );
        let (entries, _) = watcher.check_packages(&["foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        let gets = http.gets();
        assert!(
            gets.iter()
                .any(|u| u == "https://api.github.com/repos/ownerA/foo/releases?per_page=100")
        );
        assert!(
            !gets
                .iter()
                .any(|u| u == "https://api.github.com/repos/ownerB/foo/releases?per_page=100")
        );
    }

    #[test]
    fn spec_resolved_forge_beats_injected_checker() {
        // Checker precedence, resolved arm: the spec URL: names
        // GitHub ownerB/foo and the watcher carries an injected
        // checker for ownerC/foo — only B's releases are
        // consulted. C's releases date 2.0 older than 1.9, so
        // consulting C would veto the entry instead of queueing
        // it. (Production passes no injected checker, so this arm
        // is test-only — but the precedence must still hold.)
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://github.com/ownerB/foo\n",
            )
            .with(
                "https://api.github.com/repos/ownerB/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            )
            .with(
                "https://api.github.com/repos/ownerC/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "ownerC/foo");
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0");
        let gets = http.gets();
        assert!(
            gets.iter()
                .any(|u| u == "https://api.github.com/repos/ownerB/foo/releases?per_page=100")
        );
        assert!(
            !gets
                .iter()
                .any(|u| u == "https://api.github.com/repos/ownerC/foo/releases?per_page=100")
        );
    }

    #[test]
    fn gitlab_forge_wires_tags_checker() {
        // The GitLab forge from URL: wires the tags checker, and a
        // candidate newer by date is queued. Repology answers from
        // a single repo, so the candidate cannot confirm on its
        // own — confirmation must come from the tags checker.
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo&items_per_page=250",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\nURL: https://gitlab.com/group/foo\n",
            )
            .with(
                "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100",
                r#"[{"name": "v2.0", "commit": {"committed_date": "2024-01-15T10:30:00Z"}}, {"name": "v1.9", "commit": {"committed_date": "2023-05-01T00:00:00Z"}}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.upstream_version, "2.0");
        assert!(
            http.gets().iter().any(|u| u
                == "https://gitlab.com/api/v4/projects/group%2Ffoo/repository/tags?per_page=100")
        );
    }

    #[test]
    fn registry_decided_candidate_skips_older_by_date_veto() {
        // The veto-skip pin: PyPI 2.0 decides, but the GitHub
        // forge dates 2.0 older than 1.9 (2009 vs 2021) — if the
        // veto ran, the entry would be skipped. The registry's
        // latest stable is the consumable release by definition,
        // so the entry still queues.
        let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.0"}}"#,
            )
            .with(
                "https://api.github.com/repos/owner/requests/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "draft": false, "prerelease": false, "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher
            .check_package("python3-requests")
            .unwrap()
            .entry
            .unwrap();
        assert_eq!(entry.upstream_version, "2.0");
        assert_eq!(entry.source, "pypi");
    }

    #[test]
    fn track_registry_partitions_deciding_candidate_away() {
        // The track-partition pin: the Source0 registry is PyPI,
        // but the track selects Repology — the PyPI candidate is
        // partitioned away, so it never decides, and the Repology
        // candidate queues on corroboration. A deciding candidate
        // is only searched in the kept candidates.
        let http = source0_http("python3-requests", "3.0", "Name: python3-requests\nVersion: 1.9\nURL: https://github.com/owner/requests\nSource0: https://files.pythonhosted.org/packages/source/r/requests/requests-1.9.tar.gz\n")
            .with(
                "https://pypi.org/pypi/requests/json",
                r#"{"info": {"name": "requests", "version": "2.0"}}"#,
            )
            .with(
                "https://api.github.com/repos/owner/requests/releases?per_page=100",
                r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.9", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  python3-requests:\n    track:\n      registry: repology\n",
        );
        let (entries, coverage) = watcher.check_packages(&["python3-requests"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "3.0");
        assert_eq!(entries[0].source, "repology");
        assert!(coverage.notes.is_empty());
    }

    #[test]
    fn track_registry_routes_around_lost_deciding_registry() {
        // The lost-veto pin: the Source0 registry is npm and npm
        // is down (no canned npm response), but the track selects
        // Repology — the operator routed around the deciding
        // registry, so its silence does not leave the package
        // undetermined. The Repology candidate queues on
        // corroboration; the loss still shows in coverage, without
        // forcing the package undetermined.
        let http = source0_http("nodejs-foo", "3.0", "Name: nodejs-foo\nVersion: 1.0\nURL: https://github.com/owner/foo\nSource0: https://registry.npmjs.org/foo/-/foo-1.0.0.tgz\n")
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v3.0", "draft": false, "prerelease": false, "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "v1.0", "draft": false, "prerelease": false, "published_at": "2023-05-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let overrides = overrides_for(
            "package_overrides:\n  nodejs-foo:\n    track:\n      registry: repology\n",
        );
        let (entries, coverage) = watcher.check_packages(&["nodejs-foo"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "3.0");
        assert_eq!(entries[0].source, "repology");
        assert!(coverage.notes.is_empty());
        assert_eq!(
            coverage.verdict,
            CoverageVerdict::Partial {
                lost: vec!["npm".to_string()],
                undetermined: vec![],
            }
        );
    }
}
