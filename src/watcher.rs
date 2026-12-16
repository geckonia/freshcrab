//! Watcher: find Factory packages that are behind their upstream release.
//!
//! For each package in scope, the watcher queries the collectors in
//! priority order (Repology, Anitya, PyPI for Python packages,
//! Distrowatch), confirms the candidate version (see
//! `crate::collectors::confirmed_candidate`), compares it against the
//! Factory version with proper RPM version comparison, and emits a queue
//! entry when the upstream version is newer. Report-only by default: it
//! queues and reports, and files nothing.
//!
//! In dry-run mode the watcher still polls the collectors (reads run
//! ungated) and prints exactly what it WOULD queue — package, Factory
//! version, newest upstream version, collector source — and writes
//! nothing to the queue.

use crate::collectors::anitya::AnityaCollector;
use crate::collectors::distrowatch::{DistrowatchCollector, DistrowatchSweep};
use crate::collectors::pypi::PypiCollector;
use crate::collectors::repology::RepologyCollector;
use crate::collectors::upstream::{GithubReleasesChecker, TagFilter, UpstreamChecker};
use crate::collectors::{
    confirmed_candidate, probe, pypi_name, summarize, Candidate, Collector, CollectorOutcome,
    CollectorRead,
};
use crate::config::{PackageOverride, Track};
use crate::cve::CveValidator;
use crate::discovery::{CoverageVerdict, PackageCoverage};
use crate::dry_run::DryRun;
use crate::factory::FactoryClient;
use crate::http::{HttpClient, HttpError};
use crate::queue::{SourceState, UpdateKind};
use crate::target::{FactoryPolicy, Target, UpdatePolicy};
use crate::version::rpmvercmp;
use geectl::error::GeectlError;
use serde::Serialize;
use std::cmp::Ordering;
use std::fmt;

/// Error from checking one package.
///
/// The Leap refusal is a distinct variant from [`HttpError`]: a
/// planned target fails as a config error.
#[derive(Debug)]
pub enum WatchError {
    /// An HTTP request failed (collector or upstream read).
    Http(HttpError),
    /// A geectl OBS read failed (the Factory spec or package list).
    Obs(GeectlError),
    /// The target is planned (Leap): the check is refused before any
    /// network I/O, before any validator runs.
    LeapNotImplemented,
}

impl fmt::Display for WatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WatchError::Http(e) => write!(f, "{e}"),
            WatchError::Obs(e) => write!(f, "{e}"),
            WatchError::LeapNotImplemented => write!(
                f,
                "Leap targets are not implemented yet (see docs/leap-and-cve.md)"
            ),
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
        }
    }
}

/// The watcher. It holds the HTTP client (collectors are built per
/// package, because PyPI needs the mapped PyPI name), the Factory client,
/// an optional upstream checker for direct confirmation, and the dry-run
/// mode (in dry-run it prints what it WOULD queue and writes nothing).
///
/// The target, the update policy, and the CVE validator are extension
/// points for Leap targets (see `docs/leap-and-cve.md`): the target
/// defaults to Factory, the policy defaults to the Factory version
/// comparison, and there is no CVE validator. The target, policy, and
/// validator are settable via `with_target` / `with_policy` /
/// `with_cve_validator`.
/// Which override applied to a package: the value the feed
/// reports for a note (see `WatcherNote`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OverrideKind {
    Skip,
    Pin,
    Track,
    Lockstep,
}

impl fmt::Display for OverrideKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            OverrideKind::Skip => "skip",
            OverrideKind::Pin => "pin",
            OverrideKind::Track => "track",
            OverrideKind::Lockstep => "lockstep",
        };
        write!(f, "{name}")
    }
}

/// One override application: the package, which override applied,
/// and why. The sweep collects these on its coverage and the
/// report-only feed carries them, so an override never silently
/// drops a package — a skipped package, a pinned candidate, a
/// rejected tag stream, and a missing lockstep partner all show
/// up with their reason.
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
#[derive(Debug)]
pub struct PackageCheck {
    pub entry: Option<QueueEntry>,
    pub outcomes: Vec<CollectorOutcome>,
    pub probed: bool,
    /// The upstream confirm error, when the confirm step errored:
    /// the candidate stays unconfirmed, and the sweep records the
    /// failure in coverage instead of reading Complete.
    pub confirm_error: Option<String>,
    /// The override notes for this package: a note per override
    /// application that suppressed an entry (a pin, a track
    /// rejection). Empty when nothing was suppressed.
    pub notes: Vec<WatcherNote>,
}

/// The updater-discovery coverage of one watcher sweep:
/// the per-package per-source states for the daemon core to
/// apply to the store, the deduped loud warnings, and the sweep
/// verdict. `checked` counts packages actually probed: a package
/// whose check errored before probing (Leap refusal, Factory spec
/// 404) is skipped, not counted as covered or undetermined.
/// `failed` names those errored packages. A package whose spec
/// carries no Version field runs no collector — skipped, not
/// failed, and not counted as checked. The verdict folds `failed` into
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

pub struct Watcher<'a> {
    http: &'a dyn HttpClient,
    repology: RepologyCollector<'a>,
    factory: FactoryClient<'a>,
    upstream: Option<Box<dyn UpstreamChecker + 'a>>,
    dry_run: &'a DryRun,
    target: Target,
    policy: Box<dyn UpdatePolicy + 'a>,
    /// The CVE validator, consulted only for non-Factory targets
    /// (Leap). The Factory path skips it, so it is unread until a
    /// Leap target lands — the dead-code lint is silenced
    /// (it is the Leap extension point, not dead code).
    #[allow(dead_code)]
    cve_validator: Option<Box<dyn CveValidator + 'a>>,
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
            target: Target::Factory,
            policy: Box::new(FactoryPolicy),
            cve_validator: None,
        }
    }

    /// Set the distribution target (Factory by default). Only Factory is
    /// implemented; a Leap target is refused at check time.
    pub fn with_target(mut self, target: Target) -> Self {
        self.target = target;
        self
    }

    /// Replace the update policy (Factory version comparison by
    /// default). A backport-aware policy plugs in here for Leap targets.
    pub fn with_policy(mut self, policy: Box<dyn UpdatePolicy + 'a>) -> Self {
        self.policy = policy;
        self
    }

    /// Attach a CVE validator. It is consulted only for non-Factory
    /// targets (Leap): for Factory the version comparison alone
    /// decides, so the Factory path skips the validator.
    pub fn with_cve_validator(mut self, validator: Box<dyn CveValidator + 'a>) -> Self {
        self.cve_validator = Some(validator);
        self
    }

    /// Point the Repology limiter and dump fallback at a state dir
    /// (beside the queue file): the daily count and the dump cache
    /// live there, so both survive restarts. Without it the
    /// limiter counts in memory only and the dump fallback is
    /// disabled.
    pub fn with_repology_state_dir(mut self, dir: std::path::PathBuf) -> Self {
        self.repology.with_state_dir(dir);
        self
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
        let check = self.check_in_sweep(package, &DistrowatchSweep::default(), None)?;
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

    fn check_in_sweep(
        &self,
        package: &str,
        sweep: &DistrowatchSweep,
        package_override: Option<&PackageOverride>,
    ) -> Result<PackageCheck, WatchError> {
        // Leap targets are planned: fail loudly before any
        // network I/O, so no rate-limited collector requests are burned
        // (and no package names disclosed) for a refused target.
        // The check is refused first, before any validator runs. The
        // Factory path skips this branch and its validator.
        if self.target.is_leap() {
            return Err(WatchError::LeapNotImplemented);
        }

        // Fetch the Factory version first: when the spec is unavailable
        // (404), the collector calls below are wasted work.
        let factory_version = match self.factory.get_version(package)? {
            Some(version) => version,
            None => {
                return Ok(PackageCheck {
                    entry: None,
                    outcomes: Vec::new(),
                    probed: false,
                    confirm_error: None,
                    notes: Vec::new(),
                });
            }
        };

        let track = package_override.and_then(|entry| entry.track.as_ref());
        // The track's forge builds a per-package upstream checker:
        // the attached checker is the generic one, the track names
        // the repo to confirm against, so the track wins. The
        // checker borrows the watcher's HTTP client, so it lives
        // only for this check.
        let forge_checker = track
            .and_then(|track| track.repo.as_ref())
            .map(|repo| GithubReleasesChecker::new(self.http, repo));
        let upstream_ref: Option<&dyn UpstreamChecker> = match (&forge_checker, &self.upstream) {
            (Some(checker), _) => Some(checker),
            (None, Some(checker)) => Some(checker.as_ref()),
            (None, None) => None,
        };
        // The track's tag selector, when it names one: only the
        // checker path confirms a tracked package (see
        // `confirmed_candidate`).
        let tag_filter = track.and_then(tag_filter_for);
        // A note is a would-skip line in dry-run too: the plan names
        // what the override suppressed, like the date veto below.
        // Live mode records nothing here; the note rides the feed
        // instead.
        let dry_note = |note: &WatcherNote| {
            self.dry_run
                .note(&format!("would-skip {package}: {}", note.reason));
        };

        let (candidates, outcomes) = match self.http.for_parallel_gets() {
            Some(http) => collect_parallel(http, &self.repology, package, sweep),
            None => {
                let collectors = collectors_with_distrowatch(
                    self.http,
                    package,
                    DistrowatchCollector::for_sweep(self.http, sweep),
                    &self.repology,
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
        // A dropped candidate that agrees with the tracked version
        // corroborated it — it was not ignored, so it is never the
        // note. Only a dropped candidate the track actually passed
        // over is named.
        let corroborated = |version: &str| {
            candidates
                .first()
                .is_some_and(|tracked| rpmvercmp(&tracked.version, version) == Ordering::Equal)
        };
        let registry_note = dropped.iter().find(|candidate| {
            self.policy
                .needs_update(&factory_version, &candidate.version)
                && !corroborated(&candidate.version)
        })
            .map(|candidate| {
                let registry = track
                    .and_then(|track| track.registry.as_ref())
                    .map(String::as_str)
                    .unwrap_or_default();
                WatcherNote {
                    package: package.to_string(),
                    override_applied: OverrideKind::Track,
                    reason: format!(
                        "track registry {registry} ignored candidate {} from {} (newer than Factory {factory_version})",
                        candidate.version, candidate.collector
                    ),
                }
            });
        // An upstream confirm that errors fails the confirmation:
        // the candidate stays unconfirmed (never queued on a garbage
        // upstream response), and the failure is logged.
        // The confirmation input is the tracked candidate plus the
        // dropped ones as corroboration only: they can agree with
        // the tracked version, never queue in its place. With no
        // tracked candidate there is nothing to corroborate, so the
        // list stays empty and nothing confirms. Without a track the
        // dropped list is empty, so this is the same list.
        let confirm_candidates: Vec<Candidate> = if candidates.is_empty() {
            Vec::new()
        } else {
            candidates
                .iter()
                .cloned()
                .chain(dropped.iter().cloned())
                .collect()
        };
        let candidate = match confirmed_candidate(
            &confirm_candidates,
            upstream_ref,
            package,
            tag_filter.as_ref(),
        ) {
            Ok(Some(candidate)) => candidate,
            Ok(None) => {
                let mut notes = Vec::new();
                if let Some(filter) = &tag_filter {
                    // The filter rejected the primary candidate (or
                    // there was no checker to ask): the candidate is
                    // newer than Factory, so the track suppressed an
                    // entry worth naming.
                    if let Some(primary) = candidates.first() {
                        if self.policy.needs_update(&factory_version, &primary.version) {
                            notes.push(tag_rejection_note(
                                package,
                                &primary.version,
                                filter,
                                upstream_ref.is_some(),
                            ));
                        }
                    }
                }
                if let Some(note) = registry_note {
                    notes.push(note);
                }
                for note in &notes {
                    dry_note(note);
                }
                return Ok(PackageCheck {
                    entry: None,
                    outcomes,
                    probed: true,
                    confirm_error: None,
                    notes,
                });
            }
            Err(e) => {
                eprintln!(
                    "warning: upstream confirm failed for {package}: {e}; treating as unconfirmed"
                );
                let notes: Vec<WatcherNote> = registry_note.into_iter().collect();
                for note in &notes {
                    dry_note(note);
                }
                return Ok(PackageCheck {
                    entry: None,
                    outcomes,
                    probed: true,
                    confirm_error: Some(e.to_string()),
                    notes,
                });
            }
        };
        let upstream_version = candidate.version.clone();

        if self
            .policy
            .needs_update(&factory_version, &upstream_version)
        {
            // Date confirmation: a higher version string can
            // be an older release — upstream renumbering (the skill's
            // flowgrind case: packaged 0.8.2 from 2021, tags 0.11/0.12
            // from 2009). When the upstream checker can date both
            // versions and the candidate is not newer by date, it is not
            // an update. Either date unknown (or the date fetch failing)
            // keeps the string verdict: the date check vetoes only on
            // positive evidence.
            if let Some(checker) = upstream_ref {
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
                        self.dry_run.note(&format!(
                            "would-skip {package}: {upstream_version} is older by release date than {factory_version}"
                        ));
                        let notes: Vec<WatcherNote> = registry_note.into_iter().collect();
                        for note in &notes {
                            dry_note(note);
                        }
                        return Ok(PackageCheck {
                            entry: None,
                            outcomes,
                            probed: true,
                            confirm_error: None,
                            notes,
                        });
                    }
                    Ok(Some(true)) | Ok(None) => {}
                    Err(e) => {
                        eprintln!(
                            "warning: date check failed for {package}: {e}; keeping the string verdict"
                        );
                    }
                }
            }
            // A pin caps the version that may queue: a candidate
            // newer than the pin yields a note, not an entry. A
            // candidate at or below the pin queues normally.
            if let Some(pin) = package_override.and_then(|entry| entry.pin.as_ref()) {
                if rpmvercmp(&upstream_version, pin) == Ordering::Greater {
                    let note = WatcherNote {
                        package: package.to_string(),
                        override_applied: OverrideKind::Pin,
                        reason: format!("pinned at {pin}; candidate {upstream_version} not queued"),
                    };
                    dry_note(&note);
                    // The registry note rides the feed in `notes`
                    // below; it prints here too, so the dry-run plan
                    // names both suppressions — a pin that ate the
                    // tracked candidate must not hide that the track
                    // also passed over a newer candidate.
                    let mut notes: Vec<WatcherNote> = registry_note.into_iter().collect();
                    for note in &notes {
                        dry_note(note);
                    }
                    notes.push(note);
                    return Ok(PackageCheck {
                        entry: None,
                        outcomes,
                        probed: true,
                        confirm_error: None,
                        notes,
                    });
                }
            }
            let mut entry = QueueEntry::new(
                package,
                &factory_version,
                &upstream_version,
                candidate.collector,
            );
            entry.target = self.target.clone();
            // No dry-run note here: the sweep reports queue
            // decisions only after its filters have run (see
            // `check_packages`), and the single-package check
            // reports its own decision (see `check_package`).
            // Printing "would queue" here would lie whenever
            // lockstep then drops the entry.
            Ok(PackageCheck {
                entry: Some(entry),
                outcomes,
                probed: true,
                confirm_error: None,
                notes: Vec::new(),
            })
        } else {
            let notes: Vec<WatcherNote> = registry_note.into_iter().collect();
            for note in &notes {
                dry_note(note);
            }
            Ok(PackageCheck {
                entry: None,
                outcomes,
                probed: true,
                confirm_error: None,
                notes,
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
    /// and yields a note, never an entry; a pinned or tracked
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
        let mut entries = Vec::new();
        let mut notes: Vec<WatcherNote> = Vec::new();
        let mut checked = 0usize;
        let mut failed: Vec<String> = Vec::new();
        let mut covered = Vec::new();
        let mut lost_sources: Vec<String> = Vec::new();
        let mut undetermined: Vec<String> = Vec::new();
        let mut warnings: Vec<String> = Vec::new();
        // One warning per lost source, naming every package it was
        // lost for (up to five, then a count): deduping on first
        // sight named only the first package, so a source down for
        // twenty packages read as down for one. Built after the
        // sweep, once every affected package is known.
        let mut lost_warnings: Vec<(String, String, Vec<String>)> = Vec::new();
        let sweep = DistrowatchSweep::default();
        for package in packages {
            // A skip never probes the package: no Factory read, no
            // collector calls — and the note carries the reason, so
            // the skip is visible in the feed, never a silent drop.
            // A skipped package is not counted in `checked`, and it
            // is not failed or undetermined either: the sweep did
            // not fail to check it, it was told not to.
            if let Some(reason) =
                override_for(overrides, package).and_then(|entry| entry.skip.as_ref())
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
            match self.check_in_sweep(package, &sweep, override_for(overrides, package)) {
                Ok(check) => {
                    if let Some(entry) = check.entry {
                        entries.push(entry);
                    }
                    notes.extend(check.notes);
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
                            CollectorRead::Lost(error) => {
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
                    if !determined || confirm_failed {
                        undetermined.push(package.to_string());
                    }
                    covered.push(PackageCoverage {
                        package: package.to_string(),
                        sources,
                        lost,
                    });
                }
                Err(e) => {
                    eprintln!("warning: check failed for {package}: {e}; skipping");
                    failed.push(package.to_string());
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
        loop {
            let have: std::collections::HashSet<String> =
                entries.iter().map(|entry| entry.package.clone()).collect();
            let mut dropped = false;
            entries.retain(|entry| {
                let Some(partner) = override_for(overrides, &entry.package)
                    .and_then(|entry| entry.lockstep_with.as_ref())
                else {
                    return true;
                };
                if have.contains(partner) {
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
                false
            });
            if !dropped {
                break;
            }
        }
        // Lockstep notes append after the per-package notes, so sort
        // back to package order before the coverage leaves: the
        // feed reports notes in package order. Stable, so a
        // package with two notes keeps their order.
        notes.sort_by(|a, b| a.package.cmp(&b.package));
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
            },
        )
    }
}

/// The dry-run line for a queue decision: package, versions,
/// source, and the kind suffix. One formatter for both reporters
/// — the single-package check and the sweep, which reports its
/// decisions only after its filters have run.
fn would_queue_note(entry: &QueueEntry) -> String {
    let kind_suffix = match entry.kind {
        UpdateKind::Security => " (security)",
        UpdateKind::Hotfix => " (hotfix)",
        UpdateKind::Routine => "",
    };
    format!(
        "would queue: {} {} -> {} (source: {}){}",
        entry.package, entry.factory_version, entry.upstream_version, entry.source, kind_suffix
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

// At most three workers plus the caller. Repology is probed on the
// caller thread through the shared limiter, and the workers join in
// priority order, never finish order.
fn collect_parallel(
    http: &(dyn HttpClient + Sync),
    repology: &RepologyCollector<'_>,
    package: &str,
    sweep: &DistrowatchSweep,
) -> (Vec<Candidate>, Vec<CollectorOutcome>) {
    let pypi = pypi_name(package);
    std::thread::scope(|scope| {
        // A thread limit should cost parallelism, not a lost provider or a panic.
        let anitya = || probe(&AnityaCollector::new(http), package);
        let anitya_worker = std::thread::Builder::new().spawn_scoped(scope, anitya).ok();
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
        let anitya = anitya_worker.map_or_else(anitya, |worker| worker.join().unwrap());
        let pypi = pypi.map(|(lookup, worker)| worker.map_or_else(lookup, |w| w.join().unwrap()));
        let table = table.map_or_else(lookup, |worker| worker.join().unwrap());
        summarize(
            [Some(primary), Some(anitya), pypi, Some(table)]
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
) -> Vec<Box<dyn Collector + 'a>> {
    // The per-package Repology collector shares the template's
    // limiter and dump cache: a fresh collector per package would
    // pace around the limiter and scan the dump once per package.
    let (limiter, dump) = repology.shared();
    let mut collectors: Vec<Box<dyn Collector + 'a>> = vec![
        Box::new(RepologyCollector::with_shared(http, limiter, dump)),
        Box::new(AnityaCollector::new(http)),
    ];
    if let Some(pypi) = pypi_name(package) {
        // The PyPI collector queries by PyPI name; bind it to the mapped
        // name (the OBS name differs).
        collectors.push(Box::new(PypiByName {
            http,
            pypi_name: pypi,
        }));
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

    fn latest_version(&self, _package: &str) -> Result<Option<Candidate>, HttpError> {
        let inner = PypiCollector::new(self.http);
        inner.latest_version(&self.pypi_name)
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

    fn live() -> &'static DryRun {
        Box::leak(Box::new(DryRun::new(false)))
    }

    fn dry() -> &'static DryRun {
        Box::leak(Box::new(DryRun::new(true)))
    }

    #[test]
    fn parallel_reads_are_package_bounded_and_keep_priority() {
        use std::sync::mpsc::{channel, sync_channel, Sender, SyncSender};
        use std::time::Duration;

        struct Controlled(Sender<(String, SyncSender<String>)>);

        impl HttpClient for Controlled {
            fn for_parallel_gets(&self) -> Option<&(dyn HttpClient + Sync)> {
                Some(self)
            }

            fn get(&self, url: &str) -> Result<String, HttpError> {
                let (send, receive) = sync_channel(0);
                self.0.send((url.into(), send)).unwrap();
                Ok(receive.recv().unwrap())
            }

            fn post(&self, _: &str, _: &str, _: Option<(&str, &str)>) -> Result<String, HttpError> {
                unreachable!()
            }
        }

        let (send, requests) = channel();
        let http = Controlled(send);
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
                            assert!(url.ends_with(name));
                            r#"{"items":[{"version":"3"}]}"#
                        } else if url == "https://pypi.org/pypi/foo/json" {
                            assert_eq!(name, "python-foo");
                            r#"{"info":{"version":"3"}}"#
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
        assert!(entries
            .iter()
            .all(|e| e.source == "repology" && e.upstream_version == "2"));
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
    fn check_package_behind_is_queued() {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/libdbus-c++",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=libdbus-c%2B%2B",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/libdbus-c%2B%2B/libdbus-c%2B%2B.spec",
                "Name: libdbus-c++\nVersion: 1.9\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let entry = watcher.check_package("libdbus-c++").unwrap().entry.unwrap();
        assert_eq!(entry.package, "libdbus-c++");
        assert_eq!(entry.factory_version, "1.9");
        assert_eq!(entry.upstream_version, "2.0");
    }

    #[test]
    fn check_package_up_to_date_is_not_queued() {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n",
            );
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
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "1.0~rc1", "status": "newest"}, {"repo": "debian_12", "version": "1.0~rc1", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.0\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn dry_run_prints_would_queue_plan_with_source() {
        // In dry-run the watcher still polls the collectors and prints
        // exactly what it WOULD queue (package, versions, source).
        let dry_run = dry();
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let watcher = watcher_with_http(http, dry_run);
        assert!(watcher.check_package("foo").unwrap().entry.is_some());
        assert!(dry_run.plan().is_empty());
    }

    #[test]
    fn check_package_entry_carries_factory_target_and_routine_kind() {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 2.0\n",
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_policy(http, live(), Box::new(AlwaysUpdate));
        assert!(watcher.check_package("foo").unwrap().entry.is_some());
        let watcher = watcher_with_policy(http, live(), Box::new(NeverUpdate));
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    /// A validator that panics if called: the Factory path must never
    /// call a CVE validator, so attaching one must not change the
    /// Factory outcome.
    struct PanickingValidator;

    impl CveValidator for PanickingValidator {
        fn validate(
            &self,
            _package: &str,
            _version: &str,
            _cve: &geectl::obs::CveId,
        ) -> Result<crate::cve::CveValidation, GeectlError> {
            panic!("CVE validator must not be called on the Factory path")
        }

        fn has_regression_test(
            &self,
            _package: &str,
            _version: &str,
            _cve: &geectl::obs::CveId,
        ) -> Result<bool, GeectlError> {
            panic!("CVE validator must not be called on the Factory path")
        }
    }

    #[test]
    fn factory_path_does_not_call_cve_validator() {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let watcher =
            watcher_with_http(http, live()).with_cve_validator(Box::new(PanickingValidator));
        // Would panic if the Factory path consulted the validator.
        let entry = watcher.check_package("foo").unwrap().entry.unwrap();
        assert_eq!(entry.package, "foo");
    }

    #[test]
    fn leap_target_fails_loudly() {
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let watcher = watcher_with_http(http, live()).with_target(Target::Leap {
            version: "16.0".to_string(),
        });
        let err = watcher.check_package("foo").unwrap_err();
        assert!(matches!(err, WatchError::LeapNotImplemented));
    }

    #[test]
    fn single_anitya_only_is_not_queued() {
        // A single non-multi-source collector (Anitya alone) confirms only
        // with a second collector agreeing or an upstream check.
        let http = FakeHttpClient::new()
            .with("https://repology.org/api/v1/project/foo", "[]")
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": [{"name": "foo", "version": "2.0"}]}"#,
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/good",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=good",
                r#"{"items": []}"#,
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
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": [{"name": "foo", "version": "2.0"}]}"#,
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
        assert!(coverage
            .warnings
            .iter()
            .any(|w| w.contains("upstream confirm failed for foo")));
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
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/flowgrind",
                r#"[{"repo": "fedora_41", "version": "0.12", "status": "newest"}, {"repo": "debian_12", "version": "0.12", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=flowgrind",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/flowgrind.spec",
                "Name: flowgrind\nVersion: 0.8.2\n",
            )
            .with(
                "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
                r#"[{"tag_name": "v0.12", "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "published_at": "2021-06-01T00:00:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/flowgrind");
        assert!(watcher.check_package("flowgrind").unwrap().entry.is_none());
    }

    #[test]
    fn date_veto_is_noted_in_dry_run() {
        let dry_run = dry();
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/flowgrind",
                r#"[{"repo": "fedora_41", "version": "0.12", "status": "newest"}, {"repo": "debian_12", "version": "0.12", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=flowgrind",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/flowgrind/flowgrind.spec",
                "Name: flowgrind\nVersion: 0.8.2\n",
            )
            .with(
                "https://api.github.com/repos/owner/flowgrind/releases?per_page=100",
                r#"[{"tag_name": "v0.12", "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "v0.8.2", "published_at": "2021-06-01T00:00:00Z"}]"#,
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
            r#"[{"tag_name": "rust-v2.0", "published_at": "2009-01-15T00:00:00Z"}, {"tag_name": "rust-v1.9", "published_at": "2021-06-01T00:00:00Z"}]"#,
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
            r#"[{"tag_name": "rust-v2.0", "published_at": "2024-01-15T00:00:00Z"}, {"tag_name": "rust-v1.9", "published_at": "2023-05-01T00:00:00Z"}]"#,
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "published_at": "2023-05-01T00:00:00Z"}]"#,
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "published_at": "2024-01-15T10:30:00Z"}, {"tag_name": "v1.9", "published_at": "2024-01-15T10:30:00Z"}]"#,
            );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_upstream(http, live(), "owner/foo");
        assert!(watcher.check_package("foo").unwrap().entry.is_none());
    }

    #[test]
    fn check_package_unknown_date_keeps_string_verdict() {
        // The candidate has a dated release but the current version has
        // none: no date evidence, so the string verdict stands.
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
                r#"{"items": []}"#,
            )
            .with(
                "https://distrowatch.com/table.php?distribution=opensuse",
                "<table><tr><td>bar</td><td>1.0</td></tr></table>",
            )
            .with(
                "https://api.opensuse.org/source/openSUSE:Factory/foo/foo.spec",
                "Name: foo\nVersion: 1.9\n",
            )
            .with(
                "https://api.github.com/repos/owner/foo/releases?per_page=100",
                r#"[{"tag_name": "v2.0", "published_at": "2024-01-15T10:30:00Z"}]"#,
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
        let http = FakeHttpClient::new()
            .with(
                "https://repology.org/api/v1/project/foo",
                r#"[{"repo": "fedora_41", "version": "2.0", "status": "newest"}, {"repo": "debian_12", "version": "2.0", "status": "newest"}]"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=foo",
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
                    &format!("https://repology.org/api/v1/project/{package}"),
                    &repology,
                )
                .with(
                    &format!("https://release-monitoring.org/api/v2/projects/?name={package}"),
                    r#"{"items": []}"#,
                )
                .with(
                    &format!(
                        "https://api.opensuse.org/source/openSUSE:Factory/{package}/{package}.spec"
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
            r#"[{"tag_name": "rusty-v8-2.0"}, {"tag_name": "rust-v1.9"}]"#,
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
            r#"[{"tag_name": "rusty-v8-2.0"}, {"tag_name": "rust-v2.0"}]"#,
        );
        let http: &'static FakeHttpClient = Box::leak(Box::new(http));
        let watcher = watcher_with_http(http, live());
        let (entries, coverage) = watcher.check_packages(&["rust"], &overrides);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].upstream_version, "2.0");
        assert!(coverage.notes.is_empty());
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
            r#"[{"tag_name": "rusty-v8-2.0"}]"#,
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
    fn registry_track_keeps_other_collectors_for_confirmation() {
        // Plusky CR on #775: a registry-only track used to discard
        // every other collector, so a single-source PyPI candidate
        // could never confirm — PyPI has no upstream checker and
        // nothing left to agree with it. The track selects the
        // candidate; the other collectors still corroborate it.
        let http = sweep_http(&[("python3-requests", "1.9", "2.0")]).with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"version": "2.0"}}"#,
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
            r#"{"info": {"version": "2.0"}}"#,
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
    fn registry_track_corroborating_candidate_is_not_noted_as_ignored() {
        // The corroborating Repology candidate confirmed the
        // tracked PyPI version; the pin suppresses the entry, so
        // only the pin note appears — the registry note must not
        // claim the corroborator was ignored.
        let http = sweep_http(&[("python3-requests", "1.9", "2.0")]).with(
            "https://pypi.org/pypi/requests/json",
            r#"{"info": {"version": "2.0"}}"#,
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
                r#"{"info": {"version": "2.0"}}"#,
            )
            .with(
                "https://release-monitoring.org/api/v2/projects/?name=python3-requests",
                r#"{"items": [{"name": "python3-requests", "version": "2.1", "versions": ["2.1"]}], "items_per_page": 25, "page": 1, "total_items": 1}"#,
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
        assert!(coverage
            .notes
            .iter()
            .any(|note| note.package == "a" && note.override_applied == OverrideKind::Lockstep));
        assert!(coverage
            .notes
            .iter()
            .any(|note| note.package == "b" && note.override_applied == OverrideKind::Lockstep));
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
            vec!["[dry-run] would-skip foo: lockstep partner bar has no surviving entry in this sweep"]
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
}
