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
use crate::collectors::upstream::UpstreamChecker;
use crate::collectors::{
    confirmed_candidate, probe, pypi_name, summarize, Candidate, Collector, CollectorOutcome,
    CollectorRead,
};
use crate::cve::CveValidator;
use crate::discovery::{CoverageVerdict, PackageCoverage};
use crate::dry_run::DryRun;
use crate::factory::FactoryClient;
use crate::http::{HttpClient, HttpError};
use crate::queue::{SourceState, UpdateKind};
use crate::target::{FactoryPolicy, Target, UpdatePolicy};
use geectl::error::GeectlError;
use serde::Serialize;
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

    /// Check one package. Returns a QueueEntry, or None when it is up to
    /// date, unconfirmed, or when a version is unavailable. In dry-run,
    /// prints what it WOULD queue and returns the entry (the caller
    /// decides whether to persist it; the queue also consults dry-run).
    pub fn check_package(&self, package: &str) -> Result<PackageCheck, WatchError> {
        self.check_in_sweep(package, &DistrowatchSweep::default())
    }

    fn check_in_sweep(
        &self,
        package: &str,
        sweep: &DistrowatchSweep,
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
                });
            }
        };

        let (candidates, outcomes) = match self.http.for_parallel_gets() {
            Some(http) => collect_parallel(http, &self.repology, package, sweep),
            None => {
                let collectors = collectors_with_distrowatch(
                    self.http,
                    package,
                    DistrowatchCollector::for_sweep(self.http, sweep),
                );
                crate::collectors::collect_outcomes(package, &collectors)
            }
        };
        let upstream_ref = self.upstream.as_deref();
        // An upstream confirm that errors fails the confirmation:
        // the candidate stays unconfirmed (never queued on a garbage
        // upstream response), and the failure is logged.
        let candidate = match confirmed_candidate(&candidates, upstream_ref, package) {
            Ok(Some(candidate)) => candidate,
            Ok(None) => {
                return Ok(PackageCheck {
                    entry: None,
                    outcomes,
                    probed: true,
                    confirm_error: None,
                });
            }
            Err(e) => {
                eprintln!(
                    "warning: upstream confirm failed for {package}: {e}; treating as unconfirmed"
                );
                return Ok(PackageCheck {
                    entry: None,
                    outcomes,
                    probed: true,
                    confirm_error: Some(e.to_string()),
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
                match checker.newer_by_date(package, &upstream_version, &factory_version) {
                    Ok(Some(false)) => {
                        self.dry_run.note(&format!(
                            "would-skip {package}: {upstream_version} is older by release date than {factory_version}"
                        ));
                        return Ok(PackageCheck {
                            entry: None,
                            outcomes,
                            probed: true,
                            confirm_error: None,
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
            let mut entry = QueueEntry::new(
                package,
                &factory_version,
                &upstream_version,
                candidate.collector,
            );
            entry.target = self.target.clone();
            let kind_suffix = match entry.kind {
                UpdateKind::Security => " (security)",
                UpdateKind::Hotfix => " (hotfix)",
                UpdateKind::Routine => "",
            };
            self.dry_run.note(&format!(
                "would queue: {} {} -> {} (source: {}){}",
                entry.package,
                entry.factory_version,
                entry.upstream_version,
                entry.source,
                kind_suffix
            ));
            Ok(PackageCheck {
                entry: Some(entry),
                outcomes,
                probed: true,
                confirm_error: None,
            })
        } else {
            Ok(PackageCheck {
                entry: None,
                outcomes,
                probed: true,
                confirm_error: None,
            })
        }
    }

    /// Check a list of packages. Returns the queue entries found
    /// plus the sweep's coverage: per-package per-source states, the
    /// deduped lost-source warnings, and the verdict. A package whose
    /// check fails (e.g. the Factory spec 404s) is logged and skipped;
    /// one bad package leaves the run going.
    pub fn check_packages(&self, packages: &[&str]) -> (Vec<QueueEntry>, WatchCoverage) {
        let mut entries = Vec::new();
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
            match self.check_in_sweep(package, &sweep) {
                Ok(check) => {
                    if let Some(entry) = check.entry {
                        entries.push(entry);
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
            },
        )
    }
}

// At most three workers plus the caller. Keep Repology's pacing Cell on
// the caller across packages and join in priority order, never finish order.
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

/// Build the collector list for one package, in priority order. The PyPI
/// collector is only included for Python packages, with the PyPI name.
pub fn collectors_for<'a>(http: &'a dyn HttpClient, package: &str) -> Vec<Box<dyn Collector + 'a>> {
    collectors_with_distrowatch(http, package, DistrowatchCollector::new(http))
}

fn collectors_with_distrowatch<'a>(
    http: &'a dyn HttpClient,
    package: &str,
    distrowatch: DistrowatchCollector<'a>,
) -> Vec<Box<dyn Collector + 'a>> {
    let mut collectors: Vec<Box<dyn Collector + 'a>> = vec![
        Box::new(RepologyCollector::new(http)),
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
            watcher.check_packages(&["python-foo", "bar"])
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
        let (entries, coverage) = watcher.check_packages(&["bad", "good"]);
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
        let (entries, coverage) = watcher.check_packages(&["a", "b", "c", "d"]);
        assert_eq!(pages.0.get(), 3);
        assert_eq!(coverage.packages[0].lost, ["distrowatch"]);
        assert_eq!(coverage.packages[1].lost, ["distrowatch"]);
        assert!(coverage.packages[2..].iter().all(|p| p.lost.is_empty()));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].package, "c");

        let (entries, coverage) = watcher.check_packages(&["c", "d"]);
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
        let (entries, coverage) = watcher.check_packages(&["foo"]);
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
        let (entries, coverage) = watcher.check_packages(&[]);
        assert!(entries.is_empty());
        assert_eq!(coverage.checked, 0);
        assert!(coverage.failed.is_empty());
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
        let (entries, coverage) = watcher.check_packages(&["foo"]);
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
        let (entries, coverage) = watcher.check_packages(&["bad"]);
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
        let (entries, coverage) = watcher.check_packages(&["good"]);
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
}
