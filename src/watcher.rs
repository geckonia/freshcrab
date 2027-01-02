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
use crate::collectors::git_snapshot::{
    COLLECTOR_NAME as GIT_SNAPSHOT_COLLECTOR, probe_git_snapshot,
};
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

mod core;

pub use core::{
    LeapMaintainedScope, LeapScopeBound, OverrideKind, PackageCheck, QueueEntry, WatchCoverage,
    WatchError, Watcher,
};

pub use core::{WatcherNote, csaf_discovery_state_path, leap_scope_bound, repology_state_dir};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use core::{Probe, collect_parallel, join_probe, would_queue_note};
