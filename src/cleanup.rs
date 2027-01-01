//! Cleanup: the trigger, validation and report layer around the
//! hygiene sweeps.
//!
//! The planner invokes cleanups; the daemon cleans itself up, and
//! the guard is solid validation of what is stale. This module is
//! that layer: it decides when a cleanup runs, validates the stale
//! candidates, and reports what the store is using. It does not
//! sweep and it does not remove anything itself: the actual sweep
//! work is the existing hygiene sweeps (`src/hygiene.rs`),
//! invoked through [`run_sweeps`], and any removal goes
//! through the queue store by the daemon core, gated there by the
//! dry-run guard (`DryRun::allow`). Nothing in this module mutates.
//!
//! Triggers — all three work:
//!
//! - timer: the configured `cleanup_interval_hours` has passed
//!   since the last run (0 disables the timer);
//! - threshold: the queue store passed a configured usage
//!   threshold (`cleanup_usage_items_threshold` items or
//!   `cleanup_usage_bytes_threshold` bytes; 0 disables that leg);
//! - manual: always due — a human asked for it.
//!
//! Staleness validation reuses the hygiene-sweep rules: a package is stale
//! only when it is long-broken (failing in every repository that
//! counts for it, with no success in the last 90 days) and
//! never-integrated (no accepted submit request ever), in scope
//! across both devel and home projects. The hygiene sweeps already
//! apply those rules; this layer re-validates the report before
//! anything acts on it: a candidate without settled failure
//! evidence in any counting repository is skipped, never cleaned.
//! Both the sweep and this layer fail closed.
//!
//! Usage-threshold exploration: when usage passes a configured
//! threshold the daemon explores what is using it —
//! [`explore_usage`] returns a structured [`UsageReport`]
//! (breakdown by forge, kind, status, age, largest items) that the
//! user can ask about.

use crate::config::Config;
use crate::credential_policy::SshObsClient;
use crate::hygiene::{
    AMBIGUOUS_TARGET_PROJECT_REASON, BROKEN_DURATION_DAYS, HygieneReport, ObsoleteRepository,
    run_hygiene_with_deadline,
};
use crate::live_gate::MayAct;
use crate::queue::HygieneFirstSeen;
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs::DeletePackageOptions;
use std::collections::{BTreeMap, HashMap};

/// What triggered a cleanup run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupTrigger {
    /// The timer interval has passed since the last run.
    Timer,
    /// A usage threshold was passed (store items or store size).
    Threshold,
    /// A human asked for a cleanup.
    Manual,
}

impl CleanupTrigger {
    /// The config spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            CleanupTrigger::Timer => "timer",
            CleanupTrigger::Threshold => "threshold",
            CleanupTrigger::Manual => "manual",
        }
    }
}

/// The state a trigger decision reads. The daemon core supplies it
/// from the queue store and the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CleanupState {
    /// When the last cleanup ran (unix time), or None when no
    /// cleanup has run yet.
    pub last_run_unix: Option<u64>,
    /// When a failed sweep may retry (unix time), or None
    /// when no failure is backing off: the timer/threshold
    /// triggers stay not-due until it passes, so a failing
    /// full sweep does not re-run inline every cycle.
    pub retry_after_unix: Option<u64>,
    /// Now (unix time).
    pub now_unix: u64,
    /// The queue-store item count.
    pub item_count: u64,
    /// The queue-store file size in bytes.
    pub store_bytes: u64,
}

/// True when `trigger` says a cleanup is due, given the config and
/// the current state.
///
/// - Timer: due when the configured interval has passed since the
///   last run; never run before is due; an interval of 0 disables
///   the timer.
/// - Threshold: due when the item count or the store size passed
///   its configured threshold; a threshold of 0 disables that leg.
/// - Manual: always due.
pub fn should_run(trigger: CleanupTrigger, config: &Config, state: &CleanupState) -> bool {
    // A failed sweep backs off: the automatic triggers wait
    // out the retry-after instead of re-running the full
    // sweep every cycle. A manual run is a human asking, so
    // it always runs (and its outcome re-arms or clears the
    // backoff for the automatic triggers).
    if trigger != CleanupTrigger::Manual
        && state
            .retry_after_unix
            .is_some_and(|retry_after| state.now_unix < retry_after)
    {
        return false;
    }
    match trigger {
        CleanupTrigger::Timer => {
            let interval = u64::from(config.cleanup_interval_hours) * 3600;
            if interval == 0 {
                return false;
            }
            match state.last_run_unix {
                None => true,
                Some(last) => state.now_unix.saturating_sub(last) >= interval,
            }
        }
        CleanupTrigger::Threshold => {
            (config.cleanup_usage_items_threshold > 0
                && state.item_count >= u64::from(config.cleanup_usage_items_threshold))
                || (config.cleanup_usage_bytes_threshold > 0
                    && state.store_bytes >= config.cleanup_usage_bytes_threshold)
        }
        CleanupTrigger::Manual => true,
    }
}

/// The first failure backoff: a failed sweep retries after
/// an hour, doubling per consecutive failure to a day. The
/// sweep is a full scan (tens of seconds with zero
/// candidates), so retrying it every daemon cycle on a
/// persistent failure is the cost this bounds.
pub const CLEANUP_FAILURE_BACKOFF_BASE_SECS: u64 = 3600;
/// The failure backoff ceiling: a day, the timer's own
/// granularity — a sweep failing for a day is an operator
/// problem, and daily retries still notice the fix.
pub const CLEANUP_FAILURE_BACKOFF_MAX_SECS: u64 = 86_400;

/// The retry-after for the `failure_count`-th consecutive
/// failure (1-based): base doubling to the ceiling.
pub fn cleanup_retry_after(now_unix: u64, failure_count: u32) -> u64 {
    let shift = failure_count.saturating_sub(1).min(16);
    let backoff = CLEANUP_FAILURE_BACKOFF_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(CLEANUP_FAILURE_BACKOFF_MAX_SECS);
    now_unix.saturating_add(backoff)
}

/// The sweep deadline budget: a sweep that has not finished
/// within it fails (and backs off) instead of holding the
/// daemon cycle inline unbounded. Checked between projects,
/// between candidate packages, and inside the sweep
/// fan-outs, so one in-flight OBS read can overrun it by
/// that read's own timeout, never by another full scan.
pub const CLEANUP_SWEEP_DEADLINE_SECS: u64 = 900;

/// One queue-store item as the usage exploration sees it. The
/// daemon core supplies these from the store; this module only
/// aggregates them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageItem {
    /// The queue handle.
    pub handle: String,
    /// The forge the item was discovered on.
    pub forge: String,
    /// The item kind (`routine` / `security`, …).
    pub kind: String,
    /// The item status (`pending` / `in_progress` / …).
    pub status: String,
    /// The item age in days.
    pub age_days: u64,
    /// The item's share of the store in bytes.
    pub bytes: u64,
}

/// The age breakdown of a usage report: item counts per age bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AgeBreakdown {
    /// Items younger than 7 days.
    pub under_7_days: u64,
    /// Items 7–30 days old.
    pub days_7_30: u64,
    /// Items 31–90 days old.
    pub days_30_90: u64,
    /// Items older than 90 days.
    pub over_90_days: u64,
}

/// What the queue store is using, broken down so the user can ask
/// about it: totals, per-forge / per-kind / per-status counts, the
/// age breakdown, and the largest items.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageReport {
    /// The items counted.
    pub total_items: u64,
    /// The store size in bytes.
    pub total_bytes: u64,
    /// Item counts per forge, most items first.
    pub by_forge: Vec<(String, u64)>,
    /// Item counts per kind, most items first.
    pub by_kind: Vec<(String, u64)>,
    /// Item counts per status, most items first.
    pub by_status: Vec<(String, u64)>,
    /// Item counts per age bucket.
    pub age: AgeBreakdown,
    /// The 10 largest items, largest first.
    pub largest: Vec<UsageItem>,
}

/// Count `items` by one key, most items first.
fn count_by(items: &[UsageItem], key: fn(&UsageItem) -> &str) -> Vec<(String, u64)> {
    let mut counts: HashMap<String, u64> = HashMap::new();
    for item in items {
        *counts.entry(key(item).to_string()).or_insert(0) += 1;
    }
    let mut counts: Vec<(String, u64)> = counts.into_iter().collect();
    counts.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    counts
}

/// Explore what the queue store is using: aggregate the supplied
/// items into a [`UsageReport`]. Pure: it reads the items, it
/// changes nothing.
pub fn explore_usage(items: &[UsageItem]) -> UsageReport {
    let mut age = AgeBreakdown::default();
    for item in items {
        match item.age_days {
            0..=6 => age.under_7_days += 1,
            7..=30 => age.days_7_30 += 1,
            31..=90 => age.days_30_90 += 1,
            _ => age.over_90_days += 1,
        }
    }
    let mut largest = items.to_vec();
    largest.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.handle.cmp(&b.handle)));
    largest.truncate(10);
    UsageReport {
        total_items: items.len() as u64,
        total_bytes: items.iter().map(|i| i.bytes).sum(),
        by_forge: count_by(items, |i| i.forge.as_str()),
        by_kind: count_by(items, |i| i.kind.as_str()),
        by_status: count_by(items, |i| i.status.as_str()),
        age,
        largest,
    }
}

/// One stale package that passed validation: the sweep recorded
/// settled failure evidence for it, so it may be cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedStale {
    /// The swept project.
    pub project: String,
    /// The package.
    pub package: String,
    /// Whether the package is in Factory (so Tumbleweed counts
    /// for it).
    pub in_factory: bool,
    /// The failure evidence, one entry per repository that counts.
    pub failures: Vec<crate::hygiene::RepoFailure>,
}

/// One stale candidate that failed validation, and why it was
/// skipped instead of cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedStale {
    /// The swept project.
    pub project: String,
    /// The package.
    pub package: String,
    /// Why the candidate was skipped.
    pub reason: String,
}

/// One obsolete repository that failed validation, and why it was
/// skipped instead of cleaned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedObsolete {
    /// The swept project.
    pub project: String,
    /// The repository in the swept project carrying the obsolete path.
    pub repository: String,
    /// The path's target project.
    pub path_project: String,
    /// The path's target repository.
    pub path_repository: String,
    /// Why the repository was skipped.
    pub reason: String,
}

/// The staleness validation of a hygiene report: the qualified
/// candidates and the skipped ones, each named.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StaleValidation {
    /// The candidates that passed validation and may be cleaned.
    pub qualified: Vec<QualifiedStale>,
    /// The candidates that failed validation and were skipped.
    pub skipped: Vec<SkippedStale>,
    /// The obsolete repositories that failed validation and were
    /// skipped, each named — a reason-less entry is skipped, never
    /// cleaned, and the skip is named here, not dropped.
    pub skipped_obsolete: Vec<SkippedObsolete>,
}

/// One obsolete repository that passed validation: every path in
/// the repository is obsolete (see
/// [`validate_obsolete_repositories`]), so removing it drops no
/// live build config. One entry per repository: the reason names
/// every dead path, so the notified evidence is the whole
/// repository state — a single path flipping cannot notify one
/// reason and enforce another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedObsolete {
    /// The swept project.
    pub project: String,
    /// The repository in the swept project whose paths are all obsolete.
    pub repository: String,
    /// Why the repository is obsolete: the dead paths, each with
    /// its reason and target, in path order.
    pub reason: String,
    /// True when any dead path's target project 404'd ambiguously:
    /// the repository is notified but never enforced.
    pub has_ambiguous_path: bool,
}

/// Validate a hygiene report's long-broken packages before
/// anything acts on them. A candidate qualifies only when the
/// sweep recorded settled failure evidence for it — at least one
/// counting repository with failure codes. A package without
/// settled failure evidence in any counting repository is skipped,
/// never cleaned; both the sweep and this layer fail closed.
pub fn validate_stale_packages(report: &HygieneReport) -> StaleValidation {
    let mut validation = StaleValidation::default();
    for project in &report.projects {
        for package in &project.long_broken_packages {
            let has_evidence = package
                .failures
                .iter()
                .any(|failure| !failure.codes.is_empty());
            if has_evidence {
                validation.qualified.push(QualifiedStale {
                    project: project.project.clone(),
                    package: package.package.clone(),
                    in_factory: package.in_factory,
                    failures: package.failures.clone(),
                });
            } else {
                validation.skipped.push(SkippedStale {
                    project: project.project.clone(),
                    package: package.package.clone(),
                    reason: "no settled failure evidence in any counting repository".to_string(),
                });
            }
        }
    }
    validation
}

/// Validate a hygiene report's obsolete repositories before
/// anything acts on them. A candidate qualifies only when the
/// sweep recorded a reason for it; a reason-less entry is skipped,
/// never cleaned. A repository qualifies only when every path in
/// it is obsolete: one dead path must never delete a repository
/// that still has live paths — the removal drops the whole
/// repository, live build config included. A repository with a
/// live path is skipped by name, never cleaned, and the skip
/// records how many of its paths are obsolete. The qualified
/// entries are one per repository, with the reason naming every
/// dead path: the notified evidence is the whole repository
/// state, so a path flipping between sweeps re-qualifies the
/// repository instead of enforcing on the old telling.
pub fn validate_obsolete_repositories(
    report: &HygieneReport,
) -> (Vec<QualifiedObsolete>, Vec<SkippedObsolete>) {
    let mut qualified = Vec::new();
    let mut skipped = Vec::new();
    for project in &report.projects {
        // Group by repository: the sweep reports one entry per
        // dead path, and the all-paths check is per repository.
        let mut by_repository: HashMap<&str, Vec<&ObsoleteRepository>> = HashMap::new();
        for repository in &project.obsolete_repositories {
            by_repository
                .entry(repository.repository.as_str())
                .or_default()
                .push(repository);
        }
        // Deterministic order: sort the repository keys so the
        // qualified list does not depend on hash order (the sweep
        // already sorts findings by repository, so this matches
        // report order in practice).
        let mut repositories: Vec<&str> = by_repository.keys().copied().collect();
        repositories.sort();
        for repository in repositories {
            let findings = &by_repository[repository];
            // A reason-less entry is skipped, never cleaned.
            let mut reasoned: Vec<&&ObsoleteRepository> = Vec::new();
            for finding in findings {
                if finding.reason.trim().is_empty() {
                    skipped.push(SkippedObsolete {
                        project: project.project.clone(),
                        repository: repository.to_string(),
                        path_project: finding.path_project.clone(),
                        path_repository: finding.path_repository.clone(),
                        reason: "no reason recorded for this obsolete repository".to_string(),
                    });
                } else {
                    reasoned.push(finding);
                }
            }
            if reasoned.is_empty() {
                continue;
            }
            // Every path obsolete: the dead paths are distinct
            // (the sweep dedups), so the count of reasoned
            // findings is the count of dead paths; the total is
            // what the sweep recorded for the repository — the
            // largest total in the group, so a disagreeing total
            // fails closed toward not qualifying.
            let total_paths = reasoned.iter().map(|f| f.total_paths).max().unwrap_or(0);
            let mut dead_paths: Vec<(&str, &str)> = reasoned
                .iter()
                .map(|finding| {
                    (
                        finding.path_project.as_str(),
                        finding.path_repository.as_str(),
                    )
                })
                .collect();
            dead_paths.sort();
            dead_paths.dedup();
            if total_paths == 0 || dead_paths.len() < total_paths {
                for finding in &reasoned {
                    skipped.push(SkippedObsolete {
                        project: project.project.clone(),
                        repository: repository.to_string(),
                        path_project: finding.path_project.clone(),
                        path_repository: finding.path_repository.clone(),
                        reason: format!(
                            "not all repository paths are obsolete ({} of {} paths gone)",
                            dead_paths.len(),
                            total_paths
                        ),
                    });
                }
                continue;
            }
            // All paths dead: one qualified entry naming every
            // dead path, in path order.
            let mut sorted = reasoned.clone();
            sorted.sort_by(|a, b| {
                (a.path_project.as_str(), a.path_repository.as_str())
                    .cmp(&(b.path_project.as_str(), b.path_repository.as_str()))
            });
            let reason = sorted
                .iter()
                .map(|finding| {
                    format!(
                        "{} (path {}/{})",
                        finding.reason, finding.path_project, finding.path_repository
                    )
                })
                .collect::<Vec<_>>()
                .join("; ");
            let has_ambiguous_path = sorted
                .iter()
                .any(|finding| finding.reason == AMBIGUOUS_TARGET_PROJECT_REASON);
            qualified.push(QualifiedObsolete {
                project: project.project.clone(),
                repository: repository.to_string(),
                reason,
                has_ambiguous_path,
            });
        }
    }
    (qualified, skipped)
}

/// The cleanup report for one run: the validated stale candidates
/// and the usage exploration, if the run explored usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanupReport {
    /// When the underlying sweep ran (unix time).
    pub generated_unix: u64,
    /// The validated long-broken packages.
    pub stale_packages: StaleValidation,
    /// The validated obsolete repositories.
    pub obsolete_repositories: Vec<QualifiedObsolete>,
    /// The usage exploration, when the run explored usage.
    pub usage: Option<UsageReport>,
}

/// Build a cleanup report from a hygiene report and the store's
/// usage items: validate the stale candidates and explore usage.
/// Pure: it reads the report and the items, it changes nothing.
pub fn plan_cleanup(report: &HygieneReport, usage_items: &[UsageItem]) -> CleanupReport {
    let (obsolete_repositories, skipped_obsolete) = validate_obsolete_repositories(report);
    let mut stale_packages = validate_stale_packages(report);
    stale_packages.skipped_obsolete = skipped_obsolete;
    CleanupReport {
        generated_unix: report.generated_unix,
        stale_packages,
        obsolete_repositories,
        usage: Some(explore_usage(usage_items)),
    }
}

/// The enforcement grace period: a qualified entry is removed
/// only once it has stayed qualifying for this long after the
/// maintainer was notified. Seven days mirrors the
/// package-maintainer grace period the review queue grants before
/// acting; it is a named constant, not a config setting, until an
/// operator asks for it to be tunable.
pub const CLEANUP_GRACE_DAYS: u64 = 7;

/// The enforcement grace period in seconds.
pub const CLEANUP_GRACE_SECS: u64 = CLEANUP_GRACE_DAYS * 24 * 60 * 60;

/// The first-seen key for a stale package.
pub fn stale_package_key(project: &str, package: &str) -> String {
    format!("pkg:{project}/{package}")
}

/// The first-seen key for an obsolete repository.
pub fn obsolete_repository_key(project: &str, repository: &str) -> String {
    format!("repo:{project}/{repository}")
}

/// The reason a qualified obsolete repository is notified with:
/// the validated reason, which already names every dead path
/// with its target. The hold rebuilds the same string — the
/// notified reason must match the checked one, or the delivery
/// check compares different keys.
pub(crate) fn obsolete_notify_reason(obsolete: &QualifiedObsolete) -> String {
    obsolete.reason.clone()
}

/// One qualified entry that has never been notified: the daemon
/// notifies the maintainer about it and records its first-seen
/// time, starting the grace period.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewlyQualified {
    /// The first-seen key (`pkg:` / `repo:`).
    pub key: String,
    /// The swept project.
    pub project: String,
    /// The package or repository.
    pub name: String,
    /// True for a package, false for a repository.
    pub is_package: bool,
    /// Why the entry qualified.
    pub reason: String,
    /// True when the entry is notified but never enforced
    /// (an obsolete repository with an ambiguous target
    /// path): its first-seen record carries the held state
    /// the published findings read, so age alone never
    /// presents it as due.
    pub held_never_enforce: bool,
}

/// How the qualified entries split: due for enforcement, newly
/// qualified (notify and record), and first-seen keys that no
/// longer qualify (drop them — the entry stopped qualifying, so
/// its grace period ends with it).
#[derive(Debug, Default)]
pub struct HygienePartition {
    /// Stale packages that stayed qualifying through the grace period.
    pub due_packages: Vec<QualifiedStale>,
    /// Obsolete repositories that stayed qualifying through the grace period.
    pub due_repositories: Vec<QualifiedObsolete>,
    /// Entries that qualified for the first time.
    pub newly_qualified: Vec<NewlyQualified>,
    /// First-seen keys that no longer qualify.
    pub stale_keys: Vec<String>,
}

/// The reason a stale package qualified, from its failure
/// evidence: the counting repositories and their codes.
pub(crate) fn stale_reason(package: &QualifiedStale) -> String {
    // Sorted: the sweep order of the repositories (and of the
    // codes within one) is not stable, and the reason is the
    // notified evidence — the same evidence in a different order
    // must not re-qualify the entry.
    let mut failures: Vec<_> = package.failures.iter().collect();
    failures.sort_by(|a, b| a.repository.cmp(&b.repository));
    let repos: Vec<String> = failures
        .iter()
        .map(|failure| {
            let mut codes = failure.codes.clone();
            codes.sort();
            format!("{} ({})", failure.repository, codes.join(", "))
        })
        .collect();
    format!(
        "long-broken in {} (no successful build in {} days), never integrated",
        repos.join(", "),
        BROKEN_DURATION_DAYS
    )
}

/// Split the plan's qualified entries by grace: due for
/// enforcement (first seen at least `CLEANUP_GRACE_SECS` ago),
/// newly qualified (never seen — notify and record), and
/// first-seen keys that no longer qualify (drop them). Entries
/// seen but still inside the grace period are in neither list:
/// notified, waiting. Pure: it reads the plan and the first-seen
/// map, it changes nothing. The first-seen record pins the
/// notified evidence: an entry whose evidence changed since it
/// was notified (a new counting repository, a code flip, a path
/// flipping between ambiguous and definitive) re-qualifies as
/// newly qualified — a fresh notice and a fresh grace period —
/// instead of enforcing on the old telling. An obsolete
/// repository with an ambiguous target-project 404 path never
/// becomes due: it is notified once and held forever (notify
/// only), so a visibility or permission regression can never
/// delete a live repository.
pub fn partition_qualified(
    plan: &CleanupReport,
    first_seen: &BTreeMap<String, HygieneFirstSeen>,
    now_unix: u64,
) -> HygienePartition {
    let mut partition = HygienePartition::default();
    let mut qualifying = std::collections::HashSet::new();
    let mut listed_due_packages = std::collections::HashSet::new();
    let mut listed_due_repositories = std::collections::HashSet::new();
    let mut listed_newly_qualified = std::collections::HashSet::new();
    for stale in &plan.stale_packages.qualified {
        let key = stale_package_key(&stale.project, &stale.package);
        let reason = stale_reason(stale);
        qualifying.insert(key.clone());
        match first_seen.get(&key) {
            // Due only on the same evidence the grace was granted
            // for: a record for different evidence re-qualifies
            // below with a fresh notice and grace period.
            Some(record)
                if record.notified_reason == reason
                    && now_unix.saturating_sub(record.first_seen) >= CLEANUP_GRACE_SECS =>
            {
                if listed_due_packages.insert(key) {
                    partition.due_packages.push(stale.clone());
                }
            }
            Some(record) if record.notified_reason == reason => {}
            _ => {
                if listed_newly_qualified.insert(key.clone()) {
                    partition.newly_qualified.push(NewlyQualified {
                        key,
                        project: stale.project.clone(),
                        name: stale.package.clone(),
                        is_package: true,
                        reason,
                        held_never_enforce: false,
                    });
                }
            }
        }
    }
    for obsolete in &plan.obsolete_repositories {
        let key = obsolete_repository_key(&obsolete.project, &obsolete.repository);
        let reason = obsolete_notify_reason(obsolete);
        qualifying.insert(key.clone());
        match first_seen.get(&key) {
            // Due only on the same evidence the grace was granted
            // for, and never with an ambiguous path: a record for
            // different evidence re-qualifies below with a fresh
            // notice and grace period.
            Some(record)
                if record.notified_reason == reason
                    && now_unix.saturating_sub(record.first_seen) >= CLEANUP_GRACE_SECS
                    && !obsolete.has_ambiguous_path =>
            {
                if listed_due_repositories.insert(key) {
                    partition.due_repositories.push(obsolete.clone());
                }
            }
            Some(record) if record.notified_reason == reason => {}
            _ => {
                if listed_newly_qualified.insert(key.clone()) {
                    partition.newly_qualified.push(NewlyQualified {
                        key,
                        project: obsolete.project.clone(),
                        name: obsolete.repository.clone(),
                        is_package: false,
                        reason,
                        held_never_enforce: obsolete.has_ambiguous_path,
                    });
                }
            }
        }
    }
    for key in first_seen.keys() {
        if !qualifying.contains(key) {
            partition.stale_keys.push(key.clone());
        }
    }
    // A key listed newly qualified on changed evidence is
    // never also due on the old evidence, whatever order the
    // duplicate plan entries stood in: re-qualification
    // restarts the grace period for the whole key.
    if !partition.newly_qualified.is_empty() {
        let requalified: std::collections::HashSet<&str> = partition
            .newly_qualified
            .iter()
            .map(|entry| entry.key.as_str())
            .collect();
        partition
            .due_packages
            .retain(|stale| !requalified.contains(stale_package_key(&stale.project, &stale.package).as_str()));
        partition.due_repositories.retain(|obsolete| {
            !requalified
                .contains(obsolete_repository_key(&obsolete.project, &obsolete.repository).as_str())
        });
    }
    partition
}

/// One enforcement failure: the entry and the error that stopped
/// it. A failure never stops the other entries, and the entry
/// keeps its first-seen record so the next cleanup trigger retries
/// it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ExecutionFailure {
    /// The first-seen key of the entry.
    pub key: String,
    /// The error, as text.
    pub error: String,
}

/// What enforcement did: the removed entries, the entries already
/// gone, the entries skipped in dry-run, and the failures.
#[derive(Debug, Default)]
pub struct ExecutionReport {
    /// Packages deleted.
    pub deleted_packages: Vec<String>,
    /// Repositories removed.
    pub removed_repositories: Vec<String>,
    /// Repositories the server had already removed (the removal
    /// found nothing to do).
    pub already_gone: Vec<String>,
    /// Entries not executed because the run is not live.
    pub skipped_dry_run: Vec<String>,
    /// Entries that failed, with the error.
    pub failures: Vec<ExecutionFailure>,
}

/// The comment recorded on a hygiene package delete: what it is
/// and why, so the server log names the cause.
fn delete_message() -> String {
    format!(
        "freshcrab hygiene: long-broken package, never integrated (no successful build in {} days)",
        BROKEN_DURATION_DAYS
    )
}

/// Execute the due entries through the geectl leaves: delete the
/// due stale packages, remove the due obsolete repositories.
/// Deletions are external: unless the token is live none is executed — the
/// due entries are listed under
/// `skipped_dry_run` instead, and no OBS call is made (the geectl
/// leaves would only record plans, so the executor does not even
/// call them). A failure on one entry is recorded and the rest
/// still run. Packages are deleted with `force` off: geectl
/// refuses a delete with open submit requests, and a hygiene
/// delete must never override that guard. The client is
/// freshcrab's SSH-only `SshObsClient`, so a refused
/// credential form cannot be presented here.
pub fn execute_cleanup(
    obs: &SshObsClient,
    partition: &HygienePartition,
    may_act: MayAct,
) -> ExecutionReport {
    let mut report = ExecutionReport::default();
    // The token is the enforcement authority: only a live
    // gate deletes. Dry-run, report-only, testing and the
    // kill switch all list the due entries as skipped —
    // checking `DryRun` alone let report-only/testing
    // callers delete by passing a live dry-run flag.
    if !may_act.may_enforce_cleanup() {
        for stale in &partition.due_packages {
            report
                .skipped_dry_run
                .push(stale_package_key(&stale.project, &stale.package));
        }
        for obsolete in &partition.due_repositories {
            report.skipped_dry_run.push(obsolete_repository_key(
                &obsolete.project,
                &obsolete.repository,
            ));
        }
        return report;
    }
    // The geectl leaves take geectl's DryRun: convert at the seam,
    // like obs_gateway.rs does.
    let geectl_dry = geectl::obs::DryRun::new(false);
    // Resolved delete-rdeps cells per project, for this sweep
    // only: due packages in one project share the one meta
    // read and cell set, while the dependency reads stay per
    // package. An unread meta resolves to Unknown cells and
    // is reused the same way; an auth rejection is never
    // cached — enforcement stops on it below.
    let mut rdeps_cells: HashMap<String, crate::rdeps::RdepsCells> = HashMap::new();
    for stale in &partition.due_packages {
        // One credential set for every due entry: an auth
        // rejection stops enforcement instead of presenting
        // the rejected credential per entry.
        if crate::error::auth_rejection_noted() {
            break;
        }
        let key = stale_package_key(&stale.project, &stale.package);
        // Reverse-dependency gate: a package other packages in
        // its project still build-require is never deleted, and
        // an unread rdeps cell refuses the same way (Unknown is
        // not clear). The shared judge reads every repository
        // of the project on every judged arch.
        if !rdeps_cells.contains_key(&stale.project) {
            match crate::rdeps::resolve_rdeps_cells(obs, &stale.project) {
                Ok(cells) => {
                    rdeps_cells.insert(stale.project.clone(), cells);
                }
                Err(e) => {
                    report.failures.push(ExecutionFailure {
                        key,
                        error: e.to_string(),
                    });
                    break;
                }
            }
        }
        match rdeps_cells[&stale.project].judge(obs, &stale.project, &stale.package) {
            Ok(crate::rdeps::DeleteRdepsOutcome::Clear) => {}
            Ok(crate::rdeps::DeleteRdepsOutcome::Dependent { reason })
            | Ok(crate::rdeps::DeleteRdepsOutcome::Unknown { reason }) => {
                report
                    .failures
                    .push(ExecutionFailure { key, error: reason });
                continue;
            }
            Err(e) => {
                report.failures.push(ExecutionFailure {
                    key,
                    error: e.to_string(),
                });
                break;
            }
        }
        let options = DeletePackageOptions {
            force: false,
            message: Some(delete_message()),
        };
        // Enforce the devel-project guard (the default): a stale package
        // in its devel project is refused and reported, never deleted past it.
        match obs.delete_package(
            &stale.project,
            &stale.package,
            &options,
            &geectl_dry,
            geectl::obs::DevelGuardBypass::Enforce,
        ) {
            Ok(()) => report.deleted_packages.push(key),
            // A package deleted out from under the sweep — or a
            // stale sweep re-attempting an already-landed delete —
            // is already gone, not a failure: the same
            // already-gone path the repository removal has.
            Err(e) if e.kind() == ErrorKind::NotFound => report.already_gone.push(key),
            Err(e) => {
                report.failures.push(ExecutionFailure {
                    key,
                    error: e.to_string(),
                });
            }
        }
    }
    for obsolete in &partition.due_repositories {
        if crate::error::auth_rejection_noted() {
            break;
        }
        let key = obsolete_repository_key(&obsolete.project, &obsolete.repository);
        match obs.remove_repository(&obsolete.project, &obsolete.repository, &geectl_dry) {
            Ok(true) => report.removed_repositories.push(key),
            Ok(false) => report.already_gone.push(key),
            // A project deleted under the sweep is already gone,
            // not a failure: the same already-gone path the
            // package delete has — without it the sweep retries
            // the removal as a failure every trigger.
            Err(e) if e.kind() == ErrorKind::NotFound => report.already_gone.push(key),
            Err(e) => {
                report.failures.push(ExecutionFailure {
                    key,
                    error: e.to_string(),
                });
            }
        }
    }
    report
}

/// Run the hygiene sweeps for the planner: both sweeps for each
/// project, in the order given. This is the actual sweep work — the
/// sweeps are report-only reads over geectl, they take no `--live`
/// flag and make no mutations. A read failure fails loudly instead
/// of reporting a partial list.
pub fn run_sweeps(
    obs: &SshObsClient,
    projects: &[String],
    now_unix: u64,
) -> Result<HygieneReport, GeectlError> {
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_secs(CLEANUP_SWEEP_DEADLINE_SECS);
    run_hygiene_with_deadline(obs, projects, now_unix, Some(deadline))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config_text;
    use crate::hygiene::{HygieneReport, LongBrokenPackage, ProjectHygiene, RepoFailure};

    #[test]
    fn execute_cleanup_stops_on_noted_auth_rejection() {
        let _ = crate::error::take_auth_rejection();
        crate::error::note_auth_rejection("rejected".to_string());
        let http = crate::http::FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        let partition = HygienePartition {
            due_packages: vec![QualifiedStale {
                project: "home:test".to_string(),
                package: "foo".to_string(),
                in_factory: false,
                failures: Vec::new(),
            }],
            due_repositories: vec![QualifiedObsolete {
                project: "home:test".to_string(),
                repository: "openSUSE_Tumbleweed".to_string(),
                reason: "obsolete".to_string(),
                has_ambiguous_path: false,
            }],
            newly_qualified: Vec::new(),
            stale_keys: Vec::new(),
        };
        let report = execute_cleanup(&obs, &partition, crate::live_gate::LiveGate::Live.may_act());
        assert!(report.deleted_packages.is_empty());
        assert!(report.removed_repositories.is_empty());
        assert!(report.failures.is_empty());
        assert!(http.gets().is_empty(), "presented after auth rejection");
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn execute_cleanup_stops_on_rdeps_auth_rejection() {
        // The first due package's meta read is refused: the
        // sweep records that one failure and stops, never
        // presenting the rejected credential for the second
        // package (whose cells would come from the same meta).
        let _ = crate::error::take_auth_rejection();
        let http = crate::http::FakeHttpClient::new().with_status(
            "https://api.opensuse.org/source/home:test/_meta",
            401,
            "",
        );
        let obs = crate::test_support::test_obs_client(&http);
        let due = |package: &str| QualifiedStale {
            project: "home:test".to_string(),
            package: package.to_string(),
            in_factory: false,
            failures: Vec::new(),
        };
        let partition = HygienePartition {
            due_packages: vec![due("foo"), due("bar")],
            due_repositories: Vec::new(),
            newly_qualified: Vec::new(),
            stale_keys: Vec::new(),
        };
        let report = execute_cleanup(&obs, &partition, crate::live_gate::LiveGate::Live.may_act());
        assert!(report.deleted_packages.is_empty());
        assert_eq!(report.failures.len(), 1, "{:?}", report.failures);
        assert_eq!(report.failures[0].key, "pkg:home:test/foo");
        assert_eq!(http.authed_gets().len(), 1, "{:?}", http.authed_gets());
        let _ = crate::error::take_auth_rejection();
    }

    #[test]
    fn execute_cleanup_stops_on_rdeps_judge_auth_rejection() {
        // The meta reads fine but the dependency cell read is
        // refused: the sweep records that one failure and
        // stops, never presenting the rejected credential for
        // the next project's package.
        let _ = crate::error::take_auth_rejection();
        let http = crate::http::FakeHttpClient::new()
            .with(
                "https://api.opensuse.org/source/home:test/_meta",
                "<project name=\"home:test\"><repository name=\"standard\">\
                 <arch>x86_64</arch></repository></project>",
            )
            .with_status(
                "https://api.opensuse.org/build/home:test/standard/x86_64/_builddepinfo?view=revpkgnames&package=foo",
                401,
                "",
            );
        let obs = crate::test_support::test_obs_client(&http);
        let due = |project: &str, package: &str| QualifiedStale {
            project: project.to_string(),
            package: package.to_string(),
            in_factory: false,
            failures: Vec::new(),
        };
        let partition = HygienePartition {
            due_packages: vec![due("home:test", "foo"), due("home:other", "bar")],
            due_repositories: Vec::new(),
            newly_qualified: Vec::new(),
            stale_keys: Vec::new(),
        };
        let report = execute_cleanup(&obs, &partition, crate::live_gate::LiveGate::Live.may_act());
        assert!(report.deleted_packages.is_empty());
        assert_eq!(report.failures.len(), 1, "{:?}", report.failures);
        assert_eq!(report.failures[0].key, "pkg:home:test/foo");
        // The refusal is recorded as itself, not folded into
        // a judge Unknown reason.
        assert!(
            !report.failures[0].error.contains("delete-rdeps:"),
            "{}",
            report.failures[0].error
        );
        assert!(crate::error::auth_rejection_noted());
        // One meta read and the refused cell read; the second
        // project's meta is never fetched.
        assert_eq!(http.authed_gets().len(), 2, "{:?}", http.authed_gets());
        let _ = crate::error::take_auth_rejection();
    }

    fn state(last_run: Option<u64>, now: u64, items: u64, bytes: u64) -> CleanupState {
        CleanupState {
            last_run_unix: last_run,
            retry_after_unix: None,
            now_unix: now,
            item_count: items,
            store_bytes: bytes,
        }
    }

    #[test]
    fn timer_trigger_uses_the_configured_interval() {
        let config = load_config_text("cleanup_interval_hours: 168\n").unwrap();
        // Never run before: due.
        assert!(should_run(
            CleanupTrigger::Timer,
            &config,
            &state(None, 1000, 0, 0)
        ));
        // A week has not passed: not due.
        assert!(!should_run(
            CleanupTrigger::Timer,
            &config,
            &state(Some(1000), 1000 + 167 * 3600, 0, 0)
        ));
        // A week has passed: due.
        assert!(should_run(
            CleanupTrigger::Timer,
            &config,
            &state(Some(1000), 1000 + 168 * 3600, 0, 0)
        ));
        // Interval 0 disables the timer.
        let config = load_config_text("cleanup_interval_hours: 0\n").unwrap();
        assert!(!should_run(
            CleanupTrigger::Timer,
            &config,
            &state(None, 1000, 0, 0)
        ));
    }

    #[test]
    fn threshold_trigger_uses_either_leg() {
        let config = load_config_text(
            "cleanup_usage_items_threshold: 100\ncleanup_usage_bytes_threshold: 1000\n",
        )
        .unwrap();
        assert!(should_run(
            CleanupTrigger::Threshold,
            &config,
            &state(None, 0, 100, 0)
        ));
        assert!(should_run(
            CleanupTrigger::Threshold,
            &config,
            &state(None, 0, 0, 1000)
        ));
        assert!(!should_run(
            CleanupTrigger::Threshold,
            &config,
            &state(None, 0, 99, 999)
        ));
        // Both thresholds 0 disables the trigger.
        let config = load_config_text("").unwrap();
        assert!(!should_run(
            CleanupTrigger::Threshold,
            &config,
            &state(None, 0, u64::MAX, u64::MAX)
        ));
    }

    #[test]
    fn failure_backoff_gates_automatic_triggers_not_manual() {
        let config =
            load_config_text("cleanup_interval_hours: 1\ncleanup_usage_items_threshold: 1\n")
                .unwrap();
        let mut backed_off = state(None, 1000, 100, 0);
        backed_off.retry_after_unix = Some(2000);
        assert!(!should_run(CleanupTrigger::Timer, &config, &backed_off));
        assert!(!should_run(CleanupTrigger::Threshold, &config, &backed_off));
        assert!(should_run(CleanupTrigger::Manual, &config, &backed_off));
        // At the retry-after the automatic triggers are due again.
        backed_off.now_unix = 2000;
        assert!(should_run(CleanupTrigger::Timer, &config, &backed_off));
        // Backoff doubles from an hour to a day and stops there.
        assert_eq!(cleanup_retry_after(0, 1), 3600);
        assert_eq!(cleanup_retry_after(0, 2), 7200);
        assert_eq!(cleanup_retry_after(0, 30), CLEANUP_FAILURE_BACKOFF_MAX_SECS);
    }

    #[test]
    fn execute_cleanup_testing_token_deletes_nothing() {
        // The testing token lists due entries as skipped and
        // makes no OBS call, however live the dry-run flag is.
        let http = crate::http::FakeHttpClient::new();
        let obs = crate::test_support::test_obs_client(&http);
        let partition = HygienePartition {
            due_packages: vec![QualifiedStale {
                project: "home:test".to_string(),
                package: "foo".to_string(),
                in_factory: false,
                failures: Vec::new(),
            }],
            due_repositories: Vec::new(),
            newly_qualified: Vec::new(),
            stale_keys: Vec::new(),
        };
        let report = execute_cleanup(
            &obs,
            &partition,
            crate::live_gate::LiveGate::Testing.may_act(),
        );
        assert_eq!(report.skipped_dry_run.len(), 1);
        assert!(report.deleted_packages.is_empty());
        assert!(http.gets().is_empty(), "testing cleanup presented to OBS");
    }

    #[test]
    fn manual_trigger_is_always_due() {
        let config = load_config_text("").unwrap();
        assert!(should_run(
            CleanupTrigger::Manual,
            &config,
            &state(None, 0, 0, 0)
        ));
    }

    fn usage_item(
        handle: &str,
        forge: &str,
        kind: &str,
        status: &str,
        age: u64,
        bytes: u64,
    ) -> UsageItem {
        UsageItem {
            handle: handle.to_string(),
            forge: forge.to_string(),
            kind: kind.to_string(),
            status: status.to_string(),
            age_days: age,
            bytes,
        }
    }

    #[test]
    fn explore_usage_breaks_down_the_store() {
        let items = vec![
            usage_item("obs:a:1", "obs", "routine", "pending", 3, 100),
            usage_item("obs:a:2", "obs", "security", "pending", 40, 500),
            usage_item("gitea:b:3", "gitea", "routine", "done", 100, 50),
            usage_item("bugzilla:4", "bugwarden", "routine", "blocked", 5, 200),
        ];
        let report = explore_usage(&items);
        assert_eq!(report.total_items, 4);
        assert_eq!(report.total_bytes, 850);
        assert_eq!(report.by_forge[0], ("obs".to_string(), 2));
        assert_eq!(report.by_kind[0], ("routine".to_string(), 3));
        assert_eq!(report.by_status[0], ("pending".to_string(), 2));
        assert_eq!(report.age.under_7_days, 2);
        assert_eq!(report.age.days_30_90, 1);
        assert_eq!(report.age.over_90_days, 1);
        assert_eq!(report.largest[0].handle, "obs:a:2");
        assert_eq!(report.largest.len(), 4);
    }

    #[test]
    fn plan_cleanup_names_skipped_obsolete_repositories() {
        use crate::hygiene::ObsoleteRepository;
        let report = HygieneReport::new(
            1000,
            vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Tumbleweed".to_string(),
                        path_project: "openSUSE:Factory".to_string(),
                        path_repository: "snapshot".to_string(),
                        reason: "path target gone".to_string(),
                        total_paths: 1,
                    },
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Leap_15.6".to_string(),
                        path_project: "openSUSE:Leap:15.6".to_string(),
                        path_repository: "standard".to_string(),
                        reason: String::new(),
                        total_paths: 1,
                    },
                ],
                long_broken_packages: vec![],
                broken_packages: Vec::new(),
                dating_truncated: 0,
                partial_dating_truncated: 0,
                not_sustained_dating_truncated: 0,
            }],
        );
        let plan = plan_cleanup(&report, &[]);
        assert_eq!(plan.obsolete_repositories.len(), 1);
        assert_eq!(
            plan.obsolete_repositories[0].repository,
            "openSUSE_Tumbleweed"
        );
        // The reason-less entry is skipped, never cleaned — and the
        // skip is named, not dropped.
        assert_eq!(plan.stale_packages.skipped_obsolete.len(), 1);
        assert_eq!(
            plan.stale_packages.skipped_obsolete[0].repository,
            "openSUSE_Leap_15.6"
        );
        assert_eq!(
            plan.stale_packages.skipped_obsolete[0].project,
            "home:alice"
        );
    }

    #[test]
    fn validate_stale_skips_evidence_less_candidates() {
        let report = HygieneReport::new(
            1000,
            vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![],
                long_broken_packages: vec![
                    LongBrokenPackage {
                        project: "home:alice".to_string(),
                        package: "broken".to_string(),
                        in_factory: false,
                        failures: vec![RepoFailure {
                            repository: "openSUSE_Tumbleweed".to_string(),
                            codes: vec!["failed".to_string()],
                            last_success_unix: None,
                        }],
                    },
                    LongBrokenPackage {
                        project: "home:alice".to_string(),
                        package: "unproven".to_string(),
                        in_factory: false,
                        failures: vec![],
                    },
                ],
                broken_packages: Vec::new(),
                dating_truncated: 0,
                partial_dating_truncated: 0,
                not_sustained_dating_truncated: 0,
            }],
        );
        let validation = validate_stale_packages(&report);
        assert_eq!(validation.qualified.len(), 1);
        assert_eq!(validation.qualified[0].package, "broken");
        assert_eq!(validation.skipped.len(), 1);
        assert_eq!(validation.skipped[0].package, "unproven");
        assert!(
            validation.skipped[0]
                .reason
                .contains("no settled failure evidence")
        );
    }

    fn plan_with_broken_and_obsolete() -> CleanupReport {
        let report = HygieneReport::new(
            1000,
            vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![ObsoleteRepository {
                    project: "home:alice".to_string(),
                    repository: "openSUSE_Leap_15.6".to_string(),
                    path_project: "openSUSE:Leap:15.6".to_string(),
                    path_repository: "standard".to_string(),
                    reason: "path target gone".to_string(),
                    total_paths: 1,
                }],
                long_broken_packages: vec![LongBrokenPackage {
                    project: "home:alice".to_string(),
                    package: "broken".to_string(),
                    in_factory: false,
                    failures: vec![RepoFailure {
                        repository: "openSUSE_Tumbleweed".to_string(),
                        codes: vec!["failed".to_string()],
                        last_success_unix: None,
                    }],
                }],
                broken_packages: Vec::new(),
                dating_truncated: 0,
                partial_dating_truncated: 0,
                not_sustained_dating_truncated: 0,
            }],
        );
        plan_cleanup(&report, &[])
    }

    #[test]
    fn partition_marks_never_seen_as_newly_qualified() {
        let plan = plan_with_broken_and_obsolete();
        let partition = partition_qualified(&plan, &BTreeMap::new(), 1_700_000_000);
        assert!(partition.due_packages.is_empty());
        assert!(partition.due_repositories.is_empty());
        assert_eq!(partition.newly_qualified.len(), 2);
        assert!(partition.stale_keys.is_empty());
        let package = partition
            .newly_qualified
            .iter()
            .find(|entry| entry.is_package)
            .unwrap();
        assert_eq!(package.key, "pkg:home:alice/broken");
        assert!(
            package
                .reason
                .contains("long-broken in openSUSE_Tumbleweed (failed)")
        );
        assert!(package.reason.contains("never integrated"));
        let repo = partition
            .newly_qualified
            .iter()
            .find(|entry| !entry.is_package)
            .unwrap();
        assert_eq!(repo.key, "repo:home:alice/openSUSE_Leap_15.6");
        assert_eq!(
            repo.reason,
            "path target gone (path openSUSE:Leap:15.6/standard)"
        );
    }

    #[test]
    fn stale_reason_sorts_repositories_and_codes() {
        // The sweep order is not stable: the same evidence in a
        // different order must produce the same reason, or the
        // entry would re-qualify on unchanged evidence.
        let stale = QualifiedStale {
            project: "home:alice".to_string(),
            package: "broken".to_string(),
            in_factory: false,
            failures: vec![
                RepoFailure {
                    repository: "openSUSE_Tumbleweed".to_string(),
                    codes: vec!["failed".to_string()],
                    last_success_unix: None,
                },
                RepoFailure {
                    repository: "openSUSE_Slowroll".to_string(),
                    codes: vec!["unresolvable".to_string(), "failed".to_string()],
                    last_success_unix: None,
                },
            ],
        };
        assert_eq!(
            stale_reason(&stale),
            "long-broken in openSUSE_Slowroll (failed, unresolvable), openSUSE_Tumbleweed (failed) (no successful build in 90 days), never integrated"
        );
    }

    #[test]
    fn partition_marks_grace_due_as_due() {
        let plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let pkg_reason = stale_reason(&plan.stale_packages.qualified[0]);
        let repo_reason = obsolete_notify_reason(&plan.obsolete_repositories[0]);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "pkg:home:alice/broken".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS,
                notified_reason: pkg_reason,
                held_never_enforce: false,
            },
        );
        first_seen.insert(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: repo_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        // Exactly at the boundary is due (>=).
        assert_eq!(partition.due_packages.len(), 1);
        assert_eq!(partition.due_packages[0].package, "broken");
        assert_eq!(partition.due_repositories.len(), 1);
        assert_eq!(
            partition.due_repositories[0].repository,
            "openSUSE_Leap_15.6"
        );
        assert!(partition.newly_qualified.is_empty());
        assert!(partition.stale_keys.is_empty());
    }

    #[test]
    fn partition_duplicate_key_with_changed_evidence_is_not_due() {
        // The same key twice in one plan, once on the notified
        // evidence (grace elapsed) and once on changed evidence:
        // the changed evidence re-qualifies, so the key must not
        // also stand due on the old telling.
        let mut plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let reason = stale_reason(&plan.stale_packages.qualified[0]);
        let mut changed = plan.stale_packages.qualified[0].clone();
        changed.failures[0].codes = vec!["unresolvable".to_string()];
        plan.stale_packages.qualified.push(changed);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "pkg:home:alice/broken".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert!(
            partition.due_packages.is_empty(),
            "key due and newly qualified at once: {:?}",
            partition.due_packages
        );
        assert_eq!(
            partition
                .newly_qualified
                .iter()
                .filter(|e| e.key == "pkg:home:alice/broken")
                .count(),
            1
        );
    }

    #[test]
    fn partition_holds_grace_pending_silently() {
        let plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let pkg_reason = stale_reason(&plan.stale_packages.qualified[0]);
        let repo_reason = obsolete_notify_reason(&plan.obsolete_repositories[0]);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "pkg:home:alice/broken".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS + 1,
                notified_reason: pkg_reason,
                held_never_enforce: false,
            },
        );
        first_seen.insert(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HygieneFirstSeen {
                first_seen: now - 60,
                notified_reason: repo_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        // Seen but inside the grace period: notified, waiting —
        // in neither list.
        assert!(partition.due_packages.is_empty());
        assert!(partition.due_repositories.is_empty());
        assert!(partition.newly_qualified.is_empty());
        assert!(partition.stale_keys.is_empty());
    }

    #[test]
    fn partition_drops_keys_that_stopped_qualifying() {
        let plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let pkg_reason = stale_reason(&plan.stale_packages.qualified[0]);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "pkg:home:alice/gone".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS,
                notified_reason: String::new(),
                held_never_enforce: false,
            },
        );
        first_seen.insert(
            "pkg:home:alice/broken".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS + 1,
                notified_reason: pkg_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert_eq!(
            partition.stale_keys,
            vec!["pkg:home:alice/gone".to_string()]
        );
        // The still-qualifying entry inside grace is not stale.
        assert!(partition.due_packages.is_empty());
        // The repository was never seen, so it is newly qualified.
        assert_eq!(partition.newly_qualified.len(), 1);
        assert!(!partition.newly_qualified[0].is_package);
    }

    #[test]
    fn partition_tolerates_clock_skew() {
        let plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let mut first_seen = BTreeMap::new();
        // First seen in the future (clock moved back): not due,
        // not newly qualified — the grace period simply has not
        // run yet.
        let pkg_reason = stale_reason(&plan.stale_packages.qualified[0]);
        first_seen.insert(
            "pkg:home:alice/broken".to_string(),
            HygieneFirstSeen {
                first_seen: now + 1000,
                notified_reason: pkg_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert!(partition.due_packages.is_empty());
        // The future-seen package is not re-notified; the
        // never-seen repository is.
        assert_eq!(partition.newly_qualified.len(), 1);
        assert!(!partition.newly_qualified[0].is_package);
        assert!(partition.stale_keys.is_empty());
    }

    fn plan_with_two_paths_same_repo() -> CleanupReport {
        let report = HygieneReport::new(
            1000,
            vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Leap_15.6".to_string(),
                        path_project: "openSUSE:Leap:15.6".to_string(),
                        path_repository: "standard".to_string(),
                        reason: "target repository does not exist in target project".to_string(),
                        total_paths: 2,
                    },
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Leap_15.6".to_string(),
                        path_project: "openSUSE:Leap:15.5".to_string(),
                        path_repository: "standard".to_string(),
                        reason: "target repository does not exist in target project".to_string(),
                        total_paths: 2,
                    },
                ],
                long_broken_packages: vec![],
                broken_packages: Vec::new(),
                dating_truncated: 0,
                partial_dating_truncated: 0,
                not_sustained_dating_truncated: 0,
            }],
        );
        plan_cleanup(&report, &[])
    }

    #[test]
    fn partition_dedupes_same_repo_findings_by_key() {
        // One repository with paths to two missing targets shares
        // one first-seen key: it is listed once, not once per path
        // — a second notification for the same key would
        // dedup-drop, and a second removal would re-remove the
        // same repository.
        let plan = plan_with_two_paths_same_repo();
        let partition = partition_qualified(&plan, &BTreeMap::new(), 1_700_000_000);
        assert_eq!(partition.newly_qualified.len(), 1);
        assert_eq!(
            partition.newly_qualified[0].key,
            "repo:home:alice/openSUSE_Leap_15.6"
        );
        // And once due, it is enforced once.
        let now = 1_700_000_000;
        let repo_reason = obsolete_notify_reason(&plan.obsolete_repositories[0]);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: repo_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert_eq!(partition.due_repositories.len(), 1);
        assert!(partition.newly_qualified.is_empty());
    }

    #[test]
    fn partition_never_enforces_ambiguous_target_project() {
        // A 404 on the target project is ambiguous (gone vs
        // hidden): the entry is notified once and held forever —
        // it never becomes due, so a visibility or permission
        // regression can never delete a live repository.
        let report = HygieneReport::new(
            1000,
            vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![ObsoleteRepository {
                    project: "home:alice".to_string(),
                    repository: "openSUSE_Leap_15.6".to_string(),
                    path_project: "openSUSE:Leap:15.6".to_string(),
                    path_repository: "standard".to_string(),
                    reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                    total_paths: 1,
                }],
                long_broken_packages: vec![],
                broken_packages: Vec::new(),
                dating_truncated: 0,
                partial_dating_truncated: 0,
                not_sustained_dating_truncated: 0,
            }],
        );
        let plan = plan_cleanup(&report, &[]);
        let now = 1_700_000_000;
        let repo_reason = obsolete_notify_reason(&plan.obsolete_repositories[0]);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: repo_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert!(partition.due_repositories.is_empty());
        assert!(partition.newly_qualified.is_empty());
        assert!(partition.stale_keys.is_empty());
        // And it is still notified the first time it qualifies,
        // carrying the held state its first-seen record and
        // the published finding read.
        let partition = partition_qualified(&plan, &BTreeMap::new(), now);
        assert_eq!(partition.newly_qualified.len(), 1);
        assert!(partition.newly_qualified[0].held_never_enforce);
    }

    fn two_path_repo_report() -> HygieneReport {
        HygieneReport::new(
            1000,
            vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Leap_15.6".to_string(),
                        path_project: "openSUSE:Leap:15.6".to_string(),
                        path_repository: "standard".to_string(),
                        reason: "target repository does not exist in target project".to_string(),
                        total_paths: 2,
                    },
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Leap_15.6".to_string(),
                        path_project: "openSUSE:Leap:15.5".to_string(),
                        path_repository: "standard".to_string(),
                        reason: AMBIGUOUS_TARGET_PROJECT_REASON.to_string(),
                        total_paths: 2,
                    },
                ],
                long_broken_packages: vec![],
                broken_packages: Vec::new(),
                dating_truncated: 0,
                partial_dating_truncated: 0,
                not_sustained_dating_truncated: 0,
            }],
        )
    }

    #[test]
    fn validate_skips_partially_obsolete_repository() {
        // One dead path and one live path: the repository still
        // has live build config, so it never qualifies — the
        // removal would drop the live path with the dead one.
        let mut report = two_path_repo_report();
        report.projects[0].obsolete_repositories.truncate(1);
        let plan = plan_cleanup(&report, &[]);
        assert!(plan.obsolete_repositories.is_empty());
        assert_eq!(plan.stale_packages.skipped_obsolete.len(), 1);
        assert!(
            plan.stale_packages.skipped_obsolete[0]
                .reason
                .contains("not all repository paths are obsolete")
        );
        assert!(
            plan.stale_packages.skipped_obsolete[0]
                .reason
                .contains("1 of 2")
        );
    }

    #[test]
    fn validate_qualifies_fully_obsolete_repository_with_combined_reason() {
        // Both paths dead, one ambiguous: one qualified entry
        // naming both paths, flagged ambiguous so it never
        // becomes due.
        let report = two_path_repo_report();
        let plan = plan_cleanup(&report, &[]);
        assert_eq!(plan.obsolete_repositories.len(), 1);
        let qualified = &plan.obsolete_repositories[0];
        assert_eq!(qualified.repository, "openSUSE_Leap_15.6");
        assert!(qualified.has_ambiguous_path);
        assert!(
            qualified
                .reason
                .contains("path openSUSE:Leap:15.5/standard")
        );
        assert!(
            qualified
                .reason
                .contains("path openSUSE:Leap:15.6/standard")
        );
        assert!(qualified.reason.contains(AMBIGUOUS_TARGET_PROJECT_REASON));
    }

    #[test]
    fn partition_requalifies_package_on_changed_evidence() {
        // The evidence changed since the entry was notified (a
        // code flip): the old grace does not carry over — the
        // entry is newly qualified with a fresh notice and grace
        // period, not due.
        let plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "pkg:home:alice/broken".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: "long-broken in openSUSE_Tumbleweed (unresolvable) (no successful build in 90 days), never integrated"
                    .to_string(),
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert!(partition.due_packages.is_empty());
        assert_eq!(partition.newly_qualified.len(), 2);
        assert!(
            partition
                .newly_qualified
                .iter()
                .any(|entry| entry.is_package)
        );
    }

    #[test]
    fn partition_requalifies_repository_on_reason_flip() {
        // The repository was notified with the ambiguous reason
        // and is now swept definitive: the old grace does not
        // carry over — newly qualified, not due.
        let plan = plan_with_broken_and_obsolete();
        let now = 1_700_000_000;
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: format!(
                    "{} (path openSUSE:Leap:15.6/standard)",
                    AMBIGUOUS_TARGET_PROJECT_REASON
                ),
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert!(partition.due_repositories.is_empty());
        assert!(
            partition
                .newly_qualified
                .iter()
                .any(|entry| !entry.is_package)
        );
    }

    #[test]
    fn partition_mixed_ambiguous_paths_never_due() {
        // Every path dead but one ambiguous: notified once, held
        // forever — the ambiguous path's target may only be
        // hidden, so the repository is never enforced.
        let report = two_path_repo_report();
        let plan = plan_cleanup(&report, &[]);
        let now = 1_700_000_000;
        let repo_reason = obsolete_notify_reason(&plan.obsolete_repositories[0]);
        let mut first_seen = BTreeMap::new();
        first_seen.insert(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            HygieneFirstSeen {
                first_seen: now - CLEANUP_GRACE_SECS - 1,
                notified_reason: repo_reason,
                held_never_enforce: false,
            },
        );
        let partition = partition_qualified(&plan, &first_seen, now);
        assert!(partition.due_repositories.is_empty());
        assert!(partition.newly_qualified.is_empty());
        assert!(partition.stale_keys.is_empty());
    }

    #[test]
    fn refused_forms_cannot_build_a_cleanup_client() {
        // Live enforcement presents the client's credential
        // (the delete's open-request search, the repository
        // removal), so a refused form must never reach it:
        // construction of the SSH-only client refuses Basic,
        // Bearer, and a blank-username Signature before any
        // call, presenting nothing and echoing no secret. The
        // live path re-checks the policy as defense in depth
        // and records a refusal per due entry; dry-run listing
        // presents nothing and stands.
        let _ = crate::error::take_auth_rejection();
        for credentials in [
            geectl::auth::Credentials::Basic {
                username: "alice".to_string(),
                password: "probe-secret".into(),
            },
            geectl::auth::Credentials::Bearer {
                token: "probe-secret".into(),
            },
            geectl::auth::Credentials::Signature {
                username: "  ".to_string(),
                key: geectl::auth::SignatureKey::File("id_ed25519".into()),
            },
        ] {
            let http = crate::http::FakeHttpClient::new();
            let err = match SshObsClient::with_base_and_credentials(
                &http,
                "https://api.opensuse.org",
                credentials,
            ) {
                Ok(_) => panic!("refused form built a client"),
                Err(err) => err,
            };
            assert!(err.to_string().contains("SSH"), "{err}");
            assert!(!err.to_string().contains("probe-secret"), "{err}");
            assert!(http.gets().is_empty(), "presented: {:?}", http.gets());
            assert!(http.authed_gets().is_empty());
            assert!(http.bearer_gets().is_empty());
            assert!(http.deletes().is_empty());
        }
        let _ = crate::error::take_auth_rejection();
    }
}
