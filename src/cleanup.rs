//! Cleanup: the trigger, validation and report layer around the
//! hygiene sweeps.
//!
//! The planner invokes cleanups; the daemon cleans itself up, and
//! the guard is solid validation of what is stale. This module is
//! that layer: it decides when a cleanup runs, validates the stale
//! candidates, and reports what the store is using. It does not
//! sweep and it does not remove anything itself: the actual sweep
//! work is the existing hygiene sweeps (`src/hygiene.rs`, issue
//! #22), invoked through [`run_sweeps`], and any removal goes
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
//! Staleness validation reuses the #22 rules: a package is stale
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
use crate::hygiene::{run_hygiene, HygieneReport, ObsoleteRepository};
use geectl::error::GeectlError;
use geectl::obs::ObsClient;
use std::collections::HashMap;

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

/// One obsolete repository that passed validation: the sweep
/// recorded a reason for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QualifiedObsolete {
    /// The swept project.
    pub project: String,
    /// The repository in the swept project carrying the obsolete path.
    pub repository: String,
    /// The path's target project.
    pub path_project: String,
    /// The path's target repository.
    pub path_repository: String,
    /// Why the path is obsolete.
    pub reason: String,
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
/// never cleaned.
pub fn validate_obsolete_repositories(
    report: &HygieneReport,
) -> (Vec<QualifiedObsolete>, Vec<ObsoleteRepository>) {
    let mut qualified = Vec::new();
    let mut skipped = Vec::new();
    for project in &report.projects {
        for repository in &project.obsolete_repositories {
            if repository.reason.trim().is_empty() {
                skipped.push(repository.clone());
            } else {
                qualified.push(QualifiedObsolete {
                    project: project.project.clone(),
                    repository: repository.repository.clone(),
                    path_project: repository.path_project.clone(),
                    path_repository: repository.path_repository.clone(),
                    reason: repository.reason.clone(),
                });
            }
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
    stale_packages.skipped_obsolete = skipped_obsolete
        .into_iter()
        .map(|repository| SkippedObsolete {
            project: repository.project.clone(),
            repository: repository.repository.clone(),
            path_project: repository.path_project.clone(),
            path_repository: repository.path_repository.clone(),
            reason: "no reason recorded for this obsolete repository".to_string(),
        })
        .collect();
    CleanupReport {
        generated_unix: report.generated_unix,
        stale_packages,
        obsolete_repositories,
        usage: Some(explore_usage(usage_items)),
    }
}

/// Run the hygiene sweeps for the planner: both sweeps for each
/// project, in the order given. This is the actual sweep work — the
/// sweeps are report-only reads over geectl, they take no `--live`
/// flag and make no mutations. A read failure fails loudly instead
/// of reporting a partial list.
pub fn run_sweeps(
    obs: &ObsClient,
    projects: &[String],
    now_unix: u64,
) -> Result<HygieneReport, GeectlError> {
    run_hygiene(obs, projects, now_unix)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config_text;
    use crate::hygiene::{HygieneReport, LongBrokenPackage, ProjectHygiene, RepoFailure};

    fn state(last_run: Option<u64>, now: u64, items: u64, bytes: u64) -> CleanupState {
        CleanupState {
            last_run_unix: last_run,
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
        let config = load_config_text("").unwrap();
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
        let report = HygieneReport {
            generated_unix: 1000,
            projects: vec![ProjectHygiene {
                project: "home:alice".to_string(),
                obsolete_repositories: vec![
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Tumbleweed".to_string(),
                        path_project: "openSUSE:Factory".to_string(),
                        path_repository: "snapshot".to_string(),
                        reason: "path target gone".to_string(),
                    },
                    ObsoleteRepository {
                        project: "home:alice".to_string(),
                        repository: "openSUSE_Leap_15.6".to_string(),
                        path_project: "openSUSE:Leap:15.6".to_string(),
                        path_repository: "standard".to_string(),
                        reason: String::new(),
                    },
                ],
                long_broken_packages: vec![],
            }],
        };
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
        let report = HygieneReport {
            generated_unix: 1000,
            projects: vec![ProjectHygiene {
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
            }],
        };
        let validation = validate_stale_packages(&report);
        assert_eq!(validation.qualified.len(), 1);
        assert_eq!(validation.qualified[0].package, "broken");
        assert_eq!(validation.skipped.len(), 1);
        assert_eq!(validation.skipped[0].package, "unproven");
        assert!(validation.skipped[0]
            .reason
            .contains("no settled failure evidence"));
    }
}
