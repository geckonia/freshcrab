//! Bounded waits (from `obs-wait.py` and `build-wait.sh`):
//! judge a devel-package build into a verdict with a next-check
//! time, so the dispatcher waits
//! instead of blocking, and never files on a failed build.
//!
//! The verdicts mirror obs-wait's exit codes. The judge reads
//! the geectl build-results matrix for the package, filtered to
//! the gate scope (`crate::scope`): a cell outside the scope never
//! blocks. A package with no in-scope cells reads NoAnswer —
//! nothing builds it there, so there is nothing to wait on.
//! QUEUED-STUCK needs time evidence the matrix does not carry
//! (no commit or job timestamps), so it escalates from a previous
//! Pending wait: a build still only-scheduled after 30 minutes of
//! waiting reads QUEUED-STUCK and rechecks in an hour, never
//! sooner. BLOCKED-UPSTREAM reads blocked-only cells with the rest
//! green; the matrix carries no link-origin data, so the verdict
//! means "blocked with everything else green", not a proven
//! origin block — the distinction only changes the recheck delay.

use crate::notify::strip_newlines;
use crate::scope::{Scope, is_off, repository_carries_no_evidence};
use geectl::obs::{BuildResult, BuildResults};
use serde::{Deserialize, Serialize};

/// How long a build that only finished scheduling has been
/// waiting before it reads QUEUED-STUCK.
pub const QUEUED_STUCK_SECS: u64 = 1800;

/// The recheck delay for a build still in flight.
pub const PENDING_DELAY_SECS: u64 = 600;

/// The recheck delay for a settled failure, a stuck queue, or a
/// blocked upstream: an hour, never the poll interval.
pub const SETTLED_DELAY_SECS: u64 = 3600;

/// The build verdicts, mirroring obs-wait's exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BuildWaitVerdict {
    Green,
    Pending,
    Failed,
    NoAnswer,
    QueuedStuck,
    BlockedUpstream,
}

impl BuildWaitVerdict {
    /// The verdict as the operator reads it in the log and the
    /// waiting outcome's reason.
    pub fn as_str(&self) -> &'static str {
        match self {
            BuildWaitVerdict::Green => "green",
            BuildWaitVerdict::Pending => "pending",
            BuildWaitVerdict::Failed => "failed",
            BuildWaitVerdict::NoAnswer => "no-answer",
            BuildWaitVerdict::QueuedStuck => "queued-stuck",
            BuildWaitVerdict::BlockedUpstream => "blocked-upstream",
        }
    }
}

/// One entry's wait state, persisted on the queue entry: the last
/// verdict, when to check again, and why. `recorded_at` is the
/// epoch second the verdict was recorded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitState {
    pub verdict: BuildWaitVerdict,
    pub next_check_at: u64,
    pub reason: String,
    pub recorded_at: u64,
}

/// The recheck delay for a verdict: 0 means no wait (green, or
/// nothing to wait on).
pub fn next_check_delay(verdict: BuildWaitVerdict) -> u64 {
    match verdict {
        BuildWaitVerdict::Green | BuildWaitVerdict::NoAnswer => 0,
        BuildWaitVerdict::Pending => PENDING_DELAY_SECS,
        BuildWaitVerdict::Failed
        | BuildWaitVerdict::QueuedStuck
        | BuildWaitVerdict::BlockedUpstream => SETTLED_DELAY_SECS,
    }
}

/// Judge the build-results matrix for `package`. `previous` is
/// the entry's recorded wait state, if any:
/// a build still only-scheduled after 30 minutes of waiting
/// escalates Pending to QueuedStuck, and a still-scheduled
/// QueuedStuck stays QueuedStuck (it already waited 30 minutes
/// to get there). Returns the verdict and the reason for the log
/// and the waiting outcome.
pub fn judge_build(
    results: &BuildResults,
    package: &str,
    previous: Option<&WaitState>,
    now: u64,
) -> (BuildWaitVerdict, String) {
    // The package name rides into every reason below, and the
    // codes ride into the fall-through: strip both at the source,
    // so no reason the judge returns carries a raw forge field.
    // The strip is display-only: matching keeps the original
    // name, so a control-char difference never miscounts cells
    // as NoAnswer.
    let display_package = strip_newlines(package);
    let scope = Scope::default();
    // The package's statuses in scope cells only: a disabled
    // repo/arch is off, an excluded/disabled package status
    // carries no build, and a broken or excluded repository
    // cell is OBS-side state (e.g. unresolvable preinstalls in
    // the repository itself), not this package's build: it
    // carries no evidence either way and never blocks filing.
    let mut cells: Vec<(&BuildResult, &str, Option<&String>)> = Vec::new();
    for cell in &results.results {
        if !scope.judged(&cell.project, &cell.repository, &cell.arch) {
            continue;
        }
        if is_off(&cell.code) || repository_carries_no_evidence(&cell.code) {
            continue;
        }
        for status in &cell.statuses {
            if status.package != package {
                continue;
            }
            // A `locked` package code carries no build, like
            // `excluded` / `disabled` (`build_code_kind` reads it
            // as no evidence either way): a locked-only matrix has
            // no cells to judge and reads NoAnswer, never Pending.
            if matches!(status.code.as_str(), "excluded" | "disabled" | "locked") {
                continue;
            }
            cells.push((cell, status.code.as_str(), status.details.as_ref()));
        }
    }
    if cells.is_empty() {
        return (
            BuildWaitVerdict::NoAnswer,
            format!("no build cells for {display_package} in scope"),
        );
    }
    // A failed package code settles the verdict: the dispatcher
    // never files on a failed build.
    for (_, code, detail) in &cells {
        if matches!(*code, "failed" | "unresolvable" | "broken") {
            // The detail is forge text (a build-log excerpt):
            // strip it before it persists in the wait reason.
            let why = detail
                .map(|detail| format!(": {}", strip_newlines(detail)))
                .unwrap_or_default();
            return (
                BuildWaitVerdict::Failed,
                format!("build {} for {display_package}{why}", strip_newlines(code)),
            );
        }
    }
    // Green needs every package code succeeded and no dirty cell:
    // a dirty cell still carries the previous build's statuses, so
    // the build has not settled. Broken/excluded repository cells
    // were filtered out above: OBS-side repository state is not
    // this package's build evidence, mirroring `classify_build`.
    if cells.iter().all(|(_, code, _)| *code == "succeeded")
        && cells.iter().all(|(cell, _, _)| !cell.dirty)
    {
        return (
            BuildWaitVerdict::Green,
            format!("build green for {display_package}"),
        );
    }
    // Still in flight: classify the waiting cells (a succeeded
    // code in a dirty cell still waits — the cell has not settled).
    let waiting: Vec<(&BuildResult, &str)> = cells
        .iter()
        .filter(|(cell, code, _)| *code != "succeeded" || cell.dirty)
        .map(|(cell, code, _)| (*cell, *code))
        .collect();
    if !waiting.is_empty() && waiting.iter().all(|(_, code)| *code == "scheduled") {
        if let Some(previous) = previous {
            // QUEUED-STUCK is sticky: a build still only-scheduled
            // stays stuck — it already waited 30 minutes to get
            // here, so re-judging it Pending would flap the recheck
            // between an hour and ten minutes.
            if previous.verdict == BuildWaitVerdict::QueuedStuck {
                return (
                    BuildWaitVerdict::QueuedStuck,
                    format!("only scheduled cells left for {display_package} for 30+ minutes"),
                );
            }
            if previous.verdict == BuildWaitVerdict::Pending
                && now.saturating_sub(previous.recorded_at) >= QUEUED_STUCK_SECS
            {
                return (
                    BuildWaitVerdict::QueuedStuck,
                    format!("only scheduled cells left for {display_package} for 30+ minutes"),
                );
            }
        }
    }
    if !waiting.is_empty() && waiting.iter().all(|(_, code)| *code == "blocked") {
        return (
            BuildWaitVerdict::BlockedUpstream,
            format!("only blocked cells left for {display_package}"),
        );
    }
    let codes: Vec<String> = waiting
        .iter()
        .map(|(_, code)| strip_newlines(code))
        .collect();
    if codes.iter().all(|code| code.as_str() == "succeeded") {
        // Every waiting cell already reports `succeeded`: the build
        // is not in flight, it has not settled — dirty cells still
        // carry the previous build's statuses. Say so: "build in
        // flight: succeeded" reads contradictory.
        return (
            BuildWaitVerdict::Pending,
            format!("build not settled for {display_package}: succeeded codes in dirty cells"),
        );
    }
    (
        BuildWaitVerdict::Pending,
        format!(
            "build in flight for {display_package}: {}",
            codes.join(", ")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::obs::PackageBuildStatus;

    fn cell(
        project: &str,
        repo: &str,
        arch: &str,
        code: &str,
        dirty: bool,
        statuses: Vec<PackageBuildStatus>,
    ) -> BuildResult {
        BuildResult {
            project: project.to_string(),
            repository: repo.to_string(),
            arch: arch.to_string(),
            code: code.to_string(),
            state: code.to_string(),
            dirty,
            details: None,
            statuses,
        }
    }

    fn status(package: &str, code: &str) -> PackageBuildStatus {
        PackageBuildStatus {
            package: package.to_string(),
            code: code.to_string(),
            details: None,
        }
    }

    fn results(cells: Vec<BuildResult>) -> BuildResults {
        BuildResults {
            state: None,
            results: cells,
        }
    }

    #[test]
    fn green_when_all_succeeded_and_settled() {
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn failed_when_any_package_code_failed() {
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "failed")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(reason.contains("failed"));
    }

    #[test]
    fn judge_reason_strips_package_codes_and_detail() {
        // A package name carrying a newline reads stripped in the
        // NoAnswer reason, never as two lines.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("other", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo\nbar", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::NoAnswer);
        assert_eq!(reason, "no build cells for foobar in scope");
        // A failed code's detail is forge text (a build-log
        // excerpt): its newlines are stripped from the reason.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![PackageBuildStatus {
                package: "foo".to_string(),
                code: "failed".to_string(),
                details: Some("first line\nforged second line".to_string()),
            }],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Failed);
        assert!(!reason.contains('\n'));
        assert!(reason.contains("first lineforged second line"));
        // A code in the fall-through join is stripped too.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "building\nforged")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Pending);
        assert!(!reason.contains('\n'));
        assert!(reason.contains("buildingforged"));
    }

    #[test]
    fn judge_matches_the_original_package_name_not_the_stripped_one() {
        // A control char in the package name must not miscount
        // cells as NoAnswer: matching keeps the original name,
        // and only the reason strings strip it.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo\nbar", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo\nbar", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Green);
        assert_eq!(reason, "build green for foobar");
        // The counterfactual: the old strip-before-match read the
        // same matrix as NoAnswer — the dispatcher proceeded past
        // a build it had not judged.
    }

    #[test]
    fn dirty_succeeded_cells_read_not_settled_not_in_flight() {
        // A succeeded code in a dirty cell still waits, but the
        // build is not in flight: the fall-through must not report
        // "build in flight: succeeded".
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            true,
            vec![status("foo", "succeeded")],
        )]);
        let (verdict, reason) = judge_build(&matrix, "foo", None, 1000);
        assert_eq!(verdict, BuildWaitVerdict::Pending);
        assert_eq!(
            reason,
            "build not settled for foo: succeeded codes in dirty cells"
        );
    }

    #[test]
    fn no_answer_when_no_cells_for_the_package() {
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("other", "succeeded")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
    }

    #[test]
    fn pending_while_building_then_stuck_after_thirty_minutes() {
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "scheduled",
                false,
                vec![status("foo", "scheduled")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Pending
        );
        let previous = WaitState {
            verdict: BuildWaitVerdict::Pending,
            next_check_at: 1600,
            reason: "build in flight".to_string(),
            recorded_at: 1000,
        };
        assert_eq!(
            judge_build(&matrix, "foo", Some(&previous), 1000 + QUEUED_STUCK_SECS).0,
            BuildWaitVerdict::QueuedStuck
        );
        // Inside the 30-minute window it stays Pending.
        assert_eq!(
            judge_build(
                &matrix,
                "foo",
                Some(&previous),
                1000 + QUEUED_STUCK_SECS - 1
            )
            .0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn queued_stuck_stays_stuck_while_still_scheduled() {
        // The recheck after an hour must not flap back to Pending:
        // a still-scheduled QueuedStuck stays QueuedStuck, so the
        // hourly recheck holds.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "scheduled",
            false,
            vec![status("foo", "scheduled")],
        )]);
        let previous = WaitState {
            verdict: BuildWaitVerdict::QueuedStuck,
            next_check_at: 4600,
            reason: "only scheduled cells left for foo for 30+ minutes".to_string(),
            recorded_at: 1000,
        };
        assert_eq!(
            judge_build(&matrix, "foo", Some(&previous), 4600).0,
            BuildWaitVerdict::QueuedStuck
        );
        // But stickiness is only while still only-scheduled: once
        // a cell is building, it reads Pending again.
        let building = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "building",
            false,
            vec![status("foo", "building")],
        )]);
        assert_eq!(
            judge_build(&building, "foo", Some(&previous), 4600).0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn blocked_only_reads_blocked_upstream() {
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "blocked",
                false,
                vec![status("foo", "blocked")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::BlockedUpstream
        );
    }

    #[test]
    fn locked_only_reads_no_answer() {
        // A `locked` package code carries no build: a locked-only
        // matrix has no cells to judge, so it reads NoAnswer —
        // never a ten-minute Pending for a package that is not
        // building anywhere.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "locked")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
        // And a locked cell beside a green one earns no verdict
        // either way: the build still reads green.
        let mixed = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "locked")],
            ),
        ]);
        assert_eq!(
            judge_build(&mixed, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn broken_and_excluded_cells_never_block() {
        // A broken or excluded repository cell is OBS-side state
        // (e.g. unresolvable preinstalls in the repository), not
        // this package's build: it carries no evidence either way
        // and never blocks filing — whatever package code it
        // reports, succeeded, failed, or scheduled. The healthy
        // cells judge the build alone.
        for cell_code in ["broken", "excluded"] {
            for package_code in ["succeeded", "failed", "scheduled", "blocked"] {
                let matrix = results(vec![
                    cell(
                        "devel:foo",
                        "openSUSE_Factory",
                        "x86_64",
                        "published",
                        false,
                        vec![status("foo", "succeeded")],
                    ),
                    cell(
                        "devel:foo",
                        "openSUSE_Factory_ARM",
                        "aarch64",
                        cell_code,
                        true,
                        vec![status("foo", package_code)],
                    ),
                ]);
                assert_eq!(
                    judge_build(&matrix, "foo", None, 1000).0,
                    BuildWaitVerdict::Green,
                    "{cell_code} cell with {package_code} package must not block"
                );
            }
        }
        // A matrix of only broken/excluded cells has no cells to
        // judge: NoAnswer, never Pending or Failed.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "broken",
            false,
            vec![status("foo", "failed")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::NoAnswer
        );
        // A broken package code in a healthy repository is the
        // package's own failure and still settles Failed.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "broken")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Failed
        );
    }

    #[test]
    fn package_blocked_in_published_repo_reads_blocked_upstream() {
        // The scheduled/blocked checks read the package codes,
        // not the repository codes: a package blocked in a
        // published repository is BlockedUpstream (one-hour
        // recheck), not a ten-minute Pending.
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "aarch64",
                "published",
                false,
                vec![status("foo", "blocked")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::BlockedUpstream
        );
    }

    #[test]
    fn package_scheduled_in_published_repo_escalates_to_queued_stuck() {
        // Same cell-vs-package shape for the scheduled leg: a
        // package scheduled in a published repository escalates
        // to QueuedStuck after 30 minutes of waiting, and the
        // stickiness engages — the repository code never said
        // scheduled, only the package did.
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            false,
            vec![status("foo", "scheduled")],
        )]);
        let previous = WaitState {
            verdict: BuildWaitVerdict::Pending,
            next_check_at: 1600,
            reason: "build in flight".to_string(),
            recorded_at: 1000,
        };
        assert_eq!(
            judge_build(&matrix, "foo", Some(&previous), 1000 + QUEUED_STUCK_SECS).0,
            BuildWaitVerdict::QueuedStuck
        );
        // Inside the window it stays Pending.
        assert_eq!(
            judge_build(
                &matrix,
                "foo",
                Some(&previous),
                1000 + QUEUED_STUCK_SECS - 1
            )
            .0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn out_of_scope_cells_never_block() {
        // A failed i586 cell is outside the default scope (x86_64
        // and aarch64 only), so the build reads green.
        let matrix = results(vec![
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "x86_64",
                "published",
                false,
                vec![status("foo", "succeeded")],
            ),
            cell(
                "devel:foo",
                "openSUSE_Factory",
                "i586",
                "published",
                false,
                vec![status("foo", "failed")],
            ),
        ]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Green
        );
    }

    #[test]
    fn dirty_cell_is_not_settled() {
        let matrix = results(vec![cell(
            "devel:foo",
            "openSUSE_Factory",
            "x86_64",
            "published",
            true,
            vec![status("foo", "succeeded")],
        )]);
        assert_eq!(
            judge_build(&matrix, "foo", None, 1000).0,
            BuildWaitVerdict::Pending
        );
    }

    #[test]
    fn delays_are_bounded() {
        assert_eq!(next_check_delay(BuildWaitVerdict::Green), 0);
        assert_eq!(next_check_delay(BuildWaitVerdict::NoAnswer), 0);
        assert_eq!(next_check_delay(BuildWaitVerdict::Pending), 600);
        assert_eq!(next_check_delay(BuildWaitVerdict::Failed), 3600);
        assert_eq!(next_check_delay(BuildWaitVerdict::QueuedStuck), 3600);
        assert_eq!(next_check_delay(BuildWaitVerdict::BlockedUpstream), 3600);
    }
}
