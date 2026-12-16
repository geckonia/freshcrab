//! OBS build progress for the worker branch (#743).
//!
//! A worker builds the update in a branch project; the devel
//! build matrix the dispatch gate judges is not that build, so a
//! worker waiting for OBS reads exactly like a failed build on
//! the dashboard. This module records a separate display-only
//! observation of the branch build and publishes it through the
//! queue store, so the dashboard shows progress without a fresh
//! forge read per request.
//!
//! The observation is keyed by instance, run, branch project,
//! OBS package, revision and observation time. It is display
//! data only: it never feeds the dispatch gate, the wait judge
//! or `GateStamp` — the submission gate is unchanged, and a
//! final failed build never appears green because the display
//! buckets come from the package's own codes, never from the
//! cell state.
//!
//! Collection reuses existing observations first: the branch
//! project comes from the worker's heartbeat progress on the
//! lock, and the branch package is the devel package name the
//! gate already resolved. Only the matrix itself needs a new
//! read, and it is bounded and paced: one read per build per
//! cycle (entries sharing a build share the read), only for
//! entries with a live lock and a branch project, outside any
//! queue operation, with a backoff after a failed read. The
//! kill switch is honoured structurally: the daemon checks it
//! before the pipeline runs, so this step never runs while it
//! is set. A failed read preserves the last-known rows with an
//! explicit error and stale mark instead of clearing them. An
//! observation whose run was replaced before it could be
//! recorded is discarded, and an observation with no linkable
//! revision is shown as not current, never as the run's build.

use std::collections::BTreeMap;

use geectl::error::GeectlError;
use geectl::obs::BuildResults;
use serde::{Deserialize, Serialize};

use crate::queue::{Queue, QueueEntry};

/// The most rows one observation keeps: a package's matrix
/// across repositories and architectures is small (tens of
/// cells), so this cap is headroom, not a target — and the
/// omitted count says when it bit, so a cut is visible instead
/// of silent.
pub const MAX_BUILD_OBSERVATION_ROWS: usize = 200;
/// How long a failed read backs off before the entry is read
/// again: a persistently unreadable build is retried at most
/// four times an hour, never every cycle.
pub const BUILD_OBSERVATION_RETRY_SECS: u64 = 900;

/// One repository/architecture cell of the branch build, as the
/// dashboard shows it: the package's own build state in that
/// cell, bucketed (see [`build_state_bucket`]). No percent
/// completion is ever inferred: the row carries the state, the
/// counts carry the totals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildObservationRow {
    /// The repository the cell belongs to.
    pub repository: String,
    /// The architecture the cell belongs to.
    pub arch: String,
    /// The display bucket: `pending`, `running`, `succeeded`,
    /// `failed` or `unknown`.
    pub state: String,
}

/// The per-bucket totals of an observation's rows, in the one
/// order every surface renders them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BuildCounts {
    /// Cells whose build has not started yet.
    pub pending: usize,
    /// Cells whose build is in flight.
    pub running: usize,
    /// Cells whose build succeeded.
    pub succeeded: usize,
    /// Cells whose build failed.
    pub failed: usize,
    /// Cells with no build outcome: disabled, missing, or never
    /// scheduled — never success.
    pub unknown: usize,
}

/// The build observation for one worker run's branch: the
/// display record the issue names, stored on the queue entry so
/// it flows into the dashboard snapshot and the read API with
/// no forge read in a request handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildObservation {
    /// The run the observation belongs to (the spawn record's
    /// run id): an observation for another run never binds this
    /// entry.
    pub run_id: String,
    /// The OBS instance the branch lives on.
    pub instance: String,
    /// The branch project the worker builds in.
    pub project: String,
    /// The OBS package being built (the devel package name:
    /// the branch package, never the Factory name).
    pub package: String,
    /// The branch package's source revision (srcmd5) at
    /// observation time. None when the listing carries none:
    /// the observation is then shown as not linked to a run
    /// revision, never as the run's build.
    #[serde(default)]
    pub revision: Option<String>,
    /// When the matrix was read (epoch seconds).
    pub observed_at: u64,
    /// One row per repository/architecture cell, sorted by
    /// (repository, arch), capped at
    /// [`MAX_BUILD_OBSERVATION_ROWS`].
    pub rows: Vec<BuildObservationRow>,
    /// True when the observation is partial: a cell was dirty
    /// (its state may be stale), or the last read failed and
    /// these are the preserved last-known rows.
    #[serde(default)]
    pub incomplete: bool,
    /// The last read failure, when the rows are preserved
    /// last-known data (or when no rows were ever read). None
    /// on a clean observation.
    #[serde(default)]
    pub error: Option<String>,
    /// When the last read failed (epoch seconds). None when no
    /// read has failed.
    #[serde(default)]
    pub error_at: Option<u64>,
    /// Rows beyond the cap that were dropped.
    #[serde(default)]
    pub omitted: usize,
    /// The trusted OBS package link (`build.opensuse.org`), or
    /// None when the instance is not the default OBS: a
    /// non-default instance has no trusted web base, so no
    /// link is invented for it.
    #[serde(default)]
    pub package_url: Option<String>,
}

impl BuildObservation {
    /// The per-bucket totals of this observation's rows.
    pub fn counts(&self) -> BuildCounts {
        summarize_build_rows(&self.rows)
    }

    /// True when the observation is linked to a run revision:
    /// only then may the dashboard show it as the run's
    /// current build.
    pub fn revision_linked(&self) -> bool {
        self.revision.as_deref().is_some_and(|rev| !rev.is_empty())
    }
}

/// The per-bucket totals of a row list.
pub fn summarize_build_rows(rows: &[BuildObservationRow]) -> BuildCounts {
    let mut counts = BuildCounts::default();
    for row in rows {
        match row.state.as_str() {
            "pending" => counts.pending += 1,
            "running" => counts.running += 1,
            "succeeded" => counts.succeeded += 1,
            "failed" => counts.failed += 1,
            _ => counts.unknown += 1,
        }
    }
    counts
}

/// Bucket one OBS package code into the display buckets. The
/// mapping is fail-closed: only an explicit `succeeded` reads
/// succeeded, and only an explicit failure reads failed.
/// Disabled, excluded, locked and unrecognised codes read
/// `unknown` — missing evidence is unknown, never success — so
/// a disabled or missing target never appears green.
pub fn build_state_bucket(code: &str) -> &'static str {
    match code {
        "succeeded" => "succeeded",
        "failed" | "unresolvable" | "broken" => "failed",
        "building" | "dispatching" | "signing" | "finished" => "running",
        "scheduled" | "scheduling" | "blocked" => "pending",
        _ => "unknown",
    }
}

/// Build an observation from a build-results matrix: one row
/// per repository/architecture cell, carrying the package's own
/// state in that cell. A cell with no status for the package —
/// the package was never scheduled there — reads `unknown`,
/// never the cell's state: a published cell does not prove this
/// package succeeded. Multibuild flavors of the package
/// (`pkg:flavor`) fold into their cell's row at the worst
/// bucket, so success is claimed only when every flavor
/// succeeded. A dirty cell marks the observation incomplete:
/// its state may already be stale.
#[allow(clippy::too_many_arguments)]
pub fn observation_from_matrix(
    run_id: &str,
    instance: &str,
    project: &str,
    package: &str,
    revision: Option<String>,
    package_url: Option<String>,
    results: &BuildResults,
    observed_at: u64,
) -> BuildObservation {
    let mut rows: Vec<BuildObservationRow> = Vec::new();
    let mut incomplete = false;
    for cell in &results.results {
        if cell.dirty {
            incomplete = true;
        }
        let mut state: Option<&'static str> = None;
        for status in &cell.statuses {
            if status.package != package && !status.package.starts_with(&format!("{package}:")) {
                continue;
            }
            let bucket = build_state_bucket(&status.code);
            state = Some(match (state, bucket) {
                (None, bucket) => bucket,
                // Failed dominates: a failed flavor never hides
                // behind a green one.
                (Some("failed"), _) | (_, "failed") => "failed",
                // In flight dominates pending and unknown, but
                // never a failure.
                (Some("running"), _) | (_, "running") => "running",
                (Some("pending"), _) | (_, "pending") => "pending",
                // Unknown dominates success: success is claimed
                // only when every flavor succeeded.
                (Some("unknown"), _) | (_, "unknown") => "unknown",
                (Some("succeeded"), "succeeded") => "succeeded",
                // Unreachable today (`build_state_bucket` only
                // returns the five buckets above): an unrecognized
                // bucket is not a success, so the cell is unknown.
                (Some("succeeded"), _) => "unknown",
                // Unreachable: `state` only ever holds one of the
                // five buckets. Fail safe to unknown, never success.
                _ => "unknown",
            });
        }
        rows.push(BuildObservationRow {
            repository: cell.repository.clone(),
            arch: cell.arch.clone(),
            state: state.unwrap_or("unknown").to_string(),
        });
    }
    rows.sort_by(|a, b| {
        a.repository
            .cmp(&b.repository)
            .then_with(|| a.arch.cmp(&b.arch))
    });
    let omitted = rows.len().saturating_sub(MAX_BUILD_OBSERVATION_ROWS);
    rows.truncate(MAX_BUILD_OBSERVATION_ROWS);
    BuildObservation {
        run_id: run_id.to_string(),
        instance: instance.to_string(),
        project: project.to_string(),
        package: package.to_string(),
        revision,
        observed_at,
        rows,
        incomplete,
        error: None,
        error_at: None,
        omitted,
        package_url,
    }
}

/// The OBS reads the refresh step needs, behind one trait so
/// tests can substitute a fake client: the branch matrix, the
/// branch revision, and the devel package name. Every method
/// resolves the entry's instance client the way the gate does:
/// the instance's own client, never another instance's.
pub trait BuildObservationSource {
    /// The build-results matrix for the branch package.
    fn build_results(
        &self,
        instance: &str,
        project: &str,
        package: &str,
    ) -> Result<BuildResults, GeectlError>;
    /// The branch package's current source revision (srcmd5),
    /// or None when the listing carries none.
    fn branch_revision(
        &self,
        instance: &str,
        project: &str,
        package: &str,
    ) -> Result<Option<String>, GeectlError>;
    /// The devel package name for the entry's package, or None
    /// when it has no devel project — the branch package name.
    fn devel_package(&self, entry: &QueueEntry) -> Result<Option<String>, GeectlError>;
    /// The trusted OBS package link for the branch, or None
    /// when the instance is not the default OBS.
    fn package_url(&self, instance: &str, project: &str, package: &str) -> Option<String>;
}

/// One refresh step's outcome, for the cycle log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BuildObservationRefresh {
    /// Entries whose observation was refreshed from a new read.
    pub refreshed: usize,
    /// Entries whose read failed (last-known rows preserved).
    pub failed: usize,
    /// Entries skipped: no branch project, no run, no devel
    /// project, no instance client, or inside the retry
    /// backoff.
    pub skipped: usize,
    /// Reads saved by sharing one read across entries for the
    /// same build.
    pub deduplicated: usize,
}

/// One entry's observation target: the identity the refresh
/// step snapshots before any network I/O, so the reads run
/// with this list alone.
struct Target {
    package: String,
    instance: String,
    run_id: String,
    project: String,
}

/// Refresh the branch-build observations for the entries with a
/// live lock: one bounded, paced OBS read per build per cycle,
/// recorded on the entry. The reads happen with only the target
/// list in hand — no queue operation interleaves with network
/// I/O — and the record re-verifies the run before writing, so
/// a late observation for a replaced run is discarded instead
/// of recorded. A failed read preserves the last-known rows
/// with the error and a stale mark; a failed read inside the
/// retry window is skipped, not retried. The gate stamp is
/// never touched: this step is display-only.
pub fn refresh_build_observations(
    queue: &mut Queue,
    source: &dyn BuildObservationSource,
    now: u64,
) -> BuildObservationRefresh {
    // Snapshot the targets first: the reads below run with this
    // list alone, never with the queue borrowed for I/O.
    let mut targets: Vec<Target> = Vec::new();
    let mut skipped = 0usize;
    for entry in queue.entries() {
        let Some(lock) = entry.lock.as_ref() else {
            continue;
        };
        let Some(project) = lock.progress.branch_project.clone() else {
            // No branch project yet: the worker has not
            // resolved one, so there is no branch to observe.
            skipped += 1;
            continue;
        };
        let Some(run_id) = entry
            .spawn_record
            .as_ref()
            .map(|spawn| spawn.run_id.clone())
        else {
            // No spawn record: the run cannot be attributed,
            // so no observation may bind to it.
            skipped += 1;
            continue;
        };
        if let Some(observation) = &entry.build_observation {
            if observation
                .error_at
                .is_some_and(|at| now.saturating_sub(at) < BUILD_OBSERVATION_RETRY_SECS)
            {
                // Inside the retry backoff after a failed read.
                skipped += 1;
                continue;
            }
        }
        targets.push(Target {
            package: entry.package.clone(),
            instance: entry.instance.clone(),
            run_id,
            project,
        });
    }
    // One read per build: entries sharing (instance, project,
    // devel package) share the matrix and the revision. The
    // devel package resolves per entry first — the grouping key
    // needs it — and a failed lookup is a failed read for that
    // entry, not a skip: the operator sees it.
    let mut refreshed = 0usize;
    let mut failed = 0usize;
    let mut deduplicated = 0usize;
    let mut grouped: Vec<(Target, String)> = Vec::new();
    for target in targets {
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == target.package && entry.instance == target.instance)
            .expect("target came from the queue");
        match source.devel_package(entry) {
            Ok(Some(package)) => grouped.push((target, package)),
            Ok(None) => {
                skipped += 1;
            }
            Err(e) => {
                record_build_observation_failure(
                    queue,
                    &target,
                    &sanitize_observation_error(&e),
                    now,
                );
                failed += 1;
            }
        }
    }
    let mut groups: BTreeMap<(String, String, String), Vec<Target>> = BTreeMap::new();
    for (target, devel) in grouped {
        groups
            .entry((target.instance.clone(), target.project.clone(), devel))
            .or_default()
            .push(target);
    }
    for ((instance, project, package), group) in groups {
        if group.len() > 1 {
            deduplicated += group.len() - 1;
        }
        let matrix = match source.build_results(&instance, &project, &package) {
            Ok(matrix) => matrix,
            Err(e) => {
                let error = sanitize_observation_error(&e);
                for target in &group {
                    record_build_observation_failure(queue, target, &error, now);
                    failed += 1;
                }
                continue;
            }
        };
        let (revision, revision_error) = match source.branch_revision(&instance, &project, &package)
        {
            Ok(revision) => (revision, None),
            Err(e) => (None, Some(sanitize_observation_error(&e))),
        };
        let package_url = source.package_url(&instance, &project, &package);
        for target in &group {
            let mut observation = observation_from_matrix(
                &target.run_id,
                &instance,
                &project,
                &package,
                revision.clone(),
                package_url.clone(),
                &matrix,
                now,
            );
            if let Some(error) = &revision_error {
                // The matrix read, but the revision did not:
                // the rows are shown, marked incomplete, with
                // the revision unlinked — never as the run's
                // current build.
                observation.incomplete = true;
                observation.error = Some(error.clone());
                observation.error_at = Some(now);
            }
            if queue.record_build_observation(&target.package, &target.instance, observation) {
                refreshed += 1;
            }
            // A false return is a late observation for a
            // replaced run: discarded, counted nowhere.
        }
    }
    BuildObservationRefresh {
        refreshed,
        failed,
        skipped,
        deduplicated,
    }
}

/// Record a failed read for one target: preserve the
/// last-known rows with the error and a stale mark, or record
/// an error-only observation when no rows were ever read, so
/// the failure is visible instead of silent.
fn record_build_observation_failure(queue: &mut Queue, target: &Target, error: &str, now: u64) {
    queue.mark_build_observation_failed(
        &target.package,
        &target.instance,
        &target.run_id,
        &target.project,
        error.to_string(),
        now,
    );
}

/// The error text an observation may carry: one line, capped,
/// never a credential — a geectl error can name the login
/// through the URL it carries, so only the first line survives
/// and anything past the cap is cut.
fn sanitize_observation_error(error: &GeectlError) -> String {
    let text = error.to_string();
    let first = text
        .lines()
        .next()
        .unwrap_or("build observation read failed");
    let mut out: String = first.chars().take(200).collect();
    if first.chars().count() > 200 {
        out.push('…');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use geectl::obs::{BuildResult, PackageBuildStatus};
    use std::collections::BTreeSet;

    fn cell(repository: &str, arch: &str, statuses: Vec<(&str, &str)>) -> BuildResult {
        BuildResult {
            project: "home:alice:branches:foo".to_string(),
            repository: repository.to_string(),
            arch: arch.to_string(),
            code: "published".to_string(),
            state: "published".to_string(),
            dirty: false,
            details: None,
            statuses: statuses
                .into_iter()
                .map(|(package, code)| PackageBuildStatus {
                    package: package.to_string(),
                    code: code.to_string(),
                    details: None,
                })
                .collect(),
        }
    }

    fn matrix(cells: Vec<BuildResult>) -> BuildResults {
        BuildResults {
            state: None,
            results: cells,
        }
    }

    #[test]
    fn bucket_maps_failure_and_disabled_fail_closed() {
        assert_eq!(build_state_bucket("succeeded"), "succeeded");
        assert_eq!(build_state_bucket("failed"), "failed");
        assert_eq!(build_state_bucket("unresolvable"), "failed");
        assert_eq!(build_state_bucket("broken"), "failed");
        assert_eq!(build_state_bucket("building"), "running");
        assert_eq!(build_state_bucket("scheduling"), "pending");
        assert_eq!(build_state_bucket("blocked"), "pending");
        // Disabled, excluded, locked and unknown codes are
        // unknown — never success.
        assert_eq!(build_state_bucket("disabled"), "unknown");
        assert_eq!(build_state_bucket("excluded"), "unknown");
        assert_eq!(build_state_bucket("locked"), "unknown");
        assert_eq!(build_state_bucket("bogus-code"), "unknown");
        assert_eq!(build_state_bucket(""), "unknown");
    }

    #[test]
    fn counts_split_pending_running_succeeded_failed_unknown() {
        let rows = vec![
            BuildObservationRow {
                repository: "a".to_string(),
                arch: "x86_64".to_string(),
                state: "pending".to_string(),
            },
            BuildObservationRow {
                repository: "a".to_string(),
                arch: "aarch64".to_string(),
                state: "running".to_string(),
            },
            BuildObservationRow {
                repository: "b".to_string(),
                arch: "x86_64".to_string(),
                state: "succeeded".to_string(),
            },
            BuildObservationRow {
                repository: "b".to_string(),
                arch: "aarch64".to_string(),
                state: "failed".to_string(),
            },
            BuildObservationRow {
                repository: "c".to_string(),
                arch: "x86_64".to_string(),
                state: "unknown".to_string(),
            },
        ];
        assert_eq!(
            summarize_build_rows(&rows),
            BuildCounts {
                pending: 1,
                running: 1,
                succeeded: 1,
                failed: 1,
                unknown: 1,
            }
        );
    }

    #[test]
    fn observation_reads_the_package_not_the_cell() {
        // A published cell with no status for our package is
        // unknown: the cell state never proves this package.
        let results = matrix(vec![
            cell("openSUSE_Factory", "x86_64", vec![("other", "succeeded")]),
            cell(
                "openSUSE_Factory",
                "aarch64",
                vec![("foo", "failed"), ("other", "succeeded")],
            ),
        ]);
        let observation = observation_from_matrix(
            "run-1",
            "default",
            "home:alice:branches:foo",
            "foo",
            Some("abc123".to_string()),
            None,
            &results,
            1_700_000_000,
        );
        assert_eq!(observation.rows.len(), 2);
        // Rows sort by (repository, arch): aarch64 before x86_64.
        assert_eq!(observation.rows[0].state, "failed");
        assert_eq!(observation.rows[1].state, "unknown");
        assert_eq!(observation.counts().failed, 1);
        assert_eq!(observation.counts().unknown, 1);
        assert!(observation.revision_linked());
        assert!(!observation.incomplete);
    }

    #[test]
    fn observation_folds_multibuild_flavors_at_the_worst_bucket() {
        let results = matrix(vec![cell(
            "openSUSE_Factory",
            "x86_64",
            vec![("foo", "succeeded"), ("foo:test", "failed")],
        )]);
        let observation = observation_from_matrix(
            "run-1",
            "default",
            "home:alice:branches:foo",
            "foo",
            None,
            None,
            &results,
            1_700_000_000,
        );
        // A failed flavor never hides behind a green one.
        assert_eq!(observation.rows[0].state, "failed");
        // No revision: the observation is not linked to a run.
        assert!(!observation.revision_linked());
    }

    #[test]
    fn observation_marks_dirty_cells_incomplete() {
        let mut dirty = cell("openSUSE_Factory", "x86_64", vec![("foo", "succeeded")]);
        dirty.dirty = true;
        let results = matrix(vec![dirty]);
        let observation = observation_from_matrix(
            "run-1",
            "default",
            "home:alice:branches:foo",
            "foo",
            Some("abc123".to_string()),
            None,
            &results,
            1_700_000_000,
        );
        assert!(observation.incomplete);
        assert_eq!(observation.rows[0].state, "succeeded");
    }

    #[test]
    fn observation_caps_rows_and_reports_the_omission() {
        let cells: Vec<BuildResult> = (0..MAX_BUILD_OBSERVATION_ROWS + 5)
            .map(|i| {
                cell(
                    &format!("repo-{i:04}"),
                    "x86_64",
                    vec![("foo", "succeeded")],
                )
            })
            .collect();
        let observation = observation_from_matrix(
            "run-1",
            "default",
            "home:alice:branches:foo",
            "foo",
            Some("abc123".to_string()),
            None,
            &matrix(cells),
            1_700_000_000,
        );
        assert_eq!(observation.rows.len(), MAX_BUILD_OBSERVATION_ROWS);
        assert_eq!(observation.omitted, 5);
    }

    /// A fake observation source: canned matrices and revisions
    /// per (instance, project, package), with call counts so
    /// the tests can prove the pacing and dedup bounds.
    struct FakeSource {
        matrices: BTreeMap<(String, String, String), BuildResults>,
        revisions: BTreeMap<(String, String, String), Option<String>>,
        devel: BTreeMap<(String, String), Option<String>>,
        fail_matrix: BTreeSet<(String, String, String)>,
        fail_revision: BTreeSet<(String, String, String)>,
        matrix_calls: std::cell::Cell<usize>,
        revision_calls: std::cell::Cell<usize>,
    }

    impl FakeSource {
        fn new() -> Self {
            Self {
                matrices: BTreeMap::new(),
                revisions: BTreeMap::new(),
                devel: BTreeMap::new(),
                fail_matrix: BTreeSet::new(),
                fail_revision: BTreeSet::new(),
                matrix_calls: std::cell::Cell::new(0),
                revision_calls: std::cell::Cell::new(0),
            }
        }
    }

    impl BuildObservationSource for FakeSource {
        fn build_results(
            &self,
            instance: &str,
            project: &str,
            package: &str,
        ) -> Result<BuildResults, GeectlError> {
            self.matrix_calls.set(self.matrix_calls.get() + 1);
            let key = (
                instance.to_string(),
                project.to_string(),
                package.to_string(),
            );
            if self.fail_matrix.contains(&key) {
                return Err(GeectlError::new(
                    geectl::error::ErrorKind::ServerError,
                    "fake matrix read failed",
                ));
            }
            Ok(self.matrices.get(&key).cloned().unwrap_or(BuildResults {
                state: None,
                results: Vec::new(),
            }))
        }

        fn branch_revision(
            &self,
            instance: &str,
            project: &str,
            package: &str,
        ) -> Result<Option<String>, GeectlError> {
            self.revision_calls.set(self.revision_calls.get() + 1);
            let key = (
                instance.to_string(),
                project.to_string(),
                package.to_string(),
            );
            if self.fail_revision.contains(&key) {
                return Err(GeectlError::new(
                    geectl::error::ErrorKind::ServerError,
                    "fake revision read failed",
                ));
            }
            Ok(self.revisions.get(&key).cloned().flatten())
        }

        fn devel_package(&self, entry: &QueueEntry) -> Result<Option<String>, GeectlError> {
            Ok(self
                .devel
                .get(&(entry.instance.clone(), entry.package.clone()))
                .cloned()
                .flatten()
                .or_else(|| Some(entry.package.clone())))
        }

        fn package_url(&self, instance: &str, project: &str, package: &str) -> Option<String> {
            if instance == "default" {
                Some(format!(
                    "https://build.opensuse.org/package/show/{project}/{package}"
                ))
            } else {
                None
            }
        }
    }

    fn test_queue() -> Queue {
        let path = crate::test_support::tmp_path("build-observation-queue.json");
        Queue::open(&path).expect("open queue")
    }

    fn locked_entry(
        queue: &mut Queue,
        package: &str,
        instance: &str,
        run_id: &str,
        branch_project: Option<&str>,
        now: u64,
    ) {
        use crate::dry_run::DryRun;
        use crate::queue::{DedupChecks, HandoffProgress, SpawnRecord, UpdateKind};
        use crate::target::Target;
        let mut entry = QueueEntry::new(
            package,
            "1.0",
            "2.0",
            "obs",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.instance = instance.to_string();
        entry.spawn_record = Some(SpawnRecord::new(
            run_id,
            "container-1",
            "freshcrab-run-1",
            "/tmp/work",
        ));
        queue
            .add(entry, DedupChecks::none(), &DryRun::new(false))
            .unwrap();
        queue
            .lock_entry_for(package, instance, "worker", now, &DryRun::new(false))
            .unwrap();
        if let Some(project) = branch_project {
            queue
                .heartbeat_entry_for(
                    package,
                    instance,
                    Some("build".to_string()),
                    HandoffProgress {
                        branch_project: Some(project.to_string()),
                        gate_stamp_tree: None,
                        pending_filing: false,
                    },
                    now,
                    &DryRun::new(false),
                )
                .unwrap();
        }
    }

    #[test]
    fn refresh_reads_once_per_build_and_records_the_observation() {
        let mut queue = test_queue();
        let now = 1_700_000_000;
        // Two entries for the same package on two instances:
        // different builds, two reads. A third entry shares the
        // first build (same instance, project and package): its
        // read is deduplicated away.
        locked_entry(
            &mut queue,
            "foo",
            "default",
            "run-1",
            Some("home:alice:branches:foo"),
            now,
        );
        locked_entry(
            &mut queue,
            "foo",
            "other",
            "run-2",
            Some("home:alice:branches:foo"),
            now,
        );
        locked_entry(
            &mut queue,
            "bar",
            "default",
            "run-3",
            Some("home:alice:branches:foo"),
            now,
        );
        let mut source = FakeSource::new();
        // Bar's devel package is foo: it shares default/foo's
        // build, so three entries cost two reads.
        source.devel.insert(
            ("default".to_string(), "bar".to_string()),
            Some("foo".to_string()),
        );
        source.matrices.insert(
            (
                "default".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            matrix(vec![cell(
                "openSUSE_Factory",
                "x86_64",
                vec![("foo", "succeeded")],
            )]),
        );
        source.matrices.insert(
            (
                "other".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            matrix(vec![cell(
                "openSUSE_Factory",
                "x86_64",
                vec![("foo", "failed")],
            )]),
        );
        source.revisions.insert(
            (
                "default".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            Some("abc123".to_string()),
        );
        source.revisions.insert(
            (
                "other".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            Some("def456".to_string()),
        );
        let report = refresh_build_observations(&mut queue, &source, now);
        // Two distinct builds (default/foo, other/foo); bar
        // shares default/foo, so three entries cost two reads.
        assert_eq!(report.refreshed, 3);
        assert_eq!(report.failed, 0);
        assert_eq!(report.deduplicated, 1);
        assert_eq!(source.matrix_calls.get(), 2);
        assert_eq!(source.revision_calls.get(), 2);
        let foo = queue
            .entries()
            .iter()
            .find(|entry| entry.instance == "default" && entry.package == "foo")
            .unwrap();
        let observation = foo.build_observation.as_ref().unwrap();
        assert_eq!(observation.run_id, "run-1");
        assert_eq!(observation.revision.as_deref(), Some("abc123"));
        assert_eq!(observation.rows[0].state, "succeeded");
        assert_eq!(
            observation.package_url.as_deref(),
            Some("https://build.opensuse.org/package/show/home:alice:branches:foo/foo")
        );
        let other = queue
            .entries()
            .iter()
            .find(|entry| entry.instance == "other")
            .unwrap();
        let other_observation = other.build_observation.as_ref().unwrap();
        assert_eq!(other_observation.rows[0].state, "failed");
        assert_eq!(other_observation.package_url, None);
    }

    #[test]
    fn refresh_skips_entries_without_a_branch_project_or_run() {
        let mut queue = test_queue();
        let now = 1_700_000_000;
        // No branch project yet: nothing to observe.
        locked_entry(&mut queue, "foo", "default", "run-1", None, now);
        let source = FakeSource::new();
        let report = refresh_build_observations(&mut queue, &source, now);
        assert_eq!(report.refreshed, 0);
        assert_eq!(report.skipped, 1);
        assert_eq!(source.matrix_calls.get(), 0);
    }

    #[test]
    fn refresh_preserves_last_known_rows_on_a_failed_read_and_backs_off() {
        let mut queue = test_queue();
        let now = 1_700_000_000;
        locked_entry(
            &mut queue,
            "foo",
            "default",
            "run-1",
            Some("home:alice:branches:foo"),
            now,
        );
        let mut source = FakeSource::new();
        source.matrices.insert(
            (
                "default".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            matrix(vec![cell(
                "openSUSE_Factory",
                "x86_64",
                vec![("foo", "succeeded")],
            )]),
        );
        source.revisions.insert(
            (
                "default".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            Some("abc123".to_string()),
        );
        let first = refresh_build_observations(&mut queue, &source, now);
        assert_eq!(first.refreshed, 1);
        // The matrix read now fails: the rows stay, marked
        // incomplete with the error, and the next cycle inside
        // the backoff window does not retry.
        source.fail_matrix.insert((
            "default".to_string(),
            "home:alice:branches:foo".to_string(),
            "foo".to_string(),
        ));
        let failed = refresh_build_observations(&mut queue, &source, now + 60);
        assert_eq!(failed.failed, 1);
        assert_eq!(failed.refreshed, 0);
        let entry = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .unwrap();
        let observation = entry.build_observation.as_ref().unwrap();
        assert_eq!(observation.rows[0].state, "succeeded");
        assert!(observation.incomplete);
        assert!(observation.error.is_some());
        assert_eq!(observation.error_at, Some(now + 60));
        let backed_off = refresh_build_observations(&mut queue, &source, now + 120);
        assert_eq!(backed_off.failed, 0);
        assert_eq!(backed_off.skipped, 1);
        assert_eq!(source.matrix_calls.get(), 2);
        // Past the backoff the read is retried.
        let retried = refresh_build_observations(
            &mut queue,
            &source,
            now + 60 + BUILD_OBSERVATION_RETRY_SECS + 1,
        );
        assert_eq!(retried.failed, 1);
    }

    #[test]
    fn refresh_discards_an_observation_for_a_replaced_run() {
        let mut queue = test_queue();
        let now = 1_700_000_000;
        // The entry's run is run-2; an observation for the
        // replaced run-1 must not bind to it: the record
        // re-verifies the run id, so a late observation for a
        // replaced run is discarded.
        locked_entry(
            &mut queue,
            "foo",
            "default",
            "run-2",
            Some("home:alice:branches:foo"),
            now,
        );
        let stale = BuildObservation {
            run_id: "run-1".to_string(),
            instance: "default".to_string(),
            project: "home:alice:branches:foo".to_string(),
            package: "foo".to_string(),
            revision: Some("abc123".to_string()),
            observed_at: now,
            rows: vec![BuildObservationRow {
                repository: "openSUSE_Factory".to_string(),
                arch: "x86_64".to_string(),
                state: "succeeded".to_string(),
            }],
            incomplete: false,
            error: None,
            error_at: None,
            omitted: 0,
            package_url: None,
        };
        assert!(!queue.record_build_observation("foo", "default", stale));
        assert!(queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .unwrap()
            .build_observation
            .is_none());
    }

    #[test]
    fn refresh_marks_an_unlinked_revision_not_current() {
        let mut queue = test_queue();
        let now = 1_700_000_000;
        locked_entry(
            &mut queue,
            "foo",
            "default",
            "run-1",
            Some("home:alice:branches:foo"),
            now,
        );
        let mut source = FakeSource::new();
        source.matrices.insert(
            (
                "default".to_string(),
                "home:alice:branches:foo".to_string(),
                "foo".to_string(),
            ),
            matrix(vec![cell(
                "openSUSE_Factory",
                "x86_64",
                vec![("foo", "succeeded")],
            )]),
        );
        // No revision in the listing: rows are recorded, but
        // the observation is not linked to a run revision.
        let report = refresh_build_observations(&mut queue, &source, now);
        assert_eq!(report.refreshed, 1);
        let observation = queue
            .entries()
            .iter()
            .find(|entry| entry.package == "foo")
            .unwrap()
            .build_observation
            .as_ref()
            .unwrap();
        assert!(!observation.revision_linked());
        assert_eq!(observation.rows[0].state, "succeeded");
    }
}
