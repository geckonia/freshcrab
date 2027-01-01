//! Stage timings for the daemon pipeline: how long each step takes,
//! recorded through one shared helper so the numbers are comparable
//! across components and visible in one place: the daemon log
//! (including the cycle summary line), the dashboard cycle tab,
//! and `GET /api/metrics`.
//!
//! The daemon loop owns one [`Metrics`] (behind an `Arc`, passed
//! into every cycle). Every pipeline stage times itself with [`Metrics::timer`],
//! an RAII guard that records the wall-clock duration on drop — so
//! early returns still record — and logs one structured line per
//! observation. Per-entry observations (one spawn per dispatched
//! item, one worker run per collected run) use
//! [`Metrics::timer_quiet`], which records without logging: the
//! aggregates carry them, and the cycle summary names the slowest
//! stage. Observations the daemon does not time itself (the worker
//! run, from the completion file's timestamps) are recorded with
//! [`Metrics::record_observation`].
//!
//! The store is in-memory only: a daemon restart resets it. The
//! per-stage log lines are the durable record. The gate itself runs
//! inside the worker container, so the daemon cannot time it
//! directly; the worker run (spawn to completion, from the
//! completion file's timestamps) is the daemon-side proxy, and the
//! gate dominates it.

use crate::api_dto::RpmcrabMetricsDto;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The whole daemon cycle (poll, pipeline, cleanup, save): the
/// budget gate and kill switch run before the timer starts, so a
/// throttled or paused cycle records nothing.
pub const STAGE_CYCLE: &str = "cycle";
/// One daemon API request, from parsed request to routed
/// response. Not a pipeline step: it never wins the slowest-step
/// pick.
pub const STAGE_API_REQUEST: &str = "api_request";
/// Poll and ingest across all forges.
pub const STAGE_POLL: &str = "poll";
/// The pipeline pass (discovery, signals, classify, collect,
/// review actions, dispatch).
pub const STAGE_PIPELINE: &str = "pipeline";
/// Update discovery: scope resolution plus the watcher sweep
/// over the configured packages. Its own stage, not folded
/// into the pipeline aggregate: it is routinely the slowest
/// step of a cycle, and untimed it left the cycle summary
/// naming a faster stage as the slowest.
pub const STAGE_UPDATE_DISCOVERY: &str = "update_discovery";
/// Review discovery across the configured instances.
pub const STAGE_REVIEW_DISCOVERY: &str = "review_discovery";
/// Reviewer discovery (who reviewed what, across the same
/// instances): its own stage, not the review-queue discovery —
/// the two are different operations with different costs.
pub const STAGE_REVIEWER_DISCOVERY: &str = "reviewer_discovery";
/// Review signal reads (build state, review state, diff scope).
pub const STAGE_REVIEW_SIGNALS: &str = "review_signals";
/// The delta watch (diffing review records against the stored
/// baseline for final-state reads).
pub const STAGE_DELTA_WATCH: &str = "delta_watch";
/// Review classification against the ruleset.
pub const STAGE_REVIEW_CLASSIFY: &str = "review_classify";
/// The OBS incoming poll: the acting login's incoming queue
/// and notifications, escalated to the human.
pub const STAGE_INCOMING_POLL: &str = "incoming_poll";
/// The daemon reviewer stage: recording the verdict grades staged
/// on review records after classification.
pub const STAGE_REVIEWER_VERDICT: &str = "reviewer_verdict";
/// Collecting finished runs (handover and container backends).
pub const STAGE_COLLECT: &str = "collect";
/// One daemon grader run: the separate agent container grading
/// the exact tree inside collect/dispatch. Timed and logged per
/// run, so grader spend and collect wedge time are visible.
pub const STAGE_DAEMON_GRADER: &str = "daemon_grader";
/// One worker run, from the completion file's timestamps
/// (`finished_at - started_at`): the gate-dominated half of a run.
pub const STAGE_WORKER_RUN: &str = "worker_run";
/// Spawn to collect for one run (the spawn record's `started_at`
/// to the collect time): queue dwell plus the worker run.
pub const STAGE_SPAWN_TO_COLLECT: &str = "spawn_to_collect";
/// The review comment stage.
pub const STAGE_REVIEW_COMMENT: &str = "review_comment";
/// The request-changes stage: a reviewer write like the comment
/// stage, but its own stage — the two are different operations
/// with different costs.
pub const STAGE_REVIEW_REQUEST_CHANGES: &str = "review_request_changes";
/// The trivial-fix follow-up stage.
pub const STAGE_REVIEW_TRIVIAL: &str = "review_trivial";
/// The follow-up stage.
pub const STAGE_REVIEW_FOLLOWUP: &str = "review_followup";
/// The reconcile pass (server re-reads for parked records before
/// dispatch).
pub const STAGE_RECONCILE: &str = "reconcile";
/// The dispatcher pass (one batch of entries through the worker).
pub const STAGE_DISPATCH: &str = "dispatch";
/// Spawning one worker (container spawn for the opencode backend,
/// handover-file write for the Muse backend): the "spinning
/// machines" step.
pub const STAGE_SPAWN: &str = "spawn";
/// The cleanup sweeps (hygiene, stale entries, store threshold).
pub const STAGE_CLEANUP: &str = "cleanup";
/// Reclaiming stale locks, at startup and per cycle.
pub const STAGE_RECLAIM: &str = "reclaim";
/// The cycle-end flush and save: finish_cycle flushes pending
/// notifications and persists the queue, and can skip the save
/// entirely when nothing changed.
pub const STAGE_SAVE: &str = "save";

/// The per-forge poll stage for one (forge, instance) pair:
/// `poll:github:github.com`, `poll:obs:api.opensuse.org`.
pub fn poll_stage(forge: &str, instance: &str) -> String {
    format!("poll:{forge}:{instance}")
}

/// Whether a stage is a genuine pipeline step for the slowest-step
/// pick: queue dwell (`spawn_to_collect`) is not a step duration,
/// and the cycle, pipeline, poll and dispatch stages are aggregates
/// whose spans contain the leaf steps they would be compared
/// against. The worker run is a spawn-to-completion span from
/// the completion file's timestamps, so it can land in a later
/// cycle than the work it measures and never wins the pick — it is
/// still recorded. The per-forge
/// `poll:<forge>:<instance>` stages stay eligible: each is one
/// forge's poll, a leaf step.
pub fn is_step_stage(stage: &str) -> bool {
    stage != STAGE_CYCLE
        && stage != STAGE_PIPELINE
        && stage != STAGE_POLL
        && stage != STAGE_DISPATCH
        && stage != STAGE_SPAWN_TO_COLLECT
        && stage != STAGE_WORKER_RUN
        && stage != STAGE_API_REQUEST
}

/// The slowest pipeline step recorded in the current cycle, from
/// rolling per-stage records: only stages observed in this cycle,
/// only genuine steps, by slowest observation within this cycle.
/// `None` when nothing qualifies.
fn slowest_step_in(stages: &BTreeMap<String, StageStats>, cycle: u64) -> Option<(String, u64)> {
    stages
        .iter()
        .filter(|(stage, stats)| {
            is_step_stage(stage) && stats.last_cycle == cycle && stats.cycle_max_ms > 0
        })
        .max_by_key(|(_, stats)| stats.cycle_max_ms)
        .map(|(stage, stats)| (stage.clone(), stats.cycle_max_ms))
}

/// The rolling record for one stage: how many observations, the
/// total, the slowest and fastest, and the most recent duration
/// with its unix time.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct StageStats {
    /// Observations recorded.
    pub count: u64,
    /// Sum of all observed durations, milliseconds.
    pub total_ms: u64,
    /// Slowest single observation, milliseconds.
    pub max_ms: u64,
    /// Fastest single observation, milliseconds (0 until the
    /// first observation).
    pub min_ms: u64,
    /// Most recent observation, milliseconds.
    pub last_ms: u64,
    /// Unix time of the most recent observation.
    pub last_unix: u64,
    /// Slowest observation in the current cycle, milliseconds
    /// (0 until one is recorded): the rolling max above is
    /// all-time, so it cannot name this cycle's slowest step.
    pub cycle_max_ms: u64,
    /// Cycle the most recent observation was recorded in: cycle
    /// membership is the generation, not the wall-clock second
    /// \u2014 a cycle completing and the next beginning within the
    /// same second must not let the stale sample pass as this
    /// cycle's. Internal bookkeeping, not served.
    #[serde(skip)]
    pub last_cycle: u64,
    /// Store-wide sequence of the most recent observation:
    /// stage completion order within a run, where the
    /// wall-clock second cannot order stages that finish
    /// together. Internal bookkeeping, not served.
    #[serde(skip)]
    pub last_seq: u64,
}

impl StageStats {
    /// Mean duration, milliseconds (0 with no observations).
    pub fn avg_ms(&self) -> u64 {
        self.total_ms.checked_div(self.count).unwrap_or(0)
    }

    fn record(&mut self, duration_ms: u64, at_unix: u64, cycle: u64, in_cycle: bool, seq: u64) {
        // Saturate, never wrap: a wrapped total would deflate the
        // average of every run recorded so far.
        self.count = self.count.saturating_add(1);
        self.total_ms = self.total_ms.saturating_add(duration_ms);
        self.max_ms = self.max_ms.max(duration_ms);
        if in_cycle {
            self.cycle_max_ms = self.cycle_max_ms.max(duration_ms);
        }
        self.min_ms = if self.count == 1 {
            duration_ms
        } else {
            self.min_ms.min(duration_ms)
        };
        self.last_ms = duration_ms;
        self.last_unix = at_unix;
        self.last_cycle = cycle;
        self.last_seq = seq;
    }
}

/// The whole store, as read through [`Metrics::snapshot`]: the
/// dashboard cycle tab and `GET /api/metrics` serve it.
#[derive(Debug, Clone, Default, Serialize)]
pub struct MetricsSnapshot {
    /// Cycles started since this daemon (or run) started: the
    /// counter bumps at cycle start, so an aborted cycle counts.
    pub cycle: u64,
    /// Unix time this store started.
    pub started_unix: u64,
    /// Unix time the current cycle started. Informational only:
    /// cycle membership is the generation (`last_cycle == cycle`),
    /// not this timestamp — a cycle completing and the next
    /// beginning within the same second must not let a stale
    /// sample pass as this cycle's.
    pub cycle_started_unix: u64,
    /// Per-stage rolling records, by stage name.
    pub stages: BTreeMap<String, StageStats>,
}

impl MetricsSnapshot {
    /// The slowest pipeline step in this cycle: same pick as
    /// [`Metrics::cycle_summary`], for the cycle-end log line.
    pub fn slowest_step(&self) -> Option<(String, u64)> {
        slowest_step_in(&self.stages, self.cycle)
    }
}

#[derive(Debug, Default)]
struct MetricsInner {
    stages: BTreeMap<String, StageStats>,
    /// Observations recorded so far: the sequence each stage's
    /// `last_seq` reads, so completion order is exact.
    seq: u64,
    /// Sum over collected completions; `None` until one reports.
    rpmcrab: Option<RpmcrabMetricsDto>,
    cycle: u64,
    started_unix: u64,
    cycle_started_unix: u64,
    cycle_started: Option<Instant>,
}

/// The shared stage-timing store: one per daemon (or one-shot run),
/// interior-mutable so every pipeline stage can record through a
/// shared reference, and cheap to share through the daemon loop's
/// `Arc`.
#[derive(Debug, Default)]
pub struct Metrics {
    inner: Mutex<MetricsInner>,
}

impl Metrics {
    /// An empty store, starting now.
    pub fn new() -> Self {
        let now = crate::queue::now_unix();
        Metrics {
            inner: Mutex::new(MetricsInner {
                stages: BTreeMap::new(),
                seq: 0,
                rpmcrab: None,
                cycle: 0,
                started_unix: now,
                cycle_started_unix: now,
                cycle_started: None,
            }),
        }
    }

    /// Record one observation for a stage.
    pub fn record(&self, stage: &str, duration: Duration) {
        // Saturate the u128 millis into u64: a duration past
        // u64::MAX ms truncates by cast and would record a small
        // number for a huge run.
        let duration_ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.record_observation(stage, duration_ms, crate::queue::now_unix());
    }

    /// Record an externally measured duration (the worker run, from
    /// the completion file's timestamps): the caller supplies the
    /// duration and the time it was observed.
    pub fn record_observation(&self, stage: &str, duration_ms: u64, at_unix: u64) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Cycle membership is the generation, not the wall-clock
        // second: an observation recorded in this cycle belongs to
        // it even when the second did not tick. `cycle_started` is
        // set by the first `begin_cycle` and never cleared, so only
        // observations before the first cycle belong to no cycle.
        // Most recording sites run inside a cycle body; observations
        // recorded outside one (the one-shot path, the startup
        // reclaim timer) belong to no cycle and never enter a summary.
        let in_cycle = inner.cycle_started.is_some();
        let cycle = inner.cycle;
        inner.seq = inner.seq.saturating_add(1);
        let seq = inner.seq;
        inner.stages.entry(stage.to_string()).or_default().record(
            duration_ms,
            at_unix,
            cycle,
            in_cycle,
            seq,
        );
    }

    /// Time a stage: the guard records the wall-clock duration on
    /// drop and logs one structured line (`metrics stage=<stage>
    /// duration_ms=<ms>`). Early returns still record — the guard
    /// is the record, not the return path.
    pub fn timer(&self, stage: impl Into<String>) -> Timer<'_> {
        Timer {
            metrics: self,
            stage: stage.into(),
            started: Instant::now(),
            log: true,
            record: true,
        }
    }

    /// Like [`Metrics::timer`], but without the log line: for
    /// per-entry observations (one spawn per dispatched item, one
    /// worker run per collected run), where one line per observation
    /// would flood the log and the aggregates carry the signal.
    pub fn timer_quiet(&self, stage: impl Into<String>) -> Timer<'_> {
        Timer {
            metrics: self,
            stage: stage.into(),
            started: Instant::now(),
            log: false,
            record: true,
        }
    }

    /// Mark the start of a cycle: bumps the cycle counter and
    /// records the start for the cycle summary.
    pub fn begin_cycle(&self) -> u64 {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cycle += 1;
        inner.cycle_started_unix = crate::queue::now_unix();
        inner.cycle_started = Some(Instant::now());
        for stats in inner.stages.values_mut() {
            stats.cycle_max_ms = 0;
        }
        inner.cycle
    }

    /// The current cycle number.
    pub fn cycle(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).cycle
    }

    /// The cycle total and the slowest pipeline step recorded in
    /// this cycle (by slowest observation within the cycle), for
    /// the cycle-end log line: the one line a ticket starts from
    /// ("spinning machines takes X, the slowest step"). Queue
    /// dwell, the worker run, the cycle, pipeline, poll and
    /// dispatch aggregates never win the pick.
    /// The total is the completed cycle stage's own sample — the
    /// duration its timer recorded (and logged) on drop — not a
    /// second elapsed measurement taken after that log line, so
    /// the summary total matches the cycle stage's line exactly.
    /// `None` when no cycle started, the cycle has not completed
    /// yet, or nothing qualifies.
    pub fn cycle_summary(&self) -> Option<(u64, String, u64)> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.cycle_started?;
        let cycle = inner.stages.get(STAGE_CYCLE)?;
        // The cycle sample must be this cycle's: the wall-clock
        // second is too coarse \u2014 a cycle completing and the next
        // beginning within the same second would let the stale
        // sample pass. The generation cannot alias.
        if cycle.last_cycle != inner.cycle {
            return None;
        }
        let total_ms = cycle.last_ms;
        let (slowest, slowest_ms) = slowest_step_in(&inner.stages, inner.cycle)?;
        Some((total_ms, slowest, slowest_ms))
    }

    /// The whole store, as a snapshot for readers (the dashboard
    /// cycle tab and `GET /api/metrics`).
    pub fn snapshot(&self) -> MetricsSnapshot {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        MetricsSnapshot {
            cycle: inner.cycle,
            started_unix: inner.started_unix,
            cycle_started_unix: inner.cycle_started_unix,
            stages: inner.stages.clone(),
        }
    }

    /// Drop the per-forge poll stages for instances the current
    /// configuration no longer names: a removed or renamed
    /// instance leaves its `poll:<forge>:<instance>` stage behind
    /// otherwise, and the stage map grows one label per retired
    /// instance across reloads. Only `poll:*` stages are pruned:
    /// every other stage name is a fixed constant — `poll:*` is
    /// the only dynamic stage family. Call with the live set from the
    /// registry built off the reloaded config, each cycle.
    pub fn prune_poll_stages(&self, live: &HashSet<String>) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .stages
            .retain(|stage, _| !stage.starts_with("poll:") || live.contains(stage));
    }

    /// Add one collected completion's rpmcrab counters to the
    /// retained sum. Saturating: a wrapped counter would
    /// understate every run recorded so far.
    pub fn record_rpmcrab(&self, reported: &RpmcrabMetricsDto) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let total = inner.rpmcrab.get_or_insert_with(RpmcrabMetricsDto::default);
        total.checks_run = total.checks_run.saturating_add(reported.checks_run);
        total.checks_skipped = total.checks_skipped.saturating_add(reported.checks_skipped);
        total.packages_parsed = total
            .packages_parsed
            .saturating_add(reported.packages_parsed);
        total.specfiles_parsed = total
            .specfiles_parsed
            .saturating_add(reported.specfiles_parsed);
        total.parse_failures = total.parse_failures.saturating_add(reported.parse_failures);
        total.findings_error = total.findings_error.saturating_add(reported.findings_error);
        total.findings_warning = total
            .findings_warning
            .saturating_add(reported.findings_warning);
        total.findings_info = total.findings_info.saturating_add(reported.findings_info);
        total.findings_filtered = total
            .findings_filtered
            .saturating_add(reported.findings_filtered);
    }

    /// The retained rpmcrab sum; `None` until a collected
    /// completion reports counters.
    pub fn rpmcrab_metrics(&self) -> Option<RpmcrabMetricsDto> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .rpmcrab
            .clone()
    }

    /// The rolling record for one stage, if any observation exists.
    pub fn stage(&self, stage: &str) -> Option<StageStats> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stages
            .get(stage)
            .cloned()
    }
}

/// The RAII timer [`Metrics::timer`] returns: records the
/// wall-clock duration on drop, and logs one structured line
/// unless created quiet. A cancelled timer records nothing: for
/// stages that turn out not to have run, so a suppressed stage
/// leaves no near-zero observation behind.
pub struct Timer<'a> {
    metrics: &'a Metrics,
    stage: String,
    started: Instant,
    log: bool,
    record: bool,
}

impl<'a> Timer<'a> {
    /// Suppress the observation: the stage did not run, so there
    /// is nothing to measure.
    pub fn cancel(&mut self) {
        self.record = false;
    }
}

impl Drop for Timer<'_> {
    fn drop(&mut self) {
        if !self.record {
            return;
        }
        let duration = self.started.elapsed();
        self.metrics.record(&self.stage, duration);
        if self.log {
            eprintln!(
                "metrics stage={} duration_ms={}",
                self.stage,
                duration.as_millis()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rpmcrab_metrics_sum_saturating_and_start_absent() {
        let metrics = Metrics::new();
        assert_eq!(metrics.rpmcrab_metrics(), None);
        let reported = RpmcrabMetricsDto {
            checks_run: u64::MAX,
            checks_skipped: 1,
            packages_parsed: 2,
            specfiles_parsed: 3,
            parse_failures: 4,
            findings_error: 5,
            findings_warning: 6,
            findings_info: 7,
            findings_filtered: 8,
        };
        metrics.record_rpmcrab(&reported);
        metrics.record_rpmcrab(&reported);
        assert_eq!(
            metrics.rpmcrab_metrics(),
            Some(RpmcrabMetricsDto {
                checks_run: u64::MAX,
                checks_skipped: 2,
                packages_parsed: 4,
                specfiles_parsed: 6,
                parse_failures: 8,
                findings_error: 10,
                findings_warning: 12,
                findings_info: 14,
                findings_filtered: 16,
            })
        );
    }

    #[test]
    fn record_aggregates_count_total_min_max_last() {
        let metrics = Metrics::new();
        metrics.record_observation(STAGE_POLL, 100, 1_700_000_000);
        metrics.record_observation(STAGE_POLL, 300, 1_700_000_001);
        metrics.record_observation(STAGE_POLL, 200, 1_700_000_002);
        let stats = metrics.stage(STAGE_POLL).expect("recorded");
        assert_eq!(stats.count, 3);
        assert_eq!(stats.total_ms, 600);
        assert_eq!(stats.avg_ms(), 200);
        assert_eq!(stats.max_ms, 300);
        assert_eq!(stats.min_ms, 100);
        assert_eq!(stats.last_ms, 200);
        assert_eq!(stats.last_unix, 1_700_000_002);
    }

    #[test]
    fn timer_records_on_drop() {
        let metrics = Metrics::new();
        {
            let _timer = metrics.timer_quiet(STAGE_DISPATCH);
            std::thread::sleep(Duration::from_millis(5));
        }
        let stats = metrics.stage(STAGE_DISPATCH).expect("recorded");
        assert_eq!(stats.count, 1);
        assert!(stats.last_ms >= 5, "last_ms {}", stats.last_ms);
    }

    #[test]
    fn cycle_summary_names_the_slowest_stage_in_the_cycle() {
        let metrics = Metrics::new();
        let cycle = metrics.begin_cycle();
        assert_eq!(cycle, 1);
        let now = crate::queue::now_unix();
        metrics.record_observation(STAGE_POLL, 100, now);
        metrics.record_observation(STAGE_SPAWN, 2_500, now);
        metrics.record_observation(STAGE_CYCLE, 2_600, now);
        let (total_ms, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(slowest, STAGE_SPAWN);
        assert_eq!(slowest_ms, 2_500);
        assert_eq!(total_ms, 2_600);
    }

    #[test]
    fn cycle_summary_ignores_stages_from_earlier_cycles() {
        let metrics = Metrics::new();
        let before = crate::queue::now_unix();
        metrics.record_observation(STAGE_SPAWN, 9_999, before.saturating_sub(60));
        metrics.begin_cycle();
        // `now` is read after begin_cycle: a second ticking between
        // the two would otherwise make the in-cycle observation
        // look older than the cycle start.
        let now = crate::queue::now_unix();
        metrics.record_observation(STAGE_COLLECT, 50, now);
        metrics.record_observation(STAGE_CYCLE, 60, now);
        let (_, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(slowest, STAGE_COLLECT);
        assert_eq!(slowest_ms, 50);
    }

    #[test]
    fn cycle_summary_names_the_slowest_step_not_the_dwell() {
        let metrics = Metrics::new();
        metrics.begin_cycle();
        let now = crate::queue::now_unix();
        // Queue dwell dwarfs every step: it may not win the
        // slowest-step pick.
        metrics.record_observation(STAGE_SPAWN_TO_COLLECT, 3_600_000, now);
        metrics.record_observation(STAGE_PIPELINE, 100_000, now);
        metrics.record_observation(STAGE_POLL, 50_000, now);
        metrics.record_observation(STAGE_DISPATCH, 100_000, now);
        metrics.record_observation(STAGE_COLLECT, 100, now);
        metrics.record_observation(STAGE_SPAWN, 2_500, now);
        metrics.record_observation(STAGE_CYCLE, 101_000, now);
        let (_, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(slowest, STAGE_SPAWN);
        assert_eq!(slowest_ms, 2_500);
    }

    #[test]
    fn cycle_summary_ignores_the_worker_run_span() {
        let metrics = Metrics::new();
        metrics.begin_cycle();
        let now = crate::queue::now_unix();
        // The worker run dwarfs every step, but it spans
        // spawn-to-completion from the completion file's
        // timestamps and can land in a later cycle than the work
        // it measures: it never wins the slowest-step pick.
        metrics.record_observation(STAGE_WORKER_RUN, 3_600_000, now);
        metrics.record_observation(STAGE_SPAWN, 2_500, now);
        metrics.record_observation(STAGE_COLLECT, 100, now);
        metrics.record_observation(STAGE_CYCLE, 3_700, now);
        let (_, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(slowest, STAGE_SPAWN);
        assert_eq!(slowest_ms, 2_500);
    }

    #[test]
    fn record_saturates_huge_durations() {
        let metrics = Metrics::new();
        // A duration past u64::MAX ms records the ceiling, never
        // a truncated small number; the total saturates too.
        metrics.record(STAGE_SPAWN, Duration::from_millis(u64::MAX));
        let stage = metrics.stage(STAGE_SPAWN).expect("recorded");
        assert_eq!(stage.last_ms, u64::MAX);
        assert_eq!(stage.total_ms, u64::MAX);
        metrics.record(STAGE_SPAWN, Duration::from_millis(u64::MAX));
        let stage = metrics.stage(STAGE_SPAWN).expect("recorded");
        assert_eq!(stage.total_ms, u64::MAX);
        assert_eq!(stage.count, 2);
    }

    #[test]
    fn cycle_summary_picks_the_in_cycle_max_not_the_last() {
        let metrics = Metrics::new();
        metrics.begin_cycle();
        let now = crate::queue::now_unix();
        // Two observations for one stage: the last is the fastest,
        // the slowest step is still the earlier, slower one.
        metrics.record_observation(STAGE_SPAWN, 2_500, now);
        metrics.record_observation(STAGE_SPAWN, 100, now);
        metrics.record_observation(STAGE_COLLECT, 200, now);
        metrics.record_observation(STAGE_CYCLE, 2_800, now);
        let (_, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(slowest, STAGE_SPAWN);
        assert_eq!(slowest_ms, 2_500);
    }

    #[test]
    fn cycle_summary_returns_none_when_only_dwell_was_recorded() {
        let metrics = Metrics::new();
        metrics.begin_cycle();
        let now = crate::queue::now_unix();
        metrics.record_observation(STAGE_SPAWN_TO_COLLECT, 3_600_000, now);
        assert!(metrics.cycle_summary().is_none());
    }

    #[test]
    fn cycle_summary_uses_the_completed_cycle_sample() {
        let metrics = Metrics::new();
        metrics.begin_cycle();
        let now = crate::queue::now_unix();
        metrics.record_observation(STAGE_SPAWN, 2_500, now);
        // The total is the cycle stage's own completed sample,
        // not a fresh elapsed measurement: it matches the
        // recorded duration exactly, even though time passes
        // after the sample lands.
        metrics.record_observation(STAGE_CYCLE, 2_600, now);
        std::thread::sleep(Duration::from_millis(5));
        let (total_ms, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(total_ms, 2_600);
        assert_eq!(slowest, STAGE_SPAWN);
        assert_eq!(slowest_ms, 2_500);
    }

    #[test]
    fn cycle_summary_ignores_a_stale_cycle_sample() {
        let metrics = Metrics::new();
        let before = crate::queue::now_unix();
        metrics.record_observation(STAGE_CYCLE, 9_999, before.saturating_sub(60));
        metrics.begin_cycle();
        // Only the previous cycle's sample exists: the summary
        // waits for this cycle to complete instead of reporting
        // the stale total.
        assert!(metrics.cycle_summary().is_none());
    }

    #[test]
    fn cycle_summary_ignores_a_same_second_stale_cycle_sample() {
        let metrics = Metrics::new();
        metrics.begin_cycle();
        // The previous cycle's sample, stamped in the second the
        // next cycle starts in: the wall-clock check would let it
        // pass as the new cycle's total, the generation must not.
        let now = crate::queue::now_unix();
        metrics.record_observation(STAGE_SPAWN, 2_500, now);
        metrics.record_observation(STAGE_CYCLE, 9_999, now);
        metrics.begin_cycle();
        // A step recorded in the new cycle must not resurrect
        // the previous cycle's total: without the generation
        // check the summary would report the stale 9_999 total
        // beside the new cycle's slowest step.
        let now = crate::queue::now_unix();
        metrics.record_observation(STAGE_SPAWN, 100, now);
        assert!(metrics.cycle_summary().is_none());
        // The new cycle's own sample reports, with its own total.
        metrics.record_observation(STAGE_CYCLE, 200, now);
        let (total_ms, slowest, slowest_ms) = metrics.cycle_summary().expect("summary");
        assert_eq!(total_ms, 200);
        assert_eq!(slowest, STAGE_SPAWN);
        assert_eq!(slowest_ms, 100);
    }

    #[test]
    fn prune_poll_stages_drops_retired_instances() {
        let metrics = Metrics::new();
        let now = crate::queue::now_unix();
        metrics.record_observation(&poll_stage("github", "github.com"), 100, now);
        metrics.record_observation(&poll_stage("github", "old.example"), 100, now);
        metrics.record_observation(STAGE_POLL, 100, now);
        let live: HashSet<String> = [poll_stage("github", "github.com")].into_iter().collect();
        metrics.prune_poll_stages(&live);
        let snapshot = metrics.snapshot();
        assert!(snapshot.stages.contains_key("poll:github:github.com"));
        assert!(!snapshot.stages.contains_key("poll:github:old.example"));
        assert!(snapshot.stages.contains_key(STAGE_POLL));
    }

    #[test]
    fn snapshot_carries_every_stage() {
        let metrics = Metrics::new();
        metrics.record_observation(STAGE_POLL, 10, 1);
        metrics.record_observation(STAGE_DISPATCH, 20, 1);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.stages.len(), 2);
        assert_eq!(snapshot.stages[STAGE_POLL].last_ms, 10);
        assert_eq!(snapshot.stages[STAGE_DISPATCH].last_ms, 20);
    }

    #[test]
    fn poll_stage_names_the_forge_and_instance() {
        assert_eq!(poll_stage("github", "github.com"), "poll:github:github.com");
    }

    #[test]
    fn cancelled_timer_records_nothing() {
        let metrics = Metrics::new();
        let mut timer = metrics.timer(STAGE_CLEANUP);
        timer.cancel();
        drop(timer);
        assert!(metrics.stage(STAGE_CLEANUP).is_none());
        let timer = metrics.timer(STAGE_CLEANUP);
        drop(timer);
        assert_eq!(metrics.stage(STAGE_CLEANUP).expect("recorded").count, 1);
    }

    #[test]
    fn cycle_counter_starts_at_zero_and_tracks_begin_cycle() {
        let metrics = Metrics::new();
        assert_eq!(metrics.cycle(), 0);
        assert_eq!(metrics.begin_cycle(), 1);
        assert_eq!(metrics.cycle(), 1);
        assert_eq!(metrics.begin_cycle(), 2);
        assert_eq!(metrics.cycle(), 2);
        assert_eq!(metrics.snapshot().cycle, 2);
    }

    #[test]
    fn snapshot_slowest_step_matches_the_cycle_pick() {
        let metrics = Metrics::new();
        assert_eq!(metrics.snapshot().slowest_step(), None);
        metrics.begin_cycle();
        let now = crate::queue::now_unix();
        // Aggregates, dwell, the worker span and API requests never
        // win, however large; a zero-duration step does not qualify.
        metrics.record_observation(STAGE_API_REQUEST, 9_000, now);
        metrics.record_observation(STAGE_SPAWN_TO_COLLECT, 8_000, now);
        metrics.record_observation(STAGE_WORKER_RUN, 7_000, now);
        metrics.record_observation(STAGE_COLLECT, 0, now);
        assert_eq!(metrics.snapshot().slowest_step(), None);
        metrics.record_observation(STAGE_SPAWN, 250, now);
        metrics.record_observation(STAGE_COLLECT, 100, now);
        assert_eq!(
            metrics.snapshot().slowest_step(),
            Some((STAGE_SPAWN.to_string(), 250))
        );
        // A later cycle with no step recorded yet picks nothing:
        // the previous cycle's samples do not carry over.
        metrics.begin_cycle();
        assert_eq!(metrics.snapshot().slowest_step(), None);
    }

    #[test]
    fn step_stage_excludes_every_aggregate_and_span() {
        for stage in [
            STAGE_CYCLE,
            STAGE_PIPELINE,
            STAGE_POLL,
            STAGE_DISPATCH,
            STAGE_SPAWN_TO_COLLECT,
            STAGE_WORKER_RUN,
            STAGE_API_REQUEST,
        ] {
            assert!(!is_step_stage(stage), "{stage} is not a step");
        }
        for stage in [STAGE_SPAWN, STAGE_COLLECT, "poll:github:github.com"] {
            assert!(is_step_stage(stage), "{stage} is a step");
        }
    }
}
