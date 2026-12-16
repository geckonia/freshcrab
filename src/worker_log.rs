//! A running worker's sanitized execution log (#744): a bounded
//! per-run stream of public-safe events, fed by the daemon's own
//! observations and read by the dashboard — never by a live read
//! of a forge, a provider, Podman, or a worktree.
//!
//! The stream carries only what the daemon can prove from its own
//! records: the run id, a monotonic per-run sequence, the time,
//! the step, a severity, and a short safe message. Raw stdout,
//! prompts, arbitrary tool output, and credentials never enter it:
//! producers pass allowlisted step names and short structured
//! details only, and the ring sanitizes every message (control
//! characters become U+FFFD, length capped) before storing it.
//!
//! Two sources exist, and the reader is told which one a stream
//! is: `Heartbeat` events are worker-reported steps the daemon
//! observed on the entry lock (the `HEARTBEAT_STEPS` allowlist,
//! plus the board working phases a `freshcrab event` writes);
//! `Phase` events are daemon-observed transitions (spawn, end,
//! restart, eviction). A stream with no heartbeat event is
//! labelled phase-only: it proves the run existed and moved, not
//! what the worker did inside it. Missing evidence is unknown,
//! never success — a run the ring never captured reads as a gap,
//! not as an empty success.
//!
//! The ring lives outside the central queue, in the daemon's
//! memory, shared with the UI thread behind a mutex: pushes take
//! `try_lock` and drop the event rather than block a cycle, reads
//! take the lock briefly (a push holds it for microseconds, never
//! across I/O). A daemon restart empties the ring; the observer
//! marks runs it first sees already in progress with a `restart`
//! event, so the gap is explicit in the stream instead of silent.

use crate::cli::HEARTBEAT_STEPS;
use crate::queue::QueueEntry;
use crate::queue::BOARD_WORKING_PHASES;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

/// The most events one run keeps: a burst faster than the poll
/// cannot grow the run's stream past this.
pub const MAX_LOG_EVENTS_PER_RUN: usize = 512;
/// The most bytes one run's events keep (message bytes plus a
/// per-event allowance): the 256 KiB cap the issue names.
pub const MAX_LOG_BYTES_PER_RUN: usize = 256 * 1024;
/// The most runs the ring keeps at once: the overall memory limit
/// is this times the per-run cap, bounded again by
/// `MAX_LOG_TOTAL_BYTES`.
pub const MAX_LOG_RUNS: usize = 64;
/// The most bytes the whole ring keeps: oldest runs go first.
pub const MAX_LOG_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// A run with no event for this long is expired: finished runs
/// stay readable for a day, then the ring forgets them.
pub const LOG_RUN_TTL_SECS: u64 = 86_400;
/// The longest message a log event keeps, in characters: a
/// crafted value stays diagnosable from its prefix and cannot
/// flood the ring. The dashboard's log-value cap is the same
/// length, so the two agree on what "short" means.
pub const MAX_LOG_MESSAGE_CHARS: usize = 500;
/// The most events one `GET /api/item/log` response carries: the
/// 200-event cap the issue names.
pub const MAX_LOG_EVENTS_PER_RESPONSE: usize = 200;
/// The default response size when the client names no limit.
pub const DEFAULT_LOG_LIMIT: usize = 100;

/// The daemon-observed phase steps: the only phase names a
/// producer may push. Anything else is a producer bug and is
/// dropped, never stored.
pub const WORKER_LOG_PHASE_STEPS: &[&str] = &[
    "spawned",
    "restart",
    "collected",
    "ended",
    "reclaimed",
    "evicted",
];

/// How severe one log event is: `info` for movement, `warning`
/// for loss (restart, eviction), `error` for a failed spawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSeverity {
    Info,
    Warning,
    Error,
}

/// Where one log event came from: a worker-reported step the
/// daemon observed on the entry lock, or a transition the daemon
/// itself observed. The reader labels a stream with no heartbeat
/// event phase-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    Phase,
    Heartbeat,
}

/// One event in a run's log stream: the run, a monotonic per-run
/// sequence (from 1), the epoch second, the allowlisted step, the
/// severity, the sanitized message, and the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WorkerLogEvent {
    pub run_id: String,
    pub seq: u64,
    pub at: u64,
    pub step: String,
    pub severity: LogSeverity,
    pub message: String,
    pub source: LogSource,
}

impl WorkerLogEvent {
    /// The event's stored size: the message bytes plus a fixed
    /// allowance for the framing fields, so the byte caps count
    /// the whole event and not just its text.
    fn stored_bytes(&self) -> usize {
        self.message.len() + self.step.len() + self.run_id.len() + 64
    }
}

/// One run's stream inside the ring: its events oldest first,
/// the count and bytes evicted so far, the sequence of the oldest
/// retained event, the next sequence to hand out, the last event
/// time, and whether any heartbeat event survives in it.
#[derive(Debug)]
struct RunLog {
    events: VecDeque<WorkerLogEvent>,
    bytes: usize,
    evicted: u64,
    first_seq: u64,
    next_seq: u64,
    last_at: u64,
    has_heartbeat: bool,
}

impl RunLog {
    fn new() -> Self {
        Self {
            events: VecDeque::new(),
            bytes: 0,
            evicted: 0,
            first_seq: 1,
            next_seq: 1,
            last_at: 0,
            has_heartbeat: false,
        }
    }
}

/// The bounded per-run log ring: one stream per run id, with
/// per-run and overall caps, expiry, and explicit eviction
/// accounting. A cursor (`after`) never crosses runs — reads are
/// keyed by run id — and never returns a duplicate: only events
/// with a sequence past `after` are returned.
#[derive(Debug, Default)]
pub struct WorkerLogRing {
    runs: HashMap<String, RunLog>,
    total_bytes: usize,
    /// Evicted counts of runs the ring already dropped whole:
    /// a dropped run's loss stays reportable (see `evicted_for`).
    dropped_evicted: HashMap<String, u64>,
}

impl WorkerLogRing {
    pub fn new() -> Self {
        Self::default()
    }

    /// True when the step name may be pushed: a heartbeat step, a
    /// board working phase (`freshcrab event` writes it onto the
    /// lock step, so it is a worker-reported step the daemon
    /// observed), or a daemon phase step. Anything else is
    /// dropped by `push`.
    pub fn is_allowed_step(step: &str) -> bool {
        HEARTBEAT_STEPS.contains(&step)
            || BOARD_WORKING_PHASES.contains(&step)
            || WORKER_LOG_PHASE_STEPS.contains(&step)
    }

    /// Sanitize a message for storage: every control character
    /// and every invisible bidi/format character becomes U+FFFD
    /// (a crafted value cannot forge a log line, smuggle a
    /// newline into the record, or reorder its displayed order)
    /// and the text is capped, so a hostile or oversized message
    /// cannot flood the ring. The stored record holds only the
    /// sanitized text; the raw input never reaches HTML, JSON, or
    /// the record.
    pub fn sanitize_message(message: &str) -> String {
        let mut out = String::with_capacity(message.len().min(MAX_LOG_MESSAGE_CHARS));
        for ch in message.chars().take(MAX_LOG_MESSAGE_CHARS) {
            if ch.is_control() || Self::is_invisible_format(ch) {
                out.push('\u{FFFD}');
            } else {
                out.push(ch);
            }
        }
        out
    }

    /// True for an invisible bidi/format character: the bidi
    /// embeddings, overrides and isolates, the zero-width and
    /// directional marks, and the byte-order mark. HTML escaping
    /// stops markup, not visual reordering — these must not reach
    /// the record.
    fn is_invisible_format(ch: char) -> bool {
        matches!(ch,
        '\u{200B}'..='\u{200F}'
        | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206F}'
        | '\u{FEFF}')
    }

    /// Append one event to a run's stream. False when the step is
    /// not allowlisted or the run id is empty: the event is
    /// dropped, never stored. Otherwise true. Eviction keeps the
    /// per-run event and byte caps: the oldest events go first
    /// and `evicted` counts them, so a reader with a stale cursor
    /// learns it missed events instead of silently resuming
    /// mid-stream.
    pub fn push(
        &mut self,
        run_id: &str,
        step: &str,
        severity: LogSeverity,
        message: &str,
        source: LogSource,
        at: u64,
    ) -> bool {
        if run_id.is_empty() || !Self::is_allowed_step(step) {
            return false;
        }
        if !self.runs.contains_key(run_id) {
            self.prune_expired(at);
            while self.runs.len() >= MAX_LOG_RUNS {
                if !self.evict_oldest_run() {
                    break;
                }
            }
        }
        // A run id reused after a whole-run drop starts clean:
        // the old count belongs to the dropped incarnation.
        if !self.runs.contains_key(run_id) {
            self.dropped_evicted.remove(run_id);
        }
        let run = self
            .runs
            .entry(run_id.to_string())
            .or_insert_with(RunLog::new);
        let event = WorkerLogEvent {
            run_id: run_id.to_string(),
            seq: run.next_seq,
            at,
            step: step.to_string(),
            severity,
            message: Self::sanitize_message(message),
            source,
        };
        run.next_seq += 1;
        run.last_at = at;
        if source == LogSource::Heartbeat {
            run.has_heartbeat = true;
        }
        run.bytes += event.stored_bytes();
        self.total_bytes += event.stored_bytes();
        run.events.push_back(event);
        while run.events.len() > MAX_LOG_EVENTS_PER_RUN || run.bytes > MAX_LOG_BYTES_PER_RUN {
            if let Some(old) = run.events.pop_front() {
                run.bytes -= old.stored_bytes();
                self.total_bytes -= old.stored_bytes();
                run.evicted += 1;
                if old.source == LogSource::Heartbeat
                    && !run.events.iter().any(|e| e.source == LogSource::Heartbeat)
                {
                    run.has_heartbeat = false;
                }
            } else {
                break;
            }
        }
        if !run.events.is_empty() {
            run.first_seq = run.events.front().map(|e| e.seq).unwrap_or(run.next_seq);
        }
        while self.total_bytes > MAX_LOG_TOTAL_BYTES {
            if !self.evict_oldest_run() {
                break;
            }
        }
        true
    }

    /// Drop the run whose last event is oldest, whole: the
    /// overall cap sheds complete runs, never a run's middle.
    /// False when the ring is empty.
    fn evict_oldest_run(&mut self) -> bool {
        let oldest = self
            .runs
            .iter()
            .min_by_key(|(_, run)| run.last_at)
            .map(|(id, _)| id.clone());
        if let Some(id) = oldest {
            if let Some(run) = self.runs.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(run.bytes);
                *self.dropped_evicted.entry(id).or_default() += run.evicted;
            }
            true
        } else {
            false
        }
    }

    /// Drop runs with no event for `LOG_RUN_TTL_SECS`.
    pub fn prune(&mut self, now: u64) {
        self.prune_expired(now);
    }

    fn prune_expired(&mut self, now: u64) {
        let expired: Vec<String> = self
            .runs
            .iter()
            .filter(|(_, run)| now.saturating_sub(run.last_at) >= LOG_RUN_TTL_SECS)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            if let Some(run) = self.runs.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(run.bytes);
                *self.dropped_evicted.entry(id).or_default() += run.evicted;
            }
        }
    }

    /// True when the ring holds any event for the run.
    pub fn contains(&self, run_id: &str) -> bool {
        self.runs.contains_key(run_id)
    }

    /// True when any surviving event for the run is a heartbeat
    /// event: the stream carries worker-reported steps, not just
    /// daemon-observed phases.
    pub fn has_heartbeat(&self, run_id: &str) -> bool {
        self.runs.get(run_id).is_some_and(|run| run.has_heartbeat)
    }

    /// How many runs the ring holds.
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// How many events the ring holds for the run: 0 when the run
    /// is unknown.
    pub fn event_count(&self, run_id: &str) -> usize {
        self.runs
            .get(run_id)
            .map(|run| run.events.len())
            .unwrap_or(0)
    }

    /// How many events this run id has evicted in total, whether
    /// the run is still held or was already dropped whole: the
    /// count survives the drop, so a gap response still reports
    /// what was lost instead of zero. A run id reused after a
    /// drop starts from zero (see `push`).
    pub fn evicted_for(&self, run_id: &str) -> u64 {
        let held = self.runs.get(run_id).map(|run| run.evicted).unwrap_or(0);
        held + self.dropped_evicted.get(run_id).copied().unwrap_or(0)
    }

    /// The latest sequence the run ever issued, when the ring
    /// still holds at least one of its events: the cursor a tail
    /// read starts from. `None` for an unknown run and for a run
    /// whose events are all gone — the caller then reads from
    /// the head, where the gap logic still applies.
    pub fn latest_seq(&self, run_id: &str) -> Option<u64> {
        self.runs
            .get(run_id)
            .filter(|run| !run.events.is_empty())
            .map(|run| run.next_seq.saturating_sub(1))
    }

    /// Read one run's stream past a cursor: the events with a
    /// sequence past `after`, oldest first, at most `limit`
    /// (clamped to `MAX_LOG_EVENTS_PER_RESPONSE`). `None` when
    /// the ring holds nothing for the run: unknown is not an
    /// empty success, and the caller says so with a gap.
    pub fn read(&self, run_id: &str, after: u64, limit: usize) -> Option<WorkerLogRead> {
        let run = self.runs.get(run_id)?;
        let limit = limit.clamp(1, MAX_LOG_EVENTS_PER_RESPONSE);
        let events: Vec<WorkerLogEvent> = run
            .events
            .iter()
            .filter(|e| e.seq > after)
            .take(limit)
            .cloned()
            .collect();
        let next = events.last().map(|e| e.seq).unwrap_or(after);
        // A gap when the reader missed evicted events: a stale
        // cursor behind the oldest retained event, a fresh read
        // on a stream that already evicted some, or a cursor at
        // or beyond the latest issued sequence — no future event
        // can ever have a higher sequence, so such a cursor
        // (reused from another run, say) would poll forever with
        // no signal. A cursor exactly at the oldest retained
        // event minus one missed nothing: the next event is the
        // one it wants. A cursor exactly at the last issued
        // sequence is caught up, not beyond: a later event still
        // arrives there.
        let gap = (after != 0 && after < run.first_seq.saturating_sub(1))
            || (after == 0 && run.evicted > 0)
            || after >= run.next_seq;
        Some(WorkerLogRead {
            events,
            next,
            gap,
            evicted: run.evicted,
        })
    }
}

/// One bounded read from a run's stream: the events past the
/// cursor, the cursor to resume from, whether the reader missed
/// events (eviction or a restart the ring never captured), and
/// how many events this run evicted in total.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerLogRead {
    pub events: Vec<WorkerLogEvent>,
    pub next: u64,
    pub gap: bool,
    pub evicted: u64,
}

/// The daemon-side observer that feeds the ring once per cycle
/// from the queue it already holds: no forge, provider, Podman,
/// or worktree read — only the entries' spawn records and lock
/// steps, which the heartbeat path and the executor already
/// maintain. A run's step changes become heartbeat events; a
/// spawn record appearing becomes a phase event; a spawn record
/// clearing becomes a terminal phase event. The observer never
/// blocks a cycle: it pushes through `try_lock` and skips the
/// cycle when the UI thread holds the ring.
#[derive(Debug)]
pub struct RunStepObserver {
    /// The last state seen per entry identity (package,
    /// instance): the run id, the lock step, and the content
    /// timestamp that proves the step advanced.
    last_seen: HashMap<(String, String), ObservedRun>,
    /// When this observer was born (epoch seconds): a run whose
    /// spawn predates it started under an earlier daemon, so its
    /// early events are unavailable and the stream says so.
    started_at: u64,
}

/// One entry's observed run state: the run id and the lock
/// content that last produced an event.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedRun {
    run_id: String,
    step: Option<String>,
    progress_at: String,
}

impl RunStepObserver {
    pub fn new(started_at: u64) -> Self {
        Self {
            last_seen: HashMap::new(),
            started_at,
        }
    }

    /// The safe detail for a step event, from the lock's
    /// progress refs: the branch project when one is recorded,
    /// else the gate tree, else nothing. Both are daemon-held
    /// identifiers, never worker output.
    fn detail(progress: &crate::queue::HandoffProgress) -> String {
        if let Some(branch) = &progress.branch_project {
            format!("branch {branch}")
        } else if let Some(tree) = &progress.gate_stamp_tree {
            format!("tree {tree}")
        } else {
            String::new()
        }
    }

    /// Observe one cycle's entries into the ring: spawn, step,
    /// and end events for every run the queue names. A contended
    /// ring lock skips the cycle silently — the next cycle
    /// re-observes from the same lock state, so at most one
    /// cycle's step changes coalesce, and nothing in the
    /// pipeline waits on the UI.
    pub fn observe(&mut self, entries: &[QueueEntry], ring: &Mutex<WorkerLogRing>, now: u64) {
        let Ok(mut ring) = ring.try_lock() else {
            return;
        };
        ring.prune(now);
        let mut seen: HashMap<(String, String), ObservedRun> = HashMap::new();
        for entry in entries {
            let Some(spawn) = &entry.spawn_record else {
                continue;
            };
            let key = (entry.package.clone(), entry.instance.clone());
            let step = entry.lock.as_ref().and_then(|lock| lock.step.clone());
            let progress_at = entry
                .lock
                .as_ref()
                .map(|lock| lock.progress_at.clone())
                .unwrap_or_default();
            let detail = entry
                .lock
                .as_ref()
                .map(|lock| Self::detail(&lock.progress))
                .unwrap_or_default();
            match self.last_seen.remove(&key) {
                None => {
                    // A run first seen already in progress
                    // started before this observer: its early
                    // events are unavailable, and the stream
                    // marks the gap instead of starting
                    // mid-run as if nothing was missed.
                    let started = spawn.started_at.parse::<u64>().unwrap_or(0);
                    if started < self.started_at {
                        ring.push(
                            &spawn.run_id,
                            "restart",
                            LogSeverity::Warning,
                            "log capture began after the run started; earlier events are unavailable",
                            LogSource::Phase,
                            now,
                        );
                    } else {
                        ring.push(
                            &spawn.run_id,
                            "spawned",
                            LogSeverity::Info,
                            &format!("worker spawned ({})", spawn.backend.as_str()),
                            LogSource::Phase,
                            now,
                        );
                    }
                    if let Some(step) = &step {
                        ring.push(
                            &spawn.run_id,
                            step,
                            LogSeverity::Info,
                            &detail,
                            LogSource::Heartbeat,
                            now,
                        );
                    }
                }
                Some(prior) if prior.run_id != spawn.run_id => {
                    // A replaced run: the old run ended without
                    // a terminal event of its own, so the
                    // stream closes it before the new run opens.
                    ring.push(
                        &prior.run_id,
                        "ended",
                        LogSeverity::Info,
                        &format!("run replaced by {}", spawn.run_id),
                        LogSource::Phase,
                        now,
                    );
                    ring.push(
                        &spawn.run_id,
                        "spawned",
                        LogSeverity::Info,
                        &format!("worker spawned ({})", spawn.backend.as_str()),
                        LogSource::Phase,
                        now,
                    );
                    if let Some(step) = &step {
                        ring.push(
                            &spawn.run_id,
                            step,
                            LogSeverity::Info,
                            &detail,
                            LogSource::Heartbeat,
                            now,
                        );
                    }
                }
                Some(prior) => {
                    if prior.step != step || prior.progress_at != progress_at {
                        if let Some(step) = &step {
                            ring.push(
                                &spawn.run_id,
                                step,
                                LogSeverity::Info,
                                &detail,
                                LogSource::Heartbeat,
                                now,
                            );
                        }
                    }
                }
            }
            seen.insert(
                key,
                ObservedRun {
                    run_id: spawn.run_id.clone(),
                    step,
                    progress_at,
                },
            );
        }
        // Runs the queue no longer names ended: the spawn record
        // cleared when the run was collected, reclaimed, or
        // escalated, and the entry status names which.
        for (key, prior) in self.last_seen.drain() {
            let status = entries
                .iter()
                .find(|e| e.package == key.0 && e.instance == key.1)
                .map(|e| e.status.as_str())
                .unwrap_or("gone");
            let (step, message) = match status {
                "done" => ("collected", "run collected: entry done".to_string()),
                "escalated" => ("ended", "run ended: entry escalated".to_string()),
                "pending" => ("reclaimed", "run reclaimed: entry pending".to_string()),
                _ => ("ended", format!("run ended: entry {status}")),
            };
            ring.push(
                &prior.run_id,
                step,
                LogSeverity::Info,
                &message,
                LogSource::Phase,
                now,
            );
        }
        self.last_seen = seen;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::queue::{ItemLock, QueueEntry, SpawnRecord, UpdateKind};
    use crate::target::Target;

    fn ring() -> WorkerLogRing {
        WorkerLogRing::new()
    }

    fn entry(
        package: &str,
        instance: &str,
        run_id: Option<&str>,
        step: Option<&str>,
    ) -> QueueEntry {
        let mut entry = QueueEntry::new(
            package,
            "1",
            "2",
            "factory",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.instance = instance.to_string();
        entry.status = "in_progress".to_string();
        if let Some(run_id) = run_id {
            entry.spawn_record = Some(SpawnRecord {
                run_id: run_id.to_string(),
                backend: crate::config::AgentBackend::Opencode,
                container_id: Some("container-1".to_string()),
                container_name: Some(format!("freshcrab-worker-{run_id}")),
                started_at: "1000".to_string(),
                workdir: "/tmp/run-1".to_string(),
                handover_path: None,
            });
        }
        if let Some(step) = step {
            let mut lock = ItemLock::new("daemon", 1000);
            lock.step = Some(step.to_string());
            lock.progress_at = "1000".to_string();
            entry.lock = Some(lock);
        }
        entry
    }

    #[test]
    fn push_and_read_round_trips_in_order() {
        let mut ring = ring();
        assert!(ring.push(
            "run-1",
            "spawned",
            LogSeverity::Info,
            "",
            LogSource::Phase,
            1000
        ));
        assert!(ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            "branch x",
            LogSource::Heartbeat,
            1001
        ));
        let read = ring.read("run-1", 0, 100).unwrap();
        assert_eq!(read.events.len(), 2);
        assert_eq!(read.events[0].seq, 1);
        assert_eq!(read.events[1].seq, 2);
        assert_eq!(read.next, 2);
        assert!(!read.gap);
        // Resume from the cursor: no duplicates.
        let resumed = ring.read("run-1", 2, 100).unwrap();
        assert!(resumed.events.is_empty());
        assert_eq!(resumed.next, 2);
        assert!(!resumed.gap);
    }

    #[test]
    fn unknown_run_reads_as_none_not_empty_success() {
        let ring = ring();
        assert!(ring.read("no-such-run", 0, 100).is_none());
        assert!(!ring.contains("no-such-run"));
    }

    #[test]
    fn invalid_steps_and_empty_run_ids_are_dropped() {
        let mut ring = ring();
        assert!(!ring.push(
            "run-1",
            "rm -rf /",
            LogSeverity::Info,
            "",
            LogSource::Phase,
            1000
        ));
        assert!(!ring.push("", "spawned", LogSeverity::Info, "", LogSource::Phase, 1000));
        assert!(!ring.push(
            "run-1",
            "spawned\nevil",
            LogSeverity::Info,
            "",
            LogSource::Phase,
            1000
        ));
        assert_eq!(ring.event_count("run-1"), 0);
        // Every heartbeat step and every phase step is accepted.
        for step in HEARTBEAT_STEPS {
            assert!(ring.push(
                "run-2",
                step,
                LogSeverity::Info,
                "",
                LogSource::Heartbeat,
                1000
            ));
        }
        for step in WORKER_LOG_PHASE_STEPS {
            assert!(ring.push("run-2", step, LogSeverity::Info, "", LogSource::Phase, 1000));
        }
    }

    #[test]
    fn rapid_output_evicts_oldest_and_flags_the_gap() {
        let mut ring = ring();
        for i in 0..(MAX_LOG_EVENTS_PER_RUN + 10) {
            assert!(ring.push(
                "run-1",
                "bump",
                LogSeverity::Info,
                "x",
                LogSource::Heartbeat,
                1000 + i as u64
            ));
        }
        assert_eq!(ring.event_count("run-1"), MAX_LOG_EVENTS_PER_RUN);
        let read = ring.read("run-1", 0, MAX_LOG_EVENTS_PER_RESPONSE).unwrap();
        assert!(read.gap);
        assert!(read.evicted > 0);
        assert_eq!(read.events[0].seq, 11);
        // A cursor exactly at the oldest retained event minus one
        // missed nothing.
        let fresh = ring.read("run-1", 10, MAX_LOG_EVENTS_PER_RESPONSE).unwrap();
        assert!(!fresh.gap);
        // A stale cursor behind the eviction flags the gap.
        let stale = ring.read("run-1", 5, MAX_LOG_EVENTS_PER_RESPONSE).unwrap();
        assert!(stale.gap);
    }

    #[test]
    fn a_cursor_beyond_the_latest_sequence_flags_the_gap() {
        let mut ring = ring();
        assert!(ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            "x",
            LogSource::Heartbeat,
            1000
        ));
        assert!(ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            "y",
            LogSource::Heartbeat,
            1001
        ));
        // Caught up exactly at the last issued sequence: nothing
        // new yet, and no gap — a later event still arrives here.
        let caught_up = ring.read("run-1", 2, 100).unwrap();
        assert!(caught_up.events.is_empty());
        assert!(!caught_up.gap);
        // One past the last issued sequence, and far beyond it:
        // no future event can ever have a higher sequence, so
        // the read flags the stale cursor instead of reading
        // clean.
        let beyond = ring.read("run-1", 3, 100).unwrap();
        assert!(beyond.events.is_empty());
        assert!(beyond.gap);
        let far = ring.read("run-1", 99, 100).unwrap();
        assert!(far.events.is_empty());
        assert!(far.gap);
    }

    #[test]
    fn whole_run_eviction_keeps_the_evicted_count() {
        let mut ring = ring();
        // Run-1 sheds 88 events to its per-run cap first.
        for i in 0..600u64 {
            assert!(ring.push(
                "run-1",
                "bump",
                LogSeverity::Info,
                "x",
                LogSource::Heartbeat,
                1000 + i
            ));
        }
        let read = ring.read("run-1", 0, 1).unwrap();
        assert_eq!(read.evicted, 88);
        // Fill the ring to its run cap, then one more run: the
        // oldest run goes whole, and its evicted count must
        // survive the drop — the endpoint still reports it.
        for n in 2..=64u64 {
            assert!(ring.push(
                &format!("run-{n}"),
                "bump",
                LogSeverity::Info,
                "x",
                LogSource::Heartbeat,
                2000
            ));
        }
        assert!(ring.push(
            "run-65",
            "bump",
            LogSeverity::Info,
            "x",
            LogSource::Heartbeat,
            2001
        ));
        assert!(!ring.contains("run-1"));
        assert_eq!(ring.evicted_for("run-1"), 88);
        // A run id reused after eviction starts clean: the old
        // count belongs to the dropped incarnation, not the new
        // one.
        assert!(ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            "x",
            LogSource::Heartbeat,
            2002
        ));
        assert_eq!(ring.evicted_for("run-1"), 0);
    }

    #[test]
    fn expiry_keeps_the_evicted_count() {
        let mut ring = ring();
        for i in 0..600u64 {
            assert!(ring.push(
                "run-1",
                "bump",
                LogSeverity::Info,
                "x",
                LogSource::Heartbeat,
                1000 + i
            ));
        }
        assert_eq!(ring.read("run-1", 0, 1).unwrap().evicted, 88);
        ring.prune(1000 + 599 + LOG_RUN_TTL_SECS + 1);
        assert!(!ring.contains("run-1"));
        assert_eq!(ring.evicted_for("run-1"), 88);
    }

    #[test]
    fn split_lines_and_hostile_strings_never_reach_the_record() {
        let mut ring = ring();
        assert!(ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            "first\nsecond\rthird\0<script>alert(1)</script>\u{202e}reversed\u{2066}isolated\u{200b}zero\u{feff}bom",
            LogSource::Heartbeat,
            1000
        ));
        let read = ring.read("run-1", 0, 100).unwrap();
        let message = &read.events[0].message;
        assert!(!message.contains('\n'));
        assert!(!message.contains('\r'));
        assert!(!message.contains('\0'));
        assert!(!message.contains("\u{202e}"));
        assert!(!message.contains("\u{2066}"));
        assert!(!message.contains("\u{200b}"));
        assert!(!message.contains("\u{feff}"));
        assert!(message.contains("\u{FFFD}"));
    }

    #[test]
    fn oversized_messages_are_capped() {
        let mut ring = ring();
        let big = "x".repeat(MAX_LOG_MESSAGE_CHARS + 1000);
        assert!(ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            &big,
            LogSource::Heartbeat,
            1000
        ));
        let read = ring.read("run-1", 0, 100).unwrap();
        assert_eq!(
            read.events[0].message.chars().count(),
            MAX_LOG_MESSAGE_CHARS
        );
    }

    #[test]
    fn per_run_byte_cap_evicts() {
        let mut ring = ring();
        let message = "y".repeat(MAX_LOG_MESSAGE_CHARS);
        for _ in 0..600 {
            ring.push(
                "run-1",
                "bump",
                LogSeverity::Info,
                &message,
                LogSource::Heartbeat,
                1000,
            );
        }
        let read = ring.read("run-1", 0, MAX_LOG_EVENTS_PER_RESPONSE).unwrap();
        assert!(read.evicted > 0);
        assert!(read.gap);
    }

    #[test]
    fn response_limit_is_clamped() {
        let mut ring = ring();
        for i in 0..10 {
            ring.push(
                "run-1",
                "bump",
                LogSeverity::Info,
                "",
                LogSource::Heartbeat,
                1000 + i,
            );
        }
        let read = ring.read("run-1", 0, 10_000).unwrap();
        assert_eq!(read.events.len(), 10);
        let limited = ring.read("run-1", 0, 3).unwrap();
        assert_eq!(limited.events.len(), 3);
        assert_eq!(limited.next, 3);
    }

    #[test]
    fn cursor_cannot_cross_runs() {
        let mut ring = ring();
        ring.push(
            "run-1",
            "bump",
            LogSeverity::Info,
            "one",
            LogSource::Heartbeat,
            1000,
        );
        ring.push(
            "run-2",
            "bump",
            LogSeverity::Info,
            "two",
            LogSource::Heartbeat,
            1000,
        );
        let read = ring.read("run-2", 0, 100).unwrap();
        assert_eq!(read.events.len(), 1);
        assert_eq!(read.events[0].message, "two");
        assert_eq!(read.events[0].run_id, "run-2");
    }

    #[test]
    fn expiry_forgets_finished_runs() {
        let mut ring = ring();
        ring.push(
            "run-1",
            "spawned",
            LogSeverity::Info,
            "",
            LogSource::Phase,
            1000,
        );
        ring.prune(1000 + LOG_RUN_TTL_SECS - 1);
        assert!(ring.contains("run-1"));
        ring.prune(1000 + LOG_RUN_TTL_SECS);
        assert!(!ring.contains("run-1"));
        assert!(ring.read("run-1", 0, 100).is_none());
    }

    #[test]
    fn observer_marks_a_mid_run_capture_as_restart() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let mut observer = RunStepObserver::new(2000);
        // The run started at 1000, before this observer: its early
        // events are unavailable, and the stream says so first.
        let entries = vec![entry("pkg", "", Some("run-1"), Some("bump"))];
        observer.observe(&entries, &mutex, 2000);
        let guard = mutex.lock().unwrap();
        let read = guard.read("run-1", 0, 100).unwrap();
        assert_eq!(read.events[0].step, "restart");
        assert_eq!(read.events[0].severity, LogSeverity::Warning);
        assert_eq!(read.events[1].step, "bump");
        assert_eq!(read.events[1].source, LogSource::Heartbeat);
    }

    #[test]
    fn observer_spawns_fresh_runs_and_tracks_step_changes() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let mut observer = RunStepObserver::new(500);
        // Spawned at 1000, after the observer was born: a clean
        // start, no restart marker.
        let entries = vec![entry("pkg", "", Some("run-1"), None)];
        observer.observe(&entries, &mutex, 1000);
        {
            let guard = mutex.lock().unwrap();
            let read = guard.read("run-1", 0, 100).unwrap();
            assert_eq!(read.events.len(), 1);
            assert_eq!(read.events[0].step, "spawned");
            assert!(!guard.has_heartbeat("run-1"));
        }
        // A step change becomes a heartbeat event; a repeat
        // observation of the same step adds nothing.
        let entries = vec![entry("pkg", "", Some("run-1"), Some("bump"))];
        observer.observe(&entries, &mutex, 1100);
        observer.observe(&entries, &mutex, 1200);
        let guard = mutex.lock().unwrap();
        let read = guard.read("run-1", 0, 100).unwrap();
        assert_eq!(read.events.len(), 2);
        assert_eq!(read.events[1].step, "bump");
        assert!(guard.has_heartbeat("run-1"));
    }

    #[test]
    fn observer_spawns_a_fresh_run_that_already_has_a_step() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let mut observer = RunStepObserver::new(500);
        // Spawned at 1000, after the observer was born, already
        // on a step at first sight: a clean start, not a restart
        // — the step disjunct must not mislabel a fast-starting
        // fresh run.
        let entries = vec![entry("pkg", "", Some("run-1"), Some("bump"))];
        observer.observe(&entries, &mutex, 1000);
        let guard = mutex.lock().unwrap();
        let read = guard.read("run-1", 0, 100).unwrap();
        assert_eq!(read.events.len(), 2);
        assert_eq!(read.events[0].step, "spawned");
        assert_eq!(read.events[1].step, "bump");
        assert!(guard.has_heartbeat("run-1"));
    }

    #[test]
    fn observer_records_board_working_phases_as_heartbeat_events() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let mut observer = RunStepObserver::new(500);
        // A run driven through `freshcrab event` board phases:
        // the phases ride the lock step, so the observer must
        // record them like any worker-reported step — dropping
        // them would leave the run phase-only while the worker
        // was visibly working.
        let entries = vec![entry("pkg", "", Some("run-1"), Some("gating"))];
        observer.observe(&entries, &mutex, 1000);
        let entries = vec![entry("pkg", "", Some("run-1"), Some("reviewing"))];
        observer.observe(&entries, &mutex, 1100);
        let entries = vec![entry("pkg", "", Some("run-1"), Some("fixing"))];
        observer.observe(&entries, &mutex, 1200);
        let entries = vec![entry("pkg", "", Some("run-1"), Some("updating"))];
        observer.observe(&entries, &mutex, 1300);
        let guard = mutex.lock().unwrap();
        let read = guard.read("run-1", 0, 100).unwrap();
        let steps: Vec<&str> = read.events.iter().map(|e| e.step.as_str()).collect();
        assert_eq!(
            steps,
            vec!["spawned", "gating", "reviewing", "fixing", "updating"]
        );
        assert!(read.events[1..]
            .iter()
            .all(|e| e.source == LogSource::Heartbeat));
        assert!(guard.has_heartbeat("run-1"));
    }

    #[test]
    fn observer_closes_a_replaced_run_and_opens_the_new_one() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let mut observer = RunStepObserver::new(500);
        observer.observe(
            &[entry("pkg", "", Some("run-1"), Some("bump"))],
            &mutex,
            1000,
        );
        observer.observe(
            &[entry("pkg", "", Some("run-2"), Some("bump"))],
            &mutex,
            1100,
        );
        let guard = mutex.lock().unwrap();
        let old = guard.read("run-1", 0, 100).unwrap();
        assert_eq!(old.events.last().unwrap().step, "ended");
        assert!(old.events.last().unwrap().message.contains("run-2"));
        let new = guard.read("run-2", 0, 100).unwrap();
        assert_eq!(new.events[0].step, "spawned");
    }

    #[test]
    fn observer_ends_a_cleared_spawn_by_entry_status() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let mut observer = RunStepObserver::new(500);
        observer.observe(
            &[entry("pkg", "", Some("run-1"), Some("bump"))],
            &mutex,
            1000,
        );
        let mut done = entry("pkg", "", None, None);
        done.status = "done".to_string();
        observer.observe(&[done], &mutex, 1100);
        let guard = mutex.lock().unwrap();
        let read = guard.read("run-1", 0, 100).unwrap();
        assert_eq!(read.events.last().unwrap().step, "collected");
    }

    #[test]
    fn observer_skips_a_contended_ring_without_blocking() {
        let mutex = Mutex::new(WorkerLogRing::new());
        let guard = mutex.lock().unwrap();
        let mut observer = RunStepObserver::new(500);
        // The ring is held: observation is skipped, not waited on.
        observer.observe(&[entry("pkg", "", Some("run-1"), None)], &mutex, 1000);
        drop(guard);
        // The next cycle re-observes from the same lock state.
        observer.observe(&[entry("pkg", "", Some("run-1"), None)], &mutex, 1100);
        let guard = mutex.lock().unwrap();
        assert!(guard.contains("run-1"));
    }
}
