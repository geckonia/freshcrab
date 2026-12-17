//! Queue: persistent state for packages awaiting an update, with dedup.
//!
//! The queue is the single store: one JSON file holds the updater
//! entries (one per package behind its upstream release) and the
//! review records (one per pull-request ref, see
//! `crate::review_queue::ReviewRecord`), under one lock, saved
//! atomically together. A queue entry tracks its status (pending /
//! in_progress / done / blocked / escalated). Before an entry is added,
//! the deduplication checks run: skip the package when the devel
//! project already has the new version, when an open submit request
//! already targets the package, or when a task for the package is
//! already in flight. When the open-SR check itself fails, the package
//! is skipped (fail-closed) rather than queued on an unchecked dedup.
//! The OBS-backed checkers live in the geectl OBS client; the queue
//! takes closures so the tests can inject fakes.
//!
//! In dry-run mode every mutation goes through the dry-run guard
//! (`crate::dry_run::DryRun`): the dedup rules are still evaluated (reads
//! run ungated) and the decision is printed (would-enqueue / would-skip
//! + reason); the queue stays unchanged.
//!
//! An escalated entry is parked with its reason and timestamp (see
//! `QueueEntry::escalation_reason`): re-adding the same update skips
//! the dedup checks and the re-escalation — the entry stays
//! escalated until a newer upstream version arrives (a new update) or a
//! human clears it.

use crate::cli::HEARTBEAT_STEPS;
use crate::config::{AgentBackend, Priority};
use crate::discovery::{LegOutcome, UnknownItem};
use crate::dry_run::DryRun;
use crate::gates::{record_gate_run, GateRecord, GateRun};
use crate::ident::{forge_of_backend, package_of_target};
use crate::notify::{EscalationMarker, Notifier, NotifyEvent};
use crate::review_queue::{
    cap_reached, compact_review_records, repair_review_records, ReviewRecord,
    TERMINAL_RETENTION_DAYS,
};
use crate::sources::ForgeKind;
use crate::target::{MaintenanceRoute, Target};
use crate::version::{compare_evr, is_newer};
use crate::waits::WaitState;
use crate::worker::{OcrVerdict, OcrVerdictKind};
use fs2::FileExt;
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs_name::valid_obs_name;
use percent_encoding::{utf8_percent_encode, AsciiSet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::path::Path;

pub const STATUSES: &[&str] = &["pending", "in_progress", "done", "blocked", "escalated"];

/// The board phases of the skill's batch board (`batch-status.py`,
/// #632): the phase vocabulary an external orchestrator records
/// through `freshcrab event`. The freshcrab projection of each
/// phase lives in `board_phase` / `record_external_event` — the
/// journal records the board phase, the entry status carries the
/// freshcrab state.
pub const BOARD_PHASES: &[&str] = &[
    "queued",
    "updating",
    "gating",
    "reviewing",
    "fixing",
    "ready-to-file",
    "filed",
    "landed",
    "forwarded",
    "blocked",
    "waiting-user",
];

/// The board phases an external event may write (#648): every
/// board phase except `filed` / `landed` / `forwarded`, which
/// the submitter and forward paths record, never an external
/// event. The help text and the usage errors name these, so an
/// orchestrator is never offered a phase the event refuses.
pub const BOARD_WRITABLE_PHASES: &[&str] = &[
    "queued",
    "updating",
    "gating",
    "reviewing",
    "fixing",
    "ready-to-file",
    "blocked",
    "waiting-user",
];

/// The working board phases: the ones that map onto an
/// `in_progress` entry with the lock's step carrying the phase.
pub const BOARD_WORKING_PHASES: &[&str] = &["updating", "gating", "reviewing", "fixing"];

/// The per-event text cap for `freshcrab event` fields (ask,
/// blocker, agent, event name): the board refuses text over 300
/// characters with exit 2, and freshcrab keeps the same bound so
/// an orchestrator's validation and freshcrab's agree.
pub const EVENT_TEXT_CAP: usize = 300;

/// How many journal events an entry keeps: the journal is
/// append-only in semantics — a new event never rewrites an old
/// one — but the store rewrites whole on every save, so the
/// journal is capped to keep the file bounded. The oldest events
/// drop first; the cap is per entry.
pub const QUEUE_EVENT_JOURNAL_CAP: usize = 200;

/// How many decision options an ask carries at most: a decision
/// question with more options than this is a list, not a question.
pub const EVENT_OPTIONS_CAP: usize = 10;

/// What kind of update a queue entry is. Security (CVE-driven) updates
/// rank above hotfixes, which rank above routine version bumps: the
/// dispatcher drains security entries first, then hotfixes (agent-found
/// small fixes, ordered ahead of the normal queue), then routine bumps
/// (see `docs/leap-and-cve.md`). The Factory path is routine-only; the
/// kind is carried so the ordering rule is in place when CVE-driven
/// entries arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateKind {
    #[default]
    Routine,
    Security,
    Hotfix,
}

impl UpdateKind {
    /// Ordering rank: security (0) before hotfix (1) before routine
    /// (2) — a hotfix is ordered ahead of the normal queue, behind
    /// security (see `docs/architecture.md`).
    fn rank(self) -> u8 {
        match self {
            UpdateKind::Security => 0,
            UpdateKind::Hotfix => 1,
            UpdateKind::Routine => 2,
        }
    }

    /// The priority class this kind dispatches as, before any
    /// config override (see `Config::effective_priority`).
    pub fn default_priority(self) -> Priority {
        match self {
            UpdateKind::Security => Priority::Security,
            UpdateKind::Hotfix => Priority::Hotfix,
            UpdateKind::Routine => Priority::Routine,
        }
    }

    /// The stable lowercase name the spawn-brief renderer writes
    /// for `{{kind}}` — `routine` / `security` / `hotfix`, never
    /// a Debug spelling, so a new variant cannot silently change
    /// the brief's wording. Matches the serde spelling
    /// (`rename_all = "lowercase"`).
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateKind::Routine => "routine",
            UpdateKind::Security => "security",
            UpdateKind::Hotfix => "hotfix",
        }
    }
}

/// The per-worker duration limit for an assignment lock (30
/// minutes): a worker that made no progress for this long is over
/// its limit — the lock is stale, however long it has been held.
pub const WORKER_LIMIT_SECS: u64 = 30 * 60;

/// The lock age at which the daemon reclaims an assignment (1
/// hour): a lock is reclaimable only when it is this old AND stale
/// (see `ItemLock::reclaimable`) — progress alone keeps a
/// long-held lock alive.
pub const RECLAIM_AFTER_SECS: u64 = 60 * 60;

/// One assignment lock on a queue item (updater entry or review
/// record): the daemon's item locking. A lock is taken when the
/// item is assigned to one executor and released when the item
/// leaves `in_progress` (see `Queue::set_status` and
/// `Queue::escalate` / `Queue::mark_filed`). Locks carry
/// timestamps: the per-worker duration limit is 30 minutes and the
/// daemon reclaims a lock after 1 hour — but staleness is judged by
/// progress, not wall-clock: an item whose worker reported progress
/// recently is working, not stuck, however long it has held the
/// lock (a long OBS build is working, not stuck). Content silence
/// is the same judgment on content instead of liveness: a lock
/// heartbeating with content unchanged for the reclaim window
/// escalates for human judgment — except while an updater entry
/// waits on the build step, which reports once when the OBS
/// build is submitted and has no content to report until the
/// build finishes (see `ItemLock::content_silent_updater`).
/// The exemption is updater-only: a review record never
/// legitimately waits on a build, so a review lock recorded
/// at the build step escalates like any other frozen step.
/// A lock whose
/// worker recorded a mutating action intent is never auto-reclaimed
/// into the queue: reclaim parks it for manual handling instead
/// (see `Queue::reclaim_stale`). A lock also carries the content
/// the holder has produced: the step reached and the artifact refs
/// (`step`, `progress`), with `progress_at` recording when the
/// content last changed — the heartbeat refreshes the progress
/// timestamp, a content report refreshes both.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ItemLock {
    /// The executor holding the lock (worker id).
    pub locked_by: String,
    /// When the lock was taken (epoch seconds, like `updated_at`).
    pub locked_at: String,
    /// When the holder last reported progress (epoch seconds).
    /// Updated by heartbeat; a lock with no progress for the
    /// worker limit is stale.
    pub last_progress_at: String,
    /// The mutating action the holder recorded before acting,
    /// as older queue files carry it (see `Queue::load`): the
    /// intent moved onto the entry, but an old file's lock may
    /// still carry one. Read on load and migrated onto the entry;
    /// never written (`skip_serializing`), so the next save drops
    /// it from the file. New code never sets it.
    #[serde(default, skip_serializing)]
    pub action_intent: Option<String>,
    /// The pipeline step the holder has reached (the step names
    /// the worker and the handoff already use: branch, bump,
    /// build, validate, file; the review stages use their stage
    /// names). None when the holder has taken the lock and
    /// reached no step yet.
    #[serde(default)]
    pub step: Option<String>,
    /// The durable artifact refs the holder has produced (branch
    /// project, gate-stamp tree key, pending filing): the content
    /// a re-spawned worker re-verifies instead of redoing. Empty
    /// when the holder has produced no refs yet.
    #[serde(default)]
    pub progress: HandoffProgress,
    /// When the content last changed (epoch seconds). A lock
    /// written before this field exists reads as content as old
    /// as the lock (see `progress_at_secs`).
    #[serde(default)]
    pub progress_at: String,
}

impl ItemLock {
    /// Take a lock for `executor` at `now` (epoch seconds).
    pub fn new(executor: &str, now: u64) -> Self {
        let at = now.to_string();
        ItemLock {
            locked_by: executor.to_string(),
            locked_at: at.clone(),
            last_progress_at: at.clone(),
            action_intent: None,
            // Content as old as the lock at take time: no step
            // reached, no refs produced yet.
            step: None,
            progress: HandoffProgress::default(),
            progress_at: at,
        }
    }

    /// True when the holder made no progress for the worker limit
    /// (30 minutes): stale, however long the lock has been held.
    /// An unreadable progress timestamp counts as no progress
    /// (fail-closed: it never blocks reclaim).
    pub fn is_stale(&self, now: u64) -> bool {
        let last = self.last_progress_at.parse::<u64>().unwrap_or(0);
        now.saturating_sub(last) >= WORKER_LIMIT_SECS
    }

    /// True when the lock is old enough to reclaim (held over 1
    /// hour) and stale (no progress for the worker limit).
    /// Progress alone keeps a long-held lock alive.
    pub fn reclaimable(&self, now: u64) -> bool {
        let taken = self.locked_at.parse::<u64>().unwrap_or(0);
        now.saturating_sub(taken) >= RECLAIM_AFTER_SECS && self.is_stale(now)
    }

    /// Report progress: refresh the progress timestamp, so a
    /// long-running worker is never reclaimed while it reports.
    /// A bare heartbeat refreshes the progress timestamp only;
    /// it never advances the content (see `report_content`).
    pub fn heartbeat(&mut self, now: u64) {
        self.last_progress_at = now.to_string();
    }

    /// Report content: record the step reached and the artifact
    /// refs produced, refreshing both the progress timestamp and
    /// the content timestamp. A report that carries no new content
    /// — nothing reported, or the step and refs already recorded —
    /// is still a heartbeat: it refreshes the progress timestamp
    /// only, so a timer keep-alive never erases the snapshot a
    /// re-spawned worker re-verifies and never advances the
    /// content timestamp the escalation watches. A report is
    /// what distinguishes "alive" from "advancing": the heartbeat proves liveness,
    /// the content proves resumability. Refs merge incrementally:
    /// a `None` report keeps the old `Some` (the worker reports
    /// what changed, never a full snapshot), and a `true`
    /// `pending_filing` sticks for the lock's lifetime — clearing
    /// it takes a fresh lock (the handoff to the submitter
    /// releases the lock, see `record_pending_filing`). A `None`
    /// step likewise keeps the recorded step. An identical re-report
    /// refreshes the progress timestamp only,
    /// like a heartbeat: it proves liveness, not new content, so
    /// `progress_at` does not advance.
    /// A report naming a step outside the fixed set
    /// (`HEARTBEAT_STEPS`) is likewise a heartbeat: the step names
    /// are fixed, so an unknown step refreshes the progress
    /// timestamp only and never advances the step, the refs, or
    /// the content timestamp.
    pub fn report_content(&mut self, step: Option<String>, progress: HandoffProgress, now: u64) {
        // An unknown step is heartbeat-only: only the fixed step
        // names advance content, so a free-text step from the
        // executor can never invent a pipeline stage or erase the
        // recorded one.
        let known = step.as_deref().is_none_or(|s| HEARTBEAT_STEPS.contains(&s));
        if !known {
            self.heartbeat(now);
            return;
        }
        let HandoffProgress {
            branch_project,
            gate_stamp_tree,
            pending_filing,
        } = progress;
        let merged = HandoffProgress {
            branch_project: branch_project.or_else(|| self.progress.branch_project.clone()),
            gate_stamp_tree: gate_stamp_tree.or_else(|| self.progress.gate_stamp_tree.clone()),
            pending_filing: self.progress.pending_filing || pending_filing,
        };
        let step = step.or_else(|| self.step.clone());
        if self.step == step && self.progress == merged {
            self.heartbeat(now);
            return;
        }
        self.step = step;
        self.progress = merged;
        let at = now.to_string();
        self.last_progress_at = at.clone();
        self.progress_at = at;
    }

    /// Merge heartbeat-owned fields from a lock read off disk into
    /// this lock, when the disk lock is the same lock (same holder,
    /// same take time) and its heartbeat fields are newer, or as new
    /// with different content: the stamps are second-resolution, so
    /// a same-second report still carries new content, and a strict
    /// newer-than drops it. The
    /// heartbeat CLI writes lock-free through the guarded save, so
    /// a daemon save must adopt what landed since the daemon's load
    /// instead of overwriting it with its stale copy: a bare
    /// heartbeat moves only `last_progress_at`; a content report
    /// moves `progress_at` with the step and refs that changed with
    /// it. Each ref moves only when the report carried it (`None`
    /// keeps the recorded value, like `report_content`), and
    /// `pending_filing` sticks once set — clearing it takes a fresh
    /// lock. A disk lock from another holder or take time is a
    /// different lock incarnation (re-taken after reclaim, or a
    /// hand edit): nothing merges, the daemon's lock wins. Returns
    /// true when any field was adopted.
    pub fn merge_heartbeat(&mut self, disk: &ItemLock) -> bool {
        if self.locked_by != disk.locked_by || self.locked_at != disk.locked_at {
            return false;
        }
        let secs = |s: &str| s.parse::<u64>().unwrap_or(0);
        let mut merged = false;
        // Same-second reports merge too: the stamps are
        // second-resolution, so two reports in one second carry the
        // same stamp with different content, and a strict `>` drops
        // the second one. The inequality is the guard against a
        // no-op re-merge of an identical report.
        if secs(&disk.last_progress_at) >= secs(&self.last_progress_at)
            && disk.last_progress_at != self.last_progress_at
        {
            self.last_progress_at = disk.last_progress_at.clone();
            merged = true;
        }
        if secs(&disk.progress_at) >= secs(&self.progress_at)
            && (disk.progress_at != self.progress_at
                || disk.step != self.step
                || disk.progress != self.progress)
        {
            self.progress_at = disk.progress_at.clone();
            if disk.step.is_some() {
                self.step = disk.step.clone();
            }
            if disk.progress.branch_project.is_some() {
                self.progress.branch_project = disk.progress.branch_project.clone();
            }
            if disk.progress.gate_stamp_tree.is_some() {
                self.progress.gate_stamp_tree = disk.progress.gate_stamp_tree.clone();
            }
            self.progress.pending_filing =
                self.progress.pending_filing || disk.progress.pending_filing;
            merged = true;
        }
        merged
    }

    /// Epoch seconds of the last content change. An unreadable or
    /// empty value reads as the lock-take time: a lock written
    /// before this field exists carries content as old as the lock.
    /// (Fail-closed toward "content as old as the lock", like
    /// `is_stale` treats an unreadable progress timestamp as no
    /// progress.)
    pub fn progress_at_secs(&self) -> u64 {
        self.progress_at
            .parse::<u64>()
            .unwrap_or_else(|_| self.locked_at.parse::<u64>().unwrap_or(0))
    }

    /// True when the holder is alive but not advancing: heartbeats
    /// continue (the lock is not stale) yet the content has not
    /// changed for the full reclaim window. A stale lock is not
    /// content-silent — reclaim owns it — and a lock whose content
    /// advanced recently is working, not stuck, however long the
    /// step runs. The recorded step is not exempt here: a lock
    /// frozen at the build step is content-silent under this
    /// predicate — the build wait is a legitimate wait only for
    /// an updater entry, never for a review record, so the
    /// exemption lives in `content_silent_updater`, not in this
    /// shared predicate (a review lock recorded at the build
    /// step, which the global heartbeat step validation
    /// accepts, must not evade escalation). The watchdog for a
    /// build waiter that died is liveness, not content: its
    /// heartbeats stop, the lock goes stale, reclaim owns it.
    pub fn content_silent(&self, now: u64) -> bool {
        !self.is_stale(now) && now.saturating_sub(self.progress_at_secs()) >= RECLAIM_AFTER_SECS
    }

    /// True when an updater entry's lock is alive but not
    /// advancing, with the build wait exempted: the build is
    /// reported once when the OBS build is submitted and the
    /// worker has no content to report until it finishes, so a
    /// healthy build longer than the window is working, not
    /// stuck. Updater-only: review stages never legitimately
    /// wait on a build, so review records read the shared
    /// `content_silent` without the exemption.
    pub fn content_silent_updater(&self, now: u64) -> bool {
        if self.step.as_deref() == Some("build") {
            return false;
        }
        self.content_silent(now)
    }

    /// The escalation reason for a lock whose content has not
    /// advanced for the reclaim window while heartbeats continue:
    /// the frozen step and the artifact refs the holder last
    /// reported, so the human triaging the escalation sees what
    /// the worker was doing and what it had produced. A lock
    /// that reached no step and produced no refs says so, never
    /// renders an empty field. An unreconciled action intent
    /// names it: the escalation drops the lock, so the reason is
    /// the only record that a mutating action may already have
    /// landed. The survival reclaim's park path names the same
    /// intent (see `reclaim_stale`). The intent arrives from the
    /// caller — it lives on the entry (or record), not the lock.
    pub fn content_silence_reason(&self, intent: Option<&str>) -> String {
        let mut parts: Vec<String> = Vec::new();
        match &self.step {
            Some(step) => parts.push(format!("frozen at step '{step}'")),
            None => parts.push("frozen before any step".to_string()),
        }
        if let Some(project) = &self.progress.branch_project {
            parts.push(format!("branch project {project}"));
        }
        if let Some(tree) = &self.progress.gate_stamp_tree {
            parts.push(format!("gate stamp tree {tree}"));
        }
        if self.progress.pending_filing {
            parts.push("filing pending".to_string());
        }
        if parts.len() == 1 {
            // Only the frozen-step part: no refs were recorded.
            parts.push("no refs recorded".to_string());
        }
        if let Some(intent) = intent {
            parts.push(format!("unreconciled action intent: {intent}"));
        }
        format!(
            "content unchanged for the reclaim window while heartbeating: {}",
            parts.join("; ")
        )
    }
}

/// Per-source state on a queue item: the values
/// `Queue::set_source_state` records. `Ok` (the source answered,
/// or a 404 / "no releases" answer, which is a fact, not a loss),
/// `Degraded` (the source lost some packages but served others),
/// `Lost` (the source answered nothing usable for this item).
/// The single definition lives here; `crate::discovery` re-exports
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceState {
    Ok,
    Degraded,
    Lost,
}

/// One reviewer-discovery bucket item: the pull-request
/// handle plus the package it targets, so the dispatch gate can
/// match contributor items to queued packages without re-reading
/// the forge. `package` is empty when the target repository does
/// not parse as `project/package` — the gate then never matches
/// it, and the item is only visible in the logged buckets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewerDiscoveryBucketItem {
    pub reference: String,
    pub package: String,
}

/// One instance's reviewer-discovery outcome: the leg
/// outcomes as typed `LegOutcome`s — stored as their leg strings
/// (`known`, `unknown: <reason>`, `truncated: <shown>`) — the
/// five buckets, the unreadable items, and the loud warnings.
/// Persisted so a partial read is durable state: a later run
/// never reads "nothing pending" from a leg that was UNKNOWN or
/// truncated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReviewerDiscoveryInstance {
    pub alias: String,
    pub user: String,
    #[serde(default = "missing_leg")]
    pub obs_leg: LegOutcome,
    #[serde(default = "missing_leg")]
    pub gitea_leg: LegOutcome,
    /// Queue files written before the GitHub/GitLab legs load as
    /// UNKNOWN here: no leg ran, so nothing pending was read from
    /// that forge.
    #[serde(default = "missing_leg")]
    pub github_leg: LegOutcome,
    #[serde(default = "missing_leg")]
    pub gitlab_leg: LegOutcome,
    #[serde(default)]
    pub bucket_a: Vec<ReviewerDiscoveryBucketItem>,
    #[serde(default)]
    pub bucket_b: Vec<ReviewerDiscoveryBucketItem>,
    #[serde(default)]
    pub bucket_c: Vec<ReviewerDiscoveryBucketItem>,
    /// Queue files written before the GitHub/GitLab legs load
    /// with empty buckets here.
    #[serde(default)]
    pub bucket_github: Vec<ReviewerDiscoveryBucketItem>,
    #[serde(default)]
    pub bucket_gitlab: Vec<ReviewerDiscoveryBucketItem>,
    /// Per-host GitHub legs: host → leg outcome.
    /// The single `github_leg` above stays the primary host's
    /// leg (the default host when one is configured, else the
    /// first configured host); queue files written before this
    /// field existed load with an empty map here.
    #[serde(default)]
    pub github_legs: BTreeMap<String, LegOutcome>,
    /// Per-host GitLab legs, as above.
    #[serde(default)]
    pub gitlab_legs: BTreeMap<String, LegOutcome>,
    /// Per-host GitHub buckets: host → that host's bucket items.
    #[serde(default)]
    pub bucket_github_by_host: BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
    /// Per-host GitLab buckets, as above.
    #[serde(default)]
    pub bucket_gitlab_by_host: BTreeMap<String, Vec<ReviewerDiscoveryBucketItem>>,
    /// One structured item per unreadable item: the handle plus
    /// its reason. The gate matches on the handle and the reason
    /// separately, never by parsing a rendered string.
    #[serde(default)]
    pub unknown_items: Vec<StoredUnknownItem>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// A leg outcome missing from a stored record: queue files
/// written before a leg existed load as UNKNOWN, never Known —
/// no leg ran, so nothing pending was read from that forge. The
/// Rust `Default` for a freshly built instance stays Known (a
/// leg that is not an arm of this deployment), like
/// `discovery::ReviewerDiscovery::default`; only a stored record
/// that lacks the field reads Unknown.
fn missing_leg() -> LegOutcome {
    LegOutcome::Unknown("no leg recorded".to_string())
}

impl ReviewerDiscoveryInstance {
    /// True when the stored record proves nothing pending: all
    /// four legs known, every per-host leg known, and no item
    /// unreadable. The single completeness judgment over the
    /// stored record — the pipeline and the gate read this, never
    /// a re-derived string comparison.
    pub fn is_complete(&self) -> bool {
        self.unknown_items.is_empty()
            && self.obs_leg.is_known()
            && self.gitea_leg.is_known()
            && self.github_leg.is_known()
            && self.gitlab_leg.is_known()
            && self.github_legs.values().all(|leg| leg.is_known())
            && self.gitlab_legs.values().all(|leg| leg.is_known())
    }
}

/// One unknown item as stored on a reviewer-discovery instance:
/// the handle plus its reason, structured — the gate matches on
/// the handle and the reason separately, never by parsing a
/// rendered string. Queue files written before the structured
/// form store `"<handle>: <reason>"` strings; those load through
/// the same fields (split on the first `": "` when the part
/// before it is a handle — spaceless and forge-prefixed, since
/// every handle carries one — and otherwise the whole string is
/// a bare reason with an empty handle, the instance-level form
/// whose reason itself carries `": "`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StoredUnknownItem {
    pub handle: String,
    pub reason: String,
}

impl StoredUnknownItem {
    /// Render the item the way the old string form spelled it,
    /// for log lines: `"<handle>: <reason>"`, or the bare reason
    /// when the item carries no handle (an instance-level
    /// unknown).
    pub fn render(&self) -> String {
        if self.handle.is_empty() {
            self.reason.clone()
        } else {
            format!("{}: {}", self.handle, self.reason)
        }
    }
}

impl<'de> Deserialize<'de> for StoredUnknownItem {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Structured { handle: String, reason: String },
            Rendered(String),
        }
        match Repr::deserialize(deserializer)? {
            Repr::Structured { handle, reason } => Ok(StoredUnknownItem { handle, reason }),
            // A handle never contains a space, and every
            // handle carries a forge prefix
            // (`ForgeKind::handle_prefix`): a pre-": " part with
            // a space, or without a forge prefix, is not a
            // handle — the whole string is a bare reason (an
            // instance-level unknown, whose rendered form carries
            // ": " inside the reason, `unscannable: detail`
            // included).
            Repr::Rendered(text) => match text.split_once(": ") {
                Some((handle, reason))
                    if !handle.contains(' ') && ForgeKind::has_handle_prefix(handle) =>
                {
                    Ok(StoredUnknownItem {
                        handle: handle.to_string(),
                        reason: reason.to_string(),
                    })
                }
                _ => Ok(StoredUnknownItem {
                    handle: String::new(),
                    reason: text,
                }),
            },
        }
    }
}

/// One item the reviewer discovery could not classify, kept on
/// the durable unknown-items list: never acted upon, never a
/// gate failure on its own, reported in the status view for
/// human review. `key` is the display identity — the instance
/// alias plus the forge handle (`production:obs:59129`,
/// `default:gitea:owner/repo#12`) — so the same request id on
/// two instances is two list entries. The key identifies one
/// (alias, handle) pair: `key_for` percent-encodes `:` in the
/// alias, so `a` plus handle `b:obs:1` keys as `a:b:obs:1`
/// while `a:b` plus handle `obs:1` keys as `a%3Ab:obs:1`.
/// `alias` is the owning instance, stored separately
/// so ownership, refresh and reclassification compare the
/// owner exactly instead of parsing the key. A record written
/// before the alias was stored loads with an empty alias and
/// is never retired by another instance's poll; it gains its
/// owner when a refresh spells its legacy key (see `key_for`).
/// `target` is the target
/// repository as listed (the unparsable string itself when the
/// target could not be split). `first_seen`/`last_seen` are ISO
/// instants; a listed item is reclassified on a fresh detail
/// read when it reappears, and leaves the list then — or, when it
/// carries its owner, retires when a complete poll no longer
/// lists it (see `Queue::merge_unknown_items`). A record with no
/// stored owner never retires (see `key_for`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownItemRecord {
    pub key: String,
    /// The owning instance alias, compared exactly wherever
    /// ownership matters (see `Queue::merge_unknown_items` and
    /// the gate's listed-unknown exemption). Defaults to empty
    /// for records written before it existed.
    #[serde(default)]
    pub alias: String,
    pub target: String,
    pub reason: String,
    pub first_seen: String,
    pub last_seen: String,
}

/// Bytes percent-encoded in an unknown-item key's alias part:
/// `:` would erase the alias/handle boundary, and `%` would
/// let a literal `%3A` alias collide with an escaped `:` —
/// everything else passes through, so keys for `:`-free
/// aliases are unchanged (`default:obs:1` stays `default:obs:1`).
const UNKNOWN_ITEM_KEY_ENCODE_SET: &AsciiSet = &AsciiSet::EMPTY.add(b'%').add(b':');

impl UnknownItemRecord {
    /// The display key for one instance's unknown item: the
    /// alias plus the forge handle, with `:` (and `%`) in the
    /// alias percent-encoded. The key is injective in (alias,
    /// handle) — two records share a key only when they are
    /// the same instance's same item — so the status view never
    /// shows two records under one key and a refresh never
    /// pins another instance's record. Records written before
    /// the escaping carry the old unescaped key; a refresh
    /// builds the new key and lists the item again under it.
    /// The old record retires on the next complete poll for
    /// its instance when it already carries its owner. A record
    /// with no stored owner is never retired by a poll (see
    /// `Queue::merge_unknown_items`): it lingers under its old
    /// key until a refresh spells that key and pins it to its
    /// instance.
    pub fn key_for(alias: &str, handle: &str) -> String {
        format!(
            "{}:{}",
            utf8_percent_encode(alias, UNKNOWN_ITEM_KEY_ENCODE_SET),
            handle
        )
    }
}

/// The latest reviewer-discovery run, one outcome per
/// scanned instance. A run replaces the record wholesale: the
/// buckets are a snapshot of the forge at `recorded_at`, never an
/// accumulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ReviewerDiscoveryRecord {
    pub recorded_at: String,
    #[serde(default)]
    pub instances: Vec<ReviewerDiscoveryInstance>,
    /// Queued (Factory) package names whose devel name could not
    /// be resolved this run: the scope may have dropped their
    /// contributor rows, so the dispatch gate fails those packages
    /// closed instead of filing over them. Queue files written
    /// before this field load with an empty list.
    #[serde(default)]
    pub unresolved_devel_packages: Vec<String>,
}

/// The submission baseline for the delta watch: the
/// last-seen state per handle, per leg — outgoing devel→Factory
/// submit requests, incoming requests into devel projects, and
/// the acting identity's own Gitea pull requests. The daemon diffs
/// the review records against this baseline on every run; the
/// baseline is a snapshot, replaced wholesale per run, never an
/// accumulation. States are the review-record statuses
/// (`open` | `triaged` | `actioned` | `escalated`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SubmissionBaseline {
    #[serde(default)]
    pub outgoing: BTreeMap<String, String>,
    #[serde(default)]
    pub incoming: BTreeMap<String, String>,
    #[serde(default)]
    pub prs: BTreeMap<String, String>,
    /// Instances whose legs were deferred when this baseline was
    /// established: their OBS (outgoing/incoming) or pull-request
    /// leg was unreadable that run, so their entries were never
    /// adopted — the first run that can read them adopts them
    /// silently instead of logging every pre-existing item as NEW.
    /// An instance leaves the set once its leg reads; a leg that
    /// fails after establishment keeps its old entries through
    /// the per-instance carry-forward instead, never re-entering
    /// the set. Queue files without these fields load with empty
    /// sets: a pre-fix baseline established every leg.
    #[serde(default)]
    pub deferred_obs: BTreeSet<String>,
    #[serde(default)]
    pub deferred_prs: BTreeSet<String>,
    pub updated_at: String,
}

/// One pool-stamp record: the daemon core's proof that a pool tree
/// is proven for one base, keyed by `gates::pool_stamp_key(tree, base)`
/// where `tree` is the gate stamp's tree key (the exact-tree identity
/// the daemon holds — the gate.sh sha256-over-md5s key — not a git
/// tree hash) and `base` is the filed PR base (the pool branch).
/// The pool route trusts no stamp this store does not hold:
/// `build_green` and `review_pass` are verdicts read from this
/// record, and a `true` not read from it is caller misuse (see
/// `crate::gates::PoolGateInput`). One record per key; recording
/// again replaces the verdicts. `recorded_at` is audit-only: no gate
/// or reclaim decision reads it — a stamp is trusted until replaced,
/// however old. A stale record for a dropped tree is inert: the
/// route looks up the current tree's key, never an old one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolStamp {
    pub key: String,
    pub build_green: bool,
    pub review_pass: bool,
    /// When the stamp was recorded (epoch seconds, like `updated_at`).
    pub recorded_at: String,
}

/// What `Queue::reclaim_stale` did: items with no mutating intent
/// went back to `pending` (`requeued`); items whose lock carried an
/// action intent were escalated for manual handling (`parked`) and
/// are never auto-retried.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReclaimReport {
    pub requeued: usize,
    pub parked: usize,
    /// Handover paths of the spawns the reclaim cleared, with the
    /// revoke reason each carries: the reclaim resolved the
    /// revoke against each path before clearing its spawn — a
    /// claimed file carries `revoked`, so the watcher closes the
    /// worker on sight, and a file still `requested` was removed,
    /// no worker having ever been spawned for it (issue #496). A
    /// permanently unreadable file reaches this list too, with
    /// the escalation reason: its spawn is cleared for triage
    /// even though the revoke errored. A path reaches this list
    /// only when its spawn was cleared; a completed or
    /// transiently unreadable file keeps its spawn instead.
    pub cleared_handover_paths: Vec<(String, String)>,
}

/// One deferred run-worktree cleanup: a Muse spawn whose cache
/// deletion could not finish when it was cleared (see
/// `Queue::clear_spawn_for`) — an unconfirmed handover, a failed
/// deletion, or a failed data-dir resolution. The reclaim sweep
/// retries it each cycle (see
/// `Queue::sweep_pending_target_cleanups`). Persisted with the
/// store, so a restart does not lose the deferral — the list is
/// daemon-owned, never written by the heartbeat CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingTargetCleanup {
    /// The run whose `target/` waits for deletion.
    pub run_id: String,
    /// The handover file proving the run's terminality: the
    /// sweep re-reads it (claimed variant first) each cycle.
    pub handover_path: String,
}

/// What one reclaim pass did, across both stores: the updater
/// queue and the review records. The startup reclaim and the
/// per-cycle reclaim are the same pass (`reclaim_for_cycle` in
/// `pipeline.rs`), so the one summary covers both callers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReclaimSummary {
    /// Queue entries requeued (their lock dropped).
    pub queue_requeued: usize,
    /// Queue entries parked (reclaimed with an unreconciled
    /// action intent — escalated, never auto-retried).
    pub queue_parked: usize,
    /// Review records requeued.
    pub review_requeued: usize,
    /// Review records parked.
    pub review_parked: usize,
    /// Queue entries escalated for content silence (alive but
    /// not advancing for the reclaim window — escalated for
    /// human judgment, never auto-retried).
    pub queue_content_silence: usize,
    /// Review records escalated for content silence.
    pub review_content_silence: usize,
}

/// The handoff caps: a handoff record is a summary, never a
/// transcript — the tried list keeps the last actions, and the
/// free-text fields are capped so one record cannot bloat the queue
/// store.
pub const HANDOFF_TRIED_CAP: usize = 8;
pub const HANDOFF_TEXT_CAP: usize = 2000;

/// The step name a testing-review decision answers: the fingerprint
/// for a held filing's review is
/// `testing-review:<filing tree>`, so the decision answers "this
/// tree, as reviewed" — never another tree, never a filing with no
/// tree. The approval value is the literal `approve` (see
/// [`QueueEntry::testing_review_approved`]).
pub const TESTING_REVIEW_STEP: &str = "testing-review";

/// The graduation step: the fingerprint `testing-graduation:<package>`
/// names the graduation question for a package — whether its
/// consecutive clean-GO streak makes it eligible and a human confirms
/// graduation.
pub const TESTING_GRADUATION_STEP: &str = "testing-graduation";

/// The graduation fingerprint for a package:
/// `testing-graduation:<package>` — the `freshcrab decide`
/// fingerprint that names the graduation question.
pub fn testing_graduation_fingerprint_for(package: &str) -> String {
    HandoffRecord::fingerprint_for(TESTING_GRADUATION_STEP, package)
}

/// The handoff step for a GO-with-nits verdict waiting on the OCR
/// fix loop: `ocr-review:<filing tree>`, so the decision
/// answers "these nits, on this tree" — never another tree, never
/// a filing with no tree. The waiver value is the literal `approve`
/// (see [`QueueEntry::ocr_nits_waived`]).
pub const OCR_REVIEW_STEP: &str = "ocr-review";

/// Truncate `text` to at most `HANDOFF_TEXT_CAP` characters.
fn truncate_handoff_text(text: &str) -> String {
    if text.chars().count() <= HANDOFF_TEXT_CAP {
        text.to_string()
    } else {
        text.chars().take(HANDOFF_TEXT_CAP).collect()
    }
}

/// The durable artifacts a re-spawned worker re-verifies instead of
/// redoing: refs, never contents. The branch project the work lives
/// in, the gate-stamp tree key the work was judged against, and
/// whether a filing was already handed to the submitter queue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct HandoffProgress {
    #[serde(default)]
    pub branch_project: Option<String>,
    #[serde(default)]
    pub gate_stamp_tree: Option<String>,
    #[serde(default)]
    pub pending_filing: bool,
}

impl HandoffProgress {
    /// The progress refs the entry itself carries: the gate stamp's
    /// tree key and whether a filing is pending. The branch project
    /// is not on the entry; the caller fills it when the plan
    /// resolved one.
    pub fn from_entry(entry: &QueueEntry) -> Self {
        HandoffProgress {
            branch_project: None,
            gate_stamp_tree: entry.gate_stamp.as_ref().map(|stamp| stamp.tree.clone()),
            pending_filing: entry.pending_filing.is_some(),
        }
    }

    /// The progress refs the lock carries: the raw snapshot a
    /// re-spawned worker re-verifies instead of redoing. Prefer
    /// `from_lock_with_entry` at escalation time, which falls back
    /// to the entry for fields the lock never recorded.
    pub fn from_lock(lock: &ItemLock) -> Self {
        lock.progress.clone()
    }

    /// The progress refs for an entry whose lock may carry content:
    /// the lock's snapshot with entry fallback. Fields the lock
    /// never recorded fall back to the entry-derived refs, so
    /// switching call sites from `from_entry` never drops the gate
    /// stamp or a pending filing the lock did not yet see. The
    /// branch project lives only on the lock (and the plan's
    /// override in `HandoffRecord::from_entry`); the entry carries
    /// none, so that leg keeps the lock's value.
    pub fn from_lock_with_entry(lock: &ItemLock, entry: &QueueEntry) -> Self {
        let entry_refs = Self::from_entry(entry);
        HandoffProgress {
            branch_project: lock
                .progress
                .branch_project
                .clone()
                .or(entry_refs.branch_project),
            gate_stamp_tree: lock
                .progress
                .gate_stamp_tree
                .clone()
                .or(entry_refs.gate_stamp_tree),
            pending_filing: lock.progress.pending_filing || entry_refs.pending_filing,
        }
    }
}

/// Which target a handoff record is for. One record, one path —
/// the kind is what tells the dispatcher and the reader which
/// target the escalation is for, and the re-spawn / escalate /
/// return transitions key on it where they differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum HandoffKind {
    /// A mechanical step hit unknown state and needs LLM judgment:
    /// the record is for the LLM worker, which takes it over with
    /// context (the re-spawn). When the re-spawn loop is exhausted,
    /// the human is the fallback.
    Llm,
    /// The LLM hit an unknown it cannot resolve and needs a human
    /// decision: the record is for the human, who answers it (the
    /// decision unparks the entry).
    #[default]
    Human,
}

/// What a worker hands forward when it stops mid-item: the target
/// the escalation is for, the step reached, the durable artifacts
/// (refs, not contents), the bounded list of actions tried at the
/// unknown (most recent first), the exact question with a pointer
/// to the full evidence, the fingerprint identifying this unknown
/// (step + question), and the remaining budget allocation in time
/// and tokens, so a re-spawned worker knows what it has left and
/// the dispatcher can refuse a re-spawn that cannot fit. The
/// record is a summary, never a transcript: the tried list is
/// capped at `HANDOFF_TRIED_CAP` and the free text at
/// `HANDOFF_TEXT_CAP`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffRecord {
    /// Which target the escalation is for (see [`HandoffKind`]).
    /// Records without the field read as `Human`: the escalation
    /// to a human is the original direction.
    #[serde(default)]
    pub kind: HandoffKind,
    pub step: String,
    #[serde(default)]
    pub progress: HandoffProgress,
    #[serde(default)]
    pub tried: Vec<String>,
    pub unknown: String,
    /// The decision options the ask offers, if any (#632): the
    /// choices the human picks between when answering the unknown
    /// (e.g. `["drop it", "ship a degraded package"]`). Empty
    /// when the escalation carries no options. Recorded by
    /// `freshcrab event --ask ... --options ...`; carried into
    /// the escalation notification alongside the ask.
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub evidence: String,
    pub fingerprint: String,
    pub attempt: u32,
    pub worker: String,
    pub at: String,
    /// Seconds left in the item's reclaim window when the record
    /// was written: the remainder of `RECLAIM_AFTER_SECS` from the
    /// lock's `locked_at`, not a fresh window per re-spawn — each
    /// re-spawn inherits what is left of the item's hour, so the
    /// loop cannot stretch one item across fresh hours. A
    /// re-spawned worker decays the stored remainder by the time
    /// since the record's `at` (see `from_entry`). None when the
    /// entry carried no lock to measure from.
    #[serde(default)]
    pub time_remaining_secs: Option<u64>,
    /// Raw tokens left in the observer's daily allowance when the
    /// record was written. None when uncapped or when no observer
    /// runs on this path. Written by the dispatcher, which owns the
    /// observer — the worker never fills it (see
    /// `with_tokens_remaining`).
    #[serde(default)]
    pub tokens_remaining: Option<u64>,
    /// Micro-dollars left in the observer's daily allowance when
    /// the record was written, beside `tokens_remaining`: the money
    /// allowance binds first when the model is expensive. None
    /// when uncapped or when no observer runs on this path (see
    /// `with_micros_remaining`).
    #[serde(default)]
    pub micros_remaining: Option<u64>,
}

impl HandoffRecord {
    /// Attach the decision options an ask offers (#632): the
    /// choices the human picks between. Capped at
    /// `EVENT_OPTIONS_CAP`; the text cap applies per option, like
    /// every other handoff text field.
    pub fn with_options(mut self, options: Vec<String>) -> Self {
        self.options = options
            .into_iter()
            .map(|o| truncate_handoff_text(&o))
            .take(EVENT_OPTIONS_CAP)
            .collect();
        self
    }

    /// The fingerprint for a step and a question: step + question,
    /// the identity of the unknown. A re-spawned worker hitting the
    /// same fingerprint is the same unknown again.
    pub fn fingerprint_for(step: &str, unknown: &str) -> String {
        format!(
            "{}:{}",
            truncate_handoff_text(step),
            truncate_handoff_text(unknown)
        )
    }

    // One argument per record field; the callers pass the full
    // record, and a builder would obscure the call sites.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        kind: HandoffKind,
        step: &str,
        progress: HandoffProgress,
        tried: Vec<String>,
        unknown: &str,
        evidence: &str,
        attempt: u32,
        worker: &str,
        time_remaining_secs: Option<u64>,
    ) -> Self {
        let unknown = truncate_handoff_text(unknown);
        let tried: Vec<String> = tried
            .into_iter()
            .map(|t| truncate_handoff_text(&t))
            .take(HANDOFF_TRIED_CAP)
            .collect();
        HandoffRecord {
            kind,
            step: truncate_handoff_text(step),
            progress,
            tried,
            unknown: unknown.clone(),
            options: Vec::new(),
            evidence: truncate_handoff_text(evidence),
            fingerprint: Self::fingerprint_for(step, &unknown),
            attempt,
            worker: truncate_handoff_text(worker),
            at: now_iso(),
            time_remaining_secs,
            tokens_remaining: None,
            micros_remaining: None,
        }
    }

    /// Stamp the tokens left in the observer's daily allowance onto
    /// the record. The dispatcher writes it at routing time — the
    /// worker never sees the observer — so the refuse decision reads
    /// the record, never the live observer.
    pub fn with_tokens_remaining(mut self, tokens_remaining: Option<u64>) -> Self {
        self.tokens_remaining = tokens_remaining;
        self
    }

    /// Stamp the micro-dollars left in the observer's daily
    /// allowance onto the record, beside `with_tokens_remaining`:
    /// the same routing-time write, the same refuse decision.
    pub fn with_micros_remaining(mut self, micros_remaining: Option<u64>) -> Self {
        self.micros_remaining = micros_remaining;
        self
    }

    /// Seconds left in the item's reclaim window from the entry's
    /// lock: the remainder of `RECLAIM_AFTER_SECS` from
    /// `locked_at` at `now`. None when the entry carries no lock;
    /// `Some(0)` when the lock's timestamp is unreadable (no time
    /// left, fail-closed) or the window already elapsed.
    fn time_remaining_from_lock(entry: &QueueEntry, now: u64) -> Option<u64> {
        let lock = entry.lock.as_ref()?;
        // An unreadable timestamp reads as taken at the epoch, so
        // the window already elapsed (fail-closed, like `is_stale`).
        let taken = lock.locked_at.parse::<u64>().unwrap_or(0);
        Some(RECLAIM_AFTER_SECS.saturating_sub(now.saturating_sub(taken)))
    }

    /// Build the record for an entry that stops at `step` with
    /// `unknown`: progress refs from the lock with entry fallback
    /// when the entry is locked (else from the entry), the branch
    /// project from the plan when one resolved, and the attempt number for
    /// this unknown — one past the stored record's attempt when the
    /// fingerprint matches (the same unknown again), saturating at
    /// the u32 ceiling, else the first attempt. The worker identity is the entry's lock holder when
    /// the entry is locked, else `worker`. The time remainder is the
    /// stored record's remainder decayed by the time since its
    /// `at`, else the remainder of the item's reclaim window from
    /// the lock; the tokens and micros remainders carry over from
    /// the stored record (the dispatcher refreshes both at routing
    /// time).
    pub fn from_entry(
        entry: &QueueEntry,
        kind: HandoffKind,
        step: &str,
        tried: Vec<String>,
        unknown: &str,
        evidence: &str,
        branch_project: Option<&str>,
    ) -> Self {
        let fingerprint = Self::fingerprint_for(step, unknown);
        let attempt = match &entry.handoff {
            Some(record) if record.fingerprint == fingerprint => record.attempt.saturating_add(1),
            _ => 1,
        };
        let mut progress = match &entry.lock {
            Some(lock) => HandoffProgress::from_lock_with_entry(lock, entry),
            None => HandoffProgress::from_entry(entry),
        };
        if let Some(branch) = branch_project {
            progress.branch_project = Some(branch.to_string());
        }
        let worker = entry
            .lock
            .as_ref()
            .map(|lock| lock.locked_by.clone())
            .unwrap_or_else(|| "worker".to_string());
        let now = now_unix();
        // The time remainder decays from the stored record's
        // remainder by the time since its `at` (an unreadable `at`
        // leaves no remainder, fail-closed); without a stored
        // remainder it is the remainder of the item's reclaim
        // window from the lock. The tokens and micros remainders
        // carry over from the stored record.
        let time_remaining_secs = match &entry.handoff {
            Some(record) => match record.time_remaining_secs {
                Some(left) => {
                    let elapsed = record
                        .at
                        .parse::<u64>()
                        .map_or(u64::MAX, |at| now.saturating_sub(at));
                    Some(left.saturating_sub(elapsed))
                }
                None => Self::time_remaining_from_lock(entry, now),
            },
            None => Self::time_remaining_from_lock(entry, now),
        };
        let tokens_remaining = entry
            .handoff
            .as_ref()
            .and_then(|record| record.tokens_remaining);
        let micros_remaining = entry
            .handoff
            .as_ref()
            .and_then(|record| record.micros_remaining);
        let mut record = Self::new(
            kind,
            step,
            progress,
            tried,
            unknown,
            evidence,
            attempt,
            &worker,
            time_remaining_secs,
        );
        record.tokens_remaining = tokens_remaining;
        record.micros_remaining = micros_remaining;
        record
    }
}

/// The answer that unblocks an escalated entry: the fingerprint of
/// the unknown it answers, the decision itself (a value where the
/// answer is one — approve / decline / a value — free text where it
/// is not), who decided, and when. For review items the
/// approval-evidence triple applies: the server-side review-event id
/// and the snapshot hash of the exact reviewed revision, with the
/// approver identity (`decided_by`) — without all three the decision
/// is not auditable evidence and authorizes no follow-up. A decision
/// persists until its unknown is resolved; it is cleared only when
/// the entry is refreshed with a new update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffDecision {
    pub fingerprint: String,
    pub decision: String,
    pub decided_by: String,
    pub decided_at: String,
    #[serde(default)]
    pub review_event_id: Option<String>,
    #[serde(default)]
    pub snapshot_hash: Option<String>,
}

impl HandoffDecision {
    pub fn new(
        fingerprint: &str,
        decision: &str,
        decided_by: &str,
        review_event_id: Option<String>,
        snapshot_hash: Option<String>,
    ) -> Self {
        HandoffDecision {
            fingerprint: truncate_handoff_text(fingerprint),
            // Operator free text: surrounding whitespace is not part
            // of the decision, so "approve " records as "approve".
            decision: truncate_handoff_text(decision.trim()),
            decided_by: truncate_handoff_text(decided_by),
            decided_at: now_iso(),
            review_event_id,
            snapshot_hash,
        }
    }
}

/// The record of a live-executor spawn on an entry: what the
/// agent was invoked with, so later cycles can collect or reclaim
/// it. Written by the spawn step; read by the collect step and
/// the reclaim integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnRecord {
    /// The run id: the agent session id, shared by the brief file,
    /// the completion file, and the container name.
    pub run_id: String,
    /// The backend the item runs on: which agent the spawn belongs
    /// to. Records written before the field existed load as
    /// `opencode` (serde default).
    #[serde(default)]
    pub backend: AgentBackend,
    /// The podman container id of the spawned worker container.
    /// `None` for the Muse backend, which runs no container.
    /// Old records carry the id as a string (serde default).
    #[serde(default)]
    pub container_id: Option<String>,
    /// The podman container name of the spawned worker container.
    /// `None` for the Muse backend, which runs no container.
    #[serde(default)]
    pub container_name: Option<String>,
    /// When the spawn happened (epoch seconds, like `updated_at`).
    pub started_at: String,
    /// The per-run workdir mounted into the container (the brief,
    /// the context file, and the completion file live here).
    pub workdir: String,
    /// The handover file the Muse backend wrote for this run
    /// (`<data-dir>/handover/<run_id>.json`); `None` for the
    /// opencode backend, which hands the agent a brief file
    /// instead. Records written before the field existed load
    /// with `None` (serde default).
    #[serde(default)]
    pub handover_path: Option<String>,
}

impl SpawnRecord {
    pub fn new(run_id: &str, container_id: &str, container_name: &str, workdir: &str) -> Self {
        SpawnRecord {
            run_id: run_id.to_string(),
            backend: AgentBackend::Opencode,
            container_id: Some(container_id.to_string()),
            container_name: Some(container_name.to_string()),
            started_at: now_iso(),
            workdir: workdir.to_string(),
            handover_path: None,
        }
    }

    /// A Muse-backend spawn: no container, the handover file is
    /// the spawn's record.
    pub fn new_muse(run_id: &str, handover_path: &str, workdir: &str) -> Self {
        SpawnRecord {
            run_id: run_id.to_string(),
            backend: AgentBackend::Muse,
            container_id: None,
            container_name: None,
            started_at: now_iso(),
            workdir: workdir.to_string(),
            handover_path: Some(handover_path.to_string()),
        }
    }

    /// An external-watcher spawn: no container, the handover
    /// file is the spawn's record — the same shape as a Muse
    /// spawn, with the backend naming the watcher that owns it.
    pub fn new_external(run_id: &str, handover_path: &str, workdir: &str) -> Self {
        SpawnRecord {
            run_id: run_id.to_string(),
            backend: AgentBackend::External,
            container_id: None,
            container_name: None,
            started_at: now_iso(),
            workdir: workdir.to_string(),
            handover_path: Some(handover_path.to_string()),
        }
    }

    /// The container running this spawn, when it has one: the id,
    /// else the name. The one id-else-name resolution: the
    /// live-executor consumers (the reclaim kill pass and the
    /// collect loop) read it instead of spelling the precedence
    /// per site. A Muse spawn carries neither, so it answers
    /// `None`. (`stop_spawn` reads `container_id` only,
    /// equivalent by construction: `new` always sets both and
    /// `new_muse` sets neither.)
    pub fn container(&self) -> Option<&str> {
        self.container_id
            .as_deref()
            .or(self.container_name.as_deref())
    }
}

/// One board event on a queue entry: the append-only per-entry
/// journal `freshcrab event` records and `status --json` / the web
/// UI read (#632). The fields are the board's (`batch-status.py`):
/// `time, item, from, to, event, agent, blocker, ask, next` — plus
/// `options`, the decision options an `--ask` carries, and
/// `instance`, because the entry identity is (package, instance).
/// The journal lives on the entry in the store (see
/// `QueueEntry::events`): the guarded save covers it atomically,
/// which a sidecar file could not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueEvent {
    pub time: String,
    pub package: String,
    #[serde(default)]
    pub instance: String,
    #[serde(default)]
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub event: String,
    #[serde(default)]
    pub agent: String,
    #[serde(default)]
    pub blocker: Option<String>,
    #[serde(default)]
    pub ask: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub next: Option<String>,
}

impl QueueEvent {
    /// A journal event stamped now, with the text fields empty:
    /// call sites fill `blocker`, `ask`, `options`, or `next`
    /// for the event they record.
    pub fn now(
        package: &str,
        instance: &str,
        from: &str,
        to: &str,
        event: &str,
        agent: &str,
    ) -> Self {
        QueueEvent {
            time: now_iso(),
            package: package.to_string(),
            instance: instance.to_string(),
            from: from.to_string(),
            to: to.to_string(),
            event: event.to_string(),
            agent: agent.to_string(),
            blocker: None,
            ask: None,
            options: Vec::new(),
            next: None,
        }
    }
}

/// One external board event, as `freshcrab event` records it
/// (#632): the CLI's parsed arguments for
/// `Queue::record_external_event`. `to` is a board phase
/// (`BOARD_PHASES`); `agent` is the worker recording the event
/// ("external" when the CLI gets no --agent); `event` is the
/// event name printed in the board's line (default "transition");
/// `factory_version` / `upstream_version` are only used when a
/// `queued` event creates the entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalEvent {
    pub to: String,
    pub agent: String,
    pub event: String,
    pub blocker: Option<String>,
    pub ask: Option<String>,
    pub options: Vec<String>,
    pub factory_version: Option<String>,
    pub upstream_version: Option<String>,
}

/// One queued update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueEntry {
    pub package: String,
    /// The review instance this entry's work belongs to (the forge
    /// instance the graded record came from, e.g. `default`): the
    /// entry identity is (package, instance), so two fix-work
    /// entries for the same package on different instances are
    /// different work items and never collapse onto one entry (see
    /// `matches_work_item`). Empty for entries the fix-work router
    /// did not stamp -- every Routine entry and every queue file
    /// written before this field existed, which load with "".
    #[serde(default)]
    pub instance: String,
    pub factory_version: String,
    pub upstream_version: String,
    /// The collector that confirmed the upstream version.
    #[serde(default)]
    pub source: String,
    pub status: String,
    /// The distribution this update is for.
    #[serde(default)]
    pub target: Target,
    /// Routine version bump or security (CVE-driven) update.
    #[serde(default)]
    pub kind: UpdateKind,
    /// The assignment lock for this entry (the daemon's item
    /// locking): who holds it, since when, and when it last made
    /// progress. None when unassigned. Queue files without a `lock`
    /// field load with `None`.
    #[serde(default)]
    pub lock: Option<ItemLock>,
    /// The mutating action the lock holder recorded before acting
    /// (e.g. `file SR 1401757 for foo`): the durable record of a
    /// possibly-landed write. It lives on the entry, not on the
    /// lock: unlocking, leaving `in_progress`, or escalating must
    /// never lose the only guard against re-committing the action.
    /// Only a reconciled action (`mark_filed`) or an explicit
    /// clear (`clear_action_intent_for`) drops it. None for
    /// read-only work. Queue files without an `action_intent`
    /// field load with `None`.
    #[serde(default)]
    pub action_intent: Option<String>,
    /// How many times this entry was assigned to a worker. Survives
    /// reclaim: an already-attempted entry is prioritised in the
    /// processing schedule (it has partial work/state). Reset only
    /// when the entry is refreshed with a new update.
    #[serde(default)]
    pub attempts: u32,
    /// The per-source state for this entry (discovery): the last
    /// state each source reported for the package (`Ok` / `Degraded`
    /// / `Lost`). Queue files without a `source_states` field load
    /// with an empty map.
    #[serde(default)]
    pub source_states: BTreeMap<String, SourceState>,
    /// The bounded-wait state for this entry: the last
    /// build verdict, when to check again, and why. None when the
    /// entry is not waiting. Queue files without a `wait` field load
    /// with `None`.
    #[serde(default)]
    pub wait: Option<WaitState>,
    /// The OBS submit-request id filed for this entry, if any. Set by
    /// the dispatcher when the SR is filed; used to count SRs filed
    /// today for the daily cap. Queue files without an `sr_id` field load with `None`.
    #[serde(default)]
    pub sr_id: Option<String>,
    /// When the SR was filed (epoch seconds, like `updated_at`).
    /// Set by `mark_filed_for` alongside `sr_id`; read by
    /// `srs_filed_on_day` for the daily cap. No store write touches
    /// it, so a later write to a filed entry cannot re-date its
    /// filing the way `updated_at` could. Cleared with `sr_id`
    /// when the entry is refreshed. Queue files without a
    /// `filed_at` field load with `None`: a filing recorded before
    /// this field existed counts through the `filed` decision the
    /// submitter records alongside every filing, never through
    /// this field.
    #[serde(default)]
    pub filed_at: Option<String>,
    /// CVE ids this entry fixes (security entries). Empty for routine
    /// bumps. Stored as strings; the worker parses them with
    /// `CveId::parse`. Queue files without a `cves` field load with an empty list.
    #[serde(default)]
    pub cves: Vec<String>,
    /// Why this entry was escalated to a human, if it was. Persisted
    /// with the entry, so triage reads it from the entry, and so a
    /// re-run skips re-escalating the same update: an escalated entry stays
    /// parked until a newer upstream version arrives. Queue files without an `escalation_reason` field load with `None`.
    #[serde(default)]
    pub escalation_reason: Option<String>,
    /// When the entry was escalated (epoch seconds, like `updated_at`).
    /// Queue files without an `escalated_at` field load with `None`.
    #[serde(default)]
    pub escalated_at: Option<String>,
    /// The handoff record the worker left when it stopped mid-item
    /// (stuck or failed): the step reached, the progress refs, the
    /// tried actions, and the unknown with its fingerprint. None
    /// until a worker stops mid-item. Queue files without a
    /// `handoff` field load with `None`.
    #[serde(default)]
    pub handoff: Option<HandoffRecord>,
    /// The human decision answering the handoff's unknown, if one
    /// was recorded: the entry unparks on it (see
    /// `Queue::record_handoff_decision`). None until a decision is
    /// recorded. Queue files without a `handoff_decision` field load
    /// with `None`.
    #[serde(default)]
    pub handoff_decision: Option<HandoffDecision>,
    /// The human's answer to the graduation question
    /// (`testing-graduation:<package>`):
    /// recorded by `Queue::record_graduation_decision`, never by
    /// the filing-review path. A separate slot from
    /// `handoff_decision` — a graduation answer must never disturb
    /// the streak replay guard, which reads the filing-review slot
    /// (a graduation "not yet" once overwrote a recorded approve
    /// and let one clean-GO run count twice toward the streak).
    /// The audit trail for the graduation: it survives a refresh
    /// like `testing_graduated` (the flag it caused), and a later
    /// graduation decision is refused once graduated, so the
    /// recorded answer is never overwritten. Queue files without a
    /// `graduation_decision` field load with `None`.
    #[serde(default)]
    pub graduation_decision: Option<HandoffDecision>,
    /// The pre-submit stamp for this entry's tree (gate.sh): the exact
    /// tree a GREEN run judged, with its separable review, build and
    /// RPM-check sub-records. None until a GREEN run stamps the tree;
    /// a red run deletes it. Queue files without a `gate_stamp` field
    /// load with `None`. This is the gate.sh stamp, not the pool
    /// stamp: the pool-stamp record keyed by `pool_stamp_key` is a
    /// separate record the daemon core owns (see `src/gates.rs`).
    #[serde(default)]
    pub gate_stamp: Option<GateStamp>,
    /// The OCR verdict recorded beside the filing:
    /// the independent verdict on the exact final diff, bound to
    /// the gate-stamp tree key it judged. None until the dispatcher
    /// records the worker's verdict with the filing; a tree move
    /// clears it with the stamp it judged. Queue files without an
    /// `ocr_verdict` field load with `None`.
    #[serde(default)]
    pub ocr_verdict: Option<OcrVerdict>,
    /// The filing the worker built and handed to the submitter queue:
    /// the SR payload (or maintenance target) the
    /// submitter files, as plain data — geectl's payload types
    /// carry no serde shape, so the parts are stored, never the
    /// payload. None until the worker hands a filing over; the
    /// submitter clears it when the filing lands (see
    /// `Queue::mark_filed`, which also clears it) or when the entry
    /// is refreshed. Queue files without a `pending_filing` field
    /// load with `None`.
    #[serde(default)]
    pub pending_filing: Option<PendingFiling>,
    /// Testing-mode hold mark: the filing was recorded in a testing
    /// run (or held by the submitter in one) and stays held for
    /// human review even when the daemon later runs live — a reload
    /// or a mode flip never turns a held filing into a live one.
    /// Queue files without a `testing` field load with `false`.
    #[serde(default)]
    pub testing: bool,
    /// Consecutive human-approved testing runs for this entry with a
    /// clean GO verdict: the confidence
    /// instrument for per-package graduation. A decline resets it to
    /// zero, a NO-GO verdict resets it, and an approve on a run
    /// without a clean GO leaves it unchanged. Queue files without
    /// this field load with 0.
    #[serde(default)]
    pub testing_graduation_streak: u32,
    /// Whether a human confirmed this package's graduation: the
    /// entry files live in a testing run while every other package
    /// is still held. Set only by the graduation decision, never
    /// automatically; survives a refresh (a new update does not
    /// un-graduate the package). A later decline resets the streak
    /// but does not revoke graduation. Queue files without this
    /// field load with `false`.
    #[serde(default)]
    pub testing_graduated: bool,
    /// The live-executor spawn record: what the agent was invoked
    /// with (run id, container id and name, start time, per-run
    /// workdir), so later cycles can collect or reclaim it.
    /// Written by the spawn step.
    /// None until the executor spawns an agent for this entry.
    /// Queue files without a `spawn_record` field load with `None`.
    #[serde(default)]
    pub spawn_record: Option<SpawnRecord>,
    /// When the daemon last revoked this entry's handover (epoch
    /// seconds, like `updated_at`): the start of the bounded
    /// attestation window a fresh revoke keeps open (see
    /// `ATTESTATION_WINDOW_SECS`). A completion landing just after
    /// the revoke probe still reaches collect while the window
    /// runs; past it the spawn may be cleared. Set by reclaim on
    /// the first park after a revoke with no sidecar, cleared
    /// whenever the spawn is cleared or replaced. None when the
    /// handover was never revoked or no spawn is recorded.
    /// Queue files without a `revoked_at` field load with `None`.
    #[serde(default)]
    pub revoked_at: Option<String>,
    /// The append-only per-entry event journal (#632): board
    /// transitions recorded through `freshcrab event`, escalations,
    /// decisions, and claims, oldest first, capped at
    /// `QUEUE_EVENT_JOURNAL_CAP`. Empty on entries that predate
    /// the journal; omitted from the serialized store while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<QueueEvent>,
    /// The durable "one notification per decision" marker (#632):
    /// the escalation the notifier confirmed delivered, as the
    /// reason, fingerprint and options in separate fields. The
    /// in-memory dedup covers one run; this marker covers daemon
    /// restarts — a re-escalation with the same marker notifies
    /// nothing, a new unknown or changed options re-notify.
    /// Cleared when a decision
    /// unparks the entry. None on entries never escalated since
    /// this field landed; omitted from the serialized store
    /// while none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_notified: Option<EscalationMarker>,
    /// The outstanding escalation notification: the escalation
    /// the notifier recorded but has not confirmed delivered,
    /// as the reason, fingerprint and options in separate fields
    /// — the same marker as `escalation_notified`. The marker moves
    /// from here to `escalation_notified` only when a flush
    /// confirms delivery (see `promote_delivered_notifications`):
    /// a failed send leaves it here, so the next run re-sends
    /// it instead of suppressing the retry. None when nothing
    /// is outstanding; omitted from the serialized store
    /// while none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation_pending: Option<EscalationMarker>,
    pub created_at: String,
    pub updated_at: String,
}

/// A filing the worker built and handed to the submitter queue: the
/// payload parts, as plain data, for the submitter to rebuild the
/// geectl payload at filing time and file through the gateway. The
/// `tree` is the gate-stamp tree key the filing was built from: the
/// submitter files only when the entry's stamp is still GREEN for
/// that exact tree (the submitter's `stamp_proves_tree` check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingFiling {
    /// `submit` (an SR to the devel project), `maintenance-obs` (an
    /// OBS maintenance incident), or `maintenance-gitea` (a Gitea
    /// pull request to a pool repo).
    pub kind: String,
    /// The project the filing comes from (the branch project for a
    /// submit, the maintenance branch for an incident).
    pub source_project: String,
    /// The packages in the source project, one action each.
    pub source_packages: Vec<String>,
    /// The project the filing targets (the devel project, the
    /// maintenance project, or the pool repo's project for Gitea —
    /// see the `gitea_*` fields for the Gitea target).
    pub target_project: String,
    /// The maintained product the incident releases into, if any
    /// (`maintenance-obs` only).
    #[serde(default)]
    pub target_releaseproject: Option<String>,
    /// The filing description text (the SR description, the incident
    /// description, or the pull-request body for Gitea).
    pub description: String,
    /// The one `.changes` entry for this submission (`submit` only).
    #[serde(default)]
    pub changes_entry: String,
    /// The CVEs this submission claims to fix (`submit` only).
    #[serde(default)]
    pub cves: Vec<String>,
    /// The gate-stamp tree key the filing was built from.
    pub tree: String,
    /// The Gitea target (`maintenance-gitea` only): the repo owner
    /// and name, and the pull-request head, base, and title.
    #[serde(default)]
    pub gitea_owner: Option<String>,
    #[serde(default)]
    pub gitea_repo: Option<String>,
    #[serde(default)]
    pub gitea_head: Option<String>,
    #[serde(default)]
    pub gitea_base: Option<String>,
    #[serde(default)]
    pub gitea_title: Option<String>,
    /// Epoch seconds before which the submitter must not retry this
    /// filing (a failed filing attempt backs off an hour). None
    /// means no backoff: the submitter tries it every cycle.
    #[serde(default)]
    pub retry_after: Option<String>,
    /// The validator rule refusing this filing, and how many cycles
    /// in a row it has refused it (#563 item 4): a validator
    /// refusal is deterministic — the same filing refuses
    /// identically every hour until the package content changes —
    /// so after the third consecutive refusal the submitter
    /// escalates instead of retrying. Both default to no streak; a
    /// fresh filing carries none, and `record_pending_filing_for`
    /// preserves a live streak across the worker's rebuild (same
    /// tree only).
    #[serde(default)]
    pub validator_refusal_rule: Option<String>,
    #[serde(default)]
    pub validator_refusal_count: u32,
}

/// The pre-submit stamp (gate.sh) for one queued update: the exact
/// tree a GREEN run judged, with the review, build and RPM-check as
/// separable sub-records. A rerun of the same tree keeps all three; a
/// tree that differs only in `*.changes` keeps the build and the
/// RPM-check (marked `carried` with the old tree) but never the
/// review; any other difference starts a fresh stamp. A red run
/// deletes the stamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateStamp {
    /// The tree key: sha256 over `<md5>  <name>\n` per file, names
    /// sorted (gate.sh `key()`). The skill's gate.sh stamp is the
    /// source of truth for this key: the stamp gate.sh records
    /// for a tree names it, and this computation is the same
    /// algorithm, pinned by the test vectors to the pinned skill
    /// version (Dockerfile `PACKAGING_SKILL_TAG`). A skill worker
    /// takes the key from the stamp, never a recomputation.
    pub tree: String,
    /// The file md5s the tree covers (name -> md5; no `_link`, no
    /// `_service:*` — a missing file reads `"-"` and stays in the
    /// map, hashed like any other line; `record_gate_green` only
    /// refuses a map with no present file at all).
    #[serde(default)]
    pub files: BTreeMap<String, String>,
    /// The change review recorded for this tree (gate.sh `--review`):
    /// binary PASS, bound to the tree.
    #[serde(default)]
    pub review: Option<GateReview>,
    /// The build recorded for this tree.
    #[serde(default)]
    pub build: Option<GateBuild>,
    /// The shipped-binary (RPM) check recorded for this tree.
    #[serde(default)]
    pub rpms: Option<GateRpms>,
    /// When the stamp was recorded (epoch seconds, like `updated_at`).
    pub recorded_at: String,
}

/// The change review on a stamped tree (gate.sh `--review`): binary
/// PASS, bound to the tree key it names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateReview {
    /// Always `PASS`: the own-change review is binary.
    pub verdict: String,
    /// sha256 of the review file as recorded.
    pub sha256: String,
    /// When the review was recorded (epoch seconds, like `updated_at`).
    pub recorded_at: String,
}

/// The build recorded for a stamped tree: a local build log, or
/// OBS's build of the committed tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateBuild {
    /// `log` (a local build log) or `obs` (OBS's build of the
    /// committed tree). Only those two kinds are valid: see
    /// [`GateBuild::is_valid_kind`].
    pub kind: String,
    /// The tree the build was carried from, when a `.changes`-only
    /// diff carried it (first 12 hex chars of the old tree key).
    /// Empty when the build was recorded for this tree directly.
    /// A carried build still proves the build half for the new
    /// tree: the build was of the same tree except `.changes`,
    /// which does not affect the build (the review, unlike the
    /// build, is never carried).
    #[serde(default)]
    pub carried: String,
    /// When the build was recorded (epoch seconds, like `updated_at`).
    pub recorded_at: String,
}

impl GateBuild {
    /// True only for the two kinds a build record may carry: `log`
    /// (a local build log) or `obs` (OBS's build of the committed
    /// tree). Any other kind — including one hand-edited into the
    /// store — is not a build proof: the pool gate reads it as
    /// not-green, and [`QueueEntry::record_gate_build`] refuses
    /// to record it.
    pub fn is_valid_kind(kind: &str) -> bool {
        matches!(kind, "log" | "obs")
    }
}

/// The shipped-binary (RPM) check recorded for a stamped tree
/// (gate.sh `--rpms DIR`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateRpms {
    /// The directory the shipped RPMs were checked from.
    pub dir: String,
    /// The tree the check was carried from, when a `.changes`-only
    /// diff carried it (first 12 hex chars of the old tree key).
    /// Empty when the check was recorded for this tree directly.
    #[serde(default)]
    pub carried: String,
    /// When the check was recorded (epoch seconds, like `updated_at`).
    pub recorded_at: String,
}

/// The recorded OCR verdict's standing for a filing's tree: the
/// classification the submitter's verdict leg and the
/// held-filings listing share, so the two verdicts agree on the
/// verdict dimension. A verdict on another tree never binds this
/// filing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictProof {
    /// A clean GO verdict for this tree: zero findings.
    CleanGo,
    /// A GO verdict for this tree carrying only nits: the filing
    /// waits for the fix loop instead of filing.
    GoWithNits,
    /// A NO-GO verdict for this tree: the filing is refused.
    NoGo,
    /// No verdict recorded at all.
    NoVerdict,
    /// A verdict is recorded, but for another tree.
    WrongTree,
}

/// Whether a testing hold still withholds its filing:
/// the hold applies while it is recorded and no release lifts
/// it — neither an exact approval for the held tree nor a
/// graduation release. The one hold-release rule, read by the
/// direct leg (whose "held" is the testing-mode condition, via
/// `QueueEntry::testing_hold_applies`) and the forward leg (whose
/// "held" is the sticky mark), so a new release leg lands once
/// instead of once per filing kind.
pub(crate) fn testing_hold_withholds(held: bool, approved: bool, released: bool) -> bool {
    held && !approved && !released
}

/// Whether graduation releases a testing hold: a graduated
/// package files live, unless its current tree was declined. The one
/// graduation-release conjunction, read by the direct leg (whose
/// graduation lives on the entry) and the forward leg (whose
/// graduation lives on the entry found through the record), so the
/// declined-tree carve-out changes once, in one place.
pub(crate) fn graduation_releases(graduated: bool, declined: bool) -> bool {
    graduated && !declined
}

impl QueueEntry {
    pub fn new(
        package: &str,
        factory_version: &str,
        upstream_version: &str,
        source: &str,
        target: &Target,
        kind: UpdateKind,
    ) -> Self {
        let now = now_iso();
        QueueEntry {
            package: package.to_string(),
            instance: String::new(),
            factory_version: factory_version.to_string(),
            upstream_version: upstream_version.to_string(),
            source: source.to_string(),
            status: "pending".to_string(),
            target: target.clone(),
            kind,
            lock: None,
            action_intent: None,
            attempts: 0,
            source_states: BTreeMap::new(),
            wait: None,
            sr_id: None,
            filed_at: None,
            cves: Vec::new(),
            escalation_reason: None,
            escalated_at: None,
            handoff: None,
            handoff_decision: None,
            graduation_decision: None,
            gate_stamp: None,
            ocr_verdict: None,
            pending_filing: None,
            testing: false,
            testing_graduation_streak: 0,
            testing_graduated: false,
            spawn_record: None,
            revoked_at: None,
            events: Vec::new(),
            escalation_notified: None,
            escalation_pending: None,
            created_at: now.clone(),
            updated_at: now,
        }
    }

    /// Whether this entry is the same work item as the (package,
    /// instance) pair: the same package, and the same instance --
    /// except an entry with no instance ("", every entry the
    /// fix-work router did not stamp, including all legacy queue
    /// files) matches any instance for the package, and a pair
    /// with no instance matches any entry for the package. Two
    /// Hotfix entries for the same package with different
    /// non-empty instances are different work items and never
    /// collide. This is the enqueue / pre-check / load identity:
    /// `Queue::add`, the fix-work router pre-check, and `compact`
    /// all key on it, so a second instance's fix work never
    /// refreshes away the first's, and a Routine entry never
    /// coexists with fix work for the same package.
    pub fn matches_work_item(&self, package: &str, instance: &str) -> bool {
        self.package == package
            && (self.instance.is_empty() || instance.is_empty() || self.instance == instance)
    }

    /// Whether this entry is exactly the (package, instance) pair:
    /// the same package and the same instance, no wildcard. The
    /// dispatcher and submitter act on the entry they hold, so
    /// their lookups match strictly -- an empty instance matches
    /// only entries with no instance.
    pub fn matches_identity(&self, package: &str, instance: &str) -> bool {
        self.package == package && self.instance == instance
    }

    /// True when this entry's handover run finished with a
    /// watcher-attested completion for this run: the watcher
    /// marked the pair `completed` (or `collected`) and the
    /// file names this run. A completion sidecar alone proves
    /// nothing, and a file naming another run proves nothing
    /// about this one. Reclaim and content-silence escalation
    /// both leave such a run parked for collect, which owns
    /// it — reclaiming or escalating it would drop the run
    /// collect is about to finish.
    pub(crate) fn muse_spawn_finished(&self) -> bool {
        self.spawn_record.as_ref().is_some_and(|spawn| {
            spawn.backend.is_handover()
                && spawn.handover_path.as_deref().is_some_and(|path| {
                    crate::handover::handover_completion_present_for(Path::new(path), &spawn.run_id)
                })
        })
    }

    /// Attach the CVE ids this entry fixes (security entries).
    pub fn with_cves(mut self, cves: Vec<String>) -> Self {
        self.cves = cves;
        self
    }

    /// The tree key for a file map (gate.sh `key()`): sha256 over
    /// `<md5>  <name>\n` per file, names sorted, over the whole map
    /// — a missing file (`"-"`) hashes like any other line. Only
    /// the nothing-tracked check reads the present files
    /// (gate.sh `present()`); the key does not. The skill's
    /// gate.sh stamp is the source of truth for this key — the
    /// stamp names it, this function recomputes the same
    /// algorithm — so a skill worker takes the key from the
    /// stamp, never a recomputation.
    pub fn gate_tree_key(files: &BTreeMap<String, String>) -> String {
        let mut hasher = Sha256::new();
        for (name, md5) in files {
            hasher.update(format!("{md5}  {name}\n").as_bytes());
        }
        hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The stored legs of the submitter's exact-tree check
    /// (`stamp_proves_tree`): the entry's gate stamp exists, names
    /// the filing's tree, and carries a GREEN build and a PASS
    /// review. The live branch re-hash is NOT checked here — it is
    /// the submitter's leg, read through the gateway. The
    /// held-filings listing on `status` shares these stored legs
    /// and the verdict classification (`ocr_verdict_proof`), so the
    /// two verdicts agree on everything except the live leg, which
    /// only the submitter checks.
    pub fn stored_stamp_proves_tree(&self, filing: &PendingFiling) -> bool {
        let Some(stamp) = self.gate_stamp.as_ref() else {
            return false;
        };
        if stamp.tree != filing.tree {
            return false;
        }
        let build_green = stamp
            .build
            .as_ref()
            .is_some_and(|build| GateBuild::is_valid_kind(&build.kind));
        let review_pass = stamp
            .review
            .as_ref()
            .is_some_and(|review| review.verdict == "PASS");
        build_green && review_pass
    }

    /// Classify the recorded OCR verdict for `filing`'s tree. The
    /// submitter's verdict leg and the held-filings
    /// listing share this classification: a clean GO files, a GO
    /// with nits waits, a NO-GO refuses, and no verdict — or a
    /// verdict for another tree — leaves the filing unproved.
    pub fn ocr_verdict_proof(&self, filing: &PendingFiling) -> VerdictProof {
        match self.ocr_verdict.as_ref() {
            None => VerdictProof::NoVerdict,
            Some(verdict) if verdict.tree() != filing.tree => VerdictProof::WrongTree,
            Some(verdict)
                if verdict.kind() == OcrVerdictKind::Go && verdict.findings().is_empty() =>
            {
                VerdictProof::CleanGo
            }
            Some(verdict) if verdict.kind() == OcrVerdictKind::Go => VerdictProof::GoWithNits,
            Some(_) => VerdictProof::NoGo,
        }
    }

    /// The fingerprint a testing-review decision must carry to answer
    /// this entry's held filing: the
    /// `testing-review` step with the pending filing's tree. None
    /// when the entry carries no pending filing — there is nothing
    /// to review. The fingerprint is short by construction (a step
    /// plus a 64-hex tree), far under `HANDOFF_TEXT_CAP`, so both
    /// sides compare untruncated.
    pub fn testing_review_fingerprint(&self) -> Option<String> {
        self.pending_filing
            .as_ref()
            .map(|filing| HandoffRecord::fingerprint_for(TESTING_REVIEW_STEP, &filing.tree))
    }

    /// Whether the entry carries an approved testing review for its
    /// held filing: a recorded decision whose value is `approve`
    /// (case-insensitive — operator free text, so `Approve` and
    /// `APPROVE` approve too) and whose fingerprint is the
    /// testing-review fingerprint for the filing's tree. The single
    /// definition of
    /// the approval rule — the submitter's hold release and the
    /// dispatcher's no-re-run skip both read it, so an approval
    /// files in one place and waits in the other, never one without
    /// the other. Any other decision value is feedback for the
    /// worker, never an approval; a fingerprint for another tree
    /// approves nothing.
    pub fn testing_review_approved(&self) -> bool {
        let Some(fingerprint) = self.testing_review_fingerprint() else {
            return false;
        };
        self.has_recorded_approve_for(&fingerprint)
    }

    /// Whether the entry carries a recorded approve for
    /// `fingerprint`: a recorded decision whose value is `approve`
    /// (case-insensitive — operator free text, so `Approve` and
    /// `APPROVE` approve too) and whose fingerprint is
    /// `fingerprint`. The one spelling of "recorded approve for
    /// this fingerprint", read by the approval rule, the streak
    /// replay guard, and the stale-approve clear, so the three
    /// agree on case as well as on shape.
    pub fn has_recorded_approve_for(&self, fingerprint: &str) -> bool {
        self.handoff_decision.as_ref().is_some_and(|decision| {
            decision.decision.eq_ignore_ascii_case("approve") && decision.fingerprint == fingerprint
        })
    }

    /// Whether this entry's filing will be held for human review
    /// in a testing run: the run is testing, or the entry
    /// was marked testing in an earlier run, and no exact approval
    /// releases it, and graduation does not exempt it (a graduated
    /// package files live, unless its current tree was declined).
    /// The one spelling of "will this filing be held", read by
    /// the submitter's hold, the dispatcher's cap pre-check, and
    /// the dispatcher's handoff reserve, so the definition of
    /// "held" changes once, in one place.
    pub fn testing_hold_applies(&self, testing: bool) -> bool {
        testing_hold_withholds(
            testing || self.testing,
            self.testing_review_approved(),
            graduation_releases(self.testing_graduated, self.testing_review_declined()),
        )
    }

    /// Whether the entry carries an explicit refusal of its held
    /// filing: a recorded decision whose value is not `approve` and
    /// whose fingerprint is the testing-review fingerprint for the
    /// filing's tree. The mirror of `testing_review_approved` — a
    /// human NO on the current tree holds the filing even for a
    /// graduated package (the graduation exemption releases only
    /// unreviewed trees, never a declined one). Any non-approve
    /// value counts: feedback text is a refusal of this tree, not
    /// an approval deferred.
    pub fn testing_review_declined(&self) -> bool {
        let Some(decision) = self.handoff_decision.as_ref() else {
            return false;
        };
        if decision.decision.eq_ignore_ascii_case("approve") {
            return false;
        }
        let Some(fingerprint) = self.testing_review_fingerprint() else {
            return false;
        };
        decision.fingerprint == fingerprint
    }

    /// The graduation fingerprint for this entry:
    /// `testing-graduation:<package>`. The `freshcrab decide`
    /// fingerprint that names the graduation question.
    pub fn testing_graduation_fingerprint(&self) -> String {
        testing_graduation_fingerprint_for(&self.package)
    }

    /// Reset the consecutive clean-GO run: a decline or a NO-GO
    /// breaks it. The one transition, called from the decide path
    /// and the verdict path alike, so a third break-event lands
    /// here instead of a third bare `= 0`.
    pub fn reset_graduation_streak(&mut self) {
        self.testing_graduation_streak = 0;
    }

    /// Count one more consecutive clean GO toward graduation: an
    /// approve on a clean GO for the held filing's tree. The
    /// replay guard lives at the call site — one clean-GO run is
    /// one streak step, however many times the operator re-runs
    /// the same decide.
    pub fn bump_graduation_streak(&mut self) {
        self.testing_graduation_streak = self.testing_graduation_streak.saturating_add(1);
    }

    /// Whether the entry is eligible for graduation: it has not
    /// graduated already and its consecutive clean-GO streak meets
    /// the threshold. The threshold is the configured
    /// `testing_graduate_after` count; unset means the default
    /// of one clean GO. Eligibility never graduates the package —
    /// a human still confirms with a graduation decision.
    pub fn testing_graduation_eligible(&self, threshold: Option<u32>) -> bool {
        if self.testing_graduated {
            return false;
        }
        // A zero threshold would make every package eligible with
        // no clean GO at all; clamp it to the default of one.
        // (The config loader already rejects 0 as unset and values
        // above u32::MAX — this holds the invariant for any caller.)
        self.testing_graduation_streak >= threshold.unwrap_or(1).max(1)
    }

    /// The fingerprint a decision must carry to waive this entry's
    /// GO-with-nits verdict: the `ocr-review` step with the
    /// pending filing's tree. None when the entry carries no
    /// pending filing — there is nothing to waive. Mirrors
    /// `testing_review_fingerprint`: the same step shape, the
    /// ocr-review step in place of the testing-review step.
    pub fn ocr_review_fingerprint(&self) -> Option<String> {
        self.pending_filing
            .as_ref()
            .map(|filing| HandoffRecord::fingerprint_for(OCR_REVIEW_STEP, &filing.tree))
    }

    /// Whether the entry carries an approved waiver for the
    /// GO-with-nits verdict on `filing`'s tree: a recorded
    /// decision whose value is exactly `approve` and whose
    /// fingerprint is the ocr-review fingerprint for the filing's
    /// tree. The single definition of the waiver rule —
    /// `stamp_proves_tree` reads it, so a waived GO-with-nits
    /// proves the tree. Any other decision value is feedback for
    /// the worker, never a waiver; a fingerprint for another tree
    /// waives nothing. The waiver does not survive a refresh: a
    /// new upstream version clears the handoff and its decision,
    /// so a new tree needs a new verdict and a new waiver.
    pub fn ocr_nits_waived(&self, filing: &PendingFiling) -> bool {
        let Some(decision) = self.handoff_decision.as_ref() else {
            return false;
        };
        if decision.decision != "approve" {
            return false;
        }
        decision.fingerprint == HandoffRecord::fingerprint_for(OCR_REVIEW_STEP, &filing.tree)
    }

    /// Record a GREEN run's tree (gate.sh `stamp()`): the files the
    /// run judged, with `_link` and `_service:*` dropped (they are
    /// not part of the tree). Returns false — and stamps nothing —
    /// when no file carries a real md5 (nothing tracked). A rerun
    /// of the same tree keeps its review, build and RPM-check; a
    /// tree that differs only in `*.changes` keeps the build and
    /// the RPM-check (marked carried from the old tree) but never
    /// the review; any other difference starts a fresh stamp.
    pub fn record_gate_green(&mut self, files: BTreeMap<String, String>) -> bool {
        let files: BTreeMap<String, String> = files
            .into_iter()
            .filter(|(name, _)| name != "_link" && !name.starts_with("_service:"))
            .collect();
        if !files.values().any(|md5| md5 != "-") {
            return false;
        }
        let tree = Self::gate_tree_key(&files);
        let now = now_iso();
        match &self.gate_stamp {
            Some(old) if old.tree == tree => {
                let mut stamp = old.clone();
                stamp.files = files;
                stamp.recorded_at = now;
                self.gate_stamp = Some(stamp);
                // The recorded verdict stays: it judged this tree.
            }
            Some(old) if changelog_only(&old.files, &files) => {
                let carried: String = old.tree.chars().take(12).collect();
                let mut build = old.build.clone();
                if let Some(build) = &mut build {
                    build.carried = carried.clone();
                }
                let mut rpms = old.rpms.clone();
                if let Some(rpms) = &mut rpms {
                    rpms.carried = carried;
                }
                self.gate_stamp = Some(GateStamp {
                    tree,
                    files,
                    review: None,
                    build,
                    rpms,
                    recorded_at: now,
                });
                // The tree moved: the recorded verdict judged the
                // old tree, so it no longer binds this filing.
                self.ocr_verdict = None;
            }
            _ => {
                self.gate_stamp = Some(GateStamp {
                    tree,
                    files,
                    review: None,
                    build: None,
                    rpms: None,
                    recorded_at: now,
                });
                self.ocr_verdict = None;
            }
        }
        self.updated_at = now_iso();
        true
    }

    /// Record the change review for the stamped tree (gate.sh
    /// `--review`): the review file's PASS line must name this
    /// tree (a 12-or-more hex prefix of the tree key). A review
    /// naming another tree is refused and drops any recorded
    /// review, like the skill's RED verdict. Returns false when
    /// there is no stamp or the named tree is not this tree. A
    /// BLOCK verdict never records here — it maps onto the
    /// verdict sidecar instead (see `SkillVerdict::to_ocr_verdict`
    /// in `worker.rs`).
    pub fn record_gate_review(&mut self, tree_prefix: &str, review_sha256: &str) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        if tree_prefix.len() < 12
            || !tree_prefix.chars().all(|c| c.is_ascii_hexdigit())
            || !stamp.tree.starts_with(tree_prefix)
        {
            stamp.review = None;
            return false;
        }
        let now = now_iso();
        stamp.review = Some(GateReview {
            verdict: "PASS".to_string(),
            sha256: review_sha256.to_string(),
            recorded_at: now.clone(),
        });
        self.updated_at = now;
        true
    }

    /// Record a build for the stamped tree (a local build log, or
    /// OBS's build of the committed tree). Returns false when
    /// there is no stamp, and when the kind is not `log` or `obs`:
    /// an invalid kind is malformed input, not a build proof, so
    /// it is refused and the stamp is left untouched (a hand-edited
    /// store may still hold one — the pool gate reads that as
    /// not-green; see `GateBuild::is_valid_kind`).
    pub fn record_gate_build(&mut self, kind: &str) -> bool {
        if !GateBuild::is_valid_kind(kind) {
            return false;
        }
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        let now = now_iso();
        stamp.build = Some(GateBuild {
            kind: kind.to_string(),
            carried: String::new(),
            recorded_at: now.clone(),
        });
        self.updated_at = now;
        true
    }

    /// Record the shipped-binary (RPM) check for the stamped tree.
    /// Returns false when there is no stamp.
    pub fn record_gate_rpms(&mut self, dir: &str) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        let now = now_iso();
        stamp.rpms = Some(GateRpms {
            dir: dir.to_string(),
            carried: String::new(),
            recorded_at: now.clone(),
        });
        self.updated_at = now;
        true
    }

    /// Drop the tree's recorded build (a red build drops it).
    /// Returns false when there is no stamp or no recorded build.
    pub fn drop_gate_build(&mut self) -> bool {
        let Some(stamp) = &mut self.gate_stamp else {
            return false;
        };
        if stamp.build.is_none() {
            return false;
        }
        stamp.build = None;
        self.updated_at = now_iso();
        true
    }

    /// Drop the whole stamp (a red run deletes it). Returns false
    /// when there is no stamp. The recorded verdict goes with it:
    /// it judged the stamp's tree, so a verdict without its stamp
    /// binds nothing (tree-move clearing rule — the verdict is
    /// cleared when the stamp moves, same rule as the review
    /// sub-record it sits beside).
    pub fn drop_gate_stamp(&mut self) -> bool {
        if self.gate_stamp.is_none() {
            return false;
        }
        self.gate_stamp = None;
        self.ocr_verdict = None;
        self.updated_at = now_iso();
        true
    }
}

/// True when two file maps differ only in `*.changes` (gate.sh
/// `changelog_only`): the same key set, and every non-`.changes`
/// entry equal — a changelog builds nothing.
fn changelog_only(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>) -> bool {
    old.len() == new.len()
        && old.keys().eq(new.keys())
        && old
            .iter()
            .all(|(name, md5)| name.ends_with(".changes") || new.get(name) == Some(md5))
}

pub(crate) fn now_iso() -> String {
    // Seconds since the epoch. The queue is machine-read first, so a
    // plain epoch timestamp is enough for ordering.
    format!("{}", now_epoch())
}

/// Epoch seconds now, for lock/cooldown arithmetic (timestamps in
/// the store are epoch seconds as strings; see `now_iso`).
fn now_epoch() -> u64 {
    // Under a pinned test clock the epoch readers return the
    // pinned instant, so a test's stamps and the day-window
    // reads agree even across midnight (see `observer`).
    #[cfg(test)]
    if let Some(now) = crate::observer::pinned_now() {
        crate::observer::advance_pinned_epoch_tick();
        return now;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Epoch seconds now, for lock/cooldown arithmetic. The daemon loop
/// and the dispatcher read the clock through this instead of
/// inlining the `SystemTime` call.
pub fn now_unix() -> u64 {
    now_epoch()
}

/// Maps a package to the devel project's version of it (or None when the
/// devel project is unknown). Used by `Queue::add` for deduplication.
pub type DevelVersionCheck<'a> = dyn Fn(&str) -> Option<String> + 'a;
/// Maps a package to the devel project's name for it (or None when
/// the devel project is unknown). Used by `Queue::add` for
/// deduplication: the open-SR check names the devel package, since
/// the submit request targets the devel project under the devel name.
pub type DevelPackageCheck<'a> = dyn Fn(&str) -> Option<String> + 'a;
/// Reports whether an open submit request targets a package. Used by
/// `Queue::add` for deduplication. Returns an error when the check
/// itself fails: a non-auth failure (e.g. a transport error) is
/// fail-closed — `Queue::add` skips the package rather than queueing
/// it on an unchecked dedup — but an auth failure
/// ([`ErrorKind::AuthFailed`], e.g. the OBS search API 401s on
/// rotated credentials) propagates out of `Queue::add` so the run
/// fails loudly instead of silently skipping every candidate.
pub type OpenSrCheck<'a> = dyn Fn(&str) -> Result<bool, GeectlError> + 'a;

/// The dedup checkers for `Queue::add`. All are optional; a missing
/// checker skips that check.
pub struct DedupChecks<'a> {
    pub devel_version: Option<&'a DevelVersionCheck<'a>>,
    pub devel_package: Option<&'a DevelPackageCheck<'a>>,
    pub has_open_sr: Option<&'a OpenSrCheck<'a>>,
}

impl<'a> DedupChecks<'a> {
    /// No dedup checks (both skipped).
    pub fn none() -> Self {
        DedupChecks {
            devel_version: None,
            devel_package: None,
            has_open_sr: None,
        }
    }
}

/// Error from queue operations.
#[derive(Debug)]
pub struct QueueError(pub String);

impl std::fmt::Display for QueueError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "queue error: {}", self.0)
    }
}

impl std::error::Error for QueueError {}

/// The outcome of a guarded save (`save_if_unmodified`): the write landed,
/// or the file changed under the caller and nothing was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardedSave {
    /// The write landed.
    Written,
    /// The target changed since load; nothing was written.
    Changed,
}

/// One entry per work item: keep the most recently updated entry
/// for each (package, instance) identity (latest `updated_at`,
/// later position wins ties). Two Hotfix entries for the same
/// package on different instances are different work items (see
/// `QueueEntry::matches_work_item`) and both survive; a Routine
/// entry and a Hotfix entry for the same package collide, so the
/// newer wins. Recency is by stored `updated_at` alone: any store
/// write refreshes it, including a sweep recording a source state
/// on a `done` entry, so a swept `done` duplicate can be the kept
/// entry; on equal `updated_at` the later file position wins,
/// whatever the entries' statuses. Order follows first appearance,
/// so a compacted file stays stable. A dropped duplicate's
/// lock-carried action intent moves onto the kept entry when the
/// kept entry has no intent of its own (see `carry_lock_intent`).
fn compact(entries: Vec<QueueEntry>) -> Vec<QueueEntry> {
    let mut kept: Vec<QueueEntry> = Vec::new();
    // An empty instance matches the first slot, and replacement can change its instance.
    let mut slots = std::collections::HashMap::<String, Vec<usize>>::new();
    for entry in entries {
        let candidates = slots.entry(entry.package.clone()).or_default();
        let at = candidates
            .iter()
            .copied()
            .find(|&i| kept[i].matches_work_item(&entry.package, &entry.instance));
        match at {
            Some(at) => {
                let prev = kept[at].updated_at.parse::<u64>().unwrap_or(0);
                let ts = entry.updated_at.parse::<u64>().unwrap_or(0);
                if ts >= prev {
                    // The kept entry is dropped: carry its
                    // lock-carried intent onto the replacement.
                    let mut replacement = entry;
                    carry_lock_intent(&mut replacement, &kept[at]);
                    kept[at] = replacement;
                } else {
                    // The incoming entry is dropped: carry its
                    // lock-carried intent onto the kept entry.
                    carry_lock_intent(&mut kept[at], &entry);
                }
            }
            None => {
                candidates.push(kept.len());
                kept.push(entry);
            }
        }
    }
    kept
}

/// Move a dropped duplicate's action intent onto the kept entry
/// when the kept entry has no intent of its own — entry or lock.
/// The dropped duplicate may carry its intent on the entry itself
/// (migrated from its lock on load) or still on its lock; the
/// entry-level intent is the canonical one, so it wins when both
/// are set. Without this, the intent on a compact-discarded
/// duplicate is dropped with the duplicate instead of surviving
/// onto the kept entry: the load migration runs after compaction
/// and only moves intents that survived it. First-wins: an intent
/// already recorded on the kept entry (or its lock) stands.
fn carry_lock_intent(kept: &mut QueueEntry, dropped: &QueueEntry) {
    if kept.action_intent.is_some() {
        return;
    }
    if kept
        .lock
        .as_ref()
        .is_some_and(|lock| lock.action_intent.is_some())
    {
        return;
    }
    if let Some(intent) = dropped.action_intent.clone().or_else(|| {
        dropped
            .lock
            .as_ref()
            .and_then(|lock| lock.action_intent.clone())
    }) {
        kept.action_intent = Some(intent);
    }
}

/// One dispatcher decision: the outcome
/// for a package in a dispatch run, with the landed submit-request
/// id when the decision was `filed`. The ledger is the record of
/// what the dispatcher decided — and what landed where — so a later
/// run (or a human) can tell a filed SR from a skipped package
/// without re-reading the forge. Capped at
/// `DECISION_LEDGER_CAP` entries: the ledger is a record, not an
/// archive — the oldest entries drop first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionRecord {
    pub package: String,
    pub decision: String,
    pub landed_id: Option<String>,
    pub at: String,
}

/// The decision ledger cap: the newest entries are kept.
pub const DECISION_LEDGER_CAP: usize = 1000;

/// The queue store file: the updater entries plus the review
/// records, in one file, under one lock, saved atomically together.
/// A legacy bare-array file (updater entries only, from before the
/// review records moved in) still loads, as entries with no reviews.
/// When a hygiene entry first qualified and the reason it was
/// notified with. The grace period runs from `first_seen`; the
/// notified reason is the evidence the grace was granted for —
/// partition re-qualifies the entry (fresh notice, fresh grace)
/// when the current evidence differs from it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneFirstSeen {
    /// When the entry first qualified (unix seconds).
    pub first_seen: u64,
    /// The reason the entry was notified with.
    #[serde(default)]
    pub notified_reason: String,
}

/// A stored first-seen value: the current object form, or a bare
/// unix time from files written before the reason was stored.
#[derive(Deserialize)]
#[serde(untagged)]
enum HygieneFirstSeenValue {
    Current(HygieneFirstSeen),
    Legacy(u64),
}

/// Load the first-seen map, accepting bare unix times from older
/// store files as records with no notified reason: an empty reason
/// never matches current evidence, so the entry re-qualifies once
/// with a fresh notice and grace period instead of enforcing on
/// evidence nobody pinned.
fn deserialize_hygiene_first_seen<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, HygieneFirstSeen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = BTreeMap::<String, HygieneFirstSeenValue>::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(key, value)| {
            (
                key,
                match value {
                    HygieneFirstSeenValue::Current(record) => record,
                    HygieneFirstSeenValue::Legacy(first_seen) => HygieneFirstSeen {
                        first_seen,
                        notified_reason: String::new(),
                    },
                },
            )
        })
        .collect())
}

/// A declared LLM-backend outage (the stop-gap): the backend was
/// seen failing across distinct packages, so LLM dispatch is
/// paused until a probe run completes cleanly.
/// Persisted in the queue store, so the pause and the single
/// outage notification survive a daemon restart: a re-declaration
/// (and a second notification) needs a new detection after a clear,
/// not a restart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmBackendOutage {
    /// When the outage was declared (epoch seconds, like `updated_at`).
    pub declared_at: String,
    /// How many distinct packages the detector saw when it
    /// declared the outage.
    #[serde(alias = "fingerprints")]
    pub packages: usize,
}

// Load owned rows, but borrow them when writing the same wire format.
#[derive(Debug, Serialize, Deserialize)]
struct QueueStoreFile<Entries = Vec<QueueEntry>, Reviews = Vec<ReviewRecord>> {
    #[serde(default)]
    entries: Entries,
    #[serde(default)]
    reviews: Reviews,
    /// The pool-stamp records (see `PoolStamp`): one per pool key.
    /// Queue files without a `pool_stamps` field load with none.
    #[serde(default)]
    pool_stamps: Vec<PoolStamp>,
    /// The last cleanup run time (unix seconds, see
    /// `Queue::cleanup_last_run`): the timer trigger reads it, and
    /// the store persists it, so a daemon restart does not re-run
    /// a sweep on the first cycle. Queue files without the field
    /// load with none (no sweep has run).
    #[serde(default)]
    cleanup_last_run_unix: Option<u64>,
    /// The latest reviewer-discovery run. Queue files
    /// without the field load with none (no run has recorded yet).
    #[serde(default)]
    reviewer_discovery: Option<ReviewerDiscoveryRecord>,
    /// The durable unknown-items list (see `UnknownItemRecord`).
    /// Queue files without the field load with none.
    #[serde(default)]
    unknown_items: Vec<UnknownItemRecord>,
    /// The submission baseline for the delta watch.
    /// Queue files without the field load with none (no run has
    /// established it yet).
    #[serde(default)]
    submission_baseline: Option<SubmissionBaseline>,
    /// The decision ledger: one record per dispatcher
    /// decision. Queue files without the field load with none.
    #[serde(default)]
    decisions: Vec<DecisionRecord>,
    /// The dispatch scan cursor: the package the last
    /// scan stopped at, or None before the first scan. Queue files
    /// without the field load with none (scan from the start).
    #[serde(default)]
    scan_cursor: Option<String>,
    /// When each hygiene entry first qualified and what it was
    /// notified with (see `Queue::hygiene_first_seen`): the key is
    /// `pkg:<project>/<package>` or
    /// `repo:<project>/<repository>`. Queue files without the field
    /// load with none (no entry has qualified). Files written
    /// before the reason was stored carry bare unix times; those
    /// load with an empty notified reason, so the entry
    /// re-qualifies once with a fresh notice and grace period
    /// instead of enforcing on evidence nobody pinned.
    #[serde(default, deserialize_with = "deserialize_hygiene_first_seen")]
    cleanup_hygiene_first_seen: BTreeMap<String, HygieneFirstSeen>,
    /// The declared LLM-backend outage, if one is in force (see
    /// `Queue::declare_llm_outage`). Queue files without the field
    /// load with none (no outage declared).
    #[serde(default)]
    llm_backend_outage: Option<LlmBackendOutage>,
    /// Packages with LLM-kind handoffs seen since the last
    /// outage declaration or clear (see
    /// `Queue::note_llm_outage_package`): the detector accumulates
    /// them across runs, so a batch smaller than the threshold
    /// still trips the stop-gap. Queue files without the field load
    /// with none.
    #[serde(default)]
    llm_outage_packages: std::collections::HashSet<String>,
    /// The last pipeline pass's per-forge dispatch counts. Queue files
    /// without the field load with none (no
    /// pass has recorded yet).
    #[serde(default)]
    last_cycle_dispatch: Option<LastCycleDispatch>,
    /// The deferred run-worktree cleanups (see
    /// `PendingTargetCleanup`): runs whose cache deletion could
    /// not finish when the spawn was cleared. Queue files
    /// without the field load with none.
    #[serde(default)]
    pending_target_cleanups: Vec<PendingTargetCleanup>,
}

/// The last pipeline pass's per-forge dispatch counts: what the cycle
/// log printed and the status view shows.
/// Persisted with the store (see `QueueStoreFile`), so a separate
/// `freshcrab status` invocation reads the last
/// counts-changing pass's counts. None before the first
/// pipeline pass has recorded. The
/// time is the last pass that changed the counts: a pass with
/// identical counts leaves the stored time alone (see
/// `Queue::record_last_cycle_dispatch`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastCycleDispatch {
    /// When the counts-changing pass ran, as epoch seconds:
    /// `Queue::record_last_cycle_dispatch` takes the instant and
    /// formats it — one spelling, in the record method.
    pub at: String,
    /// Per-forge dispatched/skipped counts, keyed
    /// `"{forge}/{instance}"` (see
    /// `crate::dispatcher::ForgeDispatchCounts`).
    pub by_forge: std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
    /// Entries stopped by the daily SR cap in that pass: the sum
    /// of the per-forge `cap_stopped` counts above, so the status
    /// view can mark cap exhaustion without summing the map.
    /// Queue files without the field load with zero (no pass
    /// recorded a cap stop yet).
    #[serde(default)]
    pub cap_stopped: usize,
}

/// The queue, backed by a JSON state file. Besides the updater
/// entries and the review records, the store holds the pool-stamp
/// records (see `PoolStamp`) — one file, one lock, one generation.
///
/// Writers are serialized with an exclusive flock on a lock file next
/// to the queue (`<path>.lock`), held from `open` until the Queue is
/// dropped. flock is released when the process exits, so a crashed
/// writer cannot leave a stale lock behind. Without it, two writers
/// (cron + manual) racing a read-modify-write would silently lose
/// entries (last rename wins).
///
/// The heartbeat CLI is the exception: it cannot take the lock while the
/// daemon holds it for its whole run, so it loads read-only and saves
/// optimistically (`save_if_unmodified`): the load-time mtime check plus
/// reload-and-retry keeps a heartbeat from overwriting a concurrent daemon
/// save, and a heartbeat that finds the file changed reloads and re-applies
/// instead of writing over it.
///
/// The lock is not queued: a second writer waits only for a short
/// bounded retry (see `LOCK_RETRY_ATTEMPTS`) and then gets an error
/// instead of hanging behind the first. The retry absorbs a reopen
/// racing a just-dropped holder; a lock held by a live writer still
/// errors out after the bounded wait. A failed open means that run is
/// skipped, not partial — re-run it (the next scheduled run picks
/// the packages up). The lock is per file descriptor, so the same
/// process must drop its `Queue` before opening the same path again;
/// a second open in one process errors the same way.
///
/// The store holds two collections: the updater entries (one per
/// package) and the review records (one per pull-request ref, keyed
/// by instance — see `crate::review_queue`). Both live in the one
/// file so a run never reads updater state and review state from
/// different generations; the review queue (`ReviewQueue`) is a view
/// over the records in this store, not a second file.
pub struct Queue {
    pub(crate) on_progress: Option<ProgressHook>,
    path: String,
    /// The target file's mtime as loaded: the optimistic-concurrency stamp for
    /// the heartbeat's guarded save (`save_if_unmodified`). `None` when the
    /// file did not exist at load. Kept in step by `load` and by a successful
    /// guarded save, so it always names the file content this store matches.
    loaded_mtime: Option<std::time::SystemTime>,
    /// The hash of the target file's bytes as loaded: the second
    /// optimistic-concurrency stamp for the guarded save. The mtime alone
    /// cannot tell a concurrent save apart (two back-to-back writes can share
    /// one tick), so the hash is what catches a same-tick change. `None` when
    /// the file did not exist at load. Kept in step with `loaded_mtime`.
    loaded_hash: Option<u64>,
    /// The entries as loaded (or as last successfully saved): the
    /// "did the daemon touch this field?" oracle for the disk merge
    /// in `save` (see `merge_disk_changes`). Keyed by the entry
    /// identity (package, instance). Populated by `load`
    /// and refreshed after a successful save; never touched by a
    /// failed save or a `Changed` guarded save.
    loaded_entries: std::collections::HashMap<(String, String), QueueEntry>,
    /// The review records as loaded (or as last successfully saved):
    /// the same oracle for review records, keyed by (instance,
    /// reference).
    loaded_reviews: std::collections::HashMap<(String, String), ReviewRecord>,
    /// The run ids of the pending target cleanups as loaded (or
    /// as last successfully saved): the oracle for the disk merge
    /// in `save` (see `merge_disk_changes`) — a disk cleanup
    /// whose run id is in neither memory nor this snapshot is a
    /// CLI addition and is adopted; one in the snapshot but not
    /// in memory was swept by this daemon since the load, so the
    /// disk copy carrying it is stale and must not resurrect it.
    loaded_pending_cleanups: std::collections::HashSet<String>,
    /// Entries whose assignment lock this process took since the
    /// load, keyed by (package, instance): a lock the live daemon
    /// took wins a merge even when the snapshot — refreshed by our
    /// own save — already carries it, while a lock merely loaded
    /// adopts a CLI takeover or clear. In-memory only, never
    /// persisted; cleared on load, and pruned on snapshot refresh
    /// to entries that still hold a lock.
    entry_locks_taken: std::collections::HashSet<(String, String)>,
    /// The same, for review records, keyed by (instance, reference).
    record_locks_taken: std::collections::HashSet<(String, String)>,
    entries: Vec<QueueEntry>,
    reviews: Vec<ReviewRecord>,
    pool_stamps: Vec<PoolStamp>,
    /// The last cleanup run time (unix seconds), or None when no
    /// sweep has run since the store was created. Persisted with
    /// the store (see `QueueStoreFile`).
    cleanup_last_run_unix: Option<u64>,
    /// The latest reviewer-discovery run, or None
    /// before the first run. Persisted with the store (see
    /// `QueueStoreFile`).
    reviewer_discovery: Option<ReviewerDiscoveryRecord>,
    /// The durable unknown-items list. Persisted with the store
    /// (see `QueueStoreFile`).
    unknown_items: Vec<UnknownItemRecord>,
    /// The submission baseline for the delta watch,
    /// or None before the first run. Persisted with the store (see
    /// `QueueStoreFile`).
    submission_baseline: Option<SubmissionBaseline>,
    /// The decision ledger: one record per dispatcher
    /// decision. Persisted with the store (see `QueueStoreFile`).
    decisions: Vec<DecisionRecord>,
    /// The dispatch scan cursor: the package the last scan stopped
    /// at, or None before the first scan. Persisted with the store
    /// (see `QueueStoreFile`).
    scan_cursor: Option<String>,
    /// When each hygiene entry first qualified and what it was
    /// notified with, or absent when it never qualified or stopped
    /// qualifying. Persisted with the store (see `QueueStoreFile`).
    cleanup_hygiene_first_seen: BTreeMap<String, HygieneFirstSeen>,
    /// The declared LLM-backend outage, if one is in force.
    /// Persisted with the store (see `QueueStoreFile`).
    llm_backend_outage: Option<LlmBackendOutage>,
    /// Packages with LLM-kind handoffs seen since the last
    /// outage declaration or clear. Persisted with the store (see
    /// `QueueStoreFile`).
    llm_outage_packages: std::collections::HashSet<String>,
    /// The last pipeline pass's per-forge dispatch counts, or None
    /// before the first pass has recorded.
    /// Persisted with the store (see `QueueStoreFile`).
    last_cycle_dispatch: Option<LastCycleDispatch>,
    /// The deferred run-worktree cleanups (see
    /// `PendingTargetCleanup`): runs whose cache deletion could
    /// not finish when the spawn was cleared — an unconfirmed
    /// handover, a failed deletion, or a failed data-dir
    /// resolution — waiting for the reclaim sweep. Persisted
    /// with the store (see `QueueStoreFile`).
    pending_target_cleanups: Vec<PendingTargetCleanup>,
    /// Daily-SR-cap slots the dispatcher has reserved for handoffs
    /// this run. In-memory only, never persisted (see
    /// `QueueStoreFile`): a restart starts with none reserved, and
    /// the submitter releases each reservation as it decides the
    /// filing — a run's reservations never outlive the run.
    reserved_sr_slots: u32,
    /// The lock file, held open for the Queue's lifetime. It is never
    /// read — it exists only to hold the flock — so the dead-code lint
    /// is silenced.
    #[allow(dead_code)]
    lock_file: Option<std::fs::File>,
    /// The notification sink for escalations. The store carries it
    /// so every view over the store (`ReviewQueue`) notifies from
    /// the same sink — and the same dedup set — without threading a
    /// notifier through every pipeline function. Disabled (no
    /// webhook URLs) until `set_notifier` attaches one; a store
    /// that never gets one never notifies.
    notifier: Notifier,
}

pub(crate) type ProgressHook = Box<dyn Fn(&Queue) + Send + Sync>;

/// One unreadable wait cleared by `clear_unreadable_waits`.
pub struct ClearedWait {
    /// Where the wait lived: `queue entry`, or the review record's
    /// instance and reference (`<instance> obs:<id>` or
    /// `<instance> gitea:<owner>/<repo>#<number>`).
    pub location: String,
    /// Which wait field was cleared: `retry_after`,
    /// `cooldown_until`, or `submitter_retry_after`.
    pub field: &'static str,
}

/// What `clear_unreadable_waits` found and did for a package.
pub struct ClearWaitsOutcome {
    /// True when the store holds a queue entry or a review record
    /// for the package; false means the package is unknown and
    /// nothing was cleared.
    pub known: bool,
    /// One entry per unreadable wait cleared (or that would be
    /// cleared, in dry-run), in file order.
    pub cleared: Vec<ClearedWait>,
}

/// Lock-acquisition retries in `Queue::open`: the exclusive lock
/// is taken non-blocking, and a WouldBlock is retried this many times
/// with this delay between attempts (50 x 10ms, about 500ms worst
/// case) before the open fails. A queue reopened right after its
/// previous holder dropped can still see the flock held for a
/// scheduling instant under parallel load; the retry absorbs that
/// transient contention, and a lock held by a live writer still
/// errors out after the bounded wait instead of hanging.
/// Deliberately one window, unlike the guard lock's multi-window
/// retry in `src/atomic.rs`: the queue lock is an ownership lock a
/// live writer holds for its whole run, so a waiter past 500 ms is
/// waiting on a holder that will not release soon — retrying longer
/// only delays the same error. The guard lock is held only for a
/// short check-plus-rename, so a hold past one window there is a
/// scheduling anomaly worth waiting out.
const LOCK_RETRY_ATTEMPTS: u32 = 50;
const LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);

/// Reload-and-retry attempts for the heartbeat's guarded save
/// (`save_if_unmodified`): a heartbeat that finds the file changed reloads
/// and re-applies, up to this many times, before giving up for this report.
/// The agent re-heartbeats on its next report, so an exhausted retry is an
/// error for this report, not a lost agent.
pub const HEARTBEAT_SAVE_ATTEMPTS: u32 = 10;

/// Back-off between guarded-save retries in the heartbeat CLI: the
/// daemon save that moved the file is still in flight when a retry
/// starts, so a retry with no sleep spins the attempts away before
/// it lands. Fifty milliseconds bounds ten retries to half a second
/// worst case, well inside a heartbeat's patience.
pub const HEARTBEAT_SAVE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// The reason recorded when the daily SR cap stops a filing, shared
/// by the dispatcher's skip and the submitter's refusal so both
/// stages record the same reason for one entry.
pub const DAILY_SR_CAP_REASON: &str = "daily SR cap reached";

/// A record a decision can be recorded on: the tail stamps
/// it after the assignment. Both record types carry
/// `updated_at`; the trait is the one place the tail learns
/// how to stamp.
trait DecisionTarget {
    fn stamp_updated_at(&mut self);
}

impl DecisionTarget for QueueEntry {
    fn stamp_updated_at(&mut self) {
        self.updated_at = now_iso();
    }
}

impl DecisionTarget for ReviewRecord {
    fn stamp_updated_at(&mut self) {
        self.updated_at = now_iso();
    }
}

/// A status view has no merge baseline, so it must never expose `&mut Queue`.
pub(crate) struct StatusQueue(Queue);

impl std::ops::Deref for StatusQueue {
    type Target = Queue;

    fn deref(&self) -> &Queue {
        &self.0
    }
}

impl StatusQueue {
    pub(crate) fn open(path: &str) -> Result<Self, QueueError> {
        Queue::read_store(path).map(Self)
    }
}

impl Queue {
    pub(crate) fn report_progress(&self) {
        if let Some(report) = &self.on_progress {
            report(self);
        }
    }

    /// Open the queue at `path`. A missing file is an empty queue.
    ///
    /// The exclusive lock is held until the returned `Queue` is
    /// dropped, and flock is per file descriptor: opening the same
    /// path twice in one process fails on the second open, so drop
    /// the first `Queue` before reopening (the tests pin this). The
    /// lock attempt retries briefly on WouldBlock (see
    /// `LOCK_RETRY_ATTEMPTS`): a reopen racing a just-dropped holder
    /// succeeds instead of failing the open, while a lock held by a
    /// live writer still errors out after the bounded wait.
    pub fn open(path: &str) -> Result<Self, QueueError> {
        Self::open_with_retry_hook(path, &mut || {}, &mut std::thread::sleep)
    }

    /// Open the queue at `path`, calling `on_would_block` on every
    /// `WouldBlock` with retries remaining while taking the writer
    /// lock, and sleeping between attempts through `sleep`: the
    /// terminal `WouldBlock` that exhausts the retry budget errors
    /// out without invoking the hook. Production callers pass a
    /// no-op and the real sleeper through `open`; tests inject a hook
    /// that drives the contention deterministically instead of
    /// depending on a scheduling window, and a no-wait sleeper so
    /// exhausting the retry budget does not sleep through it in
    /// real time.
    fn open_with_retry_hook(
        path: &str,
        on_would_block: &mut dyn FnMut(),
        sleep: &mut dyn FnMut(std::time::Duration),
    ) -> Result<Self, QueueError> {
        // Take the exclusive lock before reading: the open → add →
        // save sequence is a read-modify-write, and the lock is what
        // makes it atomic against a second writer. The lock is taken
        // non-blocking with a short bounded retry on WouldBlock (see
        // LOCK_RETRY_ATTEMPTS): a second writer errors out after the
        // bounded wait instead of hanging behind the first.
        let lock_path = format!("{path}.lock");
        // The lock file holds the flock only — it is opened without truncation.
        let lock_file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|e| QueueError(format!("cannot open queue lock file {lock_path}: {e}")))?;
        let mut attempt = 0;
        loop {
            match lock_file.try_lock_exclusive() {
                Ok(()) => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && attempt < LOCK_RETRY_ATTEMPTS =>
                {
                    attempt += 1;
                    on_would_block();
                    sleep(LOCK_RETRY_DELAY);
                }
                Err(e) => {
                    return Err(QueueError(format!(
                        "cannot lock queue file {path} (another writer holds it?): {e}"
                    )));
                }
            }
        }
        let mut queue = Self::empty(path, Some(lock_file));
        if Path::new(path).exists() {
            queue.load()?;
        }
        Ok(queue)
    }

    /// Open the queue at `path` read-only: no lock is taken and no
    /// lock file is created, so a read never blocks or fails behind
    /// a running daemon holding the writer lock. A missing file is
    /// an empty queue, like `open`. The returned queue must never be
    /// saved with `save`: it holds no lock, so a plain save would race
    /// a writer's read-modify-write. The guarded save
    /// (`save_if_unmodified`) is the exception: it checks the load-time
    /// mtime and refuses when the file moved, so a read-only load can
    /// still land a heartbeat without taking the lock. Status uses
    /// `StatusQueue` instead, since it never writes.
    pub fn open_read(path: &str) -> Result<Self, QueueError> {
        let mut queue = Self::read_store(path)?;
        queue.refresh_loaded_snapshots();
        Ok(queue)
    }

    fn read_store(path: &str) -> Result<Self, QueueError> {
        let mut queue = Self::empty(path, None);
        if Path::new(path)
            .try_exists()
            .map_err(|e| QueueError(format!("cannot inspect queue file {path}: {e}")))?
        {
            queue.load_from_text(&queue.read_text()?)?;
        }
        Ok(queue)
    }

    /// A queue at `path` with nothing loaded yet and the given lock
    /// file: `Some` for a writer (`open`), `None` for a read-only
    /// open (`open_read`).
    fn empty(path: &str, lock_file: Option<std::fs::File>) -> Self {
        Queue {
            on_progress: None,
            path: path.to_string(),
            loaded_mtime: None,
            loaded_hash: None,
            loaded_entries: std::collections::HashMap::new(),
            loaded_reviews: std::collections::HashMap::new(),
            loaded_pending_cleanups: std::collections::HashSet::new(),
            entry_locks_taken: std::collections::HashSet::new(),
            record_locks_taken: std::collections::HashSet::new(),
            entries: Vec::new(),
            reviews: Vec::new(),
            pool_stamps: Vec::new(),
            cleanup_last_run_unix: None,
            reviewer_discovery: None,
            unknown_items: Vec::new(),
            submission_baseline: None,
            decisions: Vec::new(),
            scan_cursor: None,
            cleanup_hygiene_first_seen: BTreeMap::new(),
            llm_backend_outage: None,
            llm_outage_packages: std::collections::HashSet::new(),
            last_cycle_dispatch: None,
            pending_target_cleanups: Vec::new(),
            reserved_sr_slots: 0,
            lock_file,
            notifier: Notifier::disabled(),
        }
    }

    /// Mark the record lock as taken by this process (see
    /// `record_locks_taken`): the record-lock take site lives on
    /// `ReviewQueue`, which reaches the store, not the sets.
    pub(crate) fn mark_record_lock_taken(&mut self, instance: &str, reference: &str) {
        self.record_locks_taken
            .insert((instance.to_string(), reference.to_string()));
    }

    /// The notification sink attached to this store.
    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    /// Attach the notification sink: the webhooks this store's
    /// escalations notify. Replaces any sink attached before.
    /// The file may carry notifications a failed send left
    /// outstanding: record them again, so the next flush sends
    /// them without a new escalation or sweep trigger.
    pub fn set_notifier(&mut self, notifier: Notifier) {
        self.notifier = notifier;
        self.requeue_pending_notifications();
    }

    /// Load the queue state file: the store object (`entries` plus
    /// `reviews`), or a legacy bare array of updater entries.
    pub fn load(&mut self) -> Result<(), QueueError> {
        self.load_from_text(&self.read_text()?)?;
        // Only a writer needs a baseline; status and the transient disk copy never save.
        self.refresh_loaded_snapshots();
        Ok(())
    }

    fn read_text(&self) -> Result<String, QueueError> {
        fs::read_to_string(&self.path)
            .map_err(|e| QueueError(format!("cannot read queue file {}: {e}", self.path)))
    }

    /// Parse queue state already read from the file: the parse half
    /// of `load`, so the heartbeat merge can read once and parse the
    /// same bytes instead of a pre-check read plus a `load` re-read —
    /// the file can move between the two reads, and the second read
    /// can then name different bytes than the pre-check approved.
    /// The stamps are recorded only once the parse succeeded, so they
    /// name the bytes just adopted.
    fn load_from_text(&mut self, text: &str) -> Result<(), QueueError> {
        // A legacy file is a bare array of updater entries; anything
        // else is the store object. The shape is picked from the
        // first non-space byte so a corrupt file reports the parse
        // error for the shape it actually is, never the other one's.
        let store: QueueStoreFile = if text.trim_start().starts_with('[') {
            let entries: Vec<QueueEntry> = serde_json::from_str(text)
                .map_err(|e| QueueError(format!("invalid queue file {}: {e}", self.path)))?;
            QueueStoreFile {
                entries,
                reviews: Vec::new(),
                pool_stamps: Vec::new(),
                cleanup_last_run_unix: None,
                reviewer_discovery: None,
                unknown_items: Vec::new(),
                submission_baseline: None,
                decisions: Vec::new(),
                scan_cursor: None,
                cleanup_hygiene_first_seen: BTreeMap::new(),
                llm_backend_outage: None,
                llm_outage_packages: std::collections::HashSet::new(),
                last_cycle_dispatch: None,
                pending_target_cleanups: Vec::new(),
            }
        } else {
            serde_json::from_str(text)
                .map_err(|e| QueueError(format!("invalid queue file {}: {e}", self.path)))?
        };
        // Record the file's mtime and content hash as loaded, only
        // now that the parse succeeded: the guarded save compares
        // the live file against these stamps, so they must name the
        // bytes just adopted. Recording them before the parse left
        // stamps naming bytes a failed parse rejected, breaking the
        // invariant the comment above the guarded save states. A
        // metadata failure leaves the mtime unset, and the guarded
        // save then treats the file as changed.
        self.loaded_mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        self.loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
        // Compact duplicates: a file can hold several entries for one
        // package. Keep the most recently updated entry per work
        // item (latest `updated_at`, later position wins ties) and
        // drop the rest, so the file converges to one entry per work
        // item on the next save.
        self.entries = compact(store.entries);
        // Migrate lock-carried action intents (older files): the
        // intent moved onto the entry, but an old file's lock may
        // still carry one — a crashed mid-filing entry's guard.
        // Move it onto the entry (first-wins: an entry intent
        // already recorded stands); the lock field is never
        // written again, so the next save drops it from the file.
        for entry in self.entries.iter_mut() {
            if let Some(lock) = &mut entry.lock {
                if let Some(intent) = lock.action_intent.take() {
                    if entry.action_intent.is_none() {
                        entry.action_intent = Some(intent);
                    }
                }
            }
        }
        // The same for review records: one record per (instance, ref).
        self.reviews = repair_review_records(compact_review_records(store.reviews));
        self.pool_stamps = store.pool_stamps;
        self.cleanup_last_run_unix = store.cleanup_last_run_unix;
        self.reviewer_discovery = store.reviewer_discovery;
        self.unknown_items = store.unknown_items;
        self.submission_baseline = store.submission_baseline;
        self.decisions = store.decisions;
        self.scan_cursor = store.scan_cursor;
        self.cleanup_hygiene_first_seen = store.cleanup_hygiene_first_seen;
        self.llm_backend_outage = store.llm_backend_outage;
        self.llm_outage_packages = store.llm_outage_packages;
        self.last_cycle_dispatch = store.last_cycle_dispatch;
        self.pending_target_cleanups = store.pending_target_cleanups;
        // A (re)load means nothing in memory was taken by this
        // process: every lock in the store came from the file, so
        // a CLI takeover of one is adopted like any other disk
        // change — the taken marks from before the load are stale.
        self.entry_locks_taken.clear();
        self.record_locks_taken.clear();
        // A reload (a restart, or the daemon's cycle-start
        // reload) re-records the outstanding notifications
        // into the notifier, so the next flush sends them. A
        // disabled notifier records nothing.
        self.requeue_pending_notifications();
        Ok(())
    }

    /// Refresh the load-time snapshots to the in-memory state: the
    /// store now matches the file just written. Called at the end of
    /// a mutable load and after a successful `save` or a `Written`
    /// guarded save, never after a failed or refused write.
    fn refresh_loaded_snapshots(&mut self) {
        self.loaded_entries = self
            .entries
            .iter()
            .map(|e| ((e.package.clone(), e.instance.clone()), e.clone()))
            .collect();
        self.loaded_reviews = self
            .reviews
            .iter()
            .map(|r| ((r.instance.clone(), r.reference.clone()), r.clone()))
            .collect();
        self.loaded_pending_cleanups = self
            .pending_target_cleanups
            .iter()
            .map(|c| c.run_id.clone())
            .collect();
        // A lock this process took stays taken only while the entry
        // or record still holds a lock: releasing it (or dropping
        // the entry) releases the claim, so a later disk lock for
        // the same work item is adopted like any other CLI change.
        let live_entry_locks: std::collections::HashSet<(String, String)> = self
            .entries
            .iter()
            .filter(|e| e.lock.is_some())
            .map(|e| (e.package.clone(), e.instance.clone()))
            .collect();
        self.entry_locks_taken
            .retain(|key| live_entry_locks.contains(key));
        let live_record_locks: std::collections::HashSet<(String, String)> = self
            .reviews
            .iter()
            .filter(|r| r.lock.is_some())
            .map(|r| (r.instance.clone(), r.reference.clone()))
            .collect();
        self.record_locks_taken
            .retain(|key| live_record_locks.contains(key));
    }

    /// Merge what a lock-bypassing writer (the heartbeat CLI) landed
    /// on disk since this store was loaded, into the in-memory store,
    /// so the next save does not silently discard it. The daemon
    /// reloads once at cycle start and its saves are blind renames,
    /// so without this a CLI mutation landing mid-cycle returns
    /// Written and is then overwritten with the daemon's stale copy
    /// — a silent loss that erases a queued entry, a claim, and its
    /// journal. The merge covers entries, review records, and the pending
    /// target cleanups alike: a disk-only entry, record, or cleanup
    /// is adopted wholesale; a shared one merges field by field,
    /// with the load-time snapshot as the oracle — a field the
    /// daemon did not touch since the load adopts the disk value,
    /// a field the daemon touched keeps the in-memory value. The
    /// journal always unions (it is append-only, so both actors'
    /// events survive), and a lock the daemon holds keeps its
    /// heartbeat fields merged from the disk lock of the same
    /// identity (see `ItemLock::merge_heartbeat`). Queue-level
    /// fields stay in-memory, with one exception: the pending
    /// target cleanups — a CLI takeover defers a cleanup into
    /// them (see `clear_spawn_for`), so a disk cleanup whose
    /// run id is in neither memory nor the load-time snapshot
    /// is adopted by run id, and a shared run keeps the
    /// in-memory path. A run in the snapshot but not in memory
    /// was swept by this daemon since the load, so its stale
    /// disk copy must not resurrect it. Every other
    /// queue-level field stays in-memory: no
    /// CLI act mutates them (the CLI acts are entry, record, and
    /// pending-cleanup mutations), so there is nothing to adopt.
    /// The entry's `updated_at` keeps the newer of the in-memory and
    /// disk stamps when anything was adopted — adopting the disk
    /// stamp unconditionally would rewind an entry the daemon moved
    /// on after the disk copy was written. A missing file merges
    /// nothing; a file that cannot be read fails the merge, so the
    /// save never overwrites bytes it could not see; a file whose
    /// bytes do not parse carries no CLI mutation (a CLI write is
    /// always a well-formed store), so the save proceeds and heals
    /// it, loudly. On a merge the load-time stamps are refreshed to
    /// the merged-from file. Returns true when anything was adopted.
    ///
    /// Two concurrent writes to the same work cannot both win: when
    /// the daemon and the CLI both claim the same entry, or both
    /// create the same (package, instance), the daemon's in-memory
    /// copy wins — the CLI cannot see the daemon's unpersisted
    /// mutation, and the daemon cannot see the CLI's until it saves.
    /// Field-wise merging can leave different fields reflecting
    /// different actors (a daemon-owned status with an adopted CLI
    /// lock); the journal union preserves both actors' history.
    pub fn merge_disk_changes(&mut self) -> Result<bool, QueueError> {
        self.merge_disk_state().map(|(merged, _)| merged)
    }

    fn merge_disk_state(&mut self) -> Result<(bool, Option<String>), QueueError> {
        // One read: this text is both the existence check and the
        // parse input, so the merge can never approve one version of
        // the file and parse another that landed in between.
        let text = match fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((false, None)),
            Err(e) => {
                return Err(QueueError(format!(
                    "cannot read queue file {} for the disk merge: {e}",
                    self.path
                )));
            }
        };
        let mut disk = Self::empty(&self.path, None);
        if let Err(e) = disk.load_from_text(&text) {
            eprintln!(
                "cannot parse queue file {} for the disk merge ({e}): no CLI mutation is recorded in unparsable bytes, saving the in-memory queue over it",
                self.path
            );
            return Ok((false, None));
        }
        let mut merged = false;
        // One clock reading for the whole merge: staleness is
        // judged at the same instant for every entry and record.
        let now = now_unix();
        // Keep instance wildcards and first-match order within each package.
        fn by_package(entries: &[QueueEntry]) -> std::collections::HashMap<&str, Vec<&QueueEntry>> {
            let mut index = std::collections::HashMap::with_capacity(entries.len());
            for entry in entries {
                index
                    .entry(entry.package.as_str())
                    .or_insert_with(Vec::new)
                    .push(entry);
            }
            index
        }
        fn first_match<'a>(
            candidates: &[&'a QueueEntry],
            entry: &QueueEntry,
        ) -> Option<&'a QueueEntry> {
            candidates
                .iter()
                .copied()
                .find(|e| e.matches_work_item(&entry.package, &entry.instance))
        }
        // Disk-only entries and records are adopted wholesale: the
        // daemon never saw them, so nothing in memory conflicts.
        let mut memory = by_package(&self.entries);
        let mut additions = Vec::new();
        for disk_entry in &disk.entries {
            // Work-item identity, not strict identity: an
            // empty instance is a wildcard (see
            // `matches_work_item`), so a daemon refresh that
            // stamps the instance ("" -> "default") must
            // not make the disk's pre-refresh entry look
            // disk-only — adopting it would duplicate the
            // work item, and the next load's compact would
            // drop the refreshed entry on an updated_at tie.
            let candidates = memory.entry(&disk_entry.package).or_default();
            if first_match(candidates, disk_entry).is_none() {
                candidates.push(disk_entry);
                additions.push(disk_entry.clone());
                merged = true;
            }
        }
        drop(memory);
        self.entries.extend(additions);
        for disk_record in &disk.reviews {
            if !self
                .reviews
                .iter()
                .any(|r| r.matches_review(&disk_record.instance, &disk_record.reference))
            {
                self.reviews.push(disk_record.clone());
                merged = true;
            }
        }
        // Pending target cleanups are the one queue-level list a
        // lock-bypassing writer mutates: a CLI takeover defers a
        // cleanup into it (see `clear_spawn_for`), so a daemon
        // save that wrote its own list would drop the CLI's
        // addition. Adopt a disk cleanup by run id only when it
        // is in neither memory nor the load-time snapshot — one
        // entry per run, so a shared run keeps the in-memory
        // path (the daemon's copy wins on conflict, like a
        // shared entry). A run in the snapshot but not in memory
        // was swept by this daemon since the load: the disk copy
        // carrying it is stale (it predates the sweep), so it
        // must not come back — adopting it would re-queue a
        // cleanup the sweep already finished, and the next
        // cycle's save would keep resurrecting it.
        for disk_cleanup in &disk.pending_target_cleanups {
            if !self
                .pending_target_cleanups
                .iter()
                .any(|c| c.run_id == disk_cleanup.run_id)
                && !self.loaded_pending_cleanups.contains(&disk_cleanup.run_id)
            {
                self.pending_target_cleanups.push(disk_cleanup.clone());
                merged = true;
            }
        }
        // Shared entries and records merge field by field against
        // the load-time snapshot (see `merge_entry_fields` /
        // `merge_record_fields`).
        let on_disk = by_package(&disk.entries);
        for entry in self.entries.iter_mut() {
            let Some(disk_entry) = on_disk
                .get(entry.package.as_str())
                .and_then(|candidates| first_match(candidates, entry))
            else {
                continue;
            };
            // Even equal rows may need journal trimming or lock reconciliation.
            if entry.lock.is_none()
                && entry.events.len() <= QUEUE_EVENT_JOURNAL_CAP
                && entry == disk_entry
            {
                continue;
            }
            // The disk copy carries the load-time identity: the daemon
            // may have re-stamped the in-memory instance since the
            // load (a Hotfix refresh stamps "" -> "default", see
            // `Queue::add`), so the memory key misses the snapshot
            // and the CLI mutation is lost. The disk entry is the
            // one being merged, so its key is the oracle's key.
            let snapshot = self
                .loaded_entries
                .get(&(disk_entry.package.clone(), disk_entry.instance.clone()));
            let daemon_took = self
                .entry_locks_taken
                .contains(&(entry.package.clone(), entry.instance.clone()));
            if Self::merge_entry_fields(entry, snapshot, disk_entry, daemon_took, now)? {
                merged = true;
            }
        }
        for record in self.reviews.iter_mut() {
            let Some(disk_record) = disk
                .reviews
                .iter()
                .find(|r| r.matches_review(&record.instance, &record.reference))
            else {
                continue;
            };
            let snapshot = self
                .loaded_reviews
                .get(&(record.instance.clone(), record.reference.clone()));
            let daemon_took = self
                .record_locks_taken
                .contains(&(record.instance.clone(), record.reference.clone()));
            if Self::merge_record_fields(record, snapshot, disk_record, daemon_took, now)? {
                merged = true;
            }
        }
        if merged {
            self.loaded_mtime = disk.loaded_mtime;
            self.loaded_hash = disk.loaded_hash;
        }
        Ok((merged, Some(text)))
    }

    /// Merge the disk lock into the in-memory lock with the load-time
    /// snapshot as the oracle (the shared lock rule for entries and
    /// records), in this order: a disk lock of the same identity
    /// merges only its newer heartbeat fields; a stale (reclaimable)
    /// in-memory lock yields to a disk takeover or clear, so a CLI
    /// takeover of a stuck dispatch survives the daemon's next save
    /// (see `daemon_save_adopts_a_cli_takeover_of_a_stale_lock`); the
    /// daemon's lock wins when the daemon took it since the load
    /// (`daemon_took`) or touched it since the snapshot (memory
    /// differs from snapshot) — a disk lock of a different identity
    /// never displaces a live one (see
    /// `daemon_save_does_not_merge_a_different_lock`). The taken
    /// flag is the discriminator the snapshot cannot give: our own
    /// saves refresh the snapshot, so a lock the daemon took reads
    /// memory-equals-snapshot exactly like a lock it merely loaded.
    /// When the daemon neither took nor touched the lock (memory
    /// equals snapshot), a changed or removed disk lock is a CLI
    /// mutation — a takeover or a clear — and is adopted whole, so
    /// a daemon save never writes a stale lock back over a CLI
    /// claim or resurrects a lock the CLI cleared. Returns the
    /// merged lock and whether anything was adopted.
    fn merge_lock_fields(
        memory: &Option<ItemLock>,
        snapshot: &Option<ItemLock>,
        disk: &Option<ItemLock>,
        daemon_took: bool,
        now: u64,
    ) -> (Option<ItemLock>, bool) {
        // Same identity on both sides: merge the newer heartbeat
        // fields, whichever side wins the identity below.
        if let (Some(memory), Some(disk_lock)) = (memory, disk) {
            if memory.locked_by == disk_lock.locked_by && memory.locked_at == disk_lock.locked_at {
                let mut lock = memory.clone();
                let adopted = lock.merge_heartbeat(disk_lock);
                return (Some(lock), adopted);
            }
        }
        // A stale in-memory lock is dead work, however the daemon
        // got it — but only against a disk change: a takeover (a
        // different lock on disk) or a clear (the snapshot held a
        // lock the disk removed) wins, so the daemon's next save
        // never writes the stale lock back over the takeover. A
        // disk that never carried the lock says nothing about it:
        // the daemon's own take is not on disk yet, so the
        // daemon-wins rule below keeps it. A live lock keeps that
        // rule too.
        if memory.as_ref().is_some_and(|lock| lock.reclaimable(now))
            && (disk.is_some() || snapshot.is_some())
        {
            return (disk.clone(), disk != memory);
        }
        // A lock this process took, or one the daemon touched since
        // the snapshot, is owned by the live daemon: it wins.
        if daemon_took || memory != snapshot {
            return (memory.clone(), false);
        }
        // Untouched, and a different (or removed) disk lock: adopt it.
        (disk.clone(), disk != memory)
    }

    /// Merge one shared entry's disk copy into the in-memory entry,
    /// field by field, with the load-time snapshot as the oracle: a
    /// field the daemon did not touch since the load (memory equals
    /// snapshot) adopts the disk value; a field the daemon touched
    /// (memory differs from snapshot) keeps the in-memory value. The
    /// journal always unions — it is append-only, so both actors'
    /// events survive — and the lock follows the shared merge (see
    /// `merge_lock_fields`): a live daemon lock wins when the daemon
    /// touched it, a stale one yields to the disk lock, a changed or
    /// removed disk lock on an untouched entry is adopted whole, and
    /// a disk lock of the same identity merges only its newer
    /// heartbeat fields. Returns true when the entry changed. The
    /// merge runs
    /// over the serialized JSON values, so a field added to the
    /// struct later is covered without a new merge arm: the field
    /// lists are the structs themselves. An entry created in memory
    /// after the load has no snapshot: the in-memory copy stands
    /// whole (see `merge_disk_changes`).
    fn merge_entry_fields(
        entry: &mut QueueEntry,
        snapshot: Option<&QueueEntry>,
        disk: &QueueEntry,
        daemon_took: bool,
        now: u64,
    ) -> Result<bool, QueueError> {
        let Some(snapshot) = snapshot else {
            return Ok(false);
        };
        let mem_v = serde_json::to_value(&*entry)
            .map_err(|e| QueueError(format!("cannot serialize queue entry: {e}")))?;
        let snap_v = serde_json::to_value(snapshot)
            .map_err(|e| QueueError(format!("cannot serialize queue entry: {e}")))?;
        let disk_v = serde_json::to_value(disk)
            .map_err(|e| QueueError(format!("cannot serialize queue entry: {e}")))?;
        let mut merged_v = mem_v.clone();
        let mut adopted = false;
        let mut keys: Vec<&str> = Vec::new();
        for v in [&mem_v, &snap_v, &disk_v] {
            if let serde_json::Value::Object(map) = v {
                for k in map.keys() {
                    if !keys.contains(&k.as_str()) {
                        keys.push(k.as_str());
                    }
                }
            }
        }
        for key in keys {
            // The journal unions below, the lock merges by identity,
            // and `updated_at` takes the numeric max when anything
            // was adopted — none of the three follows the plain
            // adopt-when-untouched rule.
            if key == "events" || key == "lock" || key == "updated_at" {
                continue;
            }
            if key == "escalation_pending" {
                // A superseding escalation (new ask) landing on disk
                // while the daemon promotes the old marker: the
                // daemon cleared the field (memory null) for the old
                // marker, but the disk marker is a newer one, not
                // the promoted one — adopt it instead of dropping
                // the new ask's delivery record, or the next
                // re-escalation sends it once more. Any other case
                // (the daemon's own marker in memory, or the disk
                // still carrying the promoted marker) follows the
                // plain rule below.
                let memory_cleared = mem_v.get(key).is_none_or(|v| v.is_null());
                if memory_cleared {
                    if let Some(disk_marker) = disk_v.get(key) {
                        if !disk_marker.is_null() && Some(disk_marker) != snap_v.get(key) {
                            let Some(merged) = merged_v.as_object_mut() else {
                                return Err(QueueError(
                                    "queue entry did not serialize as an object".to_string(),
                                ));
                            };
                            merged.insert(key.to_string(), disk_marker.clone());
                            adopted = true;
                            continue;
                        }
                    }
                }
            }
            if mem_v.get(key) == snap_v.get(key) {
                if disk_v.get(key) != mem_v.get(key) {
                    adopted = true;
                }
                let Some(merged) = merged_v.as_object_mut() else {
                    return Err(QueueError(
                        "queue entry did not serialize as an object".to_string(),
                    ));
                };
                match disk_v.get(key) {
                    Some(value) => {
                        merged.insert(key.to_string(), value.clone());
                    }
                    None => {
                        merged.remove(key);
                    }
                }
            }
        }
        // Journal union: append disk events not already present, in
        // disk order, then cap like `push_event`.
        let mut journal = entry.events.clone();
        for event in &disk.events {
            if !journal.contains(event) {
                journal.push(event.clone());
                adopted = true;
            }
        }
        if journal.len() > QUEUE_EVENT_JOURNAL_CAP {
            let overflow = journal.len() - QUEUE_EVENT_JOURNAL_CAP;
            journal.drain(..overflow);
        }
        // Lock: the shared merge (see `merge_lock_fields`) — a live
        // daemon lock wins when the daemon took or touched it, a
        // stale one yields to the disk lock; a changed or removed
        // disk lock on an untouched entry is a CLI takeover or clear
        // and is adopted whole.
        let (merged_lock, lock_adopted) =
            Self::merge_lock_fields(&entry.lock, &snapshot.lock, &disk.lock, daemon_took, now);
        adopted = adopted || lock_adopted;
        let mut merged_entry: QueueEntry = serde_json::from_value(merged_v)
            .map_err(|e| QueueError(format!("cannot deserialize merged queue entry: {e}")))?;
        merged_entry.events = journal;
        merged_entry.lock = merged_lock;
        if adopted {
            // `updated_at` holds epoch seconds as a string (see
            // `now_iso`): compare numerically, never lexicographically
            // — "9" sorts after "10" as text but is the older instant.
            let secs = |s: &str| s.parse::<u64>().unwrap_or(0);
            if secs(&disk.updated_at) > secs(&merged_entry.updated_at) {
                merged_entry.updated_at = disk.updated_at.clone();
            }
        }
        let changed = *entry != merged_entry;
        *entry = merged_entry;
        Ok(changed)
    }

    /// Fields the load repair (`repair_review_records`) clears
    /// for records whose action is not accept-trivial (or that
    /// are terminal): the disk copy the merge reads has already
    /// been repaired, so a disk null here is the repair, not
    /// another writer clearing the field — and only the daemon
    /// writes these fields, so a live in-memory value is never
    /// a stale one the disk should overwrite.
    const REPAIR_CLEARED_RECORD_KEYS: [&str; 10] = [
        "grace_until",
        "grace_tier",
        "grace_fingerprint",
        "grace_started",
        "pending_action_intent",
        "approval_approver",
        "approval_review_id",
        "approval_snapshot",
        "approval_head",
        "approval_at",
    ];

    /// Merge one shared review record's disk copy into the in-memory
    /// record, field by field, with the load-time snapshot as the
    /// oracle — the record half of `merge_entry_fields`. Review
    /// records carry no journal, so only the lock and `updated_at`
    /// take the special path.
    fn merge_record_fields(
        record: &mut ReviewRecord,
        snapshot: Option<&ReviewRecord>,
        disk: &ReviewRecord,
        daemon_took: bool,
        now: u64,
    ) -> Result<bool, QueueError> {
        let Some(snapshot) = snapshot else {
            return Ok(false);
        };
        let mem_v = serde_json::to_value(&*record)
            .map_err(|e| QueueError(format!("cannot serialize review record: {e}")))?;
        let snap_v = serde_json::to_value(snapshot)
            .map_err(|e| QueueError(format!("cannot serialize review record: {e}")))?;
        let disk_v = serde_json::to_value(disk)
            .map_err(|e| QueueError(format!("cannot serialize review record: {e}")))?;
        let mut merged_v = mem_v.clone();
        let mut adopted = false;
        let mut keys: Vec<&str> = Vec::new();
        for v in [&mem_v, &snap_v, &disk_v] {
            if let serde_json::Value::Object(map) = v {
                for k in map.keys() {
                    if !keys.contains(&k.as_str()) {
                        keys.push(k.as_str());
                    }
                }
            }
        }
        for key in keys {
            if key == "lock" || key == "updated_at" {
                continue;
            }
            // Never let a repaired-away null clobber a live
            // in-memory value (see `REPAIR_CLEARED_RECORD_KEYS`):
            // the disk copy was repaired on load, so its null
            // is the repair, not a writer clearing the field.
            let disk_is_null = disk_v.get(key).is_none_or(|v| v.is_null());
            let mem_is_set = mem_v.get(key).is_some_and(|v| !v.is_null());
            if Self::REPAIR_CLEARED_RECORD_KEYS.contains(&key) && disk_is_null && mem_is_set {
                continue;
            }
            if mem_v.get(key) == snap_v.get(key) {
                if disk_v.get(key) != mem_v.get(key) {
                    adopted = true;
                }
                let Some(merged) = merged_v.as_object_mut() else {
                    return Err(QueueError(
                        "review record did not serialize as an object".to_string(),
                    ));
                };
                match disk_v.get(key) {
                    Some(value) => {
                        merged.insert(key.to_string(), value.clone());
                    }
                    None => {
                        merged.remove(key);
                    }
                }
            }
        }
        // Lock: the shared merge (see `merge_lock_fields`) — a live
        // daemon lock wins when the daemon took or touched it, a
        // stale one yields to the disk lock; a changed or removed
        // disk lock on an untouched record is a CLI takeover or clear
        // and is adopted whole.
        let (merged_lock, lock_adopted) =
            Self::merge_lock_fields(&record.lock, &snapshot.lock, &disk.lock, daemon_took, now);
        adopted = adopted || lock_adopted;
        let mut merged_record: ReviewRecord = serde_json::from_value(merged_v)
            .map_err(|e| QueueError(format!("cannot deserialize merged review record: {e}")))?;
        merged_record.lock = merged_lock;
        if adopted {
            let secs = |s: &str| s.parse::<u64>().unwrap_or(0);
            if secs(&disk.updated_at) > secs(&merged_record.updated_at) {
                merged_record.updated_at = disk.updated_at.clone();
            }
        }
        let changed = *record != merged_record;
        *record = merged_record;
        Ok(changed)
    }

    /// Write the queue state file atomically. In dry-run, prints what it
    /// WOULD write and writes nothing. Before writing, the changes a
    /// lock-bypassing writer landed on disk since the load are merged
    /// in (see `merge_disk_changes`), so a daemon save never silently
    /// discards a mid-cycle CLI mutation. Terminal review
    /// records older than `TERMINAL_RETENTION_DAYS` are pruned from
    /// the file (not from memory) — except records whose FIXABLE
    /// verdict still holds the Factory forward
    /// (`ReviewRecord::hold`): a hold outlives terminal pruning,
    /// like the skill's prune keeps a FIXABLE stamp while it may
    /// hold the forward.
    pub fn save(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        self.save_with_writer(dry_run, crate::atomic::atomic_write)
    }

    fn save_with_writer(
        &mut self,
        dry_run: &DryRun,
        write: impl FnOnce(&Path, &str) -> Result<(), String>,
    ) -> Result<(), QueueError> {
        // A read-only queue (`open_read`) holds no lock: refusing
        // the save keeps a read from racing a writer's
        // read-modify-write. The guarded save (`save_if_unmodified`)
        // is the exception: it checks the load-time mtime instead.
        if self.lock_file.is_none() {
            return Err(QueueError(
                "cannot save a read-only queue: open_read takes no lock".to_string(),
            ));
        }
        if !dry_run.allow(&format!("write queue state file {}", self.path)) {
            return Ok(());
        }
        // Serialize the merge-plus-write against guarded saves: the
        // CLI's guarded save takes the same guard lock inside
        // `atomic_write_if_unchanged`, so no CLI write can land
        // between the merge's disk read and the rename below — the
        // merge always reads the current disk state, and the file it
        // writes is the merged one. The lock is held until the
        // function returns.
        let _guard = crate::atomic::guard_lock(Path::new(&self.path)).map_err(QueueError)?;
        // Persist deliveries from earlier flushes first: a pending
        // notification the notifier confirms delivered moves onto
        // its delivered marker here, so this save writes the
        // delivered state instead of re-saving the pending one.
        // A promotion that finds nothing delivered changes nothing.
        self.promote_delivered_notifications();
        // Merge first: a change a lock-bypassing writer landed on
        // disk since this store was loaded would otherwise be
        // overwritten by the blind rename below (see
        // `merge_disk_changes`).
        let (_, disk) = self.merge_disk_state()?;
        let text = self.serialize_for_save()?;

        // Compare the final bytes under the guard, including pruning and migrations.
        // Replace symlinks as before: guarded writers require a regular file.
        if disk.as_deref() != Some(text.as_str())
            || !fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_file())
        {
            write(Path::new(&self.path), &text).map_err(QueueError)?;
        }

        // Even an identical file may contain a CLI edit just adopted above.
        self.loaded_mtime = std::fs::metadata(&self.path)
            .and_then(|m| m.modified())
            .ok();
        self.loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
        self.refresh_loaded_snapshots();
        drop(_guard);
        self.report_progress();

        Ok(())
    }

    /// Serialize the store for a save: the entries plus the review records
    /// with terminal pruning, records older than `TERMINAL_RETENTION_DAYS`
    /// dropped from the written copy, not from memory, except records whose
    /// FIXABLE verdict still holds the Factory forward
    /// (`ReviewRecord::hold`): a hold outlives terminal pruning, like the
    /// skill's prune keeps a FIXABLE stamp while it may hold the forward.
    /// The text carries its trailing newline; callers write it exactly as
    /// given. Shared by `save` and `save_if_unmodified`, so the two writes
    /// never drift apart.
    fn serialize_for_save(&self) -> Result<String, QueueError> {
        let now = now_unix();
        let cutoff = now.saturating_sub(TERMINAL_RETENTION_DAYS * 86_400);
        let reviews: Vec<&ReviewRecord> = self
            .reviews
            .iter()
            .filter(|r| {
                r.status != "terminal"
                    || r.hold
                    || r.updated_at.parse::<u64>().map_or(true, |ts| ts > cutoff)
            })
            .collect();
        let store = QueueStoreFile {
            entries: &self.entries,
            reviews,
            pool_stamps: self.pool_stamps.clone(),
            cleanup_last_run_unix: self.cleanup_last_run_unix,
            reviewer_discovery: self.reviewer_discovery.clone(),
            unknown_items: self.unknown_items.clone(),
            submission_baseline: self.submission_baseline.clone(),
            decisions: self.decisions.clone(),
            scan_cursor: self.scan_cursor.clone(),
            cleanup_hygiene_first_seen: self.cleanup_hygiene_first_seen.clone(),
            llm_backend_outage: self.llm_backend_outage.clone(),
            llm_outage_packages: self.llm_outage_packages.clone(),
            last_cycle_dispatch: self.last_cycle_dispatch.clone(),
            pending_target_cleanups: self.pending_target_cleanups.clone(),
        };
        let mut text = serde_json::to_string_pretty(&store)
            .map_err(|e| QueueError(format!("cannot serialize queue: {e}")))?;
        text.push('\n');
        Ok(text)
    }

    /// Write the queue state file atomically, but only when the target file is
    /// unchanged since this store was loaded (its mtime still equals the
    /// load-time stamp and its bytes still hash to the load-time hash): the
    /// heartbeat's guarded save, for a writer that cannot hold the file lock,
    /// the daemon holds it for its whole run, so the heartbeat CLI loads
    /// read-only and saves optimistically instead. The hash is the gate that
    /// makes the check reliable: the mtime alone cannot tell a concurrent save
    /// apart, two back-to-back writes can share one tick. In dry-run, logs the
    /// would-do like `save` and writes nothing (nothing to race). Returns
    /// `Changed` when the file moved under the caller (nothing was written):
    /// the caller reloads, re-applies its mutation, and retries, bounded by
    /// `HEARTBEAT_SAVE_ATTEMPTS`. A successful write refreshes the load-time
    /// stamps, so a second guarded save without a reload compares against the
    /// just-written file. The guard read carries no size cap: the queue load
    /// reads unbounded, so a cap here would refuse a store the daemon itself
    /// wrote — a valid queue over the cap would load fine but could never
    /// heartbeat again, letting live locks go stale. The guard read allocates
    /// a second full copy of the file (peak 2x the store while the load's
    /// copy is held); the no-follow, nonblocking and regular-file checks
    /// still apply.
    pub fn save_if_unmodified(&mut self, dry_run: &DryRun) -> Result<GuardedSave, QueueError> {
        if !dry_run.allow(&format!("write queue state file {}", self.path)) {
            return Ok(GuardedSave::Written);
        }
        // Persist deliveries from earlier flushes first (see
        // `save`): the guarded save writes the delivered
        // markers, not the pending ones.
        self.promote_delivered_notifications();
        let text = self.serialize_for_save()?;
        let written = crate::atomic::atomic_write_if_unchanged(
            Path::new(&self.path),
            &text,
            self.loaded_mtime,
            self.loaded_hash,
            None,
        )
        .map_err(QueueError)?;
        if written {
            self.loaded_mtime = std::fs::metadata(&self.path)
                .and_then(|m| m.modified())
                .ok();
            self.loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
            self.refresh_loaded_snapshots();
            Ok(GuardedSave::Written)
        } else {
            Ok(GuardedSave::Changed)
        }
    }

    /// Persist the store, then notify for what landed (the stage
    /// contract): a successful save flushes the notifications
    /// the run recorded; a failed save discards the pending events
    /// and returns the error. The discard is the point: the pending
    /// set is shared across views of the store, so without it the
    /// next stage's successful save and flush would send them for
    /// state that never landed. Retries stay queued for a later
    /// flush — the run continues past a stage failure, so one
    /// exists. When the save set markers for the discarded events
    /// (cooldown markers, hygiene first-seen), the caller clears
    /// them in the `Err` arm: a later save must not persist
    /// markers for events that were discarded.
    pub fn save_and_flush(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        match self.save(dry_run) {
            Ok(()) => {
                self.notifier().flush(dry_run);
                self.save_promoted_markers(dry_run);
                Ok(())
            }
            Err(e) => {
                self.notifier().discard_pending();
                Err(e)
            }
        }
    }

    /// Like `save_and_flush`, for the last save in the run: a
    /// failed save discards the pending events and then flushes
    /// the retries — they report state that already landed, and
    /// the run ends here, so no later flush exists to send them.
    /// The dispatcher is the last stage; a per-entry save failure
    /// aborts the batch the same way.
    pub fn save_and_flush_last(&mut self, dry_run: &DryRun) -> Result<(), QueueError> {
        match self.save(dry_run) {
            Ok(()) => {
                self.notifier().flush(dry_run);
                self.save_promoted_markers(dry_run);
                Ok(())
            }
            Err(e) => {
                self.notifier().discard_pending();
                self.notifier().flush(dry_run);
                Err(e)
            }
        }
    }

    /// Move pending notifications the notifier confirms delivered
    /// onto their delivered markers: an escalation, cooldown-expiry,
    /// or hotfix-arrival the flush sent is marked notified, so a
    /// later sweep or re-escalation does not send it again. A
    /// pending notification the flush did not deliver stays
    /// pending — the next run re-sends it. Returns true when any
    /// marker moved. Delivery is read from the notifier's sent set
    /// (`was_told`, without counting dry-run notes: a preview is
    /// not a send). Callers save again when this returns true, so
    /// the moved markers reach the file promptly; a crash between
    /// the flush and that save re-sends once (the pending marker
    /// is still in the file), never loses the notification.
    pub fn promote_delivered_notifications(&mut self) -> bool {
        let mut promoted = false;
        for entry in self.entries.iter_mut() {
            let Some(marker) = entry.escalation_pending.clone() else {
                continue;
            };
            // The marker carries the reason separately from the
            // fingerprint: the reason rebuilds the event from the
            // entry's current handoff, so the rebuilt event matches
            // the recorded one when the handoff is unchanged — the
            // normal case. A handoff that moved since the marker
            // was set leaves the pending marker for the next
            // escalation to supersede.
            let event = NotifyEvent::blocked_package(entry, &marker.reason);
            if self.notifier.was_told(&event, false) {
                entry.escalation_notified = Some(marker);
                entry.escalation_pending = None;
                promoted = true;
            }
        }
        for record in self.reviews.iter_mut() {
            if record.cooldown_expired_pending {
                if let Some(event) = NotifyEvent::cooldown_expired(record) {
                    if self.notifier.was_told(&event, false) {
                        record.cooldown_expired_notified = true;
                        record.cooldown_expired_pending = false;
                        promoted = true;
                    }
                }
            }
            if let Some(fingerprint) = record.hotfix_arrival_pending.clone() {
                let event = NotifyEvent::hotfix_arrived_with_fingerprint(record, &fingerprint);
                if self.notifier.was_told(&event, false) {
                    record.hotfix_arrival_notified = true;
                    record.hotfix_arrival_pending = None;
                    promoted = true;
                }
            }
        }
        promoted
    }

    /// Re-record the outstanding notifications into the notifier:
    /// after a load (a restart, or the daemon's cycle-start reload)
    /// or a notifier attach, the pending markers in the file are
    /// the only record of notifications a failed send left
    /// undelivered — recording them again lets the next flush send
    /// them without a new escalation or sweep trigger. A disabled
    /// notifier records nothing, so the markers stay durable. The
    /// notifier dedups against sent, pending, and retries, so a
    /// requeue never double-records an event already queued.
    pub fn requeue_pending_notifications(&mut self) {
        for entry in &self.entries {
            let Some(marker) = &entry.escalation_pending else {
                continue;
            };
            let event = NotifyEvent::blocked_package(entry, &marker.reason);
            self.notifier.notify(&event);
        }
        for record in &self.reviews {
            if record.cooldown_expired_pending {
                if let Some(event) = NotifyEvent::cooldown_expired(record) {
                    self.notifier.notify(&event);
                }
            }
            if let Some(fingerprint) = &record.hotfix_arrival_pending {
                let event = NotifyEvent::hotfix_arrived_with_fingerprint(record, fingerprint);
                self.notifier.notify(&event);
            }
        }
    }

    /// Persist markers a flush just promoted: after a successful
    /// save-and-flush, the delivered notifications' markers moved
    /// from pending to notified in memory — a second save writes
    /// them, so a crash before the next cycle does not re-send
    /// them. A failed promotion save is logged, not fatal: the
    /// delivery already landed, so the worst case is one duplicate
    /// send on the next run.
    fn save_promoted_markers(&mut self, dry_run: &DryRun) {
        if self.promote_delivered_notifications() {
            if let Err(e) = self.save(dry_run) {
                eprintln!(
                    "could not persist delivered-notification markers ({e}): the next run may re-send once"
                );
            }
        }
    }

    /// The error for a lookup that found no entry for the
    /// (package, instance) pair. The instance is named only when
    /// one was given, so the legacy package-only callers keep
    /// their exact message.
    fn no_entry_error(package: &str, instance: &str) -> QueueError {
        if instance.is_empty() {
            QueueError(format!("no queue entry for package {package:?}"))
        } else {
            QueueError(format!(
                "no queue entry for package {package:?} (instance {instance:?})"
            ))
        }
    }

    /// Return the entry for `package`, or None. Matches the first
    /// entry for the package with no instance (see `find_for`):
    /// callers that hold an instance-carrying entry use that
    /// instead, so they never act on another instance's entry.
    pub fn find(&self, package: &str) -> Option<&QueueEntry> {
        self.find_for(package, "")
    }

    /// Return the entry for the (package, instance) pair, or None.
    /// Matches strictly (see `QueueEntry::matches_identity`): an
    /// empty instance matches only entries with no instance.
    pub fn find_for(&self, package: &str, instance: &str) -> Option<&QueueEntry> {
        self.entries
            .iter()
            .find(|e| e.matches_identity(package, instance))
    }

    /// True when a task for `package` is already pending or running.
    /// Checks every entry, not just the first: once a non-pending
    /// entry (blocked / done) exists for a package, `find` would return
    /// that one and miss a later pending duplicate.
    pub fn in_flight(&self, package: &str) -> bool {
        self.in_flight_for(package, "")
    }

    /// True when a task for the (package, instance) work item is
    /// already pending or running. Keys on the work-item identity
    /// (see `QueueEntry::matches_work_item`): a pending Hotfix
    /// entry for another instance does not count, and a pending
    /// Routine entry (no instance) counts for every instance.
    pub fn in_flight_for(&self, package: &str, instance: &str) -> bool {
        self.entries.iter().any(|e| {
            e.matches_work_item(package, instance)
                && (e.status == "pending" || e.status == "in_progress")
        })
    }

    /// Resolve an omitted instance the way the heartbeat does:
    /// the caller names the package only, and the store pins the
    /// one entry for it. A pinned instance passes through
    /// unchanged (the caller's lookup errors when no such entry
    /// exists); no entry for the package returns `None`, so the
    /// caller can take its creation path; several entries refuse
    /// as ambiguous, never guessed. The one omitted-instance rule,
    /// read by the external event, claim, and heartbeat paths, so
    /// it changes once.
    pub fn resolve_instance(
        &self,
        package: &str,
        instance: &str,
        action: &str,
    ) -> Result<Option<String>, QueueError> {
        if !instance.is_empty() {
            return Ok(Some(instance.to_string()));
        }
        let mut instances: Vec<&str> = self
            .entries
            .iter()
            .filter(|e| e.package == package)
            .map(|e| e.instance.as_str())
            .collect();
        instances.sort_unstable();
        instances.dedup();
        match instances.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some((*one).to_string())),
            several => Err(QueueError(format!(
                "cannot {action} {package}: the package exists on several instances ({}); name the instance",
                several.join(", ")
            ))),
        }
    }

    /// Map a handover revoke outcome to the takeover refusal it
    /// carries, if any: a completed or failed run stays parked for
    /// collect, a revoked run with an unattested completion stays
    /// parked for watcher attestation, a permanently unreadable
    /// file stays for triage, a transient failure stays for the
    /// next cycle. One mapping for both the read-only inspect and
    /// the live revoke, so the two never drift apart — except the
    /// revoked-with-completion and revoked-with-unusable-completion
    /// arms, which only the live revoke reports (the inspect never
    /// checks for a sidecar), so a dry-run eligibility check passes
    /// the entry and the live reconcile refuses it; the live path
    /// is the enforcement point. A plain revoked handover is
    /// likewise live-only: the reconcile refuses it inside the
    /// attestation window and only takes over past it. A revocable
    /// or gone file carries no refusal.
    fn handover_takeover_refusal(
        package: &str,
        path: &str,
        outcome: Result<Option<crate::handover::RevokeOutcome>, crate::handover::RevokeError>,
    ) -> Result<(), QueueError> {
        match outcome {
            Ok(Some(crate::handover::RevokeOutcome::Completed)) => Err(QueueError(format!(
                "cannot take over {package}: its handover already completed and awaits collection; run collect or reclaim first"
            ))),
            Ok(Some(crate::handover::RevokeOutcome::Failed)) => Err(QueueError(format!(
                "cannot take over {package}: its handover already failed and awaits collection; run collect or reclaim first"
            ))),
            Ok(Some(crate::handover::RevokeOutcome::RevokedWithCompletion)) => Err(QueueError(format!(
                "cannot take over {package}: its handover was revoked with an unattested completion and awaits watcher attestation; run reclaim first"
            ))),
            Ok(Some(crate::handover::RevokeOutcome::RevokedWithUnusableCompletion)) => Err(QueueError(format!(
                "cannot take over {package}: its handover was revoked with an unusable completion sidecar and awaits triage; run reclaim first"
            ))),
            Ok(Some(_)) | Ok(None) => Ok(()),
            Err(e) if e.is_permanent() => Err(QueueError(format!(
                "cannot take over {package}: handover file {path} permanently unreadable ({}); reclaim will escalate it for triage",
                e.message()
            ))),
            Err(e) => Err(QueueError(format!(
                "cannot take over {package}: cannot revoke handover file {path} ({}); retry next cycle",
                e.message()
            ))),
        }
    }

    /// Read-only eligibility for taking over a stale lock: the
    /// same refusals `reconcile_stale_lock_for` enforces — a
    /// finished handover stays parked for collect, an
    /// unreconciled action intent stays for the reclaim cycle,
    /// and an unreadable handover stays for triage or retry —
    /// without revoking, clearing, or dropping anything, except
    /// a revoked handover — with an unattested or unusable
    /// completion, or inside the attestation window — which only
    /// the live revoke reports and the live reconcile refuses.
    /// A dry-run claim or event reports those refusals
    /// like the live path; only the revoke, the spawn clear, and
    /// the lock drop are live-only. Returns `true` when a stale
    /// lock is present and may be taken over, `false` when no
    /// stale lock is present.
    fn stale_takeover_eligible(
        &self,
        package: &str,
        instance: &str,
        worker: &str,
        now: u64,
    ) -> Result<bool, QueueError> {
        let (stale, finished, intent) = match self
            .entries
            .iter()
            .find(|e| e.matches_identity(package, instance))
        {
            Some(entry) => match &entry.lock {
                Some(lock) if lock.locked_by != worker && lock.reclaimable(now) => (
                    true,
                    entry.muse_spawn_finished(),
                    entry.action_intent.clone(),
                ),
                _ => (false, false, None),
            },
            None => return Err(Self::no_entry_error(package, instance)),
        };
        if !stale {
            return Ok(false);
        }
        if finished {
            return Err(QueueError(format!(
                "cannot take over {package}: its handover already completed and awaits collection; run collect or reclaim first"
            )));
        }
        if let Some(intent) = intent {
            return Err(QueueError(format!(
                "cannot take over {package}: unreconciled action intent ({intent}); reclaim will escalate it"
            )));
        }
        if let Some(path) = self.spawn_handover_path_for(package, instance) {
            let run_id = self.spawn_run_id_for(package, instance).unwrap_or_default();
            let outcome =
                crate::handover::inspect_handover_for_revoke(std::path::Path::new(&path), &run_id);
            Self::handover_takeover_refusal(package, &path, outcome)?;
        }
        Ok(true)
    }

    /// Reconcile a stale lock held by another worker before a
    /// takeover, with the same rules `reclaim_stale` applies — the
    /// claim path never drops a lock silently. A lock held by the
    /// same worker, or one that is not reclaimable yet, is not
    /// stale: the caller leaves it to `lock_entry_for`, which
    /// heartbeats the former and refuses the latter. A finished
    /// run stays parked for collect, and an unreconciled action
    /// intent stays for the reclaim cycle to escalate: both refuse
    /// the takeover without mutating, so no prior work is lost.
    /// A handover file is revoked before the spawn is cleared, so
    /// a completed or failed run keeps its record for collect, a
    /// permanently unreadable one stays for reclaim's triage, and
    /// a transient revoke failure leaves the entry for the next
    /// cycle. Only a revoked handover without a completion
    /// sidecar past the attestation window, a removed, or a gone
    /// handover clears the spawn and drops the lock — inside the
    /// window the takeover refuses like the reclaim parks, so a
    /// completion landing after the probe still reaches collect.
    /// The eligibility runs in dry-run too
    /// (see `stale_takeover_eligible`); the gate below guards
    /// only the revoke, the spawn clear, and the lock drop.
    pub fn reconcile_stale_lock_for(
        &mut self,
        package: &str,
        instance: &str,
        worker: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !self.stale_takeover_eligible(package, instance, worker, now)? {
            return Ok(());
        }
        if !dry_run.allow(&format!("reconcile stale lock for {package}")) {
            return Ok(());
        }
        if let Some(path) = self.spawn_handover_path_for(package, instance) {
            let reason = "reclaimed for takeover by a new claim";
            let run_id = self.spawn_run_id_for(package, instance).unwrap_or_default();
            let outcome =
                crate::handover::revoke_handover_file(std::path::Path::new(&path), &run_id, reason);
            match outcome {
                Ok(crate::handover::RevokeOutcome::Revoked) => {
                    // A revoked handover with no sidecar at the
                    // probe is the same race reclaim guards: a
                    // completion landing just after the probe
                    // must still reach collect, so the takeover
                    // waits out the attestation window like the
                    // reclaim does instead of clearing the spawn
                    // in the same cycle as the revoke. Past the
                    // window the run never finished and the
                    // takeover proceeds.
                    if self.park_revoked_for_attestation(package, instance, now, dry_run)? {
                        return Err(QueueError(format!(
                            "cannot take over {package}: its handover was revoked and awaits watcher attestation for the attestation window; run reclaim first"
                        )));
                    }
                }
                other => Self::handover_takeover_refusal(package, &path, other.map(Some))?,
            }
        }
        // The spawn record clears with the lock, like the reclaim
        // arms: a lingering record would refuse the next spawn
        // when the entry is re-queued.
        self.clear_spawn_for(package, instance, dry_run)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.lock = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Read-only eligibility for the shared working transition:
    /// the entry must exist and be pending or in progress, no
    /// filing may be pending, a stale lock must be takeable (see
    /// `stale_takeover_eligible`), and a lock held by another
    /// live holder refuses — the same refusals the live
    /// transition enforces, except a revoked handover — with an
    /// unattested or unusable completion, or inside the
    /// attestation window — which only the live revoke reports
    /// and the live transition refuses — checked before the
    /// dry-run gate so a dry-run claim or event reports them.
    fn working_transition_eligible(
        &self,
        package: &str,
        instance: &str,
        executor: &str,
        now: u64,
    ) -> Result<(), QueueError> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.status != "pending" && entry.status != "in_progress" {
            return Err(QueueError(format!(
                "cannot start work on {package}: entry is {}",
                entry.status
            )));
        }
        if entry.pending_filing.is_some() {
            return Err(QueueError(format!(
                "cannot start work on {package}: a filing is pending; file it or clear it via collect/reclaim first"
            )));
        }
        self.stale_takeover_eligible(package, instance, executor, now)?;
        if let Some(lock) = &entry.lock {
            if lock.locked_by != executor && !lock.reclaimable(now) {
                return Err(QueueError(format!(
                    "{package} is already locked by {}",
                    lock.locked_by
                )));
            }
        }
        Ok(())
    }

    /// Move an entry to working (locked + `in_progress`) through
    /// the one shared transition, read by the claim and working
    /// event paths: a pending filing refuses the transition — the
    /// filing is prior work, and starting work would hide it from
    /// the pending-only submitter — and a stale lock is
    /// reconciled before the lock is taken, never silently
    /// dropped. The dispatcher keeps its own lock-only path: it
    /// locks without flipping status, so a filing on a locked
    /// entry still reaches the submitter's lock take. The
    /// eligibility runs in dry-run too (see
    /// `working_transition_eligible`); the gate below guards
    /// only the lock take and the status flip.
    pub fn transition_to_working_for(
        &mut self,
        package: &str,
        instance: &str,
        executor: &str,
        step: Option<&str>,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.working_transition_eligible(package, instance, executor, now)?;
        if !dry_run.allow(&format!("start work on {package} for {executor}")) {
            return Ok(());
        }
        self.reconcile_stale_lock_for(package, instance, executor, now, dry_run)?;
        self.lock_entry_for(package, instance, executor, now, dry_run)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.status = "in_progress".to_string();
        if let Some(step) = step {
            entry.lock.as_mut().expect("lock taken above").step = Some(step.to_string());
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Set the status of the entry for `package`. In dry-run, prints what
    /// it WOULD set and changes nothing. Matches the entry with no
    /// instance (see `set_status_for`).
    pub fn set_status(
        &mut self,
        package: &str,
        status: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.set_status_for(package, "", status, dry_run)
    }

    /// Set the status of the entry for the (package, instance)
    /// pair. Matches strictly (see `QueueEntry::matches_identity`),
    /// so the dispatcher acting on the entry it holds never marks
    /// another instance's entry done. In dry-run, prints what it
    /// WOULD set and changes nothing.
    pub fn set_status_for(
        &mut self,
        package: &str,
        instance: &str,
        status: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        // The dry-run guard comes first: in dry-run an invalid status
        // is a would-do, not an error (the guard records the plan and
        // returns Ok). Validation applies in live mode only.
        if !dry_run.allow(&format!("set {package} status to {status}")) {
            return Ok(());
        }
        if !STATUSES.contains(&status) {
            return Err(QueueError(format!("unknown queue status: {status:?}")));
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.status = status.to_string();
        // A terminal transition drops the pending filing: an
        // escalated, done, or blocked entry must never file past
        // human triage (or past its own completion) on a filing
        // recorded before the transition. The submitter's
        // collection filters to pending entries too — this is the
        // first half.
        if matches!(status, "done" | "blocked" | "escalated") {
            entry.pending_filing = None;
            entry.testing = false;
        }
        // Leaving `in_progress` releases the assignment: a done,
        // blocked, escalated, or re-pending entry holds no lock, so a
        // stale lock can never pin an entry that is not running.
        if status != "in_progress" {
            entry.lock = None;
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Add an update, unless a deduplication check says to skip it.
    ///
    /// `dedup` carries the checkers: `devel_version` maps a package to
    /// the devel project's version (or None); `devel_package` maps a
    /// package to the devel project's name for it (or None) — the
    /// open-SR check queries that name when present, since the submit
    /// request targets the devel project under the devel name;
    /// `has_open_sr` reports whether an open submit request targets the
    /// package. Any may be None (that check is skipped). Returns the
    /// entry, or None when the package was skipped.
    ///
    /// When the open-SR check itself errors with anything but an auth
    /// failure, the package is skipped (fail-closed) rather than
    /// queued on an unchecked dedup. An auth failure
    /// ([`ErrorKind::AuthFailed`]) is returned as an error instead:
    /// with rotated or expired credentials every candidate would
    /// otherwise be skipped one by one and the run would exit 0 with
    /// an empty batch. When an entry for the same work item already
    /// exists (done, blocked, or escalated), it is refreshed in place
    /// instead of pushing a duplicate — one entry per work item,
    /// always (see `QueueEntry::matches_work_item`).
    ///
    /// In dry-run, the dedup rules are still evaluated and the decision is
    /// printed (would-enqueue / would-skip + reason), but nothing is
    /// added. Returns None in dry-run (nothing was enqueued).
    pub fn add(
        &mut self,
        entry: QueueEntry,
        dedup: DedupChecks<'_>,
        dry_run: &DryRun,
    ) -> Result<Option<QueueEntry>, GeectlError> {
        if self.in_flight_for(&entry.package, &entry.instance) {
            dry_run.note(&format!(
                "would-skip {}: task already in flight",
                entry.package
            ));
            return Ok(None);
        }
        // An escalated entry is parked: the same update (same upstream
        // version) skips the dedup API calls and the re-escalation on
        // every run. A newer
        // upstream version is a new update and refreshes the entry
        // below (clearing the old escalation). A Hotfix entry
        // refreshes an escalated Hotfix entry the same way: the
        // dead fix work is replaced by the new grade's, since no
        // handoff decision unparks the old one.
        if let Some(existing) = self
            .entries
            .iter()
            .find(|e| e.matches_work_item(&entry.package, &entry.instance))
        {
            // Same update by rpmvercmp, not by spelling: "1.01" vs
            // "1.1" stays parked instead of re-escalating.
            // `compare_evr` (not raw `rpmvercmp`) because it is the
            // comparator `is_newer` uses below: raw `rpmvercmp`
            // folds the epoch into the version segments, so it can
            // call epoch-bearing versions Equal where `compare_evr`
            // reads them newer.
            // Except a Hotfix entry refreshing an escalated
            // Hotfix entry: the dead fix work is replaced by
            // the new grade's — no handoff decision unparks
            // the old one, so the same-version skip would park
            // the package forever.
            if existing.status == "escalated"
                && compare_evr(&existing.upstream_version, &entry.upstream_version)
                    == Ordering::Equal
                && !(existing.kind == UpdateKind::Hotfix && entry.kind == UpdateKind::Hotfix)
            {
                let reason = existing
                    .escalation_reason
                    .clone()
                    .unwrap_or_else(|| "escalated".to_string());
                dry_run.note(&format!(
                    "would-skip {}: still escalated ({reason})",
                    entry.package
                ));
                return Ok(None);
            }
        }
        if let Some(check) = dedup.devel_version {
            if let Some(current) = check(&entry.package) {
                if !is_newer(&entry.upstream_version, &current) {
                    dry_run.note(&format!(
                        "would-skip {}: devel already has {current}",
                        entry.package
                    ));
                    return Ok(None);
                }
            }
        }
        if let Some(check) = dedup.has_open_sr {
            // The check names the devel package: the submit request
            // targets the devel project under the devel name, so the
            // Factory name misses an open SR for a renamed target.
            // Without a devel lookup the Factory name is queried, as
            // before.
            let sr_package = dedup
                .devel_package
                .and_then(|lookup| lookup(&entry.package))
                .unwrap_or_else(|| entry.package.clone());
            match check(&sr_package) {
                Ok(true) => {
                    dry_run.note(&format!(
                        "would-skip {}: open submit request already targets it",
                        entry.package
                    ));
                    return Ok(None);
                }
                Ok(false) => {}
                Err(e) => {
                    // An auth failure (rotated or expired OBS
                    // credentials) strikes every candidate, so propagate it
                    // and let the caller fail the run loudly.
                    if e.kind() == ErrorKind::AuthFailed {
                        return Err(e);
                    }
                    // Fail closed: the dedup check could not run (the
                    // OBS search API 401s without credentials).
                    // Queueing anyway would file a duplicate submit
                    // request, so skip the package and say so loudly
                    // instead of treating the failed check as
                    // "no open SR".
                    eprintln!(
                        "warning: open-SR check failed for {}: {e}; skipping (fail-closed)",
                        entry.package
                    );
                    return Ok(None);
                }
            }
        }
        let kind_suffix = match entry.kind {
            UpdateKind::Security => " (security)",
            UpdateKind::Hotfix => " (hotfix)",
            UpdateKind::Routine => "",
        };
        // One entry per work item: when an entry already exists (done,
        // blocked, or escalated — not in flight, or `in_flight_for`
        // above would have skipped), refresh it in place instead of
        // pushing a duplicate. A duplicate pending entry would also
        // make `set_status` act on the wrong (first) entry.
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_work_item(&entry.package, &entry.instance))
        {
            if !dry_run.allow(&format!(
                "update {} {} -> {} (source: {}){kind_suffix}",
                entry.package, entry.factory_version, entry.upstream_version, entry.source
            )) {
                return Ok(None);
            }
            existing.factory_version = entry.factory_version;
            existing.upstream_version = entry.upstream_version;
            existing.source = entry.source;
            existing.target = entry.target;
            existing.kind = entry.kind;
            // The refresh carries the incoming identity: a Hotfix
            // refresh stamps the entry with its instance, and a
            // Routine refresh clears the stamp the entry had.
            existing.instance = entry.instance.clone();
            // A refresh is a new update: the old assignment, attempt
            // count, and per-source states belong to the old version.
            existing.lock = None;
            existing.attempts = 0;
            existing.source_states = BTreeMap::new();
            // The old wait belongs to the old version too: a new
            // update inherits no next-check time, or it would skip
            // its own update cycle on the old schedule (and corrupt
            // the QUEUED-STUCK window with the old recorded_at).
            existing.wait = None;
            // A refresh is a new update, not the old one: the old filed
            // SR id must not survive (it would count toward the daily
            // cap and feed a stale changelog), and the CVEs are the new
            // entry's. The old escalation was for the old version too.
            existing.sr_id = None;
            existing.filed_at = None;
            existing.pending_filing = None;
            // A refresh is a new update: the old action intent
            // names the old version's filing, so it must not
            // survive — without the clear the submitter escalates
            // the new version as a duplicate without filing.
            existing.action_intent = None;
            existing.testing = false;
            existing.cves = entry.cves.clone();
            existing.escalation_reason = None;
            existing.escalated_at = None;
            // A refresh is a new update: the handoff record and the
            // decision answering it belong to the old version's
            // unknown, not the new one.
            existing.handoff = None;
            existing.handoff_decision = None;
            // Unless the incoming entry carries one: the hotfix
            // fix-work router enqueues with the handoff record
            // that names the fix, and a refresh must not drop it —
            // without it the dispatcher arm has no record to
            // route and the fix work would never dispatch.
            if let Some(handoff) = &entry.handoff {
                existing.handoff = Some(handoff.clone());
            }
            existing.status = "pending".to_string();
            existing.updated_at = now_iso();
            return Ok(Some(existing.clone()));
        }
        if !dry_run.allow(&format!(
            "enqueue {} {} -> {} (source: {}){kind_suffix}",
            entry.package, entry.factory_version, entry.upstream_version, entry.source
        )) {
            return Ok(None);
        }
        self.entries.push(entry.clone());
        Ok(Some(entry))
    }

    /// Entries awaiting dispatch, in queue order — security (CVE-driven)
    /// entries first, then hotfixes, then routine version bumps (see
    /// `docs/leap-and-cve.md`). Within a rank, already-attempted
    /// entries come first (they have partial work/state from the
    /// earlier attempt); within that, insertion order is kept (the
    /// sort is stable). This is the full pending set, not the
    /// dispatch view: it includes entries whose wait is not yet due,
    /// which `pending_prioritized()` excludes.
    pub fn pending(&self) -> Vec<&QueueEntry> {
        let mut pending: Vec<&QueueEntry> = self
            .entries
            .iter()
            .filter(|e| e.status == "pending")
            .collect();
        pending.sort_by_key(|e| (e.kind.rank(), e.attempts == 0));
        pending
    }

    /// Pending entries in dispatch order, with the config's priority
    /// overrides applied: an override for a package wins over its
    /// kind rank (see `Config::effective_priority`). Otherwise the
    /// order is `pending()`'s: kind rank, already-attempted first,
    /// insertion order. `now` is the epoch second the dispatch batch
    /// started, a snapshot for the batch: an entry whose wait state's
    /// next-check time is in the future is not due and is skipped
    /// (bounded waits), and one that becomes due
    /// mid-batch waits for the next run — the judge, stamps, and
    /// locks read fresh clocks, the batch view does not.
    pub fn pending_prioritized(
        &self,
        config: &crate::config::Config,
        now: u64,
    ) -> Vec<&QueueEntry> {
        let mut pending: Vec<&QueueEntry> = self
            .entries
            .iter()
            .filter(|e| e.status == "pending")
            .filter(|e| {
                e.wait
                    .as_ref()
                    .map(|wait| wait.next_check_at <= now)
                    .unwrap_or(true)
            })
            .collect();
        pending.sort_by_key(|e| {
            (
                config
                    .effective_priority(&e.package, e.kind.default_priority())
                    .rank(),
                e.attempts == 0,
            )
        });
        pending
    }

    /// The prioritized pending list, rotated to start after the
    /// scan cursor: a persistent gated/waiting/lock-skipped prefix
    /// would otherwise occupy the scan bound every run and starve
    /// the tail forever, so the scan resumes where the last one
    /// stopped and wraps around. A cursor naming a package no
    /// longer in the list starts from the beginning. Urgent
    /// entries (an effective priority above Routine) never
    /// rotate: the rotation only re-orders the Routine tail, so
    /// a Hotfix entry the cursor already passed stays ahead of
    /// Routine work instead of wrapping behind it. The urgent
    /// prefix per scan is capped at `urgent_cap`: urgent entries
    /// past the cap go behind the rotated Routine tail, so a
    /// persistent urgent skip prefix cannot occupy the whole scan
    /// bound and starve Routine work. A zero `urgent_cap` counts
    /// as 1: otherwise every urgent entry would trail Routine,
    /// inverting urgency. Entries past the cap trail the whole
    /// Routine tail, so with a long Routine list they sit outside
    /// the dispatcher's scan bound (twice the batch size) until
    /// the head drains out of pending and promotes them; with a
    /// short Routine list they fill the leftover bound slots
    /// instead of being dropped.
    /// `pending_prioritized()` itself is unrotated.
    pub fn pending_prioritized_rotated(
        &self,
        config: &crate::config::Config,
        now: u64,
        urgent_cap: usize,
    ) -> Vec<&QueueEntry> {
        // A zero cap would invert urgency: every urgent entry
        // would trail Routine (see the split below). The only
        // caller passes a batch size clamped to at least 1;
        // clamp here too so a future zero-cap caller cannot
        // invert.
        let urgent_cap = urgent_cap.max(1);
        let pending = self.pending_prioritized(config, now);
        let (urgent, routine): (Vec<&QueueEntry>, Vec<&QueueEntry>) =
            pending.into_iter().partition(|e| {
                config
                    .effective_priority(&e.package, e.kind.default_priority())
                    .rank()
                    < Priority::Routine.rank()
            });
        // Cap the urgent prefix per scan at `urgent_cap` (the
        // dispatcher batch size): the urgent entries past the
        // cap go behind the rotated Routine tail, so a persistent
        // urgent skip prefix cannot occupy the whole scan bound
        // and starve Routine work. Urgent entries still lead
        // while they dispatch.
        let (urgent_head, urgent_tail): (Vec<&QueueEntry>, Vec<&QueueEntry>) =
            if urgent.len() > urgent_cap {
                let (head, tail) = urgent.split_at(urgent_cap);
                (head.to_vec(), tail.to_vec())
            } else {
                (urgent, Vec::new())
            };
        let rotated = match &self.scan_cursor {
            Some(cursor) => match routine.iter().position(|e| &e.package == cursor) {
                Some(pos) => {
                    let mut rotated = routine[pos + 1..].to_vec();
                    rotated.extend_from_slice(&routine[..=pos]);
                    rotated
                }
                None => routine,
            },
            None => routine,
        };
        urgent_head
            .into_iter()
            .chain(rotated)
            .chain(urgent_tail)
            .collect()
    }

    /// The dispatch scan cursor: the package the last scan stopped
    /// at, or None before the first scan.
    pub fn scan_cursor(&self) -> Option<&str> {
        self.scan_cursor.as_deref()
    }

    /// Record where a scan stopped: the next scan resumes after
    /// this package. Persisted by the next queue save.
    pub fn set_scan_cursor(&mut self, package: Option<String>) {
        self.scan_cursor = package;
    }

    /// The declared LLM-backend outage, if one is in force: LLM
    /// dispatch is paused until a probe run completes without
    /// routing a handoff.
    pub fn llm_backend_outage(&self) -> Option<&LlmBackendOutage> {
        self.llm_backend_outage.as_ref()
    }

    /// Packages with LLM-kind handoffs seen since the last
    /// outage declaration or clear, across runs (see
    /// `note_llm_outage_package`).
    pub fn llm_outage_packages(&self) -> &std::collections::HashSet<String> {
        &self.llm_outage_packages
    }

    /// The last pipeline pass's per-forge dispatch counts, or None
    /// before the first pass has recorded.
    pub fn last_cycle_dispatch(&self) -> Option<&LastCycleDispatch> {
        self.last_cycle_dispatch.as_ref()
    }

    /// Record one pipeline pass's per-forge dispatch counts with
    /// the time it ran, as epoch seconds. The
    /// method takes the instant and formats it — one spelling, so
    /// callers never choose between `now_iso()` and `now_unix()`.
    /// Returns true when the record changed, so the cycle-end save
    /// persists a new record even when nothing else in the cycle
    /// mutated the store. The change is in the counts, never the
    /// timestamp alone: a pass with the same counts as the stored
    /// one reports unchanged, so identical passes do not rewrite
    /// the store every cycle — the stored time is the last pass
    /// that changed the counts.
    pub fn record_last_cycle_dispatch(
        &mut self,
        at: u64,
        by_forge: std::collections::BTreeMap<String, crate::dispatcher::ForgeDispatchCounts>,
    ) -> bool {
        if self
            .last_cycle_dispatch
            .as_ref()
            .map(|record| &record.by_forge)
            == Some(&by_forge)
        {
            return false;
        }
        // The cap-stopped total is the per-forge sum, so the
        // record and the map can never disagree.
        let cap_stopped = by_forge.values().map(|counts| counts.cap_stopped).sum();
        self.last_cycle_dispatch = Some(LastCycleDispatch {
            at: at.to_string(),
            by_forge,
            cap_stopped,
        });
        true
    }

    /// Note one package with an LLM-kind handoff for the outage
    /// detector: the set accumulates across runs, so a batch
    /// smaller than the threshold still trips the stop-gap once
    /// enough distinct packages have been seen. A package already
    /// in the set changes nothing — one item failing repeatedly is
    /// the per-fingerprint cap's job, never the detector's. The
    /// set clears when an outage is declared or cleared (see
    /// `declare_llm_outage`, `clear_llm_outage`), so a new
    /// detection starts from fresh evidence. A note while an
    /// outage is declared is dropped: the detector already tripped,
    /// and noting more packages only grows the set until the
    /// outage clears. In-memory only; the next queue save persists it.
    pub fn note_llm_outage_package(&mut self, package: &str) {
        if self.llm_backend_outage.is_some() {
            return;
        }
        self.llm_outage_packages.insert(package.to_string());
    }

    /// Declare the LLM backend down: LLM dispatch pauses, and the
    /// single outage notification names this declaration (the
    /// caller notifies once, keyed on `declared_at`). Re-declaring
    /// while one is in force replaces it. Declaring clears the
    /// accumulated package set, so the next detection starts
    /// from fresh evidence. In dry-run, logs the would-do and
    /// changes nothing.
    pub fn declare_llm_outage(&mut self, declared_at: String, packages: usize, dry_run: &DryRun) {
        if !dry_run.allow(&format!(
            "declare LLM backend outage ({packages} distinct packages)"
        )) {
            return;
        }
        self.llm_backend_outage = Some(LlmBackendOutage {
            declared_at,
            packages,
        });
        self.llm_outage_packages.clear();
    }

    /// Clear a declared LLM-backend outage: the backend is back,
    /// and the next dispatch resumes full LLM dispatch, re-driving
    /// the parked items with their handoff records. Clearing also
    /// clears the accumulated package set, so the next
    /// detection starts from fresh evidence. In dry-run, logs the
    /// would-do and changes nothing.
    pub fn clear_llm_outage(&mut self, dry_run: &DryRun) {
        if !dry_run.allow("clear LLM backend outage") {
            return;
        }
        self.llm_backend_outage = None;
        self.llm_outage_packages.clear();
    }

    /// The daemon's data dir: the parent of the queue file — the
    /// handover dir lives under it. A bare queue filename has no
    /// parent (`Path::parent` yields empty), so the empty parent
    /// maps to the absolute current directory instead of rendering
    /// empty in the brief. A `current_dir()` failure is an error
    /// instead of falling back to the empty path: with no working
    /// directory there is no handover dir to hand out, and the
    /// caller refuses the dispatch instead of the daemon
    /// unwinding out of it (see `executor_for_dispatch`). An
    /// empty queue path is an error, not the working directory:
    /// the empty parent of an empty path would otherwise map to
    /// the current directory.
    pub fn data_dir(&self) -> Result<std::path::PathBuf, std::io::Error> {
        if self.path.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "cannot resolve queue data dir: the queue path is empty",
            ));
        }
        let parent = Path::new(&self.path)
            .parent()
            .unwrap_or_else(|| Path::new(""));
        if parent.as_os_str().is_empty() {
            std::env::current_dir()
        } else {
            Ok(parent.to_path_buf())
        }
    }

    /// The path this queue was opened from: the handover
    /// executor writes it into the handover file so an external
    /// watcher can run the heartbeat CLI against the same
    /// queue. The executor absolutizes it at write time — the
    /// watcher's cwd is not the daemon's, so a relative path
    /// would be unresolvable there. The data dir is its parent
    /// (`data_dir`).
    pub fn path(&self) -> &str {
        &self.path
    }

    /// A failed UI decision must not be retried with a dirty daemon cycle.
    /// Save can merge both collections and advance the disk stamps before
    /// the write fails; reloading instead would discard unsaved cycle work.
    pub(crate) fn decision_rollback(&self) -> impl FnOnce(&mut Self) {
        let entries = self.entries.clone();
        let reviews = self.reviews.clone();
        let stamps = (self.loaded_mtime, self.loaded_hash);
        move |queue| {
            queue.entries = entries;
            queue.reviews = reviews;
            (queue.loaded_mtime, queue.loaded_hash) = stamps;
        }
    }

    /// All entries, in queue order.
    pub fn entries(&self) -> &[QueueEntry] {
        &self.entries
    }

    /// The review records in the store, in file order.
    pub fn reviews(&self) -> &[ReviewRecord] {
        &self.reviews
    }

    /// The review record for (`instance`, `reference`), if the store
    /// holds one. The one (instance, reference) record lookup for
    /// callers holding the store: the forward evaluation
    /// scans read it instead of spelling the match per scan, so the
    /// record identity gains a third key in one place. The review
    /// queue side reads the same key through its index (see
    /// `ReviewQueue::find`).
    pub fn find_review(&self, instance: &str, reference: &str) -> Option<&ReviewRecord> {
        self.reviews
            .iter()
            .find(|record| record.matches_review(instance, reference))
    }

    /// The review record for (`instance`, `reference`), mutably, if
    /// the store holds one. The mutable sibling of `find_review`
    /// The fix-work routing marks the record it found,
    /// so the (instance, reference) match lives once for both read
    /// and mark callers.
    pub fn find_review_mut(
        &mut self,
        instance: &str,
        reference: &str,
    ) -> Option<&mut ReviewRecord> {
        self.reviews
            .iter_mut()
            .find(|record| record.matches_review(instance, reference))
    }

    /// The packages the cleanup sweep is currently watching under
    /// its hygiene grace (the dashboard's cleanup-queue filter).
    /// The first-seen keys are
    /// `pkg:<project>/<package>` (see `cleanup::stale_package_key`),
    /// so the package is the part after the last `/`; keys without
    /// one name no package and are skipped.
    pub(crate) fn hygiene_watched_packages(&self) -> std::collections::HashSet<String> {
        self.cleanup_hygiene_first_seen
            .keys()
            .filter_map(|key| key.strip_prefix("pkg:"))
            .filter_map(|rest| {
                rest.rsplit_once('/')
                    .map(|(_, package)| package.to_string())
            })
            .collect()
    }

    /// The review records, mutably. The review queue
    /// (`crate::review_queue::ReviewQueue`) edits the records
    /// through this view; the store file stays the one file.
    pub fn reviews_mut(&mut self) -> &mut Vec<ReviewRecord> {
        &mut self.reviews
    }

    /// Record that an SR was filed for `package`: set the SR id and
    /// mark the entry done. In dry-run, logs the would-do and changes
    /// nothing.
    pub fn mark_filed(
        &mut self,
        package: &str,
        sr_id: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.mark_filed_for(package, "", sr_id, dry_run)
    }

    /// Mark the entry for the (package, instance) pair filed with
    /// the submit-request id: the entry goes `done`, its lock and
    /// pending filing clear. Matches strictly (see
    /// `QueueEntry::matches_identity`), so the submitter marks the
    /// entry whose filing landed, never another instance's entry
    /// for the same package.
    pub fn mark_filed_for(
        &mut self,
        package: &str,
        instance: &str,
        sr_id: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("record filed SR {sr_id} for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.sr_id = Some(sr_id.to_string());
        entry.filed_at = Some(now_iso());
        entry.status = "done".to_string();
        entry.lock = None;
        // The action reconciled: the SR landed, so the intent
        // clears with the lock — a later run never escalates over
        // a landed filing.
        entry.action_intent = None;
        entry.pending_filing = None;
        entry.testing = false;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record the filing the worker handed to the submitter queue
    /// for `package`: the payload parts the submitter
    /// files, with the gate-stamp tree they were built from. The
    /// entry is set pending — the submitter files it, and only the
    /// submitter files it. The lock is cleared on success, like
    /// `mark_filed`: the worker's unit is done, and the submitter
    /// takes the entry from the queue, never from a lock. In
    /// dry-run, logs the would-do and changes nothing.
    pub fn record_pending_filing(
        &mut self,
        package: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_pending_filing_for(package, "", filing, dry_run)
    }

    /// Record the filing for the (package, instance) pair.
    /// Matches strictly (see `QueueEntry::matches_identity`), so a
    /// filing (or its retry backoff) lands on the entry that built
    /// it, never another instance's entry for the same package.
    pub fn record_pending_filing_for(
        &mut self,
        package: &str,
        instance: &str,
        filing: PendingFiling,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("record pending filing for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        // An active backoff survives a fresh handoff: the worker
        // rebuilt the filing while the submitter's retry was still
        // waiting, so recording the fresh filing must not clear the
        // wait. A backoff the incoming filing already carries wins
        // (the submitter recording its own retry).
        let mut filing = filing;
        // Whether the incoming filing is a fresh worker filing: it
        // carries no backoff. The submitter's own retry carries the
        // new backoff — and its streak decision (carried or cleared)
        // must stand, so the streak survives only a fresh filing.
        // Capture before the backoff block below, which may fill in
        // a live backoff for a fresh filing.
        let fresh_filing = filing.retry_after.is_none();
        if filing.retry_after.is_none() {
            if let Some(existing) = &entry.pending_filing {
                if let Some(until) = &existing.retry_after {
                    if still_waiting(Some(until), now_unix()) {
                        // A corrupt backoff is preserved like a live
                        // one (fail-closed) — but say so loudly: the
                        // entry waits forever on this value until an
                        // operator clears it.
                        if unreadable_wait(Some(until)) {
                            crate::review_queue::warn_unreadable_wait_for(
                                package,
                                "retry backoff",
                                Some(until.as_str()),
                                Some(package),
                            );
                        }
                        filing.retry_after = Some(until.clone());
                    }
                }
            }
        }
        // A live validator-refusal streak survives a fresh handoff
        // the same way: the worker rebuilt the filing, so the
        // incoming one carries no streak — but the refusal was
        // about this tree, and the streak counts consecutive
        // refusals of the same content. A moved tree resets it:
        // new content, new refusal. A streak the incoming filing
        // already carries wins (the submitter recording its own
        // retry). The gate is the incoming backoff, not the rule
        // alone: a submitter-recorded retry carries the new
        // backoff, so a reset (rule cleared, fresh backoff) must
        // stick instead of being undone by preservation.
        if filing.validator_refusal_rule.is_none() && fresh_filing {
            if let Some(existing) = &entry.pending_filing {
                if existing.tree == filing.tree {
                    if let Some(rule) = &existing.validator_refusal_rule {
                        filing.validator_refusal_rule = Some(rule.clone());
                        filing.validator_refusal_count = existing.validator_refusal_count;
                    }
                }
            }
        }
        entry.pending_filing = Some(filing);
        // The filing is ready for the submitter, which files only
        // pending entries: set the status, don't just leave it.
        // Dispatch records filings for entries that are already
        // pending, so this is a no-op there; collect records them
        // for entries parked in_progress, which would otherwise
        // strand a cycle with a reserved cap slot.
        entry.status = "pending".to_string();
        entry.lock = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record the live-executor spawn for the (package, instance)
    /// pair: the spawn record the executor
    /// wrote the handover file (or spawned the container) for.
    /// In dry-run, logs the would-do and changes nothing, like
    /// every other queue mutator. A spawn record already on the
    /// entry fails closed: a live spawn exists, and only the
    /// reclaim integration may clear
    /// it — overwriting it here would lose the running agent's
    /// refs.
    pub fn record_spawn_for(
        &mut self,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("record spawn for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if let Some(existing) = &entry.spawn_record {
            // The instance rides the error like `no_entry_error`:
            // a bare package is ambiguous when two instances of
            // one package are queued.
            return Err(QueueError(format!(
                "cannot record spawn for {package:?} (instance {instance:?}): a live spawn already exists (run {})",
                existing.run_id
            )));
        }
        entry.spawn_record = Some(spawn);
        // A fresh spawn supersedes any earlier revoke: its window
        // starts from its own revoke, never from a previous run's.
        entry.revoked_at = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Restore a spawn record cleared by `clear_spawn_for` after
    /// a routing failure that mutated nothing (see
    /// `route_and_clear_spawn` in pipeline.rs): the spawn comes
    /// back together with the revocation timestamp the clear
    /// took, so the attestation window keeps running from the
    /// original revoke instead of restarting. `record_spawn_for`
    /// alone cannot do this: a fresh spawn supersedes any earlier
    /// revoke and clears `revoked_at`, so restoring through it
    /// would lose the deadline. In dry-run, logs the would-do
    /// and changes nothing, like every other queue mutator.
    pub fn restore_spawn_for(
        &mut self,
        package: &str,
        instance: &str,
        spawn: SpawnRecord,
        revoked_at: Option<String>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("restore spawn for {package}")) {
            return Ok(());
        }
        self.record_spawn_for(package, instance, spawn, dry_run)?;
        if let Some(revoked_at) = revoked_at {
            let entry = self
                .entries
                .iter_mut()
                .find(|e| e.matches_identity(package, instance))
                .ok_or_else(|| Self::no_entry_error(package, instance))?;
            entry.revoked_at = Some(revoked_at);
            entry.updated_at = now_iso();
        }
        Ok(())
    }

    /// Clear the live-executor spawn record for the (package,
    /// instance) pair (reclaim integration): reclaiming a stale lock
    /// re-queues the entry, and
    /// a lingering spawn record would refuse the next spawn
    /// (`record_spawn_for` fails closed on a live spawn). Returns
    /// the cleared spawn's handover path, if it had one, so the
    /// caller can remove the orphaned handover file. In dry-run,
    /// logs the would-do and changes nothing, like every other
    /// queue mutator.
    /// The run worktree's build cache goes only for a confirmed-
    /// terminal run (see `run_worktree_cleanup_safe`): a still-
    /// running worker keeps its cache, and the cleanup defers
    /// to the reclaim sweep (see `sweep_pending_target_cleanups`)
    /// instead of racing the live build.
    pub fn clear_spawn_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<Option<String>, QueueError> {
        if !dry_run.allow(&format!("clear spawn for {package}")) {
            return Ok(None);
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        let Some(spawn) = entry.spawn_record.take() else {
            return Ok(None);
        };
        // The spawn is gone, so the attestation window is moot:
        // a later spawn starts its own window from its own
        // revoke, never from this run's.
        entry.revoked_at = None;
        entry.updated_at = now_iso();
        // A cleared Muse spawn's worktree is dead: the run id
        // is never reused (see `new_run_id`), so no later run
        // re-enters it — drop its build cache here, at the one
        // spawn-clearing funnel, instead of leaving a
        // multi-gigabyte `target/` per finished run. Only the
        // Muse backend clones into a data-dir worktree (see
        // `render_muse_brief`); the external backend works
        // container-locally and owns no daemon-side worktree,
        // and an opencode spawn has none either. Best-effort:
        // a cleanup failure never fails the clear — the spawn
        // record is already taken, the failure is logged by the
        // helper, and the cleanup is recorded for the reclaim
        // sweep instead of being lost (see
        // `sweep_pending_target_cleanups`). The clear itself
        // stays live-only through the `allow` gate above, like
        // every other queue mutator. The entry borrow ends at
        // the timestamp write above, so the data-dir resolution
        // below borrows the queue after it.
        // The build cache goes only once the run is confirmed
        // terminal: the handover file reads `completed`,
        // `collected`, or `failed` for the matching run (the
        // watcher attesting the worker stopped), or the file is
        // gone (never claimed, or removed as unclaimed — no
        // worker can exist). A completion sidecar proves nothing
        // on its own, and a file naming another run proves
        // nothing about this one. A file still `revoked`,
        // `requested`, or claimed proves only that the daemon
        // published the revoke; the watcher may not have observed
        // it yet and the worker may still be mid-build, so
        // deleting `target/` under it would race the live Cargo
        // build. An unconfirmed run defers: the cleanup is
        // recorded on the queue and the reclaim sweep deletes it
        // once the watcher reports the terminal stop (see
        // `sweep_pending_target_cleanups`).
        // A spawn with no handover path cannot be confirmed
        // terminal: there is no file to re-check, so the cache
        // stays and nothing is recorded for the sweep — the
        // sweep could never confirm a run with no file. Only a
        // pre-handover record loads with None; `new_muse`
        // always records a path.
        if spawn.backend == AgentBackend::Muse {
            let terminal = spawn.handover_path.as_deref().is_some_and(|path| {
                crate::handover::run_worktree_cleanup_safe(
                    std::path::Path::new(path),
                    &spawn.run_id,
                )
            });
            if terminal {
                match crate::handover::handover_data_dir(self) {
                    Ok(dir) => {
                        if !crate::handover::remove_run_worktree_target(
                            &dir,
                            &spawn.run_id,
                            dry_run,
                        ) {
                            // A transient deletion failure keeps
                            // the retry: the sweep re-checks the
                            // (still terminal) handover next cycle
                            // and deletes the cache then, instead
                            // of leaking it forever.
                            if let Some(path) = &spawn.handover_path {
                                self.record_pending_target_cleanup(
                                    &spawn.run_id,
                                    path,
                                    "target deletion failed",
                                );
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!(
                            "failed to clean run worktree target for {}: {e}",
                            spawn.run_id
                        );
                        // A data-dir resolution failure is transient:
                        // keep the retry instead of dropping the
                        // cleanup — the sweep re-resolves the dir
                        // next cycle and deletes the cache then.
                        // Without the entry the cache would leak:
                        // the spawn is already taken, so nothing
                        // else re-checks it.
                        if let Some(path) = &spawn.handover_path {
                            self.record_pending_target_cleanup(
                                &spawn.run_id,
                                path,
                                "data-dir resolution failed",
                            );
                        }
                    }
                }
            } else if let Some(path) = &spawn.handover_path {
                self.record_pending_target_cleanup(
                    &spawn.run_id,
                    path,
                    "handover not yet terminal",
                );
            } else {
                eprintln!(
                    "keeping run worktree target for run {}: no handover file to confirm terminality",
                    spawn.run_id
                );
            }
        }
        Ok(spawn.handover_path)
    }

    /// The deferred run-worktree cleanups waiting for the reclaim
    /// sweep: one entry per Muse run whose cache deletion could
    /// not finish when the spawn was cleared. Test-only:
    /// production code reads the field directly in the sweep.
    #[cfg(test)]
    pub(crate) fn pending_target_cleanups(&self) -> &[PendingTargetCleanup] {
        &self.pending_target_cleanups
    }

    /// Record a deferred run-worktree cleanup: the run's cache
    /// deletion could not finish now, so the sweep retries it
    /// next cycle (see `sweep_pending_target_cleanups`). One
    /// entry per run id — a run is recorded once, however many
    /// clears name it. The reason names why it deferred, so the
    /// log line states the actual cause on every path.
    fn record_pending_target_cleanup(&mut self, run_id: &str, handover_path: &str, reason: &str) {
        if self
            .pending_target_cleanups
            .iter()
            .any(|pending| pending.run_id == run_id)
        {
            return;
        }
        self.pending_target_cleanups.push(PendingTargetCleanup {
            run_id: run_id.to_string(),
            handover_path: handover_path.to_string(),
        });
        eprintln!("deferring run worktree target cleanup for run {run_id}: {reason}");
    }

    /// Sweep the deferred run-worktree cleanups (see
    /// `clear_spawn_for`): a run whose cache deletion could not
    /// finish when the spawn was cleared is re-checked here, once
    /// per reclaim cycle. A run the watcher has since stopped
    /// (`failed`, `completed`, `collected`, or its file gone)
    /// has its `target/` deleted and leaves the list;
    /// a run still unconfirmed stays pending — the cache leaks
    /// rather than racing a live build, and a permanently
    /// unreadable file never cleans up (it stays for human
    /// triage). A deletion that fails transiently stays pending
    /// too: the retry is kept, not discarded, so the next cycle
    /// deletes the cache once the failure heals. Live only
    /// through the `allow` gate, like every other queue mutator;
    /// in dry-run nothing is deleted and nothing leaves the list.
    pub(crate) fn sweep_pending_target_cleanups(&mut self, dry_run: &DryRun) {
        if self.pending_target_cleanups.is_empty() {
            return;
        }
        if !dry_run.allow("sweep deferred run worktree target cleanups") {
            return;
        }
        let dir = match crate::handover::handover_data_dir(self) {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!("failed to sweep deferred run worktree target cleanups: {e}");
                return;
            }
        };
        let pending = std::mem::take(&mut self.pending_target_cleanups);
        let mut kept = Vec::new();
        let mut cleaned = 0;
        for cleanup in pending {
            if crate::handover::run_worktree_cleanup_safe(
                std::path::Path::new(&cleanup.handover_path),
                &cleanup.run_id,
            ) {
                if crate::handover::remove_run_worktree_target(&dir, &cleanup.run_id, dry_run) {
                    cleaned += 1;
                } else {
                    // A transient deletion failure keeps the
                    // retry: the entry stays pending for the
                    // next cycle instead of discarding a cleanup
                    // that never happened.
                    kept.push(cleanup);
                }
            } else {
                kept.push(cleanup);
            }
        }
        self.pending_target_cleanups = kept;
        if cleaned > 0 {
            eprintln!("swept {cleaned} deferred run worktree target cleanups");
        }
    }

    /// The handover path of the live-executor spawn record for the
    /// (package, instance) pair, if it has one — a peek, not a
    /// clear: reclaim resolves the revoke against this path
    /// before clearing the spawn, so a finished or unreadable
    /// run keeps its record for the next collect.
    pub fn spawn_handover_path_for(&self, package: &str, instance: &str) -> Option<String> {
        self.find_for(package, instance)
            .and_then(|entry| entry.spawn_record.as_ref())
            .and_then(|spawn| spawn.handover_path.clone())
    }

    /// The run id of the entry's live-executor spawn, if one is
    /// recorded: the expected run every revoke read checks its
    /// handover file against. `None` when no spawn is recorded.
    pub fn spawn_run_id_for(&self, package: &str, instance: &str) -> Option<String> {
        self.find_for(package, instance)
            .and_then(|entry| entry.spawn_record.as_ref())
            .map(|spawn| spawn.run_id.clone())
    }

    /// When the entry's handover was last revoked (epoch seconds),
    /// if the attestation window is running for it: an unparsable
    /// value reads as no window, so the next reclaim starts a
    /// fresh one instead of clearing a spawn on a corrupt clock.
    fn revoked_at_for(&self, package: &str, instance: &str) -> Option<u64> {
        self.find_for(package, instance)
            .and_then(|entry| entry.revoked_at.as_deref())
            .and_then(|at| at.parse::<u64>().ok())
    }

    /// Record the revoke time that starts the attestation window
    /// for the (package, instance) pair. In dry-run, logs the
    /// would-do and changes nothing, like every other queue
    /// mutator. The cycle-end save persists it, so the window
    /// survives daemon restarts.
    fn set_revoked_at_for(
        &mut self,
        package: &str,
        instance: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("record revoke time for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.revoked_at = Some(now.to_string());
        entry.updated_at = now_iso();
        Ok(())
    }

    /// How long the attestation wait for a revoked run with an
    /// unattested completion sidecar has been running, in seconds:
    /// the longer of the sidecar's own age and the time since the
    /// first revocation. The wait is capped by the persisted
    /// first revocation time — a sidecar whose mtime is refreshed
    /// (or dated in the future) cannot extend the window past the
    /// deadline — and by the sidecar's own age, so a sidecar
    /// already older than the window at revoke time escalates at
    /// once. Anchors `revoked_at` on the first park when nothing
    /// anchored it yet, like `park_revoked_for_attestation`, so
    /// the cap survives daemon restarts. In dry-run nothing is
    /// recorded and the elapsed time reads from the sidecar age
    /// alone.
    pub(crate) fn revoked_sidecar_wait_elapsed_secs(
        &mut self,
        package: &str,
        instance: &str,
        sidecar_age_secs: u64,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<u64, QueueError> {
        let since_revoke = match self.revoked_at_for(package, instance) {
            Some(revoked_at) => now.saturating_sub(revoked_at),
            None => {
                self.set_revoked_at_for(package, instance, now, dry_run)?;
                0
            }
        };
        Ok(sidecar_age_secs.max(since_revoke))
    }

    /// The bounded attestation window for a revoked run without a
    /// completion sidecar: park the entry (keep the spawn, so a
    /// completion landing just after the revoke probe still
    /// reaches collect) while the window runs from the revoke,
    /// clear it after. Returns true when the caller should park
    /// and false when it should fall through to the normal stale
    /// disposition. Sets `revoked_at` on the first park so the
    /// window survives daemon restarts; a later park keeps the
    /// original timestamp, so the window never extends.
    fn park_revoked_for_attestation(
        &mut self,
        package: &str,
        instance: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        match self.revoked_at_for(package, instance) {
            Some(revoked_at)
                if now.saturating_sub(revoked_at) > crate::handover::ATTESTATION_WINDOW_SECS =>
            {
                Ok(false)
            }
            Some(_) => Ok(true),
            None => {
                self.set_revoked_at_for(package, instance, now, dry_run)?;
                Ok(true)
            }
        }
    }

    /// Record the OCR verdict for the (package, instance) pair,
    /// bound to the tree key the caller passes.
    /// Matches strictly (see `QueueEntry::matches_identity`), so a
    /// verdict lands on the entry that built the filing, never
    /// another instance's entry for the same package. The verdict
    /// is re-validated here — a hand-built or deserialized
    /// contradictory verdict is refused — and refused when its
    /// tree is not the passed `tree`: the caller passes the
    /// filing's tree, so a verdict on another tree never binds to
    /// this filing. In dry-run, logs the
    /// would-do and changes nothing, like every other queue
    /// mutator.
    pub fn record_ocr_verdict(
        &mut self,
        package: &str,
        instance: &str,
        verdict: OcrVerdict,
        tree: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("record OCR verdict for {package}")) {
            return Ok(());
        }
        verdict.validate().map_err(QueueError)?;
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if verdict.tree() != tree {
            return Err(QueueError(format!(
                "OCR verdict tree {} does not match tree {tree} for {package}",
                verdict.tree()
            )));
        }
        // A NO-GO verdict resets the graduation streak: the
        // consecutive clean-GO run is broken. A GO verdict leaves the
        // streak alone — the
        // bump happens on the human's approve, never on the
        // verdict itself.
        let is_no_go = verdict.kind() == OcrVerdictKind::NoGo;
        entry.ocr_verdict = Some(verdict);
        if is_no_go {
            entry.reset_graduation_streak();
            // A NO-GO also breaks the run the recorded approve
            // counted: clear a stale approve for this filing's
            // tree, so a re-approve after a fresh clean GO counts
            // instead of reading as a replay of the pre-NO-GO
            // approve. A decline is feedback for the worker and
            // stays — it never interacts with the replay guard.
            let fingerprint = entry.testing_review_fingerprint();
            let stale_approve = fingerprint
                .as_deref()
                .is_some_and(|fingerprint| entry.has_recorded_approve_for(fingerprint));
            if stale_approve {
                entry.handoff_decision = None;
            }
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Mark the entry as a testing entry: its pending filing was
    /// recorded (or held) in a testing run and stays held for human
    /// review until a decision files it. Idempotent. In dry-run,
    /// logs the would-do and changes nothing, like every other
    /// queue mutator.
    pub fn mark_testing_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("mark {package} as a testing entry")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.testing = true;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Drop the pending filing for `package` without filing it (the
    /// submitter refuses a filing whose gate stamp moved, or the
    /// worker hands a fresh one over). The entry stays pending. In
    /// dry-run, logs the would-do and changes nothing, like every
    /// other queue mutator.
    pub fn clear_pending_filing(&mut self, package: &str, dry_run: &DryRun) -> bool {
        self.clear_pending_filing_for(package, "", dry_run)
    }

    /// Drop the pending filing for the (package, instance) pair
    /// without filing it. Matches strictly (see
    /// `QueueEntry::matches_identity`), so clearing one
    /// instance's stale filing never drops another's.
    pub fn clear_pending_filing_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> bool {
        if !dry_run.allow(&format!("clear pending filing for {package}")) {
            return false;
        }
        match self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
        {
            Some(entry) => {
                let had = entry.pending_filing.is_some();
                entry.pending_filing = None;
                entry.testing = false;
                entry.updated_at = now_iso();
                had
            }
            None => false,
        }
    }

    /// Clear the unreadable waits for `package`: the queue entry's
    /// retry backoff, and the cooldown and submitter retry of every
    /// review record for the package. Only unreadable values are
    /// cleared — a live (parseable) wait is never shortened, and a
    /// missing value is left alone. The waits still hold until
    /// cleared (see `still_waiting`): this is the operator-initiated
    /// healing path for a corrupt backoff, never a silent auto-clear.
    /// In dry-run, logs the would-do and changes nothing, like every
    /// other queue mutator, and reports what would be cleared.
    pub fn clear_unreadable_waits(&mut self, package: &str, dry_run: &DryRun) -> ClearWaitsOutcome {
        let mut outcome = ClearWaitsOutcome {
            known: false,
            cleared: Vec::new(),
        };
        if let Some(entry) = self.entries.iter().find(|e| e.package == package) {
            outcome.known = true;
            if let Some(filing) = &entry.pending_filing {
                if unreadable_wait(filing.retry_after.as_deref()) {
                    outcome.cleared.push(ClearedWait {
                        location: "queue entry".to_string(),
                        field: "retry_after",
                    });
                }
            }
        }
        for record in &self.reviews {
            let Some(target) = record.binding.as_ref().and_then(|binding| {
                let package = package_of_target(
                    forge_of_backend(&record.backend),
                    &binding.target_repository,
                );
                if package.is_empty() {
                    None
                } else {
                    Some(package)
                }
            }) else {
                continue;
            };
            if target != package {
                continue;
            }
            outcome.known = true;
            if unreadable_wait(record.cooldown_until.as_deref()) {
                outcome.cleared.push(ClearedWait {
                    location: record.location(),
                    field: "cooldown_until",
                });
            }
            if unreadable_wait(record.submitter_retry_after.as_deref()) {
                outcome.cleared.push(ClearedWait {
                    location: record.location(),
                    field: "submitter_retry_after",
                });
            }
        }
        if outcome.cleared.is_empty() {
            return outcome;
        }
        if !dry_run.allow(&format!(
            "clear {} unreadable wait(s) for {package}",
            outcome.cleared.len()
        )) {
            return outcome;
        }
        if let Some(entry) = self.entries.iter_mut().find(|e| e.package == package) {
            if let Some(filing) = &mut entry.pending_filing {
                if unreadable_wait(filing.retry_after.as_deref()) {
                    filing.retry_after = None;
                    entry.updated_at = now_iso();
                }
            }
        }
        for record in self.reviews.iter_mut() {
            let Some(target) = record.binding.as_ref().and_then(|binding| {
                let package = package_of_target(
                    forge_of_backend(&record.backend),
                    &binding.target_repository,
                );
                if package.is_empty() {
                    None
                } else {
                    Some(package)
                }
            }) else {
                continue;
            };
            if target != package {
                continue;
            }
            let mut touched = false;
            if unreadable_wait(record.cooldown_until.as_deref()) {
                record.cooldown_until = None;
                touched = true;
            }
            if unreadable_wait(record.submitter_retry_after.as_deref()) {
                record.submitter_retry_after = None;
                touched = true;
            }
            if touched {
                record.updated_at = now_iso();
            }
        }
        outcome
    }

    /// Escalate the entry for `package` to a human, persisting the
    /// reason and the time (epoch seconds). Unlike `set_status`, the
    /// reason is stored on the entry, not only in the run's stdout, so
    /// triage reads the reason from the entry — and the entry stays parked
    /// (see `add`) until a newer upstream version arrives or a human
    /// decision unparks it (see `record_handoff_decision`). In dry-run,
    /// logs the would-do and changes nothing on the entry — but the
    /// notification the escalation would have sent is still recorded,
    /// so the flush notes the would-notify, like the review stages do.
    /// An unknown package notifies nothing and stays `Ok` in dry-run;
    /// the live path errors for it.
    pub fn escalate(
        &mut self,
        package: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_for(package, "", reason, dry_run)
    }

    /// Escalate the entry for the (package, instance) pair.
    /// Matches strictly (see `QueueEntry::matches_identity`), so
    /// the dispatcher escalates the entry it holds, never another
    /// instance's entry for the same package.
    pub fn escalate_for(
        &mut self,
        package: &str,
        instance: &str,
        reason: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_with_handoff_for(package, instance, reason, None, dry_run)
    }

    /// Escalate with the handoff record the worker left: the reason
    /// keeps the one-line summary; the record carries the full
    /// context (step, progress refs, tried actions, unknown +
    /// evidence pointer, fingerprint). A record passed as `Some`
    /// replaces the stored one; `None` keeps the stored record, so
    /// an escalation without its own context never drops the
    /// context an earlier stop left.
    pub fn escalate_with_handoff(
        &mut self,
        package: &str,
        reason: &str,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.escalate_with_handoff_for(package, "", reason, handoff, dry_run)
    }

    /// Escalate with the handoff record the worker left, for the
    /// (package, instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`).
    pub fn escalate_with_handoff_for(
        &mut self,
        package: &str,
        instance: &str,
        reason: &str,
        handoff: Option<HandoffRecord>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity(package, instance));
        // A done entry never escalates: the work is finished, and
        // a waiting-user event on it would resurrect it as an
        // open ask. The guard sits before the dry-run branch, so
        // a dry run errors like the live path.
        if let Some(at) = at {
            if self.entries[at].status == "done" {
                return Err(QueueError(format!(
                    "cannot escalate {package}: entry is done"
                )));
            }
        }
        if !dry_run.allow(&format!("escalate {package}: {reason}")) {
            // Dry-run: the entry is unchanged, but the notification
            // the escalation would have sent is still previewed —
            // record it so the flush notes the would-notify, like
            // the review stages do. An unknown package notifies
            // nothing and stays Ok, as before (the live path below
            // still errors for it).
            if let Some(at) = at {
                let event = NotifyEvent::blocked_package(&self.entries[at], reason);
                self.notifier.notify(&event);
            }
            return Ok(());
        }
        let at = at.ok_or_else(|| Self::no_entry_error(package, instance))?;
        let from = Self::board_phase(&self.entries[at]);
        let entry = &mut self.entries[at];
        entry.status = "escalated".to_string();
        // An escalated entry keeps no pending filing: the human
        // owns the triage now, and the submitter must not file it
        // after the backoff clears (see `set_status`).
        entry.pending_filing = None;
        entry.testing = false;
        entry.escalation_reason = Some(reason.to_string());
        entry.escalated_at = Some(now_iso());
        if let Some(handoff) = handoff {
            // A new handoff answers a new unknown: the decision
            // answering the previous unknown does not carry over.
            // An escalation without its own record keeps the stored
            // record and the decision answering it.
            entry.handoff = Some(handoff);
            entry.handoff_decision = None;
        }
        entry.lock = None;
        // The human owns the entry now: the intent is consumed by
        // this escalation, so a later run never re-escalates over
        // the residue (see `ReviewQueue::escalate`).
        entry.action_intent = None;
        entry.updated_at = now_iso();
        let event = NotifyEvent::blocked_package(entry, reason);
        // One notification per decision, durably: the pending
        // marker names the (reason, fingerprint, options)
        // recorded but not yet confirmed delivered. A
        // re-escalation of the same decision notifies nothing
        // once the marker is delivered — the human already has
        // the question — while a new unknown (a new
        // fingerprint) or changed options notify again. The
        // in-memory dedup covers one run; the
        // pending marker covers daemon restarts. The journal
        // records the escalation either way. The marker is set
        // only when notify() records the event: a disabled
        // notifier (no webhook) records nothing, so no marker
        // persists for an event nobody was told about, and a
        // later re-escalation notifies again once a channel
        // exists. Delivery moves the marker onto
        // `escalation_notified` (see
        // `promote_delivered_notifications`): a failed send
        // leaves it pending, so the next run re-sends it
        // instead of suppressing the retry.
        let marker = event.escalation_marker();
        let already_notified = entry.escalation_notified.as_ref() == marker.as_ref();
        let worker = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.worker.clone())
            .unwrap_or_default();
        let ask = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.unknown.clone());
        let options = entry
            .handoff
            .as_ref()
            .map(|handoff| handoff.options.clone())
            .unwrap_or_default();
        if !already_notified && self.notifier.notify(&event) {
            entry.escalation_pending = marker;
        }
        let mut journal = QueueEvent::now(
            package,
            instance,
            from,
            "waiting-user",
            "escalated",
            &worker,
        );
        journal.blocker = Some(reason.to_string());
        journal.ask = ask;
        journal.options = options;
        self.push_event(at, journal);
        Ok(())
    }

    /// Park a stuck worker's handoff: the lock is released, the
    /// entry returns to `pending` with the record attached, and the
    /// next dispatch re-spawns the worker with the record as
    /// context. The assignment count is not bumped here: locking
    /// the entry at the next dispatch bumps it, so one stuck cycle
    /// counts as one assignment. Errors when there is no entry for
    /// the package. In dry-run, logs the would-do and changes
    /// nothing.
    pub fn record_stuck_handoff(
        &mut self,
        package: &str,
        handoff: HandoffRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_stuck_handoff_for(package, "", handoff, dry_run)
    }

    /// Park a stuck worker's handoff on the entry for the
    /// (package, instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so a stuck handoff parks
    /// on the entry that produced it, never another instance's
    /// entry for the same package.
    pub fn record_stuck_handoff_for(
        &mut self,
        package: &str,
        instance: &str,
        handoff: HandoffRecord,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!(
            "park stuck handoff for {package} at step {} (attempt {})",
            handoff.step, handoff.attempt
        )) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.status = "pending".to_string();
        entry.lock = None;
        // A parked entry keeps no pending filing: the re-spawn
        // hands a fresh one when the worker completes, and the
        // submitter must not file the stale one after the backoff
        // clears (see `escalate_with_handoff`).
        entry.pending_filing = None;
        entry.testing = false;
        // A new handoff answers a new unknown: the decision
        // answering the previous unknown does not carry over.
        entry.handoff = Some(handoff);
        entry.handoff_decision = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// The shared record tail of the decide paths: the dry-run
    /// gate, the decision assignment, and the `updated_at` stamp.
    /// Returns false when the dry-run gate refuses (nothing
    /// recorded); the arms supply only their status transition and
    /// return value. The assignment is a closure — which decision
    /// field gets the value, plus the graduation flag where
    /// applicable — so the handoff arms, the graduation path, and
    /// the forward path all record through this one tail instead
    /// of restating its three steps.
    fn record_decision_tail<T: DecisionTarget>(
        target: &mut T,
        action: &str,
        subject: &str,
        decision: HandoffDecision,
        dry_run: &DryRun,
        assign: impl FnOnce(&mut T, HandoffDecision),
    ) -> bool {
        if !dry_run.allow(&format!("{action} for {subject}: {}", decision.decision)) {
            return false;
        }
        assign(target, decision);
        target.stamp_updated_at();
        true
    }

    /// The entry a decision may be recorded on: the lookup plus
    /// the Hotfix guard, one refusal spelling for both decide
    /// functions. `record_handoff_decision` calls it only
    /// after its no-entry forward fallback: a decision for a
    /// package with no entry may answer a held forward, so the
    /// prelude errors only when nothing answers.
    fn decidable_entry(&mut self, package: &str, kind: &str) -> Result<usize, QueueError> {
        let at = self
            .entries
            .iter()
            .position(|e| e.package == package)
            .ok_or_else(|| Self::no_entry_error(package, ""))?;
        if self.entries[at].kind == UpdateKind::Hotfix {
            return Err(Self::refuse_hotfix_decision(package, kind));
        }
        Ok(at)
    }

    /// The Hotfix refusal for a decision: no worker applies a
    /// decision to a Hotfix entry, so recording one would silently
    /// discard it. One constructor, so both decide functions
    /// refuse a Hotfix entry in the same shape; `kind` names the
    /// decision ("handoff" / "graduation") in the message.
    fn refuse_hotfix_decision(package: &str, kind: &str) -> QueueError {
        QueueError(format!(
            "cannot record {kind} decision for {package}: Hotfix entries take no handoff decision; the fix work re-routes on new content"
        ))
    }

    /// The fingerprint-mismatch refusal for a decision: the
    /// decision names one unknown, the stored record names
    /// another. One constructor, so the three decide arms refuse a
    /// mismatch in the same shape; `kind` names the decision
    /// ("handoff" / "graduation"), `expected_kind` names the
    /// stored unknown ("the testing review" / "the escalated
    /// unknown" / "the graduation fingerprint").
    fn fingerprint_mismatch_error(
        kind: &str,
        got: &str,
        expected: &str,
        expected_kind: &str,
        package: &str,
    ) -> QueueError {
        QueueError(format!(
            "{kind} decision fingerprint {got:?} does not match {expected_kind} {expected:?} for {package}"
        ))
    }

    /// Record a human decision answering the entry's handoff
    /// unknown and unpark the entry: `escalated` → `pending`, so
    /// the next dispatch re-drives it with the brief, the handoff
    /// record, and the decision, resuming from the unknown step
    /// instead of restarting. An escalated entry without a decision
    /// stays parked until a newer upstream version arrives; a
    /// recorded decision unparks it immediately. The decision's
    /// fingerprint must match the stored handoff's when one is
    /// stored, so a decision never answers the wrong unknown; an
    /// entry escalated without a handoff accepts any fingerprint.
    /// The escalation reason and time are cleared — the entry is no
    /// longer escalated — while the handoff record and the decision
    /// stay attached for the resumed worker. The decision is cleared
    /// only when the entry is refreshed with a new update (see
    /// `add`). Hotfix entries take no decision: no worker applies
    /// the answer, so recording one would silently discard it — the
    /// fix work re-routes when new content arrives.
    ///
    /// A testing review answers a different unknown: a pending
    /// testing-held entry's held filing, fingerprinted as
    /// `testing-review:<filing tree>`.
    /// The decision records on the already-pending entry — no
    /// unpark, no status change, the filing stays — and the
    /// submitter files an approved filing next cycle while a
    /// decline returns the entry to the worker with the decision
    /// text as feedback. Returns true when the entry was unparked
    /// from escalated, false when a testing-review decision was
    /// recorded on an already-pending entry.
    ///
    /// Errors when there is no entry and no held forward
    /// answers the fingerprint, when the entry is a Hotfix entry,
    /// when a testing-held entry's fingerprint does not match its
    /// testing review, when a non-testing entry is not escalated
    /// and no held forward answers it, or when the fingerprint
    /// does not match the stored handoff. Those checks run before
    /// the dry-run gate, so a dry-run decision errors the same
    /// way; a valid decision in dry-run logs the would-do and
    /// changes nothing.
    pub fn record_handoff_decision(
        &mut self,
        package: &str,
        decision: HandoffDecision,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        // The entry existence, Hotfix kind, and fingerprint checks
        // run before the dry-run gate, so a dry-run decision for a
        // missing, Hotfix, or mismatched entry errors like the live
        // path instead of reporting a would-do.
        // No entry: the decision may answer a held forward on a
        // review record — a forward has no queue entry to
        // decide on — so the forward lookup runs before the entry
        // prelude errors.
        if !self.entries.iter().any(|e| e.package == package) {
            if let Some(changed) =
                self.try_record_forward_testing_decision(package, &decision, dry_run)?
            {
                return Ok(changed);
            }
        }
        let at = self.decidable_entry(package, "handoff")?;
        // Testing-review path: a pending testing-held entry answers
        // a `testing-review` decision for its held filing's tree.
        // The fingerprint must match exactly — a decision for
        // another tree never lands here; it errors instead of
        // recording against the wrong review.
        if self.entries[at].status == "pending"
            && self.entries[at].testing
            && self.entries[at].pending_filing.is_some()
        {
            let expected = self.entries[at]
                .testing_review_fingerprint()
                .expect("pending filing present");
            if decision.fingerprint != expected {
                // The decision may answer a held forward on a
                // review record instead: try the forward fallback
                // before erroring, like the no-decidable-state
                // tail below.
                if let Some(changed) =
                    self.try_record_forward_testing_decision(package, &decision, dry_run)?
                {
                    return Ok(changed);
                }
                return Err(Self::fingerprint_mismatch_error(
                    "handoff",
                    &decision.fingerprint,
                    &expected,
                    "the testing review",
                    package,
                ));
            }
            // The graduation streak:
            // a decline breaks the consecutive run, so the streak
            // resets to zero; an approve counts only on a clean GO
            // for the held filing's tree (a GO with nits does
            // not count, it waits for the fix loop) — an approve
            // without a clean GO leaves the streak unchanged.
            // The streak inputs are read before the tail records the
            // decision: the replay guard compares against the previous
            // decision, so it must see the pre-record state. The
            // streak itself updates only after the tail allows the
            // record — a refused decision (dry-run gate) moves
            // nothing.
            let is_approve = decision.decision.eq_ignore_ascii_case("approve");
            let clean_go = self.entries[at]
                .pending_filing
                .as_ref()
                .is_some_and(|filing| {
                    self.entries[at].ocr_verdict_proof(filing) == VerdictProof::CleanGo
                });
            // A replayed approve — the same approve already recorded
            // for this filing's fingerprint — counts nothing: one
            // clean-GO run is one streak step, however many times
            // the operator re-runs the same decide. Without this,
            // replaying an approve N times would graduate a package
            // after a single run.
            let already_approved = self.entries[at].has_recorded_approve_for(&decision.fingerprint);
            let from = Self::board_phase(&self.entries[at]);
            let instance = self.entries[at].instance.clone();
            let decided_by = decision.decided_by.clone();
            let decision_text = decision.decision.clone();
            if !Self::record_decision_tail(
                &mut self.entries[at],
                "record handoff decision",
                package,
                decision,
                dry_run,
                |entry, decision| entry.handoff_decision = Some(decision),
            ) {
                return Ok(false);
            }
            let entry = &mut self.entries[at];
            if !is_approve {
                entry.reset_graduation_streak();
            } else if clean_go && !already_approved {
                entry.bump_graduation_streak();
            }
            let to = Self::board_phase(&self.entries[at]);
            let mut journal =
                QueueEvent::now(package, &instance, from, to, "resolved", &decided_by);
            journal.next = Some(decision_text);
            self.push_event(at, journal);
            return Ok(false);
        }
        if self.entries[at].status == "escalated" {
            if let Some(stored) = self.entries[at]
                .handoff
                .as_ref()
                .map(|handoff| handoff.fingerprint.clone())
            {
                // The decision fingerprint is capped at
                // `HANDOFF_TEXT_CAP` at construction, while the stored
                // fingerprint is step + unknown with each side capped
                // — up to twice the cap. Compare the capped stored
                // fingerprint, so a decision still answers an unknown
                // past 2000 chars.
                if truncate_handoff_text(&stored) != decision.fingerprint {
                    // The decision may answer a held forward on a
                    // review record instead: try the forward
                    // fallback before erroring, like the
                    // no-decidable-state tail below.
                    if let Some(changed) =
                        self.try_record_forward_testing_decision(package, &decision, dry_run)?
                    {
                        return Ok(changed);
                    }
                    return Err(Self::fingerprint_mismatch_error(
                        "handoff",
                        &decision.fingerprint,
                        &stored,
                        "the escalated unknown",
                        package,
                    ));
                }
            }
            let from = Self::board_phase(&self.entries[at]);
            let instance = self.entries[at].instance.clone();
            let decided_by = decision.decided_by.clone();
            let decision_text = decision.decision.clone();
            if !Self::record_decision_tail(
                &mut self.entries[at],
                "record handoff decision",
                package,
                decision,
                dry_run,
                |entry, decision| entry.handoff_decision = Some(decision),
            ) {
                return Ok(true);
            }
            let entry = &mut self.entries[at];
            entry.status = "pending".to_string();
            entry.escalation_reason = None;
            entry.escalated_at = None;
            entry.lock = None;
            // A decision unparks the entry: the one-per-decision
            // markers clear, so a later re-escalation notifies
            // again.
            entry.escalation_notified = None;
            entry.escalation_pending = None;
            let to = Self::board_phase(&self.entries[at]);
            let mut journal =
                QueueEvent::now(package, &instance, from, to, "resolved", &decided_by);
            journal.next = Some(decision_text);
            self.push_event(at, journal);
            return Ok(true);
        }
        // OCR-review path: a pending entry parked with an
        // ocr-review handoff answers a decision for that
        // handoff's fingerprint — the waiver for a
        // GO-with-nits verdict. The fingerprint must match the
        // stored handoff exactly, and the step must be the
        // ocr-review step: a decision for another unknown never
        // lands here. The entry must be pending, like the
        // testing-review arm above: `mark_filed` retains the
        // handoff, so without the guard a replayed decision on a
        // done entry would mutate its decision slot, and one on
        // an in-progress entry would record mid-run. No unpark,
        // no status change — the entry is already pending; the
        // next cycle re-drives it with the decision, and the
        // submitter files on a waived proof.
        if let Some(handoff) = &self.entries[at].handoff {
            if self.entries[at].status == "pending"
                && handoff.step == OCR_REVIEW_STEP
                && truncate_handoff_text(&handoff.fingerprint) == decision.fingerprint
            {
                let from = Self::board_phase(&self.entries[at]);
                let instance = self.entries[at].instance.clone();
                let decided_by = decision.decided_by.clone();
                let decision_text = decision.decision.clone();
                let recorded = Self::record_decision_tail(
                    &mut self.entries[at],
                    "record handoff decision",
                    package,
                    decision,
                    dry_run,
                    |entry, decision| entry.handoff_decision = Some(decision),
                );
                if recorded {
                    let to = Self::board_phase(&self.entries[at]);
                    let mut journal =
                        QueueEvent::now(package, &instance, from, to, "resolved", &decided_by);
                    journal.next = Some(decision_text);
                    self.push_event(at, journal);
                }
                return Ok(false);
            }
        }
        // The entry is in no decidable state: the decision may
        // answer a held forward on a review record.
        if let Some(changed) =
            self.try_record_forward_testing_decision(package, &decision, dry_run)?
        {
            return Ok(changed);
        }
        Err(QueueError(format!(
            "cannot record handoff decision for {package}: entry is {}, not escalated",
            self.entries[at].status
        )))
    }

    /// Record a human decision answering a testing-held forward
    /// Scan the review records for a held forward whose
    /// testing-review fingerprint is the decision's and whose
    /// forward package is the CLI package, and record the
    /// decision on it. The package scope matters: the fingerprint
    /// hashes (ruleset, snapshot, binding) where the binding
    /// carries no instance, so without it identical content on
    /// two instances collides and a mistyped package records on
    /// an unrelated forward. Returns `Some(false)` when a decision
    /// was recorded — no unpark, no status change, the forward
    /// stays held until the submitter files it or the record
    /// changes — and `None` when no held forward answers the
    /// fingerprint, so the caller errors as if there were nothing
    /// to decide on. The lookup runs before the dry-run gate, so a
    /// dry-run decision for a missing forward errors like the live
    /// path. The tail is the shared `record_decision_tail`
    /// (allow-check, assignment, stamp), parameterized by the
    /// record's testing-review slot — one tail for both record
    /// types, not one mirror per type.
    fn try_record_forward_testing_decision(
        &mut self,
        package: &str,
        decision: &HandoffDecision,
        dry_run: &DryRun,
    ) -> Result<Option<bool>, QueueError> {
        let Some(i) = self
            .reviews
            .iter()
            .position(|record| record.answers_forward_decision(package, &decision.fingerprint))
        else {
            return Ok(None);
        };
        let reference = self.reviews[i].reference.clone();
        if !Self::record_decision_tail(
            &mut self.reviews[i],
            "record handoff decision",
            &reference,
            decision.clone(),
            dry_run,
            |record, decision| record.testing_review_decision = Some(decision),
        ) {
            return Ok(Some(false));
        }
        Ok(Some(false))
    }

    /// Record a human's graduation decision for a package:
    /// the fingerprint
    /// `testing-graduation:<package>` names the graduation
    /// question, and the decision answers it. An `approve`
    /// graduates the package — but only when it is eligible (its
    /// consecutive clean-GO streak meets the threshold): an approve
    /// for an ineligible package errors instead of recording. Any
    /// other decision records as feedback: the package stays in
    /// testing and the streak is untouched. The answer records in
    /// the graduation slot, never the filing-review slot — a
    /// graduation answer once overwrote a recorded review approve
    /// and let one clean-GO run count twice toward the streak. A
    /// decision for an already-graduated package errors instead of
    /// recording, so the recorded answer is never overwritten.
    /// Graduation is per package, never per maintainer and never
    /// global. Returns true when the package graduated, false when
    /// a non-approve decision was recorded. The entry-existence,
    /// Hotfix, fingerprint, already-graduated, and eligibility
    /// checks run before the dry-run gate, so a dry-run decision
    /// errors the same way; a valid decision in dry-run logs the
    /// would-do and changes nothing.
    pub fn record_graduation_decision(
        &mut self,
        package: &str,
        decision: HandoffDecision,
        threshold: Option<u32>,
        dry_run: &DryRun,
    ) -> Result<bool, QueueError> {
        let at = self.decidable_entry(package, "graduation")?;
        let expected = self.entries[at].testing_graduation_fingerprint();
        if decision.fingerprint != expected {
            return Err(Self::fingerprint_mismatch_error(
                "graduation",
                &decision.fingerprint,
                &expected,
                "the graduation fingerprint",
                package,
            ));
        }
        let is_approve = decision.decision.eq_ignore_ascii_case("approve");
        if self.entries[at].testing_graduated {
            return Err(QueueError(format!("{package} is already graduated")));
        }
        if is_approve && !self.entries[at].testing_graduation_eligible(threshold) {
            let required = threshold.unwrap_or(1).max(1);
            return Err(QueueError(format!(
                "cannot graduate {package}: not eligible (graduation streak {} of {required} clean GO(s))",
                self.entries[at].testing_graduation_streak
            )));
        }
        if !Self::record_decision_tail(
            &mut self.entries[at],
            "record graduation decision",
            package,
            decision,
            dry_run,
            |entry, decision| {
                entry.graduation_decision = Some(decision);
                if is_approve {
                    entry.testing_graduated = true;
                }
            },
        ) {
            return Ok(false);
        }
        Ok(is_approve)
    }

    /// Crash recovery: reset entries stranded in `in_progress` back to
    /// `pending`, so the next dispatch retries them instead of losing
    /// them (`pending()` only matches `pending`). The dispatcher calls
    /// this at the start of every run. Each reset goes
    /// through the dry-run guard, so in dry-run it only records the
    /// would-do. Returns how many entries were reset.
    /// Entries with a live spawn record are never reset here: a
    /// parked live-executor run keeps its lock and its spawn until
    /// the collect step finishes it — resetting one would drop
    /// the lock and orphan the spawn, and the next dispatch would
    /// re-spawn the same entry. The same holds for a live lock
    /// with no spawn behind it (an external worker's claim): the
    /// reset only reclaims entries whose lock is absent or has
    /// made no progress for the worker limit. The full reclaim
    /// (kill the container, clear the record) is the reclaim
    /// integration's job, not this reset's.
    pub fn reset_stale_in_progress(&mut self, dry_run: &DryRun) -> Result<usize, QueueError> {
        // A live holder's lock keeps its entry working: the reset
        // moves entries out of working through `set_status_for`,
        // which clears the lock — an external worker's live claim
        // (no spawn record behind it) must not be reset away by a
        // dispatch cycle starting mid-claim. Only a lock with no
        // progress for the worker limit is stranded; a crashed
        // dispatcher's lock is stale by then, so crash recovery
        // still resets it.
        let now = now_unix();
        let stranded: Vec<(String, String)> = self
            .entries
            .iter()
            .filter(|e| e.status == "in_progress")
            .filter(|e| e.spawn_record.is_none())
            .filter(|e| e.lock.as_ref().is_none_or(|lock| lock.is_stale(now)))
            .map(|e| (e.package.clone(), e.instance.clone()))
            .collect();
        let count = stranded.len();
        for (package, instance) in &stranded {
            self.set_status_for(package, instance, "pending", dry_run)?;
        }
        Ok(count)
    }

    /// Take the assignment lock on the entry for `package`: the
    /// daemon assigns the item to one executor. The same executor
    /// re-locking its own lock refreshes progress (a re-acquire after
    /// a restart); a different executor gets an error naming the
    /// holder. Locking bumps the entry's attempt count: a reclaimed
    /// entry keeps its attempts, so the schedule prioritises
    /// already-attempted items. Only `pending` and `in_progress`
    /// entries can be locked (an allowlist, not a refusal list):
    /// reclaim only looks at those two statuses, so a lock on any
    /// other status would pin until the prune — including a status
    /// no code writes any more. In dry-run, logs the would-do and
    /// changes nothing.
    pub fn lock_entry(
        &mut self,
        package: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.lock_entry_for(package, "", executor, now, dry_run)
    }

    /// Take the assignment lock on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so the dispatcher locks
    /// the entry it dispatches, never another instance's entry
    /// for the same package.
    pub fn lock_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        executor: &str,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("lock {package} for {executor}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.status != "pending" && entry.status != "in_progress" {
            return Err(QueueError(format!(
                "cannot lock {package}: entry is {}",
                entry.status
            )));
        }
        match &mut entry.lock {
            Some(lock) if lock.locked_by == executor => {
                lock.heartbeat(now);
            }
            Some(lock) => {
                return Err(QueueError(format!(
                    "{package} is already locked by {}",
                    lock.locked_by
                )));
            }
            None => {
                entry.lock = Some(ItemLock::new(executor, now));
                entry.attempts += 1;
                // This process owns the lock from here on: a later
                // merge keeps it over a disk lock (see
                // `merge_lock_fields`).
                self.entry_locks_taken
                    .insert((package.to_string(), instance.to_string()));
            }
        }
        entry.updated_at = now_iso();
        Ok(())
    }

    /// The board phase an entry projects to (#632): the phase
    /// `status --json` and the web UI show for the entry, derived
    /// from the freshcrab state — the journal carries the board
    /// phase as recorded, this is the current projection. A done
    /// entry without an SR is skipped work (devel already new, an
    /// open SR already targets it): it is off the board, not
    /// queued — projecting it as queued claims finished work
    /// still awaits doing. An empty phase is the same "no board
    /// phase" a review record carries.
    pub fn board_phase(entry: &QueueEntry) -> &'static str {
        match entry.status.as_str() {
            "escalated" => "waiting-user",
            "blocked" => "blocked",
            "in_progress" => match entry.lock.as_ref().and_then(|lock| lock.step.as_deref()) {
                Some("gating") => "gating",
                Some("reviewing") => "reviewing",
                Some("fixing") => "fixing",
                _ => "updating",
            },
            "pending" => {
                if entry.pending_filing.is_some() {
                    "ready-to-file"
                } else {
                    "queued"
                }
            }
            _ => {
                if entry.sr_id.is_some() {
                    "filed"
                } else {
                    ""
                }
            }
        }
    }

    /// Whether the entry is STALE in the board's sense (#632):
    /// computed from lock progress, not elapsed time alone. An
    /// entry is stale when its lock reports no progress for the
    /// worker limit or its content is silent (the build wait is
    /// exempt, like the content-silence escalation), or when it
    /// sits in a working phase with no agent (in_progress with no
    /// lock). A `waiting-user` (escalated) or filed entry is never
    /// stale here: it waits on a human or the forge, not on a
    /// worker.
    pub fn board_stale(entry: &QueueEntry, now: u64) -> bool {
        if entry.status != "in_progress" {
            return false;
        }
        match &entry.lock {
            None => true,
            Some(lock) => lock.is_stale(now) || lock.content_silent_updater(now),
        }
    }

    /// Append a journal event to the entry at `at`, capping the
    /// journal at `QUEUE_EVENT_JOURNAL_CAP` (oldest first out)
    /// and stamping the entry updated.
    fn push_event(&mut self, at: usize, event: QueueEvent) {
        let entry = &mut self.entries[at];
        entry.events.push(event);
        if entry.events.len() > QUEUE_EVENT_JOURNAL_CAP {
            let overflow = entry.events.len() - QUEUE_EVENT_JOURNAL_CAP;
            entry.events.drain(..overflow);
        }
        entry.updated_at = now_iso();
    }

    /// Validate one `freshcrab event` text field against the
    /// board's rules: no control characters, at most
    /// `EVENT_TEXT_CAP` characters. A bad field is an input
    /// error (the CLI maps it to exit 2, like the board).
    fn validate_event_text(text: &str, field: &str) -> Result<(), QueueError> {
        if text.chars().any(|c| c.is_control()) {
            return Err(QueueError(format!(
                "invalid {field}: control characters are not allowed"
            )));
        }
        if text.chars().count() > EVENT_TEXT_CAP {
            return Err(QueueError(format!(
                "invalid {field}: over {EVENT_TEXT_CAP} characters"
            )));
        }
        Ok(())
    }

    /// Validate one `freshcrab event` text field that must carry
    /// a value (#648): the worker recording the event, the
    /// question it asks, the choices it offers. Blank (empty or
    /// whitespace-only) is refused like a control character or an
    /// over-long field — a blank worker names nobody, a blank
    /// question asks nothing, and a blank choice is no choice.
    /// The backend re-validates (it is not CLI-only).
    fn validate_event_text_nonblank(text: &str, field: &str) -> Result<(), QueueError> {
        if text.trim().is_empty() {
            return Err(QueueError(format!("invalid {field}: must not be blank")));
        }
        Self::validate_event_text(text, field)
    }

    /// Record one board event for an entry, from an external
    /// orchestrator (#632): the `freshcrab event` backend. The
    /// board's validation rules apply: the phase must be a
    /// writable board phase (`BOARD_WRITABLE_PHASES` — the
    /// submitter/forward phases are refused as input errors);
    /// text fields carry no control characters and at most
    /// `EVENT_TEXT_CAP` characters; the worker, the question and
    /// the choices must be nonblank; at most
    /// `EVENT_OPTIONS_CAP` options; an event for an
    /// unknown item in any phase other than `queued` is refused;
    /// a `queued` event for an already-open item is refused
    /// (transition it instead); `--ask` is only valid with
    /// `--to waiting-user` and escalates through
    /// `escalate_with_handoff_for`, so the notification carries
    /// the ask and its options. Working phases set the lock step
    /// directly — the board-phase vocabulary is closed, so the
    /// step is set, not reported through `report_content` (which
    /// only advances its own fixed step set). The `filed` /
    /// `landed` / `forwarded` phases are refused: the submitter
    /// and forward paths record those, never an external event.
    /// Returns the board's print line,
    /// `<item> <old>→<new>: <event>`.
    pub fn record_external_event(
        &mut self,
        package: &str,
        instance: &str,
        event: &ExternalEvent,
        dry_run: &DryRun,
    ) -> Result<String, QueueError> {
        // Validation first, before the dry-run gate: a bad event
        // errors like the live path instead of reporting a
        // would-do (the board exits 2 on bad input; the CLI maps
        // the error kind).
        if !BOARD_PHASES.contains(&event.to.as_str()) {
            return Err(QueueError(format!(
                "unknown board phase: {:?}; the writable phases are {}",
                event.to,
                BOARD_WRITABLE_PHASES.join(", ")
            )));
        }
        if !BOARD_WRITABLE_PHASES.contains(&event.to.as_str()) {
            return Err(QueueError(format!(
                "cannot record {} for {package}: the {} phase is recorded by the submitter / forward path, not by an external event",
                event.to, event.to
            )));
        }
        if !valid_obs_name(package) {
            return Err(QueueError(format!("invalid package name: {package:?}")));
        }
        Self::validate_event_text_nonblank(&event.agent, "agent")?;
        Self::validate_event_text(&event.event, "event")?;
        if let Some(blocker) = &event.blocker {
            Self::validate_event_text(blocker, "blocker")?;
        }
        if let Some(ask) = &event.ask {
            Self::validate_event_text_nonblank(ask, "ask")?;
        }
        if event.options.len() > EVENT_OPTIONS_CAP {
            return Err(QueueError(format!(
                "--options takes at most {EVENT_OPTIONS_CAP} options"
            )));
        }
        for option in &event.options {
            Self::validate_event_text_nonblank(option, "option")?;
        }
        if let Some(version) = &event.factory_version {
            Self::validate_event_text(version, "factory-version")?;
        }
        if let Some(version) = &event.upstream_version {
            Self::validate_event_text(version, "upstream-version")?;
        }
        if event.ask.is_some() && event.to != "waiting-user" {
            return Err(QueueError(
                "--ask is only valid with --to waiting-user".to_string(),
            ));
        }
        if !event.options.is_empty() && event.ask.is_none() {
            return Err(QueueError("--options needs --ask".to_string()));
        }
        if (event.factory_version.is_some() || event.upstream_version.is_some())
            && event.to != "queued"
        {
            return Err(QueueError(
                "--factory-version / --upstream-version are only valid with --to queued"
                    .to_string(),
            ));
        }
        // An omitted instance resolves like the heartbeat's:
        // the sole entry for the package pins it, several refuse
        // as ambiguous, none leaves the creation path below.
        let resolved_instance = self.resolve_instance(package, instance, "record event for")?;
        let instance = resolved_instance.as_deref().unwrap_or(instance);
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity(package, instance));
        let from = match at {
            Some(at) => Self::board_phase(&self.entries[at]).to_string(),
            None => "new".to_string(),
        };
        let item = if instance.is_empty() {
            package.to_string()
        } else {
            format!("{package} (instance {instance})")
        };
        let line = format!("{item} {from}→{}: {}", event.to, event.event);
        let agent = if event.agent.is_empty() {
            "external".to_string()
        } else {
            event.agent.clone()
        };
        // State checks before the dry-run gate, so a dry-run
        // event for a missing, already-open, or wrong-state item
        // errors like the live path instead of reporting a
        // would-do (the decide prelude rule).
        match at {
            None if event.to != "queued" => {
                return Err(QueueError(format!(
                    "cannot record event for {package}: no queue entry for the package; only a queued event creates one"
                )));
            }
            None if event.factory_version.is_none() || event.upstream_version.is_none() => {
                return Err(QueueError(format!(
                    "cannot create {package}: a queued event for an unknown item needs --factory-version and --upstream-version"
                )));
            }
            Some(at) if event.to == "queued" => {
                // Skipped work projects no phase: the refusal
                // reads the entry status instead of an empty
                // phase.
                let phase = Self::board_phase(&self.entries[at]);
                let phase = if phase.is_empty() {
                    self.entries[at].status.as_str()
                } else {
                    phase
                };
                return Err(QueueError(format!(
                    "cannot queue {package}: the item is already open (phase {phase})"
                )));
            }
            Some(at)
                if event.to == "blocked"
                    && (self.entries[at].status == "done"
                        || self.entries[at].status == "escalated") =>
            {
                return Err(QueueError(format!(
                    "cannot record blocked for {package}: entry is {}",
                    self.entries[at].status
                )));
            }
            Some(at) if event.to == "waiting-user" && self.entries[at].status == "done" => {
                return Err(QueueError(format!(
                    "cannot record waiting-user for {package}: entry is done"
                )));
            }
            Some(at)
                if event.to == "ready-to-file" && self.entries[at].pending_filing.is_none() =>
            {
                return Err(QueueError(format!(
                    "cannot record ready-to-file for {package}: no filing is pending"
                )));
            }
            Some(at)
                if BOARD_WORKING_PHASES.contains(&event.to.as_str())
                    && self.entries[at].status != "pending"
                    && self.entries[at].status != "in_progress" =>
            {
                return Err(QueueError(format!(
                    "cannot record {} for {package}: entry is {}",
                    event.to, self.entries[at].status
                )));
            }
            Some(_) if event.to == "waiting-user" && event.ask.is_none() => {
                return Err(QueueError(
                    "--ask is required with --to waiting-user".to_string(),
                ));
            }
            _ => {}
        }
        // A "blocked" event discards a pending filing, a
        // "blocked"/"ready-to-file" event releases the assignment
        // lock, and a "waiting-user" event escalates, which clears
        // the lock, a pending filing and the action intent: all
        // three run through paths that clear without the
        // working-transition checks. Apply those checks here — a
        // pending filing refuses "blocked" and "waiting-user" (the
        // filing is prior work), a lockless unreconciled intent
        // refuses "waiting-user", and a live lock held by another
        // agent refuses any of the three events; only the holder
        // may release its own entry. A stale lock is reconciled
        // in the arm below, like the working transition.
        if let Some(at) = at {
            let entry = &self.entries[at];
            if event.to == "blocked" && entry.pending_filing.is_some() {
                return Err(QueueError(format!(
                    "cannot record blocked for {package}: a filing is pending; file it or clear it via collect/reclaim first"
                )));
            }
            if event.to == "waiting-user" && entry.pending_filing.is_some() {
                return Err(QueueError(format!(
                    "cannot record waiting-user for {package}: a filing is pending; file it or clear it via collect/reclaim first"
                )));
            }
            if event.to == "waiting-user" && entry.action_intent.is_some() && entry.lock.is_none() {
                return Err(QueueError(format!(
                    "cannot record waiting-user for {package}: unreconciled action intent ({}); reclaim will escalate it",
                    entry.action_intent.as_deref().unwrap_or_default()
                )));
            }
            if matches!(
                event.to.as_str(),
                "blocked" | "ready-to-file" | "waiting-user"
            ) {
                if let Some(lock) = &entry.lock {
                    if lock.locked_by != agent && !lock.reclaimable(now_unix()) {
                        return Err(QueueError(format!(
                            "cannot record {} for {package}: entry is locked by a live holder ({})",
                            event.to, lock.locked_by
                        )));
                    }
                }
            }
        }
        // The arms below run their eligibility through the shared
        // transition and reconcile paths, whose checks run before
        // their own dry-run gates — but this gate returns before
        // the arms run, so a dry-run event would skip them. Run
        // the arm's checks here too, so a dry-run event reports
        // the same refusals as the live path; the gate below
        // still guards every write.
        match at {
            Some(_)
                if matches!(
                    event.to.as_str(),
                    "blocked" | "ready-to-file" | "waiting-user"
                ) =>
            {
                self.stale_takeover_eligible(package, instance, &agent, now_unix())?;
            }
            Some(_) if BOARD_WORKING_PHASES.contains(&event.to.as_str()) => {
                self.working_transition_eligible(package, instance, &agent, now_unix())?;
            }
            None => {
                // A queued event for an unknown item creates it:
                // the live path refuses when the work item is
                // already in flight or parked escalated on the
                // same update (see `add`), so the dry run refuses
                // the same way instead of reporting a would-do.
                if self.in_flight_for(package, instance) {
                    return Err(QueueError(format!(
                        "cannot create {package}: the same work item is already in flight"
                    )));
                }
                if let Some(existing) = self
                    .entries
                    .iter()
                    .find(|e| e.matches_work_item(package, instance))
                {
                    // No Hotfix exception, unlike `add`: event
                    // creation is always Routine, so a Hotfix
                    // refresh can never arrive here.
                    let upstream = event.upstream_version.as_deref().unwrap_or_default();
                    if existing.status == "escalated"
                        && compare_evr(&existing.upstream_version, upstream) == Ordering::Equal
                    {
                        return Err(QueueError(format!(
                            "cannot create {package}: the same work item is already in flight"
                        )));
                    }
                }
            }
            _ => {}
        }
        if !dry_run.allow(&format!("record event for {package}: {}", event.event)) {
            return Ok(line);
        }
        match at {
            None => {
                let (Some(factory_version), Some(upstream_version)) =
                    (&event.factory_version, &event.upstream_version)
                else {
                    return Err(QueueError(format!(
                        "cannot create {package}: a queued event for an unknown item needs --factory-version and --upstream-version"
                    )));
                };
                // Create through the normal insertion checks,
                // not a direct push: the work-item dedup refreshes
                // an existing entry in place instead of duplicating
                // it, and an in-flight work item refuses the
                // creation instead of queueing beside it.
                let mut entry = QueueEntry::new(
                    package,
                    factory_version,
                    upstream_version,
                    "event",
                    &Target::Factory,
                    UpdateKind::Routine,
                );
                entry.instance = instance.to_string();
                let created = self
                    .add(entry, DedupChecks::none(), dry_run)
                    .map_err(|e| QueueError(format!("{e}")))?;
                let Some(created) = created else {
                    return Err(QueueError(format!(
                        "cannot create {package}: the same work item is already in flight"
                    )));
                };
                let at = self
                    .entries
                    .iter()
                    .position(|e| e.matches_identity(package, &created.instance))
                    .ok_or_else(|| Self::no_entry_error(package, &created.instance))?;
                let journal = QueueEvent::now(
                    package,
                    &created.instance,
                    &from,
                    &event.to,
                    &event.event,
                    &agent,
                );
                self.push_event(at, journal);
            }
            Some(at) => {
                if event.to == "waiting-user" {
                    // The ask opens a decision: escalate through
                    // the shared path, so the notification
                    // carries the ask and its options and the
                    // journal records the escalation (the
                    // escalate hook appends it, so this arm
                    // appends nothing itself). The escalation
                    // clears the lock, a pending filing and the
                    // action intent, so a stale lock is
                    // reconciled first: a finished handover or
                    // an unreconciled intent refuses the event
                    // instead of being discarded, like the
                    // working transition.
                    self.reconcile_stale_lock_for(package, instance, &agent, now_unix(), dry_run)?;
                    let ask = event.ask.clone().ok_or_else(|| {
                        QueueError("--ask is required with --to waiting-user".to_string())
                    })?;
                    let step = self.entries[at]
                        .lock
                        .as_ref()
                        .and_then(|lock| lock.step.clone())
                        .unwrap_or_else(|| "event".to_string());
                    let reason = event.blocker.clone().unwrap_or_else(|| ask.clone());
                    let handoff = HandoffRecord::new(
                        HandoffKind::Human,
                        &step,
                        HandoffProgress::default(),
                        Vec::new(),
                        &ask,
                        "",
                        self.entries[at].attempts,
                        &agent,
                        None,
                    )
                    .with_options(event.options.clone());
                    self.escalate_with_handoff_for(
                        package,
                        instance,
                        &reason,
                        Some(handoff),
                        dry_run,
                    )?;
                    return Ok(line);
                }
                if event.to == "ready-to-file" {
                    self.reconcile_stale_lock_for(package, instance, &agent, now_unix(), dry_run)?;
                    self.set_status_for(package, instance, "pending", dry_run)?;
                } else if BOARD_WORKING_PHASES.contains(&event.to.as_str()) {
                    // The shared transition: a pending filing
                    // refuses the event, and a stale lock is
                    // reconciled before the lock is taken; the
                    // working phase rides the lock step.
                    self.transition_to_working_for(
                        package,
                        instance,
                        &agent,
                        Some(event.to.as_str()),
                        now_unix(),
                        dry_run,
                    )?;
                } else {
                    // "blocked": the remaining board phase.
                    self.reconcile_stale_lock_for(package, instance, &agent, now_unix(), dry_run)?;
                    self.set_status_for(package, instance, "blocked", dry_run)?;
                }
                let mut journal =
                    QueueEvent::now(package, instance, &from, &event.to, &event.event, &agent);
                journal.blocker = event.blocker.clone();
                journal.ask = event.ask.clone();
                journal.options = event.options.clone();
                self.push_event(at, journal);
            }
        }
        Ok(line)
    }

    /// Take the assignment lock on an entry for an external
    /// worker (#632): the `freshcrab claim` backend, the missing
    /// wire for the STALL half of the skill's heartbeat check.
    /// The entry must exist and be pending or in_progress; a lock
    /// held by a live holder is refused; a stale lock is taken
    /// over (the reclaim semantics, not a silent steal — a
    /// reclaimed lock's holder is dead by `reclaimable`); a lock
    /// held by the same worker heartbeats. A fresh take bumps
    /// `attempts`, like the dispatcher's take. The journal
    /// records the claim; after it, `heartbeat` works for the
    /// external worker, so lock progress feeds stale reclaim and
    /// content-silence escalation.
    pub fn claim_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        worker: &str,
        run: Option<&str>,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        Self::validate_event_text_nonblank(worker, "worker")?;
        if let Some(run) = run {
            Self::validate_event_text(run, "run")?;
        }
        // An omitted instance resolves like the heartbeat's:
        // the sole entry for the package pins it, several refuse
        // as ambiguous, none errors on the lookup below.
        let resolved = self.resolve_instance(package, instance, "claim")?;
        let instance = resolved.as_deref().unwrap_or(instance);
        let at = self
            .entries
            .iter()
            .position(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if self.entries[at].status != "pending" && self.entries[at].status != "in_progress" {
            return Err(QueueError(format!(
                "cannot claim {package}: entry is {}",
                self.entries[at].status
            )));
        }
        let now = now_unix();
        // The journal's `from` is the phase before the claim:
        // board_phase returns a static phase, so capturing it
        // here holds no borrow over the mutation below.
        let from = Self::board_phase(&self.entries[at]);
        // The shared transition: a pending filing refuses the
        // claim, and a stale lock is reconciled (never silently
        // dropped) before the lock is taken. The transition's
        // eligibility runs in dry-run too, so the gate below
        // guards only the journal, never the refusals.
        self.transition_to_working_for(package, instance, worker, None, now, dry_run)?;
        if !dry_run.allow(&format!("claim {package} for {worker}")) {
            return Ok(());
        }
        let entry = &mut self.entries[at];
        // `to` is the board phase after the claim (the lock step,
        // or updating), never the store status.
        let to = Self::board_phase(entry);
        let mut journal = QueueEvent::now(package, instance, from, to, "claimed", worker);
        journal.next = run.map(str::to_string);
        self.push_event(at, journal);
        Ok(())
    }

    /// Report content on the locked entry for `package`: record the
    /// step reached and the artifact refs produced, refreshing both
    /// the progress timestamp and the content timestamp, so a
    /// long-running worker is never reclaimed while it reports and
    /// a re-spawned worker re-verifies the refs instead of redoing
    /// them. A report that carries no new content refreshes the
    /// progress timestamp only. Errors when the entry has no lock
    /// (nothing to report content on) or no such entry.
    pub fn heartbeat_entry(
        &mut self,
        package: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.heartbeat_entry_for(package, "", step, progress, now, dry_run)
    }

    /// Report content on the locked entry for the (package,
    /// instance) pair: the entry identity is (package, instance),
    /// so two entries for the same package on different instances
    /// are different work items (see `QueueEntry::matches_identity`)
    /// and a package-only lookup would report to the first match —
    /// a guess. Callers that know the instance report here.
    pub fn heartbeat_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        step: Option<String>,
        progress: HandoffProgress,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("heartbeat {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        match &mut entry.lock {
            Some(lock) => lock.report_content(step, progress, now),
            None => {
                return Err(QueueError(format!(
                    "cannot heartbeat {package}: entry is not locked"
                )));
            }
        }
        entry.updated_at = now_iso();
        self.report_progress();
        Ok(())
    }

    /// Release the assignment lock on the entry for `package`.
    /// Idempotent: an unlocked entry stays unlocked. Errors when
    /// there is no such entry.
    pub fn unlock_entry(&mut self, package: &str, dry_run: &DryRun) -> Result<(), QueueError> {
        self.unlock_entry_for(package, "", dry_run)
    }

    /// Release the assignment lock on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`). A pending action intent
    /// survives the unlock: it is the durable guard against
    /// re-committing a possibly-landed write, cleared only by a
    /// reconciled action or an escalation.
    pub fn unlock_entry_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("unlock {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.lock = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Undo the attempt counted by a fresh lock take when the
    /// caller reached no filing: a re-check failure after the
    /// submitter took the lock spends an attempt though nothing
    /// was attempted, and the schedule would prioritise the entry
    /// as if it had been. Saturating, and only for a take this
    /// call made (a heartbeat re-acquire takes no attempt, so
    /// callers only restore one they know they took). In dry-run,
    /// logs the would-do and changes nothing.
    pub fn unspend_attempt_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("unspend attempt for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.attempts = entry.attempts.saturating_sub(1);
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record the mutating action the lock holder is about to take
    /// (e.g. `file SR 1401757 for foo`): the durable action intent
    /// reclaim checks before auto-retrying (see `reclaim_stale`).
    /// The intent lives on the entry, not the lock, and first wins:
    /// an entry that already carries an intent keeps it — a second
    /// intent means a previous run may already have acted, so
    /// overwriting it would lose the only record of a
    /// possibly-landed write. Callers check the intent first and
    /// escalate instead of re-acting (the review side's rule, see
    /// `ReviewQueue::record_action_intent`). Errors when the entry
    /// has no lock (only the holder records an intent) or no such
    /// entry, or when an intent is already recorded.
    pub fn record_action_intent(
        &mut self,
        package: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.record_action_intent_for(package, "", intent, dry_run)
    }

    /// Record the mutating action on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so an intent lands on the
    /// entry that will take the action, never another instance's
    /// entry for the same package — a package-only lookup would
    /// attach to the first match, a guess.
    pub fn record_action_intent_for(
        &mut self,
        package: &str,
        instance: &str,
        intent: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("record action intent for {package}: {intent}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        if entry.lock.is_none() {
            return Err(QueueError(format!(
                "cannot record action intent for {package}: entry is not locked"
            )));
        }
        if let Some(existing) = &entry.action_intent {
            return Err(QueueError(format!(
                "cannot record action intent for {package}: already recorded: {existing}"
            )));
        }
        entry.action_intent = Some(intent.to_string());
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Clear the action intent on the entry for the (package,
    /// instance) pair, in memory only: the caller recorded an
    /// intent for an action that never happened (a failed persist,
    /// a refused filing) and must not let a later save persist it
    /// — a stale intent would park the entry for escalation
    /// instead of letting the next run retry it. Silent when
    /// there is no such entry: clearing is a repair step, never a
    /// store operation. No lock needed: the intent lives on the
    /// entry, not the lock.
    pub fn clear_action_intent_for(&mut self, package: &str, instance: &str) {
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
        {
            entry.action_intent = None;
        }
    }

    /// Reclaim locks that are old and stale (see
    /// `ItemLock::reclaimable`): an item with no mutating intent
    /// goes back to `pending` for the next dispatch; an item whose
    /// lock carries an action intent is escalated for manual
    /// handling instead — it is never auto-retried, because the
    /// action may already have happened on the server and only
    /// reconciliation can tell. Only `in_progress` and `pending`
    /// entries are considered: a lock may be taken while the entry
    /// is still `pending` (the worker transitions it to
    /// `in_progress` after locking), so a worker that dies
    /// between the lock and the transition strands a reclaimable
    /// lock on a `pending` entry. Reclaim is scoped by (package,
    /// instance): each reclaimable lock acts on its own entry via
    /// `escalate_for` / `set_status_for`, so a stale lock on one
    /// instance never touches another instance's entry for the
    /// same package. Each reclaim goes through the
    /// dry-run guard. Returns what happened (in dry-run the report
    /// is all zeros: nothing was requeued or parked, only planned).
    /// A live, unclaimed request is preserved, never reclaimed: a
    /// spawn whose handover file is still `requested` and whose
    /// watcher touched its liveness marker within the claim window
    /// is a full watcher queuing internally, not a dead one — the
    /// watcher is about to claim the request, so revoking it would
    /// destroy work the live watcher owns (see
    /// `handover_is_live_unclaimed_request`). Only the live,
    /// unclaimed request is preserved; a claimed, completed, or
    /// failed handover, or a stale or absent marker, reclaims as
    /// before.
    /// The reclaimable entries: `in_progress` or `pending` with a
    /// lock reclaimable at `now`. The one reclaimable-entry filter:
    /// `reclaim_stale` and `reclaimable_spawns` both read it, so the
    /// kill pass can never kill containers the reclaim does not
    /// reclaim, or miss ones it does. A lock may be taken while the
    /// entry is still `pending` (the worker transitions it to
    /// `in_progress` after locking), so a worker that dies between
    /// the lock and the transition strands a reclaimable lock on a
    /// `pending` entry. (`escalate_content_silence` shares only the
    /// status half, with a different lock predicate, so it is not
    /// part of this filter.)
    pub fn reclaimable_entries(&self, now: u64) -> impl Iterator<Item = &QueueEntry> {
        self.entries.iter().filter(move |e| {
            (e.status == "in_progress" || e.status == "pending")
                && e.lock.as_ref().is_some_and(|lock| lock.reclaimable(now))
        })
    }

    pub fn reclaim_stale(
        &mut self,
        now: u64,
        dry_run: &DryRun,
        claim_window: &dyn Fn(AgentBackend) -> u64,
    ) -> Result<ReclaimReport, QueueError> {
        let reclaimable: Vec<(String, String, Option<String>, Option<AgentBackend>)> = self
            .reclaimable_entries(now)
            // A finished Muse run stays parked for collect: the watcher
            // attested its completion for this run, so the
            // next cycle collects it instead of reclaiming the
            // spawn and the handover away from under it. An
            // unattested completion sidecar is not a finish:
            // the run is reclaimed like any other stale run.
            .filter(|e| !e.muse_spawn_finished())
            .map(|e| {
                (
                    e.package.clone(),
                    e.instance.clone(),
                    e.action_intent.clone(),
                    e.spawn_record.as_ref().map(|spawn| spawn.backend),
                )
            })
            .collect();
        let mut report = ReclaimReport::default();
        for (package, instance, intent, backend) in reclaimable {
            // A live watcher queues internally when full: an
            // unclaimed handover with a fresh liveness marker is
            // a full watcher, not a dead one — revoking it would
            // destroy a request the watcher is about to claim.
            // Only the live, unclaimed request is preserved; a
            // claimed, completed, or failed handover, or a stale
            // or absent marker, reclaims as before.
            if let Some(backend) = backend {
                if self.handover_is_live_unclaimed_request(
                    &package,
                    &instance,
                    backend,
                    now,
                    claim_window(backend),
                ) {
                    // Live only: in dry-run nothing would have
                    // been reclaimed anyway, so there is no
                    // preservation to report.
                    if dry_run.live() {
                        eprintln!(
                            "reclaim: {package}: handover still requested with a fresh watcher liveness signal; preserving the live request"
                        );
                    }
                    continue;
                }
            }
            let reason = match &intent {
                Some(intent) => format!("reclaimed with unreconciled action intent: {intent}"),
                None => "reclaimed stale lock".to_string(),
            };
            // Resolve the revoke before clearing the spawn: the
            // entry passed the finished-run filter, but the run
            // can finish between the filter and here — and then
            // the spawn record is the next collect's only pointer
            // to the finished run. A file already completed keeps
            // its spawn, and one the revoke cannot read
            // transiently is left untouched for the next cycle,
            // which collects the finished run or retries the
            // revoke; a permanently unreadable file escalates for
            // triage instead (see the arm below).
            // A reclaimed Muse spawn leaves its handover file
            // behind: the watcher closes the worker on a revoked
            // file, so the revoke writes `revoked` into it
            // instead of deleting it — deleting would leave the
            // worker mutating with no signal until its next
            // heartbeat. A file still `requested` was never
            // claimed, so no worker exists to close: the revoke
            // removes it, like the orphan cleanup before it
            // (issue #496). Best-effort — a missing file is
            // already gone. In dry-run nothing is revoked and the
            // report carries none.
            if dry_run.live() {
                if let Some(path) = self.spawn_handover_path_for(&package, &instance) {
                    let run_id = self
                        .spawn_run_id_for(&package, &instance)
                        .unwrap_or_default();
                    match crate::handover::revoke_handover_file(
                        std::path::Path::new(&path),
                        &run_id,
                        &reason,
                    ) {
                        Ok(crate::handover::RevokeOutcome::Completed) => {
                            eprintln!(
                                "reclaim: handover file {path} already completed, left parked"
                            );
                            continue;
                        }
                        Ok(crate::handover::RevokeOutcome::Failed) => {
                            eprintln!(
                                "reclaim: handover file {path} already failed, left parked for collect"
                            );
                            continue;
                        }
                        Ok(crate::handover::RevokeOutcome::RevokedWithCompletion) => {
                            // A revoked run with a completion sidecar:
                            // the worker finished but the watcher has
                            // not attested the pair yet, so the revoke
                            // stands but the collect path must survive
                            // — the entry stays parked with its spawn
                            // record, and the next cycle either
                            // collects it once the watcher marks it
                            // `completed` or reclaims it if the
                            // sidecar proves stale. Clearing the spawn
                            // here would leave only the cache deletion:
                            // the finished work would never reach
                            // triage. The park is bounded, not
                            // forever: past the attestation window
                            // the completion will never attest — a
                            // completion with no verdict, a sidecar
                            // the watcher never saw — so the run
                            // escalates for triage instead, with
                            // its handover file and workdir kept
                            // for the human. A sidecar that vanished
                            // between the revoke and the age check
                            // is no sidecar at all: the run falls
                            // through to the revoked handling below,
                            // which keeps the collect path open for
                            // the window instead of clearing it.
                            match crate::handover::unattested_completion_age_secs(
                                std::path::Path::new(&path),
                                &run_id,
                                now,
                            ) {
                                Some(age) => {
                                    // The wait is capped by the
                                    // persisted first revocation
                                    // time, not the sidecar's mtime
                                    // alone: a sidecar whose mtime
                                    // is refreshed (or dated in the
                                    // future) must not extend the
                                    // window past the deadline — see
                                    // `revoked_sidecar_wait_elapsed_secs`.
                                    let elapsed = self.revoked_sidecar_wait_elapsed_secs(
                                        &package, &instance, age, now, dry_run,
                                    )?;
                                    if elapsed > crate::handover::ATTESTATION_WINDOW_SECS {
                                        let escalate_reason = format!(
                                            "handover file {path} revoked with an unattested completion sidecar {age}s old; the attestation wait has run {elapsed}s and the watcher never attested the pair, escalating for triage"
                                        );
                                        eprintln!("reclaim: {escalate_reason}");
                                        self.escalate_for(
                                            &package,
                                            &instance,
                                            &escalate_reason,
                                            dry_run,
                                        )?;
                                        if let Some(cleared) =
                                            self.clear_spawn_for(&package, &instance, dry_run)?
                                        {
                                            report
                                                .cleared_handover_paths
                                                .push((cleared, escalate_reason));
                                        }
                                        report.parked += 1;
                                        continue;
                                    }
                                    eprintln!(
                                        "reclaim: handover file {path} revoked with an unattested completion, left parked for collect"
                                    );
                                    continue;
                                }
                                None => {
                                    if self.park_revoked_for_attestation(
                                        &package, &instance, now, dry_run,
                                    )? {
                                        eprintln!(
                                            "reclaim: handover file {path} revoked and its completion sidecar vanished, left parked for the attestation window"
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                        Ok(crate::handover::RevokeOutcome::RevokedWithUnusableCompletion) => {
                            // Something unusable sits at the
                            // completion path — a directory, a
                            // symlink, a FIFO — so no completion
                            // can ever attest from it: waiting the
                            // window out would only strand the
                            // entry. Escalate at once for triage,
                            // with the handover file and workdir
                            // kept for the human.
                            let escalate_reason = format!(
                                "handover file {path} revoked with an unusable completion sidecar (not a regular file); escalating for triage"
                            );
                            eprintln!("reclaim: {escalate_reason}");
                            self.escalate_for(&package, &instance, &escalate_reason, dry_run)?;
                            if let Some(cleared) =
                                self.clear_spawn_for(&package, &instance, dry_run)?
                            {
                                report
                                    .cleared_handover_paths
                                    .push((cleared, escalate_reason));
                            }
                            report.parked += 1;
                            continue;
                        }
                        Ok(crate::handover::RevokeOutcome::Revoked) => {
                            // No sidecar at the revoke probe — but
                            // a completion landing just after the
                            // probe must still reach collect, so
                            // the spawn survives for the bounded
                            // attestation window instead of being
                            // cleared in the same cycle as the
                            // revoke. Past the window the run never
                            // finished, and the entry falls through
                            // to the intent arms below, which clear
                            // the spawn and requeue or escalate it.
                            if self
                                .park_revoked_for_attestation(&package, &instance, now, dry_run)?
                            {
                                eprintln!(
                                    "reclaim: handover file {path} revoked with no completion sidecar, left parked for the attestation window"
                                );
                                continue;
                            }
                        }
                        Ok(_) => {}
                        Err(e) if e.is_permanent() => {
                            // Permanent corruption: the file will fail
                            // the same way every cycle, so parking it
                            // for triage instead of pinning the entry
                            // in_progress with its stale lock forever.
                            // The unreadable file stays for the human;
                            // the escalated entry keeps no live spawn.
                            let escalate_reason = format!(
                                "handover file {path} permanently unreadable: {}",
                                e.message()
                            );
                            eprintln!("reclaim: {escalate_reason}; escalating for triage");
                            self.escalate_for(&package, &instance, &escalate_reason, dry_run)?;
                            if let Some(path) =
                                self.clear_spawn_for(&package, &instance, dry_run)?
                            {
                                report.cleared_handover_paths.push((path, escalate_reason));
                            }
                            report.parked += 1;
                            continue;
                        }
                        Err(e) => {
                            eprintln!(
                                "reclaim: cannot revoke handover file {path}: {}",
                                e.message()
                            );
                            continue;
                        }
                    }
                }
            }
            match intent {
                Some(_) => {
                    self.escalate_for(&package, &instance, &reason, dry_run)?;
                    // The escalated entry keeps no live spawn: the
                    // stale lock is gone, so a lingering spawn
                    // record would refuse the next spawn when the
                    // entry is re-queued.
                    if let Some(path) = self.clear_spawn_for(&package, &instance, dry_run)? {
                        report.cleared_handover_paths.push((path, reason));
                    }
                    if dry_run.live() {
                        report.parked += 1;
                    }
                }
                None => {
                    self.set_status_for(&package, &instance, "pending", dry_run)?;
                    // The requeued entry keeps no live spawn, for
                    // the same reason as the escalated arm above.
                    if let Some(path) = self.clear_spawn_for(&package, &instance, dry_run)? {
                        report.cleared_handover_paths.push((path, reason));
                    }
                    if dry_run.live() {
                        report.requeued += 1;
                    }
                }
            }
        }
        // Sweep the deferred worktree cleanups: a spawn whose
        // cache deletion could not finish when it was cleared
        // waits here for the sweep to retry it — see
        // `sweep_pending_target_cleanups`. The sweep runs every
        // reclaim cycle whether or not anything was reclaimable
        // this cycle, so a deferred cleanup is never stranded
        // behind an idle queue.
        self.sweep_pending_target_cleanups(dry_run);
        Ok(report)
    }

    /// Whether a reclaimable entry's handover is a live, unclaimed
    /// request the reclaim must preserve: the spawn's handover file
    /// is still `requested` and the watcher for the spawn's backend
    /// touched its liveness marker within the claim window. A live
    /// watcher queues internally when full, so an unclaimed handover
    /// is a full watcher, not a dead one — revoking it would destroy
    /// a request the watcher is about to claim. Anything else
    /// reclaims as before: a claimed, completed, or failed handover
    /// is not an unclaimed request (the revoke still writes
    /// `revoked` into a claimed file so the worker closes, and a
    /// finished file stays parked for collect), and a stale or
    /// absent marker means the watcher is dead or never adopted the
    /// signal, so the age rule applies. A handover the reclaim
    /// cannot read, or a data dir it cannot resolve, is not
    /// evidence of a live watcher — the age rule applies, loudly
    /// as before, instead of preserving on a guess.
    /// Collect shares this predicate: collect runs before reclaim
    /// in the live cycle, so a live request must park in collect
    /// too, or the crash would destroy what reclaim preserves.
    pub(crate) fn handover_is_live_unclaimed_request(
        &self,
        package: &str,
        instance: &str,
        backend: AgentBackend,
        now: u64,
        claim_window_secs: u64,
    ) -> bool {
        let Some(path) = self.spawn_handover_path_for(package, instance) else {
            return false;
        };
        let handover = match crate::handover::HandoverFile::read_from(std::path::Path::new(&path)) {
            Ok(handover) => handover,
            Err(_) => return false,
        };
        if handover.state != crate::handover::HANDOVER_STATE_REQUESTED {
            return false;
        }
        let dir = match self.data_dir() {
            Ok(dir) => dir,
            Err(e) => {
                eprintln!(
                    "handover: {package}: cannot resolve queue data dir ({e}); falling back to the handover-age rule"
                );
                return false;
            }
        };
        crate::handover::watcher_liveness_fresh(
            &dir.join("handover"),
            backend,
            now,
            claim_window_secs,
        )
    }

    /// Snapshot the reclaimable entries carrying a live-executor
    /// spawn record: the reclaim kill pass
    /// in `reclaim_for_cycle` kills their containers before the
    /// reclaim clears the records. The shared `reclaimable_entries`
    /// filter plus a spawn record. Pure: no mutation, so the caller
    /// can inspect and kill first and reclaim after.
    pub fn reclaimable_spawns(&self, now: u64) -> Vec<(String, String, SpawnRecord)> {
        self.reclaimable_entries(now)
            .filter(|e| e.spawn_record.is_some())
            .map(|e| {
                (
                    e.package.clone(),
                    e.instance.clone(),
                    e.spawn_record.clone().expect("filtered on spawn_record"),
                )
            })
            .collect()
    }

    /// Escalate locks whose content has not advanced for the
    /// reclaim window while heartbeats continue: a worker alive
    /// and not advancing — a hung build, a step that never
    /// reports, an executor heartbeating on a timer — escalates
    /// for human judgment with the frozen step and refs in the
    /// reason, and never auto-reclaims (auto-reclaim would break
    /// the long-build rule). A lock waiting on the build step is
    /// never content-silent (see `ItemLock::content_silent_updater`), so
    /// a healthy build longer than the window never escalates.
    /// Runs alongside `reclaim_stale` in the pipeline reclaim
    /// pass (`reclaim_for_cycle` in `pipeline.rs`), before the
    /// `in_progress` reset: the reset drops locks, so escalating
    /// after it would see nothing. Only `in_progress`
    /// and `pending` entries carry locks; a stale lock is not
    /// content-silent (reclaim owns it). Returns the escalated
    /// count; in dry-run nothing moves and the count is zero.
    pub fn escalate_content_silence(
        &mut self,
        now: u64,
        dry_run: &DryRun,
    ) -> Result<usize, QueueError> {
        let silent: Vec<(String, String, String)> = self
            .entries
            .iter()
            .filter(|e| e.status == "in_progress" || e.status == "pending")
            // A finished Muse run is not content-silent (Low 2):
            // its worker is done — the watcher attested the
            // completion for this run — so frozen content is the
            // verdict pending, not a hung worker — collect owns
            // it, and escalating would park it out of collect's
            // reach until human triage. An unattested sidecar
            // is not a finish, so such a run still escalates.
            .filter(|e| !e.muse_spawn_finished())
            .filter_map(|e| {
                e.lock
                    .as_ref()
                    .filter(|lock| lock.content_silent_updater(now))
                    .map(|lock| {
                        (
                            e.package.clone(),
                            e.instance.clone(),
                            lock.content_silence_reason(e.action_intent.as_deref()),
                        )
                    })
            })
            .collect();
        let mut escalated = 0;
        for (package, instance, reason) in silent {
            self.escalate_for(&package, &instance, &reason, dry_run)?;
            if dry_run.live() {
                escalated += 1;
            }
        }
        Ok(escalated)
    }

    /// Apply one per-source state update (see
    /// `crate::discovery::SourceStateUpdate`): record what the
    /// source last reported for the package. Errors when there is
    /// no entry for the package. In dry-run, logs the would-do and
    /// changes nothing.
    pub fn set_source_state(
        &mut self,
        package: &str,
        source: &str,
        state: SourceState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.set_source_state_for(package, "", source, state, dry_run)
    }

    /// Record a per-source state on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`), so a sweep records states
    /// on the Routine entry it covers, never a Hotfix entry for
    /// the same package.
    pub fn set_source_state_for(
        &mut self,
        package: &str,
        instance: &str,
        source: &str,
        state: SourceState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!(
            "record source {source} state {state:?} for {package}"
        )) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.source_states.insert(source.to_string(), state);
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record a reviewer-discovery run, replacing the
    /// previous record wholesale. In dry-run the record is not
    /// persisted.
    pub fn record_reviewer_discovery(&mut self, record: ReviewerDiscoveryRecord, dry_run: &DryRun) {
        if !dry_run.allow("record reviewer discovery") {
            return;
        }
        self.reviewer_discovery = Some(record);
    }

    /// The latest reviewer-discovery run, if one has recorded.
    pub fn reviewer_discovery(&self) -> Option<&ReviewerDiscoveryRecord> {
        self.reviewer_discovery.as_ref()
    }

    /// The durable unknown-items list, if any have recorded.
    pub fn unknown_items(&self) -> &[UnknownItemRecord] {
        &self.unknown_items
    }

    /// Merge one discovery run's unknowns for one instance into
    /// the durable list, prune what the run reclassified, and
    /// retire what a complete poll proves closed. Only stably
    /// unclassifiable unknowns merge (`UnknownItem::is_stable`):
    /// a new stable key is added with `first_seen`/`last_seen`
    /// at `now`, a known stable key refreshes `last_seen`, reason
    /// and target. A transient unknown is never listed and never
    /// refreshes a listed entry: a transient re-read proves
    /// nothing about the item — its stable reason, if it had
    /// one, stands until a fresh read reclassifies it — and an
    /// item that stays unreadable for a transient reason must
    /// keep failing the gate until it is reclassified, never go
    /// exempt by listing.
    /// A listed key the run reclassified on its fresh read
    /// (`seen`, the kept rows' handles — a detail read, or the
    /// list read alone on the GitHub/GitLab legs) but did not
    /// find unknown again for any reason leaves the list — it
    /// was reclassified (bucketed, or dropped as out-of-scope).
    /// A listed key unknown again this run, stably or
    /// transiently, stays: only a reclassification prunes.
    /// Retirement: a listed key the poll no longer lists leaves
    /// only when the poll was complete (`poll_complete` — every
    /// leg of the instance Known, none truncated or failed). The
    /// polls list open items only, so a complete poll's absence
    /// proves the item closed; a partial poll omits items it
    /// never saw, so its absences retire nothing — a listed key
    /// absent from a partial poll stays. An instance the run did
    /// not scan at all is never merged, so its keys stay too.
    /// Retirement is scoped the same way: a complete poll
    /// retires only keys carrying this instance's alias —
    /// another instance's listed key stays, even when this
    /// poll is complete, because only that instance's own
    /// poll can prove its items closed.
    /// In dry-run the list is not recorded. Returns (added,
    /// removed), counting pruned and retired keys together as
    /// removed.
    pub fn merge_unknown_items(
        &mut self,
        alias: &str,
        fresh: &[UnknownItem],
        seen: &BTreeSet<String>,
        poll_complete: bool,
        now: &str,
        dry_run: &DryRun,
    ) -> (usize, usize) {
        if !dry_run.allow("record unknown items") {
            return (0, 0);
        }
        // Every fresh unknown counts against pruning — a listed
        // key unknown again this run was not reclassified — but
        // only stable ones merge into the list.
        let fresh_keys: BTreeSet<String> = fresh
            .iter()
            .map(|item| UnknownItemRecord::key_for(alias, &item.handle))
            .collect();
        let mut added = 0usize;
        for item in fresh.iter().filter(|item| item.is_stable()) {
            let key = UnknownItemRecord::key_for(alias, &item.handle);
            // The refresh matches on owner and key together.
            // The key alone identifies one (alias, handle)
            // pair (`key_for` escapes `:` in the alias), so
            // two instances' items never share a key — but a
            // record written before the alias was stored
            // carries no owner, and its key was built before
            // the escaping, so it may spell another
            // instance's pair. The owner check stays: only a
            // record owned by this instance, or one with no
            // owner yet, refreshes here — and the refresh pins
            // an ownerless record to this instance.
            match self.unknown_items.iter_mut().find(|stored| {
                stored.key == key && (stored.alias == alias || stored.alias.is_empty())
            }) {
                Some(stored) => {
                    if stored.alias.is_empty() {
                        stored.alias = alias.to_string();
                    }
                    stored.last_seen = now.to_string();
                    stored.reason = item.reason.clone();
                    stored.target = item.target.clone();
                }
                None => {
                    self.unknown_items.push(UnknownItemRecord {
                        key,
                        alias: alias.to_string(),
                        target: item.target.clone(),
                        reason: item.reason.clone(),
                        first_seen: now.to_string(),
                        last_seen: now.to_string(),
                    });
                    added += 1;
                }
            }
        }
        let seen_keys: BTreeSet<String> = seen
            .iter()
            .map(|handle| UnknownItemRecord::key_for(alias, handle))
            .collect();
        let before = self.unknown_items.len();
        self.unknown_items.retain(|stored| {
            // Another instance's record: this poll is not its
            // poll — it may never have run, or may have failed —
            // so its keys stay whatever this poll proves.
            // Ownership is the stored alias, compared exactly:
            // the `{alias}:{handle}` key string collides when
            // aliases contain `:` — `a:b:obs:1` passes a
            // `starts_with("a:")` check, so a complete empty
            // poll for `a` would retire `a:b`'s records. The
            // fresh/seen key checks below only run for records
            // this ownership check already accepted, so they
            // are alias-scoped too. A record with no stored
            // alias (written before the alias was stored)
            // belongs to no poll here: it stays, and gains its
            // owner when a refresh spells its legacy key (see
            // `key_for`).
            if stored.alias.is_empty() || stored.alias != alias {
                return true;
            }
            // Unknown again this run: still open, still listed.
            if fresh_keys.contains(&stored.key) {
                return true;
            }
            // Reclassified on a fresh read: bucketed, or dropped
            // as out-of-scope.
            if seen_keys.contains(&stored.key) {
                return false;
            }
            // Absent from the poll: only a complete poll proves
            // closure. A partial poll retires nothing.
            !poll_complete
        });
        (added, before - self.unknown_items.len())
    }

    /// Record a submission baseline, replacing the
    /// previous baseline wholesale. In dry-run the baseline is not
    /// persisted.
    pub fn set_submission_baseline(&mut self, baseline: SubmissionBaseline, dry_run: &DryRun) {
        if !dry_run.allow("record submission baseline") {
            return;
        }
        self.submission_baseline = Some(baseline);
    }

    /// The latest submission baseline, if one has been established.
    pub fn submission_baseline(&self) -> Option<&SubmissionBaseline> {
        self.submission_baseline.as_ref()
    }

    /// Record a dispatcher decision: one ledger entry
    /// per dispatched package, with the landed SR id when the
    /// decision filed one. The ledger is capped at
    /// `DECISION_LEDGER_CAP` entries — the oldest drop first. In
    /// dry-run the record is not persisted.
    pub fn record_decision(&mut self, record: DecisionRecord, dry_run: &DryRun) {
        if !dry_run.allow(&format!(
            "record decision {} for {}",
            record.decision, record.package
        )) {
            return;
        }
        self.decisions.push(record);
        if self.decisions.len() > DECISION_LEDGER_CAP {
            let excess = self.decisions.len() - DECISION_LEDGER_CAP;
            self.decisions.drain(..excess);
        }
    }

    /// The decision ledger, oldest first.
    pub fn decisions(&self) -> &[DecisionRecord] {
        &self.decisions
    }

    /// The last state `source` reported for `package`, or None when
    /// the package has no entry or the source never reported.
    pub fn source_state(&self, package: &str, source: &str) -> Option<SourceState> {
        self.find(package)
            .and_then(|e| e.source_states.get(source).copied())
    }

    /// Record a bounded-wait state for `package`, on
    /// the entry with no instance (see `set_wait_state_for`).
    /// Errors when there is no entry for the package. In dry-run,
    /// logs the would-do and changes nothing.
    pub fn set_wait_state(
        &mut self,
        package: &str,
        state: WaitState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        self.set_wait_state_for(package, "", state, dry_run)
    }

    /// Record a bounded-wait state on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`): a wait recorded for one
    /// instance never lands on another instance's entry for the
    /// same package. Errors when there is no entry for the pair.
    /// In dry-run, logs the would-do and changes nothing.
    /// Re-recording the same verdict keeps the original
    /// `recorded_at`: the window start is the first recheck that
    /// saw this verdict, so the STUCK window in `judge_build` can
    /// elapse across rechecks instead of restarting on every one.
    /// A changed verdict starts a new window from its own
    /// `recorded_at`.
    pub fn set_wait_state_for(
        &mut self,
        package: &str,
        instance: &str,
        state: WaitState,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!(
            "record wait state {:?} for {package}",
            state.verdict
        )) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        let mut state = state;
        if let Some(existing) = &entry.wait {
            if existing.verdict == state.verdict {
                state.recorded_at = existing.recorded_at;
            }
        }
        entry.wait = Some(state);
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Clear the bounded-wait state for `package`: the
    /// build recovered, so the entry waits no longer. Errors when
    /// there is no entry for the package. In dry-run, logs the
    /// would-do and changes nothing.
    pub fn clear_wait_state(&mut self, package: &str, dry_run: &DryRun) -> Result<(), QueueError> {
        self.clear_wait_state_for(package, "", dry_run)
    }

    /// Clear the wait state on the entry for the (package,
    /// instance) pair. Matches strictly (see
    /// `QueueEntry::matches_identity`).
    pub fn clear_wait_state_for(
        &mut self,
        package: &str,
        instance: &str,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!("clear wait state for {package}")) {
            return Ok(());
        }
        let entry = self
            .entries
            .iter_mut()
            .find(|e| e.matches_identity(package, instance))
            .ok_or_else(|| Self::no_entry_error(package, instance))?;
        entry.wait = None;
        entry.updated_at = now_iso();
        Ok(())
    }

    /// Record a pool-stamp verdict (see `PoolStamp`): the daemon
    /// core's proof for one pool tree. Recording again for the same
    /// key replaces the verdicts. In dry-run, logs the would-do and
    /// changes nothing.
    pub fn record_pool_stamp(
        &mut self,
        key: &str,
        build_green: bool,
        review_pass: bool,
        dry_run: &DryRun,
    ) -> Result<(), QueueError> {
        if !dry_run.allow(&format!(
            "record pool stamp {key}: build_green={build_green} review_pass={review_pass}"
        )) {
            return Ok(());
        }
        let now = now_iso();
        match self.pool_stamps.iter_mut().find(|s| s.key == key) {
            Some(stamp) => {
                stamp.build_green = build_green;
                stamp.review_pass = review_pass;
                stamp.recorded_at = now;
            }
            None => self.pool_stamps.push(PoolStamp {
                key: key.to_string(),
                build_green,
                review_pass,
                recorded_at: now,
            }),
        }
        Ok(())
    }

    /// The pool-stamp record for `key`, or None when the core never
    /// recorded one. A missing stamp is unproven, never green.
    pub fn pool_stamp(&self, key: &str) -> Option<&PoolStamp> {
        self.pool_stamps.iter().find(|s| s.key == key)
    }

    /// Record a gate run on the entry for `package` and, when the
    /// run is GREEN, bind the build and review sub-records for the
    /// stamped tree: the build kind is `obs` (the executor's OBS
    /// build of the branch tree was green) and the review is the
    /// executor's adversarial audit, bound by `review_sha256` (the
    /// sha of the audited plan) to the tree's 12-hex prefix. The
    /// RPM sub-record is not set here: the daemon records no local
    /// RPM directory, and the shipped-binary check is the
    /// executor's rpmcrab step, recorded as the run's SpecNotices
    /// outcome, not as a stamp sub-record. In dry-run logs the
    /// would-do and changes nothing. Returns the record: Stamped
    /// when the tree is stamped (the caller reads the tree back
    /// from the entry), Dropped when the run was RED,
    /// LeftUntouched otherwise (not proven, or no entry for the
    /// package).
    pub fn stamp_gate_run(
        &mut self,
        package: &str,
        files: std::collections::BTreeMap<String, String>,
        run: &GateRun,
        review_sha256: &str,
        dry_run: &DryRun,
    ) -> GateRecord {
        if !dry_run.allow(&format!("record gate run for {package}")) {
            return GateRecord::LeftUntouched;
        }
        let Some(entry) = self.entries.iter_mut().find(|e| e.package == package) else {
            return GateRecord::LeftUntouched;
        };
        let record = record_gate_run(entry, files, run);
        if record == GateRecord::Stamped {
            let Some(stamp) = entry.gate_stamp.as_ref() else {
                return GateRecord::LeftUntouched;
            };
            let tree = stamp.tree.clone();
            entry.record_gate_build("obs");
            entry.record_gate_review(&tree[..12], review_sha256);
        }
        record
    }

    /// The last cleanup run time (unix seconds), or None when no
    /// sweep has run since the store was created. The timer trigger
    /// reads it; a restart reads it back instead of re-running a
    /// sweep on the first cycle.
    pub fn cleanup_last_run(&self) -> Option<u64> {
        self.cleanup_last_run_unix
    }

    /// Record the last cleanup run time (unix seconds). The store
    /// persists it on the next save (through the dry-run guard, so
    /// a dry-run records it in memory only).
    pub fn set_cleanup_last_run(&mut self, now: Option<u64>) {
        self.cleanup_last_run_unix = now;
    }

    /// When each hygiene entry first qualified and the reason it
    /// was notified with, keyed `pkg:<project>/<package>` or
    /// `repo:<project>/<repository>`. The enforcement grace period
    /// runs from the first-seen time; the notified reason is the
    /// evidence the grace was granted for — when the evidence
    /// changes, the entry re-qualifies with a fresh notice and
    /// grace period instead of enforcing on the old telling.
    pub fn hygiene_first_seen(&self) -> &BTreeMap<String, HygieneFirstSeen> {
        &self.cleanup_hygiene_first_seen
    }

    /// Record when a hygiene entry first qualified (unix seconds)
    /// and the reason it was notified with. The store persists it
    /// on the next save. Returns the record this replaced, if the
    /// entry was already first-seen (a re-qualification on changed
    /// evidence): the caller keeps it so a failed save can restore
    /// it instead of dropping the entry's history.
    pub fn set_hygiene_first_seen(
        &mut self,
        key: String,
        now: u64,
        reason: String,
    ) -> Option<HygieneFirstSeen> {
        self.cleanup_hygiene_first_seen.insert(
            key,
            HygieneFirstSeen {
                first_seen: now,
                notified_reason: reason,
            },
        )
    }

    /// Forget a hygiene entry's first-qualified time: it stopped
    /// qualifying, or it was enforced and is gone.
    pub fn remove_hygiene_first_seen(&mut self, key: &str) {
        self.cleanup_hygiene_first_seen.remove(key);
    }

    /// Whether this entry's filing spends the daily SR cap: a
    /// Factory submit or an OBS maintenance incident does; a Gitea
    /// pull request does not (the cap counts OBS submit requests
    /// only). Target-derived — the worker builds the filing kind
    /// from this same target, so the kind string and this predicate
    /// cannot drift apart.
    pub fn sr_bound(entry: &QueueEntry) -> bool {
        !entry.target.is_leap()
            || matches!(
                entry.target.maintenance_route(),
                MaintenanceRoute::Obs { .. }
            )
    }

    /// True when no daily-SR-cap slot is left: the filed-plus-
    /// reserved count has reached the cap. `None` (unlimited) never
    /// binds. The one exhausted rule, read by the cap gates, by
    /// `reserve_sr_slot`, and (through the snapshot) by the budget
    /// display, so it changes once. It reads the same counters
    /// `sr_slots_remaining` subtracts, so the two agree by
    /// construction; the remaining count stays the count reader.
    pub fn no_sr_slot_left(&self, cap: Option<u32>) -> bool {
        cap_reached(
            cap.map(|cap| cap as usize),
            self.srs_filed_today() + self.reserved_sr_slots as usize,
        )
    }

    /// Reserved daily-SR-cap slots, for the snapshot: the display
    /// reads the same exhausted rule as the gates, so the snapshot
    /// carries the count the gates see.
    pub(crate) fn reserved_sr_slots(&self) -> usize {
        self.reserved_sr_slots as usize
    }

    /// Reserve one daily-SR-cap slot for this entry's filing: a
    /// non-SR-bound entry takes nothing and always succeeds; an
    /// SR-bound entry reserves when a slot is free. Returns false
    /// when the cap is already spent. An unlimited cap (`None`)
    /// reserves nothing and always succeeds.
    pub fn reserve_sr_slot(&mut self, cap: Option<u32>, entry: &QueueEntry) -> bool {
        if !Self::sr_bound(entry) {
            return true;
        }
        let Some(cap) = cap else {
            return true;
        };
        if self.no_sr_slot_left(Some(cap)) {
            return false;
        }
        self.reserved_sr_slots += 1;
        true
    }

    /// Free one reserved slot (saturating): the submitter returns
    /// the reservation before it decides a filing, so a filing
    /// that already holds a slot never counts against itself — and
    /// a stale or duplicate filing never spends the dispatcher's
    /// cap. A non-SR-bound entry frees nothing: it never reserved.
    /// A release for a filing the dispatcher never reserved (a
    /// stale pending from an earlier run) can free another
    /// entry's slot; the filed count still bounds the cap, so the
    /// gate only ever gets less conservative, never over-cap.
    pub fn release_sr_slot(&mut self, entry: &QueueEntry) {
        if !Self::sr_bound(entry) {
            return;
        }
        self.reserved_sr_slots = self.reserved_sr_slots.saturating_sub(1);
    }

    /// Drop every daily-SR-cap reservation: a dispatch run starts
    /// with none reserved. The daemon reuses one Queue across
    /// cycles, so a reservation that survived its run (a dispatch
    /// error, a deferred filing) must not shrink the next run's
    /// cap until restart — a run's reservations never outlive the
    /// run.
    pub fn reset_sr_reservations(&mut self) {
        self.reserved_sr_slots = 0;
    }

    /// SR slots still free this run: the cap minus what was filed
    /// today and what the dispatcher has reserved for handoffs.
    /// `None` is an unlimited cap: no slots are counted.
    pub fn sr_slots_remaining(&self, cap: Option<u32>) -> Option<u32> {
        cap.map(|cap| {
            cap.saturating_sub((self.srs_filed_today() + self.reserved_sr_slots as usize) as u32)
        })
    }

    /// The daily SR cap remaining after this run: the one
    /// remaining-cap read — the cap minus what was filed today and
    /// what the dispatcher has reserved for handoffs. The
    /// dispatcher and the pipeline fold both read it, so the
    /// displayed remaining cap can never drift from the gate.
    /// `None` is an unlimited cap: the remaining count is `None` too.
    pub fn cap_remaining(&self, cap: Option<u32>) -> Option<u32> {
        self.sr_slots_remaining(cap)
    }

    /// Count distinct OBS submit requests filed on the given UTC day
    /// (the day number from [`day_of_epoch`]). Direct filings count
    /// through the entry's `sr_id` and its `filed_at`; forward
    /// filings count through the durable mark on the review record
    /// (`self_filed_id` and `self_filed_at`) — a forward has
    /// no queue entry to mark, so the record carries the filed id
    /// and time instead of only the bounded decision ledger. A
    /// direct filing leaves both an entry mark and a decision, so
    /// the ids are deduplicated. An entry with an `sr_id` but no
    /// `filed_at` — a filing recorded before `filed_at` existed —
    /// counts through the `filed` decision, never through
    /// `updated_at`: any store write bumps `updated_at`, so reading
    /// the filing date from it re-dates the filing. The decision
    /// leg is bounded by the ledger cap (`DECISION_LEDGER_CAP`,
    /// oldest-first drain): a filing counts through it only while
    /// its `filed` decision is still in the ledger, which needs
    /// fewer than 1,000 decisions recorded after it, on the
    /// queried day or any later day. The record leg has no such
    /// bound: the mark lives on the record until a refresh drops
    /// it with the old version. A `gitea:` pull-request handle is
    /// not an SR and never counts.
    pub fn srs_filed_on_day(&self, day: u64) -> usize {
        let mut ids = std::collections::BTreeSet::new();
        for entry in &self.entries {
            if let Some(id) = &entry.sr_id {
                if let Some(filed_at) = &entry.filed_at {
                    if is_obs_sr_id(id) && filed_on_day(filed_at, day) {
                        ids.insert(id.clone());
                    }
                }
            }
        }
        for record in &self.reviews {
            if let (Some(id), Some(at)) = (&record.self_filed_id, &record.self_filed_at) {
                if is_obs_sr_id(id) && filed_on_day(at, day) {
                    ids.insert(id.clone());
                }
            }
        }
        for decision in &self.decisions {
            if decision.decision == "filed" {
                if let Some(id) = &decision.landed_id {
                    if is_obs_sr_id(id) && filed_on_day(&decision.at, day) {
                        ids.insert(id.clone());
                    }
                }
            }
        }
        ids.len()
    }

    /// Count SRs filed today (current UTC day). The dispatcher uses this
    /// for the daily SR cap.
    pub fn srs_filed_today(&self) -> usize {
        self.srs_filed_on_day(today_day())
    }
}

/// Whether a filed id counts against the daily SR cap: an OBS
/// submit request id. A `gitea:` pull-request handle is not an SR.
/// Shared with the activity view's `srs_filed`, so the display
/// and the cap can never disagree about what an SR is.
pub(crate) fn is_obs_sr_id(id: &str) -> bool {
    !id.starts_with("gitea:")
}

/// One SR-filed leg in [from, to): an OBS SR id whose filed
/// timestamp parses and falls in the window. The activity display
/// reads it for both its legs (entry + record), so the display
/// never restates the leg rule. The cap count (`srs_filed_on_day`)
/// keeps its own `filed_on_day`: an unparsable timestamp counts
/// toward the cap (fail-closed for a rate limit) while the display
/// drops it — that difference is deliberate, not a second spelling
/// of the leg.
pub(crate) fn sr_filed_in_range(id: &str, filed_at: Option<&str>, from: u64, to: u64) -> bool {
    is_obs_sr_id(id)
        && filed_at.is_some_and(|at| at.parse::<u64>().is_ok_and(|ts| ts_in_range(ts, from, to)))
}

/// Whether an epoch-seconds timestamp falls on the given UTC day.
/// An unparsable timestamp counts toward the cap (fail-closed for
/// a rate limit). Only program-written epoch seconds ever occur
/// here, so an unparsable value means a hand-edited or corrupt row
/// — and a row carrying a filed id most plausibly is a filing, so
/// assuming it was filed on the queried day is the safe direction
/// for a limit. A refreshed entry has its sr_id cleared (and its
/// `filed_at` with it), so a stale id cannot be miscounted.
/// True when an epoch-seconds wait still holds: set and either
/// unparsable or in the future. An unreadable timestamp waits
/// (fail-closed): a corrupt value must not read as due, the way
/// `cooldown_active` already treats an unreadable cooldown as
/// still active. The submitter's retry backoff, cooldown and
/// forward-retry waits all read through this one helper.
pub fn still_waiting(until: Option<&str>, now: u64) -> bool {
    match until {
        None => false,
        Some(until) => until.parse::<u64>().map_or(true, |until| until > now),
    }
}

/// True when a wait timestamp is set but unreadable: the value is
/// present and does not parse as epoch seconds. A live wait (a
/// parseable future timestamp) is false, and no wait at all is
/// false — only the corrupt case reads true. The companion of
/// `still_waiting`: the wait still holds (fail-closed), but the
/// caller can tell the hold is a corrupt value, not a live one,
/// and warn loudly instead of waiting silently forever.
pub fn unreadable_wait(until: Option<&str>) -> bool {
    matches!(until, Some(until) if until.parse::<u64>().is_err())
}

fn filed_on_day(ts: &str, day: u64) -> bool {
    ts.parse::<u64>().map_or(true, |t| is_on_day(t, day))
}

/// True when the epoch-seconds timestamp `ts` falls in the
/// half-open window `[from, to)`. The one window test: the
/// activity list filter, the activity stats, and
/// `sr_filed_in_range` all read it, so a boundary change lands
/// once.
pub fn ts_in_range(ts: u64, from: u64, to: u64) -> bool {
    ts >= from && ts < to
}

/// True when the epoch-seconds timestamp `ts` falls on UTC day `day`
/// (a day number from `day_of_epoch`): the day-window primitive
/// `filed_on_day` reads for SR filings. The observer keeps civil
/// dates for its month/day keys.
pub fn is_on_day(ts: u64, day: u64) -> bool {
    day_of_epoch(ts) == day
}

/// True when the stored epoch-seconds timestamp `at` falls in the
/// UTC day containing `now`, or later: a future-dated timestamp
/// counts as today's, like an unparsable one — a corrupt value
/// must not escape the cap (fail-closed). The window is the same
/// lower bound the two review-queue call sites read before the
/// one-predicate refactor (`ts >= day_start`); the predicate keeps
/// the single `now` read, so the window cannot straddle a
/// midnight boundary.
pub fn is_today(at: &str, now: u64) -> bool {
    at.parse::<u64>()
        .map_or(true, |ts| day_of_epoch(ts) >= day_of_epoch(now))
}

/// Seconds in a UTC day: the one day length every day-window
/// computation derives from.
pub const DAY_SECS: u64 = 86_400;

/// The UTC day number for an epoch-seconds timestamp (seconds / 86400).
/// Days are UTC days; the daily SR cap counts SRs filed on the current
/// UTC day.
pub fn day_of_epoch(secs: u64) -> u64 {
    secs / DAY_SECS
}

/// The start (00:00 UTC) of the day an epoch timestamp falls on:
/// derived from the one `day_of_epoch` primitive so a window
/// change lands once.
pub fn day_start(ts: u64) -> u64 {
    day_of_epoch(ts) * DAY_SECS
}

/// A UTC day as `YYYY-MM-DD`, the day key for the per-day table
/// and the `day` list filter. Built from the observer's civil
/// conversion, the one civil-date implementation in the crate —
/// the web UI's private `day_key`/`parse_day` pair is gone; this
/// is the shared home.
pub fn day_key(ts: u64) -> String {
    let (year, month, day) = crate::observer::civil_from_days(day_of_epoch(ts) as i64);
    crate::observer::day_key_from_civil(year, month, day)
}

/// Parse a `YYYY-MM-DD` date as the start of that UTC day, or
/// None when malformed or not a real date (a bad month, a day past
/// the month's end, a year outside 0-9999).
pub fn parse_day(value: &str) -> Option<u64> {
    let (year, rest) = value.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    let year: i64 = year.parse().ok()?;
    let month: u32 = month.parse().ok()?;
    let day: u32 = day.parse().ok()?;
    if !(0..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    if day > crate::observer::days_in_month(year as u32, month) {
        return None;
    }
    let days = crate::observer::days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    Some(days as u64 * DAY_SECS)
}

/// The current UTC day number.
fn today_day() -> u64 {
    // From `now_epoch`, so a pinned test clock pins the day
    // too instead of reading the clock a second time.
    now_epoch() / DAY_SECS
}

/// Unique temp path for tests, built from pid + thread id + a
/// process-wide counter + the clock, so parallel tests can never share
/// a file: the counter (not just the clock) keeps paths unique even
/// when two tests share a nanosecond. The `prefix` labels the file
/// (`queue`, `poll-<name>`).
#[cfg(test)]
pub(crate) fn unique_tmp_path(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!(
        "{}/freshcrab-test-{prefix}-{}-{:?}-{n}-{nanos}.json",
        crate::test_support::test_tmp_root().display(),
        std::process::id(),
        std::thread::current().id()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::FakeHttpClient;
    use crate::review_queue::ReviewQueue;
    use crate::worker::OcrVerdictKind;
    use std::sync::Arc;

    fn live() -> DryRun {
        DryRun::new(false)
    }

    fn dry() -> DryRun {
        DryRun::new(true)
    }

    fn tmp_path() -> String {
        // Shares the construction with the daemon poll tests via
        // `unique_tmp_path`; the `queue` prefix keeps the filenames.
        super::unique_tmp_path("queue")
    }

    /// Write a handover file for a queue test: the run id, state,
    /// and completion path are the test's, the rest is the minimal
    /// valid shape (see the reclaim tests' inline JSON). The
    /// completion file itself is the test's to create: its
    /// presence is the unattested sidecar, its absence the
    /// unstarted run. The completion path is absolute under the
    /// test dir, so the presence check never resolves against a
    /// shared directory.
    fn write_test_handover(
        dir: &std::path::Path,
        name: &str,
        run_id: &str,
        state: &str,
    ) -> std::path::PathBuf {
        let workdir = dir.join("work").join(run_id);
        std::fs::create_dir_all(&workdir).unwrap();
        let path = dir.join(name);
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&serde_json::json!({
                "run_id": run_id,
                "backend": "muse",
                "package": "foo",
                "instance": "",
                "factory_version": "1.9",
                "upstream_version": "2.0",
                "target": "factory",
                "kind": "routine",
                "brief_text": "brief",
                "plan": {
                    "package": "foo",
                    "instance": "",
                    "factory_version": "1.9",
                    "upstream_version": "2.0",
                    "source": "repology",
                    "devel_project": null,
                    "devel_package": null,
                    "branch_project": null,
                    "kind": "routine",
                    "target": "factory",
                    "changes_entry": "- Update to 2.0.",
                    "description": "Update foo to 2.0.",
                    "cves": [],
                    "cve_regression_test": null
                },
                "workdir": workdir.to_string_lossy(),
                "completion_path": workdir.join("completion.json").to_string_lossy(),
                "verdict_path": workdir.join("verdict.json").to_string_lossy(),
                "log_path": workdir.join("agent-log.txt").to_string_lossy(),
                "heartbeat": {"package": "foo", "instance": ""},
                "max_run_secs": 21600,
                "state": state,
                "created_at": "2026-12-12T09:58:29Z"
            }))
            .unwrap(),
        )
        .unwrap();
        path
    }

    /// Build a Muse spawn's worktree with a build cache in it:
    /// the `target/` the cleanup removes and the sources it keeps.
    fn build_muse_worktree_with_cache(dir: &std::path::Path, run_id: &str) -> std::path::PathBuf {
        let worktree = crate::handover::muse_worktree_path(dir, run_id);
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::write(
            worktree.join("target").join("debug").join("foo"),
            "build artifact",
        )
        .unwrap();
        std::fs::create_dir_all(worktree.join("src")).unwrap();
        std::fs::write(worktree.join("Cargo.toml"), "[package]").unwrap();
        worktree
    }

    #[test]
    fn data_dir_for_bare_queue_filename_is_absolute_cwd() {
        // A bare queue filename has no parent: `Path::parent`
        // yields empty, so the handover dir rendered empty in
        // the brief and stayed relative. The empty parent maps
        // to the absolute current directory, as the doc promises.
        let queue = Queue::open_read("queue.json").unwrap();
        assert!(queue.data_dir().unwrap().is_absolute());
        assert_eq!(queue.data_dir().unwrap(), std::env::current_dir().unwrap());
    }

    #[test]
    fn data_dir_for_empty_queue_path_is_an_error() {
        // An empty queue path is refused, not resolved to the
        // working directory: the empty parent of an empty path
        // would otherwise map to the cwd. A bare filename still
        // maps to the cwd — only the empty path errors.
        let queue = Queue::open_read("").unwrap();
        assert!(queue.data_dir().is_err());
    }

    #[test]
    fn data_dir_for_nested_queue_filename_keeps_parent() {
        // A non-empty parent is unchanged: only the empty parent
        // maps to the current directory.
        let path = tmp_path();
        let queue = Queue::open(&path).unwrap();
        let parent = std::path::Path::new(&path).parent().unwrap().to_path_buf();
        assert_eq!(queue.data_dir().unwrap(), parent);
    }

    #[test]
    fn add_new_entry() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let entry = q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(entry.package, "foo");
        assert_eq!(entry.status, "pending");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn in_flight_is_skipped() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        // A second add while the first is pending (in flight) is skipped.
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live()
            )
            .unwrap()
            .is_none());
        let _ = fs::remove_file(&path);
    }

    fn hotfix_entry(package: &str, instance: &str) -> QueueEntry {
        let mut entry = QueueEntry::new(
            package,
            "",
            "",
            "obs:42",
            &Target::Factory,
            UpdateKind::Hotfix,
        );
        entry.instance = instance.to_string();
        entry
    }

    #[test]
    fn matches_work_item_truth_table() {
        let routine = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        // No instance matches any instance for the package.
        assert!(routine.matches_work_item("foo", ""));
        assert!(routine.matches_work_item("foo", "github:example"));
        assert!(!routine.matches_work_item("bar", "github:example"));
        let hotfix = hotfix_entry("foo", "github:example");
        assert!(hotfix.matches_work_item("foo", ""));
        assert!(hotfix.matches_work_item("foo", "github:example"));
        assert!(!hotfix.matches_work_item("foo", "gitlab:example"));
        assert!(!hotfix.matches_work_item("bar", "github:example"));
        assert!(hotfix.matches_identity("foo", "github:example"));
        assert!(!hotfix.matches_identity("foo", ""));
        assert!(!hotfix.matches_identity("foo", "gitlab:example"));
    }

    #[test]
    fn add_second_instance_hotfix_coexists() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        let second = q
            .add(
                hotfix_entry("foo", "gitlab:example"),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        assert!(second.is_some());
        let foos: Vec<&QueueEntry> = q.entries().iter().filter(|e| e.package == "foo").collect();
        assert_eq!(foos.len(), 2);
        assert!(foos.iter().any(|e| e.instance == "github:example"));
        assert!(foos.iter().any(|e| e.instance == "gitlab:example"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn add_routine_does_not_coexist_with_hotfix() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        // A Routine entry (no instance) collides with the pending
        // Hotfix entry: the update waits for the fix work.
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .is_none());
        let _ = fs::remove_file(&path);
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        // And the reverse: fix work waits for a pending Routine entry.
        assert!(q
            .add(
                hotfix_entry("foo", "github:example"),
                DedupChecks::none(),
                &live()
            )
            .unwrap()
            .is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn add_same_instance_hotfix_refreshes_in_place() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.set_status_for("foo", "github:example", "done", &live())
            .unwrap();
        // A new grade for the same instance refreshes the done
        // entry in place instead of pushing a duplicate.
        let refreshed = q
            .add(
                hotfix_entry("foo", "github:example"),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        assert!(refreshed.is_some());
        let foos: Vec<&QueueEntry> = q.entries().iter().filter(|e| e.package == "foo").collect();
        assert_eq!(foos.len(), 1);
        assert_eq!(foos[0].instance, "github:example");
        assert_eq!(foos[0].status, "pending");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn set_status_for_marks_only_its_instance() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.add(
            hotfix_entry("foo", "gitlab:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.set_status_for("foo", "gitlab:example", "done", &live())
            .unwrap();
        assert_eq!(
            q.find_for("foo", "github:example").unwrap().status,
            "pending"
        );
        assert_eq!(q.find_for("foo", "gitlab:example").unwrap().status, "done");
        // The package-only lookup matches no instance: it no
        // longer returns another instance's entry.
        assert!(q.find("foo").is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn compact_matches_the_current_instance_in_first_seen_order() {
        let entries = [
            ("foo", "a"),
            ("bar", "a"),
            ("foo", "b"),
            ("foo", ""),
            ("foo", "c"),
            ("foo", "a"),
        ]
        .into_iter()
        .map(|(package, instance)| hotfix_entry(package, instance))
        .collect();
        let kept = compact(entries);
        let identities: Vec<_> = kept
            .iter()
            .map(|e| (e.package.as_str(), e.instance.as_str()))
            .collect();
        assert_eq!(
            identities,
            [("foo", "c"), ("bar", "a"), ("foo", "b"), ("foo", "a")]
        );
    }

    #[test]
    fn compact_keeps_both_instances() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.add(
            hotfix_entry("foo", "gitlab:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.save(&live()).unwrap();
        drop(q);
        // A load compacts the file: both instances survive, because
        // they are different work items.
        let q = Queue::open(&path).unwrap();
        let foos: Vec<&QueueEntry> = q.entries().iter().filter(|e| e.package == "foo").collect();
        assert_eq!(foos.len(), 2);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn done_entry_does_not_block_requeue() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "done", &live()).unwrap();
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live()
            )
            .unwrap()
            .is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn devel_already_new_is_skipped() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let devel = |_pkg: &str| Some("2.0".to_string());
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel),
                    devel_package: None,
                    has_open_sr: None
                },
                &live()
            )
            .unwrap()
            .is_none());
        let devel_newer = |_pkg: &str| Some("2.1".to_string());
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel_newer),
                    devel_package: None,
                    has_open_sr: None,
                },
                &live(),
            )
            .unwrap()
            .is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn devel_behind_is_queued() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let devel = |_pkg: &str| Some("1.9".to_string());
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel),
                    devel_package: None,
                    has_open_sr: None
                },
                &live()
            )
            .unwrap()
            .is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn devel_version_unknown_is_queued() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let devel = |_pkg: &str| None;
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel),
                    devel_package: None,
                    has_open_sr: None
                },
                &live()
            )
            .unwrap()
            .is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn open_sr_is_skipped() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let has_sr = |_pkg: &str| Ok(true);
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: None,
                    has_open_sr: Some(&has_sr)
                },
                &live()
            )
            .unwrap()
            .is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn open_sr_check_names_renamed_devel_package() {
        // The open-SR check names the devel package: the submit
        // request targets the devel project under the devel name, so
        // the Factory name misses an open SR for a renamed target.
        // The open SR exists only under the devel name: a check
        // under the Factory name would return false and queue the
        // entry.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let devel_package = |pkg: &str| {
            if pkg == "foo" {
                Some("foo-renamed".to_string())
            } else {
                None
            }
        };
        let has_sr = |pkg: &str| Ok(pkg == "foo-renamed");
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: Some(&devel_package),
                    has_open_sr: Some(&has_sr),
                },
                &live()
            )
            .unwrap()
            .is_none());
        assert!(q.entries().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn open_sr_check_falls_back_to_factory_name_without_devel_name() {
        // Without a devel name the Factory name is queried, as
        // before: the lookup returning None keeps the old behaviour.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let devel_package = |_pkg: &str| None;
        let has_sr = |pkg: &str| Ok(pkg == "foo");
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: Some(&devel_package),
                    has_open_sr: Some(&has_sr),
                },
                &live()
            )
            .unwrap()
            .is_none());
        assert!(q.entries().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn no_open_sr_is_queued() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let has_sr = |_pkg: &str| Ok(false);
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: None,
                    has_open_sr: Some(&has_sr)
                },
                &live()
            )
            .unwrap()
            .is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.0",
                "1.1",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("bar", "blocked", &live()).unwrap();
        q.save(&live()).unwrap();

        // The first Queue holds the flock; drop it before reopening.
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.entries().len(), 2);
        let foo = q2.find("foo").unwrap();
        assert_eq!(foo.status, "pending");
        assert_eq!(foo.factory_version, "1.9");
        assert_eq!(foo.upstream_version, "2.0");
        assert_eq!(q2.find("bar").unwrap().status, "blocked");
        let _ = fs::remove_file(&path);
    }

    #[test]
    #[cfg(unix)]
    fn queue_readers_distinguish_missing_files_from_lookup_errors() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let parent = dir.path().join("store");
        let path = parent.join("queue.json");
        let path = path.to_str().unwrap();
        assert!(StatusQueue::open(path).unwrap().entries().is_empty());
        fs::write(parent, "").unwrap();
        assert!(StatusQueue::open(path).is_err());
        assert!(Queue::open_read(path).is_err());
    }

    #[test]
    fn status_skips_merge_snapshots_but_guarded_reader_keeps_them() {
        let path = tmp_path();
        let review = ReviewRecord::new("obs:123", "default", "", "bump foo", "someone", None);
        let store = serde_json::json!({
            "entries": [{"package":"foo","factory_version":"1","upstream_version":"2",
                         "status":"pending","created_at":"1","updated_at":"1"}],
            "reviews": [review],
        });
        fs::write(&path, store.to_string()).unwrap();

        let status = StatusQueue::open(&path).unwrap();
        assert_eq!(status.find("foo").unwrap().status, "pending");
        assert_eq!(status.reviews()[0].backend, "obs");
        assert!(status.loaded_entries.is_empty());
        assert!(status.loaded_reviews.is_empty());

        let reader = Queue::open_read(&path).unwrap();
        assert_eq!(reader.loaded_entries.len(), 1);
        assert_eq!(reader.loaded_reviews.len(), 1);
        assert!(!Path::new(&format!("{path}.lock")).exists());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn open_read_reads_behind_the_writer_lock() {
        // A read-only open takes no lock: it reads the file while
        // the writer still holds the flock, and it creates no
        // `.lock` file of its own. A missing file is an empty
        // queue, like `open`.
        let path = tmp_path();
        let missing_path = format!("{path}-missing");
        let missing = Queue::open_read(&missing_path).unwrap();
        assert!(missing.entries().is_empty());
        assert!(!std::path::Path::new(&format!("{missing_path}.lock")).exists());
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.save(&live()).unwrap();
        // The writer still holds the lock here: a second `open`
        // would fail, but the read-only open succeeds.
        let mut reader = Queue::open_read(&path).unwrap();
        assert_eq!(reader.entries().len(), 1);
        assert_eq!(reader.find("foo").unwrap().status, "pending");
        // A read-only queue holds no lock, so its save is refused:
        // a save would race the writer's read-modify-write.
        assert!(reader.save(&live()).is_err());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_mark_round_trips_and_old_files_load_unmarked() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.mark_testing_for("foo", "", &live()).unwrap();
        q.save(&live()).unwrap();

        // The first Queue holds the flock; drop it before reopening.
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert!(q2.find("foo").unwrap().testing);
        let _ = fs::remove_file(&path);

        // A queue file written before the mark existed loads with
        // the mark off: the field is serde-defaulted.
        let legacy = tmp_path();
        fs::write(
            &legacy,
            r#"{"entries":[{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"pending","created_at":"0","updated_at":"0"}]}"#,
        )
        .unwrap();
        let q3 = Queue::open(&legacy).unwrap();
        assert!(!q3.find("foo").unwrap().testing);
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn queue_open_retries_a_transient_lock_holder() {
        // The lock-retry half of the queue-lock flake: a holder that
        // drops the queue shortly after the open starts must not fail
        // the open — the bounded retry absorbs the transient hold.
        // The holder is local: flock is per file descriptor, so a
        // second open of the same path in this thread contends with
        // the held queue exactly like a second writer would, and no
        // holder thread or channel is needed to order the hold. No
        // sleep as the mechanism: the open's retry hook releases
        // the holder on the first `WouldBlock`, so the open must
        // acquire on a later attempt. Asserting the hook ran proves
        // the open actually retried instead of passing without ever
        // contending.
        let path = tmp_path();
        let mut holder = Some(Queue::open(&path).unwrap());
        let mut released = false;
        let mut release_on_would_block = || {
            if holder.take().is_some() {
                released = true;
            }
        };
        let opened =
            Queue::open_with_retry_hook(&path, &mut release_on_would_block, &mut |_| {}).unwrap();
        assert!(
            released,
            "retry hook must have run: the open never observed WouldBlock, so the test proved nothing about the retry"
        );
        drop(opened);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn queue_open_still_fails_on_a_held_lock() {
        // The fail-fast half: a lock held past the retry budget still
        // errors out — the retry never waits on a live writer. The
        // holder is local: the open contends with the held queue in
        // this thread, so no holder thread or channel is needed to
        // keep the lock held for the whole retry window. The open
        // injects a no-wait sleeper: the `WouldBlock`s are real (the
        // holder genuinely holds the lock for the whole budget), only
        // the 10 ms backoffs are skipped, so the test pins the exact
        // retried-`WouldBlock` count (50 hook invocations; the
        // terminal 51st `WouldBlock` errors without invoking the
        // hook) and the terminal error without waiting through the
        // 50 x 10 ms budget in real time.
        let path = tmp_path();
        let holder = Queue::open(&path).unwrap();
        let mut would_blocks = 0usize;
        let mut count_would_block = || would_blocks += 1;
        let err = match Queue::open_with_retry_hook(&path, &mut count_would_block, &mut |_| {}) {
            Ok(_) => panic!("a held lock must still error out after the retry budget"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("cannot lock queue file")
                && err.to_string().contains("another writer holds it?"),
            "expected a queue lock error, got: {err}"
        );
        assert_eq!(
            would_blocks, LOCK_RETRY_ATTEMPTS as usize,
            "the error must arrive after the whole retry budget, not one attempt"
        );
        drop(holder);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn refresh_clears_testing_mark_with_the_filing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        // A pending entry never refreshes (`add` skips in-flight
        // work), so the mark reaches the refresh on an escalated
        // entry: escalate, mark, then refresh for a newer version.
        q.escalate_with_handoff("foo", "build failure needs judgment", None, &live())
            .unwrap();
        q.mark_testing_for("foo", "", &live()).unwrap();
        assert!(q.find("foo").unwrap().testing);
        // A newer upstream version refreshes the entry in place: the
        // old filing is dropped, and its testing mark goes with it —
        // the new version's live filing must not be held on the stale
        // mark.
        let refreshed = q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert!(refreshed.pending_filing.is_none());
        assert!(!refreshed.testing);
        assert!(!q.find("foo").unwrap().testing);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalate_clears_action_intent() {
        // An escalated entry keeps no action intent: the human
        // owns the triage now, and the residue would make the next
        // submitter pass return Duplicate and re-escalate without
        // ever filing (see `ReviewQueue::escalate`).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR 1401757 for foo", &live())
            .unwrap();
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        q.escalate_with_handoff("foo", "build failure needs judgment", None, &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.action_intent, None);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalate_with_handoff_clears_testing_mark() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        q.mark_testing_for("foo", "", &live()).unwrap();
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert!(entry.pending_filing.is_none());
        assert!(!entry.testing);
        // The human decision unparks the entry for a resumed worker:
        // the mark stays cleared, so the resumed live filing files.
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                &fingerprint,
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(!entry.testing);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn stuck_handoff_clears_testing_mark_with_the_filing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        q.mark_testing_for("foo", "", &live()).unwrap();
        q.record_stuck_handoff("foo", handoff_record(), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_none());
        assert!(!entry.testing);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn filing_drop_sites_clear_testing_mark() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        // mark_filed: a filed entry keeps no mark.
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        q.mark_testing_for("foo", "", &live()).unwrap();
        q.mark_filed("foo", "1400001", &live()).unwrap();
        assert!(!q.find("foo").unwrap().testing);
        // clear_pending_filing: a dropped filing takes its mark.
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.record_pending_filing("bar", pending_filing(), &live())
            .unwrap();
        q.mark_testing_for("bar", "", &live()).unwrap();
        assert!(q.clear_pending_filing_for("bar", "", &live()));
        assert!(!q.find("bar").unwrap().testing);
        // Terminal set_status: a done entry keeps no mark.
        q.add(
            QueueEntry::new(
                "baz",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.record_pending_filing("baz", pending_filing(), &live())
            .unwrap();
        q.mark_testing_for("baz", "", &live()).unwrap();
        q.set_status("baz", "done", &live()).unwrap();
        assert!(!q.find("baz").unwrap().testing);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reviewer_discovery_record_roundtrips() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q.reviewer_discovery().is_none());
        q.record_reviewer_discovery(
            ReviewerDiscoveryRecord {
                unresolved_devel_packages: Vec::new(),
                recorded_at: "2026-12-02T21:00:00Z".to_string(),
                instances: vec![ReviewerDiscoveryInstance {
                    alias: "default".to_string(),
                    user: "carol".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Unknown("search failed".to_string()),
                    github_leg: LegOutcome::Known,
                    gitlab_leg: LegOutcome::Known,
                    bucket_a: vec![ReviewerDiscoveryBucketItem {
                        reference: "obs:123".to_string(),
                        package: "foo".to_string(),
                    }],
                    bucket_b: vec![],
                    bucket_c: vec![],
                    bucket_github: vec![ReviewerDiscoveryBucketItem {
                        reference: "github:geckonia/freshcrab#12".to_string(),
                        package: "freshcrab".to_string(),
                    }],
                    bucket_gitlab: vec![],
                    github_legs: BTreeMap::new(),
                    gitlab_legs: BTreeMap::new(),
                    bucket_github_by_host: BTreeMap::new(),
                    bucket_gitlab_by_host: BTreeMap::new(),
                    unknown_items: vec![StoredUnknownItem {
                        handle: "obs:124".to_string(),
                        reason: "detail failed".to_string(),
                    }],
                    warnings: vec!["gitea leg failed".to_string()],
                }],
            },
            &live(),
        );
        q.save(&live()).unwrap();
        drop(q);
        let reloaded = Queue::open(&path).unwrap();
        let record = reloaded
            .reviewer_discovery()
            .expect("record survives save/load");
        assert_eq!(record.instances.len(), 1);
        assert_eq!(record.instances[0].alias, "default");
        assert_eq!(record.instances[0].bucket_a[0].package, "foo");
        assert_eq!(record.instances[0].bucket_github[0].package, "freshcrab");
        assert!(!record.instances[0].is_complete());
        // The stored form stays the leg string: a file written
        // before this type loads byte-identical.
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#""gitea_leg": "unknown: search failed""#));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_merge_inserts_updates_and_prunes() {
        // Only stably unclassifiable unknowns land on the durable
        // list, keyed by "{alias}:{handle}": a repeat refreshes
        // last_seen, reason and target without moving first_seen;
        // a transient unknown is never listed and never refreshes
        // a listed entry; a listed item the run reclassified on
        // its fresh read (seen, no longer unknown for any reason)
        // leaves; a listed item absent from the poll stays, and so
        // does a listed item unknown again for a transient reason.
        // A dry run records nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q.unknown_items().is_empty());
        let seen: BTreeSet<String> = [
            "obs:1".to_string(),
            "obs:2".to_string(),
            "obs:3".to_string(),
        ]
        .into_iter()
        .collect();
        let (added, removed) = q.merge_unknown_items(
            "default",
            &[
                UnknownItem {
                    handle: "obs:1".to_string(),
                    target: "home:alice/foo".to_string(),
                    reason: "target repository is not project/package".to_string(),
                },
                UnknownItem {
                    handle: "obs:2".to_string(),
                    target: "devel:foo/foo".to_string(),
                    reason: "detail budget reached".to_string(),
                },
                UnknownItem {
                    handle: "obs:3".to_string(),
                    target: "devel:bar/bar".to_string(),
                    reason: "detail budget reached".to_string(),
                },
            ],
            &seen,
            true,
            "2026-12-14T15:00:00Z",
            &live(),
        );
        // Only the stable obs:1 lists: the transient obs:2 and
        // obs:3 never do.
        assert_eq!((added, removed), (1, 0));
        assert_eq!(q.unknown_items().len(), 1);
        assert_eq!(q.unknown_items()[0].key, "default:obs:1");
        assert_eq!(q.unknown_items()[0].first_seen, "2026-12-14T15:00:00Z");
        // Second run: obs:1 unknown again for a transient reason
        // — the stored stable entry is not refreshed, and the
        // item stays listed: a transient re-read is not a
        // reclassification. obs:2 reclassified (seen, no longer
        // unknown) but was never listed, so nothing prunes.
        let seen: BTreeSet<String> = ["obs:1".to_string(), "obs:2".to_string()]
            .into_iter()
            .collect();
        let (added, removed) = q.merge_unknown_items(
            "default",
            &[UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "detail fetch failed: gone".to_string(),
            }],
            &seen,
            true,
            "2026-12-14T15:30:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 0));
        assert_eq!(q.unknown_items().len(), 1);
        let first = &q.unknown_items()[0];
        assert_eq!(first.key, "default:obs:1");
        assert_eq!(first.first_seen, "2026-12-14T15:00:00Z");
        assert_eq!(first.last_seen, "2026-12-14T15:00:00Z");
        assert_eq!(first.reason, "target repository is not project/package");
        // Third run: obs:1 reclassified (seen, no longer unknown)
        // — it leaves the list.
        let seen: BTreeSet<String> = ["obs:1".to_string()].into_iter().collect();
        let (added, removed) =
            q.merge_unknown_items("default", &[], &seen, true, "2026-12-14T16:00:00Z", &live());
        assert_eq!((added, removed), (0, 1));
        assert!(q.unknown_items().is_empty());
        // Dry run records nothing.
        let (added, removed) = q.merge_unknown_items(
            "default",
            &[UnknownItem {
                handle: "obs:9".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::new(),
            true,
            "2026-12-14T16:30:00Z",
            &dry(),
        );
        assert_eq!((added, removed), (0, 0));
        assert!(q.unknown_items().is_empty());
        // The list survives save/load.
        q.merge_unknown_items(
            "default",
            &[UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::new(),
            true,
            "2026-12-14T17:00:00Z",
            &live(),
        );
        q.save(&live()).unwrap();
        drop(q);
        let reloaded = Queue::open(&path).unwrap();
        assert_eq!(reloaded.unknown_items().len(), 1);
        assert_eq!(reloaded.unknown_items()[0].key, "default:obs:1");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_retire_only_on_a_complete_poll() {
        // A listed item a complete open-only poll no longer
        // lists has closed, so it retires; the same absence on
        // a partial poll retires nothing — the poll never saw
        // the item, so absence proves nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let (added, removed) = q.merge_unknown_items(
            "default",
            &[UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::from(["obs:1".to_string()]),
            true,
            "2026-12-14T15:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (1, 0));
        assert_eq!(q.unknown_items().len(), 1);
        // Partial poll, item absent: retires nothing.
        let (added, removed) = q.merge_unknown_items(
            "default",
            &[],
            &BTreeSet::new(),
            false,
            "2026-12-14T16:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 0));
        assert_eq!(q.unknown_items().len(), 1);
        // Complete poll, item absent: retires.
        let (added, removed) = q.merge_unknown_items(
            "default",
            &[],
            &BTreeSet::new(),
            true,
            "2026-12-14T17:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 1));
        assert!(q.unknown_items().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_list_loads_empty_from_a_file_without_the_field() {
        // A queue file written before the durable list carries no
        // `unknown_items` key: it loads with an empty list, never
        // a load failure.
        let path = tmp_path();
        fs::write(&path, "{\"entries\": []}\n").unwrap();
        let q = Queue::open(&path).unwrap();
        assert!(q.unknown_items().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_retirement_is_scoped_to_the_polling_instance() {
        // A complete poll for one instance retires only that
        // instance's records: another instance's listed key
        // survives a complete empty poll for the first, and a
        // partial poll for the first retires nothing at all.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        for alias in ["a", "b"] {
            let (added, removed) = q.merge_unknown_items(
                alias,
                &[UnknownItem {
                    handle: "obs:1".to_string(),
                    target: "home:alice/foo".to_string(),
                    reason: "target repository is not project/package".to_string(),
                }],
                &BTreeSet::from(["obs:1".to_string()]),
                true,
                "2026-12-14T15:00:00Z",
                &live(),
            );
            assert_eq!((added, removed), (1, 0));
        }
        assert_eq!(q.unknown_items().len(), 2);
        // Partial poll for A: retires nothing.
        let (added, removed) = q.merge_unknown_items(
            "a",
            &[],
            &BTreeSet::new(),
            false,
            "2026-12-14T16:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 0));
        assert_eq!(q.unknown_items().len(), 2);
        // Complete empty poll for A: removes only A's entry.
        let (added, removed) = q.merge_unknown_items(
            "a",
            &[],
            &BTreeSet::new(),
            true,
            "2026-12-14T17:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 1));
        assert_eq!(q.unknown_items().len(), 1);
        assert_eq!(q.unknown_items()[0].key, "b:obs:1");
        // Aliases that overlap as prefixes: `a:b`'s key
        // `a:b:obs:1` passes a `starts_with("a:")` check, so a
        // complete empty poll for `a` must still leave it — the
        // owner is the stored alias, compared exactly.
        let (added, removed) = q.merge_unknown_items(
            "a:b",
            &[UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::from(["obs:1".to_string()]),
            true,
            "2026-12-14T18:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (1, 0));
        assert_eq!(q.unknown_items().len(), 2);
        // Complete empty poll for `a`: retires nothing — `a`
        // owns no record here — and leaves `a:b`'s record.
        let (added, removed) = q.merge_unknown_items(
            "a",
            &[],
            &BTreeSet::new(),
            true,
            "2026-12-14T19:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 0));
        assert_eq!(q.unknown_items().len(), 2);
        // Complete empty poll for `a:b` retires its own record.
        let (added, removed) = q.merge_unknown_items(
            "a:b",
            &[],
            &BTreeSet::new(),
            true,
            "2026-12-14T20:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 1));
        assert_eq!(q.unknown_items().len(), 1);
        assert_eq!(q.unknown_items()[0].key, "b:obs:1");
        assert_eq!(q.unknown_items()[0].alias, "b");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_refresh_matches_owner_not_key() {
        // Aliases containing `:` used to spell the same key as
        // another instance's pair: `a` plus handle `b:obs:1`
        // and `a:b` plus handle `obs:1` both keyed `a:b:obs:1`.
        // The key escapes `:` in the alias, so the two records
        // key differently. A refresh from `a` must not touch
        // `a:b`'s record — it lists its own.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let (added, removed) = q.merge_unknown_items(
            "a:b",
            &[UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::from(["obs:1".to_string()]),
            true,
            "2026-12-14T15:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (1, 0));
        assert_eq!(q.unknown_items().len(), 1);
        // `a` reports the handle that used to collide: a second
        // record under its own key — `a:b`'s entry keeps its
        // first_seen and target.
        let (added, removed) = q.merge_unknown_items(
            "a",
            &[UnknownItem {
                handle: "b:obs:1".to_string(),
                target: "home:alice/bar".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::from(["b:obs:1".to_string()]),
            true,
            "2026-12-14T16:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (1, 0));
        assert_eq!(q.unknown_items().len(), 2);
        // The two records key differently: no two records
        // share one display key.
        let keys: BTreeSet<&str> = q
            .unknown_items()
            .iter()
            .map(|stored| stored.key.as_str())
            .collect();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains("a:b:obs:1"));
        assert!(keys.contains("a%3Ab:obs:1"));
        let other = q
            .unknown_items()
            .iter()
            .find(|stored| stored.alias == "a:b")
            .expect("a:b record survives");
        assert_eq!(other.key, "a%3Ab:obs:1");
        assert_eq!(other.first_seen, "2026-12-14T15:00:00Z");
        assert_eq!(other.target, "home:alice/foo");
        let own = q
            .unknown_items()
            .iter()
            .find(|stored| stored.alias == "a")
            .expect("a record listed");
        assert_eq!(own.key, "a:b:obs:1");
        assert_eq!(own.first_seen, "2026-12-14T16:00:00Z");
        assert_eq!(own.target, "home:alice/bar");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unknown_items_empty_alias_pin_keeps_keys_distinct() {
        // The nit this pins down: a record written before the
        // alias was stored loads with an empty alias and the old
        // unescaped key (`a:b:obs:1` — which instance owned it
        // is not recorded). A refresh from `a` pins it to `a`;
        // a refresh from `a:b` must then list its own item
        // under its own key, never a second record sharing
        // `a:b:obs:1`.
        let path = tmp_path();
        fs::write(
            &path,
            r#"{"unknown_items": [{"key": "a:b:obs:1", "alias": "", "target": "home:alice/foo", "reason": "target repository is not project/package", "first_seen": "2026-12-14T14:00:00Z", "last_seen": "2026-12-14T14:00:00Z"}]}"#,
        )
        .unwrap();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(q.unknown_items().len(), 1);
        assert_eq!(q.unknown_items()[0].alias, "");
        // `a` refreshes the handle its key spells: the legacy
        // record gains its owner, no new record appears.
        let (added, removed) = q.merge_unknown_items(
            "a",
            &[UnknownItem {
                handle: "b:obs:1".to_string(),
                target: "home:alice/bar".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::from(["b:obs:1".to_string()]),
            true,
            "2026-12-14T15:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (0, 0));
        assert_eq!(q.unknown_items().len(), 1);
        assert_eq!(q.unknown_items()[0].alias, "a");
        assert_eq!(q.unknown_items()[0].key, "a:b:obs:1");
        // `a:b` reports its own handle: a second record, under
        // its own key — no two records share one display key.
        let (added, removed) = q.merge_unknown_items(
            "a:b",
            &[UnknownItem {
                handle: "obs:1".to_string(),
                target: "home:alice/foo".to_string(),
                reason: "target repository is not project/package".to_string(),
            }],
            &BTreeSet::from(["obs:1".to_string()]),
            true,
            "2026-12-14T16:00:00Z",
            &live(),
        );
        assert_eq!((added, removed), (1, 0));
        assert_eq!(q.unknown_items().len(), 2);
        let keys: BTreeSet<&str> = q
            .unknown_items()
            .iter()
            .map(|stored| stored.key.as_str())
            .collect();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains("a:b:obs:1"));
        assert!(keys.contains("a%3Ab:obs:1"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn stored_unknown_item_loads_the_legacy_string_form() {
        // Queue files written before the structured form store
        // "<handle>: <reason>" strings: they load as structured
        // items, and the structured form round-trips.
        let legacy: StoredUnknownItem =
            serde_json::from_str("\"obs:1: detail read failed\"").unwrap();
        assert_eq!(legacy.handle, "obs:1");
        assert_eq!(legacy.reason, "detail read failed");
        // A second forge handle loads the same way, so the
        // prefix rule is the forge table, not one spelling.
        let gitea: StoredUnknownItem =
            serde_json::from_str("\"gitea:production:owner/repo#12: detail read failed\"").unwrap();
        assert_eq!(gitea.handle, "gitea:production:owner/repo#12");
        assert_eq!(gitea.reason, "detail read failed");
        let gitlab: StoredUnknownItem =
            serde_json::from_str("\"gitlab:gitlab.example.com:42!7: detail read failed\"").unwrap();
        assert_eq!(gitlab.handle, "gitlab:gitlab.example.com:42!7");
        assert_eq!(gitlab.reason, "detail read failed");
        // An instance-level legacy string whose reason starts
        // with a spaceless word loads as a bare reason, never as
        // a handle named after that word — alongside the real
        // forge handles above, so rendering alone cannot mask
        // the difference — and renders back to the same string.
        let unscannable: StoredUnknownItem =
            serde_json::from_str("\"unscannable: detail\"").unwrap();
        assert_eq!(unscannable.handle, "");
        assert_eq!(unscannable.reason, "unscannable: detail");
        assert_eq!(unscannable.render(), "unscannable: detail");
        let unreachable: StoredUnknownItem =
            serde_json::from_str("\"unreachable: connection refused\"").unwrap();
        assert_eq!(unreachable.handle, "");
        assert_eq!(unreachable.reason, "unreachable: connection refused");
        let bare: StoredUnknownItem = serde_json::from_str("\"just a reason\"").unwrap();
        assert_eq!(bare.handle, "");
        assert_eq!(bare.reason, "just a reason");
        // The instance-level legacy string carries ": " inside
        // its reason: it loads as a bare reason, never as a
        // handle named after its first words, and renders back
        // to the same string.
        let instance: StoredUnknownItem = serde_json::from_str(
            "\"instance removed from the config: its records are orphaned and their last-known buckets are discarded\"",
        )
        .unwrap();
        assert_eq!(instance.handle, "");
        assert_eq!(
            instance.reason,
            "instance removed from the config: its records are orphaned and their last-known buckets are discarded"
        );
        assert_eq!(
            instance.render(),
            "instance removed from the config: its records are orphaned and their last-known buckets are discarded"
        );
        let item = StoredUnknownItem {
            handle: "obs:1".to_string(),
            reason: "detail read failed".to_string(),
        };
        let text = serde_json::to_string(&item).unwrap();
        assert_eq!(
            serde_json::from_str::<StoredUnknownItem>(&text).unwrap(),
            item
        );
    }

    #[test]
    fn reviewer_discovery_record_without_github_gitlab_fields_loads_empty() {
        // A queue file written before the GitHub/GitLab legs
        // carries no `github_leg`, `gitlab_leg`,
        // `bucket_github` or `bucket_gitlab` keys: it loads with
        // empty new fields, never a load failure — the legs read
        // as never run, not as "nothing pending".
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.record_reviewer_discovery(
            ReviewerDiscoveryRecord {
                unresolved_devel_packages: Vec::new(),
                recorded_at: "2026-12-02T21:00:00Z".to_string(),
                instances: vec![ReviewerDiscoveryInstance {
                    alias: "default".to_string(),
                    user: "carol".to_string(),
                    obs_leg: LegOutcome::Known,
                    gitea_leg: LegOutcome::Known,
                    github_leg: LegOutcome::Known,
                    gitlab_leg: LegOutcome::Unknown(
                        "no acting identity on the GitLab arm".to_string(),
                    ),
                    bucket_a: vec![],
                    bucket_b: vec![],
                    bucket_c: vec![],
                    bucket_github: vec![ReviewerDiscoveryBucketItem {
                        reference: "github:geckonia/freshcrab#12".to_string(),
                        package: "freshcrab".to_string(),
                    }],
                    bucket_gitlab: vec![],
                    github_legs: BTreeMap::new(),
                    gitlab_legs: BTreeMap::new(),
                    bucket_github_by_host: BTreeMap::new(),
                    bucket_gitlab_by_host: BTreeMap::new(),
                    unknown_items: vec![],
                    warnings: vec![],
                }],
            },
            &live(),
        );
        q.save(&live()).unwrap();
        drop(q);
        // Strip the four keys from the saved file, the way a file
        // written before the legs looks, and reopen it.
        let text = fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let instances = value["reviewer_discovery"]["instances"]
            .as_array_mut()
            .expect("discovery instances array");
        for instance in instances.iter_mut() {
            for key in [
                "github_leg",
                "gitlab_leg",
                "bucket_github",
                "bucket_gitlab",
                "github_legs",
                "gitlab_legs",
                "bucket_github_by_host",
                "bucket_gitlab_by_host",
            ] {
                assert!(
                    instance.as_object_mut().unwrap().remove(key).is_some(),
                    "saved record carries {key}"
                );
            }
        }
        fs::write(&path, serde_json::to_string(&value).unwrap()).unwrap();
        let reloaded = Queue::open(&path).unwrap();
        let record = reloaded.reviewer_discovery().expect("old record loads");
        assert_eq!(record.instances.len(), 1);
        let instance = &record.instances[0];
        assert_eq!(instance.obs_leg, LegOutcome::Known);
        assert_eq!(instance.gitea_leg, LegOutcome::Known);
        assert!(matches!(instance.github_leg, LegOutcome::Unknown(_)));
        assert!(matches!(instance.gitlab_leg, LegOutcome::Unknown(_)));
        assert!(instance.bucket_github.is_empty());
        assert!(instance.bucket_gitlab.is_empty());
        assert!(instance.github_legs.is_empty());
        assert!(instance.gitlab_legs.is_empty());
        assert!(instance.bucket_github_by_host.is_empty());
        assert!(instance.bucket_gitlab_by_host.is_empty());
        assert!(!instance.is_complete());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn submission_baseline_roundtrips() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q.submission_baseline().is_none());
        let mut outgoing = BTreeMap::new();
        outgoing.insert("obs:123".to_string(), "open".to_string());
        q.set_submission_baseline(
            SubmissionBaseline {
                outgoing,
                incoming: BTreeMap::new(),
                prs: BTreeMap::new(),
                updated_at: "2026-12-02T21:00:00Z".to_string(),
                ..Default::default()
            },
            &live(),
        );
        q.save(&live()).unwrap();
        drop(q);
        let reloaded = Queue::open(&path).unwrap();
        let baseline = reloaded
            .submission_baseline()
            .expect("baseline survives save/load");
        assert_eq!(
            baseline.outgoing.get("obs:123").map(String::as_str),
            Some("open")
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn cleanup_last_run_roundtrips_through_the_store() {
        // A fresh store has no last run; a recorded one survives a
        // save and a reopen, so a daemon restart does not re-run a
        // sweep on the first cycle.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(q.cleanup_last_run(), None);
        q.set_cleanup_last_run(Some(1_700_000_000));
        q.save(&live()).unwrap();
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.cleanup_last_run(), Some(1_700_000_000));
        let _ = fs::remove_file(&path);
        // A store file without the field (and a legacy bare array)
        // loads with none, never a default timestamp.
        let legacy = tmp_path();
        fs::write(&legacy, "[]").unwrap();
        let q3 = Queue::open(&legacy).unwrap();
        assert_eq!(q3.cleanup_last_run(), None);
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn last_cycle_dispatch_roundtrips_through_the_store() {
        // A fresh store has no last-cycle record; a recorded one
        // survives a save and a reopen, so a daemon restart does
        // not leave the status view reading an older cycle — and
        // re-recording the same pass reports unchanged, so the
        // cycle-end save stays skipped when nothing else changed.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(q.last_cycle_dispatch(), None);
        let by_forge = std::collections::BTreeMap::from([(
            "obs/default".to_string(),
            crate::dispatcher::ForgeDispatchCounts {
                dispatched: 2,
                skipped: 1,
                cap_stopped: 0,
            },
        )]);
        assert!(q.record_last_cycle_dispatch(1_700_000_000, by_forge.clone()));
        q.save(&live()).unwrap();
        drop(q);
        let mut q2 = Queue::open(&path).unwrap();
        let record = q2
            .last_cycle_dispatch()
            .expect("last-cycle record persisted");
        assert_eq!(record.at, "1700000000");
        assert_eq!(record.by_forge, by_forge);
        // The cap-stopped total is the per-forge sum (zero here:
        // this pass stopped nothing for the cap).
        assert_eq!(record.cap_stopped, 0);
        // Re-recording the identical pass changes nothing.
        assert!(!q2.record_last_cycle_dispatch(1_700_000_000, by_forge.clone()));
        // A pass with the same counts but a newer timestamp changes
        // nothing either: the timestamp alone never forces a save,
        // so identical passes do not rewrite the store every cycle.
        assert!(!q2.record_last_cycle_dispatch(1_700_000_001, by_forge));
        assert_eq!(
            q2.last_cycle_dispatch().expect("last-cycle record kept").at,
            "1700000000"
        );
        let _ = fs::remove_file(&path);
        // A store file without the field loads with none, never a
        // fabricated record.
        let legacy = tmp_path();
        fs::write(&legacy, "[]").unwrap();
        let q3 = Queue::open(&legacy).unwrap();
        assert_eq!(q3.last_cycle_dispatch(), None);
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn last_cycle_dispatch_loads_pre_cap_stopped_rows() {
        // Queue files written before `cap_stopped` existed carry
        // only `at`/`by_forge`: the field defaults to zero instead
        // of failing the load (see the sibling case,
        // `forge_dispatch_counts_loads_pre_cap_stopped_rows`).
        let record: LastCycleDispatch = serde_json::from_str(
            r#"{"at":"1700000000","by_forge":{"obs/default":{"dispatched":2,"skipped":1}}}"#,
        )
        .unwrap();
        assert_eq!(record.at, "1700000000");
        assert_eq!(record.by_forge["obs/default"].dispatched, 2);
        assert_eq!(record.cap_stopped, 0);
    }

    #[test]
    fn hygiene_first_seen_roundtrips_through_the_store() {
        // A fresh store has no first-seen times; a recorded one
        // survives a save and a reopen, so a daemon restart does
        // not reset the enforcement grace period — and a removed
        // one stays removed.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q.hygiene_first_seen().is_empty());
        q.set_hygiene_first_seen(
            "pkg:home:alice/broken".to_string(),
            1_700_000_000,
            "long-broken in openSUSE_Tumbleweed (failed)".to_string(),
        );
        q.set_hygiene_first_seen(
            "repo:home:alice/openSUSE_Leap_15.6".to_string(),
            1_700_000_001,
            "path target gone (path openSUSE:Leap:15.6/standard)".to_string(),
        );
        q.save(&live()).unwrap();
        drop(q);
        let mut q2 = Queue::open(&path).unwrap();
        assert_eq!(
            q2.hygiene_first_seen().get("pkg:home:alice/broken"),
            Some(&HygieneFirstSeen {
                first_seen: 1_700_000_000,
                notified_reason: "long-broken in openSUSE_Tumbleweed (failed)".to_string(),
            })
        );
        assert_eq!(
            q2.hygiene_first_seen()
                .get("repo:home:alice/openSUSE_Leap_15.6"),
            Some(&HygieneFirstSeen {
                first_seen: 1_700_000_001,
                notified_reason: "path target gone (path openSUSE:Leap:15.6/standard)".to_string(),
            })
        );
        q2.remove_hygiene_first_seen("pkg:home:alice/broken");
        q2.save(&live()).unwrap();
        drop(q2);
        let q3 = Queue::open(&path).unwrap();
        assert!(!q3
            .hygiene_first_seen()
            .contains_key("pkg:home:alice/broken"));
        assert_eq!(
            q3.hygiene_first_seen()
                .get("repo:home:alice/openSUSE_Leap_15.6"),
            Some(&HygieneFirstSeen {
                first_seen: 1_700_000_001,
                notified_reason: "path target gone (path openSUSE:Leap:15.6/standard)".to_string(),
            })
        );
        let _ = fs::remove_file(&path);
        // A store file without the field (and a legacy bare array)
        // loads with none.
        let legacy = tmp_path();
        fs::write(&legacy, "[]").unwrap();
        let q4 = Queue::open(&legacy).unwrap();
        assert!(q4.hygiene_first_seen().is_empty());
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn hygiene_first_seen_legacy_bare_times_load_with_empty_reason() {
        // Store files written before the reason was stored carry
        // bare unix times: they load with an empty notified reason,
        // so the entry re-qualifies once instead of enforcing on
        // evidence nobody pinned.
        let legacy = tmp_path();
        fs::write(
            &legacy,
            "{\"cleanup_hygiene_first_seen\": {\"pkg:home:alice/broken\": 1700000000}}",
        )
        .unwrap();
        let q = Queue::open(&legacy).unwrap();
        assert_eq!(
            q.hygiene_first_seen().get("pkg:home:alice/broken"),
            Some(&HygieneFirstSeen {
                first_seen: 1_700_000_000,
                notified_reason: String::new(),
            })
        );
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn missing_file_is_empty_queue() {
        let path = tmp_path();
        let q = Queue::open(&path).unwrap();
        assert!(q.entries().is_empty());
    }

    #[test]
    fn pending_returns_only_pending() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.0",
                "1.1",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("bar", "done", &live()).unwrap();
        let pending: Vec<&str> = q.pending().iter().map(|e| e.package.as_str()).collect();
        assert_eq!(pending, vec!["foo"]);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn set_status_unknown_raises() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        assert!(q.set_status("foo", "bogus", &live()).is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn set_status_missing_package_raises() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q.set_status("nope", "done", &live()).is_err());
        let _ = fs::remove_file(&path);
    }

    fn pending_filing() -> PendingFiling {
        PendingFiling {
            kind: "submit".to_string(),
            source_project: "home:alice:branches:devel:languages:python".to_string(),
            source_packages: vec!["foo".to_string()],
            target_project: "devel:languages:python".to_string(),
            target_releaseproject: None,
            description: "Update foo to 2.0".to_string(),
            changes_entry: String::new(),
            cves: Vec::new(),
            tree: "a".repeat(64),
            gitea_owner: None,
            gitea_repo: None,
            gitea_head: None,
            gitea_base: None,
            gitea_title: None,
            retry_after: None,
            validator_refusal_rule: None,
            validator_refusal_count: 0,
        }
    }

    fn add_pending_entry(q: &mut Queue, package: &str) {
        q.add(
            QueueEntry::new(
                package,
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.record_pending_filing(package, pending_filing(), &live())
            .unwrap();
    }

    #[test]
    fn still_waiting_treats_unparsable_as_waiting() {
        // Fail-closed like `filed_on_day`: an unreadable
        // timestamp waits, it never reads as due.
        let now = now_unix();
        assert!(!still_waiting(None, now));
        assert!(!still_waiting(Some(&(now - 60).to_string()), now));
        assert!(still_waiting(Some(&(now + 60).to_string()), now));
        assert!(still_waiting(Some("not-a-timestamp"), now));
        assert!(still_waiting(Some(""), now));
    }

    #[test]
    fn unreadable_wait_only_reads_true_for_corrupt_values() {
        // The companion of `still_waiting`: only the corrupt case
        // reads true — a live wait and no wait at all are false.
        let now = now_unix();
        assert!(!unreadable_wait(None));
        assert!(!unreadable_wait(Some(&(now - 60).to_string())));
        assert!(!unreadable_wait(Some(&(now + 60).to_string())));
        assert!(unreadable_wait(Some("not-a-timestamp")));
        assert!(unreadable_wait(Some("")));
    }

    #[test]
    fn ts_in_range_is_half_open() {
        // The window includes its start and excludes its
        // end — the boundary the activity list, the activity
        // stats, and `sr_filed_in_range` all share.
        assert!(!ts_in_range(9, 10, 20));
        assert!(ts_in_range(10, 10, 20));
        assert!(ts_in_range(19, 10, 20));
        assert!(!ts_in_range(20, 10, 20));
    }

    #[test]
    fn record_pending_filing_preserving_unreadable_backoff_warns() {
        // The visibility half, behaviour: re-recording a filing
        // over a corrupt backoff preserves it (fail-closed) — the
        // warning it emits is pinned on the bytes by
        // `unreadable_backoff_warning_reaches_stderr` below.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        let mut filing = pending_filing();
        filing.retry_after = Some("not-a-timestamp".to_string());
        q.record_pending_filing("foo", filing, &live()).unwrap();
        // A fresh filing without a backoff preserves the corrupt one.
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(
            entry
                .pending_filing
                .as_ref()
                .unwrap()
                .retry_after
                .as_deref(),
            Some("not-a-timestamp")
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unreadable_backoff_warning_reaches_stderr() {
        // The visibility half, pinned on the bytes: there is no
        // in-process stderr capture in std, and the binary needs the
        // network to reach the warning sites, so run the warning
        // test above in a child process — the test binary itself —
        // and assert its stderr carries the warning. The child runs
        // exactly one test (--exact, qualified name) with
        // output uncaptured, so the warning reaches its stderr.
        let out = crate::test_support::run_child_test(
            "queue::tests::record_pending_filing_preserving_unreadable_backoff_warns",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("retry backoff unreadable for foo"),
            "stderr was: {stderr}"
        );
        assert!(
            stderr.contains("clear with freshcrab --live clear-backoff --package foo"),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn clear_unreadable_waits_clears_only_corrupt_values() {
        // The healing path: a corrupt retry backoff, a corrupt
        // cooldown and a corrupt submitter retry are cleared; a live
        // (parseable future) cooldown is never shortened, another
        // package's corrupt wait is untouched, and an unknown
        // package reports unknown.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        let mut filing = pending_filing();
        filing.retry_after = Some("not-a-timestamp".to_string());
        q.record_pending_filing("foo", filing, &live()).unwrap();
        let binding = |target: &str| {
            Some(crate::review_queue::ReviewBinding {
                source_repository: format!("home:alice:branches:{target}"),
                source_commit: None,
                target_repository: target.to_string(),
                target_commit: None,
            })
        };
        let mut corrupt = ReviewRecord::new(
            "obs:42",
            "default",
            "obs",
            "bump foo",
            "someone",
            binding("devel:languages:python/foo"),
        );
        corrupt.cooldown_until = Some("garbage".to_string());
        corrupt.submitter_retry_after = Some("also-garbage".to_string());
        let mut live_wait = ReviewRecord::new(
            "obs:43",
            "default",
            "obs",
            "bump foo",
            "someone",
            binding("devel:languages:python/foo"),
        );
        live_wait.cooldown_until = Some((now_unix() + 3600).to_string());
        let mut other_package = ReviewRecord::new(
            "obs:44",
            "default",
            "obs",
            "bump bar",
            "someone",
            binding("devel:languages:python/bar"),
        );
        other_package.cooldown_until = Some("garbage".to_string());
        q.reviews_mut().push(corrupt);
        q.reviews_mut().push(live_wait);
        q.reviews_mut().push(other_package);
        // Dry-run first: reports what would be cleared, changes nothing.
        let outcome = q.clear_unreadable_waits("foo", &dry());
        assert!(outcome.known);
        assert_eq!(outcome.cleared.len(), 3);
        // A review record's location names its instance as well as
        // its reference, like the unreadable-wait warning: records
        // are keyed by (instance, reference), so the reference
        // alone does not identify the record.
        assert_eq!(
            outcome
                .cleared
                .iter()
                .map(|w| w.location.as_str())
                .collect::<Vec<_>>(),
            ["queue entry", "default obs:42", "default obs:42"]
        );
        assert_eq!(
            outcome.cleared.iter().map(|w| w.field).collect::<Vec<_>>(),
            ["retry_after", "cooldown_until", "submitter_retry_after"]
        );
        assert!(q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .unwrap()
            .retry_after
            .is_some());
        assert_eq!(q.reviews()[0].cooldown_until.as_deref(), Some("garbage"));
        // Live: clears the corrupt waits, keeps the live one and the
        // other package's corrupt wait.
        let outcome = q.clear_unreadable_waits("foo", &live());
        assert!(outcome.known);
        assert_eq!(outcome.cleared.len(), 3);
        assert!(q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .unwrap()
            .retry_after
            .is_none());
        assert!(q.reviews()[0].cooldown_until.is_none());
        assert!(q.reviews()[0].submitter_retry_after.is_none());
        assert!(q.reviews()[1].cooldown_until.is_some());
        assert_eq!(q.reviews()[2].cooldown_until.as_deref(), Some("garbage"));
        // A second clear finds nothing left to clear.
        let outcome = q.clear_unreadable_waits("foo", &live());
        assert!(outcome.known);
        assert!(outcome.cleared.is_empty());
        // An unknown package reports unknown and clears nothing.
        let outcome = q.clear_unreadable_waits("nope", &live());
        assert!(!outcome.known);
        assert!(outcome.cleared.is_empty());
        // The clear survives a save and reload.
        q.save(&live()).unwrap();
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert!(q2
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .unwrap()
            .retry_after
            .is_none());
        assert!(q2.reviews()[0].cooldown_until.is_none());
        assert!(q2.reviews()[1].cooldown_until.is_some());
        drop(q2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_pending_filing_preserves_active_backoff() {
        // A redispatch records the same filing with no backoff:
        // an active backoff survives instead of being
        // overwritten — the submitter set it after a transient
        // refusal, and the dispatcher must not clear it by
        // re-recording.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        let mut filing = pending_filing();
        filing.retry_after = Some((now_unix() + 3600).to_string());
        q.record_pending_filing("foo", filing, &live()).unwrap();
        // Re-record with no backoff: the active one survives.
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let found = q.find("foo").unwrap();
        assert!(
            found
                .pending_filing
                .as_ref()
                .expect("filing")
                .retry_after
                .is_some(),
            "the active backoff survives a re-record with no backoff"
        );
        // An expired backoff is replaced, not preserved.
        let mut filing = pending_filing();
        filing.retry_after = Some((now_unix() - 60).to_string());
        q.record_pending_filing("foo", filing, &live()).unwrap();
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let found = q.find("foo").unwrap();
        assert!(
            found
                .pending_filing
                .as_ref()
                .expect("filing")
                .retry_after
                .is_none(),
            "an expired backoff is replaced"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_pending_filing_for_gates_streak_on_fresh_filing() {
        // #563 item 4 (plusky round-1 review): a live streak
        // survives a fresh worker filing (no backoff) but a
        // submitter-recorded retry — which carries the new
        // backoff — keeps its own streak decision, so a reset
        // sticks instead of being undone by preservation.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        // A standing streak: same tree, count 2.
        let mut filing = pending_filing();
        filing.validator_refusal_rule = Some("version-downgrade".to_string());
        filing.validator_refusal_count = 2;
        q.record_pending_filing("foo", filing, &live()).unwrap();
        // A fresh worker filing (no streak, no backoff) keeps it.
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let (rule, count) = {
            let stored = q
                .find("foo")
                .unwrap()
                .pending_filing
                .as_ref()
                .expect("filing");
            (
                stored.validator_refusal_rule.clone(),
                stored.validator_refusal_count,
            )
        };
        assert_eq!(rule.as_deref(), Some("version-downgrade"));
        assert_eq!(count, 2);
        // A submitter reset (no streak, fresh backoff) clears it.
        let mut filing = pending_filing();
        filing.retry_after = Some((now_unix() + 3600).to_string());
        q.record_pending_filing("foo", filing, &live()).unwrap();
        let (rule, count) = {
            let stored = q
                .find("foo")
                .unwrap()
                .pending_filing
                .as_ref()
                .expect("filing");
            (
                stored.validator_refusal_rule.clone(),
                stored.validator_refusal_count,
            )
        };
        assert_eq!(rule, None);
        assert_eq!(count, 0);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_pending_filing_for_flips_in_progress_to_pending() {
        // A filing recorded for an
        // entry parked in_progress must flip it to pending, or the
        // submitter — which files only pending entries — strands
        // it a cycle with a reserved cap slot. Pinned here at the
        // queue level, not only end-to-end in pipeline.rs.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.set_status_for("foo", "", "in_progress", &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "in_progress");
        // Lock first: the lock.is_none() assertion below must
        // prove the filing cleared a lock that existed, not one
        // the entry never had.
        q.lock_entry_for("foo", "", "worker", now_unix(), &live())
            .unwrap();
        assert!(q.find("foo").unwrap().lock.is_some());
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn clear_pending_filing_respects_dry_run() {
        // The dry-run guard: a dry run keeps the filing and
        // reports nothing cleared; a live run clears it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        let dry = DryRun::new(true);
        assert!(!q.clear_pending_filing("foo", &dry));
        assert!(q.find("foo").unwrap().pending_filing.is_some());
        assert!(q.clear_pending_filing("foo", &live()));
        assert!(q.find("foo").unwrap().pending_filing.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn terminal_transition_drops_the_pending_filing() {
        // A terminal transition drops the pending filing: an
        // escalated, done, or blocked entry must never file past
        // human triage (or past its own completion) on a filing
        // recorded before the transition. A non-terminal
        // transition keeps it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        for (package, status) in [("foo", "escalated"), ("bar", "done"), ("baz", "blocked")] {
            add_pending_entry(&mut q, package);
            q.set_status(package, status, &live()).unwrap();
            let entry = q.find(package).unwrap();
            assert_eq!(entry.status, status);
            assert!(
                entry.pending_filing.is_none(),
                "{package} filing dropped on {status}"
            );
        }
        add_pending_entry(&mut q, "qux");
        q.set_status("qux", "in_progress", &live()).unwrap();
        let entry = q.find("qux").unwrap();
        assert!(entry.pending_filing.is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalate_drops_the_pending_filing() {
        // Escalating an entry drops its pending filing with it:
        // the human owns the triage now, and the submitter must
        // not file it after the backoff clears.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        q.escalate("foo", "needs a human", &live()).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.pending_filing.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_add_evaluates_dedup_prints_decision_writes_nothing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dry_run = dry();
        // Would-enqueue: the decision is printed, nothing is added.
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run
            )
            .unwrap()
            .is_none());
        assert!(q.entries().is_empty());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: enqueue foo 1.9 -> 2.0 (source: repology)"]
        );
        // Would-skip (devel already new): the reason is printed.
        let devel = |_pkg: &str| Some("2.0".to_string());
        assert!(q
            .add(
                QueueEntry::new(
                    "bar",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel),
                    devel_package: None,
                    has_open_sr: None,
                },
                &dry_run
            )
            .unwrap()
            .is_none());
        assert_eq!(
            dry_run.plan()[1],
            "[dry-run] would-skip bar: devel already has 2.0"
        );
        // Would-skip (open SR): the reason is printed.
        let has_sr = |_pkg: &str| Ok(true);
        assert!(q
            .add(
                QueueEntry::new(
                    "baz",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: None,
                    has_open_sr: Some(&has_sr),
                },
                &dry_run
            )
            .unwrap()
            .is_none());
        assert_eq!(
            dry_run.plan()[2],
            "[dry-run] would-skip baz: open submit request already targets it"
        );
        assert!(q.entries().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_save_writes_no_file() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dry_run = dry();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.save(&dry_run).unwrap();
        // The file was not created.
        assert!(!Path::new(&path).exists());
        assert_eq!(
            dry_run.plan(),
            vec![format!("[dry-run] would: write queue state file {path}")]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_set_status_changes_nothing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dry_run = dry();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "done", &dry_run).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set foo status to done"]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn live_add_and_save_take_effect() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let live_run = live();
        let entry = q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live_run,
            )
            .unwrap()
            .unwrap();
        assert_eq!(entry.source, "repology");
        q.save(&live_run).unwrap();
        assert!(Path::new(&path).exists());
        assert!(live_run.plan().is_empty());
        // The first Queue holds the flock; drop it before reopening.
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.find("foo").unwrap().source, "repology");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn entry_carries_target_and_kind() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let live_run = live();
        let entry = q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Security,
                ),
                DedupChecks::none(),
                &live_run,
            )
            .unwrap()
            .unwrap();
        assert_eq!(entry.target, Target::Factory);
        assert_eq!(entry.kind, UpdateKind::Security);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn pending_orders_security_before_routine() {
        // Security (CVE-driven) updates are dispatched before routine
        // version bumps; within a kind, insertion order is kept.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let live_run = live();
        for (pkg, kind) in [
            ("routine-a", UpdateKind::Routine),
            ("routine-b", UpdateKind::Routine),
            ("security-a", UpdateKind::Security),
            ("security-b", UpdateKind::Security),
        ] {
            q.add(
                QueueEntry::new(pkg, "1.9", "2.0", "repology", &Target::Factory, kind),
                DedupChecks::none(),
                &live_run,
            )
            .unwrap();
        }
        let pending: Vec<&str> = q.pending().iter().map(|e| e.package.as_str()).collect();
        assert_eq!(
            pending,
            vec!["security-a", "security-b", "routine-a", "routine-b"]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn old_queue_file_loads_with_factory_routine_defaults() {
        // Queue files without target/kind fields load with
        // Factory / Routine defaults.
        let path = tmp_path();
        let old_json = r#"[{"package": "foo", "factory_version": "1.9", "upstream_version": "2.0", "source": "repology", "status": "pending", "created_at": "1", "updated_at": "1"}]"#;
        fs::write(&path, old_json).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.target, Target::Factory);
        assert_eq!(entry.kind, UpdateKind::Routine);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_security_plan_names_the_kind() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dry_run = dry();
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Security,
                ),
                DedupChecks::none(),
                &dry_run
            )
            .unwrap()
            .is_none());
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: enqueue foo 1.9 -> 2.0 (source: repology) (security)"]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn blocked_then_requeue_twice_updates_in_place() {
        // A blocked entry re-queued twice stays a single entry: the
        // re-add refreshes it in place instead of pushing duplicates
        // (which also made `set_status` act on the wrong entry).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let live_run = live();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live_run,
        )
        .unwrap();
        q.set_status("foo", "blocked", &live_run).unwrap();
        // First re-queue: the blocked entry is refreshed, not duplicated.
        let entry = q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live_run,
            )
            .unwrap()
            .unwrap();
        assert_eq!(entry.upstream_version, "2.1");
        assert_eq!(entry.status, "pending");
        assert_eq!(q.entries().len(), 1);
        // Second re-queue after blocking again: still one entry.
        q.set_status("foo", "blocked", &live_run).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.2",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live_run,
        )
        .unwrap();
        assert_eq!(q.entries().len(), 1);
        assert_eq!(q.find("foo").unwrap().upstream_version, "2.2");
        assert_eq!(q.find("foo").unwrap().status, "pending");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn corrupt_queue_json_is_error() {
        let path = tmp_path();
        fs::write(&path, "not json").unwrap();
        assert!(Queue::open(&path).is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn open_sr_check_error_is_fail_closed() {
        // When the open-SR dedup check itself fails (e.g. the OBS
        // search API 401s without credentials), the package is skipped
        // rather than queued on an unchecked dedup.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let has_sr = |_pkg: &str| -> Result<bool, GeectlError> {
            Err(GeectlError::new(
                ErrorKind::NetworkError,
                "open-SR check failed",
            ))
        };
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: None,
                    has_open_sr: Some(&has_sr)
                },
                &live()
            )
            .unwrap()
            .is_none());
        assert!(q.entries().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn open_sr_check_auth_rejection_fails_add() {
        // An auth rejection from the open-SR check (rotated or expired
        // OBS credentials) propagates out of `add` as an error instead
        // of a per-package skip: with bad credentials every candidate
        // would be skipped one by one and the run would exit 0 with an
        // empty batch. A non-auth failure stays fail-closed (see
        // `open_sr_check_error_is_fail_closed`).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let has_sr = |_pkg: &str| -> Result<bool, GeectlError> {
            Err(GeectlError::new(ErrorKind::AuthFailed, "http status: 401"))
        };
        let err = q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: None,
                    devel_package: None,
                    has_open_sr: Some(&has_sr),
                },
                &live(),
            )
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::AuthFailed);
        assert!(q.entries().is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_update_in_place_prints_decision_writes_nothing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let live_run = live();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live_run,
        )
        .unwrap();
        q.set_status("foo", "done", &live_run).unwrap();
        let dry_run = dry();
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &dry_run
            )
            .unwrap()
            .is_none());
        assert_eq!(q.find("foo").unwrap().upstream_version, "2.0");
        assert_eq!(q.find("foo").unwrap().status, "done");
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: update foo 2.0 -> 2.1 (source: repology)"]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_set_status_invalid_status_is_ok() {
        // In dry-run an invalid status is a would-do, not an error:
        // the guard records the plan and returns Ok.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dry_run = dry();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        assert!(q.set_status("foo", "bogus", &dry_run).is_ok());
        assert_eq!(q.find("foo").unwrap().status, "pending");
        assert_eq!(
            dry_run.plan(),
            vec!["[dry-run] would: set foo status to bogus"]
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reopen_in_same_process_fails_until_dropped() {
        // flock is per file descriptor: a second Queue::open on the
        // same path in one process errors until the first Queue is
        // dropped. This pins the footgun so a future caller sees it.
        let path = tmp_path();
        let q = Queue::open(&path).unwrap();
        let err = match Queue::open(&path) {
            Ok(_) => panic!("second open unexpectedly succeeded"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("cannot lock queue file"),
            "unexpected error: {err}"
        );
        drop(q);
        assert!(Queue::open(&path).is_ok());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn load_compacts_pre_fix_duplicates() {
        // A file can hold several entries per package; opening it
        // keeps only the most recently updated entry, and the next
        // save persists that.
        let path = tmp_path();
        let text = r#"[
          {"package":"foo","factory_version":"1.9","upstream_version":"2.0","source":"repology","status":"pending","target":"factory","kind":"routine","created_at":"100","updated_at":"100"},
          {"package":"bar","factory_version":"1.0","upstream_version":"1.1","source":"repology","status":"pending","target":"factory","kind":"routine","created_at":"100","updated_at":"100"},
          {"package":"foo","factory_version":"2.0","upstream_version":"2.1","source":"repology","status":"done","target":"factory","kind":"routine","created_at":"100","updated_at":"200"}
        ]"#;
        fs::write(&path, text).unwrap();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(q.entries().len(), 2);
        let foo = q.find("foo").unwrap();
        assert_eq!(foo.status, "done");
        assert_eq!(foo.upstream_version, "2.1");
        assert_eq!(foo.updated_at, "200");
        // A save persists the compacted form.
        q.save(&live()).unwrap();
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.entries().len(), 2);
        assert_eq!(q2.find("foo").unwrap().status, "done");
        let _ = fs::remove_file(&path);
    }

    /// Temp files the queue's save step may leave behind for `path`.
    fn orphan_tmps(path: &str) -> Vec<std::path::PathBuf> {
        let dir = std::path::Path::new(path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let base = std::path::Path::new(path)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .map(|n| {
                                let n = n.to_string_lossy();
                                n.starts_with(&format!("{base}.")) && n.ends_with(".tmp")
                            })
                            .unwrap_or(false)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn identical_save_preserves_mtime_and_refreshes_the_merge_baseline() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut daemon = Queue::open(path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.save(&live()).unwrap();

        let mut cli = Queue::open_read(path).unwrap();
        cli.set_status("foo", "blocked", &live()).unwrap();
        assert_eq!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        let stamp = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1234);
        fs::File::open(path).unwrap().set_modified(stamp).unwrap();

        daemon.save(&live()).unwrap();
        assert_eq!(fs::metadata(path).unwrap().modified().unwrap(), stamp);
        assert_eq!(daemon.loaded_mtime, Some(stamp));
        assert_eq!(daemon.loaded_hash, cli.loaded_hash);
        assert_eq!(daemon.find("foo").unwrap().status, "blocked");

        // A second CLI edit must not look like a conflicting daemon edit.
        let mut cli = Queue::open_read(path).unwrap();
        cli.set_status("foo", "pending", &live()).unwrap();
        assert_eq!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        daemon.save(&live()).unwrap();
        assert_eq!(daemon.find("foo").unwrap().status, "pending");
    }

    #[test]
    #[cfg(unix)]
    fn identical_save_replaces_a_symlink() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let other = dir.path().join("other.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.save(&live()).unwrap();
        fs::rename(&path, &other).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        q.save(&live()).unwrap();
        assert!(path.symlink_metadata().unwrap().is_file());
        assert_eq!(fs::read(path).unwrap(), fs::read(other).unwrap());
    }

    #[test]
    fn save_replaces_noncanonical_bytes_and_recreates_a_missing_file() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.save(&live()).unwrap();
        let canonical = fs::read_to_string(&path).unwrap();
        fs::write(&path, canonical.trim_end()).unwrap();
        q.save(&live()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), canonical);
        fs::remove_file(&path).unwrap();
        q.save(&live()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), canonical);
    }

    #[test]
    fn save_leaves_no_orphan_tmp() {
        // Success path: no tmp file remains next to the queue.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.save(&live()).unwrap();
        assert!(orphan_tmps(&path).is_empty());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn decision_rollback_after_merge_preserves_dirty_work_and_baseline() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut queue = Queue::open(path).unwrap();
        add_foo(&mut queue);
        queue.escalate("foo", "needs judgment", &live()).unwrap();
        queue.save(&live()).unwrap();
        let stamps = (queue.loaded_mtime, queue.loaded_hash);
        let baseline = queue.loaded_entries.clone();
        add_entry(&mut queue, "dirty", UpdateKind::Routine);

        let mut cli = Queue::open_read(path).unwrap();
        cli.entries[0].attempts = 2;
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));

        let rollback = queue.decision_rollback();
        queue
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("build:why?", "retry", "tom", None, None),
                &live(),
            )
            .unwrap();
        let error = queue
            .save_with_writer(&live(), |_, text| {
                let mut merged = Queue::empty(path, None);
                merged.load_from_text(text).unwrap();
                let foo = merged.find("foo").unwrap();
                assert_eq!(foo.attempts, 2);
                assert!(foo.handoff_decision.is_some());
                assert!(merged.find("dirty").is_some());
                Err("injected write failure".into())
            })
            .unwrap_err();
        assert_eq!(error.0, "injected write failure");
        assert_ne!(queue.loaded_hash, stamps.1);
        rollback(&mut queue);
        assert_eq!((queue.loaded_mtime, queue.loaded_hash), stamps);
        assert_eq!(queue.loaded_entries, baseline);
        assert_eq!(
            queue.find("foo"),
            baseline.get(&("foo".into(), String::new()))
        );

        // A leaked first merge would look like a local edit and win over the newer CLI value.
        cli.entries[0].attempts = 3;
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        queue.save(&live()).unwrap();
        queue.load().unwrap();
        let foo = queue.find("foo").unwrap();
        assert_eq!(foo.attempts, 3);
        assert_eq!(foo.status, "escalated");
        assert!(foo.handoff_decision.is_none());
        assert!(queue.find("dirty").is_some());
    }

    #[test]
    fn failed_save_cleans_up_its_tmp() {
        // Force the rename to fail (the queue path becomes a directory
        // after opening): the tmp file must not be left behind.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(q.save(&live()).is_err());
        assert!(orphan_tmps(&path).is_empty());
        drop(q);
        let _ = fs::remove_dir(&path);
    }

    #[test]
    fn mark_filed_records_sr_and_counts_today() {
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        assert_eq!(q.srs_filed_today(), 0);
        q.mark_filed("foo", "1400001", &live()).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
        assert_eq!(q.srs_filed_today(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn srs_filed_today_counts_forward_decisions_once_and_ignores_gitea() {
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        assert_eq!(q.srs_filed_today(), 0);
        // A direct filing leaves both an entry sr_id and a `filed`
        // decision for the same id: it counts once.
        q.mark_filed("foo", "1400001", &live()).unwrap();
        q.record_decision(
            DecisionRecord {
                package: "foo".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("1400001".to_string()),
                at: now_iso(),
            },
            &live(),
        );
        assert_eq!(q.srs_filed_today(), 1);
        // A forward filing leaves only the decision: it counts too.
        q.record_decision(
            DecisionRecord {
                package: "bar".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("1400002".to_string()),
                at: now_iso(),
            },
            &live(),
        );
        assert_eq!(q.srs_filed_today(), 2);
        // A Gitea pull request is not an SR: it never counts.
        q.record_decision(
            DecisionRecord {
                package: "baz".to_string(),
                decision: "filed".to_string(),
                landed_id: Some("gitea:pool/baz#3".to_string()),
                at: now_iso(),
            },
            &live(),
        );
        assert_eq!(q.srs_filed_today(), 2);
        // A non-filed decision never counts.
        q.record_decision(
            DecisionRecord {
                package: "qux".to_string(),
                decision: "pending-filing".to_string(),
                landed_id: None,
                at: now_iso(),
            },
            &live(),
        );
        assert_eq!(q.srs_filed_today(), 2);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn srs_filed_today_counts_forward_after_ledger_drain() {
        // A filed forward counts through the durable record
        // mark, not only through the bounded decision ledger — so
        // flooding the ledger past its cap cannot drain it out of
        // today's count.
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let mut reviews = crate::review_queue::ReviewQueue::new(&mut q);
        reviews.upsert(crate::review_queue::ReviewRecord::new(
            "obs:1400002",
            "default",
            "obs",
            "bump bar",
            "someone",
            None,
        ));
        reviews.record_self_filed("default", "obs:1400002", "1400002", now_unix(), &live());
        reviews.save(&live()).unwrap();
        drop(reviews);
        // The forward counts through the record mark alone, with
        // no `filed` decision in the ledger at all.
        assert_eq!(q.srs_filed_today(), 1);
        // Flood the ledger past its cap with later decisions: the
        // forward still counts.
        for i in 0..(DECISION_LEDGER_CAP + 10) {
            q.record_decision(
                DecisionRecord {
                    package: format!("pkg{i}"),
                    decision: "skipped".to_string(),
                    landed_id: None,
                    at: now_iso(),
                },
                &live(),
            );
        }
        assert_eq!(q.srs_filed_today(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn mark_filed_is_dry_run_gated() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.mark_filed("foo", "1400001", &dry()).unwrap();
        // Dry-run changed nothing.
        assert_eq!(q.find("foo").unwrap().status, "pending");
        assert_eq!(q.find("foo").unwrap().sr_id, None);
        assert_eq!(q.srs_filed_today(), 0);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn srs_filed_on_day_counts_only_that_day() {
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        // File foo today, and pretend bar was filed yesterday by moving
        // its filed_at back a day after marking it filed.
        q.mark_filed("foo", "1400001", &live()).unwrap();
        q.mark_filed("bar", "1400002", &live()).unwrap();
        let today = today_day();
        for e in q.entries.iter_mut() {
            if e.package == "bar" {
                let yesterday = e
                    .filed_at
                    .as_ref()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    .saturating_sub(86_400);
                e.filed_at = Some(yesterday.to_string());
            }
        }
        assert_eq!(q.srs_filed_on_day(today), 1);
        assert_eq!(q.srs_filed_on_day(today - 1), 1);
        assert_eq!(q.srs_filed_today(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn is_today_counts_a_future_dated_timestamp() {
        // A parsable future-dated timestamp counts as today's: it
        // is corrupt the same way an unparsable one is, and must
        // not escape the cap — the window is `ts >= day_start`,
        // not the exact day. Yesterday does not count.
        let _clock = crate::observer::PinnedToday::pin();
        let now = now_unix();
        let day_start = now - (now % 86_400);
        assert!(is_today(&(now + 86_400).to_string(), now));
        assert!(is_today(&now.to_string(), now));
        assert!(is_today("not-a-timestamp", now));
        assert!(!is_today(&(day_start - 1).to_string(), now));
    }

    #[test]
    fn store_write_after_filing_does_not_redate_the_filing() {
        // A store write to a filed entry must not move its
        // filing to today. File yesterday (move `filed_at` back a
        // day), then write through `set_source_state_for` — the
        // write bumps `updated_at` to now, but the filing still
        // counts for yesterday, not today.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.mark_filed("foo", "1400001", &live()).unwrap();
        let today = today_day();
        for e in q.entries.iter_mut() {
            if e.package == "foo" {
                let yesterday = e
                    .filed_at
                    .as_ref()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
                    .saturating_sub(86_400);
                e.filed_at = Some(yesterday.to_string());
            }
        }
        assert_eq!(q.srs_filed_on_day(today), 0);
        assert_eq!(q.srs_filed_on_day(today - 1), 1);
        q.set_source_state_for("foo", "", "repology", SourceState::Ok, &live())
            .unwrap();
        assert_eq!(q.srs_filed_on_day(today), 0);
        assert_eq!(q.srs_filed_on_day(today - 1), 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn sr_gate_reserve_release_and_remaining() {
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let factory = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        let gitea = QueueEntry::new(
            "bar",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "16.0".to_string(),
            },
            UpdateKind::Routine,
        );
        let obs_leap = QueueEntry::new(
            "baz",
            "1.9",
            "2.0",
            "repology",
            &Target::Leap {
                version: "15.6".to_string(),
            },
            UpdateKind::Routine,
        );
        // The cap bound is target-derived: a Factory submit and an
        // OBS-routed Leap incident file SRs; a Gitea-routed Leap
        // entry files a pull request the cap does not count.
        assert!(Queue::sr_bound(&factory));
        assert!(Queue::sr_bound(&obs_leap));
        assert!(!Queue::sr_bound(&gitea));
        // One slot: reserving it exhausts the gate, releasing it
        // frees it, and a second reservation while it is held fails.
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        assert!(q.reserve_sr_slot(Some(1), &factory));
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(0));
        assert!(!q.reserve_sr_slot(Some(1), &factory));
        q.release_sr_slot(&factory);
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        // A Gitea filing reserves nothing and its release frees
        // nothing.
        assert!(q.reserve_sr_slot(Some(1), &gitea));
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        q.release_sr_slot(&gitea);
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        // A release with nothing reserved stays put, never underflows.
        q.release_sr_slot(&factory);
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        // A new run starts with none reserved: the reset drops a
        // reservation a failed run left behind (a dispatch error,
        // a deferred filing) instead of shrinking the next run's
        // cap until restart.
        assert!(q.reserve_sr_slot(Some(1), &factory));
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(0));
        q.reset_sr_reservations();
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        // Reservations are run-local: a save and reload drops them,
        // so a restart never inherits a spent slot.
        assert!(q.reserve_sr_slot(Some(1), &factory));
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.sr_slots_remaining(Some(1)), Some(1));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn unlimited_cap_reserves_nothing_and_reports_none() {
        // A 0 daily SR cap is unlimited (None): reservations always
        // succeed and the remaining count is None, never 0.
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let factory = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(q.reserve_sr_slot(None, &factory));
        assert_eq!(q.sr_slots_remaining(None), None);
        assert_eq!(q.cap_remaining(None), None);
    }

    #[test]
    fn cap_remaining_counts_reservations() {
        // The one remaining-cap read is slot-aware: a reserved slot
        // shrinks it, where the old filed-only fold formula would
        // have read the full cap, ignoring the reservations.
        let _clock = crate::observer::PinnedToday::pin();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let factory = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert_eq!(q.cap_remaining(Some(5)), Some(5));
        assert!(q.reserve_sr_slot(Some(5), &factory));
        assert_eq!(q.cap_remaining(Some(5)), Some(4));
        q.release_sr_slot(&factory);
        assert_eq!(q.cap_remaining(Some(5)), Some(5));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn srs_filed_on_day_counts_unparsable_filed_at() {
        // Fail-closed for the cap: an entry carrying an sr_id whose
        // filed_at is unparsable (hand-edited or corrupt row) still
        // counts — a row with an sr_id most plausibly is a filing, and
        // the safe direction for a rate limit is to assume it was
        // filed today rather than to let a corrupt timestamp bypass
        // the cap. An entry with an sr_id but no filed_at never
        // counts through the entry: it is a filing recorded before
        // filed_at existed, and it counts through the `filed`
        // decision the submitter records alongside every filing,
        // never through `updated_at` — a later store write re-dating
        // it would otherwise count it again. An entry without an
        // sr_id never counts.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.mark_filed("foo", "1400001", &live()).unwrap();
        q.mark_filed("bar", "1400002", &live()).unwrap();
        for e in q.entries.iter_mut() {
            if e.package == "foo" {
                e.filed_at = Some("not-a-timestamp".to_string());
            }
            if e.package == "bar" {
                // A legacy row: an sr_id with no filed_at, and an
                // updated_at no store write has re-dated yet — it
                // still must not count through the entry.
                e.filed_at = None;
                e.updated_at = "not-a-timestamp".to_string();
            }
        }
        // An entry without an sr_id never counts, even when its
        // filed_at is equally unparsable: the fail-closed direction
        // applies only to rows that plausibly are filings.
        q.add(
            QueueEntry::new(
                "baz",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        for e in q.entries.iter_mut() {
            if e.package == "baz" {
                e.filed_at = Some("not-a-timestamp".to_string());
            }
        }
        assert_eq!(q.srs_filed_today(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn old_queue_file_loads_without_sr_id_and_cves() {
        // A queue file without sr_id/cves keys loads with
        // None / empty defaults.
        let path = tmp_path();
        let text = "[{\"package\": \"foo\", \"factory_version\": \"1.9\", \"upstream_version\": \"2.0\", \"source\": \"repology\", \"status\": \"pending\", \"target\": \"factory\", \"kind\": \"routine\", \"created_at\": \"1\", \"updated_at\": \"1\"}]";
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.sr_id, None);
        assert!(entry.cves.is_empty());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn day_of_epoch_is_utc_days() {
        assert_eq!(day_of_epoch(0), 0);
        assert_eq!(day_of_epoch(86_399), 0);
        assert_eq!(day_of_epoch(86_400), 1);
    }

    #[test]
    fn day_start_and_day_key_and_parse_day_round_trip() {
        assert_eq!(day_start(0), 0);
        assert_eq!(day_start(86_399), 0);
        assert_eq!(day_start(86_400), 86_400);
        assert_eq!(day_key(0), "1970-01-01");
        assert_eq!(day_key(1_700_000_000), "2023-11-14");
        assert_eq!(
            parse_day(&day_key(1_700_000_000)),
            Some(day_start(1_700_000_000))
        );
        assert_eq!(parse_day("2026-13-01"), None);
        assert_eq!(parse_day("2026-02-30"), None);
        assert_eq!(parse_day("2024-02-29"), Some(day_start(1_709_164_800)));
        assert_eq!(parse_day("2023-02-29"), None);
        assert_eq!(parse_day("2026-12"), None);
        assert_eq!(parse_day("not-a-date"), None);
        assert_eq!(parse_day("2026-12-11T00:00:00Z"), None);
        assert_eq!(parse_day("1960-01-01"), None);
        assert_eq!(parse_day("10000-01-01"), None);
    }

    #[test]
    fn refresh_clears_sr_id_and_takes_new_cves() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let sec = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Security,
        )
        .with_cves(vec!["CVE-2026-12345".to_string()]);
        q.add(sec, DedupChecks::none(), &live()).unwrap();
        q.mark_filed("foo", "1400001", &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().sr_id.as_deref(), Some("1400001"));
        // A newer upstream version refreshes the entry in place: the
        // old SR id is cleared and the new CVEs replace the old ones.
        let refreshed = q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Security,
                )
                .with_cves(vec!["CVE-2026-99999".to_string()]),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.status, "pending");
        assert_eq!(refreshed.sr_id, None);
        assert_eq!(refreshed.cves, vec!["CVE-2026-99999".to_string()]);
        // The cleared SR id does not count toward the daily cap.
        assert_eq!(q.srs_filed_today(), 0);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn refresh_clears_action_intent() {
        // A newer upstream version refreshes the entry in place:
        // the old version's action intent names the old version's
        // filing, so it must not survive — without the clear the
        // submitter escalates the new version as a duplicate
        // without filing. The intent reaches the refresh on a
        // blocked entry: the block clears the lock but not the
        // intent.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR 1401757 for foo", &live())
            .unwrap();
        q.set_status("foo", "blocked", &live()).unwrap();
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        let refreshed = q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.status, "pending");
        assert_eq!(refreshed.action_intent, None);
        assert_eq!(q.find("foo").unwrap().action_intent, None);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn refresh_clears_wait_state() {
        // A refresh is a new update: the old wait (a QUEUED-STUCK
        // next check far in the future) must not survive it, or the
        // new update would skip its own update cycle on the old
        // schedule.
        use crate::waits::{BuildWaitVerdict, WaitState};
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::QueuedStuck,
                next_check_at: 999999,
                reason: "only scheduled cells left for foo for 30+ minutes".to_string(),
                recorded_at: 1000,
            },
            &live(),
        )
        .unwrap();
        assert!(q.find("foo").unwrap().wait.is_some());
        q.set_status("foo", "done", &live()).unwrap();
        let refreshed = q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.wait, None);
        assert_eq!(refreshed.status, "pending");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalate_persists_reason_and_timestamp() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.escalate("foo", "devel version check failed for foo: boom", &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(
            entry.escalation_reason.as_deref(),
            Some("devel version check failed for foo: boom")
        );
        assert!(entry.escalated_at.is_some());
        // It survives a save + reload (triage does not need stdout).
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(
            entry.escalation_reason.as_deref(),
            Some("devel version check failed for foo: boom")
        );
        assert!(entry.escalated_at.is_some());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    fn handoff_record() -> HandoffRecord {
        HandoffRecord::new(
            HandoffKind::Llm,
            "build",
            HandoffProgress::default(),
            vec!["ran the OBS build".to_string()],
            "is this build failure mechanical?",
            "build log line 42",
            1,
            "dispatcher",
            Some(3000),
        )
    }

    fn add_foo(q: &mut Queue) {
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
    }

    #[test]
    fn escalate_with_handoff_attaches_the_record() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        let stored = entry.handoff.as_ref().unwrap();
        assert_eq!(stored.kind, HandoffKind::Llm);
        assert_eq!(stored.step, "build");
        assert_eq!(
            stored.fingerprint,
            "build:is this build failure mechanical?"
        );
        assert_eq!(stored.time_remaining_secs, Some(3000));
        // It survives a save + reload.
        q.save(&live()).unwrap();
        drop(q);
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(
            q.find("foo").unwrap().handoff.as_ref().unwrap().step,
            "build"
        );
        // An escalation without its own record keeps the stored one.
        q.escalate("foo", "still needs judgment", &live()).unwrap();
        assert_eq!(
            q.find("foo").unwrap().handoff.as_ref().unwrap().step,
            "build"
        );
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_stuck_handoff_parks_with_the_record() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "dispatcher", now_unix(), &live())
            .unwrap();
        q.record_stuck_handoff("foo", handoff_record(), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        assert_eq!(entry.handoff.as_ref().unwrap().step, "build");
        // Unknown package errors; dry-run changes nothing.
        assert!(q
            .record_stuck_handoff("nope", handoff_record(), &live())
            .is_err());
        q.record_stuck_handoff("foo", handoff_record(), &dry())
            .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_stuck_handoff_clears_stale_pending_filing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        assert!(q.find("foo").unwrap().pending_filing.is_some());
        q.record_stuck_handoff("foo", handoff_record(), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn new_stuck_handoff_clears_stale_decision() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                &fingerprint,
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &live(),
        )
        .unwrap();
        assert!(q.find("foo").unwrap().handoff_decision.is_some());
        // A new stuck handoff answers a new unknown: the decision
        // answering the previous one does not survive it.
        let second = HandoffRecord::new(
            HandoffKind::Llm,
            "build",
            HandoffProgress::default(),
            vec!["ran the OBS build".to_string()],
            "is this second build failure mechanical?",
            "build log line 99",
            1,
            "dispatcher",
            Some(3000),
        );
        q.record_stuck_handoff("foo", second, &live()).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(
            entry.handoff.as_ref().unwrap().fingerprint,
            "build:is this second build failure mechanical?"
        );
        assert_eq!(entry.handoff_decision, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalate_with_new_handoff_clears_stale_decision() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                &fingerprint,
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &live(),
        )
        .unwrap();
        // An escalation without its own record keeps the stored
        // record and the decision answering it.
        q.escalate("foo", "still needs judgment", &live()).unwrap();
        assert!(q.find("foo").unwrap().handoff_decision.is_some());
        // A new handoff answers a new unknown: the decision
        // answering the previous one does not survive it.
        let second = HandoffRecord::new(
            HandoffKind::Llm,
            "build",
            HandoffProgress::default(),
            vec!["ran the OBS build".to_string()],
            "is this second build failure mechanical?",
            "build log line 99",
            1,
            "dispatcher",
            Some(3000),
        );
        q.escalate_with_handoff(
            "foo",
            "second failure needs judgment",
            Some(second),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(
            entry.handoff.as_ref().unwrap().fingerprint,
            "build:is this second build failure mechanical?"
        );
        assert_eq!(entry.handoff_decision, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_unparks_on_matching_fingerprint() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                &fingerprint,
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert_eq!(entry.escalation_reason, None);
        assert_eq!(entry.escalated_at, None);
        let decision = entry.handoff_decision.as_ref().unwrap();
        assert_eq!(decision.decision, "mechanical: retry the build");
        assert_eq!(decision.decided_by, "tom");
        // The record stays attached for the resumed worker, and the
        // unpark survives a save + reload.
        assert_eq!(entry.handoff.as_ref().unwrap().step, "build");
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        assert_eq!(
            q.find("foo")
                .unwrap()
                .handoff_decision
                .as_ref()
                .unwrap()
                .decision,
            "mechanical: retry the build"
        );
        drop(q);
        let _ = fs::remove_file(&path);
    }

    /// Build a testing-held entry for `foo`: pending, testing-marked,
    /// carrying a pending filing. Returns the testing-review
    /// fingerprint for the filing's tree.
    fn add_testing_held(q: &mut Queue) -> String {
        add_pending_entry(q, "foo");
        q.mark_testing_for("foo", "", &live()).unwrap();
        q.find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present")
    }

    #[test]
    fn record_handoff_decision_testing_approve_records_without_unparking() {
        // An approve for a held filing records on the already-pending
        // entry: no status change, the filing stays, and the call
        // reports false (nothing was unparked).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        let unparked = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
        assert!(!unparked);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(entry.testing);
        assert!(entry.testing_review_approved());
        let decision = entry.handoff_decision.as_ref().unwrap();
        assert_eq!(decision.decision, "approve");
        assert_eq!(decision.decided_by, "tom");
        // The approval survives a save + reload.
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        assert!(q.find("foo").unwrap().testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_testing_decline_records_feedback() {
        // A decline is feedback, never an approval: the decision text
        // stays on the entry for the resumed worker, and the filing
        // stays held.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        let unparked = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(
                    &fingerprint,
                    "rework the bump: version is wrong",
                    "tom",
                    None,
                    None,
                ),
                &live(),
            )
            .unwrap();
        assert!(!unparked);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(!entry.testing_review_approved());
        assert_eq!(
            entry.handoff_decision.as_ref().unwrap().decision,
            "rework the bump: version is wrong"
        );
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_testing_wrong_fingerprint_errors() {
        // A decision for another tree never lands on a held filing:
        // the error names the mismatch and nothing changes.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let _fingerprint = add_testing_held(&mut q);
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("testing-review:deadbeef", "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("does not match the testing review"));
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff_decision.is_none());
        assert!(entry.pending_filing.is_some());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_testing_mismatch_falls_through_to_a_held_forward() {
        // A decision whose fingerprint misses the entry's testing
        // review may still answer a held forward for the same
        // package: the forward fallback runs before the mismatch
        // errors. Without a held forward the mismatch still
        // errors (see ..._wrong_fingerprint_errors).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let entry_fingerprint = add_testing_held(&mut q);
        q.reviews_mut().push(held_forward_record());
        let forward_fingerprint = q.reviews()[0]
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        assert_ne!(forward_fingerprint, entry_fingerprint);
        assert!(!q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&forward_fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap());
        assert!(q.reviews()[0].testing_review_approved());
        // The entry's own review is untouched by the forward decision.
        let entry = q.find("foo").unwrap();
        assert!(entry.handoff_decision.is_none());
        assert!(entry.pending_filing.is_some());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_answers_a_refused_forward_with_a_fingerprint() {
        // A decision for a refusal-only forward records
        // on the review record once the record carries a
        // fingerprint — a forward has no queue entry to decide
        // on, and the refusal alone must not make it undecidable.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let mut refused = held_forward_record();
        refused.testing_held = false;
        refused.testing_hold_refused = true;
        q.reviews_mut().push(refused);
        let fingerprint = q.reviews()[0]
            .testing_review_fingerprint()
            .expect("refused with a snapshot");
        assert!(!q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap());
        assert!(q.reviews()[0].testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_testing_requires_a_held_filing() {
        // A pending entry that is not testing-held takes no testing
        // decision: without the testing mark and filing it falls
        // through to the escalated path and errors there.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("testing-review:deadbeef", "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("not escalated"));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    fn held_forward_record() -> ReviewRecord {
        // A review record whose forward the submitter held in a
        // testing run: the snapshot gives it a forward
        // fingerprint to decide on, and the binding gives it the
        // forward package (`foo`) the decision lookup scopes by.
        let mut record = ReviewRecord::new(
            "obs:123",
            "default",
            "obs",
            "bump foo",
            "someone",
            Some(crate::review_queue::ReviewBinding {
                source_repository: "home:alice:branches:devel:foo/foo".to_string(),
                source_commit: Some("abc".to_string()),
                target_repository: "devel:foo/foo".to_string(),
                target_commit: Some("def".to_string()),
            }),
        );
        record.signal_snapshot = Some(
            serde_json::to_value(crate::review_queue::SignalSnapshot::unknown(vec![]))
                .expect("snapshot serializes"),
        );
        record.ruleset_version = Some("1".to_string());
        record.testing_held = true;
        record
    }

    #[test]
    fn record_handoff_decision_answers_a_held_forward() {
        // A decision for a held forward records on the
        // review record — a forward has no queue entry to decide
        // on. A wrong fingerprint errors, and a dry-run decision
        // changes nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.reviews_mut().push(held_forward_record());
        let fingerprint = q.reviews()[0]
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("testing-review:deadbeef", "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("no queue entry"), "{err:?}");
        assert!(!q.reviews()[0].testing_review_approved());
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry(),
            )
            .is_ok());
        assert!(!q.reviews()[0].testing_review_approved());
        assert!(!q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap());
        assert!(q.reviews()[0].testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_falls_through_to_a_held_forward() {
        // An entry in no decidable state does not block the
        // forward arm — a done entry for the package falls through
        // to the held forward on the record.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.reviews_mut().push(held_forward_record());
        let fingerprint = q.reviews()[0]
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        q.mark_filed_for("foo", "", "1", &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "done");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(q.reviews()[0].testing_review_approved());
        assert_eq!(q.find("foo").unwrap().status, "done");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_forward_lookup_scopes_by_package() {
        // Fix round: the forward lookup matches the CLI package
        // as well as the fingerprint — a decision for another
        // package never lands on this forward, even with the
        // right fingerprint. A mistyped package errors instead
        // of recording on an unrelated forward.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.reviews_mut().push(held_forward_record());
        let fingerprint = q.reviews()[0]
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        let err = q
            .record_handoff_decision(
                "bar",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("no queue entry"), "{err:?}");
        assert!(!q.reviews()[0].testing_review_approved());
        // The right package still records.
        assert!(!q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap());
        assert!(q.reviews()[0].testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_answers_an_ocr_review_handoff() {
        // A decision for a parked ocr-review handoff records
        // on the entry — the waiver for a GO-with-nits verdict. A
        // wrong fingerprint errors, and a dry-run decision changes
        // nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let tree = "a".repeat(64);
        let entry = q.find("foo").unwrap().clone();
        let handoff = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            OCR_REVIEW_STEP,
            vec![],
            &tree,
            "foo.changes:3 (Nit)",
            None,
        );
        let fingerprint = handoff.fingerprint.clone();
        q.record_stuck_handoff_for("foo", "", handoff, &live())
            .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("ocr-review:deadbeef", "approve", "tom", None, None),
                &live(),
            )
            .is_err());
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry(),
            )
            .is_ok());
        assert_eq!(q.find("foo").unwrap().handoff_decision, None);
        assert!(!q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap());
        assert_eq!(
            q.find("foo")
                .unwrap()
                .handoff_decision
                .as_ref()
                .unwrap()
                .decision,
            "approve"
        );
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_ignores_a_non_ocr_review_handoff() {
        // The OCR arm answers only an ocr-review handoff —
        // a decision for another step's parked handoff falls
        // through to the not-escalated error instead of recording
        // a waiver against the wrong unknown.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let entry = q.find("foo").unwrap().clone();
        let handoff = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            vec![],
            "the build failed",
            "build log line 42",
            None,
        );
        let fingerprint = handoff.fingerprint.clone();
        q.record_stuck_handoff_for("foo", "", handoff, &live())
            .unwrap();
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("not escalated"), "{err:?}");
        assert_eq!(q.find("foo").unwrap().handoff_decision, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_ocr_arm_requires_pending() {
        // The OCR-review arm answers only a pending
        // entry. `mark_filed` retains the handoff, so a replayed
        // decision on a done entry must not mutate its decision
        // slot, and one on an in-progress entry must not record
        // mid-run. Both error like a non-escalated entry instead.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let tree = "a".repeat(64);
        let entry = q.find("foo").unwrap().clone();
        let handoff = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            OCR_REVIEW_STEP,
            vec![],
            &tree,
            "foo.changes:3 (Nit)",
            None,
        );
        let fingerprint = handoff.fingerprint.clone();
        q.record_stuck_handoff_for("foo", "", handoff, &live())
            .unwrap();
        // Done: the filing landed, the handoff is retained, the
        // decision must not land.
        q.mark_filed_for("foo", "", "1", &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "done");
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("not escalated"), "{err:?}");
        assert_eq!(q.find("foo").unwrap().handoff_decision, None);
        // In progress: a decision must not record mid-run.
        q.set_status_for("foo", "", "in_progress", &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "in_progress");
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("not escalated"), "{err:?}");
        assert_eq!(q.find("foo").unwrap().handoff_decision, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_testing_dry_run_changes_nothing() {
        // A valid testing decision in dry-run logs the would-do and
        // changes nothing, like the escalated path.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        let dry = DryRun::new(true);
        let unparked = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &dry,
            )
            .unwrap();
        assert!(!unparked);
        assert!(q.find("foo").unwrap().handoff_decision.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_approve_with_clean_go_bumps_graduation_streak() {
        // An approve on a clean-GO run counts: the streak climbs
        // one per consecutive approved run — each run a new filing
        // with a new tree.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        assert_eq!(approve_next_run(&mut q, &"b".repeat(64), go_verdict), 2);
        let _ = fs::remove_file(&path);
    }

    /// Approve a next run for `foo`: replace the pending filing
    /// with a new tree, record its verdict, approve it. A second
    /// run is a new filing — approving the same filing twice is a
    /// replay, not a second run.
    fn approve_next_run(q: &mut Queue, tree: &str, verdict: fn(&str) -> OcrVerdict) -> u32 {
        let mut filing = pending_filing();
        filing.tree = tree.to_string();
        q.record_pending_filing("foo", filing, &live())
            .expect("next filing records");
        q.record_ocr_verdict("foo", "", verdict(tree), tree, &live())
            .expect("verdict records");
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .expect("approve records");
        q.find("foo").unwrap().testing_graduation_streak
    }

    #[test]
    fn testing_replayed_approve_does_not_inflate_streak() {
        // One clean-GO run is one streak step, however many times
        // the operator re-runs the same decide: a replayed approve
        // for the same filing's fingerprint counts nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        for _ in 0..2 {
            q.record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap();
            assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_mixed_case_approve_bumps_streak() {
        // The streak is_approve in record_handoff_decision
        // folds case like testing_review_approved — "Approve" on a
        // clean GO bumps the streak instead of resetting it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        let tree = q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .expect("filing present")
            .tree
            .clone();
        q.record_ocr_verdict("foo", "", go_verdict(&tree), &tree, &live())
            .expect("verdict records");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "Approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn has_recorded_approve_for_folds_case() {
        // The one "recorded approve for this fingerprint"
        // predicate folds case — a capitalized `Approve` recorded
        // for the fingerprint counts, while a non-approve value or
        // a fingerprint for another tree does not.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let mut entry = q.find("foo").unwrap().clone();
        assert!(!entry.has_recorded_approve_for("fp"));
        entry.handoff_decision = Some(HandoffDecision::new("fp", "Approve", "tom", None, None));
        assert!(entry.has_recorded_approve_for("fp"));
        assert!(!entry.has_recorded_approve_for("other"));
        entry.handoff_decision = Some(HandoffDecision::new("fp", "APPROVE", "tom", None, None));
        assert!(entry.has_recorded_approve_for("fp"));
        entry.handoff_decision = Some(HandoffDecision::new("fp", "rework", "tom", None, None));
        assert!(!entry.has_recorded_approve_for("fp"));
        entry.handoff_decision = None;
        assert!(!entry.has_recorded_approve_for("fp"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_hold_withholds_needs_a_hold_and_no_release() {
        // The one hold-release rule — a hold withholds
        // while it is recorded and no approval or graduation
        // release lifts it.
        assert!(testing_hold_withholds(true, false, false));
        assert!(!testing_hold_withholds(false, false, false));
        assert!(!testing_hold_withholds(true, true, false));
        assert!(!testing_hold_withholds(true, false, true));
        assert!(!testing_hold_withholds(true, true, true));
    }

    #[test]
    fn testing_hold_applies_follows_graduation() {
        // The one "will this filing be held" predicate —
        // a testing run holds an unreviewed filing, and graduation
        // exempts it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let mut entry = q.find("foo").unwrap().clone();
        assert!(!entry.testing_hold_applies(false));
        assert!(entry.testing_hold_applies(true));
        entry.testing_graduated = true;
        assert!(!entry.testing_hold_applies(true));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn replayed_capitalized_approve_does_not_inflate_streak() {
        // The replay guard reads the shared predicate, so a
        // capitalized `Approve` recorded for the fingerprint counts
        // as an approve — re-approving the same clean-GO run does
        // not bump the streak again.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        q.entries
            .iter_mut()
            .find(|entry| entry.package == "foo")
            .expect("foo entry")
            .handoff_decision = Some(HandoffDecision::new(
            &fingerprint,
            "Approve",
            "tom",
            None,
            None,
        ));
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_replayed_mixed_case_approve_does_not_inflate_streak() {
        // The replay guard already_approved folds case — a
        // re-run of the same approve in a different casing is the
        // same approve, not a new streak step.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        let tree = q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .expect("filing present")
            .tree
            .clone();
        q.record_ocr_verdict("foo", "", go_verdict(&tree), &tree, &live())
            .expect("verdict records");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "Approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        for value in ["approve", "APPROVE"] {
            q.record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, value, "tom", None, None),
                &live(),
            )
            .unwrap();
            assert_eq!(
                q.find("foo").unwrap().testing_graduation_streak,
                1,
                "{value:?} re-run must not count again"
            );
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_review_declined_ignores_case_variants_of_approve() {
        // Case folds in testing_review_declined like
        // testing_review_approved — "Approve" is an approve, never
        // a decline, so it is neither approved-and-declined nor a
        // refusal of the tree.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        for value in ["Approve", "APPROVE"] {
            q.record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, value, "tom", None, None),
                &live(),
            )
            .unwrap();
            assert!(
                !q.find("foo").unwrap().testing_review_declined(),
                "{value:?} is an approve, not a decline"
            );
        }
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "rework the bump", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(q.find("foo").unwrap().testing_review_declined());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn no_go_clears_stale_mixed_case_approve() {
        // The stale-approve clear in record_ocr_verdict
        // folds case — a stored "Approve" is cleared by a NO-GO
        // just like a stored "approve", so a re-approve after a
        // fresh clean GO counts instead of reading as a replay.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        let tree = q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .expect("filing present")
            .tree
            .clone();
        q.record_ocr_verdict("foo", "", go_verdict(&tree), &tree, &live())
            .expect("verdict records");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "Approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        q.record_ocr_verdict("foo", "", no_go_verdict(&tree), &tree, &live())
            .expect("NO-GO records");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.testing_graduation_streak, 0);
        assert!(entry.handoff_decision.is_none());
        assert!(!entry.testing_review_approved());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn graduation_decision_does_not_inflate_streak() {
        // HIGH 1 (plusky round 1): a graduation "not yet" must not
        // disturb the replay guard — the approve it overwrote made
        // the same clean-GO run count twice. The graduation answer
        // lives in its own slot now, so approve, "not yet", approve
        // of the same tree is one streak step, not two.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        let graduated = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "not yet", "tom", None, None),
                None,
                &live(),
            )
            .unwrap();
        assert!(!graduated);
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        assert_eq!(
            q.find("foo")
                .unwrap()
                .handoff_decision
                .as_ref()
                .unwrap()
                .decision,
            "approve"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn no_go_clears_stale_approve_for_re_approve() {
        // A NO-GO breaks the run the recorded approve counted: the
        // stale approve is cleared, so a re-approve after a fresh
        // clean GO counts instead of reading as a replay. While the
        // NO-GO stands the entry is not approved — the filing stays
        // held.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let tree = q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .expect("filing present")
            .tree
            .clone();
        q.record_ocr_verdict("foo", "", no_go_verdict(&tree), &tree, &live())
            .expect("NO-GO records");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.testing_graduation_streak, 0);
        assert!(entry.handoff_decision.is_none());
        assert!(!entry.testing_review_approved());
        q.record_ocr_verdict("foo", "", go_verdict(&tree), &tree, &live())
            .expect("GO records");
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_review_declined_needs_non_approve_and_matching_fingerprint() {
        // The refusal rule, pinned directly: only a non-approve
        // value with the filing's own fingerprint declines. An
        // approve never declines, and a decline for an old tree
        // declines nothing once a new filing arrives.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        assert!(!q.find("foo").unwrap().testing_review_declined());
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(!q.find("foo").unwrap().testing_review_declined());
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "rework the bump", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(q.find("foo").unwrap().testing_review_declined());
        // A new filing voids the decline: the refusal answered
        // the old tree, not this one.
        let mut filing = pending_filing();
        filing.tree = "c".repeat(64);
        q.record_pending_filing("foo", filing, &live())
            .expect("next filing records");
        assert!(!q.find("foo").unwrap().testing_review_declined());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_approve_with_nits_does_not_bump_streak() {
        // A GO with nits does not count — it waits for the fix
        // loop. The streak stays put, it does not reset either.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_with_nits_verdict), 0);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_approve_without_verdict_does_not_bump_streak() {
        // No verdict, no proof of a clean GO: the approve files
        // the filing but counts nothing toward graduation.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 0);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_decline_resets_graduation_streak() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        assert_eq!(approve_next_run(&mut q, &"b".repeat(64), go_verdict), 2);
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "rework the bump", "tom", None, None),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.testing_graduation_streak, 0);
        assert!(!entry.testing_review_approved());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn graduation_streak_transitions_live_on_the_entry() {
        // The streak transitions are entry methods — a
        // decline or NO-GO resets through reset_graduation_streak
        // and a clean-GO approve bumps through
        // bump_graduation_streak — so the decide path and the
        // verdict path share the one transition instead of each
        // spelling a bare assignment.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let mut entry = q.find("foo").unwrap().clone();
        entry.bump_graduation_streak();
        entry.bump_graduation_streak();
        assert_eq!(entry.testing_graduation_streak, 2);
        entry.reset_graduation_streak();
        assert_eq!(entry.testing_graduation_streak, 0);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_refused_decision_leaves_graduation_streak() {
        // The streak/tail composition: the tail's
        // dry-run gate refuses the record, so the streak must not
        // move — a refused approve bumps nothing, a refused decline
        // resets nothing. The streak inputs are read before the
        // tail, the streak itself only after it allows the record.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let fingerprint = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        let dry = DryRun::new(true);
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &dry,
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "rework the bump", "tom", None, None),
            &dry,
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().testing_graduation_streak, 1);
        assert_eq!(
            q.find("foo")
                .unwrap()
                .handoff_decision
                .as_ref()
                .unwrap()
                .decision,
            "approve"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ocr_no_go_verdict_resets_graduation_streak() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let tree = q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .expect("filing present")
            .tree
            .clone();
        q.record_ocr_verdict("foo", "", no_go_verdict(&tree), &tree, &live())
            .expect("NO-GO records");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.testing_graduation_streak, 0);
        assert_eq!(
            entry.ocr_verdict.as_ref().unwrap().kind(),
            OcrVerdictKind::NoGo
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn graduation_eligibility_follows_threshold() {
        // The predicate, pinned directly: the default is one
        // clean GO; a configured count needs that many; an already
        // graduated package is never eligible again.
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(!entry.testing_graduation_eligible(None));
        assert!(!entry.testing_graduation_eligible(Some(3)));
        entry.testing_graduation_streak = 1;
        assert!(entry.testing_graduation_eligible(None));
        assert!(!entry.testing_graduation_eligible(Some(3)));
        entry.testing_graduation_streak = 3;
        assert!(entry.testing_graduation_eligible(Some(3)));
        entry.testing_graduated = true;
        assert!(!entry.testing_graduation_eligible(None));
        assert!(!entry.testing_graduation_eligible(Some(3)));
    }

    #[test]
    fn record_graduation_decision_approves_when_eligible() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        let graduated = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &live(),
            )
            .unwrap();
        assert!(graduated);
        let entry = q.find("foo").unwrap();
        assert!(entry.testing_graduated);
        // The graduation answer lives in its own slot: the
        // filing-review approve stays put, so the entry still
        // reads as approved (the dispatcher skips the re-run and
        // the submitter files it) and a later graduation answer
        // can never overwrite the review.
        assert_eq!(
            entry.graduation_decision.as_ref().unwrap().decision,
            "approve"
        );
        assert_eq!(
            entry.graduation_decision.as_ref().unwrap().fingerprint,
            graduation
        );
        assert_eq!(entry.handoff_decision.as_ref().unwrap().decision, "approve");
        assert!(entry.testing_review_approved());
        // The graduation survives a save + reload.
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert!(entry.testing_graduated);
        assert_eq!(
            entry.graduation_decision.as_ref().unwrap().decision,
            "approve"
        );
        assert!(entry.testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_graduation_decision_accepts_case_variants() {
        // Case folds in record_graduation_decision like
        // testing_review_approved — "Approve", "APPROVE", and any
        // other casing of `approve` graduate too. Only the exact
        // word (case-insensitively) graduates — "approved" is
        // feedback, like the review rule.
        for value in ["Approve", "APPROVE", "aPpRoVe"] {
            let path = tmp_path();
            let mut q = Queue::open(&path).unwrap();
            assert_eq!(approve_held(&mut q, go_verdict), 1);
            let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
            let graduated = q
                .record_graduation_decision(
                    "foo",
                    HandoffDecision::new(&graduation, value, "tom", None, None),
                    None,
                    &live(),
                )
                .unwrap();
            assert!(graduated, "{value:?} should graduate");
            let entry = q.find("foo").unwrap();
            assert!(entry.testing_graduated);
            assert_eq!(entry.graduation_decision.as_ref().unwrap().decision, value);
            drop(q);
            let _ = fs::remove_file(&path);
        }
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        let graduated = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approved", "tom", None, None),
                None,
                &live(),
            )
            .unwrap();
        assert!(!graduated);
        assert!(!q.find("foo").unwrap().testing_graduated);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_graduation_decision_refuses_when_not_eligible() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_testing_held(&mut q);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        let err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("not eligible"), "{err:?}");
        assert!(err.0.contains("0 of 1"), "{err:?}");
        // A Some(0) threshold enforces 1 (like eligibility) and
        // reports 1, never "0 of 0".
        let err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                Some(0),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("not eligible"), "{err:?}");
        assert!(err.0.contains("0 of 1"), "{err:?}");
        // The eligibility check runs before the dry-run gate, so a
        // dry-run decision for an ineligible package errors too.
        let dry = DryRun::new(true);
        let err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry,
            )
            .unwrap_err();
        assert!(err.0.contains("not eligible"), "{err:?}");
        let entry = q.find("foo").unwrap();
        assert!(!entry.testing_graduated);
        assert!(entry.handoff_decision.is_none());
        assert!(entry.graduation_decision.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_graduation_decision_decline_records_without_graduating() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        let graduated = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "not yet", "tom", None, None),
                None,
                &live(),
            )
            .unwrap();
        assert!(!graduated);
        let entry = q.find("foo").unwrap();
        assert!(!entry.testing_graduated);
        assert_eq!(entry.testing_graduation_streak, 1);
        // The "not yet" answers the graduation question only: the
        // recorded review approve stays in the filing-review slot,
        // so a later approve of the same tree still reads as a
        // replay, not a new streak step.
        assert_eq!(
            entry.graduation_decision.as_ref().unwrap().decision,
            "not yet"
        );
        assert_eq!(entry.handoff_decision.as_ref().unwrap().decision, "approve");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_graduation_decision_wrong_fingerprint_errors() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let review = q
            .find("foo")
            .unwrap()
            .testing_review_fingerprint()
            .expect("filing present");
        let err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&review, "approve", "tom", None, None),
                None,
                &live(),
            )
            .unwrap_err();
        assert!(
            err.0.contains("does not match the graduation fingerprint"),
            "{err:?}"
        );
        assert!(!q.find("foo").unwrap().testing_graduated);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_graduation_decision_already_graduated_errors() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        q.record_graduation_decision(
            "foo",
            HandoffDecision::new(&graduation, "approve", "tom", None, None),
            None,
            &live(),
        )
        .unwrap();
        let err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("already graduated"), "{err:?}");
        // A non-approve is refused the same way: it must not
        // overwrite the recorded graduation answer (the audit
        // trail) while the package still files live.
        let err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "not yet", "tom", None, None),
                None,
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("already graduated"), "{err:?}");
        let entry = q.find("foo").unwrap();
        assert!(entry.testing_graduated);
        assert_eq!(
            entry.graduation_decision.as_ref().unwrap().decision,
            "approve"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_graduation_decision_dry_run_changes_nothing() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        // The approve that built the streak is already recorded;
        // the dry-run graduation must leave it exactly as it was.
        let before = q
            .find("foo")
            .unwrap()
            .handoff_decision
            .as_ref()
            .unwrap()
            .clone();
        let dry = DryRun::new(true);
        let graduated = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry,
            )
            .unwrap();
        assert!(!graduated);
        let entry = q.find("foo").unwrap();
        assert!(!entry.testing_graduated);
        assert_eq!(entry.handoff_decision.as_ref().unwrap(), &before);
        assert!(entry.graduation_decision.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn refresh_preserves_graduation_streak_and_flag() {
        // Graduation is per package across updates: a refresh for a
        // newer version drops the old filing, mark and decision, but
        // the streak and the graduation survive — a graduated
        // package does not un-graduate on a new update.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        q.record_graduation_decision(
            "foo",
            HandoffDecision::new(&graduation, "approve", "tom", None, None),
            None,
            &live(),
        )
        .unwrap();
        // A pending entry never refreshes, so the entry is escalated
        // first — the refresh path the testing mark itself uses.
        q.escalate_with_handoff("foo", "build failure needs judgment", None, &live())
            .unwrap();
        let refreshed = q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.testing_graduation_streak, 1);
        assert!(refreshed.testing_graduated);
        assert_eq!(
            refreshed.graduation_decision.as_ref().unwrap().decision,
            "approve"
        );
        assert!(refreshed.pending_filing.is_none());
        assert!(!refreshed.testing);
        assert!(refreshed.handoff_decision.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn graduation_fields_default_on_old_queue_files() {
        // Queue files written before these fields existed load with
        // a zero streak and ungraduated, like every other
        // serde-default field.
        let legacy = tmp_path();
        fs::write(
            &legacy,
            r#"{"entries":[{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"pending","created_at":"0","updated_at":"0"}]}"#,
        )
        .unwrap();
        let q = Queue::open(&legacy).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.testing_graduation_streak, 0);
        assert!(!entry.testing_graduated);
        assert!(entry.graduation_decision.is_none());
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn testing_review_approved_needs_approve_and_matching_fingerprint() {
        // The approval rule, pinned directly: only the `approve`
        // value (any casing, see
        // `testing_review_approved_accepts_case_variants`) with the
        // filing's own fingerprint approves.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        assert!(!q.find("foo").unwrap().testing_review_approved());
        // A decline with the right fingerprint is feedback, not approval.
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "decline", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(!q.find("foo").unwrap().testing_review_approved());
        // An approve with the wrong fingerprint never records.
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("testing-review:deadbeef", "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("does not match the testing review"));
        assert!(!q.find("foo").unwrap().testing_review_approved());
        // An approve with the filing's own fingerprint approves.
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(q.find("foo").unwrap().testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_review_approved_accepts_case_variants() {
        // Operator free text: `Approve`, `APPROVE`, and any other
        // casing of `approve` approve too. Only the exact word
        // (case-insensitively) approves — `approved` is feedback.
        for value in ["Approve", "APPROVE", "aPpRoVe"] {
            let path = tmp_path();
            let mut q = Queue::open(&path).unwrap();
            let fingerprint = add_testing_held(&mut q);
            q.record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, value, "tom", None, None),
                &live(),
            )
            .unwrap();
            assert!(
                q.find("foo").unwrap().testing_review_approved(),
                "{value:?} should approve"
            );
            drop(q);
            let _ = fs::remove_file(&path);
        }
        // A near-miss is still feedback, never an approval.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approved", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(!q.find("foo").unwrap().testing_review_approved());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn testing_review_approved_accepts_surrounding_whitespace() {
        // Operator free text: surrounding whitespace is not part of
        // the decision, so " approve " approves like "approve",
        // and the stored value is the trimmed one.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let fingerprint = add_testing_held(&mut q);
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, " approve ", "tom", None, None),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert!(entry.testing_review_approved());
        assert_eq!(entry.handoff_decision.as_ref().unwrap().decision, "approve");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_refuses_hotfix_entries() {
        // A Hotfix entry has no worker to apply a decision: the
        // dispatcher only routes its handoff, so recording one would
        // silently discard it when the next routing re-parks or
        // re-escalates. The refusal is loud and changes nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Hotfix,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "fix work needs judgment", Some(record), &live())
            .unwrap();
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&fingerprint, "skip the fix", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(err.0.contains("Hotfix"));
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.handoff_decision, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_matches_a_long_unknown() {
        // An unknown past 2000 chars: the stored fingerprint is
        // step + unknown with each side capped (over the cap), while
        // the decision fingerprint is capped at construction — the
        // decision must still match and unpark the entry.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let long_unknown = "q".repeat(2500);
        let record = HandoffRecord::new(
            HandoffKind::Llm,
            "build",
            HandoffProgress::default(),
            vec!["ran the OBS build".to_string()],
            &long_unknown,
            "build log line 42",
            1,
            "dispatcher",
            Some(3000),
        );
        assert!(record.fingerprint.chars().count() > HANDOFF_TEXT_CAP);
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                &fingerprint,
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_rejects_mismatch_and_non_escalated() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        // Not escalated: no decision to record.
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("build:?", "go", "tom", None, None),
                &live(),
            )
            .is_err());
        q.escalate_with_handoff(
            "foo",
            "build failure needs judgment",
            Some(handoff_record()),
            &live(),
        )
        .unwrap();
        // Wrong fingerprint: the decision answers another unknown.
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("validate:other?", "go", "tom", None, None),
                &live(),
            )
            .is_err());
        assert_eq!(q.find("foo").unwrap().status, "escalated"); // Wrong fingerprint: the decision answers another unknown.
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("validate:other?", "go", "tom", None, None),
                &live(),
            )
            .is_err());
        assert_eq!(q.find("foo").unwrap().status, "escalated");
        // But a mismatched fingerprint that answers a held forward
        // for the same package records on the forward instead of
        // erroring: the forward fallback runs first.
        q.reviews_mut().push(held_forward_record());
        let forward_fingerprint = q.reviews()[0]
            .testing_review_fingerprint()
            .expect("held with a snapshot");
        assert!(!q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new(&forward_fingerprint, "approve", "tom", None, None),
                &live(),
            )
            .unwrap());
        assert!(q.reviews()[0].testing_review_approved());
        assert_eq!(q.find("foo").unwrap().status, "escalated");
        // Unknown package errors.
        assert!(q
            .record_handoff_decision(
                "nope",
                HandoffDecision::new("build:?", "go", "tom", None, None),
                &live(),
            )
            .is_err());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn hotfix_entries_take_no_decision_on_either_path() {
        // The entry-existence + Hotfix prelude is shared —
        // both decide functions refuse a Hotfix entry in the same
        // shape, naming the decision kind.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Hotfix,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let handoff_err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("testing-review:x", "approve", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(
            handoff_err.0.contains(
                "cannot record handoff decision for foo: Hotfix entries take no handoff decision"
            ),
            "{handoff_err:?}"
        );
        let graduation_err = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new("testing-graduation:foo", "approve", "tom", None, None),
                None,
                &live(),
            )
            .unwrap_err();
        assert!(
            graduation_err.0.contains(
                "cannot record graduation decision for foo: Hotfix entries take no handoff decision"
            ),
            "{graduation_err:?}"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalated_mismatch_names_the_package() {
        // The fingerprint-mismatch constructor is shared —
        // the escalated arm refuses in the same shape as the
        // testing and graduation arms, naming the package.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.escalate_with_handoff(
            "foo",
            "build failure needs judgment",
            Some(handoff_record()),
            &live(),
        )
        .unwrap();
        let err = q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("validate:other?", "go", "tom", None, None),
                &live(),
            )
            .unwrap_err();
        assert!(
            err.0.contains("does not match the escalated unknown"),
            "{err:?}"
        );
        assert!(err.0.contains("for foo"), "{err:?}");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn graduation_decision_dry_run_changes_nothing() {
        // The graduation path records through the shared
        // tail, so the dry-run gate refuses there exactly as on
        // the handoff arms — a valid decision logs the would-do
        // and changes nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(approve_held(&mut q, go_verdict), 1);
        let graduation = q.find("foo").unwrap().testing_graduation_fingerprint();
        let graduated = q
            .record_graduation_decision(
                "foo",
                HandoffDecision::new(&graduation, "approve", "tom", None, None),
                None,
                &dry(),
            )
            .unwrap();
        assert!(!graduated);
        let entry = q.find("foo").unwrap();
        assert!(entry.graduation_decision.is_none());
        assert!(!entry.testing_graduated);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_handoff_decision_validates_before_dry_run_gate() {
        // Dry-run validates like live: a decision for a missing
        // package, a non-escalated entry, or a mismatched
        // fingerprint errors instead of reporting a would-do. A
        // valid decision in dry-run succeeds and changes nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let dry_run = dry();
        assert!(q
            .record_handoff_decision(
                "nope",
                HandoffDecision::new("build:?", "go", "tom", None, None),
                &dry_run,
            )
            .is_err());
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("build:?", "go", "tom", None, None),
                &dry_run,
            )
            .is_err());
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        assert!(q
            .record_handoff_decision(
                "foo",
                HandoffDecision::new("validate:other?", "go", "tom", None, None),
                &dry_run,
            )
            .is_err());
        assert_eq!(q.find("foo").unwrap().status, "escalated");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "go", "tom", None, None),
            &dry_run,
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "escalated");
        assert_eq!(q.find("foo").unwrap().handoff_decision, None);
        // A Hotfix entry refuses a decision before the dry-run
        // gate too: the refusal is a validity check, not a
        // would-do.
        q.add(
            QueueEntry::new(
                "bar",
                "",
                "",
                "repology",
                &Target::Factory,
                UpdateKind::Hotfix,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let hotfix_record = handoff_record();
        let hotfix_fingerprint = hotfix_record.fingerprint.clone();
        q.escalate_with_handoff(
            "bar",
            "fix work needs judgment",
            Some(hotfix_record),
            &live(),
        )
        .unwrap();
        assert!(q
            .record_handoff_decision(
                "bar",
                HandoffDecision::new(&hotfix_fingerprint, "go", "tom", None, None),
                &dry_run,
            )
            .is_err());
        assert_eq!(q.find("bar").unwrap().status, "escalated");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn old_queue_file_loads_without_handoff_fields() {
        // A queue file without handoff/handoff_decision loads with
        // None defaults, and a record without kind reads as Human.
        let path = tmp_path();
        let text = "[{\"package\": \"foo\", \"factory_version\": \"1.9\", \"upstream_version\": \"2.0\", \"source\": \"repology\", \"status\": \"escalated\", \"target\": \"factory\", \"kind\": \"routine\", \"handoff\": {\"step\": \"build\", \"progress\": {}, \"unknown\": \"is this failure mechanical?\", \"fingerprint\": \"build:is this failure mechanical?\", \"attempt\": 1, \"worker\": \"dispatcher\", \"at\": \"1\"}, \"created_at\": \"1\", \"updated_at\": \"1\"}]";
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.handoff_decision, None);
        let record = entry.handoff.as_ref().unwrap();
        assert_eq!(record.kind, HandoffKind::Human);
        assert_eq!(record.time_remaining_secs, None);
        assert_eq!(record.tokens_remaining, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn old_queue_file_loads_outage_under_fingerprints_key() {
        // A store whose outage names the count `fingerprints` loads
        // it as `packages`: the alias keeps the count readable.
        let path = tmp_path();
        let text = "{\"entries\": [], \"llm_backend_outage\": {\"declared_at\": \"1\", \"fingerprints\": 3}}";
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let outage = q.llm_backend_outage().unwrap();
        assert_eq!(outage.declared_at.as_str(), "1");
        assert_eq!(outage.packages, 3);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn old_queue_file_loads_handoff_record_without_progress() {
        // A record without the progress key loads with the default
        // progress instead of failing the whole queue load.
        let path = tmp_path();
        let text = "[{\"package\": \"foo\", \"factory_version\": \"1.9\", \"upstream_version\": \"2.0\", \"source\": \"repology\", \"status\": \"escalated\", \"target\": \"factory\", \"kind\": \"routine\", \"handoff\": {\"step\": \"build\", \"unknown\": \"is this failure mechanical?\", \"fingerprint\": \"build:is this failure mechanical?\", \"attempt\": 1, \"worker\": \"dispatcher\", \"at\": \"1\"}, \"created_at\": \"1\", \"updated_at\": \"1\"}]";
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let record = q.find("foo").unwrap().handoff.as_ref().unwrap();
        assert_eq!(record.progress, HandoffProgress::default());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn refresh_clears_handoff_and_decision() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        // A refresh while escalated clears the record: the new
        // update is not the old version's unknown.
        q.add(
            QueueEntry::new(
                "foo",
                "2.0",
                "2.1",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.handoff, None);
        assert_eq!(entry.upstream_version, "2.1");
        // A decided entry is pending — queued for the resume — so
        // `add` skips it as in flight and the record and decision
        // survive for the resumed worker. They clear only when the
        // item finishes and a newer update refreshes it.
        q.escalate_with_handoff(
            "foo",
            "build failure needs judgment",
            Some(handoff_record()),
            &live(),
        )
        .unwrap();
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "mechanical: retry", "tom", None, None),
            &live(),
        )
        .unwrap();
        assert!(q.find("foo").unwrap().handoff.is_some());
        assert!(q.find("foo").unwrap().handoff_decision.is_some());
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "2.0",
                    "2.2",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .is_none());
        assert!(q.find("foo").unwrap().handoff.is_some());
        assert!(q.find("foo").unwrap().handoff_decision.is_some());
        q.set_status("foo", "done", &live()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "2.0",
                "2.2",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.handoff, None);
        assert_eq!(entry.handoff_decision, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn outage_packages_do_not_grow_while_declared() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.note_llm_outage_package("foo");
        q.note_llm_outage_package("bar");
        assert_eq!(q.llm_outage_packages().len(), 2);
        q.declare_llm_outage(now_iso(), 2, &live());
        assert!(q.llm_outage_packages().is_empty());
        // Notes while declared are dropped: the set stays empty
        // until the outage clears and a new detection starts.
        q.note_llm_outage_package("baz");
        assert!(q.llm_outage_packages().is_empty());
        q.clear_llm_outage(&live());
        q.note_llm_outage_package("baz");
        assert_eq!(q.llm_outage_packages().len(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn handoff_record_caps_tried_and_text() {
        let tried: Vec<String> = (0..12).map(|i| format!("action {i}")).collect();
        let record = HandoffRecord::new(
            HandoffKind::Human,
            "validate",
            HandoffProgress::default(),
            tried,
            &"q".repeat(2500),
            "",
            1,
            &"w".repeat(2500),
            None,
        );
        assert_eq!(record.tried.len(), HANDOFF_TRIED_CAP);
        assert_eq!(record.tried[0], "action 0");
        assert_eq!(record.unknown.chars().count(), HANDOFF_TEXT_CAP);
        assert_eq!(record.worker.chars().count(), HANDOFF_TEXT_CAP);
        assert_eq!(record.kind, HandoffKind::Human);
    }

    #[test]
    fn handoff_decision_caps_text() {
        let decision = HandoffDecision::new(
            &"f".repeat(2500),
            &"d".repeat(2500),
            &"w".repeat(2500),
            None,
            None,
        );
        assert_eq!(decision.fingerprint.chars().count(), HANDOFF_TEXT_CAP);
        assert_eq!(decision.decision.chars().count(), HANDOFF_TEXT_CAP);
        assert_eq!(decision.decided_by.chars().count(), HANDOFF_TEXT_CAP);
    }

    #[test]
    fn handoff_record_attempt_continues_for_the_same_unknown() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let entry = q.find("foo").unwrap().clone();
        let first = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert_eq!(first.attempt, 1);
        assert_eq!(first.time_remaining_secs, None);
        // The same unknown again counts on from the stored record.
        let mut stored = entry.clone();
        stored.handoff = Some(first);
        let second = HandoffRecord::from_entry(
            &stored,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert_eq!(second.attempt, 2);
        // A new unknown starts its own count.
        let other = HandoffRecord::from_entry(
            &stored,
            HandoffKind::Llm,
            "validate",
            Vec::new(),
            "is this finding a false positive?",
            "",
            None,
        );
        assert_eq!(other.attempt, 1);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn handoff_record_attempt_saturates_at_the_u32_ceiling() {
        // A stored record at u32::MAX for the same unknown: the
        // next attempt saturates instead of overflowing — a
        // debug panic, a release wrap to zero.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let entry = q.find("foo").unwrap().clone();
        let mut stored = entry.clone();
        let mut record = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        record.attempt = u32::MAX;
        stored.handoff = Some(record);
        let second = HandoffRecord::from_entry(
            &stored,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert_eq!(second.attempt, u32::MAX);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn handoff_record_time_remainder_decays_across_respawns() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        // Locked 600s ago: 3000s left of the item's hour.
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "dispatcher", now_unix() - 600, &live())
            .unwrap();
        let entry = q.find("foo").unwrap().clone();
        let first = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert!((2990..=3000).contains(&first.time_remaining_secs.unwrap()));
        // A record whose `at` is long past decays to no time left:
        // the re-spawn cannot fit the remainder.
        let mut stored = entry.clone();
        let mut stale = first;
        stale.at = "1".to_string();
        stored.handoff = Some(stale);
        let second = HandoffRecord::from_entry(
            &stored,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert_eq!(second.time_remaining_secs, Some(0));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn handoff_record_micros_remainder_carries_over() {
        // The money remainder carries over from the stored record
        // beside the tokens remainder: without it the submitter's
        // OCR respawn gate reads a fresh record with no micros
        // left and the money bound never refuses a re-spawn.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let entry = q.find("foo").unwrap().clone();
        let first = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert_eq!(first.tokens_remaining, None);
        assert_eq!(first.micros_remaining, None);
        let mut stored = entry.clone();
        stored.handoff = Some(
            first
                .with_tokens_remaining(Some(3000))
                .with_micros_remaining(Some(500)),
        );
        let second = HandoffRecord::from_entry(
            &stored,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        assert_eq!(second.tokens_remaining, Some(3000));
        assert_eq!(second.micros_remaining, Some(500));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalate_notifies_the_configured_webhooks() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        q.escalate("foo", "no devel project for this package", &live())
            .unwrap();
        // Recording is not sending: nothing posts until the flush
        // after the save.
        assert!(client.posted().is_empty());
        q.notifier().flush(&live());
        let posted = client.posted();
        assert_eq!(posted.len(), 2);
        assert!(posted[0].1.contains("foo escalated"));
        assert!(posted[0].1.contains("no devel project for this package"));
        assert!(posted[0]
            .1
            .contains("https://build.opensuse.org/package/show/openSUSE:Factory/foo"));
        // A second escalation of the same entry with the same reason
        // notifies nothing new (dedup by event+item).
        q.escalate("foo", "no devel project for this package", &live())
            .unwrap();
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalation_failed_send_retries_after_restart() {
        // Finding 3: the escalation marker was set when notify
        // enqueued the event and saved before flush, so a failed
        // send was never retried — the marker suppressed the next
        // attempt. The marker must only record delivery; an
        // undelivered notification stays outstanding across restart.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            // No canned posts: every post fails.
            Arc::new(FakeHttpClient::new()),
        ));
        q.escalate("foo", "no devel project for this package", &live())
            .unwrap();
        q.save_and_flush(&live()).unwrap();
        // The send failed, so the marker must not claim delivery.
        assert!(q.find("foo").unwrap().escalation_notified.is_none());
        drop(q);
        // Restart with a working client: the outstanding
        // notification is delivered without a new escalation.
        let mut q = Queue::open(&path).unwrap();
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        q.notifier().flush(&live());
        assert_eq!(client.posted().len(), 2);
        assert!(client
            .posted()
            .iter()
            .any(|(_, body)| body.contains("foo escalated")));
        q.save_and_flush(&live()).unwrap();
        drop(q);
        // Delivered now: a repeat escalation of the same reason
        // notifies nothing new.
        let mut q = Queue::open(&path).unwrap();
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        q.escalate("foo", "no devel project for this package", &live())
            .unwrap();
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalate_in_dry_run_notes_would_notify() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let client = Arc::new(FakeHttpClient::new());
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            None,
            client.clone(),
        ));
        // The dry-run guard refuses the escalation, so the entry
        // is unchanged — but the notification the escalation
        // would have sent is still previewed: the flush notes
        // the would-notify, like the review stages do.
        let dry_run = dry();
        q.escalate("foo", "no devel project for this package", &dry_run)
            .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        assert!(client.posted().is_empty());
        q.notifier().flush(&dry_run);
        assert!(client.posted().is_empty());
        assert!(dry_run.plan().iter().any(|l| l.contains("would notify")));
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalate_unknown_package_is_ok_in_dry_run_and_errors_live() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        // Dry-run: the guard refuses before the lookup, so an
        // unknown package stays Ok (and notifies nothing).
        let dry_run = dry();
        q.escalate("nope", "no devel project", &dry_run).unwrap();
        assert!(dry_run
            .plan()
            .iter()
            .any(|l| l.contains("would: escalate nope")));
        // Live: the same call errors, as before.
        assert!(q.escalate("nope", "no devel project", &live()).is_err());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalated_entry_stays_parked_for_same_version() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.escalate("foo", "no devel project", &live()).unwrap();
        // A dedup checker that records whether it was called: the
        // parked entry must not trigger any API call.
        use std::cell::Cell;
        let called = Cell::new(false);
        let devel = |_pkg: &str| {
            called.set(true);
            Some("1.9".to_string())
        };
        let has_open_sr = |_pkg: &str| -> Result<bool, GeectlError> {
            called.set(true);
            Ok(false)
        };
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel),
                    devel_package: None,
                    has_open_sr: Some(&has_open_sr),
                },
                &live(),
            )
            .unwrap()
            .is_none());
        assert!(!called.get());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.escalation_reason.as_deref(), Some("no devel project"));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalated_entry_stays_parked_for_rpmvercmp_equal_version() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.0",
                "1.1",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.escalate("foo", "no devel project", &live()).unwrap();
        // "1.01" is the same version as "1.1" by rpmvercmp
        // (leading zeros ignored): the entry stays parked instead
        // of re-escalating for the same update.
        use std::cell::Cell;
        let called = Cell::new(false);
        let devel = |_pkg: &str| {
            called.set(true);
            Some("1.0".to_string())
        };
        let has_open_sr = |_pkg: &str| -> Result<bool, GeectlError> {
            called.set(true);
            Ok(false)
        };
        assert!(q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.0",
                    "1.01",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks {
                    devel_version: Some(&devel),
                    devel_package: None,
                    has_open_sr: Some(&has_open_sr),
                },
                &live(),
            )
            .unwrap()
            .is_none());
        assert!(!called.get());
        assert_eq!(q.find("foo").unwrap().status, "escalated");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalated_entry_refreshes_for_newer_version() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.escalate("foo", "no devel project", &live()).unwrap();
        // A newer upstream version is a new update: the entry refreshes
        // to pending and the old escalation is cleared.
        let refreshed = q
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.1",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap()
            .unwrap();
        assert_eq!(refreshed.status, "pending");
        assert_eq!(refreshed.escalation_reason, None);
        assert_eq!(refreshed.escalated_at, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reset_stale_in_progress_recovers_crashed_entries() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        // Simulate a crash mid-dispatch: the entry was marked
        // in_progress and the run never saved its outcome.
        q.set_status("foo", "in_progress", &live()).unwrap();
        assert_eq!(q.reset_stale_in_progress(&live()).unwrap(), 1);
        assert_eq!(q.find("foo").unwrap().status, "pending");
        // A second reset finds nothing stranded.
        assert_eq!(q.reset_stale_in_progress(&live()).unwrap(), 0);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reset_stale_in_progress_keeps_the_parked_handoff() {
        // The handoff an earlier stop left must survive the reclaim
        // reset — the re-spawn after the crash delivers it, so the
        // crash path does not lose the context. Regression guard for
        // the reset half only: it passes without the re-spawn
        // delivery, so the thread-through itself is pinned by
        // `crash_reclaim_then_redispatch_delivers_the_parked_handoff`
        // in worker.rs.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        q.record_stuck_handoff("foo", record.clone(), &live())
            .unwrap();
        // Simulate a crash mid-dispatch: the entry was marked
        // in_progress and the run never saved its outcome.
        q.set_status("foo", "in_progress", &live()).unwrap();
        assert_eq!(q.reset_stale_in_progress(&live()).unwrap(), 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert_eq!(entry.handoff, Some(record));
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reset_stale_in_progress_skips_entries_with_a_live_spawn() {
        // A parked live-executor run keeps its lock and its spawn
        // until the collect step finishes it:
        // the dispatch-start reset must not un-park it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        // foo is parked with a live spawn; bar crashed mid-run
        // with no spawn behind it.
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new(
                "run-1",
                "container-1",
                "freshcrab-worker-run-1",
                "/srv/work/run-1",
            ),
            &live(),
        )
        .unwrap();
        q.set_status("bar", "in_progress", &live()).unwrap();
        assert_eq!(q.reset_stale_in_progress(&live()).unwrap(), 1);
        assert_eq!(q.find("foo").unwrap().status, "in_progress");
        assert_eq!(q.find("bar").unwrap().status, "pending");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reset_stale_in_progress_skips_entries_with_a_muse_spawn() {
        // A parked Muse run keeps its lock and its spawn
        // until collect finishes it — the dispatch-start reset
        // must not un-park it, same as the opencode spawn above.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        // foo is parked with a live Muse spawn; bar crashed
        // mid-run with no spawn behind it.
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", "/tmp/handover/run-1.json", "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("bar", "in_progress", &live()).unwrap();
        assert_eq!(q.reset_stale_in_progress(&live()).unwrap(), 1);
        assert_eq!(q.find("foo").unwrap().status, "in_progress");
        assert_eq!(q.find("bar").unwrap().status, "pending");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn restore_spawn_for_keeps_the_original_revocation() {
        // The rollback counterpart to `clear_spawn_for`: a
        // cleared spawn comes back with the revocation timestamp
        // the clear took, so the attestation window keeps its
        // original deadline. `record_spawn_for` alone clears
        // `revoked_at` (a fresh spawn supersedes any earlier
        // revoke), so a restore through it would restart the
        // window (plusky CR 6389914586).
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let spawn = SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1");
        q.record_spawn_for("foo", "", spawn.clone(), &live())
            .unwrap();
        q.set_revoked_at_for("foo", "", 4600, &live()).unwrap();
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared.as_deref(), Some("/srv/handover/run-1.json"));
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert!(q.find("foo").unwrap().revoked_at.is_none());
        q.restore_spawn_for("foo", "", spawn, Some("4600".to_string()), &live())
            .unwrap();
        let stored = q.find("foo").unwrap();
        assert!(stored.spawn_record.is_some());
        assert_eq!(stored.revoked_at.as_deref(), Some("4600"));
        drop(q);
    }

    #[test]
    fn clear_spawn_for_removes_muse_worktree_target() {
        // Clearing a Muse spawn drops the run worktree's build
        // cache with it: the run id is never reused, so the
        // worktree is dead — but the sources stay for
        // forensics, so only `target/` goes. The funnel is the
        // one spawn-clearing call, so collect, reclaim and the
        // stale-lock takeover all clean up through it.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let run_id = format!(
            "run-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        // The recorded handover path and workdir are missing
        // paths under the fixture directory, never created: the
        // test must not touch /tmp outside the fixture.
        let handover_path = dir.join("handover").join("run-1.json");
        let workdir = dir.join("run-1");
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse(
                &run_id,
                handover_path.to_str().unwrap(),
                workdir.to_str().unwrap(),
            ),
            &live(),
        )
        .unwrap();
        let worktree = crate::handover::muse_worktree_path(&dir, &run_id);
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::write(
            worktree.join("target").join("debug").join("foo"),
            "build artifact",
        )
        .unwrap();
        std::fs::create_dir_all(worktree.join("src")).unwrap();
        std::fs::write(worktree.join("Cargo.toml"), "[package]").unwrap();
        std::fs::write(worktree.join("src").join("lib.rs"), "").unwrap();
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared.as_deref(), Some(handover_path.to_str().unwrap()));
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        #[cfg(unix)]
        assert!(
            !worktree.join("target").exists(),
            "clearing a Muse spawn must remove the run worktree target dir"
        );
        #[cfg(not(unix))]
        assert!(
            worktree.join("target").exists(),
            "clearing a Muse spawn skips the run worktree target without a confined walk"
        );
        assert!(
            worktree.join("Cargo.toml").exists(),
            "clearing a Muse spawn must keep the run worktree sources"
        );
        assert!(worktree.join("src").join("lib.rs").exists());
        drop(q);
    }

    #[test]
    fn clear_spawn_for_defers_an_unattested_completion_sidecar() {
        // A completion file on a `revoked` handover is unattested:
        // the watcher marks `completed` only once the verdict
        // sidecar lands too, so the sidecar alone must not delete
        // the cache — the clear defers, and the sweep keeps the
        // cleanup pending until the watcher attests the pair. The
        // safety pins run on every platform; only the deletion
        // itself is Unix-gated (without a confined walk the
        // cleanup skips and the target stays).
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let handover_path = write_test_handover(&dir, "run-1.json", "run-1", "revoked");
        std::fs::write(dir.join("work").join("run-1").join("completion.json"), "{}").unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(&dir, "run-1");
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared.as_deref(), Some(handover_path.to_str().unwrap()));
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "an unattested sidecar must not delete the cache"
        );
        assert_eq!(q.pending_target_cleanups().len(), 1);
        assert_eq!(q.pending_target_cleanups()[0].run_id, "run-1");
        // The deferred sweep keeps it pending while the handover
        // is still revoked.
        q.sweep_pending_target_cleanups(&live());
        assert_eq!(q.pending_target_cleanups().len(), 1);
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "the sweep must not delete the cache for an unattested run"
        );
        // Once the watcher attests the pair, the sweep deletes
        // the cache and drops the entry.
        write_test_handover(&dir, "run-1.json", "run-1", "completed");
        q.sweep_pending_target_cleanups(&live());
        assert!(q.pending_target_cleanups().is_empty());
        #[cfg(unix)]
        assert!(
            !worktree.join("target").exists(),
            "the sweep deletes the cache once the watcher attests the run terminal"
        );
        #[cfg(not(unix))]
        assert!(
            worktree.join("target").exists(),
            "without a confined walk the cleanup skips and the target stays"
        );
        drop(q);
    }

    #[test]
    fn clear_spawn_for_defers_a_mismatched_terminal_file() {
        // A `completed` handover naming another run proves nothing
        // about this run: the file may be stale or replaced, so
        // the clear defers, and the sweep keeps the cleanup pending
        // until the file names this run.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let handover_path = write_test_handover(&dir, "run-1.json", "run-2", "completed");
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(&dir, "run-1");
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared.as_deref(), Some(handover_path.to_str().unwrap()));
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "a terminal file for another run must not delete this run's cache"
        );
        assert_eq!(q.pending_target_cleanups().len(), 1);
        // The deferred sweep keeps it pending while the file still
        // names the other run.
        q.sweep_pending_target_cleanups(&live());
        assert_eq!(q.pending_target_cleanups().len(), 1);
        // Once the file names this run, the sweep deletes the
        // cache and drops the entry.
        write_test_handover(&dir, "run-1.json", "run-1", "completed");
        q.sweep_pending_target_cleanups(&live());
        assert!(q.pending_target_cleanups().is_empty());
        #[cfg(unix)]
        assert!(
            !worktree.join("target").exists(),
            "the sweep deletes the cache once the file names this run"
        );
        #[cfg(not(unix))]
        assert!(
            worktree.join("target").exists(),
            "without a confined walk the cleanup skips and the target stays"
        );
        drop(q);
    }

    #[test]
    #[cfg(unix)]
    fn sweep_keeps_a_pending_cleanup_when_the_deletion_fails() {
        // A transient deletion failure keeps the retry: the entry
        // stays pending for the next cycle instead of discarding a
        // cleanup that never happened. The failure is a read-only
        // build dir (unlink refuses), healed by restoring write
        // permission — the next sweep then deletes the cache.
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let handover_path = write_test_handover(&dir, "run-1.json", "run-1", "revoked");
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(&dir, "run-1");
        q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(q.pending_target_cleanups().len(), 1);
        // The watcher attests the pair, so the sweep attempts the
        // deletion — but the build dir is read-only.
        write_test_handover(&dir, "run-1.json", "run-1", "completed");
        let debug = worktree.join("target").join("debug");
        std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o555)).unwrap();
        // A privileged runner (root / DAC override) can still write
        // under a 0555 dir, so a successful probe skips only this
        // permission-dependent case instead of failing the suite.
        if crate::test_support::dir_is_writable(&debug) {
            eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
            std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        q.sweep_pending_target_cleanups(&live());
        assert_eq!(
            q.pending_target_cleanups().len(),
            1,
            "a failed deletion must keep the retry entry"
        );
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "a failed deletion must leave the cache in place"
        );
        std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o755)).unwrap();
        q.sweep_pending_target_cleanups(&live());
        assert!(q.pending_target_cleanups().is_empty());
        assert!(
            !worktree.join("target").exists(),
            "the retry deletes the cache once the failure heals"
        );
        drop(q);
    }

    #[test]
    #[cfg(unix)]
    fn clear_spawn_for_defers_when_the_immediate_deletion_fails() {
        // A transient deletion failure at the spawn clear records
        // the retry instead of losing the cleanup: the spawn still
        // clears, the cache stays, and the sweep deletes it once
        // the failure heals.
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let handover_path = write_test_handover(&dir, "run-1.json", "run-1", "completed");
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(&dir, "run-1");
        let debug = worktree.join("target").join("debug");
        std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o555)).unwrap();
        // A privileged runner (root / DAC override) can still write
        // under a 0555 dir, so a successful probe skips only this
        // permission-dependent case instead of failing the suite.
        if crate::test_support::dir_is_writable(&debug) {
            eprintln!("skipping: chmod 0555 did not deny writes (running as root?)");
            std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared.as_deref(), Some(handover_path.to_str().unwrap()));
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "a failed immediate deletion must leave the cache in place"
        );
        assert_eq!(
            q.pending_target_cleanups().len(),
            1,
            "a failed immediate deletion must record the retry"
        );
        std::fs::set_permissions(&debug, std::fs::Permissions::from_mode(0o755)).unwrap();
        q.sweep_pending_target_cleanups(&live());
        assert!(q.pending_target_cleanups().is_empty());
        assert!(
            !worktree.join("target").exists(),
            "the retry deletes the cache once the failure heals"
        );
        drop(q);
    }

    #[test]
    fn clear_spawn_for_retries_when_the_data_dir_fails_to_resolve() {
        // A data-dir resolution failure is transient: the clear
        // records the pending cleanup instead of dropping it, so
        // the sweep deletes the cache once the dir resolves
        // again. The queue opens read-only on an empty path —
        // the one shape `data_dir` refuses — and the path is
        // restored to the worktree's dir to prove the retry.
        let dir = crate::test_support::test_tempdir().unwrap();
        let mut q = Queue::open_read("").unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "completed");
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(dir.path(), "run-1");
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared.as_deref(), Some(handover_path.to_str().unwrap()));
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert_eq!(q.pending_target_cleanups().len(), 1);
        assert_eq!(q.pending_target_cleanups()[0].run_id, "run-1");
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "a data-dir failure must leave the cache in place for the retry"
        );
        // Restore the data dir: the sweep deletes the cache and
        // drops the entry.
        q.path = dir.path().join("queue.json").to_str().unwrap().to_string();
        q.sweep_pending_target_cleanups(&live());
        assert!(q.pending_target_cleanups().is_empty());
        #[cfg(unix)]
        assert!(
            !worktree.join("target").exists(),
            "the retry deletes the cache once the data dir resolves"
        );
        #[cfg(not(unix))]
        assert!(
            worktree.join("target").exists(),
            "without a confined walk the cleanup skips and the target stays"
        );
        drop(q);
    }

    #[test]
    fn clear_spawn_for_keeps_non_muse_worktree_target() {
        // The spawn-clear cleanup is Muse-only: an opencode
        // spawn owns no daemon-side worktree, so clearing it
        // removes no build cache and records no deferred
        // cleanup — the gate is pinned, not just the Muse arm.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-1", "cid-1", "freshcrab-worker-run-1", "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::write(
            worktree.join("target").join("debug").join("foo"),
            "build artifact",
        )
        .unwrap();
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared, None);
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "clearing a non-Muse spawn must keep the run worktree target dir"
        );
        assert!(
            q.pending_target_cleanups().is_empty(),
            "a non-Muse clear records no deferred cleanup"
        );
        drop(q);
    }

    #[test]
    fn clear_spawn_for_keeps_target_for_muse_spawn_without_handover_path() {
        // Fail closed: a Muse spawn with no handover path cannot
        // be confirmed terminal — there is no file to re-check —
        // so its cache stays and nothing defers (the sweep could
        // never confirm a run with no file). Only a pre-handover
        // record loads with None; `new_muse` always records one.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord {
                run_id: "run-1".to_string(),
                backend: AgentBackend::Muse,
                container_id: None,
                container_name: None,
                started_at: now_iso(),
                workdir: "/tmp/run-1".to_string(),
                handover_path: None,
            },
            &live(),
        )
        .unwrap();
        let worktree = crate::handover::muse_worktree_path(&dir, "run-1");
        std::fs::create_dir_all(worktree.join("target").join("debug")).unwrap();
        std::fs::write(
            worktree.join("target").join("debug").join("foo"),
            "build artifact",
        )
        .unwrap();
        let cleared = q.clear_spawn_for("foo", "", &live()).unwrap();
        assert_eq!(cleared, None);
        assert!(q.find("foo").unwrap().spawn_record.is_none());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "clearing a Muse spawn with no handover file keeps its build cache"
        );
        assert!(
            q.pending_target_cleanups().is_empty(),
            "a spawn with no handover file records no deferred cleanup"
        );
        drop(q);
    }

    #[test]
    fn pending_target_cleanups_survive_save_and_load() {
        // The deferral is durable: a restart between the clear
        // and the reclaim sweep must not lose the pending
        // cleanup, or the cache would leak forever. Recording
        // the same run twice stays one entry.
        let tmp = crate::test_support::test_tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join("queue.json");
        let mut q = Queue::open(path.to_str().unwrap()).unwrap();
        q.record_pending_target_cleanup(
            "run-1",
            "/tmp/handover/run-1.json",
            "handover not yet terminal",
        );
        q.record_pending_target_cleanup(
            "run-1",
            "/tmp/handover/run-1.json",
            "handover not yet terminal",
        );
        assert_eq!(q.pending_target_cleanups().len(), 1);
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(path.to_str().unwrap()).unwrap();
        assert_eq!(q.pending_target_cleanups().len(), 1);
        assert_eq!(q.pending_target_cleanups()[0].run_id, "run-1");
        assert_eq!(
            q.pending_target_cleanups()[0].handover_path,
            "/tmp/handover/run-1.json"
        );
        drop(q);
    }

    #[test]
    fn reset_stale_in_progress_skips_a_live_lock_and_resets_a_stale_one() {
        // The dispatch-start reset moves entries out of working
        // through `set_status_for`, which clears the lock: a live
        // external claim (no spawn behind it) must not be reset
        // away mid-claim, while a stale lock still resets.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "bar",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        // foo is held live (fresh heartbeat); bar's lock is stale
        // (taken at 1000, no progress since).
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", now_unix(), &live())
            .unwrap();
        q.set_status("bar", "in_progress", &live()).unwrap();
        q.lock_entry("bar", "worker-1", 1000, &live()).unwrap();
        assert_eq!(q.reset_stale_in_progress(&live()).unwrap(), 1);
        let foo = q.find("foo").unwrap();
        assert_eq!(foo.status, "in_progress");
        assert_eq!(foo.lock.as_ref().unwrap().locked_by, "worker-1");
        let bar = q.find("bar").unwrap();
        assert_eq!(bar.status, "pending");
        assert!(bar.lock.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reclaimable_spawns_snapshot() {
        // foo: reclaimable lock + spawn -> included. bar:
        // reclaimable lock, no spawn -> excluded. baz: fresh
        // lock + spawn -> excluded. qux: pending + reclaimable
        // lock + spawn -> included.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        for name in ["foo", "bar", "baz", "qux"] {
            q.add(
                QueueEntry::new(
                    name,
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        }
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-1", "c1", "c1", "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("bar", "in_progress", &live()).unwrap();
        q.lock_entry("bar", "worker-1", 1000, &live()).unwrap();
        q.set_status("baz", "in_progress", &live()).unwrap();
        q.lock_entry("baz", "worker-1", 4600, &live()).unwrap();
        q.record_spawn_for(
            "baz",
            "",
            SpawnRecord::new("run-2", "c2", "c2", "/tmp/run-2"),
            &live(),
        )
        .unwrap();
        q.record_spawn_for(
            "qux",
            "",
            SpawnRecord::new("run-3", "c3", "c3", "/tmp/run-3"),
            &live(),
        )
        .unwrap();
        q.lock_entry("qux", "worker-1", 1000, &live()).unwrap();
        let spawns = q.reclaimable_spawns(4600);
        let names: Vec<&str> = spawns.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(names, ["foo", "qux"]);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn reclaimable_entries_reclaim_stale_and_spawns_agree() {
        // The one reclaimable-entry filter, plus the reclaim-only
        // guard: foo (reclaimable + spawn), bar (reclaimable, no
        // spawn), baz (fresh lock + spawn), qux (pending +
        // reclaimable + spawn), quux (reclaimable + finished Muse
        // spawn, completion written). `reclaimable_spawns` is the
        // entries with spawn records, guard-free; `reclaim_stale`
        // is the entries minus the finished Muse runs, which stay
        // parked for collect. A filter drift in any one reader
        // splits the kill pass from the reclaim.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        for name in ["foo", "bar", "baz", "qux", "quux"] {
            q.add(
                QueueEntry::new(
                    name,
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        }
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new("run-1", "c1", "c1", "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("bar", "in_progress", &live()).unwrap();
        q.lock_entry("bar", "worker-1", 1000, &live()).unwrap();
        q.set_status("baz", "in_progress", &live()).unwrap();
        q.lock_entry("baz", "worker-1", 4600, &live()).unwrap();
        q.record_spawn_for(
            "baz",
            "",
            SpawnRecord::new("run-2", "c2", "c2", "/tmp/run-2"),
            &live(),
        )
        .unwrap();
        q.record_spawn_for(
            "qux",
            "",
            SpawnRecord::new("run-3", "c3", "c3", "/tmp/run-3"),
            &live(),
        )
        .unwrap();
        q.lock_entry("qux", "worker-1", 1000, &live()).unwrap();
        // quux: a finished Muse run — its handover file shows a
        // completion, so the reclaim guard leaves it parked for
        // collect instead of reclaiming the spawn and the
        // handover away from under it.
        let handover_path = format!(
            "{}/freshcrab-handover-finished-muse-{}",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        std::fs::write(
            &handover_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "run_id": "run-4",
                "backend": "muse",
                "package": "quux",
                "instance": "",
                "factory_version": "1.9",
                "upstream_version": "2.0",
                "target": "factory",
                "kind": "routine",
                "brief_text": "brief",
                "plan": {
                    "package": "quux",
                    "instance": "",
                    "factory_version": "1.9",
                    "upstream_version": "2.0",
                    "source": "repology",
                    "devel_project": null,
                    "devel_package": null,
                    "branch_project": null,
                    "kind": "routine",
                    "target": "factory",
                    "changes_entry": "- Update to 2.0.",
                    "description": "Update quux to 2.0.",
                    "cves": [],
                    "cve_regression_test": null
                },
                "workdir": "/tmp/run-4",
                "completion_path": "/tmp/run-4/completion.json",
                "verdict_path": "/tmp/run-4/verdict.json",
                "log_path": "/tmp/run-4/agent-log.txt",
                "heartbeat": {"package": "quux", "instance": ""},
                "max_run_secs": 21600,
                "state": "completed",
                "created_at": "2026-12-12T09:58:29Z"
            }))
            .unwrap(),
        )
        .unwrap();
        q.set_status("quux", "in_progress", &live()).unwrap();
        q.lock_entry("quux", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "quux",
            "",
            SpawnRecord::new_muse("run-4", &handover_path, "/tmp/run-4"),
            &live(),
        )
        .unwrap();
        let entries: Vec<&str> = q
            .reclaimable_entries(4600)
            .map(|e| e.package.as_str())
            .collect();
        assert_eq!(entries, ["foo", "bar", "qux", "quux"]);
        let spawns = q.reclaimable_spawns(4600);
        let names: Vec<&str> = spawns.iter().map(|(p, _, _)| p.as_str()).collect();
        // No guard on the spawn snapshot: the finished Muse run
        // is still listed, so the kill pass sees the same set
        // the entries carry.
        assert_eq!(names, ["foo", "qux", "quux"]);
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 3);
        assert_eq!(report.parked, 0);
        // The finished Muse run stays parked for collect: still
        // in_progress, spawn record intact, still reclaimable
        // once its completion is collected.
        let quux = q.find("quux").unwrap();
        assert_eq!(quux.status, "in_progress");
        assert!(quux.spawn_record.is_some());
        assert_eq!(q.reclaimable_entries(4600).count(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(&handover_path);
    }

    fn write_muse_handover_for_test(
        path: &std::path::Path,
        workdir: &std::path::Path,
        state: &str,
        run_id: &str,
    ) {
        std::fs::write(
            path,
            serde_json::to_string_pretty(&serde_json::json!({
                "run_id": run_id,
                "backend": "muse",
                "package": "foo",
                "instance": "",
                "factory_version": "1.9",
                "upstream_version": "2.0",
                "target": "factory",
                "kind": "routine",
                "brief_text": "brief",
                "plan": {
                    "package": "foo",
                    "instance": "",
                    "factory_version": "1.9",
                    "upstream_version": "2.0",
                    "source": "repology",
                    "devel_project": null,
                    "devel_package": null,
                    "branch_project": null,
                    "kind": "routine",
                    "target": "factory",
                    "changes_entry": "- Update to 2.0.",
                    "description": "Update foo to 2.0.",
                    "cves": [],
                    "cve_regression_test": null
                },
                "workdir": workdir.display().to_string(),
                "completion_path": workdir.join("completion.json").display().to_string(),
                "verdict_path": workdir.join("verdict.json").display().to_string(),
                "log_path": workdir.join("agent-log.txt").display().to_string(),
                "heartbeat": {"package": "foo", "instance": ""},
                "max_run_secs": 21600,
                "state": state,
                "created_at": "2026-12-12T09:58:29Z"
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn muse_spawn_finished_needs_attested_completion_for_this_run() {
        // The finished predicate is the watcher-attested pair
        // for this run only: an unattested sidecar, and a
        // completed file naming another run, both read as
        // unfinished — reclaim, content-silence escalation,
        // and stale takeover act on them instead of parking
        // them for a collect that can never finish them.
        let dir = crate::test_support::test_tempdir().unwrap();
        let workdir = dir.path().join("run-1");
        std::fs::create_dir_all(&workdir).unwrap();
        let handover_path = dir.path().join("run-1.json");
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.spawn_record = Some(SpawnRecord::new_muse(
            "run-1",
            handover_path.to_str().unwrap(),
            workdir.to_str().unwrap(),
        ));
        // Requested with no sidecar: unfinished.
        write_muse_handover_for_test(&handover_path, &workdir, "requested", "run-1");
        assert!(!entry.muse_spawn_finished());
        // Requested with a sidecar: still unfinished — the
        // sidecar alone never attests the run.
        std::fs::write(workdir.join("completion.json"), "{}").unwrap();
        assert!(!entry.muse_spawn_finished());
        // Completed for this run: finished.
        write_muse_handover_for_test(&handover_path, &workdir, "completed", "run-1");
        assert!(entry.muse_spawn_finished());
        // Completed for another run: unfinished for this one.
        write_muse_handover_for_test(&handover_path, &workdir, "completed", "run-2");
        assert!(!entry.muse_spawn_finished());
        // Collected for this run: finished.
        write_muse_handover_for_test(&handover_path, &workdir, "collected", "run-1");
        assert!(entry.muse_spawn_finished());
        // No spawn record: unfinished.
        entry.spawn_record = None;
        assert!(!entry.muse_spawn_finished());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_reclaims_unattested_sidecar_run() {
        // A stale Muse run whose completion sidecar is present
        // but the watcher never marked `completed` is not
        // finished: reclaim revokes it and requeues a fresh
        // run instead of parking it for a collect that can
        // never finish it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let workdir = dir.path().join("run-1");
        std::fs::create_dir_all(&workdir).unwrap();
        std::fs::write(workdir.join("completion.json"), "{}").unwrap();
        let handover_path = dir.path().join("run-1.json");
        write_muse_handover_for_test(&handover_path, &workdir, "requested", "run-1");
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse(
                "run-1",
                handover_path.to_str().unwrap(),
                workdir.to_str().unwrap(),
            ),
            &live(),
        )
        .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 1);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.spawn_record.is_none());
        // The requested handover was removed by the revoke, so
        // no attested completion is left behind for collect.
        assert!(!handover_path.exists());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_parks_a_revoked_run_with_an_unattested_completion_sidecar() {
        // The ordering plusky's CR6 pins: a stale Muse run the
        // daemon revoked while its completion sidecar was still
        // unattested keeps its collect path — the reclaim parks
        // the entry with its spawn record instead of requeuing
        // a fresh run and clearing it. The cache stays too: the
        // pending cleanup only removes the target, so deleting
        // it here would lose the finished work before triage.
        // Once the watcher attests the pair `completed`, the
        // next reclaim parks it for collect with the spawn
        // record intact, and the finished run reads as
        // collectable. A `requested` file with a sidecar is the
        // opposite case (see
        // `reclaim_stale_reclaims_unattested_sidecar_run`): no
        // worker ever claimed it, so the revoke removes it and
        // the run requeues.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(dir.path(), "run-1");
        // First reclaim: the revoke reports the sidecar, so the
        // entry parks with its spawn record — nothing requeues,
        // nothing escalates, and the cache is not deleted early.
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        assert!(entry.spawn_record.is_some());
        assert!(!entry.muse_spawn_finished());
        assert!(q.pending_target_cleanups().is_empty());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "a revoked run with an unattested completion must keep its cache until attested"
        );
        // The watcher attests the pair: the next reclaim parks
        // it for collect with the spawn record intact, and the
        // finished run reads as collectable.
        write_test_handover(dir.path(), "run-1.json", "run-1", "completed");
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        assert!(entry.spawn_record.is_some());
        assert!(
            entry.muse_spawn_finished(),
            "once the watcher attests the completion, the parked run must read as collectable"
        );
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "the reclaim parks the finished run; collect deletes the cache, not the reclaim"
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_stale_escalates_a_revoked_run_whose_completion_was_never_attested() {
        // The bounded window, not an indefinite park: a revoked
        // run whose completion sidecar sat unattested past the
        // window escalates for triage — and the evidence stays:
        // the handover file, the sidecar and the build cache are
        // all left for the human, only the spawn clears.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        let sidecar = dir
            .path()
            .join("work")
            .join("run-1")
            .join("completion.json");
        std::fs::write(&sidecar, "{}").unwrap();
        // Age the sidecar past the window: mtime epoch + 500s,
        // reclaim at 4600, so the age reads 4100s.
        std::fs::File::open(&sidecar)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(500),
            ))
            .unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(dir.path(), "run-1");
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("4100s old"),
            "{:?}",
            entry.escalation_reason
        );
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("never attested"),
            "{:?}",
            entry.escalation_reason
        );
        assert!(handover_path.exists());
        assert!(sidecar.exists());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "escalating an unattested run must keep its build cache for triage"
        );
        assert_eq!(q.pending_target_cleanups().len(), 1);
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_escalates_a_revoked_run_whose_completion_sidecar_was_refreshed_past_the_revoked_deadline(
    ) {
        // The CR8 hole: the attestation window was measured from
        // the sidecar's mtime alone, so a sidecar whose mtime is
        // refreshed (or dated in the future) kept a revoked spawn
        // parked past the deadline forever. The wait is capped by
        // the persisted first revocation time: a sidecar still
        // fresh after that deadline escalates, with the evidence
        // kept for triage.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        let sidecar = dir
            .path()
            .join("work")
            .join("run-1")
            .join("completion.json");
        std::fs::write(&sidecar, "{}").unwrap();
        // Fresh sidecar at the first reclaim: mtime epoch + 4600,
        // so the age reads 0s.
        std::fs::File::open(&sidecar)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(4600),
            ))
            .unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let worktree = build_muse_worktree_with_cache(dir.path(), "run-1");
        // First reclaim parks it and anchors the window at the revoke.
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.revoked_at.as_deref(), Some("4600"));
        // The sidecar's mtime is refreshed just before the second
        // reclaim: a 1s-old sidecar at 8201, but 3601s have passed
        // since the first revocation.
        std::fs::File::open(&sidecar)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(8200),
            ))
            .unwrap();
        let report = q
            .reclaim_stale(8201, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("3601s"),
            "{:?}",
            entry.escalation_reason
        );
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("never attested"),
            "{:?}",
            entry.escalation_reason
        );
        assert!(handover_path.exists());
        assert!(sidecar.exists());
        assert!(
            worktree.join("target").join("debug").join("foo").exists(),
            "escalating an unattested run must keep its build cache for triage"
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_escalates_a_revoked_run_with_a_directory_at_the_completion_path() {
        // A directory at the completion path can never attest the
        // run, so there is no window to wait out: the reclaim
        // escalates at once, with the handover file and the
        // directory kept for the human.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        let sidecar = dir
            .path()
            .join("work")
            .join("run-1")
            .join("completion.json");
        std::fs::create_dir(&sidecar).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("unusable completion sidecar"),
            "{:?}",
            entry.escalation_reason
        );
        assert!(handover_path.exists());
        assert!(sidecar.is_dir());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_keeps_the_collect_path_open_across_the_attestation_window() {
        // Ordering B at the reclaim level: a claimed run with no
        // sidecar parks for the window; a completion landing
        // inside the window parks again; the same sidecar aged
        // past the window escalates with the evidence intact.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "working");
        let sidecar = dir
            .path()
            .join("work")
            .join("run-1")
            .join("completion.json");
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        // No sidecar at the revoke probe: park, spawn intact,
        // the window start recorded.
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.revoked_at.as_deref(), Some("4600"));
        // The completion lands inside the window: park again.
        std::fs::write(&sidecar, "{}").unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.spawn_record.is_some());
        // The same sidecar aged past the window: escalate, with
        // the handover file and the sidecar kept for triage.
        std::fs::File::open(&sidecar)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(500),
            ))
            .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.spawn_record.is_none());
        assert!(handover_path.exists());
        assert!(sidecar.exists());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_requeues_a_revoked_run_after_the_attestation_window_without_a_completion() {
        // A claimed run with no completion ever landing is not
        // stranded: the first reclaim parks it for the window,
        // and a reclaim past the window requeues it and clears
        // the spawn and the window start together.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "working");
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.revoked_at.as_deref(), Some("4600"));
        let report = q
            .reclaim_stale(8201, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 1);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.spawn_record.is_none());
        assert!(entry.revoked_at.is_none());
        assert!(handover_path.exists());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stale_lock_refuses_a_revoked_run_inside_the_attestation_window() {
        // The takeover sibling of the reclaim window: a stale lock
        // on a claimed run the takeover itself revokes must not be
        // taken over in the same cycle — a completion landing just
        // after the probe still has to reach collect. The refusal
        // anchors the window; past it the takeover proceeds and
        // the spawn clears with the lock.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "working");
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let err = q
            .reconcile_stale_lock_for("foo", "", "worker-2", 4600, &live())
            .unwrap_err();
        assert!(
            err.0.contains("attestation window"),
            "takeover must refuse a revoked run inside the window: {err}"
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.revoked_at.as_deref(), Some("4600"));
        // Exactly one window after the anchor still refuses:
        // only strictly past the window does the takeover
        // proceed.
        let err = q
            .reconcile_stale_lock_for("foo", "", "worker-2", 8200, &live())
            .unwrap_err();
        assert!(
            err.0.contains("attestation window"),
            "takeover must refuse at exactly the window boundary: {err}"
        );
        assert_eq!(q.find("foo").unwrap().revoked_at.as_deref(), Some("4600"));
        assert!(q.find("foo").unwrap().spawn_record.is_some());
        q.reconcile_stale_lock_for("foo", "", "worker-2", 8201, &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stale_lock_refuses_a_takeover_mid_window_after_a_reclaim_park() {
        // A reclaim park anchors the window; a takeover inside it
        // refuses without moving the anchor — the window never
        // extends — and past it the takeover proceeds.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "working");
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        assert_eq!(q.find("foo").unwrap().revoked_at.as_deref(), Some("4600"));
        let err = q
            .reconcile_stale_lock_for("foo", "", "worker-2", 5000, &live())
            .unwrap_err();
        assert!(
            err.0.contains("attestation window"),
            "takeover must refuse inside the window: {err}"
        );
        assert_eq!(
            q.find("foo").unwrap().revoked_at.as_deref(),
            Some("4600"),
            "a refused takeover must not move the window anchor"
        );
        assert!(q.find("foo").unwrap().spawn_record.is_some());
        q.reconcile_stale_lock_for("foo", "", "worker-2", 8201, &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_anchors_the_window_on_a_sidecar_park() {
        // Ordering A with a vanishing sidecar: the first park
        // anchors the window at the revoke, so when the sidecar
        // vanishes the window runs from that anchor instead of
        // restarting — the run requeues one window after the
        // revoke, never two.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        let sidecar = dir
            .path()
            .join("work")
            .join("run-1")
            .join("completion.json");
        std::fs::write(&sidecar, "{}").unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        assert_eq!(q.find("foo").unwrap().revoked_at.as_deref(), Some("4600"));
        std::fs::remove_file(&sidecar).unwrap();
        let report = q
            .reclaim_stale(8000, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        assert_eq!(
            q.find("foo").unwrap().revoked_at.as_deref(),
            Some("4600"),
            "a later park must keep the original window anchor"
        );
        let report = q
            .reclaim_stale(8201, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.spawn_record.is_none());
        assert!(handover_path.exists());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reclaim_stale_parks_at_the_exact_window_boundary_and_escalates_past_it() {
        // The window bound is strict: a sidecar exactly the window
        // old still parks — only strictly older escalates.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        let sidecar = dir
            .path()
            .join("work")
            .join("run-1")
            .join("completion.json");
        std::fs::write(&sidecar, "{}").unwrap();
        std::fs::File::open(&sidecar)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000),
            ))
            .unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        // Age exactly 3600s at now 4600: parks.
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.spawn_record.is_some());
        // Age 3601s: escalates with the evidence intact.
        std::fs::File::open(&sidecar)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(999),
            ))
            .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.spawn_record.is_none());
        assert!(handover_path.exists());
        assert!(sidecar.exists());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_stale_lock_refuses_a_revoked_run_with_an_unattested_completion_sidecar() {
        // The takeover sibling of the reclaim park: a stale lock
        // on a run the daemon revoked while its completion sidecar
        // was still unattested must not be taken over — the new
        // claim would clear the spawn record and drop the lock,
        // and the finished work would never reach triage once
        // the watcher attests it. The refusal leaves the entry
        // in_progress with its stale lock and spawn for the
        // reclaim/collect cycle.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = write_test_handover(dir.path(), "run-1.json", "run-1", "revoked");
        std::fs::write(
            dir.path()
                .join("work")
                .join("run-1")
                .join("completion.json"),
            "{}",
        )
        .unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/tmp/run-1"),
            &live(),
        )
        .unwrap();
        let err = q
            .reconcile_stale_lock_for("foo", "", "worker-2", 4600, &live())
            .unwrap_err();
        assert!(
            err.0.contains("unattested completion"),
            "takeover must refuse a revoked run with an unattested completion: {err}"
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reset_stale_in_progress_is_dry_run_gated() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        // Dry-run records the would-do and changes nothing.
        assert_eq!(q.reset_stale_in_progress(&dry()).unwrap(), 1);
        assert_eq!(q.find("foo").unwrap().status, "in_progress");
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn old_queue_file_loads_without_escalation_fields() {
        // A queue file without escalation_reason/escalated_at loads
        // with None defaults.
        let path = tmp_path();
        let text = "[{\"package\": \"foo\", \"factory_version\": \"1.9\", \"upstream_version\": \"2.0\", \"source\": \"repology\", \"status\": \"escalated\", \"target\": \"factory\", \"kind\": \"routine\", \"created_at\": \"1\", \"updated_at\": \"1\"}]";
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.escalation_reason, None);
        assert_eq!(entry.escalated_at, None);
        drop(q);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn legacy_bare_array_loads_as_entries_only() {
        // A legacy bare-array queue file loads as entries with no
        // review records; saving it writes the store object, which
        // reloads identically.
        let path = tmp_path();
        let text = "[{\"package\": \"foo\", \"factory_version\": \"1.9\", \"upstream_version\": \"2.0\", \"source\": \"repology\", \"status\": \"pending\", \"target\": \"factory\", \"kind\": \"routine\", \"created_at\": \"1\", \"updated_at\": \"1\"}]";
        fs::write(&path, text).unwrap();
        let mut q = Queue::open(&path).unwrap();
        assert_eq!(q.entries().len(), 1);
        assert!(q.reviews().is_empty());
        q.save(&live()).unwrap();
        drop(q);
        assert!(fs::read_to_string(&path).unwrap().starts_with('{'));
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.entries().len(), 1);
        assert!(q2.reviews().is_empty());
        drop(q2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn store_object_roundtrip_keeps_entries_and_reviews() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            QueueEntry::new(
                "foo",
                "1.9",
                "2.0",
                "repology",
                &Target::Factory,
                UpdateKind::Routine,
            ),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
        q.reviews_mut().push(ReviewRecord::new(
            "obs:42", "default", "obs", "bump foo", "someone", None,
        ));
        q.save(&live()).unwrap();
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.entries().len(), 1);
        assert_eq!(q2.reviews().len(), 1);
        assert_eq!(q2.reviews()[0].reference, "obs:42");
        drop(q2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn save_prunes_old_terminal_reviews_but_keeps_holds() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let mut old_terminal =
            ReviewRecord::new("obs:42", "default", "obs", "bump foo", "someone", None);
        old_terminal.status = "terminal".to_string();
        old_terminal.updated_at = "1".to_string();
        let mut held = ReviewRecord::new("obs:43", "default", "obs", "bump bar", "someone", None);
        held.status = "terminal".to_string();
        held.updated_at = "1".to_string();
        held.verdict = Some("FIXABLE".to_string());
        held.verdict_role = "contributor".to_string();
        held.hold = true;
        q.reviews_mut().push(old_terminal);
        q.reviews_mut().push(held);
        q.save(&live()).unwrap();
        drop(q);
        let q2 = Queue::open(&path).unwrap();
        assert_eq!(q2.reviews().len(), 1);
        assert_eq!(q2.reviews()[0].reference, "obs:43");
        assert!(q2.reviews()[0].hold);
        drop(q2);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    fn gate_files() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("foo.changes".to_string(), "c".repeat(32)),
            ("foo.spec".to_string(), "b".repeat(32)),
        ])
    }

    #[test]
    fn gate_tree_key_matches_skill() {
        // The vectors are the skill's key() over the same file maps
        // (gate.sh, openSUSE/openSUSE-packaging-skill a6b1841) —
        // including a missing file: key() hashes the whole map, so
        // a "-" line binds like any other.
        assert_eq!(
            QueueEntry::gate_tree_key(&gate_files()),
            "b597bd5acf0a058564dbd2a5a57b2c90320e9579582aae07f41700c7be987ccd"
        );
        let mut with_missing = gate_files();
        with_missing.insert("missing.txt".to_string(), "-".to_string());
        assert_eq!(
            QueueEntry::gate_tree_key(&with_missing),
            "b2a5569db0c5e11ddb45a0fa3dbab6da24bddad793735373204fb121ac92af97"
        );
    }

    #[test]
    fn gate_green_same_tree_keeps_subrecords() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green(gate_files()));
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(entry.record_gate_build("log"));
        assert!(entry.record_gate_rpms("/tmp/rpms"));
        assert!(entry.record_gate_review(&tree[..12], &"e".repeat(64)));
        assert!(entry.record_gate_green(gate_files()));
        let stamp = entry.gate_stamp.as_ref().unwrap();
        assert_eq!(stamp.tree, tree);
        assert!(stamp.review.is_some());
        assert!(stamp.build.is_some());
        assert!(stamp.rpms.is_some());
    }

    #[test]
    fn gate_green_changes_only_keeps_build_and_rpms_never_review() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green(gate_files()));
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(entry.record_gate_build("log"));
        assert!(entry.record_gate_rpms("/tmp/rpms"));
        assert!(entry.record_gate_review(&tree[..12], &"e".repeat(64)));
        let mut changed = gate_files();
        changed.insert("foo.changes".to_string(), "d".repeat(32));
        assert!(entry.record_gate_green(changed));
        let stamp = entry.gate_stamp.as_ref().unwrap();
        assert_ne!(stamp.tree, tree);
        assert!(stamp.review.is_none());
        assert_eq!(stamp.build.as_ref().unwrap().carried, &tree[..12]);
        assert_eq!(stamp.rpms.as_ref().unwrap().carried, &tree[..12]);
    }

    #[test]
    fn gate_green_other_diff_starts_fresh() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green(gate_files()));
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        assert!(entry.record_gate_build("log"));
        assert!(entry.record_gate_review(&tree[..12], &"e".repeat(64)));
        let mut changed = gate_files();
        changed.insert("foo.spec".to_string(), "e".repeat(32));
        assert!(entry.record_gate_green(changed));
        let stamp = entry.gate_stamp.as_ref().unwrap();
        assert!(stamp.review.is_none());
        assert!(stamp.build.is_none());
        assert!(stamp.rpms.is_none());
    }

    fn go_verdict(tree: &str) -> OcrVerdict {
        OcrVerdict::go(
            tree.to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect("grader names the OCR run")
    }

    fn no_go_verdict(tree: &str) -> OcrVerdict {
        OcrVerdict::no_go(
            tree.to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![crate::worker::OcrFinding {
                file: "foo.spec".to_string(),
                line: 1,
                evidence: "the bump drops a patch".to_string(),
                grade: crate::worker::OcrGrade::Low,
            }],
        )
        .expect("a NO-GO with a low is valid")
    }

    fn go_with_nits_verdict(tree: &str) -> OcrVerdict {
        OcrVerdict::go_with_nits(
            tree.to_string(),
            "ocr-run-1".to_string(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
            vec![crate::worker::OcrFinding {
                file: "foo.spec".to_string(),
                line: 1,
                evidence: "nit: wording".to_string(),
                grade: crate::worker::OcrGrade::Nit,
            }],
        )
        .expect("a GO with nits only is valid")
    }

    /// Build a testing-held entry for `foo`, record the verdict
    /// built from its filing's tree, then approve the held filing.
    /// Returns the entry's graduation streak after the approve.
    fn approve_held(q: &mut Queue, verdict: fn(&str) -> OcrVerdict) -> u32 {
        let fingerprint = add_testing_held(q);
        let tree = q
            .find("foo")
            .unwrap()
            .pending_filing
            .as_ref()
            .expect("filing present")
            .tree
            .clone();
        q.record_ocr_verdict("foo", "", verdict(&tree), &tree, &live())
            .expect("verdict records");
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(&fingerprint, "approve", "tom", None, None),
            &live(),
        )
        .expect("approve records");
        q.find("foo").unwrap().testing_graduation_streak
    }

    fn stamped_entry_with_verdict() -> QueueEntry {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green(gate_files()));
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        entry.ocr_verdict = Some(go_verdict(&tree));
        entry
    }

    #[test]
    fn ocr_verdict_gate_green_same_tree_keeps() {
        let mut entry = stamped_entry_with_verdict();
        assert!(entry.record_gate_green(gate_files()));
        let verdict = entry.ocr_verdict.as_ref().expect("verdict kept");
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
    }

    #[test]
    fn ocr_verdict_gate_green_changes_only_drops() {
        let mut entry = stamped_entry_with_verdict();
        let mut changed = gate_files();
        changed.insert("foo.changes".to_string(), "d".repeat(32));
        assert!(entry.record_gate_green(changed));
        assert!(entry.ocr_verdict.is_none());
    }

    #[test]
    fn ocr_verdict_gate_green_other_diff_drops() {
        let mut entry = stamped_entry_with_verdict();
        let mut changed = gate_files();
        changed.insert("foo.spec".to_string(), "e".repeat(32));
        assert!(entry.record_gate_green(changed));
        assert!(entry.ocr_verdict.is_none());
    }

    #[test]
    fn drop_gate_stamp_clears_ocr_verdict() {
        // Tree-move clearing rule: a red
        // run deletes the stamp, and the verdict judged that
        // stamp's tree — it goes with the stamp instead of
        // surviving beside a tree nothing stamps.
        let mut entry = stamped_entry_with_verdict();
        assert!(entry.drop_gate_stamp());
        assert!(entry.gate_stamp.is_none());
        assert!(entry.ocr_verdict.is_none());
    }

    #[test]
    fn ocr_verdict_recorded_and_bound_to_tree() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let tree = "abc123def456";
        q.record_ocr_verdict("foo", "", go_verdict(tree), tree, &live())
            .expect("matching tree records");
        let verdict = q
            .find("foo")
            .unwrap()
            .ocr_verdict
            .as_ref()
            .expect("verdict recorded");
        assert_eq!(verdict.kind(), OcrVerdictKind::Go);
        assert_eq!(verdict.tree(), tree);
        // A verdict on another tree is refused and leaves the
        // recorded verdict untouched.
        let err = q
            .record_ocr_verdict("foo", "", go_verdict("deadbeef"), tree, &live())
            .expect_err("mismatched tree refused");
        assert!(err.0.contains("does not match"), "{err:?}");
        assert_eq!(
            q.find("foo").unwrap().ocr_verdict.as_ref().unwrap().tree(),
            tree
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ocr_verdict_from_skill_block_records_as_nogo() {
        // The skill mapping plugs into the submitter's verdict
        // leg: a BLOCK verdict file maps to a NoGo sidecar, and
        // recording it on the entry keeps the NoGo (a GO leg
        // never files on it).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let tree = format!("abcdef012345{}", "ab".repeat(26));
        let text =
            "BLOCK — tree abcdef012345\n1. foo.spec:42 Version does not match the tarball.\n";
        let verdict = crate::worker::parse_skill_verdict(text, "verdict.txt")
            .expect("skill BLOCK parses")
            .to_ocr_verdict(&tree, "2026-12-14T18:00:00Z")
            .expect("BLOCK maps to NoGo");
        q.record_ocr_verdict("foo", "", verdict, &tree, &live())
            .expect("mapped NoGo records");
        let recorded = q
            .find("foo")
            .unwrap()
            .ocr_verdict
            .as_ref()
            .expect("verdict recorded");
        assert_eq!(recorded.kind(), OcrVerdictKind::NoGo);
        assert_eq!(recorded.tree(), tree.as_str());
        assert_eq!(recorded.grader(), "skill-changes-review");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ocr_verdict_without_grader_is_refused_at_construction() {
        // A verdict that cannot name its grader cannot gate
        // a filing — `go` refuses it at construction, and so does
        // deserialization, so no graderless verdict can be built
        // to smuggle into the gate. `record_ocr_verdict` still
        // validates too, as the backstop for any future
        // construction path.
        let err = OcrVerdict::go(
            "abc123def456".to_string(),
            String::new(),
            None,
            "2026-12-09T17:30:00Z".to_string(),
        )
        .expect_err("graderless verdict refused at construction");
        assert!(err.contains("grader"), "{err:?}");
        let shape = serde_json::json!({
            "verdict": "Go",
            "findings": [],
            "tree": "abc123def456",
            "grader": "",
            "model": null,
            "at": "2026-12-09T17:30:00Z",
        });
        let err = serde_json::from_value::<OcrVerdict>(shape)
            .expect_err("graderless verdict refused at deserialization");
        assert!(err.to_string().contains("grader"), "{err:?}");
    }

    #[test]
    fn ocr_verdict_old_queue_file_loads_none() {
        let legacy = tmp_path();
        fs::write(
            &legacy,
            r#"{"entries":[{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"pending","created_at":"0","updated_at":"0"}]}"#,
        )
        .unwrap();
        let q = Queue::open(&legacy).unwrap();
        assert!(q.find("foo").unwrap().ocr_verdict.is_none());
        let _ = fs::remove_file(&legacy);
    }

    #[test]
    fn gate_review_needs_matching_tree_prefix() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        // No stamp: nothing to record a review on.
        assert!(!entry.record_gate_review(&"b".repeat(12), &"e".repeat(64)));
        assert!(entry.record_gate_green(gate_files()));
        let tree = entry.gate_stamp.as_ref().unwrap().tree.clone();
        // A prefix of another tree is refused and drops the review.
        assert!(entry.record_gate_review(&tree[..12], &"e".repeat(64)));
        assert!(!entry.record_gate_review(&"0".repeat(12), &"e".repeat(64)));
        assert!(entry.gate_stamp.as_ref().unwrap().review.is_none());
        // A short prefix never binds.
        assert!(!entry.record_gate_review(&tree[..11], &"e".repeat(64)));
    }

    #[test]
    fn gate_build_refuses_an_invalid_kind() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        // No stamp: nothing to record a build on, whatever the kind.
        assert!(!entry.record_gate_build("log"));
        assert!(!entry.record_gate_build("bogus"));
        assert!(entry.record_gate_green(gate_files()));
        // Only `log` and `obs` record; anything else is refused
        // and leaves the stamp untouched — the valid build recorded
        // before it survives the refused attempt.
        assert!(entry.record_gate_build("log"));
        assert!(!entry.record_gate_build("bogus"));
        assert_eq!(
            entry
                .gate_stamp
                .as_ref()
                .unwrap()
                .build
                .as_ref()
                .unwrap()
                .kind,
            "log"
        );
        assert!(entry.record_gate_build("obs"));
        assert_eq!(
            entry
                .gate_stamp
                .as_ref()
                .unwrap()
                .build
                .as_ref()
                .unwrap()
                .kind,
            "obs"
        );
        assert!(!entry.record_gate_build(""));
        assert_eq!(
            entry
                .gate_stamp
                .as_ref()
                .unwrap()
                .build
                .as_ref()
                .unwrap()
                .kind,
            "obs"
        );
    }

    #[test]
    fn gate_green_stamps_nothing_without_present_files() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(!entry.record_gate_green(BTreeMap::new()));
        assert!(
            !entry.record_gate_green(BTreeMap::from([("foo.spec".to_string(), "-".to_string())]))
        );
        assert!(entry.gate_stamp.is_none());
        // `_link` and `_service:*` are not part of the tree.
        let mut files = gate_files();
        files.insert("_link".to_string(), "f".repeat(32));
        files.insert("_service:foo".to_string(), "f".repeat(32));
        assert!(entry.record_gate_green(files));
        let stamp = entry.gate_stamp.as_ref().unwrap();
        assert_eq!(stamp.files.len(), 2);
        assert!(!stamp.files.contains_key("_link"));
    }

    #[test]
    fn gate_red_drops_stamp_and_build() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(!entry.drop_gate_stamp());
        assert!(!entry.drop_gate_build());
        assert!(entry.record_gate_green(gate_files()));
        assert!(entry.record_gate_build("obs"));
        assert!(entry.drop_gate_build());
        assert!(!entry.drop_gate_build());
        assert!(entry.gate_stamp.is_some());
        assert!(entry.drop_gate_stamp());
        assert!(!entry.drop_gate_stamp());
        assert!(entry.gate_stamp.is_none());
    }

    fn add_entry(q: &mut Queue, package: &str, kind: UpdateKind) {
        q.add(
            QueueEntry::new(package, "1.9", "2.0", "repology", &Target::Factory, kind),
            DedupChecks::none(),
            &live(),
        )
        .unwrap();
    }

    #[test]
    fn lock_stale_and_reclaimable_boundaries() {
        // No progress for 30 minutes is stale; a lock is
        // reclaimable only when it is also over 1 hour old.
        let mut lock = ItemLock::new("worker-1", 1000);
        assert!(!lock.is_stale(1000 + 1799));
        assert!(lock.is_stale(1000 + 1800));
        assert!(!lock.reclaimable(1000 + 3599));
        assert!(lock.reclaimable(1000 + 3600));
        // Progress keeps a long-held lock alive: heartbeating at
        // 4500 means the lock is not stale at 6200 (1700s of
        // silence), even though it is 5200s old.
        lock.heartbeat(4500);
        assert!(!lock.is_stale(6200));
        assert!(!lock.reclaimable(6200));
        // An unreadable timestamp counts as no progress.
        lock.last_progress_at = "garbage".to_string();
        assert!(lock.is_stale(6200));
    }

    #[test]
    fn load_migrates_lock_carried_action_intent_onto_the_entry() {
        // Older files carry the intent on the lock; loading one
        // moves it onto the entry, so a crashed mid-filing entry
        // keeps its duplicate-filing guard across the upgrade —
        // and the lock no longer carries it.
        let path = tmp_path();
        let text = r#"[{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"1000","updated_at":"1000","lock":{"locked_by":"worker-1","locked_at":"1000","last_progress_at":"1000","action_intent":"file SR 1401757 for foo"}}]"#;
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(
            entry.action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        assert!(entry.lock.as_ref().unwrap().action_intent.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn load_migrates_lock_carried_action_intent_from_store_object() {
        // The store-object shape ({entries: [...]}) shares the
        // post-convergence migration in Queue::load, so a
        // lock-carried intent moves onto the entry there too —
        // pin both shapes, not just the legacy bare array.
        let path = tmp_path();
        let text = r#"{"entries":[{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"1000","updated_at":"1000","lock":{"locked_by":"worker-1","locked_at":"1000","last_progress_at":"1000","action_intent":"file SR 1401757 for foo"}}]}"#;
        fs::write(&path, text).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(
            entry.action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        assert!(entry.lock.as_ref().unwrap().action_intent.is_none());
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn load_carries_lock_intent_from_compact_discarded_duplicate() {
        // A lock-carried intent on a compact-discarded duplicate
        // survives onto the kept entry instead of dropping with
        // the duplicate — whether the duplicate is the older
        // entry the newer one replaces, or the older entry the
        // newer one keeps out. First-wins: an intent already on
        // the kept entry stands.
        let older_with_intent = r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"1000","updated_at":"1000","lock":{"locked_by":"worker-1","locked_at":"1000","last_progress_at":"1000","action_intent":"file SR 1401757 for foo"}}"#;
        let newer_without = r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"2000","updated_at":"2000"}"#;
        // The duplicate is the older entry, replaced by the newer.
        let path = tmp_path();
        fs::write(&path, format!("[{older_with_intent},{newer_without}]")).unwrap();
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.entries.len(), 1);
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        // The duplicate is the older entry, kept out by the newer.
        let path = tmp_path();
        fs::write(&path, format!("[{newer_without},{older_with_intent}]")).unwrap();
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.entries.len(), 1);
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        // An intent already on the kept entry stands (first-wins).
        let newer_with_intent = r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"2000","updated_at":"2000","action_intent":"file SR 1401758 for foo"}"#;
        let path = tmp_path();
        fs::write(&path, format!("[{newer_with_intent},{older_with_intent}]")).unwrap();
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.entries.len(), 1);
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401758 for foo")
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn load_carries_entry_intent_from_compact_discarded_duplicate() {
        // An entry-level intent on a compact-discarded duplicate
        // survives onto the kept entry too — the duplicate may
        // already have migrated its lock intent onto the entry
        // before compaction dropped it. First-wins: an intent
        // already on the kept entry stands, and an entry-level
        // intent on the dropped duplicate wins over its lock's.
        let older_with_intent = r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"1000","updated_at":"1000","action_intent":"file SR 1401757 for foo"}"#;
        let newer_without = r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"2000","updated_at":"2000"}"#;
        // The duplicate is the older entry, replaced by the newer.
        let path = tmp_path();
        fs::write(&path, format!("[{older_with_intent},{newer_without}]")).unwrap();
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.entries.len(), 1);
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        // The duplicate is the older entry, kept out by the newer.
        let path = tmp_path();
        fs::write(&path, format!("[{newer_without},{older_with_intent}]")).unwrap();
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.entries.len(), 1);
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        // An entry-level intent on the dropped duplicate wins over
        // its lock's when both are set.
        let older_both = r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"in_progress","created_at":"1000","updated_at":"1000","action_intent":"file SR 1401757 for foo","lock":{"locked_by":"worker-1","locked_at":"1000","last_progress_at":"1000","action_intent":"file SR 1401756 for foo"}}"#;
        let path = tmp_path();
        fs::write(&path, format!("[{older_both},{newer_without}]")).unwrap();
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.entries.len(), 1);
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1401757 for foo")
        );
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn lock_without_content_fields_loads_empty() {
        // A lock written before the content fields exist loads
        // with no step, no refs, and content as old as the lock.
        let old: ItemLock = serde_json::from_str(
            r#"{"locked_by":"worker-1","locked_at":"1000","last_progress_at":"1000"}"#,
        )
        .unwrap();
        assert_eq!(old.step, None);
        assert_eq!(old.progress, HandoffProgress::default());
        assert_eq!(old.progress_at, "");
        assert_eq!(old.progress_at_secs(), 1000);
        assert_eq!(old.action_intent, None);
    }

    #[test]
    fn spawn_record_defaults_to_none_on_old_entries() {
        // A queue entry written before the spawn record existed
        // loads with no record — old queue files keep loading.
        let old: QueueEntry = serde_json::from_str(
            r#"{"package":"foo","factory_version":"1.9","upstream_version":"2.0","status":"pending","created_at":"0","updated_at":"0"}"#,
        )
        .unwrap();
        assert_eq!(old.spawn_record, None);
    }

    #[test]
    fn spawn_record_round_trips() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.spawn_record = Some(SpawnRecord::new(
            "run-1",
            "abc123container",
            "freshcrab-run-1",
            "/srv/freshcrab/runs/run-1",
        ));
        let text = serde_json::to_string(&entry).unwrap();
        let back: QueueEntry = serde_json::from_str(&text).unwrap();
        assert_eq!(back.spawn_record, entry.spawn_record);
        assert_eq!(back.spawn_record.as_ref().unwrap().run_id, "run-1");
        assert_eq!(
            back.spawn_record.as_ref().unwrap().container_id,
            Some("abc123container".to_string())
        );
        assert_eq!(
            back.spawn_record.as_ref().unwrap().backend,
            AgentBackend::Opencode
        );
        assert_eq!(back.spawn_record.as_ref().unwrap().handover_path, None);
    }

    #[test]
    fn spawn_record_leaf1_shape_loads_as_opencode() {
        // An old record (plain container strings, no
        // backend, no handover path) loads with the Muse fields at
        // their defaults — old queue files keep loading.
        let old: SpawnRecord = serde_json::from_str(
            r#"{"run_id":"run-1","container_id":"abc123","container_name":"freshcrab-run-1","started_at":"0","workdir":"/srv/runs/run-1"}"#,
        )
        .unwrap();
        assert_eq!(old.backend, AgentBackend::Opencode);
        assert_eq!(old.container_id, Some("abc123".to_string()));
        assert_eq!(old.handover_path, None);
    }

    #[test]
    fn spawn_record_muse_round_trips() {
        let record = SpawnRecord::new_muse(
            "run-2",
            "/srv/freshcrab/handover/run-2.json",
            "/srv/freshcrab/handover/work/run-2",
        );
        assert_eq!(record.backend, AgentBackend::Muse);
        assert_eq!(record.container_id, None);
        assert_eq!(record.container_name, None);
        assert_eq!(
            record.handover_path,
            Some("/srv/freshcrab/handover/run-2.json".to_string())
        );
        let text = serde_json::to_string(&record).unwrap();
        let back: SpawnRecord = serde_json::from_str(&text).unwrap();
        assert_eq!(back, record);
    }

    #[test]
    fn spawn_record_container_prefers_the_id_else_the_name() {
        // The one id-else-name resolution: the id wins when both
        // are set, the name answers when only it is, and a Muse
        // spawn (neither) answers None. A precedence change lands
        // here, not once per consumer.
        let both = SpawnRecord::new("run-1", "abc123", "freshcrab-run-1", "/tmp/run-1");
        assert_eq!(both.container(), Some("abc123"));
        let mut name_only = both.clone();
        name_only.container_id = None;
        assert_eq!(name_only.container(), Some("freshcrab-run-1"));
        let mut neither = both.clone();
        neither.container_id = None;
        neither.container_name = None;
        assert_eq!(neither.container(), None);
        let muse = SpawnRecord::new_muse(
            "run-2",
            "/srv/freshcrab/handover/run-2.json",
            "/srv/freshcrab/handover/work/run-2",
        );
        assert_eq!(muse.container(), None);
    }

    #[test]
    fn record_spawn_for_refuses_a_second_live_spawn() {
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        queue
            .add(
                QueueEntry::new(
                    "foo",
                    "1.9",
                    "2.0",
                    "repology",
                    &Target::Factory,
                    UpdateKind::Routine,
                ),
                DedupChecks::none(),
                &live(),
            )
            .unwrap();
        queue
            .record_spawn_for(
                "foo",
                "",
                SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1"),
                &live(),
            )
            .unwrap();
        assert_eq!(
            queue
                .find_for("foo", "")
                .unwrap()
                .spawn_record
                .as_ref()
                .unwrap()
                .run_id,
            "run-1"
        );
        assert!(queue
            .record_spawn_for(
                "foo",
                "",
                SpawnRecord::new_muse("run-2", "/srv/handover/run-2.json", "/srv/work/run-2"),
                &live(),
            )
            .is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn record_spawn_for_refusal_names_the_instance() {
        // The refusal names the (package, instance) pair like
        // `no_entry_error`: a bare package is ambiguous when two
        // instances of one package are queued.
        let path = tmp_path();
        let mut queue = Queue::open(&path).unwrap();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        entry.instance = "default".to_string();
        queue.add(entry, DedupChecks::none(), &live()).unwrap();
        queue
            .record_spawn_for(
                "foo",
                "default",
                SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1"),
                &live(),
            )
            .unwrap();
        let err = queue
            .record_spawn_for(
                "foo",
                "default",
                SpawnRecord::new_muse("run-2", "/srv/handover/run-2.json", "/srv/work/run-2"),
                &live(),
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("(instance \"default\")"),
            "refusal must name the instance: {err}"
        );
        assert!(
            err.to_string().contains("run-1"),
            "refusal must name the live run: {err}"
        );
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn lock_content_report_refreshes_progress_at() {
        let mut lock = ItemLock::new("worker-1", 1000);
        assert_eq!(lock.progress_at, "1000");
        assert_eq!(lock.progress_at_secs(), 1000);
        // A bare heartbeat refreshes the progress timestamp only.
        lock.heartbeat(1500);
        assert_eq!(lock.last_progress_at, "1500");
        assert_eq!(lock.progress_at, "1000");
        // A content report refreshes both timestamps.
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.last_progress_at, "2000");
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.progress_at_secs(), 2000);
    }

    #[test]
    fn lock_content_report_without_new_content_is_a_bare_heartbeat() {
        // A keep-alive that reports nothing, and one that re-passes
        // the last-known step and refs, both leave the snapshot and
        // the content timestamp untouched — only the progress
        // timestamp advances. New content still refreshes both.
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert_eq!(lock.progress_at, "2000");
        lock.report_content(None, HandoffProgress::default(), 3000);
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "3000");
        lock.report_content(Some("build".to_string()), progress.clone(), 4000);
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "4000");
        lock.report_content(Some("validate".to_string()), progress.clone(), 5000);
        assert_eq!(lock.step.as_deref(), Some("validate"));
        assert_eq!(lock.progress_at, "5000");
        assert_eq!(lock.last_progress_at, "5000");
    }

    #[test]
    fn lock_content_report_with_known_step_advances() {
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.last_progress_at, "2000");
        assert_eq!(lock.progress_at, "2000");
    }

    #[test]
    fn lock_content_report_with_handover_step_lands() {
        // The Muse live-executor handover step is a known step:
        // the executor reports the branch project
        // through it, and the report must land instead of being
        // discarded as a bare heartbeat.
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: None,
            pending_filing: false,
        };
        lock.report_content(Some("handover".to_string()), progress.clone(), 2000);
        assert_eq!(lock.step.as_deref(), Some("handover"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
    }

    #[test]
    fn lock_content_report_with_unknown_step_is_a_bare_heartbeat() {
        // A step outside the fixed set proves liveness only: it
        // refreshes the progress timestamp and advances nothing
        // else, so a free-text step from the executor can never
        // invent a pipeline stage.
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("bogus".to_string()), progress, 2000);
        assert_eq!(lock.step, None);
        assert_eq!(lock.progress, HandoffProgress::default());
        assert_eq!(lock.progress_at, "1000");
        assert_eq!(lock.last_progress_at, "2000");
    }

    #[test]
    fn lock_content_report_with_unknown_step_keeps_the_known_step() {
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert_eq!(lock.progress_at, "2000");
        let other = HandoffProgress {
            branch_project: Some("home:worker:branches:bar".to_string()),
            gate_stamp_tree: Some("def456".to_string()),
            pending_filing: true,
        };
        lock.report_content(Some("bogus".to_string()), other, 3000);
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "3000");
    }

    #[test]
    fn merge_heartbeat_adopts_a_same_second_content_change() {
        // The stamps are second-resolution: a report landing in the
        // same second as the recorded one carries the same stamp
        // with different content, and a strict newer-than drops it.
        // Same second plus different content merges.
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        let mut disk = ItemLock::new("worker-1", 1000);
        disk.report_content(Some("validate".to_string()), progress.clone(), 2000);
        assert!(lock.merge_heartbeat(&disk));
        assert_eq!(lock.step.as_deref(), Some("validate"));
        assert_eq!(lock.progress_at, "2000");
    }

    #[test]
    fn merge_heartbeat_ignores_an_identical_same_second_report() {
        // Same second and same content is a no-op re-merge, not a
        // merge: the inequality is what keeps a re-read from
        // reporting a merge that adopted nothing.
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        let mut disk = ItemLock::new("worker-1", 1000);
        disk.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert!(!lock.merge_heartbeat(&disk));
    }

    #[test]
    fn merge_heartbeat_ignores_an_older_report() {
        // An older disk report never overwrites a newer in-memory
        // one, even when the content differs.
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("validate".to_string()), progress.clone(), 3000);
        let mut disk = ItemLock::new("worker-1", 1000);
        disk.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert!(!lock.merge_heartbeat(&disk));
        assert_eq!(lock.step.as_deref(), Some("validate"));
        assert_eq!(lock.progress_at, "3000");
    }

    #[test]
    fn handoff_progress_from_lock_is_the_locks_snapshot() {
        let mut lock = ItemLock::new("worker-1", 1000);
        assert_eq!(
            HandoffProgress::from_lock(&lock),
            HandoffProgress::default()
        );
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: None,
            pending_filing: true,
        };
        lock.report_content(Some("file".to_string()), progress.clone(), 2000);
        assert_eq!(HandoffProgress::from_lock(&lock), progress);
    }

    #[test]
    fn lock_identical_content_report_is_a_heartbeat() {
        let mut lock = ItemLock::new("worker-1", 1000);
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        lock.report_content(Some("build".to_string()), progress.clone(), 2000);
        assert_eq!(lock.progress_at, "2000");
        // An identical re-report proves liveness only.
        lock.report_content(Some("build".to_string()), progress.clone(), 3000);
        assert_eq!(lock.last_progress_at, "3000");
        assert_eq!(lock.progress_at, "2000");
        // A new step advances the content timestamp.
        lock.report_content(Some("validate".to_string()), progress, 4000);
        assert_eq!(lock.last_progress_at, "4000");
        assert_eq!(lock.progress_at, "4000");
    }

    #[test]
    fn lock_content_report_merges_refs_incrementally() {
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.report_content(
            Some("branch".to_string()),
            HandoffProgress {
                branch_project: Some("home:worker:branches:foo".to_string()),
                gate_stamp_tree: None,
                pending_filing: false,
            },
            2000,
        );
        // A report carrying only the new tree keeps the branch.
        lock.report_content(
            Some("build".to_string()),
            HandoffProgress {
                branch_project: None,
                gate_stamp_tree: Some("abc123".to_string()),
                pending_filing: false,
            },
            3000,
        );
        assert_eq!(
            lock.progress.branch_project.as_deref(),
            Some("home:worker:branches:foo")
        );
        assert_eq!(lock.progress.gate_stamp_tree.as_deref(), Some("abc123"));
        assert_eq!(lock.progress_at, "3000");
        // A `None` report over a recorded ref is no new content.
        lock.report_content(
            Some("build".to_string()),
            HandoffProgress {
                branch_project: None,
                gate_stamp_tree: None,
                pending_filing: false,
            },
            4000,
        );
        assert_eq!(
            lock.progress.branch_project.as_deref(),
            Some("home:worker:branches:foo")
        );
        assert_eq!(lock.progress.gate_stamp_tree.as_deref(), Some("abc123"));
        assert_eq!(lock.progress_at, "3000");
        assert_eq!(lock.last_progress_at, "4000");
        // New refs without a step keep the recorded step.
        lock.report_content(
            None,
            HandoffProgress {
                branch_project: None,
                gate_stamp_tree: Some("def456".to_string()),
                pending_filing: false,
            },
            4500,
        );
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(
            lock.progress.branch_project.as_deref(),
            Some("home:worker:branches:foo")
        );
        assert_eq!(lock.progress.gate_stamp_tree.as_deref(), Some("def456"));
        assert_eq!(lock.progress_at, "4500");
        assert_eq!(lock.last_progress_at, "4500");
        // A `true` filing sticks for the lock's lifetime; a fresh
        // lock (unlock/relock) is the reset, since handing the
        // filing to the submitter releases the lock.
        lock.report_content(
            Some("file".to_string()),
            HandoffProgress {
                branch_project: None,
                gate_stamp_tree: None,
                pending_filing: true,
            },
            5000,
        );
        assert!(lock.progress.pending_filing);
        lock.report_content(
            Some("file".to_string()),
            HandoffProgress {
                branch_project: None,
                gate_stamp_tree: None,
                pending_filing: false,
            },
            6000,
        );
        assert!(lock.progress.pending_filing);
        assert_eq!(
            lock.progress.branch_project.as_deref(),
            Some("home:worker:branches:foo")
        );
    }

    #[test]
    fn handoff_progress_from_lock_with_entry_falls_back_to_entry() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green(gate_files()));
        entry.pending_filing = Some(pending_filing());
        let entry_refs = HandoffProgress::from_entry(&entry);
        assert!(entry_refs.gate_stamp_tree.is_some());
        assert!(entry_refs.pending_filing);
        // An empty lock falls back to the entry refs wholesale.
        let lock = ItemLock::new("worker-1", 1000);
        assert_eq!(
            HandoffProgress::from_lock_with_entry(&lock, &entry),
            entry_refs
        );
        // Lock refs win where recorded; the entry fills the rest.
        let mut branch_lock = ItemLock::new("worker-1", 1000);
        branch_lock.report_content(
            Some("branch".to_string()),
            HandoffProgress {
                branch_project: Some("home:worker:branches:foo".to_string()),
                gate_stamp_tree: None,
                pending_filing: false,
            },
            2000,
        );
        let merged = HandoffProgress::from_lock_with_entry(&branch_lock, &entry);
        assert_eq!(
            merged.branch_project.as_deref(),
            Some("home:worker:branches:foo")
        );
        assert_eq!(merged.gate_stamp_tree, entry_refs.gate_stamp_tree);
        assert!(merged.pending_filing);
    }

    #[test]
    fn handoff_record_from_entry_uses_lock_with_entry_fallback() {
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(entry.record_gate_green(gate_files()));
        entry.pending_filing = Some(pending_filing());
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.report_content(
            Some("branch".to_string()),
            HandoffProgress {
                branch_project: Some("home:worker:branches:foo".to_string()),
                gate_stamp_tree: None,
                pending_filing: false,
            },
            2000,
        );
        entry.lock = Some(lock);
        let record = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            None,
        );
        // The lock's branch plus the entry's stamp and filing.
        assert_eq!(
            record.progress.branch_project.as_deref(),
            Some("home:worker:branches:foo")
        );
        assert_eq!(
            record.progress.gate_stamp_tree,
            HandoffProgress::from_entry(&entry).gate_stamp_tree
        );
        assert!(record.progress.pending_filing);
        // The plan's branch still wins when one resolved.
        let planned = HandoffRecord::from_entry(
            &entry,
            HandoffKind::Llm,
            "build",
            Vec::new(),
            "is this failure mechanical?",
            "",
            Some("home:plan:branches:foo"),
        );
        assert_eq!(
            planned.progress.branch_project.as_deref(),
            Some("home:plan:branches:foo")
        );
    }

    #[test]
    fn lock_entry_conflict_and_relock() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().attempts, 1);
        // Another executor may not take a held lock.
        assert!(q.lock_entry("foo", "worker-2", 1001, &live()).is_err());
        // The same executor re-locking refreshes progress without
        // a second attempt.
        q.lock_entry("foo", "worker-1", 2000, &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().attempts, 1);
        assert_eq!(
            q.find("foo")
                .unwrap()
                .lock
                .as_ref()
                .unwrap()
                .last_progress_at,
            "2000"
        );
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: None,
            pending_filing: false,
        };
        q.heartbeat_entry(
            "foo",
            Some("build".to_string()),
            progress.clone(),
            2500,
            &live(),
        )
        .unwrap();
        let lock = q.find("foo").unwrap().lock.clone().unwrap();
        assert_eq!(lock.last_progress_at, "2500");
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2500");
        q.unlock_entry("foo", &live()).unwrap();
        assert!(q.find("foo").unwrap().lock.is_none());
        // Heartbeat and intent on an unlocked entry fail; unlock is
        // idempotent.
        assert!(q
            .heartbeat_entry("foo", None, HandoffProgress::default(), 2600, &live())
            .is_err());
        assert!(q
            .record_action_intent("foo", "file SR 1 for foo", &live())
            .is_err());
        q.unlock_entry("foo", &live()).unwrap();
        assert!(q.lock_entry("missing", "worker-1", 1000, &live()).is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn heartbeat_entry_for_reports_to_the_pinned_instance() {
        // The entry identity is (package, instance): two entries
        // for the same package report to their own lock, never to
        // the first match. The store is loaded from a file: `add`
        // refuses a second entry for a package already in flight,
        // but the file can hold both (the fix-work router stamps
        // the second once the first is terminal). Both entries
        // carry a non-empty instance: load compacts same-package
        // entries whose instance is empty on either side
        // (`matches_work_item`), so only distinct non-empty
        // instances coexist.
        let path = tmp_path();
        let plain = r#"{"package": "foo", "instance": "default", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-1", "locked_at": "1000", "last_progress_at": "1000"}}"#;
        let other = r#"{"package": "foo", "instance": "other", "factory_version": "1.9", "upstream_version": "2.0", "status": "pending", "created_at": "1000", "updated_at": "1000", "lock": {"locked_by": "worker-2", "locked_at": "1000", "last_progress_at": "1000"}}"#;
        std::fs::write(
            &path,
            format!("{{\"entries\": [{plain}, {other}], \"reviews\": []}}"),
        )
        .unwrap();
        let mut q = Queue::open(&path).unwrap();
        q.heartbeat_entry_for(
            "foo",
            "other",
            Some("build".to_string()),
            HandoffProgress::default(),
            2000,
            &live(),
        )
        .unwrap();
        let plain = q.find_for("foo", "default").unwrap().lock.clone().unwrap();
        assert_eq!(plain.step, None);
        let pinned = q.find_for("foo", "other").unwrap().lock.clone().unwrap();
        assert_eq!(pinned.step.as_deref(), Some("build"));
        // A pair that does not exist errors instead of falling
        // back to the first match.
        assert!(q
            .heartbeat_entry_for(
                "foo",
                "missing",
                None,
                HandoffProgress::default(),
                2000,
                &live()
            )
            .is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn heartbeat_entry_content_round_trips_through_save_and_load() {
        // A content report persists: after save and re-open the
        // lock still carries the step, the refs, and the content
        // timestamp — the snapshot a re-spawned worker re-verifies.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: true,
        };
        q.heartbeat_entry(
            "foo",
            Some("file".to_string()),
            progress.clone(),
            2000,
            &live(),
        )
        .unwrap();
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        let lock = q.find("foo").unwrap().lock.clone().unwrap();
        assert_eq!(lock.step.as_deref(), Some("file"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "2000");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn heartbeat_guarded_save_keeps_a_dispatchers_mutation() {
        // A heartbeat during dispatch does not lose the dispatcher's
        // mutation. The daemon holds the queue open for its whole run (and
        // its flock with it), so the heartbeat loads read-only and saves
        // guarded: the file ends up with both the dispatcher's lock and the
        // heartbeat's report, never the heartbeat's snapshot alone.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        // The heartbeat loads after the dispatcher's save, so its
        // load-time stamp matches the file: one guarded save lands.
        let mut heartbeat = Queue::open_read(&path).unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: true,
        };
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                progress.clone(),
                2000,
                &live(),
            )
            .unwrap();
        assert_eq!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        drop(heartbeat);
        // The daemon drops without saving: its in-memory queue predates the
        // heartbeat, and a save here would overwrite the report.
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let lock = q.find("foo").unwrap().lock.clone().unwrap();
        assert_eq!(lock.locked_by, "dispatcher");
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn heartbeat_guarded_save_retries_when_the_file_changes_mid_attempt() {
        // The file changes between the heartbeat's load and its save: the
        // guarded save refuses, the heartbeat reloads and re-applies, and
        // the retry lands with both the dispatcher's mutations and the
        // report. This is the reload-and-retry the heartbeat CLI runs.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        let mut heartbeat = Queue::open_read(&path).unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                progress.clone(),
                2000,
                &live(),
            )
            .unwrap();
        // The dispatcher mutates again after the heartbeat loaded: an
        // action intent, the durable guard against re-committing a
        // possibly-landed write.
        daemon
            .record_action_intent("foo", "file SR 1 for foo", &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        // The first guarded save refuses: the file moved under the load.
        assert_eq!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Changed
        );
        // Reload, re-apply the same report, save again: it lands now.
        heartbeat.load().unwrap();
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                progress.clone(),
                2000,
                &live(),
            )
            .unwrap();
        assert_eq!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        drop(heartbeat);
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let entry = q.find("foo").unwrap();
        let lock = entry.lock.clone().unwrap();
        assert_eq!(lock.locked_by, "dispatcher");
        assert_eq!(entry.action_intent.as_deref(), Some("file SR 1 for foo"));
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_save_keeps_a_mid_cycle_heartbeat() {
        // The daemon reloads once at
        // cycle start and its saves are blind renames, so a heartbeat
        // landing after the reload and before the cycle-end save was
        // silently discarded. The daemon side now merges the
        // heartbeat fields before saving, so both writers are
        // guarded, not just one.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        // The heartbeat lands after the daemon's load: a content
        // report at 2000.
        let mut heartbeat = Queue::open_read(&path).unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: true,
        };
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                progress.clone(),
                2000,
                &live(),
            )
            .unwrap();
        assert_eq!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        drop(heartbeat);
        // The daemon mutates in-memory after the heartbeat landed
        // (an action intent) and saves: the heartbeat's report must
        // survive the save alongside the daemon's mutation.
        daemon
            .record_action_intent("foo", "file SR 1 for foo", &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let entry = q.find("foo").unwrap();
        let lock = entry.lock.clone().unwrap();
        assert_eq!(lock.locked_by, "dispatcher");
        assert_eq!(entry.action_intent.as_deref(), Some("file SR 1 for foo"));
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "2000");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_returns_false_when_the_file_is_missing() {
        // A missing file means no heartbeat landed: the merge is a
        // no-op, not an error — the daemon's first save creates it.
        let path = tmp_path();
        let mut q = Queue::empty(&path, None);
        assert!(!q.merge_disk_changes().unwrap());
    }

    #[test]
    fn merge_disk_changes_returns_false_for_an_unparsable_file() {
        // Unparsable bytes carry no heartbeat to adopt: the merge
        // heals loudly (the save proceeds over them) instead of
        // erroring the daemon's save.
        let path = tmp_path();
        fs::write(&path, "not json at all").unwrap();
        let mut q = Queue::empty(&path, None);
        assert!(!q.merge_disk_changes().unwrap());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn merge_disk_changes_adopts_a_same_second_report() {
        // The fields-level half of the same-second fix: a heartbeat
        // landing in the same second as the daemon's recorded content,
        // with a different step, survives the daemon's save.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:worker:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        // A first report lands at 2000; the daemon reloads, so its
        // in-memory content is the 2000 report too.
        let mut first = Queue::open_read(&path).unwrap();
        first
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                progress.clone(),
                2000,
                &live(),
            )
            .unwrap();
        assert!(matches!(
            first.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(first);
        daemon.load().unwrap();
        // A second report lands in the same second with a new step.
        let mut heartbeat = Queue::open_read(&path).unwrap();
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("validate".to_string()),
                progress.clone(),
                2000,
                &live(),
            )
            .unwrap();
        assert!(matches!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(heartbeat);
        // The daemon mutates in-memory and saves: the same-second
        // report must survive alongside the daemon's mutation.
        daemon
            .record_action_intent("foo", "file SR 1 for foo", &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let entry = q.find("foo").unwrap();
        let lock = entry.lock.clone().unwrap();
        assert_eq!(lock.step.as_deref(), Some("validate"));
        assert_eq!(lock.progress_at, "2000");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_wildcard_uses_first_disk_instance() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let path = dir.path().join("queue.json");
        let path = path.to_str().unwrap();
        let mut daemon = Queue::open(path).unwrap();
        daemon.entries = vec![hotfix_entry("foo", "z"), hotfix_entry("foo", "a")];
        daemon.save(&live()).unwrap();
        daemon.entries.truncate(1);
        daemon.entries[0].instance.clear();
        let mut cli = Queue::open_read(path).unwrap();
        cli.entries[0].attempts = 3;
        cli.entries[1].attempts = 7;
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        assert!(daemon.merge_disk_changes().unwrap());
        assert_eq!(daemon.entries.len(), 1);
        assert_eq!(daemon.entries[0].attempts, 3);
    }

    #[test]
    fn merge_disk_changes_adopts_cli_pending_target_cleanups() {
        // A CLI takeover defers a target cleanup into the pending
        // list while the daemon holds the queue: the daemon's save
        // must adopt the addition, not write its own list over it.
        // A shared run keeps the daemon's path; a disk-only run is
        // adopted whole.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.record_pending_target_cleanup(
            "run-1",
            "/tmp/handover/run-1.json",
            "handover not yet terminal",
        );
        daemon.save(&live()).unwrap();
        // The CLI takes over while the daemon holds the queue: it
        // changes the shared run's path and defers its own run's
        // cleanup. The change is a direct mutation of the loaded
        // entry: record_pending_target_cleanup refuses to overwrite
        // an existing run id, so re-recording run-1 would be a
        // no-op and the merge would have nothing to decide.
        let mut cli = Queue::open_read(&path).unwrap();
        cli.pending_target_cleanups[0].handover_path = "/tmp/handover/run-1-other.json".to_string();
        cli.record_pending_target_cleanup(
            "run-2",
            "/tmp/handover/run-2.json",
            "handover not yet terminal",
        );
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // The daemon's own change is a new entry; its save must
        // keep that, keep its own cleanup path for the shared run,
        // and adopt the CLI's run.
        add_entry(&mut daemon, "bar", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        assert_eq!(daemon.pending_target_cleanups().len(), 2);
        assert_eq!(daemon.pending_target_cleanups()[0].run_id, "run-1");
        assert_eq!(
            daemon.pending_target_cleanups()[0].handover_path,
            "/tmp/handover/run-1.json"
        );
        assert_eq!(daemon.pending_target_cleanups()[1].run_id, "run-2");
        assert_eq!(
            daemon.pending_target_cleanups()[1].handover_path,
            "/tmp/handover/run-2.json"
        );
        // The daemon then sweeps run-1 (the cache is deleted and
        // the entry leaves the list — the sweep itself is covered
        // by the reclaim tests); the next save must not resurrect
        // it from the disk copy, which still carries the CLI's
        // re-record of the swept run. The snapshot is the oracle:
        // run-1 was loaded, so its disk copy is stale.
        daemon
            .pending_target_cleanups
            .retain(|c| c.run_id != "run-1");
        daemon.save(&live()).unwrap();
        assert_eq!(daemon.pending_target_cleanups().len(), 1);
        assert_eq!(daemon.pending_target_cleanups()[0].run_id, "run-2");
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        assert_eq!(q.pending_target_cleanups().len(), 1);
        assert_eq!(q.pending_target_cleanups()[0].run_id, "run-2");
        assert!(q.find("bar").is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_adopts_a_cli_queued_entry() {
        // Finding 1: the daemon's save merged only heartbeat fields,
        // so a CLI-queued entry (absent from the daemon's snapshot)
        // was erased by the next daemon save. A full merge adopts it.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        // The CLI queues a new entry while the daemon holds the queue.
        let mut cli = Queue::open_read(&path).unwrap();
        add_entry(&mut cli, "bar", UpdateKind::Routine);
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // The daemon's own change is a lock on its entry; its save
        // must keep that and adopt the CLI's entry.
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        assert!(q.find("bar").is_some());
        assert_eq!(
            q.find("foo").unwrap().lock.as_ref().unwrap().locked_by,
            "dispatcher"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_adopts_a_cli_claim() {
        // Finding 1: a CLI claim on an unlocked entry was erased by
        // the daemon's save, because the daemon's snapshot had no
        // lock to merge. The full merge adopts the disk lock when
        // the daemon holds none.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        let mut cli = Queue::open_read(&path).unwrap();
        cli.claim_entry_for("foo", "", "worker-1", None, &live())
            .unwrap();
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // The daemon's own change is a new entry; its save must keep
        // that and adopt the CLI's claim.
        add_entry(&mut daemon, "bar", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        assert!(q.find("bar").is_some());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.events.iter().any(|e| e.event == "claimed"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_adopts_a_cli_claim_after_an_instance_restamp() {
        // OCR low 2: the daemon's Hotfix refresh stamps the
        // in-memory instance ("" -> "default") after the load, so a
        // snapshot lookup by the memory instance misses and the CLI
        // claim is lost. The snapshot is looked up by the disk
        // entry's identity, which still carries the load-time one.
        // The refresh only runs for a non-in-flight entry, so the
        // daemon finishes the entry in memory first (unsaved, so
        // the disk copy is still pending for the CLI's claim).
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        daemon.set_status("foo", "done", &live()).unwrap();
        // The CLI claims the entry as loaded (instance "").
        let mut cli = Queue::open_read(&path).unwrap();
        cli.claim_entry_for("foo", "", "worker-1", None, &live())
            .unwrap();
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // A Hotfix refresh stamps the in-memory instance; the
        // snapshot still keys the entry under "".
        let mut hotfix = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Hotfix,
        );
        hotfix.instance = "default".to_string();
        daemon.add(hotfix, DedupChecks::none(), &live()).unwrap();
        assert_eq!(
            daemon.find_for("foo", "default").unwrap().instance,
            "default"
        );
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let entry = q.find_for("foo", "default").unwrap();
        assert_eq!(entry.instance, "default");
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.events.iter().any(|e| e.event == "claimed"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_unions_journals() {
        // Finding 1: the journal is per-entry and append-only, so a
        // daemon save must union the disk journal with its own —
        // the CLI's claim event and the daemon's event both survive.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        let mut cli = Queue::open_read(&path).unwrap();
        cli.claim_entry_for("foo", "", "worker-1", None, &live())
            .unwrap();
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // The daemon's own change is an external event on the same
        // entry: its status wins (the daemon touched it), but the
        // CLI's claim event and lock survive the union.
        daemon
            .record_external_event(
                "foo",
                "",
                &ExternalEvent {
                    to: "updating".to_string(),
                    agent: "worker-1".to_string(),
                    event: "transition".to_string(),
                    blocker: None,
                    ask: None,
                    options: Vec::new(),
                    factory_version: None,
                    upstream_version: None,
                },
                &live(),
            )
            .unwrap();
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.events.iter().any(|e| e.event == "claimed"));
        assert!(entry.events.iter().any(|e| e.to == "updating"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn merge_disk_changes_adopts_record_heartbeat_by_instance_and_reference() {
        // The records loop reads the shared (instance, reference)
        // match: a heartbeat on ("default", "obs:123") merges into
        // that record only — the same reference on another instance
        // keeps its own lock untouched. A reference-only match
        // would adopt the heartbeat into the wrong record.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        for instance in ["default", "other"] {
            let mut record =
                ReviewRecord::new("obs:123", instance, "obs", "bump foo", "someone", None);
            record.lock = Some(ItemLock::new("dispatcher", 1000));
            daemon.reviews_mut().push(record);
        }
        daemon.save(&live()).unwrap();
        // A heartbeat lands on the default instance only: a new
        // step at 2000, like a record heartbeat report would write.
        let mut disk = Queue::open_read(&path).unwrap();
        let record = disk
            .reviews_mut()
            .iter_mut()
            .find(|r| r.instance == "default")
            .unwrap();
        let lock = record.lock.as_mut().unwrap();
        lock.step = Some("build".to_string());
        lock.progress_at = "2000".to_string();
        lock.last_progress_at = "2000".to_string();
        assert!(matches!(
            disk.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(disk);
        assert!(daemon.merge_disk_changes().unwrap());
        let matched = daemon
            .reviews()
            .iter()
            .find(|r| r.instance == "default")
            .unwrap();
        assert_eq!(
            matched.lock.as_ref().unwrap().step.as_deref(),
            Some("build")
        );
        let other = daemon
            .reviews()
            .iter()
            .find(|r| r.instance == "other")
            .unwrap();
        assert_eq!(other.lock.as_ref().unwrap().step, None);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_save_keeps_a_bare_mid_cycle_heartbeat() {
        // Same guard for a bare heartbeat: only the progress
        // timestamp moved on disk, so only it merges — the recorded
        // step and refs stay the daemon's.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        daemon
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                progress.clone(),
                1500,
                &live(),
            )
            .unwrap();
        daemon.save(&live()).unwrap();
        let mut heartbeat = Queue::open_read(&path).unwrap();
        heartbeat
            .heartbeat_entry("foo", None, HandoffProgress::default(), 2000, &live())
            .unwrap();
        assert_eq!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        drop(heartbeat);
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let lock = q.find("foo").unwrap().lock.clone().unwrap();
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "1500");
        assert_eq!(lock.last_progress_at, "2000");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_merge_keeps_a_newer_in_memory_updated_at() {
        // The merge adopted the disk `updated_at`
        // unconditionally, rewinding an entry the daemon had moved
        // on after the disk copy was written. The merge keeps the
        // newer of the two stamps — the heartbeat fields still move,
        // only the stamp is a max, not an overwrite.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        // The heartbeat lands after the daemon's load: a content
        // report at 2000.
        let mut heartbeat = Queue::open_read(&path).unwrap();
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                HandoffProgress::default(),
                2000,
                &live(),
            )
            .unwrap();
        assert!(matches!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(heartbeat);
        // The daemon moves its entry on after the heartbeat landed,
        // so its stamp is newer than the disk copy's.
        daemon
            .entries
            .iter_mut()
            .find(|e| e.package == "foo")
            .unwrap()
            .updated_at = "9999999999".to_string();
        assert!(daemon.merge_disk_changes().unwrap());
        let entry = daemon.find("foo").unwrap();
        let lock = entry.lock.clone().unwrap();
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "2000");
        assert_eq!(entry.updated_at, "9999999999");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_merge_takes_the_disk_stamp_when_it_is_newer() {
        // The other direction, pinning the numeric comparison:
        // the in-memory stamp "999" sorts after any real epoch
        // string lexicographically ("9..." > "1...") while being
        // numerically older, so a text comparison would keep it and
        // a numeric one takes the disk stamp.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon
            .lock_entry("foo", "dispatcher", 1000, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        let mut heartbeat = Queue::open_read(&path).unwrap();
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                HandoffProgress::default(),
                2000,
                &live(),
            )
            .unwrap();
        assert!(matches!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(heartbeat);
        let disk_updated_at = Queue::open_read(&path)
            .unwrap()
            .find("foo")
            .unwrap()
            .updated_at
            .clone();
        daemon
            .entries
            .iter_mut()
            .find(|e| e.package == "foo")
            .unwrap()
            .updated_at = "999".to_string();
        assert!(daemon.merge_disk_changes().unwrap());
        let entry = daemon.find("foo").unwrap();
        assert_eq!(entry.lock.clone().unwrap().progress_at, "2000");
        assert_eq!(entry.updated_at, disk_updated_at);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_save_does_not_merge_a_different_lock() {
        // The disk lock is another lock incarnation (re-taken after
        // reclaim): its heartbeat fields belong to that lock, not to
        // the daemon's, so nothing merges and the daemon's lock wins.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        // A fresh lock: the daemon-wins rule needs a live lock —
        // a stale one yields to the disk lock (see
        // `merge_lock_fields`).
        let now = now_unix();
        daemon
            .lock_entry("foo", "dispatcher", now, &live())
            .unwrap();
        daemon.save(&live()).unwrap();
        let mut other = Queue::open_read(&path).unwrap();
        other.unlock_entry("foo", &live()).unwrap();
        other
            .lock_entry("foo", "other-worker", 1500, &live())
            .unwrap();
        other
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                HandoffProgress::default(),
                2000,
                &live(),
            )
            .unwrap();
        assert_eq!(
            other.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        drop(other);
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let lock = q.find("foo").unwrap().lock.clone().unwrap();
        assert_eq!(lock.locked_by, "dispatcher");
        assert_eq!(lock.step, None);
        assert_eq!(lock.last_progress_at, now.to_string());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_save_does_not_merge_a_different_record_lock() {
        // Records share the lock rule (see `merge_lock_fields`):
        // a lock the daemon took after load wins over a disk lock
        // of a different identity, even though the snapshot —
        // refreshed by the daemon's own save — already carries it.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        let record = ReviewRecord::new("obs:123", "default", "obs", "bump foo", "someone", None);
        daemon.reviews_mut().push(record);
        daemon.save(&live()).unwrap();
        // A fresh lock: the daemon-wins rule needs a live lock —
        // a stale one yields to the disk lock (see
        // `merge_lock_fields`).
        let now = now_unix();
        // The daemon takes the record lock after load and saves.
        {
            let mut reviews = ReviewQueue::new(&mut daemon);
            assert!(reviews
                .lock_record("default", "obs:123", "dispatcher", now, &live())
                .unwrap());
            reviews.save(&live()).unwrap();
        }
        // Another writer replaces the record lock on disk.
        let mut other = Queue::open_read(&path).unwrap();
        let record = other
            .reviews_mut()
            .iter_mut()
            .find(|r| r.instance == "default")
            .unwrap();
        record.lock = Some(ItemLock::new("other-worker", 1000));
        assert!(matches!(
            other.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(other);
        // The daemon's own change is an unrelated entry; its save
        // must keep its own record lock.
        add_entry(&mut daemon, "bar", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let record = q
            .reviews()
            .iter()
            .find(|r| r.instance == "default")
            .unwrap();
        assert_eq!(record.lock.as_ref().unwrap().locked_by, "dispatcher");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_save_adopts_a_cli_takeover_of_a_stale_lock() {
        // CR3 finding 1: the daemon starts with a stale lock held
        // by A (snapshot and memory both hold A) and the CLI claim
        // replaces it with B. The daemon's next unrelated save
        // must adopt B, not write A back.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.lock_entry("foo", "worker-a", 1000, &live()).unwrap();
        daemon.save(&live()).unwrap();
        drop(daemon);
        // Reopen as the held-open daemon: the snapshot holds A.
        let mut daemon = Queue::open(&path).unwrap();
        // The CLI takes over the stale lock (taken at 1000, no
        // progress since — reclaimable at any real now).
        let mut cli = Queue::open_read(&path).unwrap();
        cli.claim_entry_for("foo", "", "worker-b", None, &live())
            .unwrap();
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // The daemon's own change is a new entry; its save must keep
        // that and adopt the CLI's takeover.
        add_entry(&mut daemon, "bar", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        assert!(q.find("bar").is_some());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-b");
        assert!(entry.events.iter().any(|e| e.event == "claimed"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn daemon_save_adopts_a_cli_cleared_lock() {
        // CR3 finding 1, second half: a lock the CLI cleared on
        // disk must stay cleared — the daemon's save must not
        // resurrect it.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_entry(&mut daemon, "foo", UpdateKind::Routine);
        daemon.lock_entry("foo", "worker-a", 1000, &live()).unwrap();
        daemon.save(&live()).unwrap();
        drop(daemon);
        let mut daemon = Queue::open(&path).unwrap();
        let mut cli = Queue::open_read(&path).unwrap();
        cli.unlock_entry("foo", &live()).unwrap();
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        add_entry(&mut daemon, "bar", UpdateKind::Routine);
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        assert!(q.find("bar").is_some());
        assert!(q.find("foo").unwrap().lock.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn load_records_stamps_only_after_a_successful_parse() {
        // Stamps recorded before the
        // parse named bytes the store never adopted when the file was
        // corrupt. The stamps now move only once the parse has
        // succeeded, so a failed load leaves the previous stamps.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.save(&live()).unwrap();
        q.load().unwrap();
        let mtime = q.loaded_mtime;
        let hash = q.loaded_hash;
        assert!(mtime.is_some() && hash.is_some());
        std::fs::write(&path, "not json at all").unwrap();
        assert!(q.load().is_err());
        assert_eq!(q.loaded_mtime, mtime);
        assert_eq!(q.loaded_hash, hash);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn heartbeat_guarded_save_in_dry_run_writes_nothing() {
        // Dry-run logs the would-do and writes nothing: there is no race
        // to guard, so the guarded save reports written without touching
        // the file.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.save(&live()).unwrap();
        drop(q);
        let before = std::fs::read(&path).unwrap();
        let mut heartbeat = Queue::open_read(&path).unwrap();
        heartbeat
            .heartbeat_entry("foo", None, HandoffProgress::default(), 2000, &dry())
            .unwrap();
        assert_eq!(
            heartbeat.save_if_unmodified(&dry()).unwrap(),
            GuardedSave::Written
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn heartbeat_entry_without_new_content_keeps_the_snapshot() {
        // The store method routes through the same rule: a
        // keep-alive through `heartbeat_entry` never erases the
        // snapshot a re-spawned worker re-verifies.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let progress = HandoffProgress {
            branch_project: Some("home:fluff:branches:foo".to_string()),
            gate_stamp_tree: Some("abc123".to_string()),
            pending_filing: false,
        };
        q.heartbeat_entry(
            "foo",
            Some("build".to_string()),
            progress.clone(),
            2000,
            &live(),
        )
        .unwrap();
        q.heartbeat_entry("foo", None, HandoffProgress::default(), 3000, &live())
            .unwrap();
        q.heartbeat_entry(
            "foo",
            Some("build".to_string()),
            progress.clone(),
            4000,
            &live(),
        )
        .unwrap();
        let lock = q.find("foo").unwrap().lock.clone().unwrap();
        assert_eq!(lock.step.as_deref(), Some("build"));
        assert_eq!(lock.progress, progress);
        assert_eq!(lock.progress_at, "2000");
        assert_eq!(lock.last_progress_at, "4000");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn lock_entry_refuses_terminal_statuses() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        for status in ["done", "blocked", "escalated"] {
            q.set_status("foo", status, &live()).unwrap();
            assert!(q.lock_entry("foo", "worker-1", 1000, &live()).is_err());
        }
        q.set_status("foo", "pending", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        // An entry carrying a status no code writes any more is
        // refused too: the lockable set is an allowlist
        // (pending/in_progress), not a refusal list.
        let weird_path = tmp_path();
        let weird_json = r#"[{"package": "foo", "factory_version": "1.9", "upstream_version": "2.0", "source": "repology", "status": "migrating", "created_at": "1", "updated_at": "1"}]"#;
        fs::write(&weird_path, weird_json).unwrap();
        let mut weird = Queue::open(&weird_path).unwrap();
        assert!(weird.lock_entry("foo", "worker-1", 1000, &live()).is_err());
        drop(weird);
        let _ = fs::remove_file(&weird_path);
        let _ = fs::remove_file(format!("{weird_path}.lock"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_reports_nothing_in_dry_run() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &dry(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 0,
                cleared_handover_paths: Vec::new(),
            }
        );
        // Nothing moved: the entry is still in progress and locked.
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_clears_stale_lock_on_pending_entry() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        // Locked while still pending: the worker died before
        // transitioning to in_progress. The stale lock is
        // reclaimed like an in_progress one.
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 1,
                parked: 0,
                cleared_handover_paths: Vec::new(),
            }
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        // The attempt survives reclaim: the requeued entry is an
        // already-attempted item.
        assert_eq!(entry.attempts, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_requeues_without_intent() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 1,
                parked: 0,
                cleared_handover_paths: Vec::new(),
            }
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        // The attempt survives reclaim: the requeued entry is an
        // already-attempted item.
        assert_eq!(entry.attempts, 1);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_clears_the_spawn_and_names_its_handover_file() {
        // A stale parked entry re-queues without its spawn: the
        // lock is gone, so a lingering spawn record would refuse
        // the next spawn. The reclaimed handover
        // path rides the report so the caller can remove the
        // orphaned file.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 1,
                parked: 0,
                cleared_handover_paths: vec![(
                    "/srv/handover/run-1.json".to_string(),
                    "reclaimed stale lock".to_string(),
                )],
            }
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        // And a fresh spawn records again — the reclaim did not
        // leave a refusal behind.
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-2", "/srv/handover/run-2.json", "/srv/work/run-2"),
            &live(),
        )
        .unwrap();
        assert_eq!(
            q.find("foo").unwrap().spawn_record.as_ref().unwrap().run_id,
            "run-2"
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_clears_the_spawn_on_the_escalated_arm_too() {
        // The intent arm escalates instead of re-queuing, but the
        // stale spawn must go there as well: the entry is
        // re-queued later, and a lingering record would refuse
        // the next spawn.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", "/srv/handover/run-1.json", "/srv/work/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR 1401757 for foo", &live())
            .unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 1,
                cleared_handover_paths: vec![(
                    "/srv/handover/run-1.json".to_string(),
                    "reclaimed with unreconciled action intent: file SR 1401757 for foo"
                        .to_string(),
                )],
            }
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_escalates_a_permanently_unreadable_handover() {
        // A malformed handover file fails the revoke the same way
        // every cycle: escalate it for triage instead of pinning
        // the entry in_progress with its stale lock forever. The
        // malformed file stays for the human; the escalated entry
        // keeps no live spawn.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = dir.path().join("run-1.json");
        std::fs::write(&handover_path, "{not json").unwrap();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/srv/work/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        assert!(entry.spawn_record.is_none());
        assert!(
            entry
                .escalation_reason
                .as_deref()
                .unwrap()
                .contains("permanently unreadable"),
            "{:?}",
            entry.escalation_reason
        );
        assert!(handover_path.exists());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    #[cfg(unix)]
    fn reclaim_preserves_the_spawn_when_the_revoke_fails_transiently() {
        // A permission failure can heal (the operator fixes the
        // permissions), so it is transient: the entry stays
        // in_progress with its stale lock and spawn for the next
        // cycle instead of escalating.
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = dir.path().join("run-1.json");
        std::fs::write(&handover_path, "{}").unwrap();
        std::fs::set_permissions(&handover_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged container (root / DAC override) can still
        // read a 0000 file, so a successful probe skips only this
        // permission-dependent case instead of failing the suite.
        if crate::test_support::file_is_readable(&handover_path) {
            eprintln!("skipping: chmod 0000 did not deny reads (running as root?)");
            std::fs::set_permissions(&handover_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            return;
        }
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/srv/work/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(report.requeued, 0);
        assert_eq!(report.parked, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        assert!(entry.spawn_record.is_some());
        std::fs::set_permissions(&handover_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn guarded_save_accepts_a_queue_over_the_old_cap() {
        // The daemon can write a valid queue over 64 MiB (load and
        // save are unbounded), so the heartbeat's guarded save must
        // accept it too: a cap the load does not enforce would
        // refuse the store and let every live lock go stale.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        // Pad one entry past the old 64 MiB cap: the serialized
        // store is a legitimate queue the daemon wrote, not a
        // runaway file.
        let entry = q.entries.iter_mut().find(|e| e.package == "foo").unwrap();
        entry.escalation_reason = Some("x".repeat(65 * 1024 * 1024));
        q.save(&live()).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 64 * 1024 * 1024);
        let mut heartbeat = Queue::open_read(&path).unwrap();
        heartbeat
            .heartbeat_entry(
                "foo",
                Some("build".to_string()),
                HandoffProgress::default(),
                2000,
                &live(),
            )
            .unwrap();
        assert_eq!(
            heartbeat.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        );
        drop(heartbeat);
        drop(q);
        let reloaded = Queue::open_read(&path).unwrap();
        assert_eq!(
            reloaded
                .find("foo")
                .unwrap()
                .escalation_reason
                .as_deref()
                .unwrap()
                .len(),
            65 * 1024 * 1024
        );
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_parks_with_intent() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR 1401757 for foo", &live())
            .unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 1,
                cleared_handover_paths: Vec::new(),
            }
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("file SR 1401757 for foo"));
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_action_intent_for_is_instance_scoped() {
        // Two entries for one package on different instances: the
        // intent lands on the entry that will take the action,
        // never the first match for the package.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.add(
            hotfix_entry("foo", "gitlab:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.lock_entry_for("foo", "github:example", "worker-1", 1000, &live())
            .unwrap();
        q.lock_entry_for("foo", "gitlab:example", "worker-2", 1000, &live())
            .unwrap();
        q.record_action_intent_for("foo", "github:example", "file SR for foo", &live())
            .unwrap();
        let github = q.find_for("foo", "github:example").unwrap();
        assert_eq!(github.action_intent.as_deref(), Some("file SR for foo"));
        let gitlab = q.find_for("foo", "gitlab:example").unwrap();
        assert!(gitlab.action_intent.is_none());
        assert!(q
            .record_action_intent_for("foo", "nowhere:example", "file SR for foo", &live())
            .is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn crash_between_post_and_save_parks_instead_of_refiling() {
        // The crash window: the submitter recorded
        // the intent and persisted it, the POST landed, and the
        // run died before `mark_filed` saved. The next run reloads
        // the durable intent and parks the entry instead of
        // re-filing it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_pending_entry(&mut q, "foo");
        q.lock_entry_for("foo", "", "submitter", 1000, &live())
            .unwrap();
        q.record_action_intent_for("foo", "", "file SR for foo", &live())
            .unwrap();
        q.save(&live()).unwrap();
        drop(q);
        let mut q = Queue::open(&path).unwrap();
        let report = q
            .reclaim_stale(1000 + 3600, &live(), &|_| {
                crate::config::DEFAULT_CLAIM_WINDOW_SECS
            })
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 1,
                cleared_handover_paths: Vec::new(),
            }
        );
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("file SR for foo"));
        assert!(entry.lock.is_none());
        // The escalation drops the filing (an escalated entry
        // keeps no pending filing: the human owns the triage now),
        // and the submitter files pending entries only — so the
        // escalated entry is never re-filed. The intent survives
        // in the escalation reason for the triage.
        assert!(entry.pending_filing.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn mark_filed_for_clears_intent() {
        // The success path: the filed id is marked, the lock
        // drops, and the intent clears as reconciled — the SR
        // landed, so a later run never escalates over it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR for foo", &live())
            .unwrap();
        q.mark_filed_for("foo", "", "1400001", &live()).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "done");
        assert_eq!(entry.sr_id.as_deref(), Some("1400001"));
        assert!(entry.lock.is_none());
        assert!(entry.action_intent.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn record_action_intent_for_is_first_wins_and_survives_unlock() {
        // The review side's rule, now shared by the updater side:
        // a second intent never replaces the first — the first may
        // already have landed, and overwriting it would lose the
        // only record of a possibly-landed write. The intent lives
        // on the entry, not the lock: unlocking or leaving
        // in_progress never drops it. Only a reconciled action
        // (mark_filed) clears it.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR 1 for foo", &live())
            .unwrap();
        assert!(q
            .record_action_intent("foo", "file SR 2 for foo", &live())
            .is_err());
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1 for foo")
        );
        q.unlock_entry("foo", &live()).unwrap();
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1 for foo")
        );
        q.set_status("foo", "pending", &live()).unwrap();
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1 for foo")
        );
        // Durable: a save and reload keeps the intent.
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        assert_eq!(
            q.find("foo").unwrap().action_intent.as_deref(),
            Some("file SR 1 for foo")
        );
        drop(q);
        let mut q = Queue::open(&path).unwrap();
        q.mark_filed_for("foo", "", "1400001", &live()).unwrap();
        assert!(q.find("foo").unwrap().action_intent.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
    #[test]
    fn reclaim_requeues_only_its_instance() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.add(
            hotfix_entry("foo", "gitlab:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.set_status_for("foo", "github:example", "in_progress", &live())
            .unwrap();
        q.set_status_for("foo", "gitlab:example", "in_progress", &live())
            .unwrap();
        // Only the github lock is old enough to reclaim; the
        // gitlab lock was taken recently.
        q.lock_entry_for("foo", "github:example", "worker-1", 1000, &live())
            .unwrap();
        q.lock_entry_for("foo", "gitlab:example", "worker-2", 4000, &live())
            .unwrap();
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 1,
                parked: 0,
                cleared_handover_paths: Vec::new(),
            }
        );
        let stale = q.find_for("foo", "github:example").unwrap();
        assert_eq!(stale.status, "pending");
        assert!(stale.lock.is_none());
        let fresh = q.find_for("foo", "gitlab:example").unwrap();
        assert_eq!(fresh.status, "in_progress");
        assert!(fresh.lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_parks_only_its_instance() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.add(
            hotfix_entry("foo", "gitlab:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.set_status_for("foo", "github:example", "in_progress", &live())
            .unwrap();
        q.set_status_for("foo", "gitlab:example", "in_progress", &live())
            .unwrap();
        q.lock_entry_for("foo", "github:example", "worker-1", 1000, &live())
            .unwrap();
        q.lock_entry_for("foo", "gitlab:example", "worker-2", 4000, &live())
            .unwrap();
        // No `record_action_intent_for` exists: attach the intent
        // to the entry directly — it lives there, not on the lock.
        let at = q
            .entries
            .iter()
            .position(|e| e.matches_identity("foo", "github:example"))
            .unwrap();
        q.entries[at].action_intent = Some("file SR 1401757 for foo".to_string());
        let report = q
            .reclaim_stale(4600, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 1,
                cleared_handover_paths: Vec::new(),
            }
        );
        let parked = q.find_for("foo", "github:example").unwrap();
        assert_eq!(parked.status, "escalated");
        assert!(parked
            .escalation_reason
            .as_ref()
            .unwrap()
            .contains("file SR 1401757 for foo"));
        assert!(parked.lock.is_none());
        let other = q.find_for("foo", "gitlab:example").unwrap();
        assert_eq!(other.status, "in_progress");
        assert!(other.lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn reclaim_skips_fresh_and_progressing_locks() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "fresh", UpdateKind::Routine);
        add_entry(&mut q, "busy", UpdateKind::Routine);
        q.set_status("fresh", "in_progress", &live()).unwrap();
        q.set_status("busy", "in_progress", &live()).unwrap();
        q.lock_entry("fresh", "worker-1", 4900, &live()).unwrap();
        q.lock_entry("busy", "worker-2", 1000, &live()).unwrap();
        // The busy worker reported progress at 4000: 1000s of
        // silence at 5000, so its lock is not stale.
        q.heartbeat_entry("busy", None, HandoffProgress::default(), 4000, &live())
            .unwrap();
        let report = q
            .reclaim_stale(5000, &live(), &|_| crate::config::DEFAULT_CLAIM_WINDOW_SECS)
            .unwrap();
        assert_eq!(
            report,
            ReclaimReport {
                requeued: 0,
                parked: 0,
                cleared_handover_paths: Vec::new(),
            }
        );
        assert!(q.find("fresh").unwrap().lock.is_some());
        assert!(q.find("busy").unwrap().lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn lock_content_silent_boundaries() {
        // Alive but not advancing: heartbeats continue, content
        // frozen for the full reclaim window. A stale lock is
        // reclaim's, not the escalation's, and fresh content is
        // working, not stuck.
        let mut lock = ItemLock::new("worker-1", 1000);
        // Content as old as the lock, heartbeat fresh at 4600.
        lock.heartbeat(4600);
        assert!(lock.content_silent(4600));
        // One second short of the window: not silent yet.
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.heartbeat(4599);
        assert!(!lock.content_silent(4599));
        // Heartbeat a full worker limit old: stale, so reclaim
        // owns it, not the escalation.
        let lock = ItemLock::new("worker-1", 1000);
        assert!(!lock.content_silent(1000 + WORKER_LIMIT_SECS));
        // Content advanced recently, at a non-build step:
        // working, not stuck.
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.report_content(
            Some("validate".to_string()),
            HandoffProgress::default(),
            4000,
        );
        lock.heartbeat(4600);
        assert!(!lock.content_silent(4600));
        // Waiting on the build step: the build is reported once
        // at submission and the worker has no content to report
        // until it finishes, so a healthy build heartbeating
        // past the window — past two windows here — is working,
        // not stuck — for an updater entry. The shared
        // predicate has no exemption: a review lock recorded at
        // the build step is content-silent, so it escalates
        // instead of evading forever.
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.report_content(Some("build".to_string()), HandoffProgress::default(), 1000);
        lock.heartbeat(10000);
        assert!(!lock.content_silent_updater(10000));
        assert!(lock.content_silent(10000));
    }

    #[test]
    fn content_silence_reason_names_frozen_step_and_refs() {
        let mut lock = ItemLock::new("worker-1", 1000);
        lock.report_content(
            Some("build".to_string()),
            HandoffProgress {
                branch_project: Some("home:foo:branches:bar".to_string()),
                gate_stamp_tree: Some("deadbeef".to_string()),
                pending_filing: true,
            },
            1000,
        );
        let reason = lock.content_silence_reason(None);
        assert!(reason.contains("frozen at step 'build'"), "{reason}");
        assert!(
            reason.contains("branch project home:foo:branches:bar"),
            "{reason}"
        );
        assert!(reason.contains("gate stamp tree deadbeef"), "{reason}");
        assert!(reason.contains("filing pending"), "{reason}");
        let bare = ItemLock::new("worker-1", 1000);
        let reason = bare.content_silence_reason(None);
        assert!(reason.contains("frozen before any step"), "{reason}");
        assert!(reason.contains("no refs recorded"), "{reason}");
        // An unreconciled intent survives in the reason: the
        // escalation drops the lock, so the reason is the only
        // record a mutating action may already have landed.
        let intent = ItemLock::new("worker-1", 1000);
        let reason = intent.content_silence_reason(Some("file SR 1401757 for foo"));
        assert!(
            reason.contains("unreconciled action intent: file SR 1401757 for foo"),
            "{reason}"
        );
    }

    #[test]
    fn content_silence_escalation_keeps_the_unreconciled_intent() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent("foo", "file SR 1401757 for foo", &live())
            .unwrap();
        q.heartbeat_entry(
            "foo",
            Some("validate".to_string()),
            HandoffProgress {
                branch_project: Some("home:foo:branches:bar".to_string()),
                gate_stamp_tree: Some("deadbeef".to_string()),
                pending_filing: false,
            },
            1000,
            &live(),
        )
        .unwrap();
        q.heartbeat_entry("foo", None, HandoffProgress::default(), 4600, &live())
            .unwrap();
        let escalated = q.escalate_content_silence(4600, &live()).unwrap();
        assert_eq!(escalated, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        let reason = entry.escalation_reason.as_ref().unwrap();
        assert!(reason.contains("frozen at step 'validate'"), "{reason}");
        assert!(
            reason.contains("unreconciled action intent: file SR 1401757 for foo"),
            "{reason}"
        );
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn content_silence_escalates_heartbeating_lock_with_frozen_content() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        // Content reported at take time, then bare heartbeats:
        // alive for the full reclaim window, never advancing.
        q.heartbeat_entry(
            "foo",
            Some("validate".to_string()),
            HandoffProgress {
                branch_project: Some("home:foo:branches:bar".to_string()),
                gate_stamp_tree: Some("deadbeef".to_string()),
                pending_filing: false,
            },
            1000,
            &live(),
        )
        .unwrap();
        q.heartbeat_entry("foo", None, HandoffProgress::default(), 4600, &live())
            .unwrap();
        let escalated = q.escalate_content_silence(4600, &live()).unwrap();
        assert_eq!(escalated, 1);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        let reason = entry.escalation_reason.as_ref().unwrap();
        assert!(reason.contains("frozen at step 'validate'"), "{reason}");
        assert!(
            reason.contains("branch project home:foo:branches:bar"),
            "{reason}"
        );
        assert!(reason.contains("gate stamp tree deadbeef"), "{reason}");
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn content_silence_skips_healthy_long_build() {
        // A healthy OBS build longer than the reclaim window:
        // the build step is reported once at submission, then
        // bare heartbeats past two windows — working, not
        // stuck, so nothing escalates and the lock survives.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.heartbeat_entry(
            "foo",
            Some("build".to_string()),
            HandoffProgress {
                branch_project: Some("home:foo:branches:bar".to_string()),
                gate_stamp_tree: Some("deadbeef".to_string()),
                pending_filing: false,
            },
            1000,
            &live(),
        )
        .unwrap();
        q.heartbeat_entry("foo", None, HandoffProgress::default(), 10000, &live())
            .unwrap();
        let escalated = q.escalate_content_silence(10000, &live()).unwrap();
        assert_eq!(escalated, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn content_silence_skips_lock_with_advancing_content() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        // Content advanced at 4000, at a non-build step: 600s
        // old at 4600, inside the window — working, not stuck.
        q.heartbeat_entry(
            "foo",
            Some("validate".to_string()),
            HandoffProgress::default(),
            4000,
            &live(),
        )
        .unwrap();
        q.heartbeat_entry("foo", None, HandoffProgress::default(), 4600, &live())
            .unwrap();
        let escalated = q.escalate_content_silence(4600, &live()).unwrap();
        assert_eq!(escalated, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn content_silence_skips_stale_and_fresh_locks() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "stale", UpdateKind::Routine);
        add_entry(&mut q, "fresh", UpdateKind::Routine);
        q.set_status("stale", "in_progress", &live()).unwrap();
        q.set_status("fresh", "in_progress", &live()).unwrap();
        // Stale: no heartbeat since take, reclaim owns it.
        q.lock_entry("stale", "worker-1", 1000, &live()).unwrap();
        // Fresh: locked at 4000, content 600s old at 4600.
        q.lock_entry("fresh", "worker-2", 4000, &live()).unwrap();
        let escalated = q.escalate_content_silence(4600, &live()).unwrap();
        assert_eq!(escalated, 0);
        assert!(q.find("stale").unwrap().lock.is_some());
        assert!(q.find("fresh").unwrap().lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn content_silence_reports_nothing_in_dry_run() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.heartbeat_entry("foo", None, HandoffProgress::default(), 4600, &live())
            .unwrap();
        let escalated = q.escalate_content_silence(4600, &dry()).unwrap();
        assert_eq!(escalated, 0);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert!(entry.lock.is_some());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_orders_security_hotfix_routine() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "routine-pkg", UpdateKind::Routine);
        add_entry(&mut q, "security-pkg", UpdateKind::Security);
        add_entry(&mut q, "hotfix-pkg", UpdateKind::Hotfix);
        let order: Vec<&str> = q.pending().iter().map(|e| e.package.as_str()).collect();
        assert_eq!(order, vec!["security-pkg", "hotfix-pkg", "routine-pkg"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_attempted_first_within_rank() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "fresh", UpdateKind::Routine);
        add_entry(&mut q, "attempted", UpdateKind::Routine);
        // One assignment (then released) marks the entry attempted.
        q.lock_entry("attempted", "worker-1", 1000, &live())
            .unwrap();
        q.unlock_entry("attempted", &live()).unwrap();
        let order: Vec<&str> = q.pending().iter().map(|e| e.package.as_str()).collect();
        assert_eq!(order, vec!["attempted", "fresh"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_applies_override() {
        use crate::config::load_config_text;
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        add_entry(&mut q, "kernel", UpdateKind::Security);
        add_entry(&mut q, "bar", UpdateKind::Hotfix);
        add_entry(&mut q, "vim", UpdateKind::Routine);
        let config = load_config_text("priority_overrides:\n  - vim:security\n").unwrap();
        let order: Vec<&str> = q
            .pending_prioritized(&config, 0)
            .iter()
            .map(|e| e.package.as_str())
            .collect();
        // vim's override promotes it to security; within the rank,
        // insertion order is kept (kernel before vim).
        assert_eq!(order, vec!["kernel", "vim", "bar", "foo"]);
        // A demotion is intended too: a security entry overridden
        // to routine dispatches as routine, behind hotfixes.
        let config = load_config_text("priority_overrides:\n  - kernel:routine\n").unwrap();
        let order: Vec<&str> = q
            .pending_prioritized(&config, 0)
            .iter()
            .map(|e| e.package.as_str())
            .collect();
        assert_eq!(order, vec!["bar", "foo", "kernel", "vim"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn set_wait_state_keeps_window_start_for_same_verdict() {
        use crate::waits::{BuildWaitVerdict, WaitState};
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                next_check_at: 1600,
                reason: "build in flight".to_string(),
                recorded_at: 1000,
            },
            &live(),
        )
        .unwrap();
        // Re-recording the same verdict keeps the window start:
        // the 30-minute STUCK window must elapse across rechecks,
        // not restart on every one.
        q.set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                next_check_at: 2200,
                reason: "build in flight".to_string(),
                recorded_at: 1600,
            },
            &live(),
        )
        .unwrap();
        let wait = q.find("foo").unwrap().wait.as_ref().unwrap();
        assert_eq!(wait.recorded_at, 1000);
        assert_eq!(wait.next_check_at, 2200);
        // A changed verdict starts a new window from its own time.
        q.set_wait_state(
            "foo",
            WaitState {
                verdict: BuildWaitVerdict::Failed,
                next_check_at: 2300,
                reason: "build failed".to_string(),
                recorded_at: 1700,
            },
            &live(),
        )
        .unwrap();
        let wait = q.find("foo").unwrap().wait.as_ref().unwrap();
        assert_eq!(wait.recorded_at, 1700);
        assert_eq!(wait.verdict, BuildWaitVerdict::Failed);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn set_wait_state_for_matches_strict_identity() {
        // Two Hotfix entries for the same package on different
        // instances coexist (see `add_second_instance_hotfix_coexists`);
        // a wait recorded for one must never land on the other.
        // (A Routine entry and a Hotfix entry for the same package
        // collide by design, so the two-entry setup is Hotfix-only.)
        use crate::waits::{BuildWaitVerdict, WaitState};
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.add(
            hotfix_entry("foo", "github:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        q.add(
            hotfix_entry("foo", "gitlab:example"),
            DedupChecks::none(),
            &live(),
        )
        .unwrap()
        .unwrap();
        let state = WaitState {
            verdict: BuildWaitVerdict::Pending,
            next_check_at: 1600,
            reason: "build in flight".to_string(),
            recorded_at: 1000,
        };
        // Record on the second entry: the package-only first
        // match would have landed it on the first.
        q.set_wait_state_for("foo", "gitlab:example", state, &live())
            .unwrap();
        let github = q
            .entries()
            .iter()
            .find(|e| e.package == "foo" && e.instance == "github:example")
            .unwrap();
        assert!(github.wait.is_none());
        let gitlab = q
            .entries()
            .iter()
            .find(|e| e.package == "foo" && e.instance == "gitlab:example")
            .unwrap();
        assert!(gitlab.wait.is_some());
        // And the strict setter refuses an unknown instance
        // instead of landing the wait on the first entry for the
        // package.
        assert!(q
            .set_wait_state_for(
                "foo",
                "other",
                WaitState {
                    verdict: BuildWaitVerdict::Pending,
                    next_check_at: 1600,
                    reason: "build in flight".to_string(),
                    recorded_at: 1000,
                },
                &live(),
            )
            .is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_rotated_resumes_after_cursor_and_wraps() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "aaa", UpdateKind::Routine);
        add_entry(&mut q, "bbb", UpdateKind::Routine);
        add_entry(&mut q, "ccc", UpdateKind::Routine);
        add_entry(&mut q, "ddd", UpdateKind::Routine);
        let config = crate::config::Config::default();
        let order = |q: &Queue, config: &crate::config::Config| {
            // The urgent cap is not under test here: no cap binds.
            q.pending_prioritized_rotated(config, 0, usize::MAX)
                .iter()
                .map(|e| e.package.clone())
                .collect::<Vec<_>>()
        };
        // No cursor: unrotated order.
        assert_eq!(order(&q, &config), vec!["aaa", "bbb", "ccc", "ddd"]);
        // Cursor at "bbb": resume after it, wrap around.
        q.set_scan_cursor(Some("bbb".to_string()));
        assert_eq!(order(&q, &config), vec!["ccc", "ddd", "aaa", "bbb"]);
        // Cursor at the last entry: the next scan starts at the top.
        q.set_scan_cursor(Some("ddd".to_string()));
        assert_eq!(order(&q, &config), vec!["aaa", "bbb", "ccc", "ddd"]);
        // A cursor naming a package no longer queued starts at the top.
        q.set_scan_cursor(Some("gone".to_string()));
        assert_eq!(order(&q, &config), vec!["aaa", "bbb", "ccc", "ddd"]);
        // The cursor survives a save/load roundtrip.
        q.set_scan_cursor(Some("ccc".to_string()));
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.scan_cursor(), Some("ccc"));
        assert_eq!(order(&q, &config), vec!["ddd", "aaa", "bbb", "ccc"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_rotated_keeps_urgent_entries_first() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "aaa", UpdateKind::Routine);
        add_entry(&mut q, "bbb", UpdateKind::Routine);
        add_entry(&mut q, "ccc", UpdateKind::Hotfix);
        add_entry(&mut q, "ddd", UpdateKind::Routine);
        let config = crate::config::Config::default();
        let order = |q: &Queue, config: &crate::config::Config| {
            // The urgent cap is not under test here: no cap binds.
            q.pending_prioritized_rotated(config, 0, usize::MAX)
                .iter()
                .map(|e| e.package.clone())
                .collect::<Vec<_>>()
        };
        // No cursor: the Hotfix entry leads, Routine follows.
        assert_eq!(order(&q, &config), vec!["ccc", "aaa", "bbb", "ddd"]);
        // Cursor at the Hotfix entry: it stays first — the
        // rotation only re-orders the Routine tail.
        q.set_scan_cursor(Some("ccc".to_string()));
        assert_eq!(order(&q, &config), vec!["ccc", "aaa", "bbb", "ddd"]);
        // Cursor at a Routine entry: the Routine tail rotates
        // around it, the Hotfix entry still leads.
        q.set_scan_cursor(Some("bbb".to_string()));
        assert_eq!(order(&q, &config), vec!["ccc", "ddd", "aaa", "bbb"]);
        // Cursor at the last Routine entry: the tail wraps.
        q.set_scan_cursor(Some("ddd".to_string()));
        assert_eq!(order(&q, &config), vec!["ccc", "aaa", "bbb", "ddd"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }
    #[test]
    fn pending_prioritized_rotated_caps_urgent_prefix_at_batch_size() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "h1", UpdateKind::Hotfix);
        add_entry(&mut q, "h2", UpdateKind::Hotfix);
        add_entry(&mut q, "h3", UpdateKind::Hotfix);
        add_entry(&mut q, "r1", UpdateKind::Routine);
        add_entry(&mut q, "r2", UpdateKind::Routine);
        add_entry(&mut q, "r3", UpdateKind::Routine);
        let config = crate::config::Config::default();
        let order = |q: &Queue, config: &crate::config::Config| {
            q.pending_prioritized_rotated(config, 0, 2)
                .iter()
                .map(|e| e.package.clone())
                .collect::<Vec<_>>()
        };
        // No cursor: two Hotfix entries lead, Routine follows,
        // the third Hotfix entry goes behind the Routine tail.
        assert_eq!(order(&q, &config), vec!["h1", "h2", "r1", "r2", "r3", "h3"]);
        // Cursor at a Routine entry: the Routine tail rotates
        // around it, the capped Hotfix head still leads and the
        // third Hotfix entry still trails.
        q.set_scan_cursor(Some("r1".to_string()));
        assert_eq!(order(&q, &config), vec!["h1", "h2", "r2", "r3", "r1", "h3"]);
        // Cursor at a missing package: no rotation anywhere, the
        // capped Hotfix head still leads and the third Hotfix
        // entry still trails.
        q.set_scan_cursor(Some("gone".to_string()));
        assert_eq!(order(&q, &config), vec!["h1", "h2", "r1", "r2", "r3", "h3"]);
        // Cursor at an urgent entry: the cursor is looked up
        // only in the Routine tail, so an urgent entry can never
        // be rotated behind the tail — the capped head still
        // leads and the third Hotfix entry still trails.
        q.set_scan_cursor(Some("h2".to_string()));
        assert_eq!(order(&q, &config), vec!["h1", "h2", "r1", "r2", "r3", "h3"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_rotated_zero_cap_counts_as_one() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "h1", UpdateKind::Hotfix);
        add_entry(&mut q, "h2", UpdateKind::Hotfix);
        add_entry(&mut q, "r1", UpdateKind::Routine);
        let config = crate::config::Config::default();
        let order = |q: &Queue, config: &crate::config::Config, cap: usize| {
            q.pending_prioritized_rotated(config, 0, cap)
                .iter()
                .map(|e| e.package.clone())
                .collect::<Vec<_>>()
        };
        // A zero cap would put every urgent entry behind Routine;
        // it counts as 1 instead: one Hotfix entry leads, the
        // other trails the Routine tail like a cap of 1.
        assert_eq!(order(&q, &config, 0), vec!["h1", "r1", "h2"]);
        assert_eq!(order(&q, &config, 0), order(&q, &config, 1));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_rotated_urgent_tail_promotes_as_head_drains() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "h1", UpdateKind::Hotfix);
        add_entry(&mut q, "h2", UpdateKind::Hotfix);
        add_entry(&mut q, "h3", UpdateKind::Hotfix);
        add_entry(&mut q, "r1", UpdateKind::Routine);
        add_entry(&mut q, "r2", UpdateKind::Routine);
        add_entry(&mut q, "r3", UpdateKind::Routine);
        let config = crate::config::Config::default();
        let order = |q: &Queue, config: &crate::config::Config| {
            q.pending_prioritized_rotated(config, 0, 2)
                .iter()
                .map(|e| e.package.clone())
                .collect::<Vec<_>>()
        };
        // The capped head leads, the Routine tail follows, the
        // urgent trailer waits behind it — outside the
        // dispatcher's scan bound (twice the cap) while Routine
        // is long, without starving Routine.
        assert_eq!(order(&q, &config), vec!["h1", "h2", "r1", "r2", "r3", "h3"]);
        // The head drains as its entries leave pending (dispatch
        // or escalation spends their attempts), promoting the
        // trailer into the head — the wait self-resolves.
        q.set_status("h1", "done", &live()).unwrap();
        q.set_status("h2", "done", &live()).unwrap();
        assert_eq!(order(&q, &config), vec!["h3", "r1", "r2", "r3"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_rotated_urgent_tail_shares_leftover_slots() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "h1", UpdateKind::Hotfix);
        add_entry(&mut q, "h2", UpdateKind::Hotfix);
        add_entry(&mut q, "h3", UpdateKind::Hotfix);
        add_entry(&mut q, "r1", UpdateKind::Routine);
        let config = crate::config::Config::default();
        let order = |q: &Queue, config: &crate::config::Config| {
            q.pending_prioritized_rotated(config, 0, 2)
                .iter()
                .map(|e| e.package.clone())
                .collect::<Vec<_>>()
        };
        // With a short Routine tail the urgent trailer fills the
        // leftover scan slots instead of being dropped: the
        // dispatcher's bound of twice the cap (4 here) still
        // reaches it, so a short Routine tail cannot starve it.
        assert_eq!(order(&q, &config), vec!["h1", "h2", "r1", "h3"]);
        assert_eq!(order(&q, &config).len(), 4);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn add_refresh_carries_an_incoming_handoff() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let live = live();
        // A done Routine entry refreshed by a Hotfix entry that
        // carries a handoff keeps the handoff: the fix-work
        // router enqueues with one, and the refresh must not
        // drop it.
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_status("foo", "done", &live).unwrap();
        let mut fix = QueueEntry::new(
            "foo",
            "",
            "",
            "obs:42",
            &Target::Factory,
            UpdateKind::Hotfix,
        );
        fix.handoff = Some(HandoffRecord::from_entry(
            &fix,
            HandoffKind::Llm,
            "fix",
            Vec::new(),
            "fix the graded finding on obs:42",
            "",
            None,
        ));
        q.add(fix, DedupChecks::none(), &live).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.kind, UpdateKind::Hotfix);
        assert_eq!(entry.status, "pending");
        assert!(entry.handoff.is_some());
        assert_eq!(entry.handoff.as_ref().unwrap().step, "fix");
        // The reverse: a refresh without a handoff clears the
        // old one — the old record belongs to the old version.
        q.set_status("foo", "done", &live).unwrap();
        let plain = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        q.add(plain, DedupChecks::none(), &live).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.kind, UpdateKind::Routine);
        assert!(entry.handoff.is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_prioritized_skips_not_due_waits() {
        use crate::waits::{BuildWaitVerdict, WaitState};
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "waiting-pkg", UpdateKind::Routine);
        add_entry(&mut q, "due-pkg", UpdateKind::Routine);
        add_entry(&mut q, "plain-pkg", UpdateKind::Routine);
        let config = crate::config::Config::default();
        q.set_wait_state(
            "waiting-pkg",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                next_check_at: 2000,
                reason: "build in flight".to_string(),
                recorded_at: 1000,
            },
            &live(),
        )
        .unwrap();
        q.set_wait_state(
            "due-pkg",
            WaitState {
                verdict: BuildWaitVerdict::Pending,
                next_check_at: 1000,
                reason: "build in flight".to_string(),
                recorded_at: 500,
            },
            &live(),
        )
        .unwrap();
        let order: Vec<&str> = q
            .pending_prioritized(&config, 1500)
            .iter()
            .map(|e| e.package.as_str())
            .collect();
        assert_eq!(order, vec!["due-pkg", "plain-pkg"]);
        // Clearing the wait state makes the entry due again.
        q.clear_wait_state("waiting-pkg", &live()).unwrap();
        let order: Vec<&str> = q
            .pending_prioritized(&config, 1500)
            .iter()
            .map(|e| e.package.as_str())
            .collect();
        assert_eq!(order, vec!["waiting-pkg", "due-pkg", "plain-pkg"]);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn set_source_state_roundtrip() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.set_source_state("foo", "repology", SourceState::Ok, &live())
            .unwrap();
        q.set_source_state("foo", "anitya", SourceState::Lost, &live())
            .unwrap();
        assert_eq!(q.source_state("foo", "repology"), Some(SourceState::Ok));
        assert_eq!(q.source_state("foo", "anitya"), Some(SourceState::Lost));
        assert_eq!(q.source_state("foo", "pypi"), None);
        assert!(q
            .set_source_state("missing", "repology", SourceState::Ok, &live())
            .is_err());
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        assert_eq!(q.source_state("foo", "repology"), Some(SourceState::Ok));
        assert_eq!(q.source_state("foo", "anitya"), Some(SourceState::Lost));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pool_stamp_record_read_replace_and_persist() {
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q.pool_stamp("abc-leap-16.0").is_none());
        q.record_pool_stamp("abc-leap-16.0", true, false, &live())
            .unwrap();
        let stamp = q.pool_stamp("abc-leap-16.0").unwrap();
        assert!(stamp.build_green);
        assert!(!stamp.review_pass);
        // Recording again for the same key replaces the verdicts.
        q.record_pool_stamp("abc-leap-16.0", false, true, &live())
            .unwrap();
        let stamp = q.pool_stamp("abc-leap-16.0").unwrap();
        assert!(!stamp.build_green);
        assert!(stamp.review_pass);
        q.save(&live()).unwrap();
        drop(q);
        let q = Queue::open(&path).unwrap();
        let stamp = q.pool_stamp("abc-leap-16.0").unwrap();
        assert!(!stamp.build_green);
        assert!(stamp.review_pass);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pool_stamp_recorded_at_is_audit_only() {
        // `recorded_at` is audit-only: a stamp recorded long ago is
        // still trusted — no decision reads the timestamp, so a
        // stamp holds until it is replaced, however old.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        q.record_pool_stamp("abc-leap-16.0", true, true, &live())
            .unwrap();
        q.save(&live()).unwrap();
        drop(q);
        let text = fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let stamps = value["pool_stamps"].as_array_mut().unwrap();
        assert_eq!(stamps.len(), 1);
        stamps[0]["recorded_at"] = serde_json::Value::String("0".to_string());
        fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let q = Queue::open(&path).unwrap();
        let stamp = q.pool_stamp("abc-leap-16.0").unwrap();
        assert!(stamp.build_green);
        assert!(stamp.review_pass);
        assert_eq!(stamp.recorded_at, "0");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn legacy_store_file_loads_with_new_defaults() {
        // A store file written before locks, attempts, source
        // states, and pool stamps existed loads with the defaults.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.save(&live()).unwrap();
        drop(q);
        let text = fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value["entries"][0].as_object_mut().unwrap().remove("lock");
        value["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove("attempts");
        value["entries"][0]
            .as_object_mut()
            .unwrap()
            .remove("source_states");
        value.as_object_mut().unwrap().remove("pool_stamps");
        fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let q = Queue::open(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert!(entry.lock.is_none());
        assert_eq!(entry.attempts, 0);
        assert!(entry.source_states.is_empty());
        assert!(q.pool_stamp("any").is_none());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn pending_filing_rejects_unknown_fields() {
        // Low 2: the nested filing must reject typos like the
        // top-level completion does, instead of silently
        // ignoring them.
        let text = r#"{
            "kind": "submit",
            "source_project": "home:scarabeus_iv:branches:foo",
            "source_packages": ["foo"],
            "target_project": "devel:languages:python",
            "description": "Update foo to 2.0.",
            "changes_entry": "- Update to 2.0.\n",
            "cves": [],
            "tree": "abc123",
            "bogus_field": 1
        }"#;
        let parsed: Result<PendingFiling, _> = serde_json::from_str(text);
        assert!(
            parsed.is_err(),
            "unknown field must fail the read: {parsed:?}"
        );
    }
    /// One board event for the #632 tests: a transition by
    /// worker-1 unless the test overrides a field.
    fn board_event(to: &str) -> ExternalEvent {
        ExternalEvent {
            to: to.to_string(),
            agent: "worker-1".to_string(),
            event: "transition".to_string(),
            blocker: None,
            ask: None,
            options: Vec::new(),
            factory_version: None,
            upstream_version: None,
        }
    }

    #[test]
    fn board_phase_maps_store_states_to_board_phases() {
        // The board phase is a projection of the store state:
        // pending without a filing is queued, with one it is
        // ready-to-file; in-progress reads the lock step (a step
        // outside gating/reviewing/fixing is updating); done
        // with an SR id is filed, without one it is off the board
        // (skipped work projects as no phase, never queued).
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert_eq!(Queue::board_phase(&entry), "queued");
        entry.pending_filing = Some(pending_filing());
        assert_eq!(Queue::board_phase(&entry), "ready-to-file");
        entry.pending_filing = None;
        entry.status = "in_progress".to_string();
        entry.lock = Some(ItemLock::new("worker-1", now_unix()));
        assert_eq!(Queue::board_phase(&entry), "updating");
        entry.lock.as_mut().unwrap().step = Some("gating".to_string());
        assert_eq!(Queue::board_phase(&entry), "gating");
        entry.lock.as_mut().unwrap().step = Some("reviewing".to_string());
        assert_eq!(Queue::board_phase(&entry), "reviewing");
        entry.lock.as_mut().unwrap().step = Some("fixing".to_string());
        assert_eq!(Queue::board_phase(&entry), "fixing");
        entry.status = "blocked".to_string();
        assert_eq!(Queue::board_phase(&entry), "blocked");
        entry.status = "escalated".to_string();
        assert_eq!(Queue::board_phase(&entry), "waiting-user");
        entry.status = "done".to_string();
        assert_eq!(Queue::board_phase(&entry), "");
        entry.sr_id = Some("1401757".to_string());
        assert_eq!(Queue::board_phase(&entry), "filed");
    }

    #[test]
    fn board_stale_only_counts_in_progress() {
        // Stale is a lock-progress question, never a status
        // question: only in-progress entries can be stale, an
        // in-progress entry with no lock is stale, a fresh lock
        // is not, a lock with no progress for the worker limit
        // is, and an escalated entry waiting on a human is not.
        let now = now_unix();
        let mut entry = QueueEntry::new(
            "foo",
            "1.9",
            "2.0",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        assert!(!Queue::board_stale(&entry, now));
        entry.status = "in_progress".to_string();
        assert!(Queue::board_stale(&entry, now));
        entry.lock = Some(ItemLock::new("worker-1", now));
        assert!(!Queue::board_stale(&entry, now));
        // Alive but not advancing outside the build step: the
        // content went silent while heartbeats continued.
        entry.lock.as_mut().unwrap().progress_at = (now - 3600).to_string();
        entry.lock.as_mut().unwrap().step = Some("gating".to_string());
        assert!(Queue::board_stale(&entry, now));
        // The build wait is exempt: a build longer than the
        // window is working, not stuck.
        entry.lock.as_mut().unwrap().step = Some("build".to_string());
        assert!(!Queue::board_stale(&entry, now));
        // No progress at all for the worker limit is stale
        // whatever the step.
        entry.lock.as_mut().unwrap().last_progress_at = (now - 3600).to_string();
        assert!(Queue::board_stale(&entry, now));
        entry.status = "escalated".to_string();
        assert!(!Queue::board_stale(&entry, now));
    }

    #[test]
    fn external_event_validation_rejects_bad_input() {
        // The board's validation rules, before any state or
        // dry-run gate: an unknown phase, a bad package name,
        // control characters, text over the cap, an ask outside
        // waiting-user, options without an ask, versions outside
        // queued, and a queued event without versions.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        assert!(q
            .record_external_event("foo", "", &board_event("nope"), &dry())
            .is_err());
        assert!(q
            .record_external_event("Bad Name!", "", &board_event("queued"), &dry())
            .is_err());
        let mut event = board_event("updating");
        event.event = "bad\u{1}event".to_string();
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("waiting-user");
        event.ask = Some("x".repeat(301));
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("updating");
        event.ask = Some("which path?".to_string());
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("updating");
        event.ask = Some("which path?".to_string());
        event.options = vec!["a".to_string()];
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("waiting-user");
        event.options = vec!["a".to_string()];
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("updating");
        event.factory_version = Some("1".to_string());
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("queued");
        event.factory_version = Some("bad\u{1}version".to_string());
        event.upstream_version = Some("2".to_string());
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("queued");
        event.factory_version = Some("1".to_string());
        event.upstream_version = Some("x".repeat(301));
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        assert!(q
            .record_external_event("foo", "", &board_event("queued"), &dry())
            .is_err());
        assert!(q
            .record_external_event("foo", "", &board_event("updating"), &dry())
            .is_err());
        // A known phase the event cannot write is an input
        // error naming the writable phases, not a store error:
        // filed, landed and forwarded belong to the submitter /
        // forward path.
        let err = q
            .record_external_event("foo", "", &board_event("filed"), &dry())
            .unwrap_err();
        assert!(
            err.to_string().contains("not by an external event"),
            "err was: {err}"
        );
        let err = q
            .record_external_event("foo", "", &board_event("nope"), &dry())
            .unwrap_err();
        assert!(
            err.to_string().contains("writable phases are"),
            "err was: {err}"
        );
        // The worker, the question and the choices must be
        // nonblank: a blank worker names nobody, a blank
        // question asks nothing, a blank choice is no choice.
        let mut event = board_event("updating");
        event.agent = "   ".to_string();
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("waiting-user");
        event.ask = Some("  ".to_string());
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        event.options = vec!["drop it".to_string(), " ".to_string()];
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        // More options than the cap is refused, not silently
        // truncated to the first ten.
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        event.options = (0..=EVENT_OPTIONS_CAP)
            .map(|i| format!("option {i}"))
            .collect();
        assert!(q.record_external_event("foo", "", &event, &dry()).is_err());
        // A blank claim worker is refused the same way.
        add_foo(&mut q);
        assert!(q.claim_entry_for("foo", "", "  ", None, &dry()).is_err());
        assert!(q
            .claim_entry_for("foo", "", "worker-1", None, &dry())
            .is_ok());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_queued_creates_entry_with_journal() {
        // A queued event for an unknown package creates the
        // entry (versions required) and journals the creation;
        // the journal survives a store reload.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        let mut event = board_event("queued");
        event.factory_version = Some("1".to_string());
        event.upstream_version = Some("2".to_string());
        let line = q.record_external_event("foo", "", &event, &live()).unwrap();
        assert_eq!(line, "foo new→queued: transition");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert_eq!(entry.events.len(), 1);
        assert_eq!(entry.events[0].from, "new");
        assert_eq!(entry.events[0].to, "queued");
        // The backend mutates in memory; the caller saves
        // (the CLI's run_queue_action, the daemon's cycle).
        // The reload is read-only: the open queue holds the
        // flock, so a second open would refuse.
        q.save(&live()).unwrap();
        let reloaded = Queue::open_read(&path).unwrap();
        let entry = reloaded.find("foo").unwrap();
        assert_eq!(entry.events.len(), 1);
        assert_eq!(entry.events[0].event, "transition");
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn external_event_drives_working_phases_and_refuses_other_holder() {
        // Working phases take the lock, set the step and the
        // status, and journal; a live holder blocks another
        // worker, the same worker heartbeats through.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        assert!(q
            .record_external_event("foo", "", &board_event("queued"), &live())
            .is_err());
        let line = q
            .record_external_event("foo", "", &board_event("updating"), &live())
            .unwrap();
        assert_eq!(line, "foo queued→updating: transition");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(
            entry.lock.as_ref().unwrap().step.as_deref(),
            Some("updating")
        );
        assert_eq!(entry.events.len(), 1);
        let mut other = board_event("gating");
        other.agent = "worker-2".to_string();
        assert!(q.record_external_event("foo", "", &other, &live()).is_err());
        let line = q
            .record_external_event("foo", "", &board_event("gating"), &live())
            .unwrap();
        assert_eq!(line, "foo updating→gating: transition");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().step.as_deref(), Some("gating"));
        assert_eq!(entry.events.len(), 2);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_ready_to_file_needs_a_filing() {
        // ready-to-file is a pending filing, not a status word:
        // without one the transition is refused, with one it
        // lands and keeps the filing; filed is the submitter's
        // state, never an external event.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        assert!(q
            .record_external_event("foo", "", &board_event("ready-to-file"), &live())
            .is_err());
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let line = q
            .record_external_event("foo", "", &board_event("ready-to-file"), &live())
            .unwrap();
        // The filing already projects to ready-to-file, so
        // the event confirms the phase it finds.
        assert_eq!(line, "foo ready-to-file→ready-to-file: transition");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(q
            .record_external_event("foo", "", &board_event("filed"), &live())
            .is_err());
        assert!(q
            .record_external_event("foo", "", &board_event("landed"), &live())
            .is_err());
        assert!(q
            .record_external_event("foo", "", &board_event("forwarded"), &live())
            .is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_blocked_refuses_done_and_escalated() {
        // Blocking a finished or escalated entry would resurrect
        // it as open, or keep a stale handoff and marker: both
        // are refused, while pending and in-progress entries block.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_external_event("foo", "", &board_event("blocked"), &live())
            .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "blocked");
        q.set_status_for("foo", "", "done", &live()).unwrap();
        assert!(q
            .record_external_event("foo", "", &board_event("blocked"), &live())
            .is_err());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_external_event("foo", "", &board_event("updating"), &live())
            .unwrap();
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        q.record_external_event("foo", "", &event, &live()).unwrap();
        assert_eq!(q.find("foo").unwrap().status, "escalated");
        assert!(q
            .record_external_event("foo", "", &board_event("blocked"), &live())
            .is_err());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_blocked_refuses_a_live_holder_and_keeps_lock_and_spawn() {
        // CR3 finding 2: a "blocked" event from another agent must
        // not strip a live holder's lock or spawn. (Recording a
        // filing releases the lock by design, so the filing case
        // is covered by the pending-filing test below.)
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        // The holder works the entry and records a spawn.
        q.record_external_event("foo", "", &board_event("updating"), &live())
            .unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new(
                "run-1",
                "container-1",
                "freshcrab-worker-run-1",
                "/srv/work/run-1",
            ),
            &live(),
        )
        .unwrap();
        let mut other = board_event("blocked");
        other.agent = "worker-2".to_string();
        assert!(q.record_external_event("foo", "", &other, &live()).is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.events.len(), 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_blocked_refuses_a_pending_filing() {
        // CR3 finding 2: "blocked" clears a pending filing, so a
        // filing in flight refuses the event even with no lock held.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        assert!(q
            .record_external_event("foo", "", &board_event("blocked"), &live())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(entry.events.is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_blocked_by_the_holder_releases_its_own_lock() {
        // The holder may block its own entry: the lock releases
        // and the status moves.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_external_event("foo", "", &board_event("updating"), &live())
            .unwrap();
        q.record_external_event("foo", "", &board_event("blocked"), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "blocked");
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_blocked_reconciles_a_stale_lock() {
        // A stale lock held by another agent is reconciled, not
        // refused: the holder is dead, so the event proceeds and
        // the lock releases.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let mut event = board_event("blocked");
        event.agent = "worker-2".to_string();
        q.record_external_event("foo", "", &event, &live()).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "blocked");
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_ready_to_file_refuses_a_live_holder() {
        // ready-to-file releases the lock too: another agent's
        // event must not strip the holder's lock or filing. The
        // filing is recorded first (a working transition refuses
        // a pending filing, and recording one releases the lock),
        // then the holder takes the lock over the filed entry.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        q.lock_entry("foo", "worker-1", now_unix(), &live())
            .unwrap();
        let mut event = board_event("ready-to-file");
        event.agent = "worker-2".to_string();
        assert!(q.record_external_event("foo", "", &event, &live()).is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.pending_filing.is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_ready_to_file_by_the_holder_keeps_the_filing() {
        // The holder may send ready-to-file for its own entry: the
        // lock releases and the filing survives for the submitter.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        q.lock_entry("foo", "worker-1", now_unix(), &live())
            .unwrap();
        q.record_external_event("foo", "", &board_event("ready-to-file"), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        assert!(entry.pending_filing.is_some());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_waiting_user_escalates_with_ask_and_options() {
        // waiting-user opens a decision: the ask and options
        // land on the handoff, the journal carries the
        // escalation, and the lock is released. Without an ask
        // the transition is refused.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        assert!(q
            .record_external_event("foo", "", &board_event("waiting-user"), &live())
            .is_err());
        q.record_external_event("foo", "", &board_event("updating"), &live())
            .unwrap();
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        event.options = vec!["drop it".to_string(), "ship it".to_string()];
        event.blocker = Some("no devel project".to_string());
        let line = q.record_external_event("foo", "", &event, &live()).unwrap();
        assert_eq!(line, "foo updating→waiting-user: transition");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        let handoff = entry.handoff.as_ref().unwrap();
        assert_eq!(handoff.unknown, "which path?");
        assert_eq!(handoff.options, vec!["drop it", "ship it"]);
        let journal = entry.events.last().unwrap();
        assert_eq!(journal.to, "waiting-user");
        assert_eq!(journal.event, "escalated");
        assert_eq!(journal.ask.as_deref(), Some("which path?"));
        assert_eq!(journal.options, vec!["drop it", "ship it"]);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_waiting_user_refuses_a_live_holder_and_keeps_state() {
        // CR4 finding 1: a "waiting-user" event from another agent
        // must not strip a live holder's lock, spawn or action
        // intent — the escalation would clear them all without
        // checking ownership.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_external_event("foo", "", &board_event("updating"), &live())
            .unwrap();
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new(
                "run-1",
                "container-1",
                "freshcrab-worker-run-1",
                "/srv/work/run-1",
            ),
            &live(),
        )
        .unwrap();
        q.record_action_intent_for("foo", "", "file the held SR", &live())
            .unwrap();
        let mut other = board_event("waiting-user");
        other.agent = "worker-2".to_string();
        other.ask = Some("which path?".to_string());
        assert!(q.record_external_event("foo", "", &other, &live()).is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.action_intent.as_deref(), Some("file the held SR"));
        assert_eq!(entry.events.len(), 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_waiting_user_refuses_a_pending_filing() {
        // CR4 finding 1: escalation clears a pending filing, so a
        // filing in flight refuses the event even from the holder.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        assert!(q.record_external_event("foo", "", &event, &live()).is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(entry.events.is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_waiting_user_refuses_an_unreconciled_intent() {
        // CR4 finding 1: a stale lock carrying an action intent is
        // unreconciled work — the event refuses instead of
        // discarding the intent, and the entry is untouched.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        q.record_action_intent_for("foo", "", "file the held SR", &live())
            .unwrap();
        let mut event = board_event("waiting-user");
        event.agent = "worker-2".to_string();
        event.ask = Some("which path?".to_string());
        assert!(q.record_external_event("foo", "", &event, &live()).is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(entry.action_intent.as_deref(), Some("file the held SR"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_waiting_user_reconciles_a_stale_lock() {
        // A stale lock with no unreconciled work is reconciled,
        // not refused: the holder is dead, so the event proceeds
        // and the lock releases into the escalation.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let mut event = board_event("waiting-user");
        event.agent = "worker-2".to_string();
        event.ask = Some("which path?".to_string());
        q.record_external_event("foo", "", &event, &live()).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_waiting_user_refuses_a_lockless_intent() {
        // An intent with no lock behind it is unreconciled work
        // too: no holder owns it, so the escalation would discard
        // it without anyone to answer for it. The holder blocking
        // its own entry leaves the intent behind (see
        // `record_action_intent_for_is_first_wins_and_survives_unlock`).
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.lock_entry("foo", "worker-1", now_unix(), &live())
            .unwrap();
        q.record_action_intent_for("foo", "", "file the held SR", &live())
            .unwrap();
        q.record_external_event("foo", "", &board_event("blocked"), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "blocked");
        assert!(entry.lock.is_none());
        assert_eq!(entry.action_intent.as_deref(), Some("file the held SR"));
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        assert!(q.record_external_event("foo", "", &event, &live()).is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "blocked");
        assert_eq!(entry.action_intent.as_deref(), Some("file the held SR"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_dry_run_writes_nothing() {
        // A dry-run event returns the board line for a valid
        // transition and leaves the store untouched.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let line = q
            .record_external_event("foo", "", &board_event("updating"), &dry())
            .unwrap();
        assert_eq!(line, "foo queued→updating: transition");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.lock.is_none());
        assert!(entry.events.is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_journal_caps_at_200() {
        // The per-entry journal is append-only with a cap: past
        // 200 events the oldest drop first.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        for i in 0..205 {
            q.push_event(
                0,
                QueueEvent::now(
                    "foo",
                    "",
                    "updating",
                    "gating",
                    &format!("step-{i}"),
                    "worker-1",
                ),
            );
        }
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.events.len(), 200);
        assert_eq!(entry.events[0].event, "step-5");
        assert_eq!(entry.events[199].event, "step-204");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn claim_entry_for_takes_heartbeat_and_reclaims() {
        // claim takes the queue lock for an external worker:
        // unknown entries and wrong states refuse, the same
        // worker heartbeats, another live holder is refused,
        // and a stale lock is reclaimed with an attempts bump.
        // A dry-run claim writes nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        assert!(q
            .claim_entry_for("bar", "", "worker-1", Some("run-9"), &live())
            .is_err());
        q.claim_entry_for("foo", "", "worker-1", Some("run-9"), &dry())
            .unwrap();
        assert_eq!(q.find("foo").unwrap().status, "pending");
        q.claim_entry_for("foo", "", "worker-1", Some("run-9"), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(entry.attempts, 1);
        let journal = entry.events.last().unwrap();
        assert_eq!(journal.event, "claimed");
        // The journal records the board transition: from the
        // phase before the claim, to the phase after it — never
        // the store status.
        assert_eq!(journal.from, "queued");
        assert_eq!(journal.to, "updating");
        assert_eq!(journal.next.as_deref(), Some("run-9"));
        q.claim_entry_for("foo", "", "worker-1", Some("run-9"), &live())
            .unwrap();
        assert_eq!(q.find("foo").unwrap().attempts, 1);
        assert!(q
            .claim_entry_for("foo", "", "worker-2", Some("run-10"), &live())
            .is_err());
        let now = now_unix();
        q.entries[0].lock = Some(ItemLock::new("worker-1", now - 7200));
        q.claim_entry_for("foo", "", "worker-2", Some("run-10"), &live())
            .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-2");
        assert_eq!(entry.attempts, 2);
        let journal = entry.events.last().unwrap();
        assert_eq!(journal.event, "claimed");
        assert_eq!(journal.from, "updating");
        assert_eq!(journal.to, "updating");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn claim_entry_for_refuses_a_finished_handover_and_an_unreconciled_intent() {
        // A stale lock is not a free takeover: a finished Muse
        // run stays parked for collect, and an unreconciled action
        // intent stays for the reclaim cycle to escalate — both
        // refuse the claim without mutating, so no prior work is
        // lost. A stale lock with neither reclaims, as before.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.claim_entry_for("foo", "", "worker-1", Some("run-9"), &live())
            .unwrap();
        let now = now_unix();
        q.entries[0].lock = Some(ItemLock::new("worker-1", now - 7200));
        // A finished Muse run: its handover file shows a
        // completion, so the claim refuses and the run stays
        // parked for collect.
        let handover_path = format!(
            "{}/freshcrab-handover-finished-claim-{}",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        std::fs::write(
            &handover_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "run_id": "run-9",
                "backend": "muse",
                "package": "foo",
                "instance": "",
                "factory_version": "1.9",
                "upstream_version": "2.0",
                "target": "factory",
                "kind": "routine",
                "brief_text": "brief",
                "plan": {
                    "package": "foo",
                    "instance": "",
                    "factory_version": "1.9",
                    "upstream_version": "2.0",
                    "source": "repology",
                    "devel_project": null,
                    "devel_package": null,
                    "branch_project": null,
                    "kind": "routine",
                    "target": "factory",
                    "changes_entry": "- Update to 2.0.",
                    "description": "Update foo to 2.0.",
                    "cves": [],
                    "cve_regression_test": null
                },
                "workdir": "/tmp/run-9",
                "completion_path": "/tmp/run-9/completion.json",
                "verdict_path": "/tmp/run-9/verdict.json",
                "log_path": "/tmp/run-9/agent-log.txt",
                "heartbeat": {"package": "foo", "instance": ""},
                "max_run_secs": 21600,
                "state": "completed",
                "created_at": "2026-12-12T09:58:29Z"
            }))
            .unwrap(),
        )
        .unwrap();
        q.entries[0].spawn_record =
            Some(SpawnRecord::new_muse("run-9", &handover_path, "/tmp/run-9"));
        assert!(q
            .claim_entry_for("foo", "", "worker-2", Some("run-10"), &live())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        // An unreconciled action intent refuses the same way,
        // and the entry is untouched.
        q.entries[0].spawn_record = None;
        q.entries[0].action_intent = Some("file the held SR".to_string());
        assert!(q
            .claim_entry_for("foo", "", "worker-2", Some("run-10"), &live())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(entry.action_intent.as_deref(), Some("file the held SR"));
        // Neither present: the stale lock reclaims.
        q.entries[0].action_intent = None;
        q.claim_entry_for("foo", "", "worker-2", Some("run-10"), &live())
            .unwrap();
        assert_eq!(
            q.find("foo").unwrap().lock.as_ref().unwrap().locked_by,
            "worker-2"
        );
        let _ = std::fs::remove_file(&handover_path);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn claim_and_working_event_refuse_a_pending_filing() {
        // A pending filing is work the submitter owns: claiming
        // the entry or driving it to a working phase would hide
        // it from the pending-only submitter. Both refuse until
        // the filing is collected or reclaimed.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        assert!(q
            .claim_entry_for("foo", "", "worker-1", Some("run-9"), &live())
            .is_err());
        assert!(q
            .record_external_event("foo", "", &board_event("updating"), &live())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(entry.lock.is_none());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_claim_and_working_event_refuse_a_pending_filing() {
        // A dry-run claim or working event reports the pending
        // filing like the live path, and leaves the entry
        // untouched: no lock, no journal, filing still pending.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.record_pending_filing("foo", pending_filing(), &live())
            .unwrap();
        assert!(q
            .claim_entry_for("foo", "", "worker-1", Some("run-9"), &dry())
            .is_err());
        assert!(q
            .record_external_event("foo", "", &board_event("updating"), &dry())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.pending_filing.is_some());
        assert!(entry.lock.is_none());
        assert!(entry.events.is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_claim_refuses_a_finished_handover_and_a_live_holder() {
        // A stale lock is not a free takeover in dry-run either:
        // a finished Muse run, an unreconciled action intent, and
        // a live holder all refuse the dry-run claim, and the
        // handover file stays byte-identical — no revoke, no
        // removal. A stale lock with neither still reports the
        // would-do and changes nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.claim_entry_for("foo", "", "worker-1", Some("run-9"), &live())
            .unwrap();
        let now = now_unix();
        q.entries[0].lock = Some(ItemLock::new("worker-1", now - 7200));
        let handover_path = format!(
            "{}/freshcrab-handover-finished-claim-dry-{}",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        std::fs::write(
            &handover_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "run_id": "run-9",
                "backend": "muse",
                "package": "foo",
                "instance": "",
                "factory_version": "1.9",
                "upstream_version": "2.0",
                "target": "factory",
                "kind": "routine",
                "brief_text": "brief",
                "plan": {
                    "package": "foo",
                    "instance": "",
                    "factory_version": "1.9",
                    "upstream_version": "2.0",
                    "source": "repology",
                    "devel_project": null,
                    "devel_package": null,
                    "branch_project": null,
                    "kind": "routine",
                    "target": "factory",
                    "changes_entry": "- Update to 2.0.",
                    "description": "Update foo to 2.0.",
                    "cves": [],
                    "cve_regression_test": null
                },
                "workdir": "/tmp/run-9",
                "completion_path": "/tmp/run-9/completion.json",
                "verdict_path": "/tmp/run-9/verdict.json",
                "log_path": "/tmp/run-9/agent-log.txt",
                "heartbeat": {"package": "foo", "instance": ""},
                "max_run_secs": 21600,
                "state": "completed",
                "created_at": "2026-12-12T09:58:29Z"
            }))
            .unwrap(),
        )
        .unwrap();
        q.entries[0].spawn_record =
            Some(SpawnRecord::new_muse("run-9", &handover_path, "/tmp/run-9"));
        // The live setup claim journaled once; the dry-run calls
        // below must journal nothing more.
        let events_before = q.find("foo").unwrap().events.len();
        let bytes_before = std::fs::read(&handover_path).unwrap();
        assert!(q
            .claim_entry_for("foo", "", "worker-2", Some("run-10"), &dry())
            .is_err());
        assert_eq!(std::fs::read(&handover_path).unwrap(), bytes_before);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.events.len(), events_before);
        // An unreconciled action intent refuses the same way.
        q.entries[0].spawn_record = None;
        q.entries[0].action_intent = Some("file the held SR".to_string());
        assert!(q
            .claim_entry_for("foo", "", "worker-2", Some("run-10"), &dry())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(entry.action_intent.as_deref(), Some("file the held SR"));
        assert_eq!(entry.events.len(), events_before);
        // A live holder refuses the dry-run claim too: only a
        // stale lock is takeable, and the lock stays put.
        q.entries[0].action_intent = None;
        q.entries[0].lock = Some(ItemLock::new("worker-1", now_unix()));
        assert!(q
            .claim_entry_for("foo", "", "worker-2", Some("run-10"), &dry())
            .is_err());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(entry.events.len(), events_before);
        // Neither present: the stale lock reports the would-do
        // and changes nothing — no lock take, no journal.
        q.entries[0].lock = Some(ItemLock::new("worker-1", now - 7200));
        let dry_run = dry();
        q.claim_entry_for("foo", "", "worker-2", Some("run-10"), &dry_run)
            .unwrap();
        assert!(dry_run
            .plan()
            .iter()
            .any(|line| line.contains("would: claim foo for worker-2")));
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert_eq!(entry.status, "in_progress");
        assert_eq!(entry.events.len(), events_before);
        let _ = std::fs::remove_file(&handover_path);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_event_refuses_a_stale_finished_handover() {
        // The working and blocked arms run the same stale-takeover
        // eligibility in dry-run: a finished handover refuses the
        // event and the handover file stays byte-identical.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.claim_entry_for("foo", "", "worker-1", Some("run-9"), &live())
            .unwrap();
        let now = now_unix();
        q.entries[0].lock = Some(ItemLock::new("worker-1", now - 7200));
        let handover_path = format!(
            "{}/freshcrab-handover-finished-event-dry-{}",
            crate::test_support::test_tmp_root().display(),
            std::process::id()
        );
        std::fs::write(
            &handover_path,
            serde_json::to_string_pretty(&serde_json::json!({
                "run_id": "run-9",
                "backend": "muse",
                "package": "foo",
                "instance": "",
                "factory_version": "1.9",
                "upstream_version": "2.0",
                "target": "factory",
                "kind": "routine",
                "brief_text": "brief",
                "plan": {
                    "package": "foo",
                    "instance": "",
                    "factory_version": "1.9",
                    "upstream_version": "2.0",
                    "source": "repology",
                    "devel_project": null,
                    "devel_package": null,
                    "branch_project": null,
                    "kind": "routine",
                    "target": "factory",
                    "changes_entry": "- Update to 2.0.",
                    "description": "Update foo to 2.0.",
                    "cves": [],
                    "cve_regression_test": null
                },
                "workdir": "/tmp/run-9",
                "completion_path": "/tmp/run-9/completion.json",
                "verdict_path": "/tmp/run-9/verdict.json",
                "log_path": "/tmp/run-9/agent-log.txt",
                "heartbeat": {"package": "foo", "instance": ""},
                "max_run_secs": 21600,
                "state": "completed",
                "created_at": "2026-12-12T09:58:29Z"
            }))
            .unwrap(),
        )
        .unwrap();
        q.entries[0].spawn_record =
            Some(SpawnRecord::new_muse("run-9", &handover_path, "/tmp/run-9"));
        // The live setup claim journaled once; the dry-run calls
        // below must journal nothing more.
        let events_before = q.find("foo").unwrap().events.len();
        let bytes_before = std::fs::read(&handover_path).unwrap();
        let mut updating = board_event("updating");
        updating.agent = "worker-2".to_string();
        assert!(q
            .record_external_event("foo", "", &updating, &dry())
            .is_err());
        let mut blocked = board_event("blocked");
        blocked.agent = "worker-2".to_string();
        assert!(q
            .record_external_event("foo", "", &blocked, &dry())
            .is_err());
        assert_eq!(std::fs::read(&handover_path).unwrap(), bytes_before);
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert_eq!(entry.events.len(), events_before);
        let _ = std::fs::remove_file(&handover_path);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn dry_run_claim_refuses_a_permanently_unreadable_handover() {
        // A stale lock with a malformed handover file refuses the
        // dry-run claim like the live path (permanently
        // unreadable), and the file stays untouched.
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = dir.path().join("run-1.json");
        std::fs::write(&handover_path, "{not json").unwrap();
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/srv/work/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let err = q
            .claim_entry_for("foo", "", "worker-2", Some("run-2"), &dry())
            .unwrap_err();
        assert!(err.0.contains("permanently unreadable"), "{err}");
        assert!(handover_path.exists());
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert!(entry.events.is_empty());
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    #[cfg(unix)]
    fn dry_run_claim_refuses_a_transiently_unreadable_handover() {
        // A permission failure can heal, so it is transient: the
        // dry-run claim refuses for the next cycle instead of
        // reporting a would-do, and the spawn stays put.
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::test_support::test_tempdir().unwrap();
        let handover_path = dir.path().join("run-1.json");
        std::fs::write(&handover_path, "{}").unwrap();
        std::fs::set_permissions(&handover_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged container (root / DAC override) can still
        // read a 0000 file, so a successful probe skips only this
        // permission-dependent case instead of failing the suite.
        if crate::test_support::file_is_readable(&handover_path) {
            eprintln!("skipping: chmod 0000 did not deny reads (running as root?)");
            std::fs::set_permissions(&handover_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            return;
        }
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_entry(&mut q, "foo", UpdateKind::Routine);
        q.record_spawn_for(
            "foo",
            "",
            SpawnRecord::new_muse("run-1", handover_path.to_str().unwrap(), "/srv/work/run-1"),
            &live(),
        )
        .unwrap();
        q.set_status("foo", "in_progress", &live()).unwrap();
        q.lock_entry("foo", "worker-1", 1000, &live()).unwrap();
        let err = q
            .claim_entry_for("foo", "", "worker-2", Some("run-2"), &dry())
            .unwrap_err();
        assert!(err.0.contains("retry next cycle"), "{err}");
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.lock.as_ref().unwrap().locked_by, "worker-1");
        assert!(entry.spawn_record.is_some());
        assert!(entry.events.is_empty());
        std::fs::set_permissions(&handover_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn dry_run_create_event_refuses_an_in_flight_item() {
        // A queued event for an unknown item creates it — unless
        // the work item is already in flight under another
        // instance, when the live path refuses. The dry run refuses
        // the same way instead of reporting a would-do. The same
        // holds for a parked escalated entry on the same update.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let mut event = board_event("queued");
        event.factory_version = Some("1.9".to_string());
        event.upstream_version = Some("2.0".to_string());
        assert!(q
            .record_external_event("foo", "gitlab", &event, &dry())
            .is_err());
        assert!(q
            .record_external_event("foo", "gitlab", &event, &live())
            .is_err());
        assert_eq!(q.entries.len(), 1);
        q.set_status_for("foo", "", "escalated", &live()).unwrap();
        assert!(q
            .record_external_event("foo", "gitlab", &event, &dry())
            .is_err());
        assert!(q
            .record_external_event("foo", "gitlab", &event, &live())
            .is_err());
        assert_eq!(q.entries.len(), 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn waiting_user_refuses_a_done_entry() {
        // A done entry is finished: a waiting-user event would
        // resurrect it as an open ask, so the event refuses — and
        // the escalation it would drive refuses too, for any
        // direct caller.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.set_status_for("foo", "", "done", &live()).unwrap();
        let mut event = board_event("waiting-user");
        event.ask = Some("which path?".to_string());
        assert!(q.record_external_event("foo", "", &event, &live()).is_err());
        assert!(q
            .escalate_with_handoff("foo", "needs judgment", Some(handoff_record()), &live())
            .is_err());
        assert_eq!(q.find("foo").unwrap().status, "done");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_resolves_an_omitted_instance_like_the_heartbeat() {
        // One entry pins the omitted instance; several refuse
        // as ambiguous, never guessed; a pin names its entry.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        // A second entry for the package, on another instance:
        // pushed directly, since `add` would refresh the first
        // entry in place (the work-item dedup) — a store can
        // still hold two, and the omitted instance must refuse
        // rather than guess between them.
        let mut other = QueueEntry::new(
            "foo",
            "1.8",
            "1.9",
            "repology",
            &Target::Factory,
            UpdateKind::Routine,
        );
        other.instance = "github".to_string();
        q.entries.push(other);
        assert!(q
            .record_external_event("foo", "", &board_event("updating"), &live())
            .is_err());
        let line = q
            .record_external_event("foo", "github", &board_event("updating"), &live())
            .unwrap();
        assert_eq!(line, "foo (instance github) queued→updating: transition");
        let entry = q.entries.iter().find(|e| e.instance == "github").unwrap();
        assert_eq!(entry.status, "in_progress");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn external_event_queued_refreshes_the_work_item_instead_of_duplicating() {
        // A queued event for a new instance of a known work item
        // refreshes the entry in place through the normal insertion
        // checks — it never pushes a second entry for the same
        // update.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        q.set_status_for("foo", "", "done", &live()).unwrap();
        let mut event = board_event("queued");
        event.factory_version = Some("1.9".to_string());
        event.upstream_version = Some("2.0".to_string());
        let line = q
            .record_external_event("foo", "github", &event, &live())
            .unwrap();
        assert_eq!(line, "foo (instance github) new→queued: transition");
        assert_eq!(q.entries.len(), 1);
        assert_eq!(q.entries[0].instance, "github");
        assert_eq!(q.entries[0].status, "pending");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalation_marker_survives_repeat_and_clears_on_decide() {
        // One notification per decision, durably: the pending
        // marker records the reason, fingerprint and options, delivery
        // moves it onto the notified marker, a repeat escalation
        // with the same unknown keeps it, a new unknown moves it,
        // and the decision clears both so a later re-escalation
        // notifies again.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        // The marker only persists when the notification was
        // recorded: attach a channel, or the marker stays unset
        // and the repeat/clear assertions below never engage.
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            Arc::new(
                FakeHttpClient::new()
                    .with_post("https://discord.example/hook", "")
                    .with_post("https://slack.example/hook", ""),
            ),
        ));
        let record = handoff_record();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        // Recorded but not yet delivered: the pending marker is
        // set, the notified marker is not.
        let marker = q.find("foo").unwrap().escalation_pending.clone();
        assert!(marker.is_some());
        assert!(q.find("foo").unwrap().escalation_notified.is_none());
        // The save-and-flush delivers it and promotes the marker.
        q.save_and_flush(&live()).unwrap();
        assert_eq!(q.find("foo").unwrap().escalation_notified, marker);
        assert!(q.find("foo").unwrap().escalation_pending.is_none());
        q.escalate_with_handoff(
            "foo",
            "build failure needs judgment",
            Some(handoff_record()),
            &live(),
        )
        .unwrap();
        assert_eq!(q.find("foo").unwrap().escalation_notified, marker);
        let mut other = handoff_record();
        other.unknown = "is the failure flaky?".to_string();
        other.fingerprint = "build:is the failure flaky?".to_string();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(other), &live())
            .unwrap();
        let moved = q.find("foo").unwrap().escalation_pending.clone();
        assert!(moved.is_some());
        assert_ne!(moved, marker);
        assert_eq!(q.find("foo").unwrap().escalation_notified, marker);
        q.save_and_flush(&live()).unwrap();
        assert_eq!(q.find("foo").unwrap().escalation_notified, moved);
        assert!(q.find("foo").unwrap().escalation_pending.is_none());
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                "build:is the failure flaky?",
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &live(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "pending");
        assert!(entry.escalation_notified.is_none());
        assert!(entry.escalation_pending.is_none());
        // The decision is journaled, so the worker picks it up.
        let journal = entry.events.last().unwrap();
        assert_eq!(journal.event, "resolved");
        assert_eq!(journal.next.as_deref(), Some("mechanical: retry the build"));
        assert_eq!(journal.from, "waiting-user");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn escalation_marker_survives_pipe_in_ask() {
        // A pipe in the ask must not corrupt the marker: the
        // marker carries reason and fingerprint as separate
        // fields, so an ask `A|B` delivers once, promotes, and
        // a repeat escalation of the same decision sends
        // nothing.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        let record = HandoffRecord::new(
            HandoffKind::Human,
            "event",
            HandoffProgress::default(),
            vec![],
            "A|B",
            "evidence",
            1,
            "dispatcher",
            Some(3000),
        );
        q.escalate_with_handoff("foo", "choose", Some(record), &live())
            .unwrap();
        let marker = q.find("foo").unwrap().escalation_pending.clone();
        assert!(marker.is_some());
        assert!(q.find("foo").unwrap().escalation_notified.is_none());
        q.save_and_flush(&live()).unwrap();
        // Delivered once, promoted: the marker moved, nothing is
        // outstanding.
        assert_eq!(client.posted().len(), 2);
        assert_eq!(q.find("foo").unwrap().escalation_notified, marker);
        assert!(q.find("foo").unwrap().escalation_pending.is_none());
        drop(q);
        // Reopen: no second send, and a repeat escalation of the
        // same decision notifies nothing new.
        let mut q = Queue::open(&path).unwrap();
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        q.notifier().flush(&live());
        assert!(client.posted().is_empty());
        let record = HandoffRecord::new(
            HandoffKind::Human,
            "event",
            HandoffProgress::default(),
            vec![],
            "A|B",
            "evidence",
            1,
            "dispatcher",
            Some(3000),
        );
        q.escalate_with_handoff("foo", "choose", Some(record), &live())
            .unwrap();
        q.save_and_flush(&live()).unwrap();
        assert!(client.posted().is_empty());
        assert_eq!(q.find("foo").unwrap().escalation_notified, marker);
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalation_marker_re_notifies_on_changed_options() {
        // The durable marker carries the options: the same
        // question with changed choices is a new decision, so
        // a re-escalation re-notifies instead of deduping
        // against the old choices — the human keeps the new
        // options, not the ones already told.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        let record = HandoffRecord::new(
            HandoffKind::Human,
            "event",
            HandoffProgress::default(),
            vec![],
            "which path?",
            "evidence",
            1,
            "dispatcher",
            Some(3000),
        )
        .with_options(vec!["drop it".to_string(), "ship it".to_string()]);
        q.escalate_with_handoff("foo", "choose", Some(record), &live())
            .unwrap();
        q.save_and_flush(&live()).unwrap();
        assert_eq!(client.posted().len(), 2);
        let marker = q.find("foo").unwrap().escalation_notified.clone();
        assert!(marker.is_some());
        // Same question, changed options: a new decision, told
        // again — two more sends, and the marker moved to the
        // new choices.
        let record = HandoffRecord::new(
            HandoffKind::Human,
            "event",
            HandoffProgress::default(),
            vec![],
            "which path?",
            "evidence",
            1,
            "dispatcher",
            Some(3000),
        )
        .with_options(vec!["park it".to_string()]);
        q.escalate_with_handoff("foo", "choose", Some(record), &live())
            .unwrap();
        q.save_and_flush(&live()).unwrap();
        assert_eq!(client.posted().len(), 4);
        assert_ne!(q.find("foo").unwrap().escalation_notified, marker);
        drop(q);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn escalation_marker_stays_unset_without_a_notification_channel() {
        // A disabled notifier records nothing, so no marker
        // persists for an escalation nobody was told about: a
        // later re-escalation, once a channel exists, notifies
        // again instead of assuming the human already knows.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        assert!(q.find("foo").unwrap().escalation_notified.is_none());
        assert!(q.find("foo").unwrap().escalation_pending.is_none());
        let client = Arc::new(
            FakeHttpClient::new()
                .with_post("https://discord.example/hook", "")
                .with_post("https://slack.example/hook", ""),
        );
        q.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            client.clone(),
        ));
        q.escalate_with_handoff(
            "foo",
            "build failure needs judgment",
            Some(handoff_record()),
            &live(),
        )
        .unwrap();
        // Recorded but not yet delivered: pending is set, the
        // notified marker is not.
        assert!(q.find("foo").unwrap().escalation_pending.is_some());
        assert!(q.find("foo").unwrap().escalation_notified.is_none());
        q.save_and_flush(&live()).unwrap();
        assert!(q.find("foo").unwrap().escalation_notified.is_some());
        assert!(q.find("foo").unwrap().escalation_pending.is_none());
        assert_eq!(client.posted().len(), 2);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn daemon_save_keeps_a_superseding_escalation_marker() {
        // OCR nit: a CLI superseding escalation (new ask) landing
        // on disk between the daemon's flush and its promotion
        // save must survive that save — the new marker stays
        // pending and the old one stays notified.
        let path = tmp_path();
        let mut daemon = Queue::open(&path).unwrap();
        add_foo(&mut daemon);
        daemon.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            Arc::new(
                FakeHttpClient::new()
                    .with_post("https://discord.example/hook", "")
                    .with_post("https://slack.example/hook", ""),
            ),
        ));
        let record = handoff_record();
        daemon
            .escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        let old_marker = daemon.find("foo").unwrap().escalation_pending.clone();
        assert!(old_marker.is_some());
        // Persist the marker so the snapshot carries it.
        daemon.save(&live()).unwrap();
        // The daemon's flush delivers the old marker and its
        // promotion moves it to notified in memory — the CLI
        // supersedes on disk before the promotion save lands.
        daemon.notifier().flush(&live());
        assert!(daemon.promote_delivered_notifications());
        assert!(daemon.find("foo").unwrap().escalation_pending.is_none());
        assert_eq!(daemon.find("foo").unwrap().escalation_notified, old_marker);
        // The CLI supersedes with a new ask (new fingerprint).
        let mut cli = Queue::open_read(&path).unwrap();
        cli.set_notifier(Notifier::with_urls(
            Some("https://discord.example/hook".to_string()),
            Some("https://slack.example/hook".to_string()),
            Arc::new(
                FakeHttpClient::new()
                    .with_post("https://discord.example/hook", "")
                    .with_post("https://slack.example/hook", ""),
            ),
        ));
        let mut other = handoff_record();
        other.unknown = "is the failure flaky?".to_string();
        other.fingerprint = "build:is the failure flaky?".to_string();
        cli.escalate_with_handoff("foo", "build failure needs judgment", Some(other), &live())
            .unwrap();
        let new_marker = cli.find("foo").unwrap().escalation_pending.clone();
        assert!(new_marker.is_some());
        assert_ne!(new_marker, old_marker);
        assert!(matches!(
            cli.save_if_unmodified(&live()).unwrap(),
            GuardedSave::Written
        ));
        drop(cli);
        // The promotion save merges the CLI's new marker in.
        daemon.save(&live()).unwrap();
        drop(daemon);
        let q = Queue::open_read(&path).unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.escalation_notified, old_marker);
        assert_eq!(entry.escalation_pending, new_marker);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(format!("{path}.lock"));
    }

    #[test]
    fn handoff_decision_dry_run_journals_nothing() {
        // A dry-run decision validates and returns without
        // recording: the journal stays empty and the entry
        // stays escalated.
        let path = tmp_path();
        let mut q = Queue::open(&path).unwrap();
        add_foo(&mut q);
        let record = handoff_record();
        let fingerprint = record.fingerprint.clone();
        q.escalate_with_handoff("foo", "build failure needs judgment", Some(record), &live())
            .unwrap();
        assert_eq!(q.find("foo").unwrap().events.len(), 1);
        q.record_handoff_decision(
            "foo",
            HandoffDecision::new(
                &fingerprint,
                "mechanical: retry the build",
                "tom",
                None,
                None,
            ),
            &dry(),
        )
        .unwrap();
        let entry = q.find("foo").unwrap();
        assert_eq!(entry.status, "escalated");
        assert_eq!(entry.events.len(), 1);
        let _ = fs::remove_file(&path);
    }
}
