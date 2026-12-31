use super::*;

pub const STATUSES: &[&str] = &[
    "pending",
    "in_progress",
    "done",
    "blocked",
    "escalated",
    "cancelled",
];

/// The suffix a filing intent carries once the filing is known
/// to have landed beside a foreign duplicate whose exact id is
/// not yet reconciled: the duplicate condition is durable
/// evidence, so it rides the intent itself through retries,
/// refreshes and restarts until adoption records the id and
/// escalates. One spelling, shared by the direct and forward
/// arms.
pub(crate) const FOREIGN_DUPLICATE_INTENT_MARKER: &str =
    " (foreign duplicate stands; escalate on reconcile)";

/// Whether `intent` carries the foreign-duplicate condition
/// ([`FOREIGN_DUPLICATE_INTENT_MARKER`]).
pub(crate) fn intent_escalates_on_reconcile(intent: &str) -> bool {
    intent.ends_with(FOREIGN_DUPLICATE_INTENT_MARKER)
}

/// `intent` with the foreign-duplicate condition and an
/// escalation `reason` recorded on it: a filed-foreign
/// landing whose exact id cannot yet be recovered (a
/// downgrade-waiver forced filing with an unwaived finding,
/// say) carries the reason and its revoke instruction on
/// the retained intent itself, so the reconcile that later
/// records the id escalates with it instead of reconciling
/// as an ordinary foreign duplicate. The marker stays the
/// suffix the reconcile reads; a reason already recorded
/// is not recorded twice.
pub(crate) fn mark_intent_foreign_duplicate_with_reason(
    intent: &str,
    reason: Option<&str>,
) -> String {
    let base = intent
        .strip_suffix(FOREIGN_DUPLICATE_INTENT_MARKER)
        .unwrap_or(intent);
    let base = match reason {
        Some(reason) if !base.contains(reason) => format!("{base}; {reason}"),
        _ => base.to_string(),
    };
    format!("{base}{FOREIGN_DUPLICATE_INTENT_MARKER}")
}

pub(crate) use crate::api_dto::RunRequest;
pub(crate) use cancellation::{KillProgress, RunAction};

// Saved with the cleared spawn; a visible rename alone cannot release these effects.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingCollection {
    pub package: String,
    pub charge_key: String,
    pub spawn: SpawnRecord,
    pub step: String,
    pub tokens: Option<crate::observer::TokenSplit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pricing: Option<crate::observer::CollectionPricing>,
    pub timestamps: Option<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rpmcrab_metrics: Option<crate::api_dto::RpmcrabMetricsDto>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingMark {
    pub path: String,
    pub run_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct PendingReceipt {
    pub path: String,
    pub run_id: String,
    pub backend: AgentBackend,
    pub package: String,
    pub instance: String,
    pub alias: String,
}

/// The board phases of the skill's batch board
/// (`batch-status.py`): the phase vocabulary an external
/// orchestrator records through `freshcrab event`. The
/// freshcrab projection of each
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

/// The board phases an external event may write: every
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
/// The one redacted reason an embargoed entry is held or
/// refused with, on every surface: it names no CVE, package
/// detail, or fix, so logs and notifications carrying it leak
/// nothing embargoed.
pub const EMBARGO_HOLD_REASON: &str =
    "embargoed security update held until disclosure; no public filing surface may carry it";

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
    pub(crate) fn rank(self) -> u8 {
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
    /// External claims have no spawn, and their journal can roll over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_run: Option<String>,
    /// Keep the provisional identity on the lock until first naming or completion.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) unnamed_run: Option<UnnamedRun>,
    /// Older locks can lack a run ID even after a named claim.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tracks_external_run: bool,
    /// First naming preserves progress; a restart can reuse the same lock and second.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub named_in_place: bool,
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct UnnamedRun {
    pub id: String,
    pub at: u64,
}

impl ItemLock {
    pub(crate) fn assignment(&self) -> (&str, &str, Option<&str>) {
        (
            &self.locked_by,
            &self.locked_at,
            self.external_run.as_deref(),
        )
    }

    /// Take a lock for `executor` at `now` (epoch seconds).
    pub fn new(executor: &str, now: u64) -> Self {
        let at = now.to_string();
        ItemLock {
            external_run: None,
            unnamed_run: None,
            tracks_external_run: false,
            named_in_place: false,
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
            identity,
            pending_filing,
        } = progress;
        let merged = HandoffProgress {
            branch_project: branch_project.or_else(|| self.progress.branch_project.clone()),
            gate_stamp_tree: gate_stamp_tree.or_else(|| self.progress.gate_stamp_tree.clone()),
            // An empty identity report keeps the recorded one,
            // like a `None` ref: the worker reports what
            // changed, never a full snapshot.
            identity: crate::queue::StampIdentity {
                source_revs: if identity.source_revs.is_empty() {
                    self.progress.identity.source_revs.clone()
                } else {
                    identity.0.source_revs
                },
                gitea_head_sha: identity
                    .0
                    .gitea_head_sha
                    .or_else(|| self.progress.identity.gitea_head_sha.clone()),
            }
            .into(),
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
    /// `pending_filing` sticks once set for the attempt.
    /// A disk lock from another holder, run or take time is a
    /// different lock incarnation (re-taken after reclaim, or a
    /// hand edit): nothing merges, the daemon's lock wins. Returns
    /// true when any field was adopted.
    pub fn merge_heartbeat(&mut self, disk: &ItemLock) -> bool {
        if self.assignment() != disk.assignment() {
            return false;
        }
        self.merge_progress(disk)
    }

    pub(crate) fn merge_progress(&mut self, disk: &ItemLock) -> bool {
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
            if !disk.progress.identity.source_revs.is_empty() {
                self.progress.identity.source_revs = disk.progress.identity.source_revs.clone();
            }
            if disk.progress.identity.gitea_head_sha.is_some() {
                self.progress.identity.gitea_head_sha =
                    disk.progress.identity.gitea_head_sha.clone();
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
pub(crate) fn missing_leg() -> LegOutcome {
    LegOutcome::Unknown("no leg recorded".to_string())
}

impl ReviewerDiscoveryInstance {
    /// Every bucket item in the one chain order — A, B, C,
    /// GitHub, GitLab, then the per-host GitHub and GitLab
    /// buckets — so no consumer re-derives the order or
    /// drops a bucket.
    pub fn bucket_items(&self) -> impl Iterator<Item = &ReviewerDiscoveryBucketItem> {
        self.bucket_a
            .iter()
            .chain(self.bucket_b.iter())
            .chain(self.bucket_c.iter())
            .chain(self.bucket_github.iter())
            .chain(self.bucket_gitlab.iter())
            .chain(
                self.bucket_github_by_host
                    .values()
                    .flat_map(|items| items.iter()),
            )
            .chain(
                self.bucket_gitlab_by_host
                    .values()
                    .flat_map(|items| items.iter()),
            )
    }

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
    /// Render the item for log lines: `"<handle>: <reason>"`, or the bare reason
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
    /// The reason last notified to the human (see
    /// `NotifyEvent::UnknownItem`): one notification per
    /// key+reason, re-notified when the reason changes.
    /// Defaults to none for records written before it existed,
    /// so a listed item notifies on the next sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notified_reason: Option<String>,
    /// The reason recorded into the notifier but not yet
    /// confirmed delivered; delivery promotes it onto
    /// `notified_reason` (see
    /// `Queue::promote_delivered_notifications`), a failed
    /// send leaves it pending for the next sweep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_reason: Option<String>,
}

/// Bytes percent-encoded in an unknown-item key's alias part:
/// `:` would erase the alias/handle boundary, and `%` would
/// let a literal `%3A` alias collide with an escaped `:` —
/// everything else passes through, so keys for `:`-free
/// aliases are unchanged (`default:obs:1` stays `default:obs:1`).
pub(crate) const UNKNOWN_ITEM_KEY_ENCODE_SET: &AsciiSet = &AsciiSet::EMPTY.add(b'%').add(b':');

impl UnknownItemRecord {
    /// The forge handle this record lists: the key minus its
    /// alias prefix. A record with no stored owner carries a
    /// legacy key whose handle cannot be split off, so the
    /// whole key is the handle.
    pub fn handle(&self) -> &str {
        if self.alias.is_empty() {
            return &self.key;
        }
        let prefix = Self::key_for(&self.alias, "");
        self.key.strip_prefix(&prefix).unwrap_or(&self.key)
    }

    /// The display key for one instance's unknown item: the
    /// alias plus the forge handle, with `:` (and `%`) in the
    /// alias percent-encoded. The key is injective in (alias,
    /// handle) — two records share a key only when they are
    /// the same instance's same item — so the status view never
    /// shows two records under one key and a refresh never
    /// pins another instance's record. Records written before
    /// the escaping carry an unescaped key; a refresh builds
    /// the escaped key and lists the item again under it. The
    /// unescaped record retires on the next complete poll for
    /// its instance when it already carries its owner. A record
    /// with no stored owner is never retired by a poll (see
    /// `Queue::merge_unknown_items`): it lingers under its
    /// unescaped key until a refresh spells that key and pins
    /// it to its instance.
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

/// The reviewer-discovery buckets prepared for per-record
/// questions: each item's reference identity folds once here,
/// keyed by instance alias, so a stage asking once per record
/// reads one lookup instead of chaining every bucket and
/// re-folding every item reference per record. The first
/// instance with an alias and the first item in bucket chain
/// order win, the same reading the scans gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BucketIndex<'a> {
    pub(crate) by_instance: std::collections::HashMap<
        &'a str,
        std::collections::HashMap<String, &'a ReviewerDiscoveryBucketItem>,
    >,
}

impl<'a> BucketIndex<'a> {
    pub(crate) fn prepare(record: &'a ReviewerDiscoveryRecord) -> Self {
        let mut by_instance: std::collections::HashMap<
            &str,
            std::collections::HashMap<String, &ReviewerDiscoveryBucketItem>,
        > = std::collections::HashMap::new();
        for instance in &record.instances {
            if by_instance.contains_key(instance.alias.as_str()) {
                continue;
            }
            let mut items = std::collections::HashMap::new();
            for item in instance.bucket_items() {
                items
                    .entry(identity_reference(&item.reference))
                    .or_insert(item);
            }
            by_instance.insert(instance.alias.as_str(), items);
        }
        Self { by_instance }
    }

    /// The bucket item for (`alias`, `reference`), if the
    /// discovery record lists it on that instance.
    pub(crate) fn get(
        &self,
        alias: &str,
        reference: &str,
    ) -> Option<&'a ReviewerDiscoveryBucketItem> {
        self.by_instance
            .get(alias)?
            .get(&identity_reference(reference))
            .copied()
    }

    /// True when the record lists an instance with `alias`.
    pub(crate) fn has_instance(&self, alias: &str) -> bool {
        self.by_instance.contains_key(alias)
    }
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
    /// sets: such a baseline established every leg.
    #[serde(default)]
    pub deferred_obs: BTreeSet<String>,
    #[serde(default)]
    pub deferred_prs: BTreeSet<String>,
    /// OBS handles (`<instance>::obs:<id>`) whose final-state
    /// read failed — or whose detail still reports an open
    /// state — after the request left the open list: the
    /// outcome is still unknown — the request may have been
    /// declined. The delta watch retains the handle and retries
    /// the read next cycle instead of resolving it away, and the
    /// dispatcher and submitter defer the matching filing until
    /// it resolves. Queue files without this field load
    /// with an empty set: no outcome was being tracked.
    #[serde(default)]
    pub unresolved_obs: BTreeSet<String>,
    pub updated_at: String,
}

impl SubmissionBaseline {
    /// The baseline handle for an OBS request on an instance.
    pub fn obs_handle(instance: &str, sr_id: &str) -> String {
        format!("{instance}::obs:{sr_id}")
    }

    /// Whether a filing's outcome is still unknown: its handle
    /// is in the unresolved set, so the filing must not be
    /// re-filed until the delta watch resolves it.
    pub fn filing_unresolved(&self, instance: &str, sr_id: &str) -> bool {
        self.unresolved_obs
            .contains(&Self::obs_handle(instance, sr_id))
    }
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
    /// Who stands behind the bound build/review verdicts: the
    /// weakest provenance of the gate stamp and its sub-records.
    /// Legacy records carry `unknown` and never authorize a route.
    #[serde(default)]
    pub provenance: EvidenceProvenance,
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
    /// no worker having ever been spawned for it. A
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
pub(crate) fn truncate_handoff_text(text: &str) -> String {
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
    /// The gate stamp's expanded identity, reported with the
    /// stamp tree when the stamp is known: the heartbeat half
    /// of the stamp-binding contract. Empty when unreported
    /// or legacy.
    #[serde(default, flatten)]
    pub identity: PrefixedStampIdentity,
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
            identity: entry
                .gate_stamp
                .as_ref()
                .map(|stamp| stamp.identity.clone())
                .unwrap_or_default()
                .into(),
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
            identity: crate::queue::StampIdentity {
                source_revs: if lock.progress.identity.source_revs.is_empty() {
                    entry_refs.identity.0.source_revs
                } else {
                    lock.progress.identity.source_revs.clone()
                },
                gitea_head_sha: lock
                    .progress
                    .identity
                    .gitea_head_sha
                    .clone()
                    .or(entry_refs.identity.0.gitea_head_sha),
            }
            .into(),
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
    /// The decision options the ask offers, if any: the
    /// choices the human picks between when answering the unknown
    /// (e.g. `["drop it", "ship a degraded package"]`). Empty
    /// when the escalation carries no options. Recorded by
    /// `freshcrab event --ask ... --options ...`; carried into
    /// the escalation notification alongside the ask.
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub evidence: String,
    /// Only crash collection can bind the pointer before clearing the spawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) crash_log_run_id: Option<String>,
    pub fingerprint: String,
    /// Opaque per-question revision for interactive review: a
    /// random token minted with the record, served in the
    /// decision view and presented back by the form. It is not
    /// derived from the fingerprint, evidence or any other
    /// record field, so it cannot confirm guesses about
    /// withheld content; a replacement handoff is a new record
    /// with a new revision, which is what makes a stale
    /// submission refuse. Empty on records written before the
    /// field existed — those expose no decision actions until
    /// re-escalated.
    #[serde(default)]
    pub decision_revision: String,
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

/// A fresh opaque decision revision: 32 random bytes from
/// the OS source, hex. Empty when the OS source is
/// unreadable: no revision, no decision actions — fail
/// closed rather than mint a predictable token from time
/// and pid.
pub(crate) fn new_decision_revision() -> String {
    use std::io::Read as _;
    let mut bytes = [0u8; 32];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .is_err()
    {
        return String::new();
    }
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

impl HandoffRecord {
    pub(crate) fn can_respawn(&self, max_respawns: u32) -> bool {
        self.kind == HandoffKind::Llm
            && self.attempt <= max_respawns
            && self.time_remaining_secs != Some(0)
            && self.tokens_remaining != Some(0)
            && self.micros_remaining != Some(0)
    }

    /// Attach the decision options an ask offers: the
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
            crash_log_run_id: None,
            fingerprint: Self::fingerprint_for(step, &unknown),
            decision_revision: new_decision_revision(),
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
    pub(crate) fn time_remaining_from_lock(entry: &QueueEntry, now: u64) -> Option<u64> {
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

/// The durable dispatch intent: recorded and persisted by the
/// dispatcher after the assignment lock and before the worker
/// runs, naming the run id the spawn will carry. A crash after
/// the spawn (container started, handover file written) but
/// before the outcome save leaves this intent with no spawn
/// record: reclaim reads it as a possible orphan — it revokes
/// the derived handover file, the kill pass kills the derived
/// container name, and the entry escalates instead of
/// re-dispatching a second worker beside the orphan. The
/// record clears only when that exact run is confirmed
/// resolved (container stopped and handover revoked/gone/
/// terminal) or a spawn record for the same run replaces it;
/// an unresolved intent stands on the entry whatever its
/// status — pending, escalated, or done — until the dispatch
/// guard, reclaim, or a refresh park resolves it. Distinct
/// runs are distinct orphans: additional unresolved runs ride
/// `QueueEntry::dispatch_orphans`, never discarded as
/// duplicates of the primary intent or of a spawn record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchIntent {
    /// The run id: the spawn's container name
    /// (`freshcrab-worker-<run_id>`), handover file
    /// (`<data-dir>/handover/<run_id>.json`) and workdir all
    /// derive from it, so the orphan is findable from the
    /// intent alone.
    pub run_id: String,
    /// The backend evidence for this run: which spawn the
    /// intent may orphan (see [`IntentBackend`]).
    #[serde(default)]
    pub backend: IntentBackend,
    /// When the intent was recorded (epoch seconds, like
    /// `updated_at`): triage reads the orphan's age from it.
    pub recorded_at: String,
    /// The actual container id, when the orphan is known from a
    /// spawn that carried a different run than the intent (or a
    /// dedup-carried spawn): the stop authority kills it beside
    /// the derived name. `None` for a plain pre-spawn intent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    /// The actual container name, when known the same way: a
    /// name-only or renamed recorded container is stopped by
    /// this name beside the derived name and the recorded id.
    /// `None` for a plain pre-spawn intent (and records written
    /// before the field existed, serde default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_name: Option<String>,
    /// The actual handover path, when known the same way: the
    /// revoke authority revokes it beside the derived path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handover_path: Option<String>,
    /// Recorded container identities beyond the id/name slots:
    /// a same-run record carrying a differing recorded id or
    /// name unions here instead of dropping it, so the stop
    /// set is every recorded identity, never one record's
    /// half. Empty on plain records (serde default).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_container_targets: Vec<String>,
    /// Recorded handover paths beyond the primary slot, the
    /// same union for the revoke set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_handover_paths: Vec<String>,
    /// When this run's handover was first revoked (epoch
    /// seconds): the start of this run's own attestation
    /// window. Per run, never entry-shared — a distinct run
    /// revoked after an earlier run's window expired parks
    /// for its own window. `None` until a revoke parks it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// The operating mode stamped at dispatch (see
    /// `crate::live_gate`): a same-run union keeps the more
    /// restrictive stamp, so compaction or a duplicate merge
    /// never upgrades the run toward live. Records written
    /// before the field existed load with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::live_gate::LiveGate>,
}

/// The backend evidence a dispatch intent carries. Missing
/// evidence is its own state, never an invented container
/// backend: an `Unknown` intent (a record written before
/// the field existed, or a cancelling run parked with no
/// spawn beside it) resolves fail-closed — container stop
/// and handover revoke both — but a same-run union with
/// known evidence preserves the known backend instead of
/// letting the unknown half win as `opencode`. A named
/// `opencode`/`auto` intent may have the derived container
/// even with no recorded identity, so its resolution stops
/// that container; a handover (`muse`/`external`) intent or
/// a no-spawn dispatch (the dry-run fallback executor,
/// which spawns nothing) has no container to stop, and its
/// resolution is the handover revoke alone — a deployment
/// without podman (the shipped image, a handover-only
/// daemon) must not park every intent on a container that
/// cannot exist. `NoSpawn` serializes as an explicit null,
/// never skipped, so a recorded no-spawn intent never
/// reloads as legacy unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IntentBackend {
    #[default]
    Unknown,
    NoSpawn,
    Named(crate::config::AgentBackend),
}

impl IntentBackend {
    pub fn from_selected(backend: Option<crate::config::AgentBackend>) -> Self {
        match backend {
            Some(backend) => IntentBackend::Named(backend),
            None => IntentBackend::NoSpawn,
        }
    }

    /// Whether this evidence may name a live container only
    /// a container stop can resolve: a container-bearing
    /// named backend, or unknown evidence (fail-closed).
    pub fn container_bearing(self) -> bool {
        match self {
            IntentBackend::Unknown => true,
            IntentBackend::NoSpawn => false,
            IntentBackend::Named(backend) => backend.container_bearing(),
        }
    }

    /// The status spelling: the named backend, `unknown`
    /// for missing evidence, `None` for a no-spawn run.
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            IntentBackend::Unknown => Some("unknown"),
            IntentBackend::NoSpawn => None,
            IntentBackend::Named(backend) => Some(backend.as_str()),
        }
    }

    /// The backend a synthesized resolution spawn carries:
    /// the named backend, the non-container reading for a
    /// no-spawn run, and the container-bearing reading for
    /// unknown evidence so the kill pass checks both.
    pub fn resolution_backend(self) -> crate::config::AgentBackend {
        match self {
            IntentBackend::Unknown => crate::config::AgentBackend::Opencode,
            IntentBackend::NoSpawn => crate::config::AgentBackend::Muse,
            IntentBackend::Named(backend) => backend,
        }
    }
}

impl Serialize for IntentBackend {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            IntentBackend::Unknown => serializer.serialize_str("unknown"),
            IntentBackend::NoSpawn => serializer.serialize_none(),
            IntentBackend::Named(backend) => backend.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for IntentBackend {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // An unrecognized backend string (newer build,
        // corruption) is unknown evidence, never a load
        // failure and never a named backend.
        Ok(
            match Option::<String>::deserialize(deserializer)?.as_deref() {
                None => IntentBackend::NoSpawn,
                Some("opencode") => IntentBackend::Named(crate::config::AgentBackend::Opencode),
                Some("muse") => IntentBackend::Named(crate::config::AgentBackend::Muse),
                Some("external") => IntentBackend::Named(crate::config::AgentBackend::External),
                Some("auto") => IntentBackend::Named(crate::config::AgentBackend::Auto),
                Some(_) => IntentBackend::Unknown,
            },
        )
    }
}

/// The backend union of two same-run records: known
/// evidence always wins over unknown (missing evidence
/// invents nothing beside a known handover run); between
/// named backends a container-bearing one dominates
/// (either half may have the derived container),
/// `opencode` over `auto` as the more specific bearing
/// reading, a named backend fills a no-spawn half, and
/// two handover halves keep the standing one — neither
/// names a container, so the choice cannot drop a stop
/// target.
pub(crate) fn union_intent_backend(standing: IntentBackend, other: IntentBackend) -> IntentBackend {
    use crate::config::AgentBackend;
    match (standing, other) {
        (IntentBackend::Unknown, known) => known,
        (known, IntentBackend::Unknown) => known,
        (IntentBackend::NoSpawn, named) => named,
        (named, IntentBackend::NoSpawn) => named,
        (IntentBackend::Named(AgentBackend::Opencode), _)
        | (_, IntentBackend::Named(AgentBackend::Opencode)) => {
            IntentBackend::Named(AgentBackend::Opencode)
        }
        (IntentBackend::Named(backend), _) if backend.container_bearing() => {
            IntentBackend::Named(backend)
        }
        (_, IntentBackend::Named(backend)) if backend.container_bearing() => {
            IntentBackend::Named(backend)
        }
        (standing, _) => standing,
    }
}

impl DispatchIntent {
    /// A dispatch intent with no backend evidence yet:
    /// `Unknown`, fail-closed at resolution and losing to
    /// any known evidence in a same-run union. The
    /// dispatcher records the selected backend through
    /// `with_backend` instead.
    pub fn new(run_id: &str, recorded_at: &str) -> Self {
        DispatchIntent {
            run_id: run_id.to_string(),
            backend: IntentBackend::Unknown,
            recorded_at: recorded_at.to_string(),
            container_id: None,
            container_name: None,
            handover_path: None,
            extra_container_targets: Vec::new(),
            extra_handover_paths: Vec::new(),
            revoked_at: None,
            mode: None,
        }
    }

    /// Stamp the dispatch mode on the intent.
    pub fn with_mode(mut self, mode: Option<crate::live_gate::LiveGate>) -> Self {
        self.mode = mode;
        self
    }

    /// Name the backend the dispatch selected for this run
    /// (see the `backend` field): the resolution authority
    /// stops a container only for a run that may have one.
    pub fn with_backend(mut self, backend: Option<crate::config::AgentBackend>) -> Self {
        self.backend = IntentBackend::from_selected(backend);
        self
    }

    /// Merge another record of the same run into this one:
    /// identity halves union as a set, never swap and never
    /// drop — complementary halves fill the empty slots, a
    /// differing recorded identity rides the extra set (see
    /// `union_recorded_identity`). The earliest
    /// `recorded_at` and the earliest revoke anchor stand, so
    /// merging never restarts a clock.
    pub fn merge_identity(&mut self, other: &DispatchIntent) {
        debug_assert_eq!(self.run_id, other.run_id);
        union_recorded_identity(
            &mut self.container_id,
            &mut self.container_name,
            &mut self.handover_path,
            &mut self.extra_container_targets,
            &mut self.extra_handover_paths,
            other.container_id.as_deref(),
            other.container_name.as_deref(),
            other.handover_path.as_deref(),
            &other.extra_container_targets,
            &other.extra_handover_paths,
        );
        let earlier = |a: &str, b: &str| match (a.parse::<u64>(), b.parse::<u64>()) {
            (Ok(x), Ok(y)) => x.min(y).to_string(),
            _ => a.to_string(),
        };
        self.backend = union_intent_backend(self.backend, other.backend);
        self.mode = crate::live_gate::LiveGate::union(self.mode, other.mode);
        self.recorded_at = earlier(&self.recorded_at, &other.recorded_at);
        self.revoked_at = match (&self.revoked_at, &other.revoked_at) {
            (Some(a), Some(b)) => Some(earlier(a, b)),
            (Some(a), None) => Some(a.clone()),
            (None, b) => b.clone(),
        };
    }

    /// The orphan record naming an actual spawn whose run no
    /// intent named: identity (run, container, handover) is
    /// preserved whole, so a failed stop never loses it. A
    /// container-bearing spawn with no recorded container
    /// identity still may have the derived container: the
    /// derived name rides the extra set so the intent stays
    /// container-bearing like the spawn was.
    pub fn from_spawn(spawn: &SpawnRecord) -> Self {
        let mut intent = DispatchIntent {
            run_id: spawn.run_id.clone(),
            backend: IntentBackend::Named(spawn.backend),
            recorded_at: spawn.started_at.clone(),
            container_id: spawn.container_id.clone(),
            container_name: spawn.container_name.clone(),
            handover_path: spawn.handover_path.clone(),
            extra_container_targets: spawn.extra_container_targets.clone(),
            extra_handover_paths: spawn.extra_handover_paths.clone(),
            revoked_at: None,
            mode: spawn.mode,
        };
        intent.union_spawn_identity(spawn);
        intent
    }

    /// Union a same-run spawn record's identity into this
    /// intent: the matching pair's identity set stands whole
    /// on whichever record survives (see
    /// `union_recorded_identity`).
    pub fn union_spawn_identity(&mut self, spawn: &SpawnRecord) {
        debug_assert_eq!(self.run_id, spawn.run_id);
        union_recorded_identity(
            &mut self.container_id,
            &mut self.container_name,
            &mut self.handover_path,
            &mut self.extra_container_targets,
            &mut self.extra_handover_paths,
            spawn.container_id.as_deref(),
            spawn.container_name.as_deref(),
            spawn.handover_path.as_deref(),
            &spawn.extra_container_targets,
            &spawn.extra_handover_paths,
        );
        if spawn.backend.container_bearing() && !self.container_bearing() {
            self.extra_container_targets
                .push(derived_container_marker(&self.run_id));
        }
        self.backend = union_intent_backend(self.backend, IntentBackend::Named(spawn.backend));
        self.mode = crate::live_gate::LiveGate::union(self.mode, spawn.mode);
    }

    /// Whether this intent may name a live container only a
    /// container stop can resolve: a container-bearing
    /// dispatch (`opencode`, or `auto` which may have
    /// resolved to it — the derived container may stand
    /// with no recorded identity), or a recorded container
    /// id, name, or extra target stands. A handover or
    /// no-spawn intent with no recorded container identity
    /// resolves by revoke alone.
    pub fn container_bearing(&self) -> bool {
        self.backend.container_bearing()
            || self
                .container_id
                .as_deref()
                .is_some_and(|id| !id.is_empty())
            || self
                .container_name
                .as_deref()
                .is_some_and(|name| !name.is_empty())
            || self
                .extra_container_targets
                .iter()
                .any(|target| !target.is_empty())
    }

    /// Every recorded handover path for this intent, primary
    /// first, deduplicated.
    pub fn handover_paths(&self) -> Vec<String> {
        recorded_handover_paths(self.handover_path.as_deref(), &self.extra_handover_paths)
    }
}

/// The derived container name as a bearing marker for a
/// record whose backend proves a container may exist but
/// which records no container identity of its own.
pub(crate) fn derived_container_marker(run_id: &str) -> String {
    crate::handover::derived_container_name(run_id)
        .unwrap_or_else(|| format!("freshcrab-worker-{run_id}"))
}

/// The one identity-union authority for same-run records
/// (spawn+intent, intent+intent, spawn+spawn): complementary
/// halves fill empty slots, and a differing recorded
/// identity — a second container id/name, a second handover
/// path — rides the extra set instead of being dropped, so
/// every stop/revoke read sees the full recorded set for
/// the run, never one record's half. A container identity
/// filling an empty slot beside a standing container
/// identity of the same kind may name a different live
/// container, so it rides the extra set too — never the
/// slot, where a single-identity resolver (collect,
/// cancellation) would read the pair as one container and
/// clear beside the other. Only an exact-match pair fills:
/// the other record names the standing identity beside the
/// complementary half, proving both halves are one
/// container. Empties name nothing and never fill a slot.
#[allow(clippy::too_many_arguments)]
pub(crate) fn union_recorded_identity(
    container_id: &mut Option<String>,
    container_name: &mut Option<String>,
    handover_path: &mut Option<String>,
    extra_container_targets: &mut Vec<String>,
    extra_handover_paths: &mut Vec<String>,
    other_container_id: Option<&str>,
    other_container_name: Option<&str>,
    other_handover_path: Option<&str>,
    other_extra_container_targets: &[String],
    other_extra_handover_paths: &[String],
) {
    fn union_slot(slot: &mut Option<String>, extra: &mut Vec<String>, other: Option<&str>) {
        let Some(other) = other.filter(|value| !value.is_empty()) else {
            return;
        };
        match slot.as_deref() {
            None | Some("") => *slot = Some(other.to_string()),
            Some(current) if current == other => {}
            Some(_) => {
                if !extra.iter().any(|value| value == other) {
                    extra.push(other.to_string());
                }
            }
        }
    }
    // Container halves union as a pair, never slot by slot:
    // see the slot-fill guard in the authority doc above.
    let standing_id = container_id
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let standing_name = container_name
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    let other_id = other_container_id.filter(|value| !value.is_empty());
    let other_name = other_container_name.filter(|value| !value.is_empty());
    let push_extra = |extra: &mut Vec<String>, value: &str| {
        if !extra.iter().any(|existing| existing == value) {
            extra.push(value.to_string());
        }
    };
    match (&standing_id, &standing_name) {
        (None, None) => {
            // No standing container identity: the other
            // record's pair stands whole in the slots.
            if let Some(id) = other_id {
                *container_id = Some(id.to_string());
            }
            if let Some(name) = other_name {
                *container_name = Some(name.to_string());
            }
        }
        (Some(id), None) => {
            if let Some(other) = other_id
                && other != id
            {
                push_extra(extra_container_targets, other);
            }
            if let Some(name) = other_name
                && name != id
            {
                if other_id == Some(id.as_str()) {
                    // Exact-match pair: the other record names
                    // this container's id beside its name.
                    *container_name = Some(name.to_string());
                } else {
                    push_extra(extra_container_targets, name);
                }
            }
        }
        (None, Some(name)) => {
            if let Some(other) = other_name
                && other != name
            {
                push_extra(extra_container_targets, other);
            }
            if let Some(id) = other_id
                && id != name
            {
                if other_name == Some(name.as_str()) {
                    // Exact-match pair: the other record names
                    // this container's name beside its id.
                    *container_id = Some(id.to_string());
                } else {
                    push_extra(extra_container_targets, id);
                }
            }
        }
        (Some(id), Some(name)) => {
            if let Some(other) = other_id
                && other != id
                && other != name
            {
                push_extra(extra_container_targets, other);
            }
            if let Some(other) = other_name
                && other != name
                && other != id
            {
                push_extra(extra_container_targets, other);
            }
        }
    }
    union_slot(handover_path, extra_handover_paths, other_handover_path);
    for target in other_extra_container_targets {
        if target.is_empty()
            || container_id.as_deref() == Some(target.as_str())
            || container_name.as_deref() == Some(target.as_str())
            || extra_container_targets.iter().any(|value| value == target)
        {
            continue;
        }
        // An extra target fills the id slot only when no
        // container identity stands at all: beside a standing
        // identity it is a differing identity and stays extra,
        // never hiding in the empty name slot.
        if container_id.as_deref().is_none_or(|id| id.is_empty())
            && container_name.as_deref().is_none_or(|name| name.is_empty())
        {
            *container_id = Some(target.clone());
        } else {
            extra_container_targets.push(target.clone());
        }
    }
    for path in other_extra_handover_paths {
        union_slot(handover_path, extra_handover_paths, Some(path));
    }
    // An extra naming a slot value is a duplicate, not a
    // second identity.
    extra_container_targets.retain(|target| {
        !target.is_empty()
            && container_id.as_deref() != Some(target.as_str())
            && container_name.as_deref() != Some(target.as_str())
    });
    extra_handover_paths
        .retain(|path| !path.is_empty() && handover_path.as_deref() != Some(path.as_str()));
}

/// Append extra recorded targets to an identity set,
/// deduplicated, empties dropped.
pub(crate) fn append_extra_targets(targets: &mut Vec<String>, extra: &[String]) {
    for target in extra {
        if !target.is_empty() && !targets.iter().any(|value| value == target) {
            targets.push(target.clone());
        }
    }
}

/// The recorded handover path set of one record: primary
/// plus extras, deduplicated, empties dropped.
pub(crate) fn recorded_handover_paths(primary: Option<&str>, extra: &[String]) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();
    for path in primary.into_iter().chain(extra.iter().map(String::as_str)) {
        if !path.is_empty() && !paths.iter().any(|value| value == path) {
            paths.push(path.to_string());
        }
    }
    paths
}

/// The record of a live-executor spawn on an entry: what the
/// agent was invoked with, so later cycles can collect or reclaim
/// it. Written by the spawn step; read by the collect step and
/// the reclaim integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnRecord {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::obs_build::stored_target"
    )]
    pub(crate) build_target: Option<crate::obs_build::Target>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dispatch_charge: Option<Box<crate::observer::DispatchCharge>>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) settlement_deferred: bool,
    /// The worker provably finished (an outcome was collected)
    /// but routing parked the entry — cap-stopped awaiting
    /// filing, or settlement deferred. The spawn stays as
    /// filing evidence; it is not a live worker and holds no
    /// dispatcher concurrency slot.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub(crate) finished: bool,
    /// A crash disposition collect already proved for this
    /// run (nonzero exit, forced kill) whose routing is
    /// still deferred — broker quiescence pending, say. The
    /// container evidence is gone by the next collect (the
    /// container reads Gone), so the disposition persists
    /// on the spawn until routing clears it; a completion
    /// file beside it never outranks it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) crash_reason: Option<String>,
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
    /// Recorded container identities beyond the id/name
    /// slots, unioned from a same-run record carrying a
    /// differing identity (see `DispatchIntent`'s extra set).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_container_targets: Vec<String>,
    /// Recorded handover paths beyond the primary slot, the
    /// same union for the revoke set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_handover_paths: Vec<String>,
    /// The operating mode stamped at dispatch (see
    /// `crate::live_gate`): collect judges this run by the more
    /// restrictive of stamp and current mode, so a flip toward
    /// live never upgrades a testing run and a flip toward safe
    /// drains it. Records written before the field existed load
    /// with `None` and judge by the current mode alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::live_gate::LiveGate>,
}

impl SpawnRecord {
    pub fn new(run_id: &str, container_id: &str, container_name: &str, workdir: &str) -> Self {
        SpawnRecord {
            build_target: None,
            dispatch_charge: None,
            settlement_deferred: false,
            finished: false,
            crash_reason: None,
            run_id: run_id.to_string(),
            backend: AgentBackend::Opencode,
            container_id: Some(container_id.to_string()),
            container_name: Some(container_name.to_string()),
            started_at: now_iso(),
            workdir: workdir.to_string(),
            handover_path: None,
            extra_container_targets: Vec::new(),
            extra_handover_paths: Vec::new(),
            mode: None,
        }
    }

    /// A Muse-backend spawn: no container, the handover file is
    /// the spawn's record.
    pub fn new_muse(run_id: &str, handover_path: &str, workdir: &str) -> Self {
        SpawnRecord {
            build_target: None,
            dispatch_charge: None,
            settlement_deferred: false,
            finished: false,
            crash_reason: None,
            run_id: run_id.to_string(),
            backend: AgentBackend::Muse,
            container_id: None,
            container_name: None,
            started_at: now_iso(),
            workdir: workdir.to_string(),
            handover_path: Some(handover_path.to_string()),
            extra_container_targets: Vec::new(),
            extra_handover_paths: Vec::new(),
            mode: None,
        }
    }

    /// An external-watcher spawn: no container, the handover
    /// file is the spawn's record — the same shape as a Muse
    /// spawn, with the backend naming the watcher that owns it.
    pub fn new_external(run_id: &str, handover_path: &str, workdir: &str) -> Self {
        SpawnRecord {
            build_target: None,
            dispatch_charge: None,
            settlement_deferred: false,
            finished: false,
            crash_reason: None,
            run_id: run_id.to_string(),
            backend: AgentBackend::External,
            container_id: None,
            container_name: None,
            started_at: now_iso(),
            workdir: workdir.to_string(),
            handover_path: Some(handover_path.to_string()),
            extra_container_targets: Vec::new(),
            extra_handover_paths: Vec::new(),
            mode: None,
        }
    }

    /// The container running this spawn, when it has one: the id,
    /// else the name. The one id-else-name resolution: the
    /// collect loop reads it instead of spelling the precedence
    /// per site — the id identifies the container even renamed,
    /// and a name-only record resolves by its name. A Muse
    /// spawn carries neither, so it answers `None`. Stop paths
    /// read the full identity set instead (see
    /// `container_targets`): confirming resolution on one
    /// identity while another recorded identity still runs
    /// would clear the record beside the live container.
    pub fn container(&self) -> Option<&str> {
        // An empty recorded id names nothing: it must not
        // shadow a recorded name, nor read as a container.
        self.container_id
            .as_deref()
            .filter(|id| !id.is_empty())
            .or_else(|| {
                self.container_name
                    .as_deref()
                    .filter(|name| !name.is_empty())
            })
    }

    /// Whether this spawn may have a live container only a
    /// container stop can resolve: a container-bearing
    /// spawn (`opencode`, or `auto` which may have resolved
    /// to it), or any record carrying a container id, name,
    /// or extra target. A handover spawn resolves by revoke
    /// instead. Guards read the entry-level union predicate
    /// (`QueueEntry::spawn_container_bearing`) so a matching
    /// intent's container identity counts beside the spawn.
    pub fn container_bearing(&self) -> bool {
        self.backend.container_bearing()
            || self.container().is_some()
            || self
                .extra_container_targets
                .iter()
                .any(|target| !target.is_empty())
    }

    /// Every container identity a stop must confirm gone for
    /// this spawn: the derived name, the recorded id, the
    /// recorded name, and the extra set, deduplicated (see
    /// `container_identity_targets`).
    pub fn container_targets(&self) -> Option<Vec<String>> {
        let mut targets = container_identity_targets(
            &self.run_id,
            self.container_id.as_deref(),
            self.container_name.as_deref(),
        )?;
        append_extra_targets(&mut targets, &self.extra_container_targets);
        Some(targets)
    }

    /// Every recorded handover path for this spawn, primary
    /// first, deduplicated.
    pub fn handover_paths(&self) -> Vec<String> {
        recorded_handover_paths(self.handover_path.as_deref(), &self.extra_handover_paths)
    }

    /// What a single-identity resolver (collect,
    /// cancellation) can resolve whole for this record — the
    /// union spawn record, matching intent already unioned
    /// in: exactly one handover path and no container
    /// identity, or exactly one container (the recorded
    /// id/name pair of one record, no handover path, no
    /// extra target beyond an alias of the slots). Anything
    /// beyond that is `Mixed`: resolving the one identity
    /// and clearing would drop the record beside a container
    /// never inspected/killed or a handover never revoked,
    /// so the caller parks/refuses and the union authorities
    /// (reclaim kill pass, dispatch guard) resolve it whole.
    /// `None` names no identity at all. Empties name nothing.
    pub(crate) fn identity_resolution(&self) -> IdentityResolution<'_> {
        let id = self
            .container_id
            .as_deref()
            .filter(|value| !value.is_empty());
        let name = self
            .container_name
            .as_deref()
            .filter(|value| !value.is_empty());
        let extra_target = self.extra_container_targets.iter().any(|target| {
            !target.is_empty() && Some(target.as_str()) != id && Some(target.as_str()) != name
        });
        let paths = self.handover_paths();
        let container_bearing = id.is_some() || name.is_some() || extra_target;
        match (paths.len(), container_bearing) {
            (0, false) => IdentityResolution::None,
            (1, false) => IdentityResolution::Handover(
                self.handover_path
                    .as_deref()
                    .filter(|value| !value.is_empty())
                    .or_else(|| {
                        self.extra_handover_paths
                            .iter()
                            .map(String::as_str)
                            .find(|value| !value.is_empty())
                    })
                    .expect("one recorded handover path"),
            ),
            (0, true) if !extra_target => {
                IdentityResolution::Container(id.or(name).expect("container identity stands"))
            }
            _ => IdentityResolution::Mixed,
        }
    }

    /// Union a same-run dispatch intent's identity into this
    /// spawn: the matching pair's identity set stands whole
    /// on the spawn when the intent record clears.
    pub fn union_intent_identity(&mut self, intent: &DispatchIntent) {
        debug_assert_eq!(self.run_id, intent.run_id);
        union_recorded_identity(
            &mut self.container_id,
            &mut self.container_name,
            &mut self.handover_path,
            &mut self.extra_container_targets,
            &mut self.extra_handover_paths,
            intent.container_id.as_deref(),
            intent.container_name.as_deref(),
            intent.handover_path.as_deref(),
            &intent.extra_container_targets,
            &intent.extra_handover_paths,
        );
        // A container-bearing intent beside a handover
        // spawn may still have the derived container: the
        // marker keeps the union container-bearing, like
        // the spawn-side union, so no single-identity
        // resolver clears the pair beside it. The backend
        // predicate counts unknown evidence (a legacy intent
        // with no recorded container identity) as bearing,
        // exactly as `DispatchIntent::container_bearing`
        // reads it before the intent clears in this union.
        if intent.backend.container_bearing() && !self.container_bearing() {
            self.extra_container_targets
                .push(derived_container_marker(&self.run_id));
        }
        self.mode = crate::live_gate::LiveGate::union(self.mode, intent.mode);
    }

    /// Union another same-run spawn record's identity into
    /// this one (dedup compaction's second spawn): the
    /// richer identity survives whole, and a
    /// container-bearing half keeps the pair
    /// container-bearing even when neither record names a
    /// container.
    pub fn union_spawn_identity(&mut self, other: &SpawnRecord) {
        debug_assert_eq!(self.run_id, other.run_id);
        union_recorded_identity(
            &mut self.container_id,
            &mut self.container_name,
            &mut self.handover_path,
            &mut self.extra_container_targets,
            &mut self.extra_handover_paths,
            other.container_id.as_deref(),
            other.container_name.as_deref(),
            other.handover_path.as_deref(),
            &other.extra_container_targets,
            &other.extra_handover_paths,
        );
        if other.backend.container_bearing() && !self.container_bearing() {
            self.extra_container_targets
                .push(derived_container_marker(&self.run_id));
        }
        self.mode = crate::live_gate::LiveGate::union(self.mode, other.mode);
        // A finished half proves the worker finished: the
        // other half is a stale pre-finish copy of the same
        // run, never evidence it still runs. Distinct orphan
        // runs beside the spawn keep their own records and
        // still count unresolved.
        self.finished |= other.finished;
        self.settlement_deferred |= other.settlement_deferred;
        if self.crash_reason.is_none() {
            self.crash_reason = other.crash_reason.clone();
        }
        if self.dispatch_charge.is_none() {
            self.dispatch_charge = other.dispatch_charge.clone();
        }
        if self.build_target.is_none() {
            self.build_target = other.build_target.clone();
        }
    }
}

/// The single-identity resolution of a union spawn record
/// (see `SpawnRecord::identity_resolution`): the one
/// identity collect/cancellation can resolve whole, a mixed
/// set only the union authorities resolve, or no identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdentityResolution<'a> {
    Handover(&'a str),
    Container(&'a str),
    Mixed,
    None,
}

/// The one container identity set every stop/kill/inspect path
/// resolves: the name derived from the run id, plus the
/// recorded container id and the recorded container name when
/// they name different targets, deduplicated, empties dropped.
/// A name-only or renamed recorded container is in the set, so
/// no path confirms resolution on the derived name being gone
/// while the recorded container still runs. `None` when the
/// run id derives no identity (invalid path/container
/// component): unconfirmed, the caller keeps the record.
pub(crate) fn container_identity_targets(
    run_id: &str,
    container_id: Option<&str>,
    container_name: Option<&str>,
) -> Option<Vec<String>> {
    let derived = crate::handover::derived_container_name(run_id)?;
    let mut targets = vec![derived];
    for recorded in [container_id, container_name] {
        if let Some(target) = recorded.filter(|target| !target.is_empty())
            && !targets.iter().any(|t| t == target)
        {
            targets.push(target.to_string());
        }
    }
    Some(targets)
}

/// One board event on a queue entry: the append-only per-entry
/// journal `freshcrab event` records and `status --json` / the web
/// UI read. The fields are the board's (`batch-status.py`):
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

/// One external board event, as `freshcrab event` records it:
/// the CLI's parsed arguments for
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

/// A declined devel filing recorded on the entry: the
/// request that was declined, who declined it, what they said,
/// and the upstream version it was filed for. The comment is
/// untrusted input (a human reviewer's text): it is stored
/// verbatim and sanitized only at display. The version pins the
/// decline to the filed update: a newer upstream version
/// refreshes normally and clears this record.
/// The filing evidence retained through refresh: the
/// (OBS instance, request id, work item, filed version) the
/// delta watch matches a later decline against. Set by
/// `mark_filed_for` from the filing itself; the refresh that
/// clears `sr_id` never touches it, so a decline observed after
/// a refresh — or after a rename, or on an instance sharing the
/// numeric id — still matches what was filed, never the entry's
/// current state. Replaced by the next filing; queue files
/// written before this field existed load with `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FiledFiling {
    /// The OBS instance alias the SR was filed on (the run's
    /// filing alias, the same namespace the delta watch
    /// resolves final states in).
    pub instance: String,
    /// The OBS submit-request id, as filed (e.g. "1401757").
    pub sr_id: String,
    /// The package name as filed — the SR source package (the
    /// devel name when renamed, else the work item's name); a
    /// later rename does not rewrite it.
    pub package: String,
    /// The upstream version the filing was for.
    pub upstream_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclinedFiling {
    /// The OBS request id, as filed (e.g. "1401757").
    pub sr_id: String,
    /// Who declined the request.
    pub decliner: String,
    /// The decline comment, verbatim (untrusted input).
    pub comment: String,
    /// The upstream version the declined filing was for.
    pub upstream_version: String,
}

impl DeclinedFiling {
    /// The one-line escalation reason naming the decline: the
    /// request, the decliner, and the first line of the comment.
    /// The comment is untrusted input, so it is sanitized to one
    /// line and truncated — it never reaches a log or a status
    /// view raw.
    pub fn escalation_reason(&self) -> String {
        let comment: String = strip_newlines(&self.comment).chars().take(200).collect();
        let sr_id = strip_newlines(&self.sr_id);
        let decliner = strip_newlines(&self.decliner);
        if comment.is_empty() {
            format!("devel SR {sr_id} declined by {decliner}")
        } else {
            format!("devel SR {sr_id} declined by {decliner}: {comment}")
        }
    }
}

pub(crate) enum EntryScope<'a> {
    Package,
    Repository(&'a str, &'a ReviewRecord),
    StaleFix,
}

/// One queued update.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QueueEntry {
    pub package: String,
    /// The review instance this entry's work belongs to (the forge
    /// instance the graded record came from, e.g. `default`): the
    /// entry identity is (target, package, instance), so two fix-work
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
    /// The same review reference can be rebound while its old fix is queued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix_work_origin: Option<String>,
    pub status: String,
    /// The distribution this update is for.
    #[serde(default)]
    pub target: Target,
    /// Routine version bump or security (CVE-driven) update.
    #[serde(default)]
    pub kind: UpdateKind,
    /// The batched coordinated release this entry belongs to
    /// (see `crate::batch`): while set, the entry is not
    /// independently dispatchable and its lock and attempts do
    /// not move; the batch record carries the operation state.
    /// None for a solo entry and on queue files written before
    /// the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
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
    /// The dispatch intent recorded before the worker runs (see
    /// `DispatchIntent`): the primary unresolved orphan run.
    /// It stands until that exact run resolves, whatever the
    /// entry status; queue files without a `dispatch_intent`
    /// field load with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_intent: Option<DispatchIntent>,
    /// Additional unresolved orphan runs distinct from the
    /// primary intent and from any spawn record (a wrong-run
    /// spawn whose stop failed, a dedup-carried duplicate's
    /// run): each names its own container/handover and clears
    /// only when that run resolves. Empty on files written
    /// before the field existed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dispatch_orphans: Vec<DispatchIntent>,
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
    /// The filing evidence for the last filing: the
    /// (instance, request id, work item, filed version) the
    /// delta watch matches a later decline against. Set by
    /// `mark_filed_for` alongside `sr_id`; the refresh that
    /// clears `sr_id` never touches it. Queue files without a
    /// `filed_filing` field load with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filed_filing: Option<FiledFiling>,
    /// The declined devel filing for this entry, if its last
    /// filing was declined: the request, decliner,
    /// comment, and the version it was filed for. Set by
    /// `Queue::record_declined_filing` when the delta watch
    /// observes the decline; a refresh for the same version
    /// escalates instead of re-filing, a newer version
    /// refreshes normally and clears it. Queue files without
    /// this field load with `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub declined_filing: Option<DeclinedFiling>,
    /// CVE ids this entry fixes (security entries). Empty for routine
    /// bumps and for embargoed entries, which carry no embargoed
    /// detail on any surface. Stored as strings; the worker parses
    /// them with `CveId::parse`. Queue files without a `cves` field
    /// load with an empty list.
    #[serde(default)]
    pub cves: Vec<String>,
    /// True for an embargoed Leap security entry: queued held,
    /// excluded from dispatch, and refused by the worker and
    /// submitter, until the operator removes the embargo marking
    /// after disclosure and a sweep refreshes it public. Queue
    /// files without an `embargoed` field load with `false`
    /// (entries written before the field existed are public by
    /// construction); a non-boolean value fails the load closed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub embargoed: bool,
    /// Why this entry was escalated to a human, if it was. Persisted
    /// with the entry, so triage reads it from the entry, and so a
    /// re-run skips re-escalating the same update: an escalated entry stays
    /// parked until a newer upstream version arrives. Queue files without an
    /// `escalation_reason` field load with `None`.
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
    /// The human's answer to the OCR-review question
    /// (`ocr-review:<tree>`): the waiver for a GO-with-nits
    /// verdict on that tree, recorded by the ocr-review arm
    /// of `Queue::record_handoff_decision`. A separate slot
    /// from `handoff_decision`, like `graduation_decision` —
    /// the testing approval and the nits waiver are two
    /// proofs for the same tree, and recording either must
    /// never replace the other, or an approved waived filing
    /// could never file as-is. The waiver is bound to its
    /// tree by fingerprint and clears with the filing and
    /// verdict it answers (refresh, re-park, NO-GO, retry).
    /// Queue files without an `ocr_waiver_decision` field
    /// load with `None`; a waiver recorded before this slot
    /// existed stands in `handoff_decision` and still reads
    /// through `QueueEntry::ocr_nits_waived`.
    #[serde(default)]
    pub ocr_waiver_decision: Option<HandoffDecision>,
    /// The pre-submit stamp for this entry's tree (gate.sh): the exact
    /// tree a GREEN run judged, with its separable review, build and
    /// RPM-check sub-records. None until a GREEN run stamps the tree;
    /// a red run deletes it. Queue files without a `gate_stamp` field
    /// load with `None`. This is the gate.sh stamp, not the pool
    /// stamp: the pool-stamp record keyed by `pool_stamp_key` is a
    /// separate record the daemon core owns (see `src/gates.rs`).
    #[serde(default)]
    pub gate_stamp: Option<GateStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) comparison_id: Option<String>,
    #[serde(skip)]
    pub(crate) comparison: Option<std::sync::Arc<crate::filing_diff::Record>>,
    /// The OCR verdict recorded on the entry: the daemon
    /// grader's verdict on the exact final diff, bound to the
    /// gate-stamp tree key it judged — or a claimed verdict
    /// recorded attested (a NO-GO block, a deferred GO claim
    /// beside a held filing). None until a verdict records; a
    /// tree move clears it with the stamp it judged. Queue
    /// files without an `ocr_verdict` field load with `None`.
    #[serde(default)]
    pub ocr_verdict: Option<OcrVerdict>,
    /// Last blocked collection without a filing. Never consulted by the submitter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_ocr: Option<OcrSummary>,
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::obs_build::stored"
    )]
    pub(crate) obs_build: Option<crate::obs_build::Observation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) obs_submission: Option<crate::obs_build::Submission>,
    #[serde(default)]
    pub run_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation: Option<Cancellation>,
    /// The append-only per-entry event journal: board
    /// transitions recorded through `freshcrab event`, escalations,
    /// decisions, and claims, oldest first, capped at
    /// `QUEUE_EVENT_JOURNAL_CAP`. Empty when no event is
    /// recorded; omitted from the serialized store while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<QueueEvent>,
    /// The durable "one notification per decision" marker:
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
    /// `submit` (an SR to the devel project),
    /// `maintenance-obs` (an SLE OBS maintenance incident), or
    /// `maintenance-gitea` (a Gitea pull request to a pool
    /// repo). A persisted `maintenance-obs` filing is
    /// re-judged against the full SLE proof chain by the
    /// submitter before it may file.
    pub kind: String,
    /// The project the filing comes from (the branch project
    /// for a submit, the maintenance branch for an incident,
    /// the candidate build project for a Gitea maintenance
    /// filing).
    pub source_project: String,
    /// The packages in the source project, one action each.
    pub source_packages: Vec<String>,
    /// The project the filing targets (the devel project, the
    /// proven maintenance target for an incident, or the pool
    /// repo's project for Gitea — see the `gitea_*` fields for
    /// the Gitea target).
    pub target_project: String,
    /// The release project a maintenance filing names, if any
    /// (the proven SLE update project for `maintenance-obs`);
    /// the submitter re-judges it against the proof chain and
    /// refuses a differing name.
    #[serde(default)]
    pub target_releaseproject: Option<String>,
    /// The filing description text (the SR description, the
    /// incident description, or the pull-request body for
    /// Gitea).
    pub description: String,
    /// The one `.changes` entry for this submission (`submit` only).
    #[serde(default)]
    pub changes_entry: String,
    /// The CVEs this submission claims to fix (`submit` only).
    #[serde(default)]
    pub cves: Vec<String>,
    /// The gate-stamp tree key the filing was built from.
    pub tree: String,
    /// The checked-revision pin: the expanded source md5 per
    /// source package (OBS arms) or the fork head commit
    /// (`maintenance-gitea`) of the tree the gate stamped,
    /// captured from the same listing that stamped it. The
    /// submitter files exactly that revision and drops the
    /// filing when the source moved past it — the gate tree
    /// key drops `_link` and `_service:*`, so a link retarget
    /// or service rerun is invisible to the key but moves the
    /// expanded srcmd5. Empty on a filing recorded before
    /// pins existed: the submitter drops it as stale and the
    /// worker rebuilds it pinned, never files it unpinned.
    #[serde(default, flatten)]
    pub identity: StampIdentity,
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
    /// in a row it has refused it: a validator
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

/// The expanded identity a gate stamp judged: the expanded
/// srcmd5 per source package on the OBS arms, the fork head
/// commit on the Gitea arm — the same shape as the filing's
/// checked-revision pin, captured at gate time (the gate.sh
/// `gate-stamp-identity` capture's `source_revs` /
/// `gitea_head_sha`, carried
/// through the heartbeat and completion contracts), never at
/// the freeze. The tree key drops `_link` and `_service:*`, so
/// a link retarget or service rerun between the gate stamp
/// and the freeze leaves the tree standing while the expansion
/// moves; this identity is what binds the freeze capture to
/// the expansion the gate evidence judged. Empty on both arms
/// is a legacy stamp of unknown provenance: it proves nothing
/// and the filing drops to be rebuilt stamped, never files on
/// the freeze pin alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StampIdentity {
    /// Expanded srcmd5 per source package (OBS arms).
    #[serde(default)]
    pub source_revs: BTreeMap<String, String>,
    /// Fork head commit (`maintenance-gitea` only).
    #[serde(default)]
    pub gitea_head_sha: Option<String>,
}

impl StampIdentity {
    /// The OBS-arm identity for one source package.
    pub fn obs(package: &str, srcmd5: &str) -> Self {
        StampIdentity {
            source_revs: [(package.to_string(), srcmd5.to_string())]
                .into_iter()
                .collect(),
            gitea_head_sha: None,
        }
    }

    /// The Gitea-arm identity for a fork head commit.
    pub fn gitea(head_sha: &str) -> Self {
        StampIdentity {
            source_revs: BTreeMap::new(),
            gitea_head_sha: Some(head_sha.to_string()),
        }
    }

    /// True when no identity is recorded on either arm: a
    /// legacy stamp or completion of unknown provenance.
    pub fn is_empty(&self) -> bool {
        self.source_revs.is_empty() && self.gitea_head_sha.is_none()
    }

    /// True when two identities name the same expansion:
    /// exact package keys, digests and head compared
    /// case-insensitively, like every identity leg.
    pub fn agrees_with(&self, other: &StampIdentity) -> bool {
        let revs_agree = self.source_revs.len() == other.source_revs.len()
            && self.source_revs.iter().all(|(package, pin)| {
                other
                    .source_revs
                    .get(package)
                    .is_some_and(|other_pin| pin.eq_ignore_ascii_case(other_pin))
            });
        let head_agrees = match (&self.gitea_head_sha, &other.gitea_head_sha) {
            (Some(head), Some(other_head)) => head.eq_ignore_ascii_case(other_head),
            (None, None) => true,
            _ => false,
        };
        revs_agree && head_agrees
    }

    /// True when this stamp identity proves `filing`'s pin:
    /// well-formed, arm-consistent, covering exactly the
    /// filing's source packages (every package of a
    /// multi-package filing, no extra, none duplicated), and
    /// naming the same expanded identity the filing pins,
    /// case-insensitively with exact keys. A legacy identity
    /// (empty), a malformed or cross-arm identity, and a
    /// filing with no pin all prove nothing.
    pub fn matches_filing(&self, filing: &PendingFiling) -> bool {
        if filing.kind == "maintenance-gitea" {
            if !self.source_revs.is_empty() || !filing.identity.source_revs.is_empty() {
                return false;
            }
            return match (&self.gitea_head_sha, &filing.identity.gitea_head_sha) {
                (Some(head), Some(pin)) => {
                    crate::obs_gateway::is_commit_sha(head) && head.eq_ignore_ascii_case(pin)
                }
                _ => false,
            };
        }
        if self.gitea_head_sha.is_some() || filing.identity.gitea_head_sha.is_some() {
            return false;
        }
        if filing.source_packages.is_empty()
            || self.source_revs.len() != filing.source_packages.len()
        {
            return false;
        }
        let mut seen = BTreeSet::new();
        filing.source_packages.iter().all(|package| {
            seen.insert(package.as_str())
                && match (
                    self.source_revs.get(package),
                    filing.identity.source_revs.get(package),
                ) {
                    (Some(stamp_pin), Some(pin)) => {
                        crate::obs_gateway::is_srcmd5_digest(stamp_pin)
                            && stamp_pin.eq_ignore_ascii_case(pin)
                    }
                    _ => false,
                }
        })
    }
}

/// A [`StampIdentity`] under the `gate_stamp_*` wire names
/// the heartbeat progress and completion contracts carry:
/// the same identity-pair type, serialized prefixed so those
/// contracts keep their field names. Derefs to the identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrefixedStampIdentity(pub StampIdentity);

impl From<StampIdentity> for PrefixedStampIdentity {
    fn from(identity: StampIdentity) -> Self {
        PrefixedStampIdentity(identity)
    }
}

impl std::ops::Deref for PrefixedStampIdentity {
    type Target = StampIdentity;
    fn deref(&self) -> &StampIdentity {
        &self.0
    }
}

impl std::ops::DerefMut for PrefixedStampIdentity {
    fn deref_mut(&mut self) -> &mut StampIdentity {
        &mut self.0
    }
}

impl Serialize for PrefixedStampIdentity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            gate_stamp_source_revs: &'a BTreeMap<String, String>,
            gate_stamp_gitea_head_sha: &'a Option<String>,
        }
        Wire {
            gate_stamp_source_revs: &self.0.source_revs,
            gate_stamp_gitea_head_sha: &self.0.gitea_head_sha,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PrefixedStampIdentity {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            #[serde(default)]
            gate_stamp_source_revs: BTreeMap<String, String>,
            #[serde(default)]
            gate_stamp_gitea_head_sha: Option<String>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Ok(PrefixedStampIdentity(StampIdentity {
            source_revs: wire.gate_stamp_source_revs,
            gitea_head_sha: wire.gate_stamp_gitea_head_sha,
        }))
    }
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
    /// The expanded identity this stamp judged: see
    /// [`StampIdentity`]. Empty on a stamp recorded before
    /// stamp identity existed — unknown provenance, never
    /// silently trusted.
    #[serde(default, flatten)]
    pub identity: StampIdentity,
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
    /// Who stands behind the GREEN run: the weakest provenance
    /// of its red-able checks. A run whose checks are partly
    /// executor-attested stamps `attested`, never `proven`;
    /// legacy stamps carry `unknown` and prove nothing.
    #[serde(default)]
    pub provenance: EvidenceProvenance,
    /// Per-check provenance of the run that stamped this tree,
    /// one entry per red-able check. Empty on legacy stamps.
    #[serde(default)]
    pub checks: Vec<GateCheckProvenance>,
    /// When the stamp was recorded (epoch seconds, like `updated_at`).
    pub recorded_at: String,
}

/// One gate check's provenance on a stamped tree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateCheckProvenance {
    /// The check name (`GateCheck::name`).
    pub check: String,
    /// Who stands behind this check's Pass.
    #[serde(default)]
    pub provenance: EvidenceProvenance,
    /// The evidence digest binding an evidence-bound leg
    /// (`adversarial-audit`, `spec-notices`) to the exact tree
    /// and evidence it judged. Absent on other checks and on
    /// legacy stamps — which prove nothing for those legs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_digest: Option<String>,
}

impl GateStamp {
    /// True when the stamp's provenance is self-consistent: known,
    /// the check list covers every red-able check exactly once,
    /// the overall provenance is the weakest check's, and the
    /// evidence-bound legs carry their binding — the
    /// adversarial audit daemon-proven with its grader
    /// evidence digest, spec-notices daemon-proven with its
    /// rpmcrab-run digest. A stamp claiming stronger
    /// provenance than its weakest check, carrying an
    /// incomplete/duplicated check list, or resting a leg on a
    /// bare attested boolean (a legacy stamp) is inconsistent
    /// and proves nothing wherever it is read — the
    /// submitter's stored leg and the pool-stamp derivation share
    /// this one rule.
    pub fn provenance_consistent(&self) -> bool {
        if !self.provenance.is_known() {
            return false;
        }
        let red_able: Vec<&str> = GateCheck::all()
            .iter()
            .filter(|check| check.is_red_able())
            .map(|check| check.name())
            .collect();
        let bound = |name: &str, proven_only: bool| {
            self.checks.iter().any(|recorded| {
                recorded.check == name
                    && recorded
                        .evidence_digest
                        .as_deref()
                        .is_some_and(|digest| crate::digest::is_hex_digest(digest, 64))
                    && if proven_only {
                        recorded.provenance == EvidenceProvenance::Proven
                    } else {
                        recorded.provenance.is_known()
                    }
            })
        };
        self.checks.len() == red_able.len()
            && red_able.iter().all(|name| {
                self.checks
                    .iter()
                    .filter(|recorded| recorded.check == *name)
                    .count()
                    == 1
            })
            && EvidenceProvenance::weakest_of(
                self.checks.iter().map(|recorded| recorded.provenance),
            ) == self.provenance
            && bound("adversarial-audit", true)
            && bound("spec-notices", true)
    }

    /// The adversarial-audit check's evidence digest: the
    /// daemon grader evidence this stamp's review judged.
    pub fn adversarial_evidence_digest(&self) -> Option<&str> {
        self.checks
            .iter()
            .find(|recorded| recorded.check == "adversarial-audit")
            .and_then(|recorded| recorded.evidence_digest.as_deref())
    }

    /// True when `verdict`'s daemon grader evidence is bound to
    /// this stamp: the stamp is provenance-consistent (its
    /// unique adversarial-audit record proven with its digest,
    /// never merely carrying a matching digest at attested
    /// provenance), names the verdict's tree, its
    /// adversarial-audit check and review sub-record carry the
    /// verdict's evidence digest at proven provenance, and the
    /// verdict's tree digest recomputes from this stamp's tree,
    /// identity and listing. The one stamp-binding rule: a
    /// verdict with daemon-proven shape whose evidence binds
    /// another stamp (or a deferred stamp carrying no
    /// adversarial digest) proves nothing here, however
    /// well-formed its shape reads.
    pub fn verdict_evidence_bound(&self, verdict: &OcrVerdict) -> bool {
        self.provenance_consistent()
            && verdict.is_daemon_proven()
            && self.tree == verdict.tree()
            && verdict.daemon_evidence().is_some_and(|evidence| {
                self.adversarial_evidence_digest() == Some(evidence.evidence_digest.as_str())
                    && self.review.as_ref().is_some_and(|review| {
                        review.sha256 == evidence.evidence_digest
                            && review.provenance == EvidenceProvenance::Proven
                    })
                    && evidence.tree_digest
                        == crate::grader::evidence_tree_digest(
                            &self.tree,
                            &self.identity,
                            &self.files,
                        )
            })
    }

    /// Who stands behind this stamp's evidence as a whole: the
    /// one derivation every reader shares — the submitter's
    /// stored leg, the pool-stamp bind and the operator labels.
    /// An inconsistent stamp (unknown provenance, incomplete or
    /// duplicated check list, overall stronger than its weakest
    /// check) derives `unknown` however proven its sub-records
    /// read; a missing build or review sub-record derives
    /// `unknown`; a recorded RPM sub-record folds in when
    /// present and is not required when absent.
    pub fn derived_provenance(&self) -> EvidenceProvenance {
        if !self.provenance_consistent() {
            return EvidenceProvenance::Unknown;
        }
        let weakest = EvidenceProvenance::weakest_of([
            self.provenance,
            self.build
                .as_ref()
                .map_or(EvidenceProvenance::Unknown, |build| build.provenance),
            self.review
                .as_ref()
                .map_or(EvidenceProvenance::Unknown, |review| review.provenance),
        ]);
        match &self.rpms {
            Some(rpms) => weakest.weakest(rpms.provenance),
            None => weakest,
        }
    }

    /// The provenance-specific reason this stamp proves nothing,
    /// naming the leg that is actually unattributed or
    /// inconsistent, or None when no provenance leg is at fault
    /// (a missing build/review sub-record, a wrong tree, an
    /// invalid build kind — those are proof failures, not
    /// provenance gaps, and the caller words them as such).
    pub fn provenance_gap(&self) -> Option<&'static str> {
        if !self.provenance.is_known() {
            return Some(
                "the gate stamp carries no provenance: unattributed evidence does not file",
            );
        }
        if !self.provenance_consistent() {
            return Some(
                "the gate stamp claims provenance its checks do not support: inconsistent evidence does not file",
            );
        }
        if self
            .build
            .as_ref()
            .is_some_and(|build| !build.provenance.is_known())
        {
            return Some(
                "the recorded build carries no provenance: unattributed evidence does not file",
            );
        }
        if self
            .review
            .as_ref()
            .is_some_and(|review| !review.provenance.is_known())
        {
            return Some(
                "the recorded review carries no provenance: unattributed evidence does not file",
            );
        }
        if self
            .rpms
            .as_ref()
            .is_some_and(|rpms| !rpms.provenance.is_known())
        {
            return Some(
                "the recorded RPM check carries no provenance: unattributed evidence does not file",
            );
        }
        None
    }
}

/// The change review on a stamped tree (gate.sh `--review`): binary
/// PASS, bound to the tree key it names.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateReview {
    /// Always `PASS`: the own-change review is binary.
    pub verdict: String,
    /// Who stands behind the review: `proven` only when the
    /// daemon-run grader judged the exact tree (its evidence
    /// digest is the review sha); an executor-attested review
    /// stamps `attested` and proves no live filing.
    #[serde(default)]
    pub provenance: EvidenceProvenance,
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
    /// Who stands behind the build claim: an executor-attested
    /// OBS build is `attested` until the daemon reads the build
    /// state itself.
    #[serde(default)]
    pub provenance: EvidenceProvenance,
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

/// The shipped-binary check recorded for a stamped tree
/// (gate.sh `--rpms DIR`). The daemon records it from its
/// proven `source-binaries` scan of the exact branch listing;
/// it never saw built RPMs, and the record claims no more
/// than that scan judged.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateRpms {
    /// What was checked: a local RPM directory, or the
    /// daemon's `daemon-branch-listing` sentinel.
    pub dir: String,
    /// The tree the check was carried from, when a `.changes`-only
    /// diff carried it (first 12 hex chars of the old tree key).
    /// Empty when the check was recorded for this tree directly.
    #[serde(default)]
    pub carried: String,
    /// Who stands behind the RPM check claim.
    #[serde(default)]
    pub provenance: EvidenceProvenance,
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
    /// A daemon-proven clean GO verdict for this tree: zero
    /// findings, bound grader evidence. The only clean GO
    /// that files live.
    CleanGo,
    /// A daemon-proven GO verdict for this tree carrying only
    /// nits: the filing waits for the fix loop (or a waiver of
    /// those exact nits) instead of filing.
    GoWithNits,
    /// A GO verdict for this tree that no daemon grader stands
    /// behind — worker/delegate/skill-attested, clean or with
    /// nits (`nits` says which). It blocks nothing and proves
    /// nothing: live filing refuses and escalates, a waiver
    /// cannot waive it, and only a daemon grader verdict
    /// replaces it.
    AttestedGo { nits: bool },
    /// A daemon-proven-shaped GO verdict for this tree whose
    /// evidence does not bind to this entry's gate stamp
    /// (the stamp moved or was rebuilt after grading, or the
    /// record was never bound): the explicit policy is
    /// rebuild, not escalation — the filing drops as stale
    /// to be rebuilt graded, and only a verdict bound to the
    /// rebuilt stamp files. It earns no waiver and no
    /// graduation credit.
    UnboundDaemonGo { nits: bool },
    /// A NO-GO verdict for this tree: the filing is refused.
    NoGo,
    /// No verdict recorded at all.
    NoVerdict,
    /// A verdict is recorded, but for another tree.
    WrongTree,
    /// A GO verdict for this tree with no recorded provenance:
    /// unattributed evidence never files, and a waiver cannot
    /// waive it. A NO-GO still blocks whatever its provenance.
    UnknownProvenance,
}
