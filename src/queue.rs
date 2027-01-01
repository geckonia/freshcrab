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
//! In dry-run mode state mutations apply only to the shadow store
//! (`<queue>.dry-run`, seeded from live at writer open): the dedup
//! rules are evaluated, would-queue state persists in the shadow for
//! status/API/CLI readers, and the live store is never written.
//! External actions (handover revoke, worktree deletion, notify
//! delivery) stay gated by `DryRun::allow`.
//!
//! An escalated entry is parked with its reason and timestamp (see
//! `QueueEntry::escalation_reason`): re-adding the same update skips
//! the dedup checks and the re-escalation — the entry stays
//! escalated until a newer upstream version arrives (a new update) or a
//! human clears it.

use crate::batch::{BatchRecord, BatchRegroupReport, DevelResolution};
use crate::cli::HEARTBEAT_STEPS;
use crate::config::{AgentBackend, PreparedPriorityOverrides, PreparedWatchScope, Priority};
use crate::digest::is_gate_tree_prefix;
use crate::discovery::{LegOutcome, UnknownItem};
use crate::dry_run::DryRun;
pub use crate::gates::{CheckOutcome, GateCheck, GateRecord, GateRun, GateVerdict};
use crate::gates::{is_changes_file, record_gate_run};
use crate::ident::{forge_of_backend, identity_reference, package_of_target};
use crate::notify::{EscalationMarker, Notifier, NotifyEvent, strip_newlines};
use crate::provenance::EvidenceProvenance;
use crate::review_queue::{
    IncomingPollState, ReviewRecord, TERMINAL_RETENTION_DAYS, cap_reached, compact_review_records,
    repair_review_records,
};
use crate::sources::ForgeKind;
use crate::target::Target;
use crate::version::{is_newer, landed_at_or_past, same_candidate};
pub(crate) mod checks;
pub use crate::waits::{BuildWaitVerdict, WaitState};
use crate::worker::{OcrSummary, OcrVerdict, OcrVerdictKind};
use checks::{Check, Outcome};
use geectl::error::{ErrorKind, GeectlError};
use geectl::obs_name::valid_obs_name;
use percent_encoding::{AsciiSet, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

mod cancellation;
pub use cancellation::{CancelPhase, Cancellation};
mod entry_types;
mod store;
mod store_decisions;
mod store_pending;
mod store_stamps;
mod store_work;
mod waiting;

pub use entry_types::{
    BOARD_PHASES, BOARD_WORKING_PHASES, BOARD_WRITABLE_PHASES, DeclinedFiling, DispatchIntent,
    EMBARGO_HOLD_REASON, EVENT_OPTIONS_CAP, EVENT_TEXT_CAP,
};
pub(crate) use entry_types::{
    BucketIndex, EntryScope, FOREIGN_DUPLICATE_INTENT_MARKER, IdentityResolution, KillProgress,
    PendingCollection, PendingMark, PendingReceipt, RunAction, RunRequest, UnnamedRun,
    container_identity_targets, intent_escalates_on_reconcile,
    mark_intent_foreign_duplicate_with_reason, new_decision_revision, truncate_handoff_text,
};
pub use entry_types::{
    ExternalEvent, FiledFiling, GateBuild, GateCheckProvenance, GateReview, GateRpms, GateStamp,
    HANDOFF_TEXT_CAP,
};
pub use entry_types::{
    HANDOFF_TRIED_CAP, HandoffDecision, HandoffKind, HandoffProgress, HandoffRecord, IntentBackend,
    ItemLock, OCR_REVIEW_STEP,
};
pub use entry_types::{
    PendingFiling, PendingTargetCleanup, PoolStamp, PrefixedStampIdentity, QUEUE_EVENT_JOURNAL_CAP,
    QueueEntry, QueueEvent, RECLAIM_AFTER_SECS,
};
pub use entry_types::{
    ReclaimReport, ReclaimSummary, ReviewerDiscoveryBucketItem, ReviewerDiscoveryInstance,
    ReviewerDiscoveryRecord, STATUSES, SourceState, SpawnRecord,
};
pub use entry_types::{
    StampIdentity, StoredUnknownItem, SubmissionBaseline, TESTING_GRADUATION_STEP,
    TESTING_REVIEW_STEP, UnknownItemRecord, UpdateKind, VerdictProof,
};
pub use entry_types::{WORKER_LIMIT_SECS, testing_graduation_fingerprint_for};
pub use store::now_unix;
pub(crate) use store::{
    ClaimStart, DecisionTarget, EntryIndex, EntryMembership, EntryMergeBaseline, LegacyAssignment,
    OwnedEntryMembership, PendingScan, PendingScanBounds, PendingScanEntry, PendingScanResult,
    PreparedEntryScope, ReviewIndex, SpawnClear, SpawnTake, StatusQueue, entry_binding_moved,
    graduation_releases, is_routine_phase, now_epoch, now_iso, record_binding_moved,
    testing_hold_withholds,
};
pub use store::{
    CleanupBackoff, ClearWaitsOutcome, ClearedWait, CoordinatedError, DAILY_SR_CAP_REASON,
    DECISION_LEDGER_CAP, DecisionRecord, DedupChecks,
};
pub use store::{
    DevelPackageCheck, DevelVersionCheck, DiskRows, GuardedSave, HEARTBEAT_SAVE_ATTEMPTS,
    HEARTBEAT_SAVE_RETRY_DELAY, HandoffDecisionOutcome, HygieneFirstSeen, HygieneUnrecorded,
};
pub use store::{
    LastCycleDispatch, LlmBackendOutage, OpenSrCheck, Queue, QueueError, StageProgress,
    coordinated_disk_action, devel_credentials_unavailable,
};
#[cfg(test)]
pub(crate) use waiting::unique_tmp_path;
pub use waiting::{
    DAY_SECS, day_key, day_of_epoch, day_start, is_on_day, is_today, parse_day, parse_instant,
    still_waiting,
};
pub(crate) use waiting::{filed_on_day, instance_key, is_obs_sr_id, sr_filed_in_range, today_day};
pub use waiting::{ts_in_range, unreadable_wait};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use entry_types::union_recorded_identity;

#[cfg(test)]
pub(crate) use store::{
    LOCK_RETRY_ATTEMPTS, QueueStoreFile, SUPPRESSED_SIBLING_TRACE, carry_lock_intent,
    changelog_only, compact,
};
