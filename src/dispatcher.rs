//! The dispatcher: pick queued updates and drive them through the
//! worker under the concurrency limit, daily SR cap and
//! security-first ordering. One shared pool: one priority order,
//! concurrency and budget; the observer gates on budget and assigns
//! nothing. Pending entries dispatch in effective-priority order
//! (overrides over kind rank, retried before fresh, not-due waits
//! excluded), within `concurrency` live-worker slots (unfinished
//! spawn parks hold theirs; entries count 2 slots each when a
//! reviewer stage is configured, else 1; with nothing live at
//! least one entry still dispatches), stopping at the daily SR
//! cap (dry-run never
//! consumes it). Each entry locks, the worker re-checks dedup and
//! drives the update, and the outcome applies to queue status;
//! handoff records route by kind and remaining budget. The worker
//! never files: the submitter files the pending filing after
//! re-checking the exact-tree stamp. With an observer, budget is
//! reserved before the worker runs and committed after the outcome;
//! throttling stops the batch, a failed check fails loudly.
//!
//! Crash recovery reclaims locks before resetting stranded
//! `in_progress` entries, in that order, so reclaim sees the locks
//! it must park. No spawn without a durable dispatch intent: lock
//! and intent persist before the worker spawns, and a crash after
//! spawn leaves them for reclaim, which revokes the handover file,
//! kills the container and escalates. Dedup re-check is best-effort
//! (OBS has no conditional create); maintenance duplicates surface
//! at filing time. Ordering is strict security-first, no aging.
//! The SR cap counts this host's queue file only.

use crate::config::Config;
use crate::discovery::{GateError, GateInput, GateKind, dispatch_gate};
use crate::dry_run::DryRun;
use crate::notify::{NotifyEvent, strip_newlines};
use crate::obs_gateway::OBS_CREDENTIAL_SOURCES;
use crate::obs_gateway::ObsGateway;
use crate::observer::{BudgetDecision, Observer, Reservation};
use crate::queue::{
    DecisionRecord, HandoffKind, HandoffRecord, OCR_REVIEW_STEP, PendingFiling, PendingScan,
    PendingScanBounds, PreparedEntryScope, Queue, QueueEntry, QueueError, SpawnRecord, UpdateKind,
    is_routine_phase, now_iso, now_unix,
};
use crate::sources::ForgeKind;
use crate::sources::registry::{DownMatch, DownSet};
use crate::waits::{
    BuildMatrix, BuildWaitVerdict, WaitState, judge_build_parity, next_check_delay,
};
use crate::worker::{AuthForge, OcrVerdict, UpdatePlan, Worker, WorkerOutcome};
use geectl::error::{ErrorKind, GeectlError};
#[cfg(test)]
use geectl::obs::BuildResults;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod batch;
mod dispatch;

pub(crate) use batch::route_batch_failure;
pub(crate) use dispatch::{
    BatchDispatch, CollectRouter, DISPATCHER_EXECUTOR, OrphanRun, ReadyToFileRoute, Skip,
    drain_grader_spends, finish_batch_filing, finish_dispatch_charge, gate_kind_name,
    record_dispatch_outcome, release_reservation, reserve_grader_budget, route_ready_to_file,
};
pub use dispatch::{
    DispatchEntryOutcome, DispatchReport, Dispatcher, ForgeDispatchCounts, GateSource,
    LLM_OUTAGE_PACKAGES, WorkerRunner, dispatch_legs,
};
pub use dispatch::{forge_dispatch_key, format_dispatch_by_forge};

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
pub(crate) use dispatch::{acknowledge_dispatch, route_handoff};
