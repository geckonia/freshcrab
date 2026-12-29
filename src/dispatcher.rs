//! The dispatcher: pick queued updates and drive them through the
//! worker, respecting the concurrency limit, the daily SR cap, and the
//! security-first ordering.
//!
//! Assignment policy, one shared pool: the dispatcher composes the
//! batch — one global priority order, one global concurrency, one
//! global budget — and the observer gates it on budget (see below).
//! The observer assigns nothing, and there are no per-forge
//! concurrency or budget slices.
//!
//! The dispatcher runs after the watcher has populated the queue. It:
//!
//! 1. takes the pending entries in dispatch order — the config's
//!    effective priority (overrides win over kind rank), retried
//!    entries before fresh ones within a rank, not-due waits
//!    excluded (`Queue::pending_prioritized()`; see
//!    `docs/leap-and-cve.md`),
//! 2. takes at most `concurrency` slots of live workers: entries
//!    parked with an unfinished spawn record from an earlier cycle
//!    still hold their slots (a proven-finished cap/settlement park
//!    holds none), and the per-run batch is what remains — an
//!    entry counts 2 slots when a reviewer stage is enabled in
//!    the config, else 1,
//! 3. stops when the daily SR cap is reached (SRs filed today, counted
//!    from filed queue entries and `filed` decisions; dry-run filings
//!    do not exist, so dry-run never consumes the cap),
//! 4. locks each entry for the run, hands it to the
//!    [`Worker`](crate::worker::Worker), which re-checks the
//!    deduplication rules and drives the update, and releases the lock
//!    once the outcome is recorded, and
//! 5. applies the outcome to the queue status: `done` when the update
//!    was already handled, `escalated` when a human must look, unchanged
//!    when the run was a dry-run plan — and records the pending filing
//!    (`pending-filing`) when the worker hands one over. A handoff
//!    record (`Stuck`, or `Escalated` with a record) is routed by its
//!    kind and its remaining budget (see `route_handoff`): an `Llm`
//!    record parks the entry with the record for re-spawn with context
//!    (`stuck`), a `Human` record — or an `Llm` record whose attempts
//!    or allocation are spent — escalates with the record attached.
//!    The worker never files: the submitter files the pending filing after
//!    re-checking the exact-tree stamp, and marks it `done` then.
//!    The outcome is saved to the queue with the status.
//!
//! With an observer (`dispatch`'s `observer`, `Some` on the daemon
//! and one-shot paths), each dispatched entry also
//! reserves observer budget before the worker runs
//! (`Observer::check_action_unit`) and commits its estimated spend
//! once the outcome is recorded — so the token budget covers action
//! units, not just the per-cycle headroom probe. A throttled or
//! exhausted budget stops the batch; a failed check fails the run
//! loudly, like an auth rejection.
//!
//! The dispatcher itself files nothing: the worker records the gate
//! run and hands the filing over, and the submitter files it after
//! re-checking the exact-tree stamp. In dry-run the dispatcher
//! logs the would-do plan for each entry; preview state lands
//! in the shadow queue, live queue state is unchanged.
//!
//! Crash recovery: the pipeline reclaims locks a crashed run left
//! behind before dispatch (`reclaim_for_cycle` in `pipeline.rs`:
//! no intent requeues, an unreconciled action intent parks the
//! entry for manual handling), and entries stranded in
//! `in_progress` (`Queue::pending` only matches `pending`) are
//! reset to `pending` after it. The order matters: the reset drops
//! the lock (`Queue::set_status` releases the assignment on leaving
//! `in_progress`), so resetting first would strip the locks reclaim
//! needs to see, and intent-carrying locks would never park. The dispatcher takes the
//! assignment lock on each entry before the worker runs
//! (`Queue::lock_entry`, executor `dispatcher`), records the
//! dispatch intent naming the pre-assigned run id, and persists
//! both before the worker spawns anything — no spawn without a
//! durable intent. It releases the lock once the outcome is
//! recorded, clearing the intent in the outcome save; the status
//! still stays `pending` while the worker runs, so a crash after
//! the spawn leaves the entry pending with a stale lock and the
//! dispatch intent for the next run's reclaim, which revokes the
//! derived handover file, kills the derived container, and
//! escalates instead of re-dispatching beside the orphan. The
//! worker's dedup re-check (open SR, Factory) is the backstop
//! against filing twice. For maintenance entries there is
//! no worker-side re-check: a duplicate is found at filing time and
//! escalates with the blocking id for human triage (the dedup identity
//! carries no fix/CVE identity). A filed SR is saved to the queue file
//! immediately after `mark_filed` by the submitter, not only at the end
//! of the batch, so a crash cannot lose the filed id.
//!
//! TOCTOU: the dedup re-check and the filing POST are two separate OBS
//! calls — OBS has no conditional create — so a submit request filed by
//! someone else between the re-check and the POST can still produce a
//! duplicate. The re-check is a best-effort dedup, not a guarantee.
//!
//! Ordering is strict security-first with no aging: under a sustained
//! security backlog, routine entries can starve (security fixes always
//! win).
//!
//! The daily SR cap counts SRs filed in the local queue file only.
//! Filings made from another host (or by hand) fall outside the cap —
//! the cap is a local guard.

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
