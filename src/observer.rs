//! Central observer: token budget, pacing, and the spend ledger.
//!
//! The token budget is LLM/agent token spend — real money — per lab
//! per month. It carries two caps, a raw-token cap and a monetary
//! cap, with per-model pricing (prices differ per model and token
//! type); the values are per-lab config in the `observer:` section
//! of `config.yaml` (see `crate::config::ObserverSettings`), default
//! unlimited. No numbers are documented anywhere: the values live in
//! the lab's own config file.
//!
//! Rules, all enforced here:
//!
//! - Pacing is a daily allowance: the month's budget minus spend
//!   before today, over the days remaining in the month, so the
//!   budget lasts the month instead of being spent in a day or a
//!   week. Today's spend is excluded from the remainder, so the
//!   full allowance is spendable today; the gate subtracts
//!   today's spend from it. The division deals its remainder to
//!   today, so unspent allowance banks into later days and on the
//!   last day the allowance is exactly what remains — no tokens
//!   of the cap are stranded by integer division. Each allowance
//!   path captures today once and threads it through, so the date
//!   and the spend it divides cannot straddle a midnight boundary.
//! - The observer reserves budget to finish or roll back an action
//!   unit before starting it (`Observer::check`); spend is recorded
//!   against the reservation when the unit finishes
//!   (`Observer::commit`) or the reservation is released
//!   (`Observer::release`). The dispatcher takes one reservation
//!   per dispatched unit through `Observer::check_action_unit`,
//!   with the model and estimate from the `observer:` config, so
//!   the budget covers action units, not just the per-cycle
//!   headroom probe.
//! - Fail-closed: if the observer cannot read budget state — a
//!   missing or unreadable ledger, a failed save — the queues stop
//!   new mutations, never run unbounded. A missing ledger is never
//!   silently treated as zero spend: `Observer::load` refuses it,
//!   and only `Observer::initialize` creates one, through the
//!   dry-run guard, for a first run.
//! - `unlimited` is never the live acting default: a live run that
//!   acts on submissions carries a finite budget, and unlimited is
//!   valid only for report-only and dry-run
//!   (`Observer::require_finite_for_live`).
//! - When the token budget is out, the daemon finishes: `check`
//!   returns `BudgetDecision::BudgetExhausted` and the daemon loop
//!   stops processing. When only the day's allowance is spent it
//!   returns `BudgetDecision::Throttled`: report throttled until
//!   the next day, do not busy-loop.
//!
//! Spend is recorded per client (`record_spend`): the forge clients
//! (OBS and Gitea through geectl's library, GitHub and GitLab as
//! separate forges, each with its own token and budget) and the
//! collectors (Repology, Anitya, PyPI, npm, crates.io, Distrowatch). Credentials
//! live outside the repo (environment variables / mounted secrets):
//! the ledger names the credential source, never secret material.
//!
//! The ledger persists in `budget.json` next to the queue file
//! (path configurable via `observer.budget_file`, default beside
//! the queue file), written atomically. Days are UTC days; the
//! month rolls over visibly (a stderr note, never a silent reset).

use crate::config::{MICROS_PER_MILLION, ModelPrice, ObserverSettings};
use crate::dry_run::DryRun;
use crate::queue::{GuardedSave, HEARTBEAT_SAVE_RETRY_DELAY, now_unix};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

mod core;
#[cfg(any(test, feature = "test-clock"))]
pub use core::{PinnedEpochTick, PinnedToday};
#[cfg(any(test, feature = "test-clock"))]
pub(crate) use core::{advance_pinned_epoch_tick, pinned_now};

#[cfg(test)]
pub(crate) use core::PinnedTick;
pub use core::today_utc;
pub use core::{
    BUDGET_LEDGER_FILE, BUDGET_LEDGER_VERSION, BudgetClient, BudgetDecision, BudgetError,
    BudgetSnapshot, OBSERVER_SAVE_ATTEMPTS, Observer,
};
pub(crate) use core::{
    CollectionPricing, DispatchCharge, PackageTotal, PackageTotals, PendingDispatch,
    UNIX_EPOCH_JULIAN_DAY, civil_from_days, day_key_from_civil, package_totals,
};
pub use core::{
    RESERVATION_TTL_SECS, Reservation, TokenAttribution, TokenSplit, TokenUsage, days_in_month,
};

#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use core::{
    BudgetLedger, MAX_PENDING_CHARGES, daily_allowance, merge_attribution_rows, month_key,
    projected_spend,
};
