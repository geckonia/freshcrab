//! Central observer: token budget, pacing and spend ledger. The
//! monthly per-lab budget carries raw-token and monetary caps
//! with per-model pricing, from the `observer:` config section,
//! default unlimited; values live only in lab config.
//!
//! Pacing is a daily allowance: budget minus spend before today,
//! over days remaining, remainder dealt to today so unspent
//! allowance banks and nothing is stranded by division; today is
//! captured once per allowance path. Budget is reserved before an
//! action unit (`Observer::check`, per dispatched unit via
//! `check_action_unit`), then committed or released. Fail-closed:
//! unreadable budget state stops new mutations, a missing ledger
//! is never zero spend, and only `Observer::initialize` creates
//! one. `unlimited` is valid only for report-only and dry-run.
//! Budget out returns `BudgetExhausted` and the daemon finishes;
//! day's allowance spent returns `Throttled` until tomorrow.
//! Spend records per client; the ledger names credential sources,
//! never secret material. It persists atomically in the
//! configured `budget_file`, falling back to `budget.json` beside
//! the queue file; days are UTC and month
//! rollover is noted, never silent.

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
