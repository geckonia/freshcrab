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

/// The ledger file name, used when no `budget_file` is configured.
pub const BUDGET_LEDGER_FILE: &str = "budget.json";

/// The ledger format version. A ledger with another version is
/// refused, never silently reinterpreted.
pub const BUDGET_LEDGER_VERSION: u32 = 1;

/// Guarded-save attempts for a ledger record: the daemon and the
/// `record-tokens` CLI reload and re-apply when the ledger moved
/// under them, like the queue heartbeat's save retry.
pub const OBSERVER_SAVE_ATTEMPTS: u32 = 10;

// Abandoned queues cannot acknowledge their charges; never evict a replay key.
const SHADOW_LOCK_RETRY_ATTEMPTS: u32 = 50;
const SHADOW_LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(10);
const MAX_PENDING_CHARGES: usize = 4096;

/// Error raised when the budget cannot be read, enforced, or saved.
/// Every variant fails closed: the caller stops new mutations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetError(pub String);

impl fmt::Display for BudgetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "budget error: {}", self.0)
    }
}

impl std::error::Error for BudgetError {}

/// One client the observer budgets: a forge client or a collector.
/// Each forge client has its own token and budget; the collectors
/// are budgeted as clients too, so a runaway poll cannot spend
/// past the lab's budget either.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BudgetClient {
    Obs,
    Gitea,
    GitHub,
    GitLab,
    Repology,
    Anitya,
    PyPI,
    Distrowatch,
}

impl BudgetClient {
    /// The short name, as it appears in the ledger.
    pub fn name(self) -> &'static str {
        match self {
            BudgetClient::Obs => "obs",
            BudgetClient::Gitea => "gitea",
            BudgetClient::GitHub => "github",
            BudgetClient::GitLab => "gitlab",
            BudgetClient::Repology => "repology",
            BudgetClient::Anitya => "anitya",
            BudgetClient::PyPI => "pypi",
            BudgetClient::Distrowatch => "distrowatch",
        }
    }

    /// Names the credential source for this client — the instance
    /// plus the environment variable or mounted secret — never
    /// secret material. The collectors need no credential: they
    /// read public APIs.
    pub fn credential_source(self) -> &'static str {
        match self {
            BudgetClient::Obs => "env:GEECTL_OBS_USERNAME/GEECTL_OBS_SSH_KEY",
            BudgetClient::Gitea => "env:GEECTL_GITEA_TOKEN (or GEECTL_GITEA_TOKEN_FILE)",
            BudgetClient::GitHub => "github token (environment variable or mounted secret)",
            BudgetClient::GitLab => "gitlab token (environment variable or mounted secret)",
            BudgetClient::Repology
            | BudgetClient::Anitya
            | BudgetClient::PyPI
            | BudgetClient::Distrowatch => "none (public API)",
        }
    }

    /// Every client the observer budgets.
    pub fn all() -> &'static [BudgetClient] {
        &[
            BudgetClient::Obs,
            BudgetClient::Gitea,
            BudgetClient::GitHub,
            BudgetClient::GitLab,
            BudgetClient::Repology,
            BudgetClient::Anitya,
            BudgetClient::PyPI,
            BudgetClient::Distrowatch,
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CollectionPricing {
    model: String,
    estimate: TokenUsage,
    price: Option<ModelPrice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DispatchCharge {
    ledger: String,
    pricing: CollectionPricing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingDispatch {
    pub(crate) key: String,
    charge: DispatchCharge,
    pub(crate) acknowledged: bool,
}

impl DispatchCharge {
    pub(crate) fn replay_pricing(&self, observer: &Observer) -> Result<CollectionPricing, String> {
        if !observer.ledger_matches(&self.ledger)?
            || self.pricing.model.is_empty()
            || self.pricing.price.is_none()
        {
            return Err("cannot verify original dispatch pricing".into());
        }
        Ok(self.pricing.clone())
    }

    pub(crate) fn pending(
        &self,
        queue: &str,
        entry: &crate::queue::QueueEntry,
        run: &str,
    ) -> PendingDispatch {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let identity = serde_json::to_vec(&(
            queue,
            &entry.instance,
            &entry.package,
            entry.run_generation,
            run,
        ))
        .expect("dispatch identity contains only strings and integers");
        PendingDispatch {
            key: format!(
                "dispatch:{}",
                URL_SAFE_NO_PAD.encode(Sha256::digest(identity))
            ),
            charge: self.clone(),
            acknowledged: false,
        }
    }
}

/// Token spend for one action unit, split by token type: prices
/// differ per model and token type, so the split is what the
/// monetary cost is computed from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    #[serde(default)]
    pub input: u64,
    #[serde(default)]
    pub output: u64,
}

impl TokenUsage {
    /// The raw-token total (input + output), saturating.
    pub fn total(self) -> u64 {
        self.input.saturating_add(self.output)
    }

    /// The monetary cost in micro-dollars at `price`, or `None`
    /// when the multiplication overflows (fail-closed: an
    /// unaccountable cost is an error, never a wrap).
    pub fn cost_micros(self, price: &ModelPrice) -> Option<u64> {
        self.cost_micros_with_carry(price, 0)
            .map(|(whole, _)| whole)
    }

    /// The monetary cost in micro-dollars at `price`, with a
    /// carried fractional remainder from an earlier record folded
    /// in: the whole micros and the new remainder, in millionths of
    /// a micro-dollar. A sub-micro cost reads as zero whole micros
    /// with its remainder carried, never dropped.
    pub fn cost_micros_with_carry(self, price: &ModelPrice, carry: u64) -> Option<(u64, u64)> {
        PricedUsage::from(self).cost_micros_with_carry(price, carry)
    }
}

/// Cache reads and writes share the input price. Fold them before subtracting
/// the estimate, but narrow only after pricing the remaining tokens.
#[derive(Clone, Copy)]
struct PricedUsage {
    input: u128,
    output: u64,
}

impl From<TokenUsage> for PricedUsage {
    fn from(tokens: TokenUsage) -> Self {
        Self {
            input: tokens.input.into(),
            output: tokens.output,
        }
    }
}

impl PricedUsage {
    fn cost_micros_with_carry(self, price: &ModelPrice, carry: u64) -> Option<(u64, u64)> {
        let input = self
            .input
            .checked_mul(price.input_per_million_micros as u128)?;
        let output = (self.output as u128).checked_mul(price.output_per_million_micros as u128)?;
        let numerator = input.checked_add(output)?.checked_add(carry as u128)?;
        let whole = numerator.checked_div(MICROS_PER_MILLION as u128)?;
        let remainder = numerator.checked_rem(MICROS_PER_MILLION as u128)?;
        Some((u64::try_from(whole).ok()?, u64::try_from(remainder).ok()?))
    }
}

/// The metered token split for one run or one external report:
/// the raw counts by token type, so the cache/fresh split
/// survives into the ledger attribution. `input` is uncached
/// input only — cache reads and writes are their own fields,
/// never folded in here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSplit {
    #[serde(default)]
    pub input: u64,
    #[serde(default)]
    pub output: u64,
    #[serde(default)]
    pub cache_read: u64,
    #[serde(default)]
    pub cache_write: u64,
}

impl TokenSplit {
    /// The raw-token total, saturating.
    pub fn total(self) -> u64 {
        self.input
            .saturating_add(self.output)
            .saturating_add(self.cache_read)
            .saturating_add(self.cache_write)
    }

    /// The fresh (uncached) tokens: input + output.
    pub fn fresh(self) -> u64 {
        self.input.saturating_add(self.output)
    }

    /// The cached tokens: reads + writes.
    pub fn cached(self) -> u64 {
        self.cache_read.saturating_add(self.cache_write)
    }

    /// Fold to the ledger's `TokenUsage`: cache tokens join the
    /// input count at the input price, like
    /// `CompletionFile::to_token_usage`.
    pub fn to_token_usage(self) -> TokenUsage {
        TokenUsage {
            input: u64::try_from(self.priced_usage().input).unwrap_or(u64::MAX),
            output: self.output,
        }
    }

    fn priced_usage(self) -> PricedUsage {
        PricedUsage {
            input: self.input as u128 + self.cache_read as u128 + self.cache_write as u128,
            output: self.output,
        }
    }
}

/// The projected spend over one scope: spent + live reservations +
/// the new estimate, in (tokens, micros). The one projection rule:
/// `Observer::check` reads it once for the month base and once for
/// the day base, so the month and day projections stay the same
/// shape — a change to one leg lands in both scopes at once.
fn projected_spend(
    spent: (u64, u64),
    reserved: (u64, u64),
    estimate: TokenUsage,
    estimate_micros: u64,
) -> (u64, u64) {
    (
        spent
            .0
            .saturating_add(reserved.0)
            .saturating_add(estimate.total()),
        spent
            .1
            .saturating_add(reserved.1)
            .saturating_add(estimate_micros),
    )
}

/// What the daemon loop does with a budget check. The
/// `BudgetExhausted` outcome is what the loop checks to finish the
/// daemon; `Throttled` is the day's allowance spent — report
/// throttled until the next day, do not busy-loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BudgetDecision {
    /// The reservation was granted: the action unit may start.
    Proceed(Reservation),
    /// The day's allowance is spent. Stop until tomorrow.
    Throttled { reason: String },
    /// The month's budget is spent. The daemon finishes.
    BudgetExhausted { reason: String },
}

/// How long a reservation lives: one hour. An action unit holds
/// its reservation from `check` until `commit` or `release`; a
/// unit that runs longer than this has leaked the reservation
/// (or the dispatcher lost it on an early return), and the hold
/// expires instead of shrinking the allowance forever. The
/// expiry is the backstop for the dispatcher's release on every
/// return; it never replaces it.
pub const RESERVATION_TTL_SECS: u64 = 3600;

/// A granted reservation: budget held to finish or roll back one
/// action unit. The hold is released by `commit` (which records
/// the actual spend) or by `release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub id: u64,
    pub client: BudgetClient,
    pub model: String,
    pub estimate: TokenUsage,
    pub estimate_micros: u64,
    /// Seconds since the Unix epoch when the reservation was
    /// granted: the lease start for the expiry above.
    pub created_secs: u64,
}

impl Reservation {
    /// True when the lease has run out at `now_secs`.
    fn is_expired(&self, now_secs: u64) -> bool {
        now_secs.saturating_sub(self.created_secs) >= RESERVATION_TTL_SECS
    }
}

/// One client's spend, as the ledger records it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct ClientSpend {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
    #[serde(default)]
    cost_micros: u64,
}

/// One attribution row: the metered token use for one
/// (package, step, model, backend) key. The rows are the
/// breakdown `status` and the web UI show: metered use, not
/// ledger spend — the ledger totals are estimate + overshoot,
/// while a row carries the full metered split of the run or
/// report it came from, priced at the model. A reader summing
/// `cost_micros` over the rows gets the priced metered use, not
/// the ledger total; the two deliberately do not agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenAttribution {
    pub package: String,
    pub step: String,
    pub model: String,
    pub backend: String,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
    /// Old ledgers omitted this evidence. New exact rows must persist `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overflow: Option<bool>,
    /// A confirmed overflow can coexist with an unverifiable legacy contribution.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub overflow_unknown: bool,
}

impl TokenAttribution {
    pub(crate) fn overflow_status(&self) -> Option<bool> {
        self.overflow.or_else(|| {
            // Legacy rows may combine independently priced splits. A large
            // combined input is evidence of ambiguity, not proof of clipping.
            let counters = [
                self.input,
                self.output,
                self.cache_read,
                self.cache_write,
                self.cost_micros,
            ];
            self.input
                .checked_add(self.cache_read)?
                .checked_add(self.cache_write)?;
            (!counters.contains(&u64::MAX)).then_some(false)
        })
    }

    fn accumulate(&mut self, split: TokenSplit, cost: u64, overflow: Option<bool>) {
        let prior = self.overflow_status();
        let unknown = prior.is_none() || overflow.is_none();
        self.overflow = match (prior, overflow) {
            (Some(true), _) | (_, Some(true)) => Some(true),
            (Some(false), Some(false)) => Some(false),
            _ => None,
        };
        for (counter, delta) in [
            (&mut self.input, split.input),
            (&mut self.output, split.output),
            (&mut self.cache_read, split.cache_read),
            (&mut self.cache_write, split.cache_write),
            (&mut self.cost_micros, cost),
        ] {
            *counter = counter.checked_add(delta).unwrap_or_else(|| {
                self.overflow = Some(true);
                u64::MAX
            });
        }
        self.overflow_unknown |= unknown && self.overflow == Some(true);
    }
}

#[derive(Debug, Default, PartialEq, Eq, Serialize)]
pub(crate) struct PackageTotal<'a> {
    pub package: &'a str,
    pub input: u64,
    pub output: u64,
    pub cache_read: u64,
    pub cache_write: u64,
    pub cost_micros: u64,
}

impl PackageTotal<'_> {
    fn checked_add(mut self, row: &TokenAttribution) -> Option<Self> {
        self.input = self.input.checked_add(row.input)?;
        self.output = self.output.checked_add(row.output)?;
        self.cache_read = self.cache_read.checked_add(row.cache_read)?;
        self.cache_write = self.cache_write.checked_add(row.cache_write)?;
        self.cost_micros = self.cost_micros.checked_add(row.cost_micros)?;
        Some(self)
    }
}

#[derive(Default)]
pub(crate) struct PackageTotals<'a> {
    pub exact: Vec<PackageTotal<'a>>,
    pub overflow: Vec<&'a str>,
    pub unknown: Vec<&'a str>,
    pub has_unknown: bool,
}

/// One snapshot period. Keep names with inexact totals available for drill-down.
pub(crate) fn package_totals<'a>(
    rows: impl IntoIterator<Item = &'a TokenAttribution>,
) -> PackageTotals<'a> {
    let mut totals = BTreeMap::new();
    for row in rows {
        let package = row.package.as_str();
        let (total, unknown) = totals.entry(package).or_insert_with(|| {
            (
                Some(PackageTotal {
                    package,
                    ..Default::default()
                }),
                false,
            )
        });
        let status = row.overflow_status();
        *unknown |= row.overflow_unknown || status.is_none();
        if status == Some(true) {
            *total = None;
        }
        *total = total.take().and_then(|value| value.checked_add(row));
    }
    let mut result = PackageTotals::default();
    for (name, (total, unknown)) in totals {
        // Overflow wins the single listing, but not the coverage warning.
        result.has_unknown |= unknown;
        match total {
            None => result.overflow.push(name),
            Some(_) if unknown => result.unknown.push(name),
            Some(value) => result.exact.push(value),
        }
    }
    // Stable sort preserves exact package order for ties.
    result
        .exact
        .sort_by_key(|row| std::cmp::Reverse(row.cost_micros));
    result
}

#[test]
fn package_totals_preserve_recorded_cost_and_token_splits() {
    let row = TokenAttribution {
        package: "foo".into(),
        step: "build".into(),
        model: "a".into(),
        backend: "local".into(),
        input: 5,
        output: 3,
        cache_read: 2,
        cache_write: 1,
        cost_micros: 1,
        overflow: Some(false),
        overflow_unknown: false,
    };
    let mut other = TokenAttribution {
        step: "review".into(),
        model: "b".into(),
        cost_micros: 999_999,
        ..row.clone()
    };
    assert_eq!(
        package_totals([&row, &other]).exact,
        [PackageTotal {
            package: "foo",
            input: 10,
            output: 6,
            cache_read: 4,
            cache_write: 2,
            cost_micros: 1_000_000,
        }]
    );
    other.cache_write = u64::MAX;
    assert_eq!(package_totals([&row, &other]).overflow, ["foo"]);
}

/// Merge attribution rows on the (package, step, model,
/// backend) key, summing tokens and cost, sorted by the key:
/// the one merge rule for the snapshot breakdowns, so today
/// and month rows read the same shape.
fn merge_attribution_rows<'a>(
    rows: impl IntoIterator<Item = &'a TokenAttribution>,
) -> Vec<TokenAttribution> {
    let mut merged = BTreeMap::new();
    for row in rows {
        let key = (&row.package, &row.step, &row.model, &row.backend);
        merged
            .entry(key)
            .and_modify(|existing: &mut TokenAttribution| {
                existing.accumulate(
                    TokenSplit {
                        input: row.input,
                        output: row.output,
                        cache_read: row.cache_read,
                        cache_write: row.cache_write,
                    },
                    row.cost_micros,
                    row.overflow_status(),
                );
                existing.overflow_unknown |= row.overflow_unknown;
            })
            .or_insert_with(|| row.clone());
    }
    merged.into_values().collect()
}

/// One UTC day's spend, per client.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DaySpend {
    #[serde(default)]
    clients: BTreeMap<String, ClientSpend>,
    /// Per-(package, step, model, backend) metered use for the
    /// day. Rows merge on the key; the day's rows are the
    /// breakdown source. Absent on ledgers without it.
    #[serde(default)]
    pub attribution: Vec<TokenAttribution>,
    // The append-only rows retain ledger order; rebuild on first write after load.
    #[serde(skip)]
    positions: HashMap<(String, String, String, String), usize>,
}

impl PartialEq for DaySpend {
    fn eq(&self, other: &Self) -> bool {
        self.clients == other.clients && self.attribution == other.attribution
    }
}

impl Eq for DaySpend {}

/// The persisted ledger: the month it covers and the per-day spend.
/// Reservations are in-memory only and never persisted: a daemon
/// restart drops them, and the spend they held was never spent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BudgetLedger {
    version: u32,
    /// The ledger's own identity, minted at creation and kept
    /// across month rollovers: replay keys bind it, so replacing
    /// the file at the same path cannot reuse another ledger's
    /// charge receipts. Absent on ledgers written before the
    /// identity landed; the first live ensure mints and persists
    /// it before any new fingerprint is issued.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    identity: String,
    month: String,
    #[serde(default)]
    days: BTreeMap<String, DaySpend>,
    /// The unrecorded fractional cost per client, in millionths of
    /// a micro-dollar: the remainder of the cost division, carried
    /// forward to the next record. It lives on the ledger, not on
    /// a day's entry, so a remainder left at midnight joins the
    /// next day's first record instead of dropping. Absent (`0`)
    /// on ledgers written before the carry moved here.
    #[serde(default)]
    carries: BTreeMap<String, u64>,
    // At most one unacknowledged charge per queue sharing this ledger.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pending_charges: BTreeSet<String>,
}

impl BudgetLedger {
    fn new(month: &str) -> Self {
        BudgetLedger {
            version: BUDGET_LEDGER_VERSION,
            identity: crate::handover::new_run_id_with_prefix("ledger"),
            month: month.to_string(),
            days: BTreeMap::new(),
            carries: BTreeMap::new(),
            pending_charges: BTreeSet::new(),
        }
    }

    /// Spend on one day: (raw tokens, micro-dollars), across clients.
    fn spent_on(&self, day: &str) -> (u64, u64) {
        let Some(spend) = self.days.get(day) else {
            return (0, 0);
        };
        spend.clients.values().fold((0, 0), |(tokens, micros), c| {
            (
                tokens.saturating_add(c.input_tokens.saturating_add(c.output_tokens)),
                micros.saturating_add(c.cost_micros),
            )
        })
    }

    /// Spend in the ledger's month: (raw tokens, micro-dollars).
    fn spent_in_month(&self) -> (u64, u64) {
        self.days.keys().fold((0, 0), |(tokens, micros), day| {
            let (t, m) = self.spent_on(day);
            (tokens.saturating_add(t), micros.saturating_add(m))
        })
    }
}

/// Days in `month` of `year` (Gregorian calendar, via `time`).
/// An invalid month reads 0.
pub fn days_in_month(year: u32, month: u32) -> u32 {
    let Ok(month) = u8::try_from(month) else {
        return 0;
    };
    let Ok(month) = time::Month::try_from(month) else {
        return 0;
    };
    // Leap-ness is periodic with 400 years, so a year beyond the
    // i32 range reduces modulo 400 instead of saturating.
    let year = i32::try_from(year % 400).expect("year modulo 400 fits i32");
    u32::from(month.length(year))
}

// The injected test clock: while a test pins the clock, every
// "today" read on this thread — `today_utc()` here, the epoch
// seconds in `crate::queue::now_epoch` (and through it
// `crate::queue::now_unix`, `crate::queue::today_day` and
// `crate::queue::now_iso`), and `crate::review_queue::now_iso`
// — returns the pinned instant instead of reading the system
// clock, so the test's reads and the code under test's reads
// cannot straddle a midnight boundary. No shipped binary
// enables the `test-clock` feature; it exists so the
// freshcrab-ui integration tests can pin the clock through
// the public lib (workspace test builds feature-unify it
// into the root lib, which is why the seam is cfg-gated
// rather than test-only).
#[cfg(any(test, feature = "test-clock"))]
thread_local! {
    static PINNED_NOW: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

// Seconds the pinned clock advances on every
// `today_utc()` read while armed. Zero (the default) pins the
// clock still, as before.
#[cfg(test)]
thread_local! {
    static PINNED_TICK_SECS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

// Seconds the pinned clock advances on every
// `now_unix()` read while armed. Zero (the default) pins the
// clock still, as before. Separate from `PINNED_TICK_SECS`
// (which ticks `today_utc()` reads): the observer's check and
// commit paths read `now_unix()` for reservation leases while
// a today-tick is armed, so ticking epoch reads from the same
// arm would move the lease arithmetic. A test arms this only
// when it wants a boundary between two epoch reads inside one
// call.
#[cfg(any(test, feature = "test-clock"))]
thread_local! {
    static PINNED_EPOCH_TICK_SECS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// The pinned test-clock instant (epoch seconds), if a test
/// pinned the clock on this thread.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) fn pinned_now() -> Option<u64> {
    PINNED_NOW.with(|pinned| pinned.get())
}

/// Advance the pinned instant by the armed epoch tick, if any:
/// a `now_unix()` read returns the pre-advance instant, like
/// `today_utc()` returns the pre-advance date.
#[cfg(any(test, feature = "test-clock"))]
pub(crate) fn advance_pinned_epoch_tick() {
    let tick = PINNED_EPOCH_TICK_SECS.with(|tick| tick.get());
    if tick > 0 {
        PINNED_NOW.with(|pinned| {
            if let Some(now) = pinned.get() {
                pinned.set(Some(now + tick));
            }
        });
    }
}

/// The injected clock for one test: pinning captures the current
/// instant once and makes every "today" read on this thread — the
/// test's own reads and the code under test's — return it, so no
/// midnight boundary can fall between them. The pin lifts when the
/// guard drops at the end of the test.
#[cfg(any(test, feature = "test-clock"))]
#[doc(hidden)]
pub struct PinnedToday {
    prev: Option<u64>,
    #[cfg(test)]
    today: (u32, u32, u32),
}

#[cfg(any(test, feature = "test-clock"))]
impl PinnedToday {
    /// Pin the current instant for this test.
    #[cfg(test)]
    pub(crate) fn pin() -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev = PINNED_NOW.with(|pinned| pinned.replace(Some(now)));
        Self {
            prev,
            #[cfg(test)]
            today: civil_from_days((now / 86_400) as i64),
        }
    }

    /// Pin one fixed date for this test, regardless of the
    /// clock: the regression test for the injection itself. The
    /// pinned instant is that date at noon UTC, so the epoch
    /// readers agree with the date.
    #[cfg(test)]
    pub(crate) fn pin_at(today: (u32, u32, u32)) -> Self {
        let date = time::Date::from_calendar_date(
            today.0 as i32,
            time::Month::try_from(today.1 as u8).expect("valid pinned month"),
            today.2 as u8,
        )
        .expect("valid pinned date");
        let days = date.to_julian_day() - UNIX_EPOCH_JULIAN_DAY;
        let now = (days as i64 * 86_400 + 43_200) as u64;
        let prev = PINNED_NOW.with(|pinned| pinned.replace(Some(now)));
        Self {
            prev,
            #[cfg(test)]
            today,
        }
    }

    /// Pin one fixed instant for this test, as epoch seconds: a
    /// boundary that falls at a chosen time of day, not noon.
    pub fn pin_at_instant(now: u64) -> Self {
        let prev = PINNED_NOW.with(|pinned| pinned.replace(Some(now)));
        Self {
            prev,
            #[cfg(test)]
            today: civil_from_days((now / 86_400) as i64),
        }
    }

    /// Pin the clock for this test unless a pin is already
    /// active on this thread, in which case keep the caller's
    /// instant: re-capturing it would let a midnight boundary
    /// fall between the two pins, and the reads would disagree
    /// about today. Test helpers that stamp the day use this
    /// so the pin is their own contract, not the caller's.
    /// Returns `None` when a pin was already active.
    #[cfg(test)]
    pub(crate) fn pin_unless_pinned() -> Option<Self> {
        if PINNED_NOW.with(|pinned| pinned.get()).is_some() {
            return None;
        }
        Some(Self::pin())
    }

    #[cfg(test)]
    pub(crate) fn today(&self) -> (u32, u32, u32) {
        self.today
    }
}

#[cfg(any(test, feature = "test-clock"))]
impl Drop for PinnedToday {
    fn drop(&mut self) {
        PINNED_NOW.with(|pinned| pinned.set(self.prev));
    }
}

/// Arm the pinned clock to advance by `step` seconds on every
/// `today_utc()` read: a test can place a midnight boundary
/// between the capture and a later read inside one call, so the
/// test discriminates a fix that captures today once from code
/// that re-reads it. The step lifts when the guard drops.
#[cfg(test)]
pub(crate) struct PinnedTick {
    prev: u64,
}

#[cfg(test)]
impl PinnedTick {
    pub(crate) fn arm(step: u64) -> Self {
        let prev = PINNED_TICK_SECS.with(|tick| tick.replace(step));
        Self { prev }
    }
}

#[cfg(test)]
impl Drop for PinnedTick {
    fn drop(&mut self) {
        PINNED_TICK_SECS.with(|tick| tick.set(self.prev));
    }
}

/// Arm the pinned clock to advance by `step` seconds on every
/// `now_unix()` read: a test can place a minute boundary
/// between the capture and a later epoch read inside one call,
/// so the test discriminates a fix that captures the epoch once
/// from code that re-reads it. The step lifts when the guard
/// drops. The today-tick (`PinnedTick`) is untouched — see the
/// `PINNED_EPOCH_TICK_SECS` note above.
#[cfg(any(test, feature = "test-clock"))]
#[doc(hidden)]
pub struct PinnedEpochTick {
    prev: u64,
}

#[cfg(any(test, feature = "test-clock"))]
impl PinnedEpochTick {
    pub fn arm(step: u64) -> Self {
        let prev = PINNED_EPOCH_TICK_SECS.with(|tick| tick.replace(step));
        Self { prev }
    }
}

#[cfg(any(test, feature = "test-clock"))]
impl Drop for PinnedEpochTick {
    fn drop(&mut self) {
        PINNED_EPOCH_TICK_SECS.with(|tick| tick.set(self.prev));
    }
}

/// The current UTC date as (year, month, day).
pub fn today_utc() -> (u32, u32, u32) {
    #[cfg(any(test, feature = "test-clock"))]
    if let Some(now) = PINNED_NOW.with(|pinned| pinned.get()) {
        // A ticking pin advances after each read, so a test can
        // put a midnight boundary between two reads inside one
        // call — the inter-read race a captured today closes.
        #[cfg(test)]
        {
            let tick = PINNED_TICK_SECS.with(|tick| tick.get());
            if tick > 0 {
                PINNED_NOW.with(|pinned| pinned.set(Some(now + tick)));
            }
        }
        return civil_from_days((now / 86_400) as i64);
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    civil_from_days((secs / 86_400) as i64)
}

/// Convert days since the Unix epoch to a (year, month, day) civil
/// date via the `time` crate. The one civil-date conversion in the
/// crate: the shared day-key helpers in `queue.rs` build on this, so
/// no second civil-date implementation can drift from it.
/// Out-of-range input saturates: past the representable end it
/// reads 9999-12-31, and years before 0 clamp to year 0.
pub(crate) fn civil_from_days(z: i64) -> (u32, u32, u32) {
    let julian = z.saturating_add(i64::from(UNIX_EPOCH_JULIAN_DAY));
    let julian = i32::try_from(julian).unwrap_or(if julian < 0 { i32::MIN } else { i32::MAX });
    let date = time::Date::from_julian_day(julian).unwrap_or(if julian < 0 {
        time::Date::MIN
    } else {
        time::Date::MAX
    });
    // The tuple is unsigned: years before 0 saturate to year 0
    // (no caller passes pre-epoch days; the clamp keeps the
    // documented saturation contract true for every input).
    (
        date.year().max(0) as u32,
        date.month() as u32,
        date.day() as u32,
    )
}

/// The Julian day number of the Unix epoch (1970-01-01): the
/// bridge between a `time::Date` and epoch days, shared by
/// `queue::parse_day` and the fixed-date pin.
pub(crate) const UNIX_EPOCH_JULIAN_DAY: i32 = 2_440_588;

/// Days remaining in the month, today included: the divisor the
/// daily allowance and the budget pacing line share. A day past
/// the end of the month reads 1 (the whole remainder); an invalid
/// month reads 1 the same way, so the allowance is the remainder.
fn days_remaining_in_month(year: u32, month: u32, day: u32) -> u32 {
    days_in_month(year, month).saturating_sub(day) + 1
}

/// One day's share of the month's remaining budget: the unspent
/// remainder of the cap (`cap - spent`) divided by the days
/// remaining in the month (today included), with the division's
/// remainder dealt to today (`+1` when the division leaves a
/// remainder). `spent` is the month's spend before today: today's
/// spend is excluded, so the full allowance is spendable today
/// and the gate subtracts today's spend from it — counting today
/// twice would throttle early and strand allowance. Unspent
/// allowance banks: a quiet day leaves its share in the
/// remainder, so later days read more, and on the last day the
/// allowance is exactly what remains. A month with no days (an
/// invalid month) reads the whole remainder.
fn daily_allowance(cap: u64, spent: u64, year: u32, month: u32, day: u32) -> u64 {
    let remaining = cap.saturating_sub(spent);
    let days = days_in_month(year, month);
    if days == 0 {
        return remaining;
    }
    let days_remaining = u64::from(days_remaining_in_month(year, month, day));
    let base = remaining / days_remaining;
    if remaining.is_multiple_of(days_remaining) {
        base
    } else {
        base + 1
    }
}

/// The month key for a date: `YYYY-MM`.
fn month_key(year: u32, month: u32) -> String {
    format!("{year:04}-{month:02}")
}

/// True when `month` is a `YYYY-MM` key with a month of 01-12.
/// A ledger month that fails this is corrupt, never a past month:
/// it fails closed instead of triggering a spend-resetting
/// rollover. A shape check, not a date parse: `time` has no
/// year-month parser, so there is no library to delegate to.
fn valid_month(month: &str) -> bool {
    let bytes = month.as_bytes();
    bytes.len() == 7
        && bytes[4] == b'-'
        && bytes[..4].iter().all(|b| b.is_ascii_digit())
        && bytes[5..].iter().all(|b| b.is_ascii_digit())
        && (1..=12).contains(&month[5..].parse::<u32>().unwrap_or(0))
}

/// The day key for a civil date: `YYYY-MM-DD`. Named for its
/// inputs: the epoch-based `queue::day_key` is the day key for a
/// timestamp, and the two must never be confused.
pub(crate) fn day_key_from_civil(year: u32, month: u32, day: u32) -> String {
    format!("{year:04}-{month:02}-{day:02}")
}

/// The money control as the status view reads it: the current
/// month's spend against the month caps, today's spend against the
/// day's allowances, and the live reservations the observer holds.
/// One snapshot, computed through the same methods the live paths
/// use, so the view and the gate can never disagree about "spent".
/// All money in micro-dollars; caps and allowances are `None`
/// when unlimited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetSnapshot {
    /// The current month (`YYYY-MM`).
    pub month: String,
    /// Spend in the current month: (raw tokens, micro-dollars).
    /// A stale ledger month reads as zero: no live path records
    /// spend without rolling over first, so a stale ledger can
    /// hold no current-month spend.
    pub spent_month: (u64, u64),
    /// The month caps: (raw tokens, micro-dollars).
    pub month_caps: (Option<u64>, Option<u64>),
    /// Spend today: (raw tokens, micro-dollars).
    pub spent_today: (u64, u64),
    /// Today's allowances: (raw tokens, micro-dollars).
    pub daily_allowances: (Option<u64>, Option<u64>),
    /// Live reservations held by this observer: (raw tokens,
    /// micro-dollars). A status process loads a fresh observer,
    /// so this reads none unless the observer granted some — the
    /// value is what the observer holds, never invented.
    pub reserved: (u64, u64),
    /// Pacing inputs for the web-UI budget panel and the status
    /// view: the month budget remaining after this month's spend
    /// (today included), per cap — `None` when the corresponding
    /// cap is unset — and the days remaining in the month, today
    /// included. The allowance math (remaining over days
    /// remaining, remainder to today) reads from these, never
    /// recomputed in the UI layer; the computed allowances are
    /// already in `daily_allowances`.
    pub pacing: (Option<u64>, Option<u64>, u32),
    /// The metered-use breakdown: attribution rows for
    /// today and for the current month, merged on
    /// (package, step, model, backend). Metered use, not ledger
    /// spend — see `TokenAttribution`.
    pub attribution_today: Vec<TokenAttribution>,
    pub attribution_month: Vec<TokenAttribution>,
}

/// The central observer: the budget settings, the persisted ledger,
/// and the in-memory reservations.
#[derive(Debug)]
pub struct Observer {
    settings: ObserverSettings,
    ledger_path: PathBuf,
    ledger: BudgetLedger,
    /// The ledger file's mtime and content hash as loaded: the
    /// guarded save compares the live file against these stamps,
    /// so a second writer's spend is never overwritten. Both name
    /// the bytes just adopted, and both refresh on a successful
    /// guarded save — the same stamps the queue keeps.
    loaded_mtime: Option<std::time::SystemTime>,
    loaded_hash: Option<u64>,
    reservations: Vec<Reservation>,
    // Reservation IDs restart at one; only this observer can release a replayed hold.
    dispatch_holds: HashMap<String, u64>,
    next_reservation: u64,
    /// Set when a ledger save fails: the observer can no longer
    /// prove the spend it records, so later checks fail closed.
    degraded: Option<BudgetError>,
    /// Dry writer ownership: held for the observer's lifetime by
    /// `initialize_for_writer` in dry-run, taken before the shadow
    /// reseed so a second dry writer fails instead of clobbering
    /// a running daemon's shadow spend. Live writers rely on the
    /// guarded CAS save and hold no lock.
    writer_lock: Option<std::fs::File>,
}

/// The budget error for a ledger whose presence refuses an
/// absence decision (see `crate::atomic::verified_state_file_presence`).
fn budget_ledger_refusal(path: &Path, refusal: crate::atomic::FilePresenceRefusal) -> BudgetError {
    use crate::atomic::FilePresenceRefusal;
    match refusal {
        FilePresenceRefusal::NotRegular => BudgetError(format!(
            "budget ledger {} is not a regular file (refusing to run unbounded)",
            path.display()
        )),
        FilePresenceRefusal::Unresolvable => BudgetError(format!(
            "budget ledger {} does not resolve to a regular file (refusing to run unbounded)",
            path.display()
        )),
        FilePresenceRefusal::Unverifiable(e) => BudgetError(format!(
            "cannot inspect budget ledger {}: {e}",
            path.display()
        )),
    }
}

impl ObserverSettings {
    /// The token estimate for one action unit: the configured
    /// input/output tokens, or zero when no estimate is
    /// configured. The estimate math lives on the settings, so
    /// a reader with only the config (the status evidence
    /// record pricing a batch reservation) computes the same
    /// amounts the observer reserves and commits, without
    /// opening the ledger.
    pub fn action_unit_estimate(&self) -> TokenUsage {
        TokenUsage {
            input: self.action_unit_estimate_input_tokens,
            output: self.action_unit_estimate_output_tokens,
        }
    }

    /// The per-additional-member increment of the scaled
    /// batch estimate.
    fn batch_member_increment(&self) -> TokenUsage {
        let base = self.action_unit_estimate();
        TokenUsage {
            input: if self.batch_per_package_estimate_input_tokens > 0 {
                self.batch_per_package_estimate_input_tokens
            } else {
                base.input
            },
            output: if self.batch_per_package_estimate_output_tokens > 0 {
                self.batch_per_package_estimate_output_tokens
            } else {
                base.output
            },
        }
    }

    /// The scaled estimate portion for `count` members when
    /// `already_charged` members of the same batch already
    /// committed theirs: the base covers the batch's first
    /// charged member, the increment each other. Portions
    /// across cycles sum to the whole scaled estimate
    /// exactly once.
    pub fn batch_estimate_portion(&self, already_charged: usize, count: usize) -> TokenUsage {
        if count == 0 {
            return TokenUsage::default();
        }
        let base = self.action_unit_estimate();
        let increment = self.batch_member_increment();
        if already_charged == 0 {
            let additional = count.saturating_sub(1) as u64;
            TokenUsage {
                input: base
                    .input
                    .saturating_add(increment.input.saturating_mul(additional)),
                output: base
                    .output
                    .saturating_add(increment.output.saturating_mul(additional)),
            }
        } else {
            let n = count as u64;
            TokenUsage {
                input: increment.input.saturating_mul(n),
                output: increment.output.saturating_mul(n),
            }
        }
    }

    /// The scaled estimate for one batched coordinated
    /// release of `members` packages.
    pub fn batch_action_unit_estimate(&self, members: usize) -> TokenUsage {
        self.batch_estimate_portion(0, members)
    }
}

impl Observer {
    /// The ledger path: the configured `budget_file`, or
    /// `budget.json` beside the queue file.
    pub fn ledger_path(settings: &ObserverSettings, queue_path: &str) -> PathBuf {
        if !settings.budget_file.is_empty() {
            return PathBuf::from(&settings.budget_file);
        }
        let queue = Path::new(queue_path);
        match queue.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(BUDGET_LEDGER_FILE),
            _ => PathBuf::from(BUDGET_LEDGER_FILE),
        }
    }

    /// Ledger path for the resolved mode: dry-run uses the shadow
    /// sibling of the configured/default live ledger.
    pub fn ledger_path_for_mode(
        settings: &ObserverSettings,
        queue_path: &str,
        dry: bool,
    ) -> PathBuf {
        let live = Self::ledger_path(settings, queue_path);
        if dry {
            crate::dry_run::shadow_path(&live)
        } else {
            live
        }
    }

    /// Whether this observer persists to the dry-run shadow.
    pub fn is_shadow(&self) -> bool {
        crate::dry_run::is_shadow_path(&self.ledger_path)
    }

    fn validate_live_ledger(
        settings: &ObserverSettings,
        queue_path: &str,
    ) -> Result<PathBuf, BudgetError> {
        let live = Self::ledger_path(settings, queue_path);
        crate::dry_run::validate_live_path(&live, "budget ledger").map_err(BudgetError)?;
        Ok(live)
    }

    fn read_for_mode(
        settings: &ObserverSettings,
        queue_path: &str,
        dry: bool,
    ) -> Result<(Self, bool), BudgetError> {
        let live = Self::validate_live_ledger(settings, queue_path)?;
        if dry {
            crate::dry_run::seed_shadow(&live, false).map_err(BudgetError)?;
        }
        let path = Self::ledger_path_for_mode(settings, queue_path, dry);
        Self::read_at(settings, &path)
    }

    /// Read-only namespace read (status): dry reads the shadow
    /// ledger, or the live ledger in memory as the preview seed
    /// when no shadow exists yet. Writes nothing.
    fn read_for_mode_readonly(
        settings: &ObserverSettings,
        queue_path: &str,
        dry: bool,
    ) -> Result<(Self, bool), BudgetError> {
        let live = Self::validate_live_ledger(settings, queue_path)?;
        if dry {
            let shadow = crate::dry_run::shadow_path(&live);
            // Only verified absence of the shadow previews the
            // live seed: a shadow symlink refuses — dangling
            // or aliasing the live ledger, it is not the
            // preview — instead of previewing live spend as
            // shadow, and a dangling live ledger refuses
            // instead of reading as no seed.
            match crate::atomic::verified_state_file_presence(&shadow) {
                Ok(crate::atomic::FilePresence::Regular) => {
                    return Self::read_at(settings, &shadow);
                }
                Ok(crate::atomic::FilePresence::VerifiedAbsent) => {}
                Err(refusal) => return Err(budget_ledger_refusal(&shadow, refusal)),
            }
            match crate::atomic::verified_state_file_presence(&live) {
                Ok(crate::atomic::FilePresence::Regular) => {
                    return Self::read_at_as(settings, &shadow, &live);
                }
                Ok(crate::atomic::FilePresence::VerifiedAbsent) => {}
                Err(refusal) => return Err(budget_ledger_refusal(&live, refusal)),
            }
            return Self::read_at(settings, &shadow);
        }
        Self::read_at(settings, &live)
    }

    /// Read the ledger at the resolved path and roll it over in
    /// memory when its month is stale: the shared read path for
    /// `load` and `load_readonly`. Returns the observer and
    /// whether a rollover happened. A missing or unreadable ledger
    /// fails closed — it is never silently treated as zero spend.
    /// A ledger from a past month rolls over visibly: its days are
    /// dropped, the month is set to the current one, the rollover
    /// is noted on stderr, and the per-client carried remainders
    /// survive it: they are ledger state, not a day's spend, so
    /// less than a micro-dollar never vanishes at a boundary.
    /// Read the ledger at `path` and roll it over in memory
    /// when its month is stale. The stamps are recorded only once
    /// the parse succeeded, so they name the bytes just adopted —
    /// the guarded save compares the live file against them.
    fn read_at(settings: &ObserverSettings, path: &Path) -> Result<(Self, bool), BudgetError> {
        Self::read_at_as(settings, path, path)
    }

    /// Read the ledger bytes at `source` as the ledger at `path`:
    /// the status preview fallback. Errors name the source read.
    fn read_at_as(
        settings: &ObserverSettings,
        path: &Path,
        source: &Path,
    ) -> Result<(Self, bool), BudgetError> {
        // A non-regular or dangling ledger (a FIFO would block
        // the read) fails closed, like an unreadable one.
        match crate::atomic::verified_state_file_presence(source) {
            Ok(crate::atomic::FilePresence::Regular) => {}
            Ok(crate::atomic::FilePresence::VerifiedAbsent) => {
                return Err(BudgetError(format!(
                    "cannot read budget ledger {}: {} (refusing to run unbounded)",
                    source.display(),
                    std::io::Error::from(std::io::ErrorKind::NotFound)
                )));
            }
            Err(crate::atomic::FilePresenceRefusal::Unverifiable(e)) => {
                return Err(BudgetError(format!(
                    "cannot read budget ledger {}: {e} (refusing to run unbounded)",
                    source.display()
                )));
            }
            Err(refusal) => return Err(budget_ledger_refusal(source, refusal)),
        }
        let text = fs::read_to_string(source).map_err(|e| {
            BudgetError(format!(
                "cannot read budget ledger {}: {e} (refusing to run unbounded)",
                source.display()
            ))
        })?;
        let ledger: BudgetLedger = serde_json::from_str(&text).map_err(|e| {
            BudgetError(format!(
                "invalid budget ledger {}: {e} (refusing to run unbounded)",
                source.display()
            ))
        })?;
        if ledger.version != BUDGET_LEDGER_VERSION {
            return Err(BudgetError(format!(
                "unsupported budget ledger version {} in {} (expected {BUDGET_LEDGER_VERSION})",
                ledger.version,
                source.display()
            )));
        }
        let loaded_mtime = std::fs::metadata(source).and_then(|m| m.modified()).ok();
        let loaded_hash = Some(crate::atomic::hash_bytes(text.as_bytes()));
        let mut observer = Observer {
            settings: settings.clone(),
            ledger_path: path.to_path_buf(),
            ledger,
            reservations: Vec::new(),
            dispatch_holds: HashMap::new(),
            next_reservation: 1,
            degraded: None,
            loaded_mtime,
            loaded_hash,
            writer_lock: None,
        };
        let rolled_over = observer.maybe_rollover()?;
        Ok((observer, rolled_over))
    }

    /// Reload the ledger from disk, keeping the settings,
    /// reservations, and degraded flag: the retry seam for the
    /// guarded save. A reloaded ledger may itself roll over in
    /// memory; the retry's save persists it. A reload failure
    /// degrades the observer, like a failed save — the spend it
    /// records can no longer be proven.
    fn reload_ledger(&mut self) -> Result<(), BudgetError> {
        let (reloaded, _) =
            Self::read_at(&self.settings, &self.ledger_path).inspect_err(|error| {
                self.degraded = Some(error.clone());
            })?;
        self.ledger = reloaded.ledger;
        self.loaded_mtime = reloaded.loaded_mtime;
        self.loaded_hash = reloaded.loaded_hash;
        Ok(())
    }

    /// Load the ledger at the resolved path. A missing or unreadable
    /// ledger fails closed — it is never silently treated as zero
    /// spend. A ledger from a past month rolls over visibly: its
    /// days are dropped, the month is set to the current one, the
    /// rollover is noted on stderr, and the rolled-over ledger is
    /// persisted at once (through the dry-run guard) — a crash
    /// before the next save must not resurrect the stale month.
    /// The per-client carried remainders survive the rollover:
    /// they are ledger state, not a day's spend, so less than a
    /// micro-dollar never vanishes at a boundary.
    pub fn load(
        settings: &ObserverSettings,
        queue_path: &str,
        dry_run: &DryRun,
    ) -> Result<Self, BudgetError> {
        for _attempt in 1..=2 {
            let (mut observer, rolled_over) =
                Self::read_for_mode(settings, queue_path, dry_run.enabled())?;
            if !rolled_over {
                return Ok(observer);
            }
            match observer.save_if_unmodified(dry_run)? {
                GuardedSave::Written => return Ok(observer),
                // Another writer moved the ledger under the
                // rollover; re-read — its save already rolled
                // the month over (or recorded spend), so the
                // next attempt adopts its month.
                GuardedSave::Changed => continue,
            }
        }
        // Two races in a row: return a fresh read — the disk
        // ledger is current by now, and the next record persists
        // any rollover still only in memory.
        Self::read_for_mode(settings, queue_path, dry_run.enabled()).map(|(observer, _)| observer)
    }

    /// Load the ledger for a read-only view (status): the same read
    /// and in-memory rollover as `load`, but it never writes the
    /// ledger — a read must not persist a rollover. A missing or
    /// unreadable ledger fails closed, like `load`: the caller
    /// renders the failure as a warning instead of inventing zero
    /// spend.
    pub fn load_readonly(
        settings: &ObserverSettings,
        queue_path: &str,
    ) -> Result<Self, BudgetError> {
        Self::load_readonly_for_mode(settings, queue_path, false)
    }

    /// Read-only load for the resolved namespace (status): dry
    /// reads the shadow ledger, or the live seed in memory when
    /// no shadow exists yet. Never writes.
    pub fn load_readonly_for_mode(
        settings: &ObserverSettings,
        queue_path: &str,
        dry: bool,
    ) -> Result<Self, BudgetError> {
        Self::read_for_mode_readonly(settings, queue_path, dry).map(|(observer, _)| observer)
    }

    /// Roll the ledger to the current month when its month is
    /// stale: the days are dropped, the month is set to the
    /// current one, and the rollover is noted on stderr — never
    /// a silent reset. Returns true when a rollover happened.
    /// The per-client carried remainders survive: they are ledger
    /// state, not a day's spend. The in-memory rollover is enough
    /// for the live paths (`check`, `record_spend`, `commit`):
    /// the next save persists it, and a crash before that save
    /// reloads the stale month and rolls over again — the same
    /// outcome, since no new-month spend exists on disk yet. A
    /// corrupt `month` (not `YYYY-MM`) fails closed instead of
    /// resetting the spend.
    fn maybe_rollover(&mut self) -> Result<bool, BudgetError> {
        self.maybe_rollover_at(today_utc())
    }

    /// The rollover for one captured date: the single-date-read
    /// seam — `check` captures today once and threads it through,
    /// so the rollover and the allowance it guards cannot
    /// straddle a midnight boundary.
    fn maybe_rollover_at(&mut self, today: (u32, u32, u32)) -> Result<bool, BudgetError> {
        if !valid_month(&self.ledger.month) {
            return Err(BudgetError(format!(
                "invalid budget ledger month {:?} in {}: expected YYYY-MM (refusing to run unbounded)",
                self.ledger.month,
                self.ledger_path.display()
            )));
        }
        let (year, month, _) = today;
        let current = month_key(year, month);
        if self.ledger.month == current {
            return Ok(false);
        }
        eprintln!(
            "budget ledger: month rolled over from {} to {}; spend starts fresh",
            self.ledger.month, current
        );
        self.ledger.month = current;
        self.ledger.days.clear();
        Ok(true)
    }

    /// Replace the budget settings with a reloaded config's,
    /// keeping the ledger, the reservations, the carried
    /// remainders, and the degraded state: a tightened cap applies
    /// from the next check, a loosened one likewise, and in-flight
    /// reservations keep the estimate they were granted under.
    /// The ledger path stays the one fixed at initialize: a
    /// `budget_file` change needs a restart, since switching
    /// ledger files mid-run would split the month's spend across
    /// two files. The daemon calls this every cycle with the
    /// reloaded config.
    pub fn update_settings(&mut self, settings: ObserverSettings) {
        self.settings = settings;
    }

    /// Drop reservations whose lease has run out as of `now`.
    /// The caller supplies the instant so one decision reads
    /// the clock once: `commit` passes the same `now` it used
    /// for the expiry flag, so a TTL-boundary tick cannot split
    /// the flag from the prune. The live paths prune first, so
    /// a leaked hold stops counting against the caps; `reserved`
    /// also filters expired holds without mutating.
    fn prune_expired_reservations(&mut self, now: u64) {
        self.reservations.retain(|r| !r.is_expired(now));
    }

    /// First-run bootstrap: create an empty ledger for the current
    /// month when none exists. Dry-run seeds/creates only the
    /// shadow ledger; the live ledger is read for seeding, never
    /// written. An existing ledger is loaded, never overwritten: a
    /// corrupt one still fails closed here.
    pub fn initialize(
        settings: &ObserverSettings,
        queue_path: &str,
        dry_run: &DryRun,
    ) -> Result<Self, BudgetError> {
        Self::initialize_inner(settings, queue_path, dry_run, false, None)
    }

    /// Writer-open bootstrap: a dry daemon reseeds the shadow
    /// ledger from current live spend, like the queue, under the
    /// shadow writer lock taken first: a second dry writer fails
    /// before touching the running daemon's shadow spend.
    pub fn initialize_for_writer(
        settings: &ObserverSettings,
        queue_path: &str,
        dry_run: &DryRun,
    ) -> Result<Self, BudgetError> {
        let live = Self::validate_live_ledger(settings, queue_path)?;
        let writer_lock = if dry_run.enabled() {
            Some(Self::acquire_shadow_writer_lock(
                &crate::dry_run::shadow_path(&live),
            )?)
        } else {
            None
        };
        Self::initialize_inner(settings, queue_path, dry_run, true, writer_lock)
    }

    fn acquire_shadow_writer_lock(shadow: &Path) -> Result<std::fs::File, BudgetError> {
        crate::atomic::writer_lock(
            shadow,
            ".lock",
            SHADOW_LOCK_RETRY_ATTEMPTS,
            SHADOW_LOCK_RETRY_DELAY,
            false,
            &mut || {},
            &mut std::thread::sleep,
        )
        .map_err(|e| match e {
            crate::atomic::WriterLockError::Open { lock_path, source } => BudgetError(format!(
                "cannot open dry-run shadow budget ledger lock {}: {source}",
                lock_path.display()
            )),
            crate::atomic::WriterLockError::Lock { source, .. } => BudgetError(format!(
                "cannot lock dry-run shadow budget ledger {} (another dry writer holds it?): {source}",
                shadow.display()
            )),
        })
    }

    fn initialize_inner(
        settings: &ObserverSettings,
        queue_path: &str,
        dry_run: &DryRun,
        reseed: bool,
        writer_lock: Option<std::fs::File>,
    ) -> Result<Self, BudgetError> {
        let live = Self::validate_live_ledger(settings, queue_path)?;
        if dry_run.enabled() {
            crate::dry_run::seed_shadow(&live, reseed).map_err(BudgetError)?;
        }
        let path = Self::ledger_path_for_mode(settings, queue_path, dry_run.enabled());
        // Only verified absence creates a fresh ledger: a
        // dangling symlink or an unverifiable path must not be
        // replaced by a fresh zero-spend one.
        let path_exists = match crate::atomic::verified_state_file_presence(&path) {
            Ok(crate::atomic::FilePresence::Regular) => true,
            Ok(crate::atomic::FilePresence::VerifiedAbsent) => false,
            Err(refusal) => return Err(budget_ledger_refusal(&path, refusal)),
        };
        if !path_exists {
            let (year, month, _) = today_utc();
            let mut observer = Observer {
                settings: settings.clone(),
                ledger_path: path,
                ledger: BudgetLedger::new(&month_key(year, month)),
                reservations: Vec::new(),
                dispatch_holds: HashMap::new(),
                next_reservation: 1,
                degraded: None,
                loaded_mtime: None,
                loaded_hash: None,
                writer_lock: None,
            };
            match observer.save_if_unmodified(dry_run)? {
                GuardedSave::Written => {
                    observer.writer_lock = writer_lock;
                    return Ok(observer);
                }
                // The ledger appeared between the existence check
                // and the save: load the writer's ledger instead
                // of overwriting it.
                GuardedSave::Changed => {}
            }
        }
        let mut observer = Self::load(settings, queue_path, dry_run)?;
        observer.writer_lock = writer_lock;
        Ok(observer)
    }

    /// The ledger path this observer reads and writes.
    pub fn path(&self) -> &Path {
        &self.ledger_path
    }

    /// The month the ledger covers (`YYYY-MM`). The live paths
    /// (`check`, `record_spend`, `commit`) roll over first, so
    /// this is current after any of them.
    pub fn month(&self) -> &str {
        &self.ledger.month
    }

    /// True when both caps are unlimited.
    pub fn is_unlimited(&self) -> bool {
        self.settings.token_cap.is_none() && self.settings.money_cap_micros.is_none()
    }

    /// A live run that acts on submissions carries a finite budget:
    /// refuse to act when live and both caps are unlimited.
    /// Unlimited stays valid for report-only and dry-run (`live`
    /// false). The daemon loop calls this at startup, before any
    /// queue mutates.
    pub fn require_finite_for_live(&self, live: bool) -> Result<(), BudgetError> {
        if live && self.is_unlimited() {
            return Err(BudgetError(
                "live run with an unlimited token budget: configure a finite \
                 observer budget (token_cap and/or money_cap_micros) before acting \
                 on submissions; unlimited is valid only for report-only and dry-run"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// The daily token allowance: the month's raw-token cap minus
    /// spend before today, over the days remaining in the month
    /// (see `daily_allowance`), or `None` when uncapped. Today's
    /// spend does not shrink today's allowance, so the full
    /// allowance is spendable today; the allowance is recomputed
    /// from what remains, so unspent allowance banks into later
    /// days.
    pub fn daily_allowance_tokens(&self) -> Option<u64> {
        self.daily_allowance_tokens_at(today_utc())
    }

    /// The daily token allowance for one captured date: the
    /// single-date-read seam — the caller captures today once,
    /// so the allowance and the spend it divides cannot straddle
    /// a midnight boundary.
    fn daily_allowance_tokens_at(&self, today: (u32, u32, u32)) -> Option<u64> {
        let cap = self.settings.token_cap?;
        let (year, month, day) = today;
        let (spent, _) = self.spent_in_current_month_at(today);
        let (spent_today, _) = self.spent_today_at(today);
        Some(daily_allowance(
            cap,
            spent.saturating_sub(spent_today),
            year,
            month,
            day,
        ))
    }

    /// The daily monetary allowance in micro-dollars, or `None`
    /// when uncapped. The remainder rule is the same as for tokens:
    /// today's spend is excluded, so the full allowance is
    /// spendable today.
    pub fn daily_allowance_micros(&self) -> Option<u64> {
        self.daily_allowance_micros_at(today_utc())
    }

    /// The daily monetary allowance for one captured date: the
    /// single-date-read seam, as for `daily_allowance_tokens_at`.
    fn daily_allowance_micros_at(&self, today: (u32, u32, u32)) -> Option<u64> {
        let cap = self.settings.money_cap_micros?;
        let (year, month, day) = today;
        let (_, spent) = self.spent_in_current_month_at(today);
        let (_, spent_today) = self.spent_today_at(today);
        Some(daily_allowance(
            cap,
            spent.saturating_sub(spent_today),
            year,
            month,
            day,
        ))
    }

    /// Spend today: (raw tokens, micro-dollars), across clients.
    pub fn spent_today(&self) -> (u64, u64) {
        self.spent_today_at(today_utc())
    }

    /// Spend on one captured date: the single-date-read seam —
    /// the caller captures today once, so the day key and the
    /// allowance it is compared against cannot straddle a
    /// midnight boundary.
    fn spent_today_at(&self, today: (u32, u32, u32)) -> (u64, u64) {
        let (year, month, day) = today;
        self.ledger.spent_on(&day_key_from_civil(year, month, day))
    }

    /// Raw tokens left in today's allowance: the daily allowance
    /// minus spend today and live reservations. None when uncapped.
    /// The handoff record carries this remainder, so the dispatcher
    /// can refuse a re-spawn that cannot fit it.
    pub fn remaining_daily_tokens(&self) -> Option<u64> {
        self.remaining_daily_tokens_at(today_utc())
    }

    /// The tokens left in today's allowance for one captured
    /// date: the single-date-read seam, as for
    /// `daily_allowance_tokens_at`.
    fn remaining_daily_tokens_at(&self, today: (u32, u32, u32)) -> Option<u64> {
        let allowance = self.daily_allowance_tokens_at(today)?;
        let (spent, _) = self.spent_today_at(today);
        let (reserved, _) = self.reserved();
        Some(allowance.saturating_sub(spent.saturating_add(reserved)))
    }

    /// Micro-dollars left in today's allowance: the daily allowance
    /// minus spend today and live reservations. None when uncapped.
    /// The handoff record carries this remainder beside the tokens
    /// one, so the dispatcher can refuse a re-spawn that cannot fit
    /// it — the money allowance binds first when the model is
    /// expensive.
    pub fn remaining_daily_micros(&self) -> Option<u64> {
        self.remaining_daily_micros_at(today_utc())
    }

    /// The micro-dollars left in today's allowance for one captured
    /// date: the single-date-read seam, as for
    /// `daily_allowance_micros_at`.
    fn remaining_daily_micros_at(&self, today: (u32, u32, u32)) -> Option<u64> {
        let allowance = self.daily_allowance_micros_at(today)?;
        let (_, spent) = self.spent_today_at(today);
        let (_, reserved) = self.reserved();
        Some(allowance.saturating_sub(spent.saturating_add(reserved)))
    }

    /// Spend in the ledger's month: (raw tokens, micro-dollars),
    /// regardless of whether the ledger month is current. Private:
    /// production callers read the guarded
    /// `spent_in_current_month`, so a stale ledger month never
    /// reports last month's spend as this month's — only the
    /// date-gated read in `spent_in_current_month_at` calls this.
    fn spent_this_month(&self) -> (u64, u64) {
        self.ledger.spent_in_month()
    }

    /// Spend in the current month: (raw tokens, micro-dollars).
    /// The public month-spend read — the guarded one: a stale
    /// ledger month reads zero, never last month's spend (see
    /// `spent_in_current_month_at`).
    pub fn spent_in_current_month(&self) -> (u64, u64) {
        self.spent_in_current_month_at(today_utc())
    }

    /// The status snapshot: the money control for the current
    /// month (see `BudgetSnapshot`).
    pub fn snapshot(&self) -> BudgetSnapshot {
        self.snapshot_at(now_unix())
    }

    /// The degradation, if the ledger could not be saved: a
    /// degraded observer refuses every check, so the budget panel
    /// warns instead of showing spend that can no longer be
    /// recorded.
    pub fn degraded(&self) -> Option<&BudgetError> {
        self.degraded.as_ref()
    }

    /// Use the same instant for calendar boundaries and reservation expiry.
    pub(crate) fn snapshot_at(&self, now: u64) -> BudgetSnapshot {
        let today = civil_from_days(crate::queue::day_of_epoch(now) as i64);
        let spent_month = self.spent_in_current_month_at(today);
        BudgetSnapshot {
            month: month_key(today.0, today.1),
            spent_month,
            month_caps: (self.settings.token_cap, self.settings.money_cap_micros),
            spent_today: self.spent_today_at(today),
            daily_allowances: (
                self.daily_allowance_tokens_at(today),
                self.daily_allowance_micros_at(today),
            ),
            reserved: self.reserved_at(now),
            pacing: (
                self.settings
                    .token_cap
                    .map(|cap| cap.saturating_sub(spent_month.0)),
                self.settings
                    .money_cap_micros
                    .map(|cap| cap.saturating_sub(spent_month.1)),
                days_remaining_in_month(today.0, today.1, today.2),
            ),
            attribution_today: self.attribution_today_at(today),
            attribution_month: self.attribution_month_at(today),
        }
    }

    /// Today's attribution rows, merged on the key: the day's
    /// rows as recorded.
    fn attribution_today_at(&self, today: (u32, u32, u32)) -> Vec<TokenAttribution> {
        let (year, month, day) = today;
        let Some(spend) = self.ledger.days.get(&day_key_from_civil(year, month, day)) else {
            return Vec::new();
        };
        merge_attribution_rows(&spend.attribution)
    }

    /// The current month's attribution rows, merged across days:
    /// a stale ledger month reads as empty, like the month
    /// spend — no live path records without rolling over first.
    fn attribution_month_at(&self, today: (u32, u32, u32)) -> Vec<TokenAttribution> {
        let (year, month, _) = today;
        if self.ledger.month != month_key(year, month) {
            return Vec::new();
        }
        let prefix = month_key(year, month);
        merge_attribution_rows(
            self.ledger
                .days
                .iter()
                .filter(|(day, _)| day.starts_with(&prefix))
                .flat_map(|(_, spend)| &spend.attribution),
        )
    }

    /// Spend in the current month: (raw tokens, micro-dollars).
    /// When the ledger month is stale — a UTC month boundary
    /// crossed with no live path run since — this month's spend
    /// is zero: no live path records spend without rolling over
    /// first, so a stale ledger can hold no current-month spend.
    /// The allowance methods read through here so a stale month
    /// never understates the allowance.
    /// Spend in the current month for one captured date: the
    /// single-date-read seam — the caller captures today once,
    /// so the month check and the spend it gates cannot straddle
    /// a midnight boundary.
    fn spent_in_current_month_at(&self, today: (u32, u32, u32)) -> (u64, u64) {
        let (year, month, _) = today;
        if self.ledger.month == month_key(year, month) {
            self.spent_this_month()
        } else {
            (0, 0)
        }
    }

    /// Reserved but not yet spent: (raw tokens, micro-dollars).
    /// Expired holds are not counted: a leaked reservation stops
    /// shrinking the allowance at the end of its lease.
    pub fn reserved(&self) -> (u64, u64) {
        self.reserved_at(now_unix())
    }

    fn reserved_at(&self, now: u64) -> (u64, u64) {
        self.reservations
            .iter()
            .filter(|r| !r.is_expired(now))
            .fold((0, 0), |(tokens, micros), r| {
                (
                    tokens.saturating_add(r.estimate.total()),
                    micros.saturating_add(r.estimate_micros),
                )
            })
    }

    /// The price for `model`, or `None` when the model is not
    /// priced in the config. Unpriced spend cannot be accounted,
    /// so it fails closed wherever a cost is needed.
    fn price_for(&self, model: &str) -> Option<ModelPrice> {
        self.settings.model_prices.get(model).copied()
    }

    pub(crate) fn collection_pricing(&self, model: &str) -> CollectionPricing {
        CollectionPricing {
            model: model.to_owned(),
            estimate: self.action_unit_estimate(),
            price: self.price_for(model),
        }
    }

    pub(crate) fn ensure_live_ledger(&mut self, dry: &DryRun) -> Result<(), BudgetError> {
        if !dry.live() {
            return Ok(());
        }
        if self.is_shadow() {
            // Shadow spend is discarded, never adopted: rebind to
            // the live ledger (its real spend, or a fresh ledger
            // when none exists yet) before any live gate.
            let live_path = crate::dry_run::live_path(&self.ledger_path).ok_or_else(|| {
                BudgetError(format!(
                    "cannot rebind shadow budget ledger {} to a live path",
                    self.ledger_path.display()
                ))
            })?;
            // Only verified absence rebinds to a fresh ledger:
            // a dangling live symlink refuses before any shadow
            // state is dropped.
            let live_exists = match crate::atomic::verified_state_file_presence(&live_path) {
                Ok(crate::atomic::FilePresence::Regular) => true,
                Ok(crate::atomic::FilePresence::VerifiedAbsent) => false,
                Err(refusal) => return Err(budget_ledger_refusal(&live_path, refusal)),
            };
            self.reservations.clear();
            self.dispatch_holds.clear();
            if live_exists {
                let (live, _) = Self::read_at(&self.settings, &live_path)?;
                self.ledger = live.ledger;
                self.loaded_mtime = live.loaded_mtime;
                self.loaded_hash = live.loaded_hash;
            } else {
                let (year, month, _) = today_utc();
                self.ledger = BudgetLedger::new(&month_key(year, month));
                self.loaded_mtime = None;
                self.loaded_hash = None;
            }
            self.ledger_path = live_path;
            // The rebind succeeded: this observer no longer
            // owns the shadow preview, so the shadow writer
            // lock goes back — holding it would exclude the
            // next preview writer until this observer drops.
            self.writer_lock = None;
        }
        if self.loaded_hash.is_none() && self.loaded_mtime.is_none() {
            let (year, month, _) = today_utc();
            self.ledger = BudgetLedger::new(&month_key(year, month));
            if matches!(self.save_if_unmodified(dry)?, GuardedSave::Changed) {
                self.reload_ledger()?;
            }
        }
        // A legacy ledger mints its identity durably before any
        // new fingerprint is issued from it.
        for _ in 0..OBSERVER_SAVE_ATTEMPTS {
            if !self.ledger.identity.is_empty() {
                return Ok(());
            }
            self.ledger.identity = crate::handover::new_run_id_with_prefix("ledger");
            match self.save_if_unmodified(dry)? {
                GuardedSave::Written => return Ok(()),
                GuardedSave::Changed => self.reload_ledger()?,
            }
            std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
        }
        Err(BudgetError(
            "budget ledger changed during identity migration".into(),
        ))
    }

    fn legacy_ledger_fingerprint(&self) -> Result<String, String> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let path = self
            .path()
            .canonicalize()
            .map_err(|e| format!("cannot identify budget ledger: {e}"))?;
        Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(path.as_os_str().as_encoded_bytes())))
    }

    pub(crate) fn ledger_fingerprint(&self) -> Result<String, String> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        if self.ledger.identity.is_empty() {
            return self.legacy_ledger_fingerprint();
        }
        let path = self
            .path()
            .canonicalize()
            .map_err(|e| format!("cannot identify budget ledger: {e}"))?;
        let mut hasher = Sha256::new();
        hasher.update(path.as_os_str().as_encoded_bytes());
        hasher.update([0]);
        hasher.update(self.ledger.identity.as_bytes());
        Ok(URL_SAFE_NO_PAD.encode(hasher.finalize()))
    }

    /// Whether a bound fingerprint names this ledger. A charge
    /// issued before the in-ledger identity landed binds only
    /// the canonical path; that legacy binding still matches so
    /// in-flight work settles across the upgrade. Every charge
    /// issued after the identity migration binds the identity,
    /// so replacing the file at the same path refuses.
    pub(crate) fn ledger_matches(&self, bound: &str) -> Result<bool, String> {
        Ok(bound == self.ledger_fingerprint()? || bound == self.legacy_ledger_fingerprint()?)
    }

    pub(crate) fn dispatch_charge(
        &self,
        reservation: &Reservation,
    ) -> Result<DispatchCharge, String> {
        self.dispatch_charge_estimate(reservation, reservation.estimate)
    }

    /// A dispatch charge carrying an explicit estimate
    /// portion of the reservation (the batch member-spawn
    /// leg commits only the ran members' portion, not the
    /// whole remaining scaled estimate).
    pub(crate) fn dispatch_charge_estimate(
        &self,
        reservation: &Reservation,
        estimate: TokenUsage,
    ) -> Result<DispatchCharge, String> {
        Ok(DispatchCharge {
            ledger: self.ledger_fingerprint()?,
            pricing: CollectionPricing {
                model: reservation.model.clone(),
                estimate,
                price: self.price_for(&reservation.model),
            },
        })
    }

    pub(crate) fn hold_dispatch(&mut self, pending: &PendingDispatch, id: u64) {
        self.dispatch_holds
            .retain(|_, held| self.reservations.iter().any(|r| r.id == *held));
        self.dispatch_holds.insert(pending.key.clone(), id);
    }

    pub(crate) fn commit_dispatch(
        &mut self,
        pending: &PendingDispatch,
        dry: &DryRun,
    ) -> Result<(), BudgetError> {
        self.record_dispatch(pending, dry)?;
        if let Some(id) = self.dispatch_holds.remove(&pending.key) {
            self.release(id);
        }
        Ok(())
    }

    fn record_dispatch(
        &mut self,
        pending: &PendingDispatch,
        dry: &DryRun,
    ) -> Result<(), BudgetError> {
        if !self
            .ledger_matches(&pending.charge.ledger)
            .map_err(BudgetError)?
        {
            return Err(BudgetError(
                "dispatch requires the original budget ledger".into(),
            ));
        }
        if pending.acknowledged {
            return Ok(());
        }
        if let Some(error) = &self.degraded {
            return Err(error.clone());
        }
        let pricing = &pending.charge.pricing;
        for _ in 0..OBSERVER_SAVE_ATTEMPTS {
            self.reload_ledger()?;
            if self.ledger.pending_charges.contains(&pending.key) {
                return Ok(());
            }
            if self.ledger.pending_charges.len() >= MAX_PENDING_CHARGES {
                return Err(BudgetError("too many unacknowledged charges".into()));
            }
            let before = self.ledger.clone();
            let result = (|| {
                let cost = self.try_record_spend_inner_at(
                    BudgetClient::Obs,
                    pricing,
                    pricing.estimate.into(),
                    today_utc(),
                )?;
                Self::require_cost(&pricing.model, cost)?;
                self.ledger.pending_charges.insert(pending.key.clone());
                self.save_if_unmodified(dry)
            })();
            match result {
                Ok(GuardedSave::Written) => return Ok(()),
                Ok(GuardedSave::Changed) => self.ledger = before,
                Err(error) => {
                    self.ledger = before;
                    return Err(error);
                }
            }
            std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
        }
        Err(BudgetError("budget ledger changed during dispatch".into()))
    }

    pub(crate) fn checked_collection_pricing(
        &self,
        split: TokenSplit,
        dispatch: Option<&DispatchCharge>,
    ) -> Result<(String, CollectionPricing), BudgetError> {
        let ledger = self.ledger_fingerprint().map_err(BudgetError)?;
        let mut pricing = if let Some(charge) = dispatch {
            if !self.ledger_matches(&charge.ledger).map_err(BudgetError)? {
                return Err(BudgetError(
                    "collection requires the original budget ledger".into(),
                ));
            }
            charge.pricing.clone()
        } else {
            // Legacy spawns predate reservation snapshots.
            self.collection_pricing(self.action_unit_model())
        };
        if pricing.model.is_empty() {
            pricing.model = self.action_unit_model().to_owned();
            pricing.price = None;
        }
        if pricing.price.is_none() {
            pricing.price = self.price_for(&pricing.model);
        }
        // A zero estimate never exercised the model or its rates at reservation time.
        // Validate rates here; only settlement knows the overshoot and records overflow.
        Self::cost_of_with_carry(&pricing.model, pricing.price, split.priced_usage(), 0)?;
        Ok((ledger, pricing))
    }

    /// The monetary cost of `tokens` at `model`'s price. Zero
    /// tokens cost nothing and need no price (collectors record no
    /// LLM tokens); a nonzero spend for an unpriced model, or an
    /// empty model name, is an error.
    fn cost_of(&self, model: &str, tokens: TokenUsage) -> Result<u64, BudgetError> {
        let cost = Self::cost_of_with_carry(model, self.price_for(model), tokens.into(), 0)?
            .map(|(whole, _)| whole);
        Self::require_cost(model, cost)
    }

    fn require_cost(model: &str, cost: Option<u64>) -> Result<u64, BudgetError> {
        cost.ok_or_else(|| {
            BudgetError(format!(
                "token cost for model {model:?} overflows: refusing to account it"
            ))
        })
    }

    /// The monetary cost of `tokens` at `model`'s price, with a
    /// carried fractional remainder folded in: the whole micros and
    /// the new remainder. Zero-token records cost nothing and leave
    /// the carry untouched. Only numeric overflow returns `Ok(None)`.
    fn cost_of_with_carry(
        model: &str,
        price: Option<ModelPrice>,
        tokens: PricedUsage,
        carry: u64,
    ) -> Result<Option<(u64, u64)>, BudgetError> {
        if tokens.input == 0 && tokens.output == 0 {
            return Ok(Some((0, carry)));
        }
        if model.is_empty() {
            return Err(BudgetError(
                "cannot account token spend without a model name".to_string(),
            ));
        }
        let Some(price) = price else {
            return Err(BudgetError(format!(
                "no price configured for model {model:?}: price every model the daemon uses, or the spend cannot be accounted"
            )));
        };
        Ok(tokens.cost_micros_with_carry(&price, carry))
    }

    /// Budget eligibility for an estimate at `model`'s price:
    /// the refusal decision when the estimate may not start, or
    /// `None` with the estimate's cost when it may. A degraded
    /// observer refuses, the month caps are checked before the
    /// day allowances, and already-over-cap spend refuses even
    /// a zero estimate — the zero price waives the reservation
    /// and the model price, never the eligibility. The one
    /// eligibility rule `check` and the zero-estimate grader
    /// check share, so the two cannot drift.
    fn budget_eligibility(
        &mut self,
        model: &str,
        estimate: TokenUsage,
    ) -> Result<(Option<BudgetDecision>, u64), BudgetError> {
        if let Some(error) = &self.degraded {
            return Err(error.clone());
        }
        // Today, captured once for the whole check: the rollover,
        // the spend read, and both allowances all see the same
        // date, so the gate cannot straddle a midnight boundary.
        let today = today_utc();
        self.maybe_rollover_at(today)?;
        self.prune_expired_reservations(now_unix());
        let estimate_micros = self.cost_of(model, estimate)?;
        let (spent_tokens, spent_micros) = self.spent_in_current_month_at(today);
        let (reserved_tokens, reserved_micros) = self.reserved();
        let (month_tokens, month_micros) = projected_spend(
            (spent_tokens, spent_micros),
            (reserved_tokens, reserved_micros),
            estimate,
            estimate_micros,
        );
        if let Some(cap) = self.settings.token_cap
            && month_tokens > cap
        {
            return Ok((
                Some(BudgetDecision::BudgetExhausted {
                    reason: format!(
                        "month token budget spent: {month_tokens} of {cap} tokens accounted for (overshoot {} tokens)",
                        month_tokens - cap
                    ),
                }),
                estimate_micros,
            ));
        }
        if let Some(cap) = self.settings.money_cap_micros
            && month_micros > cap
        {
            return Ok((
                Some(BudgetDecision::BudgetExhausted {
                    reason: format!(
                        "month money budget spent: {month_micros} of {cap} micro-dollars accounted for (overshoot {} micro-dollars)",
                        month_micros - cap
                    ),
                }),
                estimate_micros,
            ));
        }
        let (today_tokens, today_micros) = self.spent_today_at(today);
        let (day_tokens, day_micros) = projected_spend(
            (today_tokens, today_micros),
            (reserved_tokens, reserved_micros),
            estimate,
            estimate_micros,
        );
        if let Some(allowance) = self.daily_allowance_tokens_at(today)
            && day_tokens > allowance
        {
            return Ok((
                Some(BudgetDecision::Throttled {
                    reason: format!(
                        "day token allowance spent: {day_tokens} of {allowance} tokens accounted for today"
                    ),
                }),
                estimate_micros,
            ));
        }
        if let Some(allowance) = self.daily_allowance_micros_at(today)
            && day_micros > allowance
        {
            return Ok((
                Some(BudgetDecision::Throttled {
                    reason: format!(
                        "day money allowance spent: {day_micros} of {allowance} micro-dollars accounted for today"
                    ),
                }),
                estimate_micros,
            ));
        }
        Ok((None, estimate_micros))
    }

    /// Check whether an action unit estimated at `estimate` tokens
    /// (at `model`'s price, for `client`) may start, and reserve
    /// the budget to finish or roll it back when it may. The
    /// month's cap is checked first (exhaustion finishes the
    /// daemon), then the day's allowance (throttle until tomorrow).
    /// A degraded observer — a ledger that could not be saved —
    /// refuses every check.
    pub fn check(
        &mut self,
        client: BudgetClient,
        model: &str,
        estimate: TokenUsage,
    ) -> Result<BudgetDecision, BudgetError> {
        let (refusal, estimate_micros) = self.budget_eligibility(model, estimate)?;
        if let Some(refusal) = refusal {
            return Ok(refusal);
        }
        let reservation = Reservation {
            id: self.next_reservation,
            client,
            model: model.to_string(),
            estimate,
            estimate_micros,
            created_secs: now_unix(),
        };
        self.next_reservation += 1;
        self.reservations.push(reservation.clone());
        Ok(BudgetDecision::Proceed(reservation))
    }

    /// The token estimate for one action unit, from the settings:
    /// the configured input/output tokens, or zero when the lab
    /// configures no estimate. The observer commits this estimate
    /// as the unit's spend through `commit_estimate` (the executor
    /// reports no real usage yet — the estimate is the recorded
    /// spend until the live executor meters it).
    pub fn action_unit_estimate(&self) -> TokenUsage {
        self.settings.action_unit_estimate()
    }

    /// The model the action-unit estimate was committed at: the
    /// model the overshoot is priced at, never the agent-reported
    /// model from a completion file (see `record_metered_actual`).
    pub fn action_unit_model(&self) -> &str {
        &self.settings.action_unit_model
    }

    /// Check whether one action unit may start, and reserve the
    /// budget to finish or roll it back when it may: the per-unit
    /// entry point over `check`, with the configured model and
    /// estimate, billed to the OBS client (the worker files through
    /// OBS). A zero estimate needs no model price and holds
    /// nothing; a nonzero estimate for an unpriced model fails
    /// closed (the config refuses that combination at load, so
    /// this is the backstop for settings built without it).
    pub fn check_action_unit(&mut self) -> Result<BudgetDecision, BudgetError> {
        let model = self.settings.action_unit_model.clone();
        let estimate = self.action_unit_estimate();
        self.check(BudgetClient::Obs, &model, estimate)
    }

    /// The scaled estimate for one batched coordinated
    /// release of `members` packages: the action-unit estimate
    /// covers the first member, the configured per-package
    /// increment (or the action-unit estimate itself when no
    /// increment is configured) covers each additional member.
    pub fn batch_action_unit_estimate(&self, members: usize) -> TokenUsage {
        self.settings.batch_action_unit_estimate(members)
    }

    /// The scaled estimate portion for `count` members when
    /// `already_charged` members of the same batch already
    /// committed theirs (see
    /// `ObserverSettings::batch_estimate_portion`): reserving
    /// and committing the whole remaining estimate per member
    /// spawn charged a batch quadratically.
    pub fn batch_estimate_portion(&self, already_charged: usize, count: usize) -> TokenUsage {
        self.settings.batch_estimate_portion(already_charged, count)
    }

    /// Reserve the scaled batch estimate whole or not at all:
    /// a batch that does not fit the remaining budget waits
    /// whole — it is never split to fit under the cap.
    pub fn check_batch_action_unit(
        &mut self,
        members: usize,
    ) -> Result<BudgetDecision, BudgetError> {
        self.check_batch_remaining(0, members)
    }

    /// Reserve the uncharged remainder of a batch's scaled
    /// estimate whole or not at all: `already_charged`
    /// members committed in earlier cycles, `remaining` are
    /// still to run. The reservation gates the whole
    /// remainder; the caller commits only the portion for
    /// members that actually ran.
    pub fn check_batch_remaining(
        &mut self,
        already_charged: usize,
        remaining: usize,
    ) -> Result<BudgetDecision, BudgetError> {
        let model = self.settings.action_unit_model.clone();
        let estimate = self.batch_estimate_portion(already_charged, remaining);
        self.check(BudgetClient::Obs, &model, estimate)
    }

    /// Finish a reserved action unit: record the actual spend in
    /// today's ledger, persist it, then release the reservation.
    /// The actual spend is recorded even when it exceeds the
    /// estimate — the tokens are already spent, and the ledger
    /// must say so. The spend is accounted and persisted before
    /// the reservation is dropped, so a failed record or a failed
    /// save leaves the reservation held — its estimate still
    /// counted — instead of losing both the reservation and the
    /// spend; a failed record or save rolls the in-memory ledger —
    /// and the pruned reservations — back, so a failed commit
    /// changes nothing but degrading the observer. A degraded
    /// observer refuses before touching the reservation, like
    /// `check` and `record_spend`.
    ///
    /// A reservation whose lease has run out is committed the
    /// same way, not errored: the unit ran, the tokens are spent,
    /// and the ledger must say so. The spend is recorded against
    /// the reservation's client and model, the lease expiry is
    /// logged with the unit, and the recorded cost is returned.
    /// Only a reservation that never existed, or was already
    /// committed or released, still errors with "no such
    /// reservation".
    ///
    /// When the recorded spend passes the reservation's estimate
    /// or the month cap, the overshoot is logged with the amounts
    /// — the commit itself still succeeds; the log is the
    /// surfacing, not a refusal.
    pub fn commit(
        &mut self,
        reservation_id: u64,
        actual: TokenUsage,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        self.commit_inner(reservation_id, actual, None, dry_run)
    }

    /// `commit` with an attribution row folded into the same
    /// guarded save: spend, row and reservation release land
    /// together or not at all, so a failed second write can
    /// never leave committed spend reported as not metered
    /// (or a retry charging it twice — the reservation is
    /// still held on failure, and the ledger rolled back).
    fn commit_inner(
        &mut self,
        reservation_id: u64,
        actual: TokenUsage,
        attribution: Option<(&str, &str, TokenSplit)>,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        if let Some(error) = &self.degraded {
            return Err(error.clone());
        }
        // Today, captured once for the whole commit: the rollover
        // and the day key in the spend record see the same date,
        // so the commit cannot straddle a midnight boundary.
        let today = today_utc();
        // Find the reservation before pruning, once for the whole
        // commit: a lease that ran out while the unit worked still
        // names the client and model to bill, and a prune in an
        // earlier retry attempt would drop it before a later
        // attempt's lookup. The retry re-applies the same
        // reservation to the reloaded ledger.
        let found = self
            .reservations
            .iter()
            .find(|r| r.id == reservation_id)
            .cloned();
        // One clock read for the whole expiry decision: the flag
        // and the prune below see the same instant, so a
        // TTL-boundary tick cannot split them.
        let now = now_unix();
        let expired = match &found {
            Some(reservation) => reservation.is_expired(now),
            None => false,
        };
        for attempt in 1..=OBSERVER_SAVE_ATTEMPTS {
            if attempt > 1 {
                self.reload_ledger()?;
            }
            // Snapshot before the prune: a failed commit restores both
            // the ledger and the reservations, so it changes nothing
            // but degrading the observer — the prune itself, and a
            // rollover inside the spend record, are rolled back with
            // them.
            let ledger_before = self.ledger.clone();
            let reservations_before = self.reservations.clone();
            self.prune_expired_reservations(now);
            let Some(reservation) = found.clone() else {
                self.ledger = ledger_before;
                self.reservations = reservations_before;
                return Err(BudgetError(format!(
                    "no such reservation: {reservation_id}"
                )));
            };
            // Persist before dropping the reservation: a failed
            // save leaves the hold in place — its estimate still
            // counted — instead of losing both the reservation and
            // the spend. The in-memory ledger is rolled back on a
            // failed record or a failed save, so a failed commit
            // changes nothing but degrading the observer.
            let cost = match self.record_spend_inner_at(
                reservation.client,
                &reservation.model,
                actual,
                today,
            ) {
                Ok(cost) => cost,
                Err(error) => {
                    self.ledger = ledger_before;
                    self.reservations = reservations_before;
                    return Err(error);
                }
            };
            if let Some((package, model, split)) = attribution {
                let pricing = self.collection_pricing(model);
                if let Err(error) = self.record_attribution_inner_at(
                    package,
                    "daemon-grader",
                    "opencode",
                    &pricing,
                    split,
                    today,
                ) {
                    self.ledger = ledger_before;
                    self.reservations = reservations_before;
                    return Err(error);
                }
            }
            match self.save_if_unmodified(dry_run) {
                Ok(GuardedSave::Written) => {
                    // The spend is recorded and persisted: surface
                    // it when it passes the reservation's estimate
                    // or the month cap. A failed record or save
                    // rolled back above, so there is nothing to
                    // surface for those; this runs for the
                    // expired-lease path too, since its spend is
                    // recorded.
                    self.log_commit_overshoot(&reservation, actual, cost, today);
                    if expired {
                        // The lease ran out while the unit worked: the spend
                        // is recorded, not lost. The reservation's job was
                        // the pre-check, and the ledger must say what the lab
                        // paid. The dispatcher passes the estimate as the
                        // actual spend today (the metering seam), so recording
                        // `actual` records the estimate. The prune above
                        // already dropped the hold, so there is nothing left
                        // to release.
                        eprintln!(
                            "budget reservation {} expired after {}s (lease {}s); recorded {} micro-dollars of spend for {} model {}",
                            reservation.id,
                            now.saturating_sub(reservation.created_secs),
                            RESERVATION_TTL_SECS,
                            cost,
                            reservation.client.name(),
                            reservation.model
                        );
                        return Ok(cost);
                    }
                    if let Some(position) = self
                        .reservations
                        .iter()
                        .position(|r| r.id == reservation_id)
                    {
                        self.reservations.remove(position);
                    }
                    return Ok(cost);
                }
                Ok(GuardedSave::Changed) => {
                    self.ledger = ledger_before;
                    self.reservations = reservations_before;
                    if attempt == OBSERVER_SAVE_ATTEMPTS {
                        break;
                    }
                    std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
                }
                Err(error) => {
                    self.ledger = ledger_before;
                    self.reservations = reservations_before;
                    return Err(error);
                }
            }
        }
        Err(BudgetError(
            "budget ledger changed concurrently, retries exhausted".to_string(),
        ))
    }

    /// Log when the spend this commit just recorded passes the
    /// reservation's estimate or the month cap, naming how far
    /// past each bound it stands. The commit already succeeded —
    /// the log is the surfacing, not a refusal. Silent when
    /// nothing overran. The month spend is read from the commit's
    /// captured today, so a month-boundary tick between the commit
    /// and the log cannot hide an overshoot.
    fn log_commit_overshoot(
        &self,
        reservation: &Reservation,
        actual: TokenUsage,
        cost: u64,
        today: (u32, u32, u32),
    ) {
        let mut parts: Vec<String> = Vec::new();
        if actual.total() > reservation.estimate.total() || cost > reservation.estimate_micros {
            parts.push(format!(
                "actual {} tokens ({} micro-dollars) passed the reservation estimate of {} tokens ({} micro-dollars)",
                actual.total(),
                cost,
                reservation.estimate.total(),
                reservation.estimate_micros
            ));
        }
        let (month_tokens, month_micros) = self.spent_in_current_month_at(today);
        if let Some(cap) = self.settings.token_cap
            && month_tokens > cap
        {
            parts.push(format!(
                "month token spend {month_tokens} passed the cap of {cap} tokens by {}",
                month_tokens - cap
            ));
        }
        if let Some(cap) = self.settings.money_cap_micros
            && month_micros > cap
        {
            parts.push(format!(
                "month money spend {month_micros} passed the cap of {cap} micro-dollars by {}",
                month_micros - cap
            ));
        }
        if !parts.is_empty() {
            eprintln!(
                "budget overshoot on commit for reservation {}: {}",
                reservation.id,
                parts.join("; ")
            );
        }
    }

    /// Release a reservation without recording spend (the action
    /// unit never started, or rolled back without spending).
    pub fn release(&mut self, reservation_id: u64) -> bool {
        self.prune_expired_reservations(now_unix());
        let Some(position) = self
            .reservations
            .iter()
            .position(|r| r.id == reservation_id)
        else {
            return false;
        };
        self.reservations.remove(position);
        true
    }

    /// Record spend for `client` at `model`'s price, in today's
    /// ledger, and persist it. Zero-token records (the collectors'
    /// polls) need no price. Every mutation goes through the
    /// state gate: in dry-run the spend persists in the shadow
    /// ledger only, never the live one.
    /// Finish a reserved action unit without metered usage:
    /// record the configured action-unit estimate as the actual
    /// spend. The executor reports no real usage yet, so the
    /// estimate is the recorded spend until the live executor
    /// meters it — the metering seam is `commit`'s `actual`
    /// argument, and this is the one producer-facing shape for an
    /// unmetered commit, so a second commit caller cannot
    /// independently decide what the estimate-as-actual fallback
    /// is. When the live executor reports metered actuals,
    /// callers pass them to `commit` instead.
    pub fn commit_estimate(
        &mut self,
        reservation_id: u64,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        // The reservation's own estimate is the recorded spend:
        // a solo reservation carries the action-unit estimate,
        // a batch reservation its scaled estimate, so the
        // commit records what was reserved either way.
        let actual = self
            .reservations
            .iter()
            .find(|r| r.id == reservation_id)
            .map(|r| r.estimate)
            .unwrap_or_else(|| self.action_unit_estimate());
        self.commit(reservation_id, actual, dry_run)
    }

    /// Commit the metered actuals a finished live-executor run
    /// reported: the dispatch-time estimate already stands in
    /// the ledger for this unit, so only the overshoot over the
    /// estimate is recorded — the
    /// ledger never understates spend, and a run under its
    /// estimate costs nothing extra. Tokens the backend did not
    /// report carry no overshoot (the estimate covers them). The
    /// ledger counts every input-side token at the input price,
    /// cache reads and writes included: exact cached-vs-fresh
    /// accounting is the cycle rollup's job (a follow-up), the
    /// ledger's job is the budget, and under-counting spend would
    /// let a run slip past its cap. A zero overshoot records
    /// nothing; an unpriced model errors, and the caller logs it
    /// and lets the estimate stand. The model is the one the
    /// estimate was committed at (`action_unit_model`): the caller
    /// passes it, never the agent-reported model from the
    /// completion — the agent must not choose the price of its own
    /// overshoot.
    pub fn record_metered_actual(
        &mut self,
        model: &str,
        actual: TokenUsage,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        let estimate = self.action_unit_estimate();
        let overshoot = TokenUsage {
            input: actual.input.saturating_sub(estimate.input),
            output: actual.output.saturating_sub(estimate.output),
        };
        if overshoot.total() == 0 {
            return Ok(0);
        }
        self.record_spend(BudgetClient::Obs, model, overshoot, dry_run)
    }

    /// Record a completed run's metered actuals with attribution:
    /// the collect path's attributed twin of
    /// `record_metered_actual`. The LEDGER spend is the overshoot
    /// over the action-unit estimate, exactly like
    /// `record_metered_actual` — the estimate already stands, so
    /// only the overshoot is new spend. The ATTRIBUTION row
    /// carries the run's full metered split (the true token use
    /// for the package and step), priced at the model: the
    /// breakdown shows metered use, the ledger totals show
    /// budget spend, and the two deliberately do not sum to each
    /// other. A zero overshoot still records the attribution row
    /// (the run spent tokens; the estimate covered them) — only
    /// the ledger write is skipped. An unpriced model errors, and
    /// the caller logs it and lets the estimate stand. Returns
    /// the ledger micros recorded for this call (the overshoot
    /// cost, not the row's priced cost).
    pub fn record_attributed(
        &mut self,
        package: &str,
        step: &str,
        backend: &str,
        model: &str,
        split: TokenSplit,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        self.record_attributed_once(
            package,
            step,
            backend,
            &self.collection_pricing(model),
            split,
            dry_run,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_attributed_once(
        &mut self,
        package: &str,
        step: &str,
        backend: &str,
        pricing: &CollectionPricing,
        split: TokenSplit,
        dry_run: &DryRun,
        collection: Option<&str>,
    ) -> Result<u64, BudgetError> {
        if let Some(error) = &self.degraded {
            return Err(error.clone());
        }
        let today = today_utc();
        for attempt in 1..=OBSERVER_SAVE_ATTEMPTS {
            if attempt > 1 || collection.is_some() {
                self.reload_ledger()?;
            }
            if let Some(key) = collection {
                if self.ledger.pending_charges.contains(key) {
                    return Ok(0);
                }
                if self.ledger.pending_charges.len() >= MAX_PENDING_CHARGES {
                    return Err(BudgetError(
                        "too many unacknowledged collection charges".into(),
                    ));
                }
            }
            self.prune_expired_reservations(now_unix());
            let estimate = pricing.estimate;
            let actual = split.priced_usage();
            let overshoot = PricedUsage {
                input: actual.input.saturating_sub(estimate.input.into()),
                output: actual.output.saturating_sub(estimate.output),
            };
            if let Some(cost) = self.save_metered_attempt(&pricing.model, dry_run, |obs| {
                let mut cost = Some(0);
                if overshoot.input != 0 || overshoot.output != 0 {
                    cost = obs.try_record_spend_inner_at(
                        BudgetClient::Obs,
                        pricing,
                        overshoot,
                        today,
                    )?;
                }
                obs.record_attribution_inner_at(package, step, backend, pricing, split, today)?;
                if let Some(key) = collection {
                    obs.ledger.pending_charges.insert(key.into());
                }
                Ok(cost)
            })? {
                return Ok(cost);
            }
            if attempt < OBSERVER_SAVE_ATTEMPTS {
                std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
            }
        }
        Err(BudgetError(
            "budget ledger changed concurrently, retries exhausted".to_string(),
        ))
    }

    /// Record metered tokens from an external watcher:
    /// the `freshcrab record-tokens` backend. An external session
    /// has no dispatch estimate, so the full split IS the spend:
    /// it lands in the ledger (under the Obs client) and in the
    /// attribution rows, in one save. The caller is the watcher
    /// that meters the session (the opencode server's per-session
    /// counts); the numbers are metered, never estimated.
    /// Returns the ledger micros recorded for this call.
    pub fn record_external_metered(
        &mut self,
        package: &str,
        step: &str,
        backend: &str,
        model: &str,
        split: TokenSplit,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        if let Some(error) = &self.degraded {
            return Err(error.clone());
        }
        let today = today_utc();
        for attempt in 1..=OBSERVER_SAVE_ATTEMPTS {
            if attempt > 1 {
                self.reload_ledger()?;
            }
            self.prune_expired_reservations(now_unix());
            let pricing = self.collection_pricing(model);
            if let Some(cost) = self.save_metered_attempt(model, dry_run, |obs| {
                let cost = obs.try_record_spend_inner_at(
                    BudgetClient::Obs,
                    &pricing,
                    split.priced_usage(),
                    today,
                )?;
                obs.record_attribution_inner_at(package, step, backend, &pricing, split, today)?;
                Ok(cost)
            })? {
                return Ok(cost);
            }
            if attempt < OBSERVER_SAVE_ATTEMPTS {
                std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
            }
        }
        Err(BudgetError(
            "budget ledger changed concurrently, retries exhausted".to_string(),
        ))
    }

    /// Check whether a fresh daemon grader run may start,
    /// and reserve the action-unit estimate for it at the
    /// grader model's price: collect and dispatch both take
    /// this reservation before the worker can launch a fresh
    /// grader, so an exhausted or throttled budget never
    /// starts one. The reservation commits on a launched
    /// spawn (`commit_grader_estimate`, uncertain startups
    /// reconciled before settlement) and releases on a
    /// definite pre-launch failure or an unused decision
    /// (cached verdict reuse is free). A zero estimate meters
    /// nothing and needs no grader price, so it reserves
    /// nothing — but a fresh grade still needs budget
    /// eligibility: a degraded ledger, already-over-cap month
    /// spend, or a spent day allowance refuses it exactly like
    /// a nonzero estimate. Eligible, it returns `None` and the
    /// grade proceeds unreserved.
    pub fn check_grader(&mut self, model: &str) -> Result<Option<BudgetDecision>, BudgetError> {
        let estimate = self.action_unit_estimate();
        if estimate.input == 0 && estimate.output == 0 {
            let (refusal, _) = self.budget_eligibility(model, estimate)?;
            return Ok(refusal);
        }
        self.check(BudgetClient::Obs, model, estimate).map(Some)
    }

    /// Commit a spawned daemon grader run's reservation at
    /// the action-unit estimate, attributed to the package
    /// under the `daemon-grader` step at the grader model:
    /// the container reports no tokens, so the estimate is
    /// the recorded spend. Spend, attribution row and
    /// reservation release land in one guarded save (the
    /// row carries the same estimate split, so the estimate
    /// records exactly once): a failure anywhere — pricing,
    /// attribution, the save itself — commits nothing and
    /// keeps the reservation, so the caller never reports
    /// committed spend as not metered and no recovery retry
    /// can charge it twice. A zero estimate records no spend
    /// and no row, and still releases the reservation
    /// through the commit.
    pub fn commit_grader_estimate(
        &mut self,
        reservation_id: u64,
        package: &str,
        model: &str,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        let estimate = self.action_unit_estimate();
        let attribution = (estimate.input != 0 || estimate.output != 0).then_some((
            package,
            model,
            TokenSplit {
                input: estimate.input,
                output: estimate.output,
                cache_read: 0,
                cache_write: 0,
            },
        ));
        self.commit_inner(reservation_id, estimate, attribution, dry_run)
    }

    /// Meter one daemon grader run at the action-unit
    /// estimate without a prior reservation (no observer
    /// reservation was taken for the entry): the grader
    /// container reports no tokens, so the estimate is the
    /// recorded spend, attributed to the package under the
    /// `daemon-grader` step at the grader model. A zero
    /// estimate records nothing (no price, no row); the
    /// metrics stage still times the run.
    pub fn record_grader_estimate(
        &mut self,
        package: &str,
        model: &str,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        let estimate = self.action_unit_estimate();
        if estimate.input == 0 && estimate.output == 0 {
            return Ok(0);
        }
        self.record_external_metered(
            package,
            "daemon-grader",
            "opencode",
            model,
            TokenSplit {
                input: estimate.input,
                output: estimate.output,
                cache_read: 0,
                cache_write: 0,
            },
            dry_run,
        )
    }

    /// None means the guarded write lost a race; retry against a fresh ledger.
    fn save_metered_attempt(
        &mut self,
        model: &str,
        dry_run: &DryRun,
        apply: impl FnOnce(&mut Self) -> Result<Option<u64>, BudgetError>,
    ) -> Result<Option<u64>, BudgetError> {
        let before = self.ledger.clone();
        let result =
            apply(self).and_then(|cost| self.save_if_unmodified(dry_run).map(|save| (save, cost)));
        match result {
            // A published overflow row is evidence, even when the cost cannot be returned.
            Ok((GuardedSave::Written, cost)) => Self::require_cost(model, cost).map(Some),
            Ok((GuardedSave::Changed, _)) => {
                self.ledger = before;
                Ok(None)
            }
            Err(error) => {
                self.ledger = before;
                Err(error)
            }
        }
    }

    /// Merge one metered split into today's attribution rows:
    /// the row for the (package, step, model, backend)
    /// key accumulates the split, priced at the model — zero
    /// tokens cost nothing and need no price, like `cost_of`.
    /// The rollover runs here too, so a zero-overshoot collect
    /// (which skips the spend write) still lands the row in the
    /// current month.
    fn record_attribution_inner_at(
        &mut self,
        package: &str,
        step: &str,
        backend: &str,
        pricing: &CollectionPricing,
        split: TokenSplit,
        today: (u32, u32, u32),
    ) -> Result<(), BudgetError> {
        // A zero split meters nothing, so there is no row to
        // merge: the breakdown stays free of zero rows. (A
        // zero-overshoot collect is different — its split is
        // nonzero and still lands a row below.)
        if split.total() == 0 {
            return Ok(());
        }
        self.maybe_rollover_at(today)?;
        let (year, month, day) = today;
        let key = day_key_from_civil(year, month, day);
        let model = pricing.model.as_str();
        let priced = Self::cost_of_with_carry(model, pricing.price, split.priced_usage(), 0)?;
        let overflow = Some(priced.is_none());
        let cost = priced.map_or(u64::MAX, |(whole, _)| whole);
        let day = self.ledger.days.entry(key).or_default();
        if day.positions.is_empty() {
            for (i, row) in day.attribution.iter().enumerate() {
                let key = (
                    row.package.clone(),
                    row.step.clone(),
                    row.model.clone(),
                    row.backend.clone(),
                );
                day.positions.entry(key).or_insert(i);
            }
        }
        let key = (
            package.to_owned(),
            step.to_owned(),
            model.to_owned(),
            backend.to_owned(),
        );
        let i = *day.positions.entry(key).or_insert(day.attribution.len());
        if let Some(row) = day.attribution.get_mut(i) {
            row.accumulate(split, cost, overflow);
        } else {
            day.attribution.push(TokenAttribution {
                package: package.to_string(),
                step: step.to_string(),
                model: model.to_string(),
                backend: backend.to_string(),
                input: split.input,
                output: split.output,
                cache_read: split.cache_read,
                cache_write: split.cache_write,
                cost_micros: cost,
                overflow,
                overflow_unknown: false,
            });
        }
        Ok(())
    }

    pub fn record_spend(
        &mut self,
        client: BudgetClient,
        model: &str,
        tokens: TokenUsage,
        dry_run: &DryRun,
    ) -> Result<u64, BudgetError> {
        if let Some(error) = &self.degraded {
            return Err(error.clone());
        }
        // Today, captured once for the whole record: the rollover
        // and the day key see the same date, so the record cannot
        // straddle a midnight boundary.
        let today = today_utc();
        let mut cost;
        for attempt in 1..=OBSERVER_SAVE_ATTEMPTS {
            if attempt > 1 {
                self.reload_ledger()?;
            }
            self.prune_expired_reservations(now_unix());
            cost = self.record_spend_inner_at(client, model, tokens, today)?;
            match self.save_if_unmodified(dry_run)? {
                GuardedSave::Written => return Ok(cost),
                GuardedSave::Changed => {
                    if attempt == OBSERVER_SAVE_ATTEMPTS {
                        break;
                    }
                    std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
                }
            }
        }
        Err(BudgetError(
            "budget ledger changed concurrently, retries exhausted".to_string(),
        ))
    }

    /// Record spend for `client` at `model`'s price in today's
    /// ledger. Returns the whole micro-dollars recorded for this
    /// call, with the carried remainder folded in — the value the
    /// ledger holds, never a recomputation that could differ by a
    /// micro. Zero-token records (the collectors' polls) need no
    /// price and record zero.
    ///
    /// The record for one captured date: the single-date-read
    /// seam — the caller captures today once, so the rollover and
    /// the day key cannot straddle a midnight boundary.
    fn record_spend_inner_at(
        &mut self,
        client: BudgetClient,
        model: &str,
        tokens: TokenUsage,
        today: (u32, u32, u32),
    ) -> Result<u64, BudgetError> {
        Self::require_cost(
            model,
            self.try_record_spend_inner_at(
                client,
                &self.collection_pricing(model),
                tokens.into(),
                today,
            )?,
        )
    }

    // Metered callers persist evidence before reporting an unrepresentable
    // charge. Never modify spend or fractional carry for that charge.
    fn try_record_spend_inner_at(
        &mut self,
        client: BudgetClient,
        pricing: &CollectionPricing,
        tokens: PricedUsage,
        today: (u32, u32, u32),
    ) -> Result<Option<u64>, BudgetError> {
        self.maybe_rollover_at(today)?;
        let (year, month, day) = today;
        let key = day_key_from_civil(year, month, day);
        // The ledger-level carried remainder joins this record's
        // cost: sub-micro spends accumulate across records — and
        // across days — instead of truncating to zero each time.
        // The carry is ledger state, so it survives a restart.
        let carry = self.ledger.carries.get(client.name()).copied().unwrap_or(0);
        let Some((cost, carry)) =
            Self::cost_of_with_carry(&pricing.model, pricing.price, tokens, carry)?
        else {
            return Ok(None);
        };
        let entry = self
            .ledger
            .days
            .entry(key)
            .or_default()
            .clients
            .entry(client.name().to_string())
            .or_default();
        entry.input_tokens = entry
            .input_tokens
            .saturating_add(u64::try_from(tokens.input).unwrap_or(u64::MAX));
        entry.output_tokens = entry.output_tokens.saturating_add(tokens.output);
        entry.cost_micros = entry.cost_micros.saturating_add(cost);
        self.ledger.carries.insert(client.name().to_string(), carry);
        Ok(Some(cost))
    }

    /// Persist the ledger atomically (see
    /// private guarded atomic write). In dry-run the write lands
    /// on the shadow ledger. A failed save degrades the observer:
    /// later checks fail closed until the process restarts with a
    /// readable ledger. A save refused because the file moved under
    /// the load is a failed save too: it never overwrites the other
    /// writer's spend — the record paths use `save_if_unmodified`
    /// and retry instead of calling this.
    pub fn save(&mut self, dry_run: &DryRun) -> Result<(), BudgetError> {
        match self.save_if_unmodified(dry_run)? {
            GuardedSave::Written => Ok(()),
            GuardedSave::Changed => Err(BudgetError(format!(
                "budget ledger {} changed under the load; refusing to overwrite it",
                self.ledger_path.display()
            ))),
        }
    }

    /// Persist the ledger only when the file has not moved under
    /// the load: the guarded twin of `save`, for the two writers
    /// (the daemon's retained observer and the `record-tokens`
    /// CLI). A plain save from a stale load would erase the other
    /// writer's spend; the guarded save refuses instead, and the
    /// caller reloads and re-applies. An IO error degrades the
    /// observer, like `save`; a refusal (`Changed`) is not an error
    /// and does not degrade. The hash names the exact bytes
    /// written, trailing newline included, so a later load's hash
    /// of the file bytes matches.
    pub fn save_if_unmodified(&mut self, dry_run: &DryRun) -> Result<GuardedSave, BudgetError> {
        match dry_run.gate_state(
            self.is_shadow(),
            &format!(
                "write budget ledger {}",
                crate::dry_run::shadow_path(&self.ledger_path).display()
            ),
            &format!("write budget ledger {}", self.ledger_path.display()),
        ) {
            crate::dry_run::StateGate::Allowed => {}
            crate::dry_run::StateGate::DryOnLive => return Ok(GuardedSave::Written),
            crate::dry_run::StateGate::LiveOnShadow => {
                return Err(BudgetError(format!(
                    "refusing to save dry-run shadow budget ledger {} in live mode: shadow state is never adopted",
                    self.ledger_path.display()
                )));
            }
        }
        let text = serde_json::to_string_pretty(&self.ledger)
            .map_err(|e| BudgetError(format!("cannot serialize budget ledger: {e}")))?;
        let written_text = format!("{text}\n");
        let written = crate::atomic::atomic_write_if_unchanged_private(
            &self.ledger_path,
            &written_text,
            self.loaded_mtime,
            self.loaded_hash,
            None,
        )
        .map_err(|error| {
            let error = BudgetError(error);
            self.degraded = Some(error.clone());
            error
        })?;
        if written {
            self.loaded_mtime = std::fs::metadata(&self.ledger_path)
                .and_then(|m| m.modified())
                .ok();
            self.loaded_hash = Some(crate::atomic::hash_bytes(written_text.as_bytes()));
            Ok(GuardedSave::Written)
        } else {
            Ok(GuardedSave::Changed)
        }
    }

    pub(crate) fn retire_charge(&mut self, key: &str, dry: &DryRun) -> Result<(), BudgetError> {
        for _ in 0..OBSERVER_SAVE_ATTEMPTS {
            self.reload_ledger()?;
            if !self.ledger.pending_charges.remove(key)
                || self.save_if_unmodified(dry)? == GuardedSave::Written
            {
                return if crate::atomic::sync_parent(self.path()) {
                    Ok(())
                } else {
                    Err(BudgetError(
                        "charge retirement directory sync failed".into(),
                    ))
                };
            }
            std::thread::sleep(HEARTBEAT_SAVE_RETRY_DELAY);
        }
        Err(BudgetError(
            "budget ledger changed during charge retirement".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load_config_text;
    use std::collections::BTreeMap;

    /// Settings with a finite token cap and a priced model, for the
    /// budget-math tests. The numbers are test fixtures, not
    /// documented defaults.
    fn settings(token_cap: u64, money_cap: u64) -> ObserverSettings {
        let mut prices = BTreeMap::new();
        prices.insert(
            "test-model".to_string(),
            ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            },
        );
        ObserverSettings {
            token_cap: Some(token_cap),
            money_cap_micros: Some(money_cap),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: String::new(),
            action_unit_estimate_input_tokens: 0,
            action_unit_estimate_output_tokens: 0,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        }
    }

    fn observer_in(dir: &Path, settings: ObserverSettings) -> Observer {
        let queue = dir.join("queue.json");
        let dry = DryRun::new(false);
        Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap()
    }

    fn tmpdir() -> crate::test_support::TestTempDir {
        crate::test_support::test_tempdir().unwrap()
    }

    #[test]
    #[ignore = "release timing of in-memory ledger operations"]
    fn perf_observer_ledger() {
        use std::time::Instant;

        let _clock = PinnedToday::pin_at((2026, 1, 10));
        for n in [1_000_u64, 10_000, 100_000] {
            let dir = tmpdir();
            let mut cfg = settings(u64::MAX, u64::MAX);
            cfg.model_prices
                .get_mut("test-model")
                .unwrap()
                .input_per_million_micros = 333_333;
            let mut obs = observer_in(dir.path(), cfg);
            let split = TokenSplit {
                input: 1,
                output: 2,
                cache_read: 3,
                cache_write: 4,
            };
            let day = |i: u64| (2026, 1, (i % 10 + 1) as u32);
            let start = Instant::now();
            for i in 0..n {
                obs.record_spend_inner_at(
                    BudgetClient::Obs,
                    "test-model",
                    split.to_token_usage(),
                    day(i),
                )
                .unwrap();
            }
            let spend = start.elapsed();
            // Two days per package, then revisit every daily key.
            let packages: Vec<_> = (0..n / 2).map(|i| format!("pkg-{i:06}")).collect();
            let mut record_rows = || {
                let start = Instant::now();
                for i in 0..n {
                    obs.record_attribution_inner_at(
                        &packages[(i / 2) as usize],
                        "build",
                        "local",
                        &obs.collection_pricing("test-model"),
                        split,
                        day(i),
                    )
                    .unwrap();
                }
                start.elapsed()
            };
            let record = record_rows();
            let update = record_rows();
            let start = Instant::now();
            let snapshot = obs.snapshot();
            let snapshot_time = start.elapsed();
            eprintln!(
                "rows={n} spend={spend:?} record={record:?} update={update:?} snapshot={snapshot_time:?}"
            );
            let numerator = n * (8 * 333_333 + 4_000_000);
            assert_eq!(snapshot.spent_month, (10 * n, numerator / 1_000_000));
            assert_eq!(obs.ledger.carries["obs"], numerator % 1_000_000);
            assert_eq!(snapshot.attribution_today.len(), n as usize / 10);
            assert_eq!(snapshot.attribution_month.len(), packages.len());
            for (row, package) in snapshot.attribution_month.iter().zip(packages) {
                assert_eq!(row.package, package);
                assert_eq!(
                    (
                        row.input,
                        row.output,
                        row.cache_read,
                        row.cache_write,
                        row.cost_micros
                    ),
                    (4, 8, 12, 16, 24)
                );
            }
        }
    }

    #[test]
    fn projected_spend_sums_spent_reserved_and_estimate() {
        // The one projection rule: spent + live reservations +
        // the new estimate, in both components, saturating. The
        // month and day bases both read it, so a leg dropped
        // from one scope breaks this.
        assert_eq!(
            projected_spend(
                (100, 200),
                (30, 40),
                TokenUsage {
                    input: 10,
                    output: 5
                },
                50
            ),
            (145, 290)
        );
        assert_eq!(
            projected_spend(
                (u64::MAX, u64::MAX),
                (1, 1),
                TokenUsage {
                    input: 1,
                    output: 1
                },
                1
            ),
            (u64::MAX, u64::MAX)
        );
    }

    #[test]
    fn day_projection_counts_a_live_reservation() {
        // The day base reads the same projection as the month
        // base: a live reservation counts against the day's
        // allowance. An estimate that fits the allowance only
        // when the reservation is forgotten must throttle.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let mut s = settings(31_000, u64::MAX);
        s.action_unit_model = "test-model".to_string();
        s.action_unit_estimate_input_tokens = 20;
        s.action_unit_estimate_output_tokens = 10;
        let mut observer = observer_in(dir.path(), s);
        let today = clock.today();
        let allowance = observer.daily_allowance_tokens_at(today).unwrap();
        let BudgetDecision::Proceed(_) = observer.check_action_unit().unwrap() else {
            panic!("expected a reservation");
        };
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: allowance - 29,
                    output: 0,
                },
            )
            .unwrap();
        assert!(
            matches!(decision, BudgetDecision::Throttled { .. }),
            "a live reservation must count against the day projection, got {decision:?}"
        );
    }

    #[test]
    fn remaining_daily_tokens_counts_allowance_minus_spent_and_reserved() {
        // The handoff record carries this remainder, so the
        // dispatcher can refuse a re-spawn that cannot fit it: the
        // remainder is the daily allowance minus spend today and
        // live reservations, and None when uncapped.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let mut s = settings(31_000, u64::MAX);
        s.action_unit_model = "test-model".to_string();
        s.action_unit_estimate_input_tokens = 20;
        s.action_unit_estimate_output_tokens = 10;
        let mut observer = observer_in(dir.path(), s);
        let today = clock.today();
        let allowance = observer.daily_allowance_tokens_at(today).unwrap();
        assert_eq!(observer.remaining_daily_tokens_at(today), Some(allowance));
        // A live reservation counts against the remainder.
        let BudgetDecision::Proceed(reservation) = observer.check_action_unit().unwrap() else {
            panic!("expected a reservation");
        };
        assert_eq!(
            observer.remaining_daily_tokens_at(today),
            Some(allowance - 30)
        );
        // Committing converts the hold into spend. Today's spend
        // does not shrink today's allowance, so the remainder is
        // the (unchanged) allowance minus spend today.
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 20,
                    output: 10,
                },
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today_at(today).0, 30);
        assert_eq!(
            observer.remaining_daily_tokens_at(today),
            Some(observer.daily_allowance_tokens_at(today).unwrap() - 30)
        );
        // Uncapped: no allowance, no remainder.
        let mut uncapped = settings(31_000, u64::MAX);
        uncapped.token_cap = None;
        let observer = observer_in(dir.path(), uncapped);
        assert_eq!(observer.remaining_daily_tokens(), None);
    }

    #[test]
    fn remaining_daily_micros_counts_allowance_minus_spent_and_reserved() {
        // The handoff record carries this remainder beside the
        // tokens one, so the dispatcher can refuse a re-spawn
        // whose money allowance is spent even when its tokens fit:
        // the remainder is the daily allowance minus spend today
        // and live reservations, and None when uncapped.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let mut s = settings(31_000, 31_000);
        s.action_unit_model = "test-model".to_string();
        s.action_unit_estimate_input_tokens = 20;
        s.action_unit_estimate_output_tokens = 10;
        let mut observer = observer_in(dir.path(), s);
        let today = clock.today();
        let allowance = observer.daily_allowance_micros_at(today).unwrap();
        assert_eq!(observer.remaining_daily_micros_at(today), Some(allowance));
        // A live reservation counts against the remainder: 20 in
        // at 1 micro each + 10 out at 2 micros.
        let BudgetDecision::Proceed(reservation) = observer.check_action_unit().unwrap() else {
            panic!("expected a reservation");
        };
        assert_eq!(
            observer.remaining_daily_micros_at(today),
            Some(allowance - 40)
        );
        // Committing converts the hold into spend. Today's spend
        // does not shrink today's allowance, so the remainder is
        // the (unchanged) allowance minus spend today.
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 20,
                    output: 10,
                },
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today_at(today).1, 40);
        assert_eq!(
            observer.remaining_daily_micros_at(today),
            Some(observer.daily_allowance_micros_at(today).unwrap() - 40)
        );
        // Uncapped: no allowance, no remainder.
        let mut uncapped = settings(31_000, 31_000);
        uncapped.money_cap_micros = None;
        let observer = observer_in(dir.path(), uncapped);
        assert_eq!(observer.remaining_daily_micros(), None);
    }

    #[test]
    fn civil_from_days_known_dates() {
        // Unix epoch, a leap day, and the end of a 31-day month.
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(11_000), (2000, 2, 13));
        // 2000-02-29 is a leap day (divisible by 400).
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
        // Out-of-range input saturates, never wraps the unsigned year.
        assert_eq!(civil_from_days(i64::MIN).0, 0);
        // -0001-06-15 clamps the year to 0, keeping month and day.
        assert_eq!(civil_from_days(-719_728), (0, 6, 15));
        assert_eq!(civil_from_days(i64::MAX), (9999, 12, 31));
    }

    #[test]
    fn days_in_month_leap_rules() {
        assert_eq!(days_in_month(2026, 11), 30);
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2026, 13), 0);
        // No truncation: a month past u8 is invalid, not month 1.
        assert_eq!(days_in_month(2026, 257), 0);
        // A huge leap year keeps its leap day (400-year cycle).
        assert_eq!(days_in_month(4_294_967_292, 2), 29);
    }

    #[test]
    fn daily_allowance_is_remaining_over_remaining_days() {
        // November 2026 has 30 days. With nothing spent, day 1
        // reads the cap over 30 days, remainder dealt to today.
        assert_eq!(daily_allowance(1000, 0, 2026, 11, 1), 34);
        // A cap that divides evenly reads the even share on day 1;
        // the last day reads exactly what remains.
        assert_eq!(daily_allowance(900, 0, 2026, 11, 1), 30);
        assert_eq!(daily_allowance(900, 0, 2026, 11, 30), 900);
        // Banking: ten quiet days leave the whole cap for the
        // remaining twenty, so day 11 reads more than the strict
        // slice of 34 would allow.
        assert_eq!(daily_allowance(1000, 0, 2026, 11, 11), 50);
        // Spend lowers the remainder: 100 spent by day 11 leaves
        // 900 over 20 days.
        assert_eq!(daily_allowance(1000, 100, 2026, 11, 11), 45);
        // The last day reads exactly what remains.
        assert_eq!(daily_allowance(1000, 967, 2026, 11, 30), 33);
        assert_eq!(daily_allowance(1000, 0, 2026, 11, 30), 1000);
        // Spend past the cap reads zero, never a negative allowance.
        assert_eq!(daily_allowance(1000, 1001, 2026, 11, 15), 0);
        assert_eq!(daily_allowance(1000, 1000, 2026, 11, 15), 0);
        // An invalid month reads the whole remainder.
        assert_eq!(daily_allowance(1000, 100, 2026, 13, 1), 900);
    }

    #[test]
    fn daily_allowance_spent_in_full_each_day_sums_to_the_cap() {
        // Spending each day's full allowance from day 1 spends
        // the cap exactly by month end: the remainder rule strands
        // nothing, and the last day takes exactly what is left.
        let mut spent = 0;
        for day in 1..=30 {
            spent += daily_allowance(1000, spent, 2026, 11, day);
        }
        assert_eq!(spent, 1000);
    }

    #[test]
    fn daily_allowance_excludes_today_spend() {
        // Today's spend does not shrink today's allowance: the
        // remainder is the month's spend before today over the
        // days remaining, so the full allowance is spendable
        // today and only the remainder falls as spend lands.
        // (Before, today was counted twice — once inside the
        // remainder, once in the gate — so the allowance
        // throttled early and could never be spent in full.)
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let today = clock.today();
        let (year, month, day) = today;
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let allowance = observer.daily_allowance_tokens_at(today).unwrap();
        assert_eq!(allowance, daily_allowance(300_000, 0, year, month, day));
        let money_allowance = observer.daily_allowance_micros_at(today).unwrap();
        assert_eq!(
            money_allowance,
            daily_allowance(3_000_000_000, 0, year, month, day)
        );
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 5_000,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.daily_allowance_tokens_at(today), Some(allowance));
        assert_eq!(
            observer.daily_allowance_micros_at(today),
            Some(money_allowance)
        );
        assert_eq!(
            observer.remaining_daily_tokens_at(today),
            Some(allowance - 5_000)
        );
        // The gate spends the full allowance: exactly the
        // remainder proceeds, one token over throttles.
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: allowance - 5_000,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected Proceed at exactly the remainder, got {decision:?}");
        };
        assert!(observer.release(reservation.id));
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: allowance - 5_000 + 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(
            matches!(decision, BudgetDecision::Throttled { .. }),
            "expected Throttled one token past the remainder, got {decision:?}"
        );
    }

    #[test]
    fn concurrent_record_spend_loses_no_spend() {
        // Finding 2: the ledger's guarded save checked the old bytes
        // and renamed separately, so two overlapping saves could both
        // return Written and lose one spend. The guard lock serializes
        // check-plus-rename: the loser observes the change, reloads,
        // and re-applies, so both spends land.
        for _round in 0..30u32 {
            let dir = tmpdir();
            let clock = PinnedToday::pin();
            let today = clock.today();
            let observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
            let allowance = observer.daily_allowance_tokens_at(today).unwrap();
            let queue_path = dir.path().join("queue.json").to_str().unwrap().to_string();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for (tokens, barrier) in [(5_000u64, barrier.clone()), (7_000u64, barrier.clone())] {
                let settings = settings(300_000, 3_000_000_000);
                let queue_path = queue_path.clone();
                handles.push(std::thread::spawn(move || {
                    let dry = DryRun::new(false);
                    let mut observer = Observer::load(&settings, &queue_path, &dry).unwrap();
                    barrier.wait();
                    observer
                        .record_spend(
                            BudgetClient::Obs,
                            "test-model",
                            TokenUsage {
                                input: tokens,
                                output: 0,
                            },
                            &dry,
                        )
                        .unwrap();
                }));
            }
            for handle in handles {
                handle.join().unwrap();
            }
            let dry = DryRun::new(false);
            let reloaded =
                Observer::load(&settings(300_000, 3_000_000_000), &queue_path, &dry).unwrap();
            assert_eq!(
                reloaded.remaining_daily_tokens_at(today),
                Some(allowance - 12_000),
                "round {_round}: both overlapping spends must land"
            );
        }
    }

    #[test]
    fn daily_allowance_ignores_a_stale_ledger_month() {
        // A UTC month boundary crossed mid-run leaves the ledger
        // month stale until a live path rolls it over: the
        // allowance must read this month's spend (zero — no live
        // path records spend without rolling over first), not last
        // month's spend.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let today = clock.today();
        let (year, month, day) = today;
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 150_000,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_in_current_month().0, 150_000);
        // Backdate the ledger month: last month's spend is not
        // this month's.
        let (past_year, past_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        observer.ledger.month = month_key(past_year, past_month);
        assert_eq!(
            observer.daily_allowance_tokens_at(today),
            Some(daily_allowance(300_000, 0, year, month, day))
        );
        assert_eq!(
            observer.daily_allowance_micros_at(today),
            Some(daily_allowance(3_000_000_000, 0, year, month, day))
        );
    }

    #[test]
    fn allowance_paths_read_today_once() {
        // The allowance paths capture today once and thread it
        // through: the snapshot agrees with the single-date
        // computation, so date and spend cannot straddle a
        // midnight boundary mid-path. The `_at` variants are the
        // seam: a path that reads through them cannot re-read
        // the clock — and the test reads through the same seam,
        // so its own capture and the snapshot cannot straddle
        // midnight either.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let today = clock.today();
        let snapshot = observer.snapshot_at(now_unix());
        assert_eq!(snapshot.month, month_key(today.0, today.1));
        assert_eq!(
            snapshot.spent_month,
            observer.spent_in_current_month_at(today)
        );
        assert_eq!(snapshot.spent_today, observer.spent_today_at(today));
        assert_eq!(
            snapshot.daily_allowances,
            (
                observer.daily_allowance_tokens_at(today),
                observer.daily_allowance_micros_at(today)
            )
        );
        assert_eq!(
            observer.remaining_daily_tokens_at(today),
            Some(
                observer
                    .daily_allowance_tokens_at(today)
                    .unwrap()
                    .saturating_sub(observer.spent_today_at(today).0)
            )
        );
    }

    #[test]
    fn record_path_reads_today_once() {
        // The record path captures today once and threads it
        // through: the rollover and the day key see the same
        // date, so a record cannot straddle a midnight boundary
        // and land under a new-month day key in a stale-month
        // ledger. The `_at` variant is the seam: the test reads
        // through the same seam, so its own capture and the
        // record cannot straddle midnight either.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let today = clock.today();
        let (year, month, _) = today;
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let dry = DryRun::new(false);
        // Backdate the ledger month: the record must roll over
        // to this month under today key, not last month.
        let (past_year, past_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        observer.ledger.month = month_key(past_year, past_month);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.month(), month_key(year, month).as_str());
        assert_eq!(observer.spent_today_at(today).0, 10);
        assert!(
            observer
                .ledger
                .days
                .contains_key(&day_key_from_civil(year, month, today.2))
        );
        // The seam takes the caller date directly: a second
        // record through it lands under the same key.
        observer
            .record_spend_inner_at(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 5,
                    output: 0,
                },
                today,
            )
            .unwrap();
        assert_eq!(observer.spent_today_at(today).0, 15);
        // The commit path threads the same date: the committed
        // spend lands under today key too.
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
            )
            .unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_today_at(today).0, 115);
    }

    #[test]
    fn pinned_clock_makes_live_paths_read_the_pinned_date() {
        // The injection itself: with a fixed date pinned, a live
        // path reads that date, not the clock — a record lands
        // under the pinned day key even though the pinned date
        // is not today.
        let _clock = PinnedToday::pin_at((2026, 2, 15));
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_today_at((2026, 2, 15)).0, 10);
        assert!(
            observer
                .ledger
                .days
                .contains_key(&day_key_from_civil(2026, 2, 15))
        );
    }

    #[test]
    fn pin_unless_pinned_keeps_the_active_pin() {
        // A helper that pins only when no pin is active keeps
        // the caller's instant: with a fixed date pinned, it
        // takes no new pin and the readers still see that date;
        // with no pin active, it pins the live instant instead.
        let outer = PinnedToday::pin_at((2026, 2, 15));
        let before = pinned_now();
        assert!(PinnedToday::pin_unless_pinned().is_none());
        assert_eq!(pinned_now(), before);
        assert_eq!(today_utc(), (2026, 2, 15));
        drop(outer);
        assert!(pinned_now().is_none());
        let inner = PinnedToday::pin_unless_pinned();
        assert!(inner.is_some());
        assert!(pinned_now().is_some());
    }

    #[test]
    fn civil_from_days_pins_known_dates() {
        // The epoch is day zero, and every day number round-trips
        // through its civil date and back through the `time`
        // crate — 19_782 is the 2024 leap day, the Feb-29 path of
        // the leap term.
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(20_454), (2026, 1, 1));
        for days in [1, 365, 19_782, 20_454, 20_499, 21_000, 60_000] {
            let (year, month, day) = civil_from_days(days);
            let date = time::Date::from_calendar_date(
                year as i32,
                time::Month::try_from(month as u8).unwrap(),
                day as u8,
            )
            .unwrap();
            assert_eq!((date.to_julian_day() - UNIX_EPOCH_JULIAN_DAY) as i64, days);
        }
    }

    #[test]
    fn allowance_is_none_when_uncapped() {
        let dir = tmpdir();
        let observer = observer_in(dir.path(), ObserverSettings::default());
        assert_eq!(observer.daily_allowance_tokens(), None);
        assert_eq!(observer.daily_allowance_micros(), None);
        assert!(observer.is_unlimited());
    }

    #[test]
    fn reserve_then_commit_records_actual_spend() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let dry = DryRun::new(false);
        let estimate = TokenUsage {
            input: 1_000,
            output: 500,
        };
        let decision = observer
            .check(BudgetClient::Obs, "test-model", estimate)
            .unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        // The estimate is held while the unit runs.
        assert_eq!(observer.reserved(), (1_500, 2_000));
        let cost = observer.commit(reservation.id, estimate, &dry).unwrap();
        // 1000 input at 1.00 + 500 output at 2.00 per million:
        // 1000 + 1000 micro-dollars.
        assert_eq!(cost, 2_000);
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today(), (1_500, 2_000));
    }

    #[test]
    fn check_action_unit_reserves_the_configured_estimate() {
        let dir = tmpdir();
        let mut settings = settings(300_000, 3_000_000_000);
        settings.action_unit_model = "test-model".to_string();
        settings.action_unit_estimate_input_tokens = 1_000;
        settings.action_unit_estimate_output_tokens = 500;
        let mut observer = observer_in(dir.path(), settings);
        let dry = DryRun::new(false);
        assert_eq!(
            observer.action_unit_estimate(),
            TokenUsage {
                input: 1_000,
                output: 500
            }
        );
        let decision = observer.check_action_unit().unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        assert_eq!(reservation.client, BudgetClient::Obs);
        assert_eq!(observer.reserved(), (1_500, 2_000));
        observer
            .commit(reservation.id, observer.action_unit_estimate(), &dry)
            .unwrap();
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today(), (1_500, 2_000));
    }

    #[test]
    fn check_action_unit_without_estimate_holds_nothing() {
        // No model, no estimate: the reservation is taken but
        // holds nothing, and committing it records no spend.
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer.check_action_unit().unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        assert_eq!(observer.reserved(), (0, 0));
        observer
            .commit(reservation.id, observer.action_unit_estimate(), &dry)
            .unwrap();
        assert_eq!(observer.spent_today(), (0, 0));
    }

    #[test]
    fn check_action_unit_fails_closed_for_an_unpriced_model() {
        // A nonzero estimate for a model with no price cannot be
        // accounted: the check errors instead of reserving
        // unpriced spend. (The config refuses this combination
        // at load; settings built without it hit the same wall
        // here.)
        let dir = tmpdir();
        let mut settings = settings(300_000, 3_000_000_000);
        settings.action_unit_model = "unpriced".to_string();
        settings.action_unit_estimate_input_tokens = 100;
        let mut observer = observer_in(dir.path(), settings);
        assert!(observer.check_action_unit().is_err());
    }

    #[test]
    fn check_action_unit_exhausted_when_month_spent() {
        // The month cap is checked first: spend past it reads as
        // exhaustion even with a zero estimate, before the day
        // allowance is consulted.
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 200,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer.check_action_unit().unwrap();
        assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
    }

    #[test]
    fn commit_grader_estimate_is_atomic_spend_row_and_reservation() {
        // Spend, attribution row and reservation release land
        // in one save: a failed save commits nothing, keeps
        // the reservation, and records no row — the caller
        // never reports committed spend as not metered, and a
        // retry cannot charge twice.
        let dir = tmpdir();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let mut cfg = settings(300_000, 3_000_000_000);
        cfg.budget_file = sub.join("budget.json").to_str().unwrap().to_string();
        cfg.action_unit_estimate_input_tokens = 100;
        let queue = dir.path().join("queue.json");
        let live = DryRun::new(false);
        let mut observer = Observer::initialize(&cfg, queue.to_str().unwrap(), &live).unwrap();
        let reservation = match observer.check_grader("test-model").unwrap() {
            Some(BudgetDecision::Proceed(reservation)) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        // Break the ledger path: the settlement save fails.
        fs::remove_dir_all(&sub).unwrap();
        assert!(
            observer
                .commit_grader_estimate(reservation.id, "foo", "test-model", &live)
                .is_err()
        );
        assert_eq!(observer.reserved(), (100, 100), "reservation kept");
        assert_eq!(observer.spent_today(), (0, 0), "no spend committed");
        assert!(
            observer.snapshot().attribution_today.is_empty(),
            "no attribution row committed"
        );

        // Success lands exactly once: spend and row together,
        // reservation released, a second settle of the same
        // reservation charges nothing more.
        let dir = tmpdir();
        let mut cfg = settings(300_000, 3_000_000_000);
        cfg.action_unit_estimate_input_tokens = 100;
        let mut observer = observer_in(dir.path(), cfg);
        let reservation = match observer.check_grader("test-model").unwrap() {
            Some(BudgetDecision::Proceed(reservation)) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        // Attribution failure (unpriced grader model) rolls
        // the whole settlement back: no spend, no row, the
        // reservation still held for the real settle below.
        assert!(
            observer
                .commit_grader_estimate(reservation.id, "foo", "unpriced-model", &live)
                .is_err()
        );
        assert_eq!(
            observer.spent_today(),
            (0, 0),
            "attribution failure commits no spend"
        );
        assert_eq!(observer.reserved(), (100, 100), "reservation kept");
        assert!(observer.snapshot().attribution_today.is_empty());
        let cost = observer
            .commit_grader_estimate(reservation.id, "foo", "test-model", &live)
            .unwrap();
        assert!(cost > 0);
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today().0, 100);
        let rows = observer.snapshot().attribution_today;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].package, "foo");
        assert_eq!(rows[0].step, "daemon-grader");
        assert!(
            observer
                .commit_grader_estimate(reservation.id, "foo", "test-model", &live)
                .is_err(),
            "settled reservation never charges twice"
        );
        assert_eq!(observer.spent_today().0, 100);
    }

    #[test]
    fn check_grader_zero_estimate_refuses_a_degraded_ledger() {
        // A zero estimate reserves and records nothing, but a
        // fresh grader still needs budget eligibility: a ledger
        // that cannot account spend refuses the grade instead of
        // letting it run unmetered.
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        observer.degraded = Some(BudgetError("ledger unavailable".to_string()));
        assert!(observer.check_grader("unpriced-grader").is_err());
        assert_eq!(observer.reserved(), (0, 0));
    }

    #[test]
    fn check_grader_zero_estimate_refuses_over_cap_spend() {
        // Already-over-cap month spend refuses a zero-estimate
        // fresh grader, token cap and money cap alike: the zero
        // price waives the reservation, not the eligibility.
        let dry = DryRun::new(false);
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 200,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer.check_grader("unpriced-grader").unwrap();
        assert!(
            matches!(decision, Some(BudgetDecision::BudgetExhausted { .. })),
            "zero estimate over the token cap: {decision:?}"
        );
        assert_eq!(observer.reserved(), (0, 0));

        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, 100));
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 200,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer.check_grader("unpriced-grader").unwrap();
        assert!(
            matches!(decision, Some(BudgetDecision::BudgetExhausted { .. })),
            "zero estimate over the money cap: {decision:?}"
        );
        assert_eq!(observer.reserved(), (0, 0));
    }

    #[test]
    fn check_grader_zero_estimate_throttles_over_the_day_allowance() {
        // Day allowance spent past its bound throttles a
        // zero-estimate fresh grader like any other check.
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let allowance = observer.daily_allowance_tokens().unwrap();
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: allowance + 1,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer.check_grader("unpriced-grader").unwrap();
        assert!(
            matches!(decision, Some(BudgetDecision::Throttled { .. })),
            "zero estimate over the day allowance: {decision:?}"
        );
        assert_eq!(observer.reserved(), (0, 0));
    }

    #[test]
    fn check_grader_zero_estimate_needs_no_price_and_holds_nothing() {
        // Eligible zero estimate: no grader price is required,
        // no reservation is held, and no spend is recorded.
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let decision = observer.check_grader("unpriced-grader").unwrap();
        assert!(decision.is_none(), "eligible zero estimate: {decision:?}");
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today(), (0, 0));
    }

    #[test]
    fn check_reads_month_spend_from_the_captured_today() {
        // The budget check captures today once: the month spend it
        // gates on is computed from that same today, so a
        // month-boundary tick between the capture and the spend
        // read cannot zero the month and hide the spent cap. The
        // clock is pinned to the last day of the month with the
        // month cap already spent, and armed to tick a day on
        // every read, so the next midnight — a month boundary —
        // falls inside the check, between its capture and its
        // spend read: a re-read there would see February and read
        // zero month spend, so the spent cap would not refuse.
        // The check must refuse on the month cap.
        let dir = tmpdir();
        let _clock = PinnedToday::pin_at((2026, 1, 31));
        let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_in_current_month(), (100, 100));
        let decision = {
            let _tick = PinnedTick::arm(86_400);
            observer
                .check(
                    BudgetClient::Obs,
                    "test-model",
                    TokenUsage {
                        input: 1,
                        output: 0,
                    },
                )
                .unwrap()
        };
        assert!(
            matches!(decision, BudgetDecision::BudgetExhausted { .. }),
            "expected BudgetExhausted at the month boundary, got {decision:?}"
        );
    }

    #[test]
    fn degraded_observer_refuses_commit_before_touching_the_reservation() {
        let dir = tmpdir();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let settings = ObserverSettings {
            budget_file: sub.join("budget.json").to_str().unwrap().to_string(),
            ..settings(300_000, 3_000_000_000)
        };
        let queue = dir.path().join("queue.json");
        let live = DryRun::new(false);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
            )
            .unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        // Break the ledger path: the next save fails and degrades
        // the observer.
        fs::remove_dir_all(&sub).unwrap();
        assert!(observer.save(&live).is_err());
        // Commit refuses before touching the reservation: the hold
        // stays, and no spend is recorded.
        assert!(
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 100,
                        output: 0
                    },
                    &live
                )
                .is_err()
        );
        assert_eq!(observer.reserved(), (100, 100));
        assert_eq!(observer.spent_today(), (0, 0));
        // Checks refuse too, like the other mutating paths.
        assert!(
            observer
                .check(
                    BudgetClient::Obs,
                    "test-model",
                    TokenUsage {
                        input: 1,
                        output: 0,
                    },
                )
                .is_err()
        );
    }

    #[test]
    fn release_frees_the_reservation_without_spend() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let decision = observer
            .check(
                BudgetClient::Gitea,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
            )
            .unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        assert!(observer.release(reservation.id));
        assert!(!observer.release(reservation.id));
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_today(), (0, 0));
    }

    #[test]
    fn day_allowance_spent_throttles_until_tomorrow() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let allowance = observer.daily_allowance_tokens().unwrap();
        // Spend the whole day allowance (the money cap is large
        // enough not to bind: 1.00/micro per token at these prices
        // stays far under the money allowance).
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: allowance,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(matches!(decision, BudgetDecision::Throttled { .. }));
    }

    #[test]
    fn month_cap_spent_signals_budget_exhausted() {
        let dir = tmpdir();
        // A token cap of 1000: spending the whole cap in one day
        // must read as month exhaustion (checked first), not
        // throttling.
        let mut observer = observer_in(dir.path(), settings(1_000, u64::MAX / 2));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1_000,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
    }

    #[test]
    fn money_cap_spent_signals_budget_exhausted() {
        let dir = tmpdir();
        // Money cap 1,000,000 micros: 1,000,000,000 input tokens
        // at 1.00 per million cost exactly 1,000,000 micros.
        let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, 1_000_000));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1_000_000_000,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
    }

    #[test]
    fn second_dry_writer_fails_without_clobbering_shadow_spend() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(true);
        let mut daemon =
            Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert!(daemon.is_shadow());
        daemon
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let shadow = dir.path().join("budget.json.dry-run");
        let before = fs::read_to_string(&shadow).unwrap();
        assert!(before.contains("10"), "{before}");
        let second = Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry);
        assert!(second.is_err(), "second dry writer must fail on the lock");
        assert_eq!(fs::read_to_string(&shadow).unwrap(), before);
        assert!(!dir.path().join("budget.json").exists());
    }

    #[test]
    fn ensure_live_ledger_discards_shadow_spend() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(true);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_today().0, 10);
        let live = DryRun::new(false);
        observer.ensure_live_ledger(&live).unwrap();
        assert!(!observer.is_shadow());
        assert_eq!(observer.spent_today().0, 0, "shadow spend is discarded");
        assert!(dir.path().join("budget.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_shadow_ledger_refuses_status_preview() {
        // A dangling shadow over a present live ledger must not
        // preview live spend labelled as shadow.
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let live = DryRun::new(false);
        Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("gone.json"),
            dir.path().join("budget.json.dry-run"),
        )
        .unwrap();
        let err =
            Observer::load_readonly_for_mode(&settings, queue.to_str().unwrap(), true).unwrap_err();
        assert!(
            err.0.contains("does not resolve to a regular file"),
            "{}",
            err.0
        );
        assert!(err.0.contains("budget.json.dry-run"), "{}", err.0);
    }

    #[cfg(unix)]
    #[test]
    fn shadow_ledger_symlink_to_live_refuses_status_preview() {
        // A shadow symlink with a valid target aliases the
        // live ledger: status must refuse it like the writer
        // seeding does, never report live spend as shadow.
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let live = DryRun::new(false);
        Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("budget.json"),
            dir.path().join("budget.json.dry-run"),
        )
        .unwrap();
        let err =
            Observer::load_readonly_for_mode(&settings, queue.to_str().unwrap(), true).unwrap_err();
        assert!(err.0.contains("budget.json.dry-run"), "{}", err.0);
        assert!(err.0.contains("not a regular file"), "{}", err.0);
    }

    #[test]
    fn rebind_to_live_releases_the_shadow_writer_lock() {
        // A dry writer that rebinds to live no longer owns
        // the preview: the next dry writer must acquire the
        // shadow lock while this observer still lives.
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(true);
        let mut observer =
            Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert!(
            Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).is_err(),
            "the running dry writer excludes a second one"
        );
        observer.ensure_live_ledger(&DryRun::new(false)).unwrap();
        assert!(!observer.is_shadow());
        let next =
            Observer::initialize_for_writer(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert!(next.is_shadow());
    }

    #[cfg(unix)]
    #[test]
    fn dangling_live_ledger_refuses_initialize() {
        // A dangling live ledger is not a missing one: no fresh
        // zero-spend ledger may replace it.
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let ledger = dir.path().join("budget.json");
        std::os::unix::fs::symlink(dir.path().join("gone.json"), &ledger).unwrap();
        let settings = settings(300_000, 3_000_000_000);
        let live = DryRun::new(false);
        let err = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap_err();
        assert!(
            err.0.contains("does not resolve to a regular file"),
            "{}",
            err.0
        );
        assert!(
            ledger.symlink_metadata().unwrap().file_type().is_symlink(),
            "the dangling symlink must survive the refused initialize"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dangling_live_ledger_refuses_ensure_live_rebind() {
        // Shadow spend rebinds to the live ledger at the live
        // gate; a dangling live ledger refuses the rebind
        // instead of reading as no live spend yet.
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(true);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
        std::os::unix::fs::symlink(dir.path().join("gone.json"), dir.path().join("budget.json"))
            .unwrap();
        let live = DryRun::new(false);
        let err = observer.ensure_live_ledger(&live).unwrap_err();
        assert!(
            err.0.contains("does not resolve to a regular file"),
            "{}",
            err.0
        );
        assert!(observer.is_shadow(), "a refused rebind stays on shadow");
    }

    #[test]
    fn budget_file_ending_in_shadow_suffix_is_refused() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let mut settings = settings(300_000, 3_000_000_000);
        settings.budget_file = dir
            .path()
            .join("budget.json.dry-run")
            .to_str()
            .unwrap()
            .to_string();
        for dry in [DryRun::new(true), DryRun::new(false)] {
            let err = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap_err();
            assert!(err.0.contains(".dry-run"), "{}", err.0);
        }
    }

    #[test]
    fn missing_ledger_fails_closed() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(false);
        // No initialize: the ledger does not exist.
        let error = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap_err();
        assert!(error.0.contains("cannot read budget ledger"));
    }

    #[test]
    fn unreadable_ledger_fails_closed() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let ledger = dir.path().join("budget.json");
        fs::write(&ledger, "{not json").unwrap();
        let dry = DryRun::new(false);
        let error = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap_err();
        assert!(error.0.contains("invalid budget ledger"));
        // Initialize refuses to overwrite it, too: a corrupt ledger
        // is never silently reset to zero.
        assert!(Observer::initialize(&settings, queue.to_str().unwrap(), &dry).is_err());
    }

    #[test]
    fn ledger_persists_across_loads() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(false);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
        observer
            .record_spend(
                BudgetClient::Repology,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        drop(observer);
        let reloaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert_eq!(reloaded.spent_today(), (10, 10));
    }

    #[test]
    fn ledger_fingerprint_binds_in_ledger_identity_not_only_path() {
        let dir = crate::test_support::test_tempdir().unwrap();
        let queue = dir.path().join("queue.json");
        let dry = DryRun::new(false);
        let mut first =
            Observer::initialize(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
        first.ensure_live_ledger(&dry).unwrap();
        let before = first.ledger_fingerprint().unwrap();
        // Replacing the ledger at the same path must change the
        // fingerprint: replay keys bind the ledger itself.
        std::fs::remove_file(first.path()).unwrap();
        let second =
            Observer::initialize(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
        assert_ne!(before, second.ledger_fingerprint().unwrap());
        // A legacy ledger without identity migrates once and then
        // keeps that identity across reloads.
        let path = second.path().to_path_buf();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&text).unwrap();
        value.as_object_mut().unwrap().remove("identity");
        std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
        let mut legacy =
            Observer::load(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
        legacy.ensure_live_ledger(&dry).unwrap();
        let migrated = legacy.ledger_fingerprint().unwrap();
        let reloaded =
            Observer::load(&settings(1000, 1000), queue.to_str().unwrap(), &dry).unwrap();
        assert_eq!(migrated, reloaded.ledger_fingerprint().unwrap());
        assert!(std::fs::read_to_string(&path).unwrap().contains("identity"));
    }

    #[test]
    fn month_rollover_is_persisted_on_load() {
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let dry = DryRun::new(false);
        // A ledger from last month, with spend in it.
        let (year, month, _) = clock.today();
        let (last_year, last_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        let last = month_key(last_year, last_month);
        let ledger = dir.path().join("budget.json");
        fs::write(
            &ledger,
            format!(
                "{{\"version\": 1, \"month\": \"{last}\", \"days\": {{\"{last}-01\": {{\"clients\": {{\"obs\": {{\"input_tokens\": 10, \"output_tokens\": 0, \"cost_micros\": 10}}}}}}}}}}"
            ),
        )
        .unwrap();
        let loaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert_eq!(loaded.month(), month_key(year, month));
        assert_eq!(loaded.spent_in_current_month(), (0, 0));
        drop(loaded);
        // A crash before the next save must not resurrect the stale
        // month: the rollover was persisted by the load itself.
        let reloaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert_eq!(reloaded.month(), month_key(year, month));
        assert_eq!(reloaded.spent_in_current_month(), (0, 0));
    }

    #[test]
    fn live_check_rolls_over_a_stale_month() {
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
        let dry = DryRun::new(false);
        // Spend the whole month cap, then move the ledger back a
        // month: without a rollover the next check would read the
        // old spend against the new month and refuse.
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_in_current_month(), (100, 100));
        let (year, month, _) = clock.today();
        let (prev_year, prev_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        observer.ledger.month = month_key(prev_year, prev_month);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(matches!(decision, BudgetDecision::Proceed(_)));
        assert_eq!(observer.month(), month_key(year, month));
        assert_eq!(observer.spent_in_current_month(), (0, 0));
        // The next save persists the rolled-over ledger: a reload
        // reads the new month, not the stale one.
        observer.save(&dry).unwrap();
        drop(observer);
        let reloaded = Observer::load(
            &settings(100, 1_000_000_000),
            dir.path().join("queue.json").to_str().unwrap(),
            &dry,
        )
        .unwrap();
        assert_eq!(reloaded.month(), month_key(year, month));
        assert_eq!(reloaded.spent_in_current_month(), (0, 0));
    }

    #[test]
    fn corrupt_ledger_month_fails_closed_on_live_paths() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(100, 1_000_000_000));
        let dry = DryRun::new(false);
        observer.ledger.month = "not-a-month".to_string();
        assert!(
            observer
                .check(
                    BudgetClient::Obs,
                    "test-model",
                    TokenUsage {
                        input: 1,
                        output: 0,
                    },
                )
                .is_err()
        );
        assert!(
            observer
                .record_spend(
                    BudgetClient::Obs,
                    "test-model",
                    TokenUsage {
                        input: 1,
                        output: 0,
                    },
                    &dry,
                )
                .is_err()
        );
        // Load refuses a ledger file with a corrupt month too —
        // a bad month never triggers a spend-resetting rollover.
        let ledger = BudgetLedger {
            version: BUDGET_LEDGER_VERSION,
            identity: String::new(),
            month: "2026-13".to_string(),
            days: BTreeMap::new(),
            carries: BTreeMap::new(),
            pending_charges: BTreeSet::new(),
        };
        fs::write(
            observer.path(),
            serde_json::to_string_pretty(&ledger).unwrap(),
        )
        .unwrap();
        assert!(
            Observer::load(
                &settings(100, 1_000_000_000),
                dir.path().join("queue.json").to_str().unwrap(),
                &dry,
            )
            .is_err()
        );
    }

    #[test]
    fn interleaved_spend_records_keep_both_writes() {
        // Two writers on one ledger: the second loads before the
        // first saves, so its guarded save refuses, reloads, and
        // re-applies — both spends land, none is erased.
        let dir = tmpdir();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut first = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
        let mut second = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
        let live = DryRun::new(false);
        let tokens = TokenUsage {
            input: 100,
            output: 0,
        };
        assert_eq!(
            first
                .record_spend(BudgetClient::Obs, "test-model", tokens, &live)
                .unwrap(),
            100
        );
        assert_eq!(
            second
                .record_spend(BudgetClient::Obs, "test-model", tokens, &live)
                .unwrap(),
            100
        );
        let reloaded =
            Observer::load(&settings(10_000_000, 50_000_000_000), queue_path, &live).unwrap();
        assert_eq!(reloaded.spent_in_current_month(), (200, 200));
    }

    #[test]
    fn interleaved_external_metered_records_keep_both_writes() {
        // The `record-tokens` writer against the daemon's retained
        // observer: the same interleaving, the same
        // reload-and-reapply — both spends land.
        let dir = tmpdir();
        let queue_path = dir.path().join("queue.json");
        let queue_path = queue_path.to_str().unwrap();
        let mut first = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
        let mut second = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
        let live = DryRun::new(false);
        let split = TokenSplit {
            input: 100,
            output: 0,
            cache_read: 0,
            cache_write: 0,
        };
        assert_eq!(
            first
                .record_external_metered("foo", "updating", "muse", "test-model", split, &live)
                .unwrap(),
            100
        );
        assert_eq!(
            second
                .record_external_metered("foo", "updating", "muse", "test-model", split, &live)
                .unwrap(),
            100
        );
        let reloaded =
            Observer::load(&settings(10_000_000, 50_000_000_000), queue_path, &live).unwrap();
        assert_eq!(reloaded.spent_in_current_month(), (200, 200));
    }

    #[test]
    fn save_refuses_a_moved_ledger() {
        // A save from a stale load never overwrites the other
        // writer's spend: it fails, and the refusal does not
        // degrade the observer — only a real IO failure does —
        // so the next record still goes through, via
        // reload-and-reapply.
        let dir = tmpdir();
        let mut first = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
        let mut second = observer_in(dir.path(), settings(10_000_000, 50_000_000_000));
        let live = DryRun::new(false);
        first
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &live,
            )
            .unwrap();
        assert!(second.save(&live).is_err());
        assert_eq!(
            second
                .record_spend(
                    BudgetClient::Obs,
                    "test-model",
                    TokenUsage {
                        input: 100,
                        output: 0,
                    },
                    &live,
                )
                .unwrap(),
            100
        );
    }

    #[test]
    fn commit_keeps_the_reservation_when_accounting_fails() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        assert_eq!(observer.reserved(), (10, 10));
        // Drop the model's price: the commit can no longer account
        // the actual spend, so it must fail without dropping the hold.
        let mut unpriced = settings(1_000_000, 1_000_000_000);
        unpriced.model_prices.clear();
        observer.update_settings(unpriced);
        assert!(
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 5,
                        output: 0,
                    },
                    &dry,
                )
                .is_err()
        );
        assert_eq!(observer.reserved(), (10, 10));
        // The price returns: the same reservation still commits.
        observer.update_settings(settings(1_000_000, 1_000_000_000));
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 5,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 5);
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_in_current_month(), (5, 5));
    }

    #[test]
    fn commit_changes_nothing_when_accounting_fails_after_rollover() {
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        // Spend in the current month first, so the ledger has days
        // a rollover would clear.
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        // Move the ledger back a month and plant an expired hold:
        // the commit's rollover would clear the days and the prune
        // would drop the hold, so a failed commit must restore both.
        let (year, month, _) = clock.today();
        let (prev_year, prev_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        let stale = month_key(prev_year, prev_month);
        observer.ledger.month = stale.clone();
        observer.reservations.push(Reservation {
            id: 999,
            client: BudgetClient::Obs,
            model: "test-model".to_string(),
            estimate: TokenUsage {
                input: 0,
                output: 0,
            },
            estimate_micros: 0,
            created_secs: now_unix().saturating_sub(RESERVATION_TTL_SECS + 1),
        });
        // Drop the model's price: the commit can no longer account
        // the actual spend, so it must fail with the ledger still
        // on the stale month, its days intact, and both holds kept.
        let mut unpriced = settings(1_000_000, 1_000_000_000);
        unpriced.model_prices.clear();
        observer.update_settings(unpriced);
        assert!(
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 5,
                        output: 0,
                    },
                    &dry,
                )
                .is_err()
        );
        assert_eq!(observer.month(), stale);
        // The raw sum, not the guarded read: the ledger month is
        // deliberately stale here, so the guarded read is (0, 0) —
        // this pins the failed commit left the stale days intact.
        assert_eq!(observer.spent_this_month(), (100, 100));
        assert_eq!(observer.reserved(), (10, 10));
        assert!(observer.reservations.iter().any(|r| r.id == 999));
        // The price returns: the same reservation still commits —
        // and the rollover it performs now stands.
        observer.update_settings(settings(1_000_000, 1_000_000_000));
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 5,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 5);
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.month(), month_key(year, month));
        assert_eq!(observer.spent_in_current_month(), (5, 5));
    }

    #[test]
    fn commit_keeps_the_reservation_when_the_save_fails() {
        let dir = tmpdir();
        let sub = dir.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let settings = ObserverSettings {
            budget_file: sub.join("budget.json").to_str().unwrap().to_string(),
            ..settings(300_000, 3_000_000_000)
        };
        let queue = dir.path().join("queue.json");
        let live = DryRun::new(false);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
            )
            .unwrap();
        let reservation = match decision {
            BudgetDecision::Proceed(reservation) => reservation,
            other => panic!("expected Proceed, got {other:?}"),
        };
        assert_eq!(observer.reserved(), (100, 100));
        // Break the ledger path after the reservation is held:
        // the commit's save fails.
        fs::remove_dir_all(&sub).unwrap();
        assert!(
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 100,
                        output: 0
                    },
                    &live
                )
                .is_err()
        );
        // The reservation is still held — its estimate still
        // counts — and no spend is recorded: a failed commit
        // changes nothing but degrading the observer.
        assert_eq!(observer.reserved(), (100, 100));
        assert_eq!(observer.spent_today(), (0, 0));
        // The observer is degraded: a retry refuses, like the
        // other mutating paths, and the hold stays.
        assert!(
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 100,
                        output: 0
                    },
                    &live
                )
                .is_err()
        );
        assert_eq!(observer.reserved(), (100, 100));
        assert_eq!(observer.spent_today(), (0, 0));
    }

    #[test]
    fn commit_records_the_spend_when_the_reservation_expired() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        assert_eq!(observer.reserved(), (10, 10));
        // Age the reservation past the 1-hour lease, as a unit
        // that ran long would: the commit must record the spend
        // instead of erroring, and the batch continues.
        let aged = observer
            .reservations
            .iter_mut()
            .find(|r| r.id == reservation.id)
            .expect("reservation just granted");
        aged.created_secs = now_unix().saturating_sub(RESERVATION_TTL_SECS + 1);
        // The dispatcher passes the estimate as the actual spend.
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 10);
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_in_current_month(), (10, 10));
        assert!(observer.reservations.is_empty());
    }

    #[test]
    fn prune_expired_reservations_uses_the_callers_instant() {
        let dir = tmpdir();
        let _clock = PinnedToday::pin();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let now = pinned_now().expect("clock pinned");
        // A hold granted TTL+1 seconds ago is expired at the
        // pinned now, but not yet one second earlier: the prune
        // must judge by the instant it is given, not by a clock
        // read of its own — with its own read it would drop the
        // hold on the first call.
        observer.reservations.push(Reservation {
            id: 1,
            client: BudgetClient::Obs,
            model: "test-model".to_string(),
            estimate: TokenUsage {
                input: 10,
                output: 0,
            },
            estimate_micros: 10,
            created_secs: now.saturating_sub(RESERVATION_TTL_SECS + 1),
        });
        observer.prune_expired_reservations(now.saturating_sub(2));
        assert_eq!(observer.reservations.len(), 1);
        observer.prune_expired_reservations(now);
        assert!(observer.reservations.is_empty());
    }

    #[test]
    fn commit_at_the_exact_lease_boundary_takes_the_expired_path() {
        let dir = tmpdir();
        let _clock = PinnedToday::pin();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        // Age the hold to exactly the lease: at the pinned now it
        // is expired, and the flag and the prune must agree on
        // that — the spend is recorded on the expired path and
        // the hold is gone.
        let now = pinned_now().expect("clock pinned");
        let aged = observer
            .reservations
            .iter_mut()
            .find(|r| r.id == reservation.id)
            .expect("reservation just granted");
        aged.created_secs = now.saturating_sub(RESERVATION_TTL_SECS);
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 10);
        assert_eq!(observer.reserved(), (0, 0));
        assert_eq!(observer.spent_in_current_month(), (10, 10));
        assert!(observer.reservations.is_empty());
    }

    #[test]
    fn commit_still_errors_for_a_reservation_that_never_existed() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let error = observer
            .commit(
                999,
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap_err();
        assert_eq!(error.to_string(), "budget error: no such reservation: 999");
        assert_eq!(observer.spent_in_current_month(), (0, 0));
    }

    #[test]
    fn commit_expired_reservation_logs_the_lease_expiry() {
        // The visibility half, pinned on the bytes: there is no
        // in-process stderr capture in std, so run the spend test
        // above in a child process — the test binary itself — and
        // assert its stderr carries the lease-expiry line. The child
        // runs exactly one test (--exact, qualified name) with
        // output uncaptured, so the line reaches its stderr.
        let out = crate::test_support::run_child_test(
            "observer::tests::commit_records_the_spend_when_the_reservation_expired",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("budget reservation 1 expired"),
            "stderr was: {stderr}"
        );
        assert!(stderr.contains("(lease 3600s)"), "stderr was: {stderr}");
        assert!(
            stderr.contains("recorded 10 micro-dollars of spend for obs model test-model"),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn commit_records_actual_spend_above_the_estimate() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        // The unit spent twice its estimate; the commit records
        // the actual spend, and the overshoot is logged.
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 20,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 20);
        assert_eq!(observer.spent_in_current_month(), (20, 20));
    }

    #[test]
    fn commit_estimate_records_the_configured_estimate() {
        // The unmetered path: no live executor reports usage yet,
        // so the commit records the configured action-unit
        // estimate as the spend — the observer owns that fallback,
        // not the caller.
        let dir = tmpdir();
        let mut s = settings(1_000_000, 1_000_000_000);
        s.action_unit_model = "test-model".to_string();
        s.action_unit_estimate_input_tokens = 20;
        s.action_unit_estimate_output_tokens = 10;
        let mut observer = observer_in(dir.path(), s);
        let dry = DryRun::new(false);
        let BudgetDecision::Proceed(reservation) = observer.check_action_unit().unwrap() else {
            panic!("expected a reservation");
        };
        let cost = observer.commit_estimate(reservation.id, &dry).unwrap();
        // 20 input tokens at 1 micro each + 10 output at 2 micros.
        assert_eq!(cost, 40);
        assert_eq!(observer.spent_this_month(), (30, 40));
    }

    #[test]
    fn commit_overshoot_line_names_the_estimate_overrun() {
        // No in-process stderr capture in std: run the spend test
        // above in a child process — the test binary itself — and
        // assert its stderr carries the overshoot line.
        let out = crate::test_support::run_child_test(
            "observer::tests::commit_records_actual_spend_above_the_estimate",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("budget overshoot on commit for reservation 1:"),
            "stderr was: {stderr}"
        );
        assert!(
            stderr.contains(
                "actual 20 tokens (20 micro-dollars) passed the reservation estimate of 10 tokens (10 micro-dollars)"
            ),
            "stderr was: {stderr}"
        );
        assert!(
            !stderr.contains("month token spend"),
            "stderr was: {stderr}"
        );
        assert!(
            !stderr.contains("month money spend"),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn commit_records_spend_past_the_month_token_cap() {
        let dir = tmpdir();
        // Token cap 15: an estimate of 1 still fits the daily
        // allowance at check time, but the unit's actual 20
        // pushes the month to 20, past the cap.
        let mut observer = observer_in(dir.path(), settings(15, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 20,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 20);
        assert_eq!(observer.spent_in_current_month(), (20, 20));
    }

    #[test]
    fn commit_overshoot_line_names_the_month_token_overrun() {
        let out = crate::test_support::run_child_test(
            "observer::tests::commit_records_spend_past_the_month_token_cap",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("budget overshoot on commit for reservation 1:"),
            "stderr was: {stderr}"
        );
        assert!(
            stderr.contains("month token spend 20 passed the cap of 15 tokens by 5"),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn commit_logs_month_overshoot_across_a_month_boundary() {
        // The overshoot log reads the month spend from the
        // commit's captured today: pin at the last day of the
        // month near midnight with the month cap spent by the
        // commit, and arm the clock to tick half an hour on
        // every read, so the next midnight — a month boundary —
        // falls inside the commit, between its capture and the
        // log read: a re-read there would see February and hide
        // the month-overshoot line. The half-hour tick keeps the
        // reservation inside its lease, so the commit takes the
        // normal path, not the expired-lease one.
        let dir = tmpdir();
        let days = time::Date::from_calendar_date(2026, time::Month::January, 31)
            .unwrap()
            .to_julian_day() as i64
            - UNIX_EPOCH_JULIAN_DAY as i64;
        let instant = (days * 86_400 + 23 * 3600 + 45 * 60) as u64;
        let _clock = PinnedToday::pin_at_instant(instant);
        let mut observer = observer_in(dir.path(), settings(15, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        let cost = {
            let _tick = PinnedTick::arm(1800);
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 20,
                        output: 0,
                    },
                    &dry,
                )
                .unwrap()
        };
        assert_eq!(cost, 20);
        // Re-pin at the commit's day: the tick moved the pin past
        // the boundary, and the spend must read back in January.
        let _clock = PinnedToday::pin_at((2026, 1, 31));
        assert_eq!(observer.spent_in_current_month(), (20, 20));
    }

    #[test]
    fn commit_overshoot_line_survives_a_month_boundary_tick() {
        // No in-process stderr capture in std: run the spend test
        // above in a child process — the test binary itself — and
        // assert its stderr carries the month-overshoot line.
        let out = crate::test_support::run_child_test(
            "observer::tests::commit_logs_month_overshoot_across_a_month_boundary",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("budget overshoot on commit for reservation 1:"),
            "stderr was: {stderr}"
        );
        assert!(
            stderr.contains("month token spend 20 passed the cap of 15 tokens by 5"),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn commit_records_spend_past_the_month_money_cap() {
        let dir = tmpdir();
        // Money cap 15 micros: an estimate of 1 still fits the
        // daily allowance at check time, but the unit's actual 20
        // costs 20 micros, past the cap.
        let mut observer = observer_in(dir.path(), settings(1_000_000, 15));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 20,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 20);
        assert_eq!(observer.spent_in_current_month(), (20, 20));
    }

    #[test]
    fn commit_overshoot_line_names_the_month_money_overrun() {
        let out = crate::test_support::run_child_test(
            "observer::tests::commit_records_spend_past_the_month_money_cap",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("budget overshoot on commit for reservation 1:"),
            "stderr was: {stderr}"
        );
        assert!(
            stderr.contains("month money spend 20 passed the cap of 15 micro-dollars by 5"),
            "stderr was: {stderr}"
        );
    }

    #[test]
    fn commit_within_estimate_and_cap_logs_nothing() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        let cost = observer
            .commit(
                reservation.id,
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cost, 10);
        assert_eq!(observer.spent_in_current_month(), (10, 10));
    }

    #[test]
    fn commit_within_estimate_and_cap_logs_no_overshoot() {
        let out = crate::test_support::run_child_test(
            "observer::tests::commit_within_estimate_and_cap_logs_nothing",
        );
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains("budget overshoot"), "stderr was: {stderr}");
    }

    #[test]
    fn check_token_exhaustion_reason_names_the_overshoot() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(15, u64::MAX / 2));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::BudgetExhausted { reason } = decision else {
            panic!("expected BudgetExhausted, got {decision:?}");
        };
        assert!(
            reason.contains(
                "month token budget spent: 20 of 15 tokens accounted for (overshoot 5 tokens)"
            ),
            "reason was: {reason}"
        );
    }

    #[test]
    fn check_money_exhaustion_reason_names_the_overshoot() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, 15));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::BudgetExhausted { reason } = decision else {
            panic!("expected BudgetExhausted, got {decision:?}");
        };
        assert!(
            reason.contains("month money budget spent: 20 of 15 micro-dollars accounted for (overshoot 5 micro-dollars)"),
            "reason was: {reason}"
        );
    }

    #[test]
    fn expired_reservations_stop_counting_and_are_pruned() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        let now = now_unix();
        // A hold granted over an hour ago: leaked, expired.
        observer.reservations.push(Reservation {
            id: 99,
            client: BudgetClient::Obs,
            model: "test-model".to_string(),
            estimate: TokenUsage {
                input: 40,
                output: 0,
            },
            estimate_micros: 40,
            created_secs: now - RESERVATION_TTL_SECS - 1,
        });
        // A live hold still counts; the expired one is pruned by
        // the check and no longer counted.
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(live) = decision else {
            panic!("expected a reservation");
        };
        assert_eq!(observer.reserved(), (10, 10));
        assert_eq!(observer.reservations.len(), 1);
        assert_eq!(observer.reservations[0].id, live.id);
        // The expired hold is gone: committing it fails, the live
        // one still commits.
        assert!(
            observer
                .commit(
                    99,
                    TokenUsage {
                        input: 40,
                        output: 0,
                    },
                    &dry,
                )
                .is_err()
        );
        assert!(
            observer
                .commit(
                    live.id,
                    TokenUsage {
                        input: 10,
                        output: 0,
                    },
                    &dry,
                )
                .is_ok()
        );
    }

    #[test]
    fn update_settings_reloads_caps_and_keeps_ledger_and_reservations() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(1_000_000, 1_000_000_000));
        let dry = DryRun::new(false);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 50,
                    output: 0,
                },
            )
            .unwrap();
        let BudgetDecision::Proceed(reservation) = decision else {
            panic!("expected a reservation");
        };
        // Tighten below spent + held: the next check refuses, the
        // ledger and the held reservation survive the reload.
        observer.update_settings(settings(120, 1_000_000_000));
        assert_eq!(observer.spent_in_current_month(), (100, 100));
        assert_eq!(observer.reserved(), (50, 50));
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(matches!(decision, BudgetDecision::BudgetExhausted { .. }));
        // Loosen again: checks proceed, and the held reservation
        // still commits.
        observer.update_settings(settings(1_000_000, 1_000_000_000));
        let decision = observer
            .check(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 1,
                    output: 0,
                },
            )
            .unwrap();
        assert!(matches!(decision, BudgetDecision::Proceed(_)));
        assert!(
            observer
                .commit(
                    reservation.id,
                    TokenUsage {
                        input: 50,
                        output: 0,
                    },
                    &dry,
                )
                .is_ok()
        );
        assert_eq!(observer.spent_in_current_month(), (150, 150));
    }

    #[test]
    fn ledger_defaults_beside_the_queue_file() {
        let dir = tmpdir();
        let queue = dir.path().join("somewhere").join("queue.json");
        fs::create_dir_all(queue.parent().unwrap()).unwrap();
        let settings = ObserverSettings::default();
        assert_eq!(
            Observer::ledger_path(&settings, queue.to_str().unwrap()),
            queue.parent().unwrap().join("budget.json")
        );
        let configured = ObserverSettings {
            budget_file: "/tmp/elsewhere.json".to_string(),
            ..ObserverSettings::default()
        };
        assert_eq!(
            Observer::ledger_path(&configured, queue.to_str().unwrap()),
            PathBuf::from("/tmp/elsewhere.json")
        );
    }

    #[test]
    fn live_with_unlimited_budget_refuses_to_act() {
        let dir = tmpdir();
        let observer = observer_in(dir.path(), ObserverSettings::default());
        assert!(observer.require_finite_for_live(true).is_err());
        // Report-only and dry-run may run unlimited.
        assert!(observer.require_finite_for_live(false).is_ok());
        // One finite cap is enough: the other dimension stays uncapped.
        let capped = ObserverSettings {
            token_cap: Some(1_000),
            ..ObserverSettings::default()
        };
        let observer = observer_in(dir.path(), capped);
        assert!(observer.require_finite_for_live(true).is_ok());
    }

    #[test]
    fn per_client_spend_with_per_model_pricing() {
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let mut prices = BTreeMap::new();
        prices.insert(
            "cheap".to_string(),
            ModelPrice {
                input_per_million_micros: 100_000,
                output_per_million_micros: 200_000,
            },
        );
        prices.insert(
            "dear".to_string(),
            ModelPrice {
                input_per_million_micros: 5_000_000,
                output_per_million_micros: 15_000_000,
            },
        );
        let settings = ObserverSettings {
            token_cap: Some(u64::MAX / 2),
            money_cap_micros: Some(u64::MAX / 2),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: String::new(),
            action_unit_estimate_input_tokens: 0,
            action_unit_estimate_output_tokens: 0,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        };
        let mut observer = observer_in(dir.path(), settings);
        let dry = DryRun::new(false);
        let cheap = observer
            .record_spend(
                BudgetClient::Obs,
                "cheap",
                TokenUsage {
                    input: 1_000_000,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(cheap, 100_000);
        let dear = observer
            .record_spend(
                BudgetClient::GitHub,
                "dear",
                TokenUsage {
                    input: 0,
                    output: 1_000_000,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(dear, 15_000_000);
        assert_eq!(observer.spent_today(), (2_000_000, 15_100_000));
        // The ledger keeps the clients apart.
        let (year, month, day) = clock.today();
        let day_spend = observer
            .ledger
            .days
            .get(&day_key_from_civil(year, month, day))
            .unwrap();
        assert_eq!(day_spend.clients["obs"].cost_micros, 100_000);
        assert_eq!(day_spend.clients["github"].cost_micros, 15_000_000);
    }

    #[test]
    fn sub_micro_costs_carry_forward_instead_of_truncating() {
        // A cheap model: 100,000 micros per million input tokens, so
        // 5 input tokens cost half a micro-dollar — zero per record
        // without the carry.
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let mut prices = BTreeMap::new();
        prices.insert(
            "cheap".to_string(),
            ModelPrice {
                input_per_million_micros: 100_000,
                output_per_million_micros: 100_000,
            },
        );
        let settings = ObserverSettings {
            token_cap: Some(u64::MAX / 2),
            money_cap_micros: Some(u64::MAX / 2),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: String::new(),
            action_unit_estimate_input_tokens: 0,
            action_unit_estimate_output_tokens: 0,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        };
        let dry = DryRun::new(false);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &dry).unwrap();
        let spend = TokenUsage {
            input: 5,
            output: 0,
        };
        let first = observer
            .record_spend(BudgetClient::Obs, "cheap", spend, &dry)
            .unwrap();
        assert_eq!(first, 0);
        assert_eq!(observer.spent_today(), (5, 0));
        // The half-micro survives a reload: the carry is ledger
        // state, not memory — the next record lands the whole micro.
        drop(observer);
        let mut observer = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
        let second = observer
            .record_spend(BudgetClient::Obs, "cheap", spend, &dry)
            .unwrap();
        // The return is the recorded cost, carry folded in: a
        // recomputation without the carry would have read 0.
        assert_eq!(second, 1);
        assert_eq!(observer.spent_today(), (10, 1));
    }

    #[test]
    fn sub_micro_carry_survives_the_day_boundary() {
        // A remainder left at midnight joins the next day's first
        // record: the carry lives on the ledger, not on a day's
        // entry, so it is not dropped with the old day.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let queue = dir.path().join("queue.json");
        let mut prices = BTreeMap::new();
        prices.insert(
            "cheap".to_string(),
            ModelPrice {
                input_per_million_micros: 100_000,
                output_per_million_micros: 100_000,
            },
        );
        let settings = ObserverSettings {
            token_cap: Some(u64::MAX / 2),
            money_cap_micros: Some(u64::MAX / 2),
            model_prices: prices,
            budget_file: String::new(),
            action_unit_model: String::new(),
            action_unit_estimate_input_tokens: 0,
            action_unit_estimate_output_tokens: 0,
            batch_per_package_estimate_input_tokens: 0,
            batch_per_package_estimate_output_tokens: 0,
        };
        let dry = DryRun::new(false);
        // A ledger whose carry predates today: half a micro-dollar
        // left over from an earlier day's records, no entry today.
        let (year, month, _) = clock.today();
        let ledger = serde_json::json!({
            "version": BUDGET_LEDGER_VERSION,
            "month": month_key(year, month),
            "days": {},
            "carries": {"obs": 500_000},
        });
        let path = Observer::ledger_path(&settings, queue.to_str().unwrap());
        fs::write(&path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
        let mut observer = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
        let spend = TokenUsage {
            input: 5,
            output: 0,
        };
        let cost = observer
            .record_spend(BudgetClient::Obs, "cheap", spend, &dry)
            .unwrap();
        // Half a carried micro plus half a new micro: one whole
        // micro recorded, and the return agrees with the ledger.
        assert_eq!(cost, 1);
        assert_eq!(observer.spent_today(), (5, 1));
    }

    #[test]
    fn unpriced_model_fails_closed() {
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(300_000, 3_000_000_000));
        let dry = DryRun::new(false);
        let error = observer
            .record_spend(
                BudgetClient::Obs,
                "no-such-model",
                TokenUsage {
                    input: 10,
                    output: 0,
                },
                &dry,
            )
            .unwrap_err();
        assert!(error.0.contains("no price configured"));
        // Zero tokens need no price: the collectors' polls record here.
        assert_eq!(
            observer
                .record_spend(BudgetClient::Repology, "", TokenUsage::default(), &dry)
                .unwrap(),
            0
        );
    }

    #[test]
    fn dry_run_records_in_memory_only() {
        let dir = tmpdir();
        let queue = dir.path().join("queue.json");
        let settings = settings(300_000, 3_000_000_000);
        let live = DryRun::new(false);
        let mut observer = Observer::initialize(&settings, queue.to_str().unwrap(), &live).unwrap();
        let dry = DryRun::new(true);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 50,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        // In memory it counts; on disk the ledger is untouched.
        assert_eq!(observer.spent_today(), (50, 50));
        assert!(
            dry.plan()
                .iter()
                .any(|line| line.contains("would: write budget ledger"))
        );
        drop(observer);
        let reloaded = Observer::load(&settings, queue.to_str().unwrap(), &dry).unwrap();
        assert_eq!(reloaded.spent_today(), (0, 0));
    }

    #[test]
    fn credential_sources_name_no_secrets() {
        for client in BudgetClient::all() {
            let source = client.credential_source();
            assert!(!source.is_empty());
            // A name or a file reference, never a value.
            assert!(!source.contains("password="));
        }
        assert_eq!(
            BudgetClient::Obs.credential_source(),
            "env:GEECTL_OBS_USERNAME/GEECTL_OBS_SSH_KEY"
        );
        assert_eq!(
            BudgetClient::Repology.credential_source(),
            "none (public API)"
        );
    }

    #[test]
    fn settings_parse_from_config_text() {
        let cfg = load_config_text(
            "observer:\n  token_cap: 1000000\n  money_cap_micros: 5000000\n  budget_file: /tmp/budget.json\n  prices:\n    - test-model=1.00:2.00\n",
        )
        .unwrap();
        assert_eq!(cfg.observer.token_cap, Some(1_000_000));
        assert_eq!(cfg.observer.money_cap_micros, Some(5_000_000));
        assert_eq!(cfg.observer.budget_file, "/tmp/budget.json");
        assert_eq!(
            cfg.observer.model_prices["test-model"],
            ModelPrice {
                input_per_million_micros: 1_000_000,
                output_per_million_micros: 2_000_000,
            }
        );
    }

    #[test]
    fn snapshot_reports_month_spend_caps_allowance_and_reservations() {
        // The status snapshot is the money control as the view
        // reads it: month spend against the caps, today against
        // the day's allowances, and the live reservations this
        // observer holds — all through the live-path methods, so
        // the view and the gate can never disagree about "spent".
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let dry = DryRun::new(false);
        let mut settings = settings(10_000_000, 50_000_000);
        settings.action_unit_model = "test-model".to_string();
        settings.action_unit_estimate_input_tokens = 100_000;
        settings.action_unit_estimate_output_tokens = 50_000;
        let mut observer = observer_in(dir.path(), settings);
        // One action unit's estimate at test-model's price
        // (1.00 in / 2.00 out per million): 100_000 input micros
        // + 100_000 output micros = 200_000 micros held.
        let decision = observer.check_action_unit().unwrap();
        assert!(matches!(decision, BudgetDecision::Proceed(_)));
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 800_000,
                    output: 400_000,
                },
                &dry,
            )
            .unwrap();
        let today = clock.today();
        let snapshot = observer.snapshot_at(now_unix());
        let (year, month, _) = today;
        assert_eq!(snapshot.month, month_key(year, month));
        // Recorded: 800_000 in (800_000 micros) + 400_000 out
        // (800_000 micros).
        assert_eq!(snapshot.spent_month, (1_200_000, 1_600_000));
        assert_eq!(snapshot.month_caps, (Some(10_000_000), Some(50_000_000)));
        assert_eq!(snapshot.spent_today, (1_200_000, 1_600_000));
        // The allowances are the remainder rule over the days left
        // in the month — pinned by the allowance tests, so here
        // the snapshot only has to carry the observer's own values.
        assert_eq!(
            snapshot.daily_allowances,
            (
                observer.daily_allowance_tokens_at(today),
                observer.daily_allowance_micros_at(today)
            )
        );
        // The reservation still held: 100_000 in + 50_000 out
        // tokens, 200_000 micros.
        assert_eq!(snapshot.reserved, (150_000, 200_000));
        // The pacing inputs are the remainder rule's inputs, not a
        // second computation: month budget remaining after this
        // month's spend, and the days remaining in the month.
        let days_left = days_in_month(year, month) - today.2 + 1;
        assert_eq!(
            snapshot.pacing,
            (
                Some(10_000_000 - 1_200_000),
                Some(50_000_000 - 1_600_000),
                days_left
            )
        );
    }

    #[test]
    fn spent_in_current_month_reads_zero_for_a_stale_ledger_month() {
        // The public month-spend read is the guarded one: a ledger
        // whose month is stale reads zero, never last month's
        // spend. The raw sum still holds the stale spend (private)
        // — the guard is what zeroes it.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let dry = DryRun::new(false);
        let mut settings = settings(10_000_000, 50_000_000);
        settings.action_unit_model = "test-model".to_string();
        let mut observer = observer_in(dir.path(), settings);
        observer
            .record_spend(
                BudgetClient::Obs,
                "test-model",
                TokenUsage {
                    input: 100,
                    output: 0,
                },
                &dry,
            )
            .unwrap();
        assert_eq!(observer.spent_in_current_month(), (100, 100));
        let today = clock.today();
        let (past_year, past_month) = if today.1 == 1 {
            (today.0 - 1, 12)
        } else {
            (today.0, today.1 - 1)
        };
        observer.ledger.month = month_key(past_year, past_month);
        assert_eq!(observer.spent_in_current_month(), (0, 0));
        assert_eq!(observer.spent_this_month(), (100, 100));
    }

    #[test]
    fn load_readonly_never_writes_the_ledger() {
        // A status read must not persist a rollover: the file on
        // disk keeps the stale month after a read-only load, and
        // the in-memory observer still reads the current month.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let queue = dir.path().join("queue.json");
        let settings = settings(100, 1_000_000_000);
        let (year, month, _) = clock.today();
        let (past_year, past_month) = if month == 1 {
            (year - 1, 12)
        } else {
            (year, month - 1)
        };
        let ledger = serde_json::json!({
            "version": BUDGET_LEDGER_VERSION,
            "month": month_key(past_year, past_month),
            "days": { "2000-01-01": { "clients": { "obs": { "input_tokens": 10, "output_tokens": 0, "cost_micros": 10 } } } },
            "carries": {},
        });
        let path = Observer::ledger_path(&settings, queue.to_str().unwrap());
        fs::write(&path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
        let observer = Observer::load_readonly(&settings, queue.to_str().unwrap()).unwrap();
        // The in-memory rollover happened: current month, zero spend.
        assert_eq!(observer.month(), month_key(year, month));
        assert_eq!(observer.spent_in_current_month(), (0, 0));
        // ... but the file on disk is untouched.
        let on_disk: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(on_disk["month"], month_key(past_year, past_month));
        assert_eq!(
            on_disk["days"]["2000-01-01"]["clients"]["obs"]["input_tokens"],
            10
        );
    }
    #[test]
    fn record_metered_actual_records_only_the_overshoot() {
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let cost = observer
            .record_metered_actual(
                "test-model",
                TokenUsage {
                    input: 1500,
                    output: 400,
                },
                &DryRun::new(false),
            )
            .unwrap();
        // Overshoot: 500 input tokens only (output under estimate).
        assert_eq!(cost, 500);
        assert_eq!(observer.spent_today(), (500, 500));
    }

    #[test]
    fn record_metered_actual_under_estimate_records_nothing() {
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let cost = observer
            .record_metered_actual(
                "test-model",
                TokenUsage {
                    input: 800,
                    output: 100,
                },
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(cost, 0);
        assert_eq!(observer.spent_today(), (0, 0));
    }

    #[test]
    fn record_metered_actual_unpriced_model_errors() {
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let err = observer
            .record_metered_actual(
                "no-such-model",
                TokenUsage {
                    input: 5000,
                    output: 0,
                },
                &DryRun::new(false),
            )
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("no price"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn full_charge_set_allows_replay_and_retirement_without_eviction() {
        let (_dir, mut observer) = observer_with_estimate(0, 0);
        let dry = DryRun::new(false);
        observer.ledger.pending_charges = (0..MAX_PENDING_CHARGES).map(|i| i.to_string()).collect();
        observer.save(&dry).unwrap();
        let charge = |observer: &mut Observer, key| {
            observer.record_attributed_once(
                "foo",
                "build",
                "opencode",
                &observer.collection_pricing("test-model"),
                TokenSplit {
                    input: 1,
                    ..Default::default()
                },
                &dry,
                Some(key),
            )
        };
        assert!(charge(&mut observer, "new").is_err());
        assert_eq!(charge(&mut observer, "0").unwrap(), 0);
        observer.retire_charge("1", &dry).unwrap();
        assert_eq!(charge(&mut observer, "new").unwrap(), 1);
        assert_eq!(observer.ledger.pending_charges.len(), MAX_PENDING_CHARGES);
        assert_eq!(observer.spent_today(), (1, 1));
    }

    #[test]
    fn shared_ledger_replays_only_unacknowledged_charges() {
        let dir = tmpdir();
        let dry = DryRun::new(false);
        let mut settings = settings(u64::MAX / 2, u64::MAX / 2);
        settings.action_unit_estimate_input_tokens = 1000;
        settings.action_unit_estimate_output_tokens = 500;
        let a = dir.path().join("a.json");
        let b = dir.path().join("b.json");
        let a = a.to_str().unwrap();
        let b = b.to_str().unwrap();
        let mut first = Observer::initialize(&settings, a, &dry).unwrap();
        let mut second = Observer::load(&settings, b, &dry).unwrap();
        let charge = |observer: &mut Observer, key| {
            observer
                .record_attributed_once(
                    "foo",
                    "build",
                    "opencode",
                    &observer.collection_pricing("test-model"),
                    TokenSplit {
                        input: 1500,
                        output: 600,
                        ..Default::default()
                    },
                    &dry,
                    Some(key),
                )
                .unwrap()
        };
        assert_eq!(charge(&mut first, "a"), 700);
        drop(first);
        assert_eq!(charge(&mut second, "b"), 700);
        let mut first = Observer::load(&settings, a, &dry).unwrap();
        assert_eq!(charge(&mut first, "a"), 0);
        assert_eq!(first.spent_today(), (1200, 1400));
        first.retire_charge("a", &dry).unwrap();
        assert_eq!(charge(&mut second, "b"), 0);
        second.retire_charge("b", &dry).unwrap();
        let ledger = Observer::load(&settings, a, &dry).unwrap();
        assert!(ledger.ledger.pending_charges.is_empty());
        assert_eq!(ledger.spent_today(), (1200, 1400));
    }

    #[test]
    fn record_attributed_records_full_split_and_overshoot_only_spend() {
        // The collect path: the attribution row carries
        // the full metered split, while the ledger spend is only
        // the overshoot over the action-unit estimate — the two
        // deliberately do not agree.
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let cost = observer
            .record_attributed(
                "foo",
                "build",
                "opencode",
                "test-model",
                TokenSplit {
                    input: 1500,
                    output: 600,
                    cache_read: 0,
                    cache_write: 0,
                },
                &DryRun::new(false),
            )
            .unwrap();
        // Overshoot: 500 input @ $1.00 + 100 output @ $2.00.
        assert_eq!(cost, 700);
        assert_eq!(observer.spent_today(), (600, 700));
        let rows = observer.snapshot().attribution_today;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].package, "foo");
        assert_eq!(rows[0].step, "build");
        assert_eq!(rows[0].input, 1500);
        assert_eq!(rows[0].output, 600);
        // Full split priced: 1500 @ $1.00 + 600 @ $2.00.
        assert_eq!(rows[0].cost_micros, 2700);
    }

    #[test]
    fn record_attributed_under_estimate_still_records_the_row() {
        // Zero overshoot still lands the row in the current
        // month: the collect path must not lose the metered use
        // just because it cost nothing extra.
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let cost = observer
            .record_attributed(
                "foo",
                "build",
                "opencode",
                "test-model",
                TokenSplit {
                    input: 800,
                    output: 100,
                    cache_read: 20,
                    cache_write: 5,
                },
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(cost, 0);
        assert_eq!(observer.spent_today(), (0, 0));
        let rows = observer.snapshot().attribution_today;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cache_read, 20);
        assert_eq!(rows[0].cache_write, 5);
        // Cache tokens price at the input price: 800 + 20 + 5
        // @ $1.00, 100 @ $2.00.
        assert_eq!(rows[0].cost_micros, 1025);
    }

    #[test]
    fn reloaded_duplicates_update_first_row_and_snapshot_saturates_in_key_order() {
        let today = (2026, 1, 10);
        let _clock = PinnedToday::pin_at(today);
        let dir = tmpdir();
        let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
        let row = TokenAttribution {
            package: "pkg".into(),
            step: "build".into(),
            model: "test-model".into(),
            backend: "z".into(),
            input: 1,
            output: 1,
            cache_read: 1,
            cache_write: 1,
            cost_micros: 5,
            overflow: Some(false),
            overflow_unknown: false,
        };
        let mut other = row.clone();
        other.backend = "a".into();
        let mut max = row.clone();
        max.input = u64::MAX;
        max.output = u64::MAX;
        max.cache_read = u64::MAX;
        max.cache_write = u64::MAX;
        max.cost_micros = u64::MAX;
        let key = day_key_from_civil(2026, 1, 10);
        obs.ledger.days.entry(key.clone()).or_default().attribution =
            vec![row, other.clone(), max.clone()];
        let live = DryRun::new(false);
        obs.save(&live).unwrap();
        obs.reload_ledger().unwrap();
        let split = TokenSplit {
            input: 2,
            ..Default::default()
        };
        obs.record_attributed("pkg", "build", "z", "test-model", split, &live)
            .unwrap();
        obs.reload_ledger().unwrap();
        let rows = &obs.ledger.days[&key].attribution;
        assert_eq!(rows.len(), 3);
        assert_eq!((rows[0].input, rows[0].cost_micros), (3, 7));
        assert_eq!(rows[1], other);
        assert_eq!(rows[2], max);
        let snapshot = obs.snapshot();
        max.overflow = Some(true);
        assert_eq!(snapshot.attribution_today, vec![other, max]);
        assert_eq!(snapshot.attribution_month, snapshot.attribution_today);
    }

    #[test]
    fn daily_counter_overflow_keeps_legacy_uncertainty_after_reload() {
        let today = (2026, 1, 6);
        let _clock = PinnedToday::pin_at(today);
        let dir = tmpdir();
        let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
        let live = DryRun::new(false);
        let legacy: TokenAttribution = serde_json::from_value(serde_json::json!({
            "package":"mixed", "step":"build", "model":"test-model", "backend":"z",
            "input":u64::MAX, "output":0, "cache_read":0, "cache_write":0, "cost_micros":1
        }))
        .unwrap();
        obs.ledger
            .days
            .entry("2026-01-06".into())
            .or_default()
            .attribution
            .push(legacy);
        obs.save(&live).unwrap();
        for _ in 0..2 {
            obs.record_attributed(
                "mixed",
                "build",
                "z",
                "test-model",
                TokenSplit {
                    input: 1,
                    ..Default::default()
                },
                &live,
            )
            .unwrap();
            obs.reload_ledger().unwrap();
            let snapshot = obs.snapshot();
            let totals = package_totals(&snapshot.attribution_today);
            assert_eq!(totals.overflow, ["mixed"]);
            assert!(totals.has_unknown);
            assert!(totals.exact.is_empty());
        }
    }

    #[test]
    fn legacy_attribution_keeps_ambiguous_provenance_across_writes_and_merges() {
        let today = (2026, 1, 10);
        let _clock = PinnedToday::pin_at(today);
        let dir = tmpdir();
        let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
        let live = DryRun::new(false);
        let legacy: TokenAttribution = serde_json::from_value(serde_json::json!({
            "package":"old", "step":"build", "model":"test-model", "backend":"z",
            "input":u64::MAX, "cache_read":1, "cache_write":0, "output":0, "cost_micros":1
        }))
        .unwrap();
        let mut exact = legacy.clone();
        exact.package = "exact".into();
        exact.overflow = Some(false);
        let mut folded = legacy.clone();
        folded.package = "folded".into();
        folded.input -= 1;
        folded.cache_read = 2;
        let mut prior = legacy.clone();
        prior.input = 0;
        prior.cache_read = 0;
        prior.output = 1;
        assert_eq!(prior.overflow_status(), Some(false));
        obs.ledger
            .days
            .entry(day_key_from_civil(2026, 1, 9))
            .or_default()
            .attribution
            .push(prior);
        obs.ledger
            .days
            .entry(day_key_from_civil(2026, 1, 10))
            .or_default()
            .attribution = vec![legacy, exact, folded];
        obs.save(&live).unwrap();
        obs.reload_ledger().unwrap();
        obs.record_attributed(
            "old",
            "build",
            "z",
            "test-model",
            TokenSplit {
                output: 1,
                ..Default::default()
            },
            &live,
        )
        .unwrap();
        obs.reload_ledger().unwrap();
        let snapshot = obs.snapshot();
        for rows in [&snapshot.attribution_today, &snapshot.attribution_month] {
            let totals = package_totals(rows);
            assert_eq!(totals.unknown, ["folded", "old"]);
            assert!(totals.overflow.is_empty());
            assert_eq!(totals.exact.len(), 1);
            assert_eq!(totals.exact[0].package, "exact");
            assert_eq!(totals.exact[0].input, u64::MAX);
        }
    }

    #[test]
    fn merging_independently_priced_rows_does_not_reprice_combined_input() {
        let mut first: TokenAttribution = serde_json::from_value(serde_json::json!({
            "package":"pkg", "step":"build", "model":"test-model", "backend":"z",
            "input":u64::MAX - 1, "cache_read":0, "cache_write":0, "output":0, "cost_micros":1
        }))
        .unwrap();
        let mut second = first.clone();
        second.input = 0;
        second.cache_read = 2;
        for marker in [None, Some(false)] {
            first.overflow = marker;
            second.overflow = marker;
            let merged = merge_attribution_rows([&first, &second]);
            let reloaded: TokenAttribution =
                serde_json::from_value(serde_json::to_value(&merged[0]).unwrap()).unwrap();
            assert_eq!(reloaded.overflow, Some(false));
            assert_eq!(package_totals([&reloaded]).exact[0].cost_micros, 2);
        }
    }

    #[test]
    fn failed_collection_write_restores_spend_attribution_and_receipt() {
        let (_dir, mut obs) = observer_with_estimate(0, 0);
        let live = DryRun::new(false);
        let pricing = obs.collection_pricing("test-model");
        let split = TokenSplit {
            input: 17,
            ..Default::default()
        };
        obs.save(&live).unwrap();
        crate::atomic::FAIL_RENAME.set(Some(obs.ledger_path.clone()));
        assert!(
            obs.record_attributed_once("pkg", "build", "z", &pricing, split, &live, Some("run"))
                .is_err()
        );
        assert!(obs.degraded.is_some());
        assert_eq!(obs.spent_today(), (0, 0));
        assert!(obs.snapshot().attribution_today.is_empty());
        assert!(!obs.ledger.pending_charges.contains("run"));
        obs.reload_ledger().unwrap();
        assert_eq!(obs.spent_today(), (0, 0));
    }

    #[test]
    fn failed_external_write_restores_prior_ledger() {
        let (_dir, mut obs) = observer_with_estimate(0, 0);
        let live = DryRun::new(false);
        let split = TokenSplit {
            input: 17,
            ..Default::default()
        };
        obs.record_external_metered("prior", "build", "z", "test-model", split, &live)
            .unwrap();
        let before = serde_json::to_value(&obs.ledger).unwrap();
        crate::atomic::FAIL_RENAME.set(Some(obs.ledger_path.clone()));
        assert!(
            obs.record_external_metered("pkg", "build", "z", "test-model", split, &live)
                .is_err()
        );
        assert!(obs.degraded.is_some());
        assert_eq!(serde_json::to_value(&obs.ledger).unwrap(), before);
    }

    #[test]
    fn pricing_failure_does_not_publish_rollover() {
        let (_dir, mut obs) = observer_with_estimate(100, 0);
        let live = DryRun::new(false);
        let split = TokenSplit {
            input: 17,
            ..Default::default()
        };
        obs.record_external_metered("prior", "build", "z", "test-model", split, &live)
            .unwrap();
        obs.ledger.month = "2001-01".into();
        let before = serde_json::to_value(&obs.ledger).unwrap();
        assert!(
            obs.record_attributed("pkg", "build", "z", "missing", split, &live)
                .is_err()
        );
        assert_eq!(serde_json::to_value(&obs.ledger).unwrap(), before);
        assert!(
            obs.record_external_metered("pkg", "build", "z", "missing", split, &live)
                .is_err()
        );
        assert_eq!(serde_json::to_value(&obs.ledger).unwrap(), before);
        obs.save(&live).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&obs.ledger_path).unwrap())
                .unwrap(),
            before
        );
    }

    #[test]
    fn rejected_metered_cost_keeps_overflow_evidence_without_charging_the_ledger() {
        let dir = tmpdir();
        let mut config = settings(u64::MAX, u64::MAX);
        config
            .model_prices
            .get_mut("test-model")
            .unwrap()
            .input_per_million_micros = 2_000_000;
        let mut obs = observer_in(dir.path(), config);
        let live = DryRun::new(false);
        let split = TokenSplit {
            input: u64::MAX,
            cache_read: 1,
            ..Default::default()
        };
        let small = TokenSplit {
            input: 1,
            ..Default::default()
        };
        obs.record_external_metered("ok", "build", "z", "test-model", small, &live)
            .unwrap();
        assert!(
            obs.record_external_metered("missing", "build", "z", "missing", split, &live)
                .is_err()
        );
        assert!(
            obs.record_external_metered("external", "build", "z", "test-model", split, &live)
                .unwrap_err()
                .0
                .contains("overflows")
        );
        assert!(
            obs.record_attributed("collect", "build", "z", "test-model", split, &live)
                .unwrap_err()
                .0
                .contains("overflows")
        );
        obs.reload_ledger().unwrap();
        assert_eq!(obs.spent_today(), (1, 2));
        let snapshot = obs.snapshot();
        for rows in [&snapshot.attribution_today, &snapshot.attribution_month] {
            let totals = package_totals(rows);
            assert_eq!(totals.overflow, ["collect", "external"]);
            assert_eq!(totals.exact.len(), 1);
            assert_eq!(totals.exact[0].package, "ok");
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0].cost_micros, u64::MAX);
        }
    }

    #[test]
    fn attributed_cost_can_overflow_when_the_overshoot_fits() {
        let (_dir, mut obs) = observer_with_estimate(0, 1);
        let split = TokenSplit {
            output: u64::MAX / 2 + 1,
            ..Default::default()
        };
        let cost = obs
            .record_attributed(
                "pkg",
                "build",
                "z",
                "test-model",
                split,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(cost, u64::MAX - 1);
        obs.reload_ledger().unwrap();
        assert_eq!(obs.spent_today().1, cost);
        let snapshot = obs.snapshot();
        assert_eq!(
            package_totals(&snapshot.attribution_today).overflow,
            ["pkg"]
        );
    }

    #[test]
    fn wide_metered_input_prices_the_full_split_when_the_charge_fits() {
        let dir = tmpdir();
        let mut config = settings(u64::MAX, u64::MAX);
        config
            .model_prices
            .get_mut("test-model")
            .unwrap()
            .input_per_million_micros = 500_000;
        let mut obs = observer_in(dir.path(), config);
        let split = TokenSplit {
            input: u64::MAX,
            cache_read: 1,
            cache_write: 1,
            output: 1,
        };
        let live = DryRun::new(false);
        let cost = obs
            .record_external_metered("pkg", "build", "z", "test-model", split, &live)
            .unwrap();
        assert_eq!(cost, (1_u64 << 63) + 2);
        obs.reload_ledger().unwrap();
        assert_eq!(obs.spent_today(), (u64::MAX, cost));
        assert_eq!(obs.ledger.carries[BudgetClient::Obs.name()], 500_000);
        let snapshot = obs.snapshot();
        let totals = package_totals(&snapshot.attribution_today);
        assert_eq!(totals.exact[0].cost_micros, cost);
        assert_eq!(totals.exact[0].input, u64::MAX);
        assert_eq!(totals.exact[0].cache_write, 1);
    }

    #[test]
    fn wide_metered_input_subtracts_estimate_before_narrowing() {
        let (_dir, mut obs) = observer_with_estimate(1, 0);
        let split = TokenSplit {
            input: u64::MAX,
            cache_write: 1,
            ..Default::default()
        };
        let cost = obs
            .record_attributed(
                "pkg",
                "build",
                "z",
                "test-model",
                split,
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(cost, u64::MAX);
        obs.reload_ledger().unwrap();
        assert_eq!(obs.spent_today(), (u64::MAX, u64::MAX));
        assert_eq!(
            package_totals(&obs.snapshot().attribution_today).overflow,
            ["pkg"]
        );
    }

    #[test]
    fn wide_metered_input_rejects_unrepresentable_cost_before_accumulation() {
        let today = (2026, 1, 10);
        let _clock = PinnedToday::pin_at(today);
        let dir = tmpdir();
        let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
        let live = DryRun::new(false);
        let lossy = TokenSplit {
            input: u64::MAX,
            cache_read: 1,
            ..Default::default()
        };
        obs.ledger
            .carries
            .insert(BudgetClient::Obs.name().into(), 123_456);
        for result in [
            obs.record_external_metered("new", "build", "z", "test-model", lossy, &live),
            obs.record_attributed("collect", "build", "z", "test-model", lossy, &live),
        ] {
            assert!(result.unwrap_err().0.contains("overflows"));
        }
        obs.reload_ledger().unwrap();
        assert_eq!(obs.spent_today(), (0, 0));
        assert_eq!(obs.ledger.carries[BudgetClient::Obs.name()], 123_456);
        let snapshot = obs.snapshot();
        assert_eq!(snapshot.attribution_today[0].overflow, Some(true));
        assert_eq!(
            package_totals(&snapshot.attribution_month).overflow,
            ["collect", "new"]
        );

        let exact = TokenSplit {
            input: u64::MAX - 1,
            ..lossy
        };
        obs.record_attribution_inner_at(
            "exact",
            "build",
            "z",
            &obs.collection_pricing("test-model"),
            exact,
            today,
        )
        .unwrap();
        // A pre-existing zero-cost row isolates pricing loss from counter overflow.
        let existing = &mut obs
            .ledger
            .days
            .get_mut(&day_key_from_civil(2026, 1, 10))
            .unwrap()
            .attribution[0];
        existing.input = 0;
        existing.cache_read = 0;
        existing.cost_micros = 0;
        existing.overflow = Some(false);
        obs.record_attribution_inner_at(
            "new",
            "build",
            "z",
            &obs.collection_pricing("test-model"),
            lossy,
            today,
        )
        .unwrap();
        let snapshot = obs.snapshot();
        let PackageTotals {
            exact: totals,
            overflow,
            ..
        } = package_totals(&snapshot.attribution_today);
        assert_eq!(overflow, ["collect", "new"]);
        assert_eq!(totals.len(), 1);
        assert_eq!(
            (totals[0].package, totals[0].cost_micros),
            ("exact", u64::MAX)
        );
    }

    #[test]
    fn daily_overflow_survives_reload_and_month_merge_distinguishes_exact_max() {
        let today = (2026, 1, 10);
        let _clock = PinnedToday::pin_at(today);
        let dir = tmpdir();
        let mut obs = observer_in(dir.path(), settings(u64::MAX, u64::MAX));
        let live = DryRun::new(false);
        let split = TokenSplit {
            input: 1,
            ..Default::default()
        };
        obs.record_attributed("pkg", "build", "z", "test-model", split, &live)
            .unwrap();
        let key = day_key_from_civil(2026, 1, 10);
        let row = &mut obs.ledger.days.get_mut(&key).unwrap().attribution[0];
        row.cost_micros = u64::MAX;
        let mut prior = row.clone();
        prior.cost_micros = 1;
        obs.ledger
            .days
            .entry(day_key_from_civil(2026, 1, 9))
            .or_default()
            .attribution
            .push(prior);
        obs.save(&live).unwrap();
        obs.reload_ledger().unwrap();
        let snapshot = obs.snapshot();
        assert_eq!(
            package_totals(&snapshot.attribution_today).exact[0].cost_micros,
            u64::MAX
        );
        assert_eq!(snapshot.attribution_month.len(), 1);
        assert_eq!(snapshot.attribution_month[0].overflow, Some(true));
        assert_eq!(
            package_totals(&snapshot.attribution_month).overflow,
            ["pkg"]
        );

        obs.record_attributed("pkg", "build", "z", "test-model", split, &live)
            .unwrap();
        obs.reload_ledger().unwrap();
        let snapshot = obs.snapshot();
        let daily = &snapshot.attribution_today[0];
        assert_eq!((daily.input, daily.cost_micros), (2, u64::MAX));
        assert_eq!(daily.overflow, Some(true));
        assert_eq!(
            package_totals(&snapshot.attribution_today).overflow,
            ["pkg"]
        );
    }

    #[test]
    fn attribution_rows_merge_on_the_key() {
        // Same (package, step, model, backend) sums into one
        // row; a different step is a different row.
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let live = DryRun::new(false);
        let split = TokenSplit {
            input: 100,
            output: 50,
            cache_read: 0,
            cache_write: 0,
        };
        observer
            .record_attributed("foo", "build", "opencode", "test-model", split, &live)
            .unwrap();
        observer
            .record_attributed("foo", "build", "opencode", "test-model", split, &live)
            .unwrap();
        observer
            .record_attributed("foo", "gate", "opencode", "test-model", split, &live)
            .unwrap();
        let rows = observer.snapshot().attribution_today;
        assert_eq!(rows.len(), 2);
        let build = rows.iter().find(|row| row.step == "build").unwrap();
        assert_eq!(build.input, 200);
        assert_eq!(build.output, 100);
        let gate = rows.iter().find(|row| row.step == "gate").unwrap();
        assert_eq!(gate.input, 100);
    }

    #[test]
    fn record_external_metered_records_the_full_split() {
        // The external watcher has no dispatch estimate,
        // so the full split is the ledger spend — and the row.
        let dir = tmpdir();
        let mut observer = observer_in(dir.path(), settings(u64::MAX / 2, u64::MAX / 2));
        let cost = observer
            .record_external_metered(
                "foo",
                "build",
                "opencode",
                "test-model",
                TokenSplit {
                    input: 100,
                    output: 50,
                    cache_read: 20,
                    cache_write: 5,
                },
                &DryRun::new(false),
            )
            .unwrap();
        assert_eq!(cost, 225);
        assert_eq!(observer.spent_today(), (175, 225));
        let rows = observer.snapshot().attribution_today;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].cost_micros, 225);
    }

    #[test]
    fn attribution_needs_a_price_for_a_nonzero_split() {
        // An unpriced model errors instead of recording at
        // zero; a zero split costs zero and needs no price.
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let live = DryRun::new(false);
        let err = observer
            .record_attributed(
                "foo",
                "build",
                "opencode",
                "unpriced-model",
                TokenSplit {
                    input: 10,
                    output: 0,
                    cache_read: 0,
                    cache_write: 0,
                },
                &live,
            )
            .unwrap_err();
        assert!(
            format!("{err:?}").contains("no price"),
            "unexpected error: {err:?}"
        );
        assert_eq!(
            observer
                .record_attributed(
                    "foo",
                    "build",
                    "opencode",
                    "unpriced-model",
                    TokenSplit::default(),
                    &live,
                )
                .unwrap(),
            0
        );
        assert!(observer.snapshot().attribution_today.is_empty());
    }

    #[test]
    fn attribution_month_is_empty_for_a_stale_ledger_month() {
        // Month rows merge the current month only: a ledger
        // whose month is stale reads empty for the month, like
        // the month spend, while today's rows still read.
        let (dir, mut observer) = observer_with_estimate(1000, 500);
        let _dir = dir;
        let _clock = PinnedToday::pin();
        observer
            .record_attributed(
                "foo",
                "build",
                "opencode",
                "test-model",
                TokenSplit {
                    input: 100,
                    output: 50,
                    cache_read: 0,
                    cache_write: 0,
                },
                &DryRun::new(false),
            )
            .unwrap();
        observer.ledger.month = "2020-01".to_string();
        let snapshot = observer.snapshot_at(now_unix());
        assert_eq!(snapshot.attribution_today.len(), 1);
        assert!(snapshot.attribution_month.is_empty());
    }

    #[test]
    fn old_ledger_without_attribution_loads() {
        // Ledgers written before attribution landed carry no
        // `attribution` field: they load with empty rows, not an
        // error — a failed read must never be treated as zero,
        // but an absent field is an old ledger, not a failure.
        let dir = tmpdir();
        let clock = PinnedToday::pin();
        let queue = dir.path().join("queue.json");
        let settings = settings(100, 1_000_000_000);
        let (year, month, _) = clock.today();
        let ledger = serde_json::json!({
            "version": BUDGET_LEDGER_VERSION,
            "month": month_key(year, month),
            "days": { "2000-01-01": { "clients": { "obs": { "input_tokens": 10, "output_tokens": 0, "cost_micros": 10 } } } },
            "carries": {},
        });
        let path = Observer::ledger_path(&settings, queue.to_str().unwrap());
        fs::write(&path, serde_json::to_string_pretty(&ledger).unwrap()).unwrap();
        let observer = Observer::load_readonly(&settings, queue.to_str().unwrap()).unwrap();
        assert!(observer.snapshot().attribution_today.is_empty());
        assert!(observer.snapshot().attribution_month.is_empty());
    }

    fn observer_with_estimate(
        input: u64,
        output: u64,
    ) -> (crate::test_support::TestTempDir, Observer) {
        let mut s = settings(u64::MAX / 2, u64::MAX / 2);
        s.action_unit_estimate_input_tokens = input;
        s.action_unit_estimate_output_tokens = output;
        let dir = tmpdir();
        let observer = observer_in(dir.path(), s);
        (dir, observer)
    }

    #[test]
    fn batch_estimate_scales_and_reserves_whole_or_not_at_all() {
        // Derived increment: members times the base estimate.
        let (_dir, mut observer) = observer_with_estimate(100, 10);
        observer.settings.action_unit_model = "test-model".to_string();
        assert_eq!(observer.batch_action_unit_estimate(1).input, 100);
        assert_eq!(observer.batch_action_unit_estimate(8).input, 800);
        assert_eq!(observer.batch_action_unit_estimate(8).output, 80);
        // Configured increment: base plus per-package.
        observer.settings.batch_per_package_estimate_input_tokens = 25;
        observer.settings.batch_per_package_estimate_output_tokens = 5;
        assert_eq!(observer.batch_action_unit_estimate(8).input, 275);
        assert_eq!(observer.batch_action_unit_estimate(8).output, 45);
        observer.settings.batch_per_package_estimate_input_tokens = 0;
        observer.settings.batch_per_package_estimate_output_tokens = 0;
        // Whole-or-not: a cap that fits a solo unit but not
        // the scaled batch refuses the batch whole.
        let dir = tmpdir();
        let mut cfg = settings(500, u64::MAX / 2);
        cfg.action_unit_model = "test-model".to_string();
        cfg.action_unit_estimate_input_tokens = 100;
        cfg.action_unit_estimate_output_tokens = 0;
        let mut capped = observer_in(dir.path(), cfg);
        match capped.check_batch_action_unit(8).unwrap() {
            BudgetDecision::Proceed(_) => panic!("scaled batch must not fit a 500 cap"),
            BudgetDecision::Throttled { .. } | BudgetDecision::BudgetExhausted { .. } => {}
        }
        // The solo unit still fits the same cap.
        match capped.check_action_unit().unwrap() {
            BudgetDecision::Proceed(reservation) => {
                capped.release(reservation.id);
            }
            other => panic!("solo unit fits: {other:?}"),
        }
        // Portions across cycles sum to the scaled estimate
        // exactly once: first member base, rest increment.
        let mut total = 0u64;
        for charged in 0..8 {
            total += observer.batch_estimate_portion(charged, 1).input;
        }
        assert_eq!(total, observer.batch_action_unit_estimate(8).input);
        assert_eq!(
            observer.batch_estimate_portion(0, 3).input
                + observer.batch_estimate_portion(3, 5).input,
            observer.batch_action_unit_estimate(8).input
        );
        assert_eq!(observer.batch_estimate_portion(8, 0).input, 0);
        // Commit records the scaled reservation spend.
        match observer.check_batch_action_unit(3).unwrap() {
            BudgetDecision::Proceed(reservation) => {
                let before = observer.snapshot().spent_today.0;
                observer
                    .commit_estimate(reservation.id, &DryRun::new(false))
                    .unwrap();
                let after = observer.snapshot().spent_today.0;
                assert_eq!(after - before, 330);
            }
            other => panic!("batch reservation proceeds: {other:?}"),
        }
    }
}
