use super::*;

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
pub(crate) const SHADOW_LOCK_RETRY_ATTEMPTS: u32 = 50;
pub(crate) const SHADOW_LOCK_RETRY_DELAY: std::time::Duration =
    std::time::Duration::from_millis(10);
pub(crate) const MAX_PENDING_CHARGES: usize = 4096;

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
    pub(crate) model: String,
    pub(crate) estimate: TokenUsage,
    pub(crate) price: Option<ModelPrice>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DispatchCharge {
    pub(crate) ledger: String,
    pub(crate) pricing: CollectionPricing,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingDispatch {
    pub(crate) key: String,
    pub(crate) charge: DispatchCharge,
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
pub(crate) struct PricedUsage {
    pub(crate) input: u128,
    pub(crate) output: u64,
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
    pub(crate) fn cost_micros_with_carry(
        self,
        price: &ModelPrice,
        carry: u64,
    ) -> Option<(u64, u64)> {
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

    pub(crate) fn priced_usage(self) -> PricedUsage {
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
pub(crate) fn projected_spend(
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
    pub(crate) fn is_expired(&self, now_secs: u64) -> bool {
        now_secs.saturating_sub(self.created_secs) >= RESERVATION_TTL_SECS
    }
}

/// One client's spend, as the ledger records it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClientSpend {
    #[serde(default)]
    pub(crate) input_tokens: u64,
    #[serde(default)]
    pub(crate) output_tokens: u64,
    #[serde(default)]
    pub(crate) cost_micros: u64,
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

    pub(crate) fn accumulate(&mut self, split: TokenSplit, cost: u64, overflow: Option<bool>) {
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
    pub(crate) fn checked_add(mut self, row: &TokenAttribution) -> Option<Self> {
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
pub(crate) fn package_totals_preserve_recorded_cost_and_token_splits() {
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
pub(crate) fn merge_attribution_rows<'a>(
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
pub(crate) struct DaySpend {
    #[serde(default)]
    pub(crate) clients: BTreeMap<String, ClientSpend>,
    /// Per-(package, step, model, backend) metered use for the
    /// day. Rows merge on the key; the day's rows are the
    /// breakdown source. Absent on ledgers without it.
    #[serde(default)]
    pub attribution: Vec<TokenAttribution>,
    // The append-only rows retain ledger order; rebuild on first write after load.
    #[serde(skip)]
    pub(crate) positions: HashMap<(String, String, String, String), usize>,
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
pub(crate) struct BudgetLedger {
    pub(crate) version: u32,
    /// The ledger's own identity, minted at creation and kept
    /// across month rollovers: replay keys bind it, so replacing
    /// the file at the same path cannot reuse another ledger's
    /// charge receipts. Absent on ledgers written before the
    /// identity landed; the first live ensure mints and persists
    /// it before any new fingerprint is issued.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) identity: String,
    pub(crate) month: String,
    #[serde(default)]
    pub(crate) days: BTreeMap<String, DaySpend>,
    /// The unrecorded fractional cost per client, in millionths of
    /// a micro-dollar: the remainder of the cost division, carried
    /// forward to the next record. It lives on the ledger, not on
    /// a day's entry, so a remainder left at midnight joins the
    /// next day's first record instead of dropping. Absent (`0`)
    /// on ledgers written before the carry moved here.
    #[serde(default)]
    pub(crate) carries: BTreeMap<String, u64>,
    // At most one unacknowledged charge per queue sharing this ledger.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub(crate) pending_charges: BTreeSet<String>,
}

impl BudgetLedger {
    pub(crate) fn new(month: &str) -> Self {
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
    pub(crate) fn spent_on(&self, day: &str) -> (u64, u64) {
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
    pub(crate) fn spent_in_month(&self) -> (u64, u64) {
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
    pub(crate) prev: Option<u64>,
    #[cfg(test)]
    pub(crate) today: (u32, u32, u32),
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
    pub(crate) prev: u64,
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
    pub(crate) prev: u64,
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
pub(crate) fn days_remaining_in_month(year: u32, month: u32, day: u32) -> u32 {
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
pub(crate) fn daily_allowance(cap: u64, spent: u64, year: u32, month: u32, day: u32) -> u64 {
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
pub(crate) fn month_key(year: u32, month: u32) -> String {
    format!("{year:04}-{month:02}")
}

/// True when `month` is a `YYYY-MM` key with a month of 01-12.
/// A ledger month that fails this is corrupt, never a past month:
/// it fails closed instead of triggering a spend-resetting
/// rollover. A shape check, not a date parse: `time` has no
/// year-month parser, so there is no library to delegate to.
pub(crate) fn valid_month(month: &str) -> bool {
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
    pub(crate) settings: ObserverSettings,
    pub(crate) ledger_path: PathBuf,
    pub(crate) ledger: BudgetLedger,
    /// The ledger file's mtime and content hash as loaded: the
    /// guarded save compares the live file against these stamps,
    /// so a second writer's spend is never overwritten. Both name
    /// the bytes just adopted, and both refresh on a successful
    /// guarded save — the same stamps the queue keeps.
    pub(crate) loaded_mtime: Option<std::time::SystemTime>,
    pub(crate) loaded_hash: Option<u64>,
    pub(crate) reservations: Vec<Reservation>,
    // Reservation IDs restart at one; only this observer can release a replayed hold.
    pub(crate) dispatch_holds: HashMap<String, u64>,
    pub(crate) next_reservation: u64,
    /// Set when a ledger save fails: the observer can no longer
    /// prove the spend it records, so later checks fail closed.
    pub(crate) degraded: Option<BudgetError>,
    /// Dry writer ownership: held for the observer's lifetime by
    /// `initialize_for_writer` in dry-run, taken before the shadow
    /// reseed so a second dry writer fails instead of clobbering
    /// a running daemon's shadow spend. Live writers rely on the
    /// guarded CAS save and hold no lock.
    pub(crate) writer_lock: Option<std::fs::File>,
}

/// The budget error for a ledger whose presence refuses an
/// absence decision (see `crate::atomic::verified_state_file_presence`).
pub(crate) fn budget_ledger_refusal(
    path: &Path,
    refusal: crate::atomic::FilePresenceRefusal,
) -> BudgetError {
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
    pub(crate) fn batch_member_increment(&self) -> TokenUsage {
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

    pub(crate) fn validate_live_ledger(
        settings: &ObserverSettings,
        queue_path: &str,
    ) -> Result<PathBuf, BudgetError> {
        let live = Self::ledger_path(settings, queue_path);
        crate::dry_run::validate_live_path(&live, "budget ledger").map_err(BudgetError)?;
        Ok(live)
    }

    pub(crate) fn read_for_mode(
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
    pub(crate) fn read_for_mode_readonly(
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
    pub(crate) fn read_at(
        settings: &ObserverSettings,
        path: &Path,
    ) -> Result<(Self, bool), BudgetError> {
        Self::read_at_as(settings, path, path)
    }

    /// Read the ledger bytes at `source` as the ledger at `path`:
    /// the status preview fallback. Errors name the source read.
    pub(crate) fn read_at_as(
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
    pub(crate) fn reload_ledger(&mut self) -> Result<(), BudgetError> {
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
    pub(crate) fn maybe_rollover(&mut self) -> Result<bool, BudgetError> {
        self.maybe_rollover_at(today_utc())
    }

    /// The rollover for one captured date: the single-date-read
    /// seam — `check` captures today once and threads it through,
    /// so the rollover and the allowance it guards cannot
    /// straddle a midnight boundary.
    pub(crate) fn maybe_rollover_at(
        &mut self,
        today: (u32, u32, u32),
    ) -> Result<bool, BudgetError> {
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
    pub(crate) fn prune_expired_reservations(&mut self, now: u64) {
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

    pub(crate) fn acquire_shadow_writer_lock(shadow: &Path) -> Result<std::fs::File, BudgetError> {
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

    pub(crate) fn initialize_inner(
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
    pub(crate) fn daily_allowance_tokens_at(&self, today: (u32, u32, u32)) -> Option<u64> {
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
    pub(crate) fn daily_allowance_micros_at(&self, today: (u32, u32, u32)) -> Option<u64> {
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
    pub(crate) fn spent_today_at(&self, today: (u32, u32, u32)) -> (u64, u64) {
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
    pub(crate) fn remaining_daily_tokens_at(&self, today: (u32, u32, u32)) -> Option<u64> {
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
    pub(crate) fn remaining_daily_micros_at(&self, today: (u32, u32, u32)) -> Option<u64> {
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
    pub(crate) fn spent_this_month(&self) -> (u64, u64) {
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
    pub(crate) fn attribution_today_at(&self, today: (u32, u32, u32)) -> Vec<TokenAttribution> {
        let (year, month, day) = today;
        let Some(spend) = self.ledger.days.get(&day_key_from_civil(year, month, day)) else {
            return Vec::new();
        };
        merge_attribution_rows(&spend.attribution)
    }

    /// The current month's attribution rows, merged across days:
    /// a stale ledger month reads as empty, like the month
    /// spend — no live path records without rolling over first.
    pub(crate) fn attribution_month_at(&self, today: (u32, u32, u32)) -> Vec<TokenAttribution> {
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
    pub(crate) fn spent_in_current_month_at(&self, today: (u32, u32, u32)) -> (u64, u64) {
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

    pub(crate) fn reserved_at(&self, now: u64) -> (u64, u64) {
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
    pub(crate) fn price_for(&self, model: &str) -> Option<ModelPrice> {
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

    pub(crate) fn legacy_ledger_fingerprint(&self) -> Result<String, String> {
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

    pub(crate) fn record_dispatch(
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
    pub(crate) fn cost_of(&self, model: &str, tokens: TokenUsage) -> Result<u64, BudgetError> {
        let cost = Self::cost_of_with_carry(model, self.price_for(model), tokens.into(), 0)?
            .map(|(whole, _)| whole);
        Self::require_cost(model, cost)
    }

    pub(crate) fn require_cost(model: &str, cost: Option<u64>) -> Result<u64, BudgetError> {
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
    pub(crate) fn cost_of_with_carry(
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
    pub(crate) fn budget_eligibility(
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
    pub(crate) fn commit_inner(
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
    pub(crate) fn log_commit_overshoot(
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
    pub(crate) fn save_metered_attempt(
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
    pub(crate) fn record_attribution_inner_at(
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
    pub(crate) fn record_spend_inner_at(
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
    pub(crate) fn try_record_spend_inner_at(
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
